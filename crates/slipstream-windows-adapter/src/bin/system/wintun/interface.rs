//! IP Helper mutations are limited to the LUID returned by CreateAdapter.
//! Keep exact rows only after successful creation, including on partial startup.
use super::ADDRESS;
use std::io;
use std::net::Ipv4Addr;
use std::time::Duration;
#[cfg(not(test))]
use std::{ptr, time::Instant};
#[cfg(not(test))]
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND};
#[cfg(not(test))]
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceIndexToLuid, ConvertInterfaceLuidToIndex, CreateIpForwardEntry2,
    CreateUnicastIpAddressEntry, DeleteIpForwardEntry2, DeleteUnicastIpAddressEntry, FreeMibTable,
    GetIfEntry2, GetIfTable2, GetIpForwardEntry2, GetIpForwardTable2, GetIpInterfaceEntry,
    GetUnicastIpAddressEntry, GetUnicastIpAddressTable, InitializeIpForwardEntry,
    InitializeUnicastIpAddressEntry, SetIpInterfaceEntry, MIB_IPINTERFACE_ROW,
    MIB_UNICASTIPADDRESS_ROW,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{MIB_IF_ROW2, MIB_IPFORWARD_ROW2};
use windows_sys::Win32::NetworkManagement::Ndis::{
    IfOperStatusDown, MediaConnectStateUnknown, NET_LUID_LH,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, IN_ADDR, IN_ADDR_0, SOCKADDR_IN, SOCKADDR_INET,
};

#[cfg(not(test))]
use windows_sys::Win32::Networking::WinSock::{IpDadStatePreferred, AF_INET6, MIB_IPPROTO_NETMGMT};

#[cfg(not(test))]
fn status(action: &str, code: u32) -> io::Result<()> {
    if code == 0 {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "{action}: {}",
        io::Error::from_raw_os_error(code as i32)
    )))
}

#[cfg(not(test))]
fn absent(code: u32) -> bool {
    matches!(code, ERROR_FILE_NOT_FOUND | ERROR_NOT_FOUND)
}

fn ipv4(addr: Ipv4Addr) -> SOCKADDR_INET {
    SOCKADDR_INET {
        Ipv4: SOCKADDR_IN {
            sin_family: AF_INET,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(addr.octets()),
                },
            },
            ..Default::default()
        },
    }
}

fn matches_ipv4(addr: SOCKADDR_INET, expected: Ipv4Addr) -> bool {
    // SAFETY: check the family before accessing the IPv4 arm.
    unsafe {
        addr.si_family == AF_INET
            && addr.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes() == expected.octets()
    }
}

// IP Helper tables are variable-length native allocations with one statically
// declared element. Derive a raw pointer to the tail, never index that array.
#[cfg(not(test))]
macro_rules! table_any {
    ($get:ident ($($arg:expr),*), $predicate:expr) => {{
        let mut table = ptr::null_mut();
        status(stringify!($get), unsafe { $get($($arg,)* &mut table) })?;
        if table.is_null() {
            return Err(io::Error::other(concat!(
                stringify!($get),
                " returned no IP Helper table"
            )));
        }
        // SAFETY: the successful call owns NumEntries initialized rows until
        // FreeMibTable. This block returns a boolean only, never a borrowed row.
        let entries = unsafe {
            std::slice::from_raw_parts(
                ptr::addr_of!((*table).Table).cast::<_>(),
                (*table).NumEntries as usize,
            )
        };
        let found = entries.iter().any($predicate);
        unsafe { FreeMibTable(table.cast()) };
        found
    }};
}

#[cfg(not(test))]
pub(super) fn check_address() -> io::Result<()> {
    if table_any!(
        GetUnicastIpAddressTable(AF_INET),
        |row: &MIB_UNICASTIPADDRESS_ROW| matches_ipv4(row.Address, ADDRESS)
    ) {
        return Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "192.0.2.1 is already in use",
        ));
    }
    Ok(())
}

#[cfg(any(test, all(feature = "media-engine", target_arch = "x86_64")))]
fn preview_link(row: &MIB_IF_ROW2) -> bool {
    let prefix = super::ADAPTER_PREFIX;
    let end = prefix.len() + 16;
    row.Alias[end] == 0
        && row.Alias[..prefix.len()]
            .iter()
            .copied()
            .eq(prefix.encode_utf16())
        && row.Alias[prefix.len()..end].iter().all(|&unit| {
            u8::try_from(unit).is_ok_and(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        })
}

// Before a private session, under the instance reservation. A disabled link
// can outlive its IPv4 address and its owner. An alias can block a new trial,
// but never authorizes opening or removing the existing interface.
#[cfg(all(not(test), feature = "media-engine", target_arch = "x86_64"))]
pub(super) fn check_session_link() -> io::Result<()> {
    if table_any!(GetIfTable2(), preview_link) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "Discord session cannot start while a Slipstream adapter is still listed",
        ));
    }
    Ok(())
}

fn removal_complete(
    [adapter, routes, address]: [bool; 3],
    expired: bool,
    lookup_status: impl FnOnce() -> u32,
) -> io::Result<bool> {
    if !adapter && !routes && !address {
        return Ok(true);
    }
    if !expired {
        return Ok(false);
    }
    // The lookup is diagnostic only. It cannot override a matching table row.
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        format!(
            "Wintun removal unconfirmed (adapter_present={adapter} routes_present={routes} \
             address_present={address} ConvertInterfaceLuidToIndex={})",
            lookup_status()
        ),
    ))
}

const REMOVAL_TIMEOUT: Duration = Duration::from_secs(5);
// Total observation time, including REMOVAL_TIMEOUT. On a physical PC
// the disabled link lingered up to 131.55 s after IPv4 state vanished.
const DOWN_LINK_LIMIT: Duration = Duration::from_secs(150);
const FAST_POLL_WINDOW: Duration = Duration::from_secs(15);

#[derive(Default)]
struct AdapterSamples {
    count: u32,
    index_match: Option<bool>,
    first: (i32, i32),
    last: (i32, i32),
    last_flags: u8,
    first_bytes: (u64, u64),
    bytes_changed: bool,
    unexpected_state: bool,
}

impl AdapterSamples {
    // Only the LUID determines presence. Even an unexpected index must block success.
    fn observe(&mut self, row: &MIB_IF_ROW2, luid: NET_LUID_LH, index: Option<u32>) -> bool {
        if unsafe { row.InterfaceLuid.Value != luid.Value } {
            return false;
        }
        self.last = (row.OperStatus, row.MediaConnectState);
        self.last_flags = row.InterfaceAndOperStatusFlags._bitfield;
        self.unexpected_state |= self.last != (IfOperStatusDown, MediaConnectStateUnknown);
        let bytes = (row.InOctets, row.OutOctets);
        if self.count == 0 {
            self.first = self.last;
            self.first_bytes = bytes;
        }
        self.index_match =
            index.map(|i| self.index_match.unwrap_or(true) && row.InterfaceIndex == i);
        self.bytes_changed |= bytes != self.first_bytes;
        self.count += 1;
        true
    }

    fn annotate_timeout(&self, error: io::Error) -> io::Error {
        if self.count == 0 {
            return error;
        }
        let index_match = match self.index_match {
            Some(true) => "true",
            Some(false) => "false",
            None => "unknown",
        };
        io::Error::new(
            error.kind(),
            format!(
                "{error} adapter_samples={} index_match={index_match} oper_status={}->{} \
                 media_connect_state={}->{} bytes_changed={}",
                self.count,
                self.first.0,
                self.last.0,
                self.first.1,
                self.last.1,
                self.bytes_changed
            ),
        )
    }
}

// Avoid enumerating every network adapter on each observation of a
// stable, disabled session link. An individual lookup can only veto
// removal. Missing entries always require the original table proof.
fn link_present(
    targeted: bool,
    lookup: impl FnOnce() -> io::Result<bool>,
    table: impl FnOnce() -> io::Result<bool>,
) -> io::Result<bool> {
    if targeted && lookup()? {
        return Ok(true);
    }
    table()
}

fn poll_removal(
    remaining: impl Fn(Duration) -> Duration,
    may_wait: impl Fn() -> bool,
    mut snapshot: impl FnMut(&mut AdapterSamples, bool) -> io::Result<[bool; 3]>,
    lookup_status: impl Fn() -> u32,
    mut ip_status: impl FnMut() -> [u32; 2],
    mut sleep: impl FnMut(Duration),
) -> io::Result<()> {
    let mut samples = AdapterSamples::default();
    let mut stable = true;
    let mut at_grace = None;
    let mut limit = REMOVAL_TIMEOUT;
    loop {
        // A table read can straddle the deadline. A pending row in a
        // pre-deadline snapshot must not become the final observation.
        let mut expired = remaining(limit).is_zero();
        let present = snapshot(&mut samples, limit == DOWN_LINK_LIMIT && !expired)?;
        // No grace for a changed index, activity, an ambiguous state or
        // any IPv4 rows. Never accept a link still present as removed.
        stable &= present == [true, false, false]
            && samples.index_match == Some(true)
            && !samples.unexpected_state
            && !samples.bytes_changed;
        if limit == DOWN_LINK_LIMIT {
            if !stable || !may_wait() {
                expired = true;
                at_grace = None;
            }
        } else if expired && stable && may_wait() {
            limit = DOWN_LINK_LIMIT;
            expired = false;
            // A link can remain listed after its IPv4 address and routes
            // disappear. Sample both IP families once on entering grace.
            at_grace = Some((samples.last_flags, ip_status()));
        }
        if removal_complete(present, expired, &lookup_status).map_err(|error| {
            let error = samples.annotate_timeout(error);
            // Only a timeout on the same stable link gets a second sample.
            // Neither lookup status is evidence of successful removal.
            let Some((flags, [v4, v6])) = at_grace else {
                return error;
            };
            let [end_v4, end_v6] = ip_status();
            io::Error::new(
                error.kind(),
                format!(
                    "{error} ipif_v4_status={v4}->{end_v4} ipif_v6_status={v6}->{end_v6} \
                     if_flags={flags:#04x}->{:#04x}",
                    samples.last_flags
                ),
            )
        })? {
            return Ok(());
        }
        let left = remaining(limit);
        let interval = if limit.saturating_sub(left) >= FAST_POLL_WINDOW {
            Duration::from_millis(200)
        } else {
            Duration::from_millis(100)
        };
        let pause = left.min(interval);
        if !pause.is_zero() {
            sleep(pause);
        }
    }
}

#[cfg(not(test))]
pub(super) fn wait_for_removal(
    luid: NET_LUID_LH,
    index: Option<u32>,
    may_wait: impl Fn() -> bool,
) -> io::Result<()> {
    let started = Instant::now();
    let result = poll_removal(
        |limit| limit.saturating_sub(started.elapsed()),
        &may_wait,
        |samples, targeted| {
            let mut row = MIB_IF_ROW2 {
                InterfaceLuid: luid,
                ..Default::default()
            };
            let mut sampled = false;
            let adapter = link_present(
                targeted,
                || {
                    // SAFETY: the creation LUID selects a single stack-owned row.
                    let code = unsafe { GetIfEntry2(&mut row) };
                    if absent(code) {
                        return Ok(false);
                    }
                    status("GetIfEntry2", code)?;
                    sampled = true;
                    Ok(true)
                },
                || {
                    Ok(table_any!(GetIfTable2(), |entry: &MIB_IF_ROW2| samples
                        .observe(entry, luid, index)))
                },
            )?;
            if sampled && !samples.observe(&row, luid, index) {
                return Err(io::Error::other(
                    "Wintun observation returned another interface",
                ));
            }
            let routes = table_any!(
                GetIpForwardTable2(AF_INET),
                |row: &MIB_IPFORWARD_ROW2| unsafe { row.InterfaceLuid.Value == luid.Value }
            );
            let address = table_any!(
                GetUnicastIpAddressTable(AF_INET),
                |row: &MIB_UNICASTIPADDRESS_ROW| unsafe { row.InterfaceLuid.Value == luid.Value }
            );
            Ok([adapter, routes, address])
        },
        || {
            let mut index = 0;
            // SAFETY: both pointers are valid for this synchronous lookup.
            unsafe { ConvertInterfaceLuidToIndex(&luid, &mut index) }
        },
        || {
            [AF_INET, AF_INET6].map(|family| {
                let mut row = MIB_IPINTERFACE_ROW {
                    Family: family,
                    InterfaceLuid: luid,
                    InterfaceIndex: index.unwrap_or_default(),
                    ..Default::default()
                };
                // SAFETY: the original LUID and its checked index select
                // one row. Only the return code leaves this stack frame.
                unsafe { GetIpInterfaceEntry(&mut row) }
            })
        },
        std::thread::sleep,
    );
    if result.is_ok() && started.elapsed() > REMOVAL_TIMEOUT && may_wait() {
        use std::io::Write;
        let _ = writeln!(
            io::stderr(),
            "Wintun removal confirmed after {} ms",
            started.elapsed().as_millis()
        );
    }
    result
}

fn finish_row_removal(
    routes: io::Result<()>,
    remove_address: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    // Address cleanup must still run if a route could not be removed.
    match (routes, remove_address()) {
        (Err(route), Err(address)) => Err(io::Error::other(format!(
            "Wintun route removal: {route}. Address removal: {address}"
        ))),
        (routes, address) => routes.and(address),
    }
}

#[cfg(not(test))]
pub(super) struct Interface {
    luid: NET_LUID_LH,
    pub(super) index: u32,
    address: Option<MIB_UNICASTIPADDRESS_ROW>,
    routes: Vec<MIB_IPFORWARD_ROW2>,
}

#[cfg(not(test))]
impl Interface {
    pub(super) fn new(luid: NET_LUID_LH) -> io::Result<Self> {
        let mut index = 0;
        status("ConvertInterfaceLuidToIndex", unsafe {
            ConvertInterfaceLuidToIndex(&luid, &mut index)
        })?;
        let interface = Self {
            luid,
            index,
            address: None,
            routes: Vec::new(),
        };
        interface.check_identity()?;
        Ok(interface)
    }

    fn check_identity(&self) -> io::Result<()> {
        let mut observed = NET_LUID_LH::default();
        status("ConvertInterfaceIndexToLuid", unsafe {
            ConvertInterfaceIndexToLuid(self.index, &mut observed)
        })?;
        if self.index == 0 || unsafe { self.luid.Value == 0 || self.luid.Value != observed.Value } {
            return Err(io::Error::other("Wintun interface identity changed"));
        }
        Ok(())
    }

    pub(super) fn configure(&mut self) -> io::Result<()> {
        let mut config = MIB_IPINTERFACE_ROW {
            Family: AF_INET,
            InterfaceLuid: self.luid,
            InterfaceIndex: self.index,
            ..Default::default()
        };
        status("GetIpInterfaceEntry", unsafe {
            GetIpInterfaceEntry(&mut config)
        })?;
        if config.InterfaceIndex != self.index
            || unsafe { config.InterfaceLuid.Value != self.luid.Value }
        {
            return Err(io::Error::other("Unexpected IPv4 interface"));
        }
        // SetIpInterfaceEntry requires SitePrefixLength=0 for IPv4.
        config.SitePrefixLength = 0;
        config.NlMtu = super::MTU as u32;
        status("SetIpInterfaceEntry", unsafe {
            SetIpInterfaceEntry(&mut config)
        })?;
        status("Read back Wintun MTU", unsafe {
            GetIpInterfaceEntry(&mut config)
        })?;
        if config.NlMtu != super::MTU as u32 {
            return Err(io::Error::other("Wintun MTU not applied"));
        }
        check_address()?;
        let mut row = MIB_UNICASTIPADDRESS_ROW::default();
        unsafe { InitializeUnicastIpAddressEntry(&mut row) };
        row.InterfaceLuid = self.luid;
        row.InterfaceIndex = self.index;
        row.Address = ipv4(ADDRESS);
        row.OnLinkPrefixLength = 32;
        row.SkipAsSource = false;
        row.DadState = IpDadStatePreferred;
        status("CreateUnicastIpAddressEntry", unsafe {
            CreateUnicastIpAddressEntry(&row)
        })?;
        self.address = Some(row);
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let mut observed = row;
            status("GetUnicastIpAddressEntry", unsafe {
                GetUnicastIpAddressEntry(&mut observed)
            })?;
            if !self.matches_address(observed) {
                return Err(io::Error::other("Wintun address changed"));
            }
            if observed.DadState == IpDadStatePreferred {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Wintun address not ready",
                ));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn matches_address(&self, row: MIB_UNICASTIPADDRESS_ROW) -> bool {
        row.InterfaceIndex == self.index
            && unsafe { row.InterfaceLuid.Value == self.luid.Value }
            && matches_ipv4(row.Address, ADDRESS)
            && row.OnLinkPrefixLength == 32
            && !row.SkipAsSource
    }

    pub(super) fn add_route(&mut self, network: Ipv4Addr, length: u8) -> io::Result<()> {
        if !valid_prefix(network, length) || self.routes.len() >= 256 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid or excessive Wintun prefixes",
            ));
        }
        self.check_identity()?;
        if table_any!(GetIpForwardTable2(AF_INET), |row: &MIB_IPFORWARD_ROW2| row
            .DestinationPrefix
            .PrefixLength
            == length
            && matches_ipv4(row.DestinationPrefix.Prefix, network))
        {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "capture prefix already routed",
            ));
        }
        let mut row = MIB_IPFORWARD_ROW2::default();
        unsafe { InitializeIpForwardEntry(&mut row) };
        row.InterfaceLuid = self.luid;
        row.InterfaceIndex = self.index;
        row.DestinationPrefix.Prefix = ipv4(network);
        row.DestinationPrefix.PrefixLength = length;
        row.SitePrefixLength = length;
        row.NextHop = ipv4(Ipv4Addr::UNSPECIFIED);
        row.Protocol = MIB_IPPROTO_NETMGMT;
        row.Metric = 5;
        row.Loopback = false;
        row.AutoconfigureAddress = false;
        row.Publish = false;
        row.Immortal = false;
        status("CreateIpForwardEntry2", unsafe {
            CreateIpForwardEntry2(&row)
        })?;
        self.routes.push(row);
        let mut observed = row;
        status("GetIpForwardEntry2", unsafe {
            GetIpForwardEntry2(&mut observed)
        })?;
        match_route(row, observed)
    }

    pub(super) fn remove(&mut self) -> io::Result<()> {
        self.check_identity()?;
        let mut result = Ok(());
        for row in self.routes.drain(..).rev() {
            if let Err(e) = remove_route(row) {
                result = result.and(Err(e));
            }
        }
        finish_row_removal(result, || self.remove_address())
    }

    fn remove_address(&mut self) -> io::Result<()> {
        if let Some(row) = self.address.take() {
            let mut observed = row;
            let code = unsafe { GetUnicastIpAddressEntry(&mut observed) };
            if !absent(code) {
                status("GetUnicastIpAddressEntry at close", code)?;
                if !self.matches_address(observed) {
                    return Err(io::Error::other(
                        "refusing to remove changed Wintun address",
                    ));
                }
                let code = unsafe { DeleteUnicastIpAddressEntry(&row) };
                if !absent(code) {
                    status("DeleteUnicastIpAddressEntry", code)?;
                }
            }
        }
        Ok(())
    }
}

fn valid_prefix(network: Ipv4Addr, length: u8) -> bool {
    use std::sync::OnceLock;
    // Both endpoints can be public while the range encloses a LAN.
    // Require containment in a single non-reserved block of the plan.
    static PUBLIC: OnceLock<Vec<crate::routes::Net>> = OnceLock::new();
    (1..=32).contains(&length)
        && network.to_bits().trailing_zeros() >= u32::from(32 - length)
        && PUBLIC
            .get_or_init(|| crate::routes::plan(&[]))
            .iter()
            .any(|block| block.1 <= length && block.contains(network))
}

fn match_route(row: MIB_IPFORWARD_ROW2, observed: MIB_IPFORWARD_ROW2) -> io::Result<()> {
    // SAFETY: all rows in the owner ledger have an IPv4 destination.
    let network = Ipv4Addr::from(
        unsafe { row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr }.to_ne_bytes(),
    );
    if observed.InterfaceIndex != row.InterfaceIndex
        || unsafe { observed.InterfaceLuid.Value != row.InterfaceLuid.Value }
        || !matches_ipv4(observed.DestinationPrefix.Prefix, network)
        || observed.DestinationPrefix.PrefixLength != row.DestinationPrefix.PrefixLength
        || !matches_ipv4(observed.NextHop, Ipv4Addr::UNSPECIFIED)
        || observed.Metric != row.Metric
        || observed.Protocol != row.Protocol
    {
        return Err(io::Error::other("Wintun route identity changed"));
    }
    Ok(())
}

#[cfg(not(test))]
fn remove_route(row: MIB_IPFORWARD_ROW2) -> io::Result<()> {
    let mut observed = row;
    let code = unsafe { GetIpForwardEntry2(&mut observed) };
    if absent(code) {
        return Ok(());
    }
    status("GetIpForwardEntry2 at close", code)?;
    match_route(row, observed)?;
    let code = unsafe { DeleteIpForwardEntry2(&row) };
    if !absent(code) {
        status("DeleteIpForwardEntry2", code)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removal_session_detects_only_exact_preview_aliases_even_when_down() {
        let listed = |name: &str| {
            let mut row = MIB_IF_ROW2 {
                OperStatus: IfOperStatusDown,
                MediaConnectState: MediaConnectStateUnknown,
                ..Default::default()
            };
            for (slot, unit) in row.Alias.iter_mut().zip(name.encode_utf16()) {
                *slot = unit;
            }
            preview_link(&row)
        };
        assert!(listed("Slipstream-0123456789abcdef"));
        assert!(listed("Slipstream-0000000000000000\0padding"));
        for other in [
            "",
            "Slipstream-",
            "slipstream-0123456789abcdef",
            "Slipstream-0123456789abcde",
            "Slipstream-0123456789abcdef0",
            "Slipstream-0123456789abcdef 2",
            "Slipstream-0123456789abcdeF",
            "Slipstream-0123456789abcdeg",
            "Slipstream-0123456789abcdeš",
            "Slipstream-0123456789abc\0ef",
        ] {
            assert!(!listed(other), "{other:?}");
        }
    }

    #[test]
    fn removal_attempts_address_cleanup_and_preserves_route_and_address_errors() {
        for route_failed in [false, true] {
            for address_failed in [false, true] {
                let mut attempted = false;
                let routes = if route_failed {
                    Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "route failure",
                    ))
                } else {
                    Ok(())
                };
                let result = finish_row_removal(routes, || {
                    attempted = true;
                    if address_failed {
                        Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "address failure",
                        ))
                    } else {
                        Ok(())
                    }
                });
                assert!(attempted);
                match (route_failed, address_failed) {
                    (false, false) => result.unwrap(),
                    (true, false) => {
                        let error = result.unwrap_err();
                        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
                        assert_eq!(error.to_string(), "route failure");
                    }
                    (false, true) => {
                        let error = result.unwrap_err();
                        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
                        assert_eq!(error.to_string(), "address failure");
                    }
                    (true, true) => {
                        let message = result.unwrap_err().to_string();
                        assert!(message.contains("route failure"));
                        assert!(message.contains("address failure"));
                    }
                }
            }
        }
    }

    #[test]
    fn removal_requires_all_three_tables_clear_even_when_luid_lookup_fails() {
        let unexpected = || -> u32 { panic!("unexpected lookup before timeout or after removal") };
        for expired in [false, true] {
            assert!(removal_complete([false; 3], expired, unexpected).unwrap());
        }
        for mask in 1..8 {
            let present = [mask & 1 != 0, mask & 2 != 0, mask & 4 != 0];
            assert!(!removal_complete(present, false, unexpected).unwrap());
            for code in [0, windows_sys::Win32::Foundation::ERROR_NOT_FOUND] {
                let error = removal_complete(present, true, || code).unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::TimedOut);
                assert_eq!(
                    error.to_string(),
                    format!(
                        "Wintun removal unconfirmed (adapter_present={} routes_present={} \
                         address_present={} ConvertInterfaceLuidToIndex={code})",
                        present[0], present[1], present[2]
                    )
                );
            }
        }
    }

    #[test]
    fn removal_timeout_reports_only_aggregate_samples_for_the_owned_luid() {
        use std::cell::Cell;

        for (index, moved, changed, expected) in [
            (Some(4321), false, true, "true"),
            (Some(4321), true, false, "false"),
            (None, false, false, "unknown"),
        ] {
            let luid = NET_LUID_LH { Value: 987654 };
            let left = Cell::new(Duration::from_millis(200));
            let error = poll_removal(
                |_| left.get(),
                || false,
                |samples, targeted| {
                    assert!(!targeted);
                    let first = left.get().as_millis() == 200;
                    // A transient index mismatch or change in bytes must survive the last read.
                    let middle = left.get().as_millis() == 100;
                    let row = MIB_IF_ROW2 {
                        InterfaceLuid: luid,
                        InterfaceIndex: if moved && middle { 7654 } else { 4321 },
                        OperStatus: if first { 1 } else { 7 },
                        MediaConnectState: if first { 1 } else { 2 },
                        InOctets: 123456,
                        OutOctets: if changed && middle { 456789 } else { 456788 },
                        ..Default::default()
                    };
                    assert!(!samples.observe(&row, NET_LUID_LH { Value: 999999 }, index));
                    Ok([samples.observe(&row, luid, index), false, false])
                },
                || 0,
                || panic!("no IP lookup for ordinary cleanup"),
                |pause| left.set(left.get() - pause),
            )
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert_eq!(error.to_string(), format!(
                "Wintun removal unconfirmed (adapter_present=true routes_present=false \
                 address_present=false ConvertInterfaceLuidToIndex=0) adapter_samples=3 \
                 index_match={expected} oper_status=1->7 media_connect_state=1->2 bytes_changed={changed}"
            ));
        }
    }

    #[test]
    fn removal_waits_for_adapter_row_through_the_five_second_deadline() {
        use std::cell::Cell;

        // Routes and address are already gone. Only the IP Helper adapter
        // row remains, even if the device deletion event arrived earlier.
        for clears_at_ms in [5000, 5001] {
            let elapsed = Cell::new(Duration::ZERO);
            let lookups = Cell::new(0);
            let mut reads = 0;
            let result = poll_removal(
                |limit| limit.saturating_sub(elapsed.get()),
                || false,
                |_, targeted| {
                    assert!(!targeted);
                    reads += 1;
                    assert!(reads <= 51);
                    Ok([
                        elapsed.get() < Duration::from_millis(clears_at_ms),
                        false,
                        false,
                    ])
                },
                || {
                    assert_eq!(elapsed.get(), REMOVAL_TIMEOUT);
                    lookups.set(lookups.get() + 1);
                    0
                },
                || panic!("no IP lookup for ordinary cleanup"),
                |pause| {
                    assert_eq!(pause, Duration::from_millis(100));
                    elapsed.set(elapsed.get() + pause);
                },
            );
            assert_eq!(elapsed.get(), Duration::from_secs(5));
            assert_eq!(reads, 51);
            if clears_at_ms == 5000 {
                result.unwrap();
                assert_eq!(lookups.get(), 0);
            } else {
                let error = result.unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::TimedOut);
                assert!(error.to_string().contains("ConvertInterfaceLuidToIndex=0"));
                assert_eq!(lookups.get(), 1);
            }
        }
    }

    #[test]
    fn removal_targeted_lookup_never_proves_absence() {
        for present in [true, false] {
            assert_eq!(
                link_present(false, || panic!("ordinary lookup"), || Ok(present)).unwrap(),
                present
            );
            assert_eq!(
                link_present(true, || Ok(false), || Ok(present)).unwrap(),
                present
            );
        }
        assert!(link_present(true, || Ok(true), || panic!("still present")).unwrap());
        assert!(link_present(
            true,
            || Err(io::ErrorKind::Other.into()),
            || panic!("unexpected failure")
        )
        .is_err());
        assert!(link_present(true, || Ok(false), || Err(io::ErrorKind::Other.into())).is_err());
    }

    #[test]
    fn removal_observes_only_a_stable_down_link_after_session_shutdown() {
        use std::cell::Cell;

        // (exception, sample time, link disappears at, last read, success)
        for (change, at, clears, last, ok) in [
            ("stable", 0, 11_400, 11_400, true),
            ("stable", 0, 15_000, 15_000, true),
            ("stable", 0, 50_200, 50_200, true),
            ("stable", 0, 82_616, 82_800, true),
            ("stable", 0, 90_000, 90_000, true),
            ("stable", 0, 131_550, 131_600, true),
            ("stable", 0, 150_000, 150_000, true),
            ("stable", 0, 150_001, 150_000, false),
            ("up", 132_000, 133_000, 132_000, false),
            ("media", 133_000, 134_000, 133_000, false),
            ("route", 141_000, 142_000, 141_000, false),
            ("cancel", 25_000, 26_000, 25_000, false),
            ("traffic", 35_000, 37_000, 35_000, false),
            ("index", 36_000, 37_000, 36_000, false),
            ("address", 50_000, 52_000, 50_000, false),
            ("route", 52_000, 55_000, 52_000, false),
            ("read error", 55_000, 56_000, 55_000, false),
            ("ordinary", 0, 5100, 5000, false),
            ("unknown index", 0, 5100, 5000, false),
            ("index", 2200, 5100, 5000, false),
            ("traffic", 2300, 5100, 5000, false),
            ("up", 2400, 5100, 5000, false),
            ("media", 2500, 5100, 5000, false),
            ("route", 2600, 5100, 5000, false),
            ("address", 5000, 5100, 5000, false),
            ("cancel", 5200, 5300, 5200, false),
            ("traffic", 5300, 5400, 5300, false),
            ("index", 5400, 5500, 5400, false),
            ("address", 5500, 5600, 5500, false),
            ("route", 5600, 5700, 5600, false),
            ("read error", 5700, 5800, 5700, false),
        ] {
            let now = Cell::new(0u64);
            let luid = NET_LUID_LH { Value: 987654 };
            let index = (change != "unknown index").then_some(4321);
            let mut ip_samples = Vec::new();
            let result = poll_removal(
                |limit| limit.saturating_sub(Duration::from_millis(now.get())),
                || change != "ordinary" && (change != "cancel" || now.get() < at),
                |samples, targeted| {
                    assert_eq!(targeted, now.get() > 5_000 && now.get() < 150_000);
                    if now.get() >= clears {
                        return Ok([false; 3]);
                    }
                    let event = if now.get() == at { change } else { "" };
                    if event == "read error" {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    let mut row = MIB_IF_ROW2 {
                        InterfaceLuid: luid,
                        InterfaceIndex: if event == "index" { 7654 } else { 4321 },
                        OperStatus: if event == "up" { 1 } else { IfOperStatusDown },
                        MediaConnectState: if event == "media" {
                            1
                        } else {
                            MediaConnectStateUnknown
                        },
                        InOctets: u64::from(event == "traffic"),
                        ..Default::default()
                    };
                    row.InterfaceAndOperStatusFlags._bitfield =
                        if now.get() == 5000 { 0x20 } else { 0x01 };
                    Ok([
                        samples.observe(&row, luid, index),
                        event == "route",
                        event == "address",
                    ])
                },
                || 0,
                || {
                    ip_samples.push(now.get());
                    if now.get() == 5000 {
                        [0, 1168]
                    } else {
                        [1168, 87]
                    }
                },
                |pause| now.set(now.get() + pause.as_millis() as u64),
            );
            assert_eq!(now.get(), last, "{change} at {at}");
            assert_eq!(result.is_ok(), ok, "{change} at {at}");
            let expected_samples: &[u64] = if last <= 5000 {
                &[]
            } else if !ok && last == 150_000 {
                &[5000, 150_000]
            } else {
                &[5000]
            };
            assert_eq!(ip_samples, expected_samples, "{change} at {at}");
            if let Err(err) = result {
                if ip_samples.len() == 2 {
                    assert!(err.to_string().ends_with(
                        "ipif_v4_status=0->1168 ipif_v6_status=1168->87 if_flags=0x20->0x01"
                    ));
                } else {
                    assert!(!err.to_string().contains("ipif_"));
                }
                let expected = if change == "read error" {
                    io::ErrorKind::InvalidData
                } else {
                    io::ErrorKind::TimedOut
                };
                assert_eq!(err.kind(), expected, "{change}");
            }
        }
    }

    #[test]
    fn removal_rechecks_a_snapshot_that_crosses_the_deadline() {
        use std::cell::Cell;

        for still_present in [false, true] {
            let left = Cell::new(Duration::from_millis(1));
            let mut reads = 0;
            let result = poll_removal(
                |_| left.get(),
                || false,
                |_, targeted| {
                    assert!(!targeted);
                    reads += 1;
                    left.set(Duration::ZERO);
                    Ok([reads == 1 || still_present, false, false])
                },
                || {
                    assert!(still_present);
                    0
                },
                || panic!("no IP lookup for ordinary cleanup"),
                |_| panic!("no pause after the deadline"),
            );
            assert_eq!(reads, 2);
            assert_eq!(
                result.err().map(|err| err.kind()),
                still_present.then_some(io::ErrorKind::TimedOut)
            );
        }
    }

    #[test]
    fn only_aligned_non_default_prefixes() {
        let host = Ipv4Addr::new(1, 2, 3, 4);
        assert!(valid_prefix(host, 32));
        assert!(valid_prefix(Ipv4Addr::new(1, 2, 3, 0), 24));
        assert!(!valid_prefix(host, 24));
        assert!(!valid_prefix(host, 33));
        assert!(!valid_prefix(Ipv4Addr::UNSPECIFIED, 0));
        assert!(!valid_prefix(Ipv4Addr::new(8, 0, 0, 0), 5));
        assert!(!valid_prefix(ADDRESS, 32));
        for network in crate::routes::plan(&[]) {
            assert!(valid_prefix(network.0, network.1));
        }
    }
    #[test]
    fn different_luid_or_metric_refuses_route_removal() {
        let row = MIB_IPFORWARD_ROW2 {
            NextHop: ipv4(Ipv4Addr::UNSPECIFIED),
            InterfaceIndex: 12,
            InterfaceLuid: NET_LUID_LH { Value: 65 },
            ..Default::default()
        };
        let mut row = row;
        row.DestinationPrefix.Prefix = ipv4(Ipv4Addr::new(8, 8, 8, 8));
        row.DestinationPrefix.PrefixLength = 32;
        assert!(match_route(row, row).is_ok());
        let mut other = row;
        other.InterfaceLuid.Value = 66;
        assert!(match_route(row, other).is_err());
        other = row;
        other.Metric = 9;
        assert!(match_route(row, other).is_err());
    }
}
