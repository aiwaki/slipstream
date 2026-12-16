//! Outbound sockets must keep the original interface and source. No host
//! routes to a resolver, no changes to gateways, and no Wintun recapture.
use super::routes::{plan, sticker_route, sticker_tcp_idle, Net};
use slipstream_windows_adapter::packet_egress::{
    observe_windows_packet_route as observe,
    observe_windows_packet_route_on_interface as constrained,
    WindowsPacketInterfaceIdentity as Interface,
};
use socket2::{Domain, Socket, Type};
use std::io;
use std::mem::{align_of, offset_of, size_of};
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4, UdpSocket};
use std::os::windows::io::AsRawSocket;
use tokio::net::{TcpSocket, TcpStream};
use windows_sys::Win32::{
    Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS},
    NetworkManagement::IpHelper::{
        FreeMibTable, GetExtendedTcpTable, GetIpForwardTable2, MIB_IPFORWARD_TABLE2, MIB_TCPROW_LH,
        MIB_TCPTABLE, MIB_TCP_STATE_CLOSED, MIB_TCP_STATE_TIME_WAIT, TCP_TABLE_BASIC_CONNECTIONS,
    },
    Networking::WinSock::{
        getsockopt, setsockopt, WSAGetLastError, AF_INET, IPPROTO_IP, IP_UNICAST_IF, SOCKET,
    },
};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Row(Net, u32, u64, u32, u32);

struct Table(*mut MIB_IPFORWARD_TABLE2);
impl Drop for Table {
    fn drop(&mut self) {
        // SAFETY: this is the non-null table returned by GetIpForwardTable2.
        unsafe { FreeMibTable(self.0.cast()) };
    }
}
fn rows() -> io::Result<Vec<Row>> {
    let mut raw = std::ptr::null_mut();
    let code = unsafe { GetIpForwardTable2(AF_INET, &mut raw) };
    if code != 0 {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    if raw.is_null() {
        return Err(io::Error::other("no IPv4 route table"));
    }
    let table = Table(raw);
    // SAFETY: the OS allocates a flexible array after the header.
    let count = unsafe { (*table.0).NumEntries } as usize;
    if count > 32768 {
        return Err(io::Error::other("IPv4 route table too large"));
    }
    let entries = unsafe {
        std::slice::from_raw_parts(
            std::ptr::addr_of!((*table.0).Table)
                .cast::<windows_sys::Win32::NetworkManagement::IpHelper::MIB_IPFORWARD_ROW2>(),
            count,
        )
    };
    let mut out = Vec::with_capacity(count);
    for row in entries {
        let p = &row.DestinationPrefix;
        // SAFETY: AF_INET was requested and both stored families are checked.
        if unsafe { p.Prefix.si_family != AF_INET || row.NextHop.si_family != AF_INET }
            || p.PrefixLength > 32
        {
            return Err(io::Error::other("invalid IPv4 route row"));
        }
        let (prefix, luid, hop) = unsafe {
            (
                p.Prefix.Ipv4.sin_addr.S_un.S_addr,
                row.InterfaceLuid.Value,
                row.NextHop.Ipv4.sin_addr.S_un.S_addr,
            )
        };
        out.push(Row(
            Net(Ipv4Addr::from(prefix.to_ne_bytes()), p.PrefixLength),
            row.InterfaceIndex,
            luid,
            hop,
            row.Metric,
        ));
    }
    out.sort_unstable();
    Ok(out)
}

#[derive(Clone)]
pub(super) struct Baseline {
    originals: Vec<Row>,
    pub prefixes: Vec<Net>,
    sample: Ipv4Addr,
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    desktop_peers: Vec<Ipv4Addr>,
    pub uplink: Uplink,
}
#[derive(Clone, Copy)]
pub(super) struct Uplink {
    source: Ipv4Addr,
    iface: Interface,
}

// Use only the basic IPv4 connection table. No PID, module, or traffic data.
fn require_idle_peers(ips: &[Ipv4Addr]) -> io::Result<()> {
    const WORD: usize = size_of::<u32>();
    const _: () = {
        assert!(align_of::<MIB_TCPTABLE>() == align_of::<u32>());
        assert!(offset_of!(MIB_TCPTABLE, table) == WORD);
        assert!(size_of::<MIB_TCPROW_LH>() == 5 * WORD);
        assert!(offset_of!(MIB_TCPROW_LH, Anonymous) == 0);
        assert!(offset_of!(MIB_TCPROW_LH, dwRemoteAddr) == 3 * WORD);
        assert!(MIB_TCP_STATE_CLOSED == 1 && MIB_TCP_STATE_TIME_WAIT == 11);
    };
    let mut bytes = 16 * 1024u32;
    'read: for _ in 0..3 {
        if bytes > 4 * 1024 * 1024 {
            break;
        }
        let mut table = vec![0u32; (bytes as usize).div_ceil(WORD)];
        let mut size = bytes;
        // SAFETY: the aligned writable buffer holds at least size bytes.
        // The helper may request a larger buffer as connections change.
        let result = unsafe {
            GetExtendedTcpTable(
                table.as_mut_ptr().cast(),
                &mut size,
                0,
                AF_INET.into(),
                TCP_TABLE_BASIC_CONNECTIONS,
                0,
            )
        };
        match result {
            ERROR_INSUFFICIENT_BUFFER if size > bytes => bytes = size,
            ERROR_SUCCESS if size <= bytes && size as usize % WORD == 0 => {
                // Use the same TCP snapshot for every selected destination.
                for &ip in ips {
                    match sticker_tcp_idle(ip, &table[..size as usize / WORD]) {
                        Some(true) => {}
                        Some(false) => {
                            return Err(io::Error::new(
                                io::ErrorKind::AddrInUse,
                                "Sticker destination has active connections",
                            ))
                        }
                        None => break 'read,
                    }
                }
                return Ok(());
            }
            _ => break,
        }
    }
    Err(io::Error::other(
        "Cannot confirm an idle sticker destination",
    ))
}

impl Baseline {
    pub fn read() -> io::Result<Self> {
        let originals = rows()?;
        let defaults: Vec<_> = originals.iter().filter(|r| r.0 .1 == 0).collect();
        if defaults.len() != 1 || originals.iter().any(|r| r.0 .1 == 1) {
            return Err(io::Error::other(
                "need one unambiguous IPv4 gateway without split defaults",
            ));
        }
        let existing: Vec<_> = originals.iter().map(|r| r.0).collect();
        let prefixes = plan(&existing);
        if prefixes.is_empty() || prefixes.len() > 256 {
            return Err(io::Error::other("unexpected IPv4 route plan"));
        }
        // This is a local route-table lookup, not a request to an Internet server.
        let sample = prefixes
            .iter()
            .map(|n| Ipv4Addr::from(u32::from(n.0) | 1))
            .find(|&ip| !existing.iter().any(|e| e.1 > 0 && e.contains(ip)))
            .ok_or_else(|| io::Error::other("no unobstructed route"))?;
        let selected = observe(sample.into()).map_err(io::Error::other)?;
        let iface = selected.egress_interface();
        let IpAddr::V4(source) = selected.source_address() else {
            return Err(io::Error::other("IPv4 uplink required"));
        };
        if iface.index != defaults[0].1
            || iface.luid != defaults[0].2
            || selected.route_is_loopback()
            || selected.route_prefix() != "0.0.0.0/0"
            || source == super::ADDRESS
        {
            return Err(io::Error::other("unexpected IPv4 uplink"));
        }
        let uplink = Uplink { source, iface };
        // Check that binding is supported before creating any device.
        drop(uplink.bound(sample, Type::DGRAM)?);
        drop(uplink.bound(sample, Type::STREAM)?);
        Ok(Self {
            originals,
            prefixes,
            sample,
            #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
            desktop_peers: Vec::new(),
            uplink,
        })
    }
    pub(super) fn for_sticker(&self, dest: SocketAddrV4) -> io::Result<Self> {
        let route = sticker_route(dest, &self.prefixes, self.originals.iter().map(|r| r.0))
            .ok_or_else(|| io::Error::other("Sticker destination is outside the default route"))?;
        self.unchanged(None)?;
        let narrowed = Self {
            originals: self.originals.clone(),
            prefixes: vec![route],
            sample: route.0,
            #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
            desktop_peers: Vec::new(),
            uplink: self.uplink,
        };
        narrowed.check_sticker_idle()?;
        Ok(narrowed)
    }

    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    pub(super) fn for_stickers(&self, peers: &[SocketAddrV4]) -> io::Result<Self> {
        self.for_desktop_peers(peers, 16)
    }

    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    pub(super) fn for_discord(
        &self,
        media: &[crate::media_engine::Endpoint],
        origins: &crate::media_engine::DiscordOrigins,
    ) -> io::Result<Self> {
        // Four fixed, independently checked DNS sets. No arbitrary address input.
        self.for_desktop_peers(&origins.routes(media)?, 32)
    }

    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    fn for_desktop_peers(&self, peers: &[SocketAddrV4], max: usize) -> io::Result<Self> {
        if !(1..=max).contains(&peers.len()) {
            return Err(io::Error::other("Invalid desktop sticker peer count"));
        }
        let mut prefixes = Vec::with_capacity(peers.len());
        for &peer in peers {
            let route = sticker_route(peer, &self.prefixes, self.originals.iter().map(|r| r.0))
                .ok_or_else(|| {
                    io::Error::other("Sticker destination is outside the default route")
                })?;
            if prefixes.contains(&route) {
                return Err(io::Error::other("Duplicate desktop sticker peer"));
            }
            prefixes.push(route);
        }
        self.unchanged(None)?;
        let narrowed = Self {
            originals: self.originals.clone(),
            sample: prefixes[0].0,
            desktop_peers: prefixes.iter().map(|n| n.0).collect(),
            prefixes,
            uplink: self.uplink,
        };
        narrowed.check_stickers_idle()?;
        Ok(narrowed)
    }

    // Keep an independent list of exact addresses for the desktop trial.
    // The ordinary prefix plan still requires just one representative lookup.
    fn samples(&self) -> &[Ipv4Addr] {
        #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
        if !self.desktop_peers.is_empty() {
            return &self.desktop_peers;
        }
        std::slice::from_ref(&self.sample)
    }

    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    fn check_sticker_scope(&self) -> io::Result<()> {
        if !self
            .prefixes
            .iter()
            .copied()
            .eq(self.samples().iter().map(|&ip| Net(ip, 32)))
        {
            return Err(io::Error::other("Expected exact sticker routes"));
        }
        Ok(())
    }

    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    pub(super) fn check_stickers_idle(&self) -> io::Result<()> {
        self.check_remaining_idle(0)
    }

    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    pub(super) fn check_remaining_idle(&self, installed: usize) -> io::Result<()> {
        self.check_sticker_scope()?;
        let remaining = self
            .samples()
            .get(installed..)
            .filter(|s| !s.is_empty())
            .ok_or(io::ErrorKind::InvalidInput)?;
        for &ip in remaining {
            self.check_default(ip)?;
        }
        require_idle_peers(remaining)
    }

    // Repeat after before_routes and immediately before adding the /32.
    // Unlike the constrained lookup, this checks the OS-selected source.
    pub(super) fn check_sticker_idle(&self) -> io::Result<()> {
        if self.samples().len() != 1 || self.prefixes.as_slice() != [Net(self.sample, 32)] {
            return Err(io::Error::other("Expected a single sticker route"));
        }
        self.check_default(self.sample)?;
        require_idle_peers(std::slice::from_ref(&self.sample))
    }

    fn check_default(&self, ip: Ipv4Addr) -> io::Result<()> {
        let selected = observe(ip.into()).map_err(io::Error::other)?;
        if selected.egress_interface() != self.uplink.iface
            || selected.source_address() != IpAddr::V4(self.uplink.source)
            || selected.route_is_loopback()
            || selected.route_prefix() != "0.0.0.0/0"
        {
            return Err(io::Error::other("Sticker destination changed uplink"));
        }
        Ok(())
    }

    fn validate_uplink(&self, active: Option<u32>) -> io::Result<()> {
        #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
        if !self.desktop_peers.is_empty() {
            self.check_sticker_scope()?;
        }
        for &ip in self.samples() {
            if let Some(tun) = active {
                let selected = observe(ip.into()).map_err(io::Error::other)?;
                if selected.egress_interface().index != tun
                    || selected.source_address() != IpAddr::V4(super::ADDRESS)
                {
                    return Err(io::Error::other("capture route not active"));
                }
            }
            #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
            if active.is_none() && !self.desktop_peers.is_empty() {
                self.check_default(ip)?;
            }
            self.uplink.validate(ip)?;
        }
        Ok(())
    }

    pub fn before_routes(&self, tun: u32) -> io::Result<()> {
        let mut current = rows()?;
        current.retain(|r| r.1 != tun);
        if tun == self.uplink.iface.index || tun == 0 || current != self.originals {
            return Err(io::Error::other("routes changed during startup"));
        }
        self.validate_uplink(None)
    }
    pub fn unchanged(&self, active: Option<u32>) -> io::Result<()> {
        let mut current = rows()?;
        if let Some(tun) = active {
            if tun == self.uplink.iface.index || tun == 0 {
                return Err(io::Error::other("uplink conflicts with capture"));
            }
            if !self
                .prefixes
                .iter()
                .all(|n| current.iter().any(|r| r.1 == tun && r.0 == *n))
            {
                return Err(io::Error::other("capture route not active"));
            }
            current.retain(|r| r.1 != tun);
        }
        if current != self.originals {
            return Err(io::Error::other("external routes changed, ending session"));
        }
        self.validate_uplink(active)
    }
}
impl Uplink {
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    pub(super) fn source(&self) -> Ipv4Addr {
        self.source
    }

    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    pub(super) fn index(&self) -> u32 {
        self.iface.index
    }

    #[cfg(all(
        any(feature = "packet-check", feature = "media-engine"),
        target_arch = "x86_64",
        not(test)
    ))]
    pub(super) fn reserve_check(&self, dest: SocketAddrV4) -> io::Result<(Socket, Ipv4Addr)> {
        let socket = self.socket(*dest.ip(), Type::STREAM)?;
        Self::exclusive(&socket)?;
        Ok((self.bind(socket)?, self.source))
    }

    pub(super) fn exclusive(socket: &impl AsRawSocket) -> io::Result<()> {
        use windows_sys::Win32::Networking::WinSock::{SOL_SOCKET, SO_EXCLUSIVEADDRUSE};
        let yes = 1i32;
        // Request exclusive ownership *before* bind. No address reuse for
        // another socket while the per-connection test is in progress.
        if unsafe {
            setsockopt(
                socket.as_raw_socket() as SOCKET,
                SOL_SOCKET,
                SO_EXCLUSIVEADDRUSE,
                std::ptr::from_ref(&yes).cast(),
                4,
            )
        } != 0
        {
            return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
        }
        Ok(())
    }

    fn validate(&self, ip: Ipv4Addr) -> io::Result<()> {
        let r = constrained(ip.into(), self.iface, self.source.into()).map_err(io::Error::other)?;
        if r.route_is_loopback() || r.route_prefix() != "0.0.0.0/0" {
            return Err(io::Error::other("changed egress route"));
        }
        Ok(())
    }
    fn bound(&self, dest: Ipv4Addr, typ: Type) -> io::Result<Socket> {
        self.bind(self.socket(dest, typ)?)
    }
    fn socket(&self, dest: Ipv4Addr, typ: Type) -> io::Result<Socket> {
        self.validate(dest)?;
        let socket = Socket::new(Domain::IPV4, typ, None)?;
        let raw = socket.as_raw_socket() as SOCKET;
        let network = self.iface.index.to_be();
        let mut readback = 0u32;
        let mut size = 4;
        // SAFETY: buffers hold one DWORD. The setter takes network order,
        // the getter gives the interface index in host order.
        unsafe {
            if setsockopt(
                raw,
                IPPROTO_IP,
                IP_UNICAST_IF,
                (&network as *const u32).cast(),
                4,
            ) != 0
                || getsockopt(
                    raw,
                    IPPROTO_IP,
                    IP_UNICAST_IF,
                    (&mut readback as *mut u32).cast(),
                    &mut size,
                ) != 0
            {
                return Err(io::Error::from_raw_os_error(WSAGetLastError()));
            }
        }
        if size != 4 || readback != self.iface.index {
            return Err(io::Error::other("socket bound to wrong interface"));
        }
        Ok(socket)
    }
    fn bind(&self, socket: Socket) -> io::Result<Socket> {
        socket.bind(&SocketAddrV4::new(self.source, 0).into())?;
        socket.set_nonblocking(true)?;
        Ok(socket)
    }
    pub(super) fn tcp_socket(&self, dest: SocketAddrV4) -> io::Result<TcpSocket> {
        let socket = self.bound(*dest.ip(), Type::STREAM)?;
        Ok(TcpSocket::from_std_stream(socket.into()))
    }
    pub async fn tcp(&self, dest: SocketAddrV4) -> io::Result<TcpStream> {
        self.tcp_socket(dest)?.connect(dest.into()).await
    }
    pub fn udp(&self, dest: SocketAddrV4) -> io::Result<UdpSocket> {
        let socket = self.bound(*dest.ip(), Type::DGRAM)?;
        socket.connect(&dest.into())?;
        Ok(socket.into())
    }
}
