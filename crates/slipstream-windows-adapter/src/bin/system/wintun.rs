//! Single-owner foreground Wintun session. Never opens an existing adapter,
//! removes the shared driver, changes DNS or mutates a physical interface.
#[cfg(any(not(test), all(feature = "media-engine", target_arch = "x86_64")))]
mod api;
#[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
mod detached;
#[cfg(any(
    not(test),
    all(
        any(feature = "packet-check", feature = "media-engine"),
        target_arch = "x86_64"
    )
))]
mod directories;
mod interface;
#[cfg(all(test, feature = "media-engine", target_arch = "x86_64"))]
mod native_restart;
#[cfg_attr(test, allow(dead_code, unused_macros, unused_imports))]
mod tables;

#[cfg(all(
    any(feature = "packet-check", feature = "media-engine"),
    target_arch = "x86_64"
))]
pub(super) use directories::pin_directories;

#[cfg(any(not(test), all(feature = "media-engine", target_arch = "x86_64")))]
use self::{
    api::{Api, Handle},
    interface::Interface,
};
use std::io;
use std::net::Ipv4Addr;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
#[cfg(any(not(test), all(feature = "media-engine", target_arch = "x86_64")))]
use std::path::Path;
use std::ptr;
#[cfg(any(not(test), all(feature = "media-engine", target_arch = "x86_64")))]
use windows_sys::Win32::{
    Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_MORE_ITEMS},
    NetworkManagement::Ndis::NET_LUID_LH,
};

const ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
#[cfg(any(not(test), all(feature = "media-engine", target_arch = "x86_64")))]
use tables::ADAPTER_PREFIX;
const MTU: usize = 1420;
#[cfg(any(not(test), all(feature = "media-engine", target_arch = "x86_64")))]
const RING_CAPACITY: u32 = 4 * 1024 * 1024;
#[cfg(any(not(test), all(feature = "media-engine", target_arch = "x86_64")))]
const INSTANCE: &str = r"Global\SlipstreamSystemPreview";

// x64 emulation on Windows ARM64 is not WOW64. Its process machine
// alone can be UNKNOWN, just like a native x64 process.
fn native_build(process: u16, host: u16, image: u16) -> io::Result<bool> {
    use windows_sys::Win32::System::SystemInformation::{
        IMAGE_FILE_MACHINE_AMD64 as X64, IMAGE_FILE_MACHINE_ARM64 as ARM64,
        IMAGE_FILE_MACHINE_UNKNOWN as UNKNOWN,
    };
    match (process, host, image) {
        (UNKNOWN, X64, X64) | (UNKNOWN, ARM64, ARM64) => Ok(true),
        (UNKNOWN, ARM64, X64) => Ok(false),
        _ => Err(io::Error::other(
            "Use a native build matching the Windows architecture",
        )),
    }
}

fn check_mode(native: bool, mode: &crate::Mode) -> io::Result<()> {
    use crate::Mode;
    if native
        || matches!(
            mode,
            Mode::Check
                | Mode::CheckDiscordMedia
                | Mode::CompareDiscordMedia
                | Mode::OrderedMedia(_)
                | Mode::SaveDiscordMedia(_)
        )
    {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Windows ARM64 cannot use the x64 driver. Use the Slipstream ARM64 build for system mode.",
    ))
}

pub(super) fn check_architecture(mode: &crate::Mode) -> io::Result<bool> {
    #[cfg(target_arch = "x86_64")]
    use windows_sys::Win32::System::SystemInformation::IMAGE_FILE_MACHINE_AMD64 as IMAGE;
    #[cfg(target_arch = "aarch64")]
    use windows_sys::Win32::System::SystemInformation::IMAGE_FILE_MACHINE_ARM64 as IMAGE;
    use windows_sys::Win32::System::SystemInformation::IMAGE_FILE_MACHINE_UNKNOWN;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, IsWow64Process2};
    let mut process = IMAGE_FILE_MACHINE_UNKNOWN;
    let mut host = IMAGE_FILE_MACHINE_UNKNOWN;
    // SAFETY: both distinct output variables outlive the synchronous query.
    if unsafe { IsWow64Process2(GetCurrentProcess(), &mut process, &mut host) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let native = native_build(process, host, IMAGE)?;
    check_mode(native, mode)?;
    Ok(native)
}

#[cfg(any(not(test), all(feature = "media-engine", target_arch = "x86_64")))]
pub(super) fn require_elevation() -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let mut raw = ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: OpenProcessToken returned a live handle. The query fills a
    // single TOKEN_ELEVATION structure and returns its size.
    let token = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut elevation = TOKEN_ELEVATION::default();
    let size = size_of::<TOKEN_ELEVATION>() as u32;
    let mut returned = 0;
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenElevation,
            ptr::from_mut(&mut elevation).cast(),
            size,
            &mut returned,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if returned != size || elevation.TokenIsElevated == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Run the system preview from an elevated administrator console",
        ));
    }
    Ok(())
}

fn acquire(name: &str) -> io::Result<OwnedHandle> {
    use windows_sys::Win32::Foundation::{GetLastError, SetLastError, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::System::Threading::CreateMutexW;
    let name: Vec<_> = name.encode_utf16().chain([0]).collect();
    // Only the creator may proceed. Never wait on or trust a pre-created
    // mutex. Retaining its non-inheritable handle reserves the name until
    // adapter teardown, without thread ownership or ReleaseMutex.
    let (raw, error) = unsafe {
        SetLastError(0);
        let raw = CreateMutexW(ptr::null(), 0, name.as_ptr());
        (raw, GetLastError())
    };
    if raw.is_null() {
        return Err(io::Error::from_raw_os_error(error as i32));
    }
    let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
    if error == ERROR_ALREADY_EXISTS {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "Slipstream system preview is already active or the instance name is occupied",
        ));
    }
    Ok(handle)
}

// The general desktop route never releases a waiting Discord launcher.
#[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
pub(super) fn system_ready() -> io::Result<OwnedHandle> {
    acquire(&format!(
        r"Local\Slipstream-SystemReady-{}",
        std::process::id()
    ))
}

// A short-lived readiness notification only. Neither this object nor its
// name grants permission to use a socket. The foreground monitor still
// verifies the paired launcher, signed Discord image and process lifetime.
#[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
pub(super) fn voice_ready() -> io::Result<OwnedHandle> {
    acquire(&format!(
        r"Local\Slipstream-VoiceReady-{}",
        std::process::id()
    ))
}

// Exact paired client observed. This does not imply a call, audio or video.
#[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
pub(super) fn discord_attached() -> io::Result<OwnedHandle> {
    acquire(&format!(
        r"Local\Slipstream-DiscordAttached-{}",
        std::process::id()
    ))
}

// The private trial's elevated console is not visible from a separate
// SSH session. Publish only sticky, best-effort progress indicators.
// These never authorize traffic or control the owner. No addresses, file
// writes or inbound commands. Name collisions cannot stop the data plane.
#[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
pub(super) struct VoiceProgress<const N: usize>([Option<OwnedHandle>; N]);

#[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
impl VoiceProgress<3> {
    pub(super) fn observe(&mut self, counts: crate::media_engine::voice_start::Counts) {
        self.publish([
            ("CheckedFour", counts.checked >= 4),
            ("PreparedFour", counts.prepared >= 4),
            ("Limited", counts.limited_sockets > 0),
        ]);
    }
}

#[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
impl<const N: usize> VoiceProgress<N> {
    pub(super) fn new() -> Self {
        Self([const { None }; N])
    }

    // A missed indicator must not change the transfer. Report it separately
    // so a diagnostic consumer can distinguish it from a rejected flow.
    pub(super) fn publish(&mut self, flags: [(&'static str, bool); N]) -> bool {
        let mut complete = true;
        for (marker, (label, reached)) in self.0.iter_mut().zip(flags) {
            if reached && marker.is_none() {
                let name = format!(
                    r"Global\Slipstream-VoiceProgress-{}-{label}",
                    std::process::id()
                );
                *marker = acquire(&name).ok();
                complete &= marker.is_some();
            }
        }
        complete
    }
}

// Unlike cumulative progress, the last approved pair can be superseded
// or age out while the helper remains attached. Keep just one state live.
// The reader rejects missing, changing or overlapping observations.
#[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
pub(super) struct RecentVoice {
    label: Option<&'static str>,
    state: VoiceProgress<1>,
    fault: VoiceProgress<1>,
}

#[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
impl RecentVoice {
    pub(super) fn new() -> Self {
        Self {
            label: None,
            state: VoiceProgress::new(),
            fault: VoiceProgress::new(),
        }
    }

    pub(super) fn observe(&mut self, observation: Option<crate::datagrams::VoiceObservation>) {
        use crate::datagrams::VoiceObservation::*;
        let label = match observation {
            None => "UdpIdle",
            Some(Prepared) => "UdpPrepared",
            Some(Waiting) => "UdpWaiting",
            Some(Exchanged) => "UdpExchanged",
            Some(Expired) => "UdpExpired",
            Some(Unknown) => "UdpUnknown",
        };
        self.replace(label, "UdpMarkerError");
    }

    pub(super) fn observe_activity(&mut self, activity: crate::datagrams::activity::Activity) {
        use crate::datagrams::activity::Activity::*;
        let label = match activity {
            Idle => "UdpFlowIdle",
            Quiet => "UdpFlowQuiet",
            Sent => "UdpFlowSent",
            Queued => "UdpFlowQueued",
            Duplex => "UdpFlowDuplex",
            Split => "UdpFlowSplit",
        };
        self.replace(label, "UdpFlowMarkerError");
    }

    fn replace(&mut self, label: &'static str, error: &'static str) {
        if self.label == Some(label) {
            return;
        }
        self.label = Some(label);
        self.state = VoiceProgress::new();
        if !self.state.publish([(label, true)]) {
            // A pre-existing name cannot be trusted in this session.
            self.fault.publish([(error, true)]);
        }
    }
}

#[cfg(any(not(test), all(feature = "media-engine", target_arch = "x86_64")))]
pub(super) struct Tun {
    api: Api,
    adapter: Handle,
    session: Handle,
    luid: NET_LUID_LH,
    interface: Option<Interface>,
    _instance: OwnedHandle,
}

#[cfg(any(not(test), all(feature = "media-engine", target_arch = "x86_64")))]
impl Tun {
    #[cfg(all(
        any(feature = "packet-check", feature = "media-engine"),
        target_arch = "x86_64"
    ))]
    pub(super) fn exclusive_check() -> io::Result<OwnedHandle> {
        check_architecture(&crate::Mode::Start)?;
        require_elevation()?;
        acquire(INSTANCE)
    }

    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    pub(super) fn check_session_link() -> io::Result<()> {
        interface::check_session_link()
    }

    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    pub(super) fn check_session_idle(driver: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        idle_snapshot(Self::check_session_link, interface::check_address, driver)
    }

    // Recheck independently under the instance reservation. A detached
    // row is not proof of removal and never weakens --check-discord-idle.
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    pub(super) fn check_desktop_idle(
        discord: bool,
        driver: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        if !discord {
            return Self::check_session_idle(driver);
        }
        idle_snapshot(
            || {
                let first = detached::snapshot(&[])?;
                if first.len() > 1 {
                    return Err(detached::busy());
                }
                if !first.is_empty() {
                    std::thread::sleep(std::time::Duration::from_millis(200));
                    let second = detached::snapshot(&first)?;
                    if !detached::permits_restart(&first, &second)? {
                        return Err(detached::busy());
                    }
                }
                Ok(())
            },
            interface::check_address,
            driver,
        )
    }

    // Preflight performs signature and hash checks without loading a DLL,
    // creating a device or mutating any row.
    pub(super) fn verify(artifacts: &Path) -> io::Result<()> {
        api::admit(artifacts)?;
        interface::check_address()
    }

    #[cfg_attr(test, allow(dead_code))]
    pub(super) fn open(artifacts: &Path) -> io::Result<Self> {
        check_architecture(&crate::Mode::Start)?;
        require_elevation()?;
        Self::open_reserved(artifacts, acquire(INSTANCE)?)
    }

    pub(super) fn open_reserved(artifacts: &Path, instance: OwnedHandle) -> io::Result<Self> {
        let pinned = api::admit(artifacts)?;
        interface::check_address()?;
        let api = Api::load(pinned)?;
        let nonce =
            getrandom::u64().map_err(|_| io::Error::other("adapter randomness unavailable"))?;
        let name: Vec<_> = format!("{ADAPTER_PREFIX}{nonce:016x}\0")
            .encode_utf16()
            .collect();
        let kind: Vec<_> = "Slipstream\0".encode_utf16().collect();
        // SAFETY: name and tunnel type are NUL-terminated. Wintun chooses
        // a new adapter GUID. A failed create never falls back to open.
        let adapter = unsafe { (api.create)(name.as_ptr(), kind.as_ptr(), ptr::null()) };
        if adapter.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut tun = Self {
            api,
            adapter,
            session: ptr::null_mut(),
            luid: NET_LUID_LH::default(),
            interface: None,
            _instance: instance,
        };
        if let Err(e) = tun.start() {
            if let Err(cleanup) = tun.close() {
                return Err(io::Error::other(format!("{e}. Wintun cleanup: {cleanup}")));
            }
            return Err(e);
        }
        Ok(tun)
    }

    fn start(&mut self) -> io::Result<()> {
        // SAFETY: the unique adapter is open and remains owned by this Tun.
        unsafe { (self.api.luid)(self.adapter, &mut self.luid) };
        if unsafe { self.luid.Value } == 0 {
            return Err(io::Error::other("missing Wintun interface identity"));
        }
        self.session = unsafe { (self.api.start)(self.adapter, RING_CAPACITY) };
        if self.session.is_null() {
            return Err(io::Error::last_os_error());
        }
        self.interface
            .insert(Interface::new(self.luid)?)
            .configure()
    }

    pub(super) fn index(&self) -> u32 {
        self.interface.as_ref().expect("active Wintun").index
    }

    #[cfg_attr(test, allow(dead_code))]
    pub(super) fn add_route(&mut self, network: Ipv4Addr, length: u8) -> io::Result<()> {
        self.interface
            .as_mut()
            .expect("active Wintun")
            .add_route(network, length)
    }

    #[cfg_attr(test, allow(dead_code))]
    pub(super) fn recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        let mut size = 0;
        // SAFETY: session has a single reader. Copy the accepted portion
        // before releasing the ring slot on both accepted and discarded data.
        let data = unsafe { (self.api.receive)(self.session, &mut size) };
        if data.is_null() {
            let error = io::Error::last_os_error();
            return if error.raw_os_error() == Some(ERROR_NO_MORE_ITEMS as i32) {
                Ok(None)
            } else {
                Err(error)
            };
        }
        let packet = if (20..=MTU).contains(&(size as usize)) {
            let bytes = unsafe { std::slice::from_raw_parts(data, size as usize) };
            for_adapter(bytes, 12).then(|| bytes.to_vec())
        } else {
            None
        };
        unsafe { (self.api.release)(self.session, data) };
        Ok(packet)
    }

    #[cfg_attr(test, allow(dead_code))]
    pub(super) fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        if !for_adapter(packet, 16) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected IPv4 packet for Wintun",
            ));
        }
        let data = unsafe { (self.api.allocate)(self.session, packet.len() as u32) };
        if data.is_null() {
            let error = io::Error::last_os_error();
            return if error.raw_os_error() == Some(ERROR_BUFFER_OVERFLOW as i32) {
                Err(io::ErrorKind::WouldBlock.into())
            } else {
                Err(error)
            };
        }
        // SAFETY: exactly packet.len() bytes were allocated in the ring.
        // No fallible operation may intervene before the matching send.
        unsafe {
            ptr::copy_nonoverlapping(packet.as_ptr(), data, packet.len());
            (self.api.send)(self.session, data);
        }
        Ok(())
    }

    fn close(self) -> io::Result<()> {
        self.close_with_observation(|| false)
    }

    pub(super) fn close_with_observation(mut self, may_wait: impl Fn() -> bool) -> io::Result<()> {
        self.shutdown(may_wait)
    }

    fn shutdown(&mut self, may_wait: impl Fn() -> bool) -> io::Result<()> {
        if self.adapter.is_null() {
            return Ok(());
        }
        // Even when a row was modified externally or an IP Helper call
        // fails, always end our session and release our creation handle.
        let index = self.interface.as_ref().map(|iface| iface.index);
        let rows = self
            .interface
            .take()
            .map_or(Ok(()), |mut iface| iface.remove());
        if !self.session.is_null() {
            unsafe { (self.api.end)(self.session) };
            self.session = ptr::null_mut();
        }
        let removal = close_and_verify(
            unsafe { self.luid.Value },
            || {
                unsafe { (self.api.close)(self.adapter) };
                self.adapter = ptr::null_mut();
            },
            || interface::wait_for_removal(self.luid, index, || rows.is_ok() && may_wait()),
        );
        match (rows, removal) {
            (Err(routes), Err(removal)) => Err(io::Error::other(format!(
                "{routes}. Adapter removal: {removal}"
            ))),
            (rows, removal) => rows.and(removal),
        }
    }
}

// A lingering link does not tell us whether the address or driver is still
// present. Run all three read-only checks under the caller's reservation.
#[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
fn idle_snapshot(
    link: impl FnOnce() -> io::Result<()>,
    address: impl FnOnce() -> io::Result<()>,
    driver: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let checks = [
        ("Preview link", link()),
        ("Trial IPv4 address", address()),
        ("WinDivert", driver()),
    ];
    let Some(first) = checks.iter().find_map(|(_, check)| check.as_ref().err()) else {
        return Ok(());
    };
    let details = checks.each_ref().map(|(label, check)| match check {
        Ok(()) => format!("{label} clear"),
        Err(error) => format!("{label}: {error}"),
    });
    Err(io::Error::new(
        first.kind(),
        format!("Snapshot: {}", details.join(". ")),
    ))
}

fn close_and_verify(
    luid: u64,
    close: impl FnOnce(),
    verify: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    // Creation can succeed before start obtains a usable identity.
    // Release the handle even when no table lookup can prove removal.
    close();
    if luid == 0 {
        return Err(io::Error::other(
            "Wintun removal unconfirmed: missing interface identity",
        ));
    }
    verify()
}

#[cfg(any(not(test), all(feature = "media-engine", target_arch = "x86_64")))]
impl Drop for Tun {
    fn drop(&mut self) {
        if let Err(e) = self.shutdown(|| false) {
            eprintln!("Wintun cleanup: {e}");
        }
    }
}

fn for_adapter(bytes: &[u8], offset: usize) -> bool {
    (20..=MTU).contains(&bytes.len())
        && bytes[0] >> 4 == 4
        && (20..=bytes.len()).contains(&(usize::from(bytes[0] & 15) * 4))
        && usize::from(u16::from_be_bytes([bytes[2], bytes[3]])) == bytes.len()
        && bytes[offset..offset + 4] == ADDRESS.octets()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    #[test]
    fn idle_snapshot_reports_address_and_driver_even_when_link_remains() {
        let error = idle_snapshot(
            || Err(io::Error::new(io::ErrorKind::AlreadyExists, "still listed")),
            || Ok(()),
            || Err(io::Error::other("external device active")),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(
            error.to_string(),
            "Snapshot: Preview link: still listed. Trial IPv4 address clear. WinDivert: external device active"
        );
    }

    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    #[test]
    fn idle_snapshot_requires_three_clear_checks_and_keeps_read_errors() {
        for failures in 0u8..8 {
            let checked = std::cell::Cell::new(0u8);
            let check = |bit: u8| {
                checked.set(checked.get() | bit);
                if failures & bit == 0 {
                    Ok(())
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "read denied",
                    ))
                }
            };
            let result = idle_snapshot(|| check(1), || check(2), || check(4));
            assert_eq!(checked.get(), 7);
            assert_eq!(result.is_ok(), failures == 0);
            if let Err(error) = result {
                assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
                assert_eq!(
                    error.to_string().matches("read denied").count(),
                    failures.count_ones() as usize
                );
            }
        }
    }

    #[test]
    fn removal_closes_before_checking_identity_and_requires_proof() {
        let closed = std::cell::Cell::new(false);
        let error = close_and_verify(
            0,
            || closed.set(true),
            || panic!("cannot verify an unknown interface"),
        )
        .unwrap_err();
        assert!(closed.get());
        assert_eq!(
            error.to_string(),
            "Wintun removal unconfirmed: missing interface identity"
        );

        closed.set(false);
        let error = close_and_verify(
            7,
            || closed.set(true),
            || {
                assert!(closed.get());
                Err(io::ErrorKind::TimedOut.into())
            },
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn driver_requires_a_positive_native_match() {
        use crate::Mode;
        use windows_sys::Win32::System::SystemInformation::{
            IMAGE_FILE_MACHINE_AMD64 as X64, IMAGE_FILE_MACHINE_ARM64 as ARM64,
            IMAGE_FILE_MACHINE_UNKNOWN as UNKNOWN,
        };
        assert!(native_build(UNKNOWN, X64, X64).unwrap());
        assert!(native_build(UNKNOWN, ARM64, ARM64).unwrap());
        assert!(native_build(UNKNOWN, UNKNOWN, X64).is_err());
        assert!(native_build(UNKNOWN, X64, ARM64).is_err());
        assert!(native_build(X64, ARM64, X64).is_err());
        let native = native_build(UNKNOWN, ARM64, X64).unwrap();
        assert!(!native);
        for mode in [Mode::Trial, Mode::Start, Mode::TrialDiscordMedia] {
            assert!(check_mode(true, &mode).is_ok());
            assert!(check_mode(native, &mode).is_err());
        }
        #[cfg(feature = "packet-check")]
        for mode in [
            Mode::CheckDiscordPackets(&[crate::Probe::Reference]),
            Mode::CheckDriverConflicts,
        ] {
            assert!(check_mode(native, &mode).is_err());
        }
        assert!(check_mode(native, &Mode::Check).is_ok());
        assert!(check_mode(native, &Mode::CompareDiscordMedia).is_ok());
        assert!(check_mode(native, &Mode::CheckDiscordMedia).is_ok());
        // Make sure this target can also query the actual OS.
        check_architecture(&Mode::CheckDiscordMedia).unwrap();
    }
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    #[test]
    fn desktop_system_ready_is_scoped_to_the_owner_and_its_lifetime() {
        let name = format!(r"Local\Slipstream-SystemReady-{}", std::process::id());
        let ready = system_ready().unwrap();
        assert_eq!(
            acquire(&name).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        drop(ready);
        drop(acquire(&name).unwrap());
    }

    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    #[test]
    fn voice_ready_is_per_process_and_released_on_exit() {
        let marker = voice_ready().unwrap();
        let name = format!(r"Local\Slipstream-VoiceReady-{}", std::process::id());
        let attached = discord_attached().unwrap();
        let pairing = format!(r"Local\Slipstream-DiscordAttached-{}", std::process::id());
        assert_eq!(
            acquire(&pairing).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        drop(attached);
        drop(acquire(&pairing).unwrap());
        assert_eq!(
            acquire(&name).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        drop(marker);
        drop(acquire(&name).unwrap());
    }

    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    #[test]
    fn voice_progress_is_optional_and_expires_with_owner() {
        use crate::media_engine::voice_start::Counts;
        let mut flags = VoiceProgress::new();
        let name = format!(
            r"Global\Slipstream-VoiceProgress-{}-CheckedFour",
            std::process::id()
        );
        let mut counts = Counts {
            checked: 3,
            prepared: 3,
            ..Default::default()
        };
        flags.observe(counts);
        assert!(flags.0.iter().all(Option::is_none));
        let occupied = acquire(&name).unwrap();
        counts.checked = 4;
        counts.limited_sockets = 1;
        flags.observe(counts);
        assert!(flags.0[0].is_none() && flags.0[1].is_none() && flags.0[2].is_some());
        drop(occupied);
        counts.prepared = 4;
        flags.observe(counts);
        assert!(flags.0.iter().all(Option::is_some));
        assert_eq!(
            acquire(&name).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        drop(flags);
        drop(acquire(&name).unwrap());
    }

    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    #[test]
    fn voice_progress_gateway_can_precede_udp_and_survives_quiet_reports() {
        let name = format!(
            r"Global\Slipstream-VoiceProgress-{}-GatewayOpen",
            std::process::id()
        );
        let mut flags = VoiceProgress::new();
        flags.publish([("GatewayOpen", true), ("GatewayGap", false)]);
        flags.publish([("GatewayOpen", false), ("GatewayGap", true)]);
        assert!(flags.0.iter().all(Option::is_some));
        assert_eq!(
            acquire(&name).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        drop(flags);
        drop(acquire(&name).unwrap());
    }

    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    #[test]
    fn desktop_key_gateway_reports_marker_collision_and_retries() {
        let mut flags = VoiceProgress::new();
        let mut collision = VoiceProgress::new();
        let labels = [("TestGatewayCollision", true)];
        assert!(flags.publish(labels));
        assert!(!collision.publish(labels));
        drop(flags);
        assert!(collision.publish(labels));
    }

    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    #[test]
    fn recent_voice_replaces_previous_reply_and_marks_collisions_until_exit() {
        use crate::datagrams::VoiceObservation::*;
        let reserve = |label: &str| {
            acquire(&format!(
                r"Global\Slipstream-VoiceProgress-{}-{label}",
                std::process::id()
            ))
        };
        let in_use = |label: &str| {
            assert_eq!(
                reserve(label).unwrap_err().kind(),
                io::ErrorKind::AlreadyExists
            )
        };
        let mut recent = RecentVoice::new();
        recent.observe(None);
        in_use("UdpIdle");
        for (observation, label) in [
            (Prepared, "UdpPrepared"),
            (Waiting, "UdpWaiting"),
            (Exchanged, "UdpExchanged"),
            (Waiting, "UdpWaiting"),
            (Expired, "UdpExpired"),
            (Unknown, "UdpUnknown"),
        ] {
            let previous = recent.label.unwrap();
            recent.observe(Some(observation));
            recent.observe(Some(observation));
            drop(reserve(previous).unwrap());
            in_use(label);
        }
        drop(reserve("UdpMarkerError").unwrap());
        let occupied = reserve("UdpExchanged").unwrap();
        recent.observe(Some(Exchanged));
        in_use("UdpMarkerError");
        drop(occupied);
        recent.observe(None);
        in_use("UdpIdle");
        in_use("UdpMarkerError");
        drop(recent);
        drop(reserve("UdpIdle").unwrap());
        drop(reserve("UdpMarkerError").unwrap());
    }

    #[test]
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    fn recent_udp_activity_rotates_and_releases_its_own_markers() {
        use crate::datagrams::activity::Activity::*;
        let reserve = |label: &str| {
            acquire(&format!(
                r"Global\Slipstream-VoiceProgress-{}-{label}",
                std::process::id()
            ))
        };
        let mut recent = RecentVoice::new();
        for (activity, label) in [
            (Idle, "UdpFlowIdle"),
            (Quiet, "UdpFlowQuiet"),
            (Queued, "UdpFlowQueued"),
            (Split, "UdpFlowSplit"),
            (Duplex, "UdpFlowDuplex"),
            (Sent, "UdpFlowSent"),
        ] {
            let previous = recent.label;
            recent.observe_activity(activity);
            recent.observe_activity(activity);
            if let Some(old) = previous {
                drop(reserve(old).unwrap());
            }
            assert_eq!(
                reserve(label).unwrap_err().kind(),
                io::ErrorKind::AlreadyExists
            );
        }
        drop(reserve("UdpFlowMarkerError").unwrap());
        let collision = reserve("UdpFlowDuplex").unwrap();
        recent.observe_activity(Duplex);
        drop(collision);
        recent.observe_activity(Idle);
        assert_eq!(
            reserve("UdpFlowMarkerError").unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        drop(recent);
        drop(reserve("UdpFlowIdle").unwrap());
        drop(reserve("UdpFlowMarkerError").unwrap());
    }

    #[test]
    fn refuses_concurrent_preview_until_owner_exits() {
        let name = format!(r"Local\Slipstream-Test-{:016x}", getrandom::u64().unwrap());
        let owner = acquire(&name).unwrap();
        assert_eq!(
            acquire(&name).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        drop(owner);
        drop(acquire(&name).unwrap());
    }

    #[test]
    fn ring_packets_require_local_endpoint_and_exact_ipv4_length() {
        let mut frame = vec![0; MTU];
        frame[0] = 0x45;
        frame[2..4].copy_from_slice(&(MTU as u16).to_be_bytes());
        frame[12..16].copy_from_slice(&ADDRESS.octets());
        assert!(for_adapter(&frame, 12));
        assert!(!for_adapter(&frame, 16));
        assert!(!for_adapter(&frame[..19], 12));
        assert!(!for_adapter(&frame[..MTU - 1], 12));
        frame[0] = 0x60;
        assert!(!for_adapter(&frame, 12));
        frame[0] = 0x45;
        frame.push(0);
        frame[2..4].copy_from_slice(&((MTU + 1) as u16).to_be_bytes());
        assert!(!for_adapter(&frame, 12));
    }
}
