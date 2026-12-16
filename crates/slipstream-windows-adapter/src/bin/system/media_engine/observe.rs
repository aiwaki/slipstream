//! Only the two captured writes of the owned sticker client are eligible.
//! The private UDP observer has no transmit handle. It can only read copies.
//! Original changes their order only. Flight is a separate internal test.
//! Close the active handle before the HTTP request. A separate read-only
//! handle counts incoming data until completion or the transfer deadline.
use super::{continuity::DeliveryError, stage::DLL, Flow, Ingress};
use slipstream_windows_adapter::packet_adapter::open_lab_dependency;
use std::{ffi::CString, fs::File, io, os::windows::ffi::OsStrExt, path::Path, ptr};
use windows_sys::{
    core::w,
    Win32::{
        Foundation::{
            CloseHandle, FreeLibrary, ERROR_IO_PENDING, ERROR_NO_DATA, HANDLE, HMODULE,
            INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
        },
        System::{
            LibraryLoader::{
                GetModuleHandleW, GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
            },
            Threading::{CreateEventW, WaitForSingleObject},
            IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
        },
    },
};

type Open = unsafe extern "system" fn(*const i8, i32, i16, u64) -> HANDLE;
type Receive = unsafe extern "system" fn(
    HANDLE,
    *mut u8,
    u32,
    *mut u32,
    u64,
    *mut Address,
    *mut u32,
    *mut OVERLAPPED,
) -> i32;
type Resume = unsafe extern "system" fn(HANDLE, *const u8, u32, *mut u32, *const Address) -> i32;
type Checksums = unsafe extern "system" fn(*mut u8, u32, *mut Address, u64) -> i32;
type SetParam = unsafe extern "system" fn(HANDLE, i32, u64) -> i32;
type Shutdown = unsafe extern "system" fn(HANDLE, i32) -> i32;
type Close = unsafe extern "system" fn(HANDLE) -> i32;

// WINDIVERT_ADDRESS, NETWORK union field first. Only the interface is used.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Address {
    stamp: i64,
    flags: u32,
    reserved: u32,
    interface: u32,
    other: [u32; 15],
}
const _: () = assert!(size_of::<Address>() == 80);

struct Module(HMODULE);
impl Drop for Module {
    fn drop(&mut self) {
        unsafe {
            FreeLibrary(self.0);
        }
    }
}
struct Event(HANDLE);
impl Drop for Event {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

struct Segment {
    bytes: Vec<u8>,
    address: Address,
    sequence: u32,
}
pub(super) struct Observer {
    raw: HANDLE,
    passive: HANDLE,
    expected: Option<super::Tail>,
    shutdown: Shutdown,
    recv: Receive,
    resume: Resume,
    sums: Checksums,
    close: Close,
    _image: Module,
    _dll: File,
    _dirs: Vec<File>,
}
impl Observer {
    pub(super) fn open(dir: &Path, flow: Option<&Flow>) -> io::Result<Self> {
        Self::open_handles(dir, flow, None)
    }

    fn open_handles(dir: &Path, flow: Option<&Flow>, voice: Option<CString>) -> io::Result<Self> {
        let dir = dir.join("media-driver");
        let dirs = crate::wintun::pin_directories(&dir)?;
        let path = dir.join(DLL.0);
        let dll = open_lab_dependency(&path, DLL.1, DLL.2)?;
        let wide: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
        if !unsafe { GetModuleHandleW(w!("WinDivert.dll")) }.is_null() {
            return Err(io::Error::other("WinDivert already loaded"));
        }
        let lib =
            unsafe { LoadLibraryExW(wide.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if lib.is_null() {
            return Err(io::Error::last_os_error());
        }
        let image = Module(lib);
        // SAFETY: pinned x64 library, signatures from windivert.h. Keep the
        // image and its directory pins until the last handle has closed.
        macro_rules! function {
            ($name:literal,$ty:ty) => {{
                let p = unsafe { GetProcAddress(lib, $name.as_ptr().cast()) }
                    .ok_or_else(io::Error::last_os_error)?;
                unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(p) }
            }};
        }
        let open = function!(c"WinDivertOpen", Open);
        let recv = function!(c"WinDivertRecvEx", Receive);
        let close = function!(c"WinDivertClose", Close);
        let filter = CString::new(flow.map(Flow::filter).unwrap_or_else(|| "false".into()))?;
        let resume = function!(c"WinDivertSend", Resume);
        let sums = function!(c"WinDivertHelperCalcChecksums", Checksums);
        let set_param = function!(c"WinDivertSetParam", SetParam);
        let shutdown = function!(c"WinDivertShutdown", Shutdown);
        const NO_INSTALL: u64 = 16;
        let (raw, inbound) = if let Some(voice) = voice {
            (ptr::null_mut(), voice)
        } else {
            let inbound = CString::new(
                flow.map(Flow::inbound_filter)
                    .unwrap_or_else(|| "false".into()),
            )?;
            let raw = unsafe { open(filter.as_ptr(), 0, 0, NO_INSTALL) };
            if raw == INVALID_HANDLE_VALUE || raw.is_null() {
                return Err(io::Error::other(format!(
                    "Open socket-specific handle: {}",
                    io::Error::last_os_error()
                )));
            }
            (raw, inbound)
        };
        let mut observer = Self {
            raw,
            passive: ptr::null_mut(),
            expected: None,
            shutdown,
            recv,
            resume,
            sums,
            close,
            _image: image,
            _dll: dll,
            _dirs: dirs,
        };
        const SNIFF_RECV_ONLY: u64 = 1 | 4;
        let passive = unsafe { open(inbound.as_ptr(), 0, 0, NO_INSTALL | SNIFF_RECV_ONLY) };
        if passive == INVALID_HANDLE_VALUE || passive.is_null() {
            return Err(io::Error::last_os_error());
        }
        observer.passive = passive;
        // Longer than the eight-second exchange. Only this test socket can
        // match and the driver's default size and packet caps still apply.
        const QUEUE_TIME: i32 = 1;
        if unsafe { set_param(passive, QUEUE_TIME, 16000) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(observer)
    }
    // Called only during the standalone diagnostic. There is no concurrent
    // connection on this runtime. Always reap pending I/O before stack drop.
    fn capture(&self, flow: &Flow, prefix: &[u8]) -> io::Result<Segment> {
        let event = Event(unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) });
        if event.0.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut op = OVERLAPPED {
            hEvent: event.0,
            ..Default::default()
        };
        let mut packet = [0u8; 2048];
        let mut addr = Address::default();
        let mut addr_len = size_of::<Address>() as u32;
        let mut n = 0;
        // SAFETY: buffers remain live and unaliased until completion, including
        // cancellation. A synchronous completion sets n through pRecvLen.
        let ok = unsafe {
            (self.recv)(
                self.raw,
                packet.as_mut_ptr(),
                packet.len() as u32,
                &mut n,
                0,
                &mut addr,
                &mut addr_len,
                &mut op,
            )
        };
        if ok == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
                return Err(error);
            }
            let wait = unsafe { WaitForSingleObject(event.0, 1500) };
            if wait != WAIT_OBJECT_0 {
                let reason = if wait == WAIT_TIMEOUT {
                    io::Error::new(io::ErrorKind::TimedOut, "Missing egress observation")
                } else {
                    io::Error::last_os_error()
                };
                unsafe {
                    CancelIoEx(self.raw, &op);
                    GetOverlappedResult(self.raw, &op, &mut n, 1);
                }
                return Err(reason);
            }
            if unsafe { GetOverlappedResult(self.raw, &op, &mut n, 1) } == 0 {
                return Err(io::Error::last_os_error());
            }
        }
        if addr_len != size_of::<Address>() as u32
            || addr.flags & 0x001fffff != (1 << 17)
            || !packet
                .get(..n as usize)
                .is_some_and(|p| flow.matches(addr.interface, p, prefix))
        {
            return Err(io::Error::other(
                "TCP payload did not match the owned handshake segment",
            ));
        }
        let bytes = packet[..n as usize].to_vec();
        let tcp = (bytes[0] as usize & 15) * 4;
        // matches() requires a complete IPv4 and TCP header.
        let sequence = u32::from_be_bytes(bytes[tcp + 4..tcp + 8].try_into().unwrap());
        Ok(Segment {
            bytes,
            address: addr,
            sequence,
        })
    }

    fn release(&self, mut part: Segment) -> io::Result<()> {
        self.send(&mut part)
    }
    fn send(&self, part: &mut Segment) -> io::Result<()> {
        let n = part.bytes.len() as u32;
        // The original socket may rely on checksum offload. Complete it
        // locally before returning those same bytes to the network stack.
        if unsafe { (self.sums)(part.bytes.as_mut_ptr(), n, &mut part.address, 0) } == 0 {
            return Err(io::Error::other("Incomplete media checksum"));
        }
        let mut written = 0;
        if unsafe {
            (self.resume)(
                self.raw,
                part.bytes.as_ptr(),
                n,
                &mut written,
                &part.address,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if written != n {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }

    pub(super) async fn deliver(
        &mut self,
        flow: &Flow,
        socket: &mut tokio::net::TcpStream,
        record: &[u8],
        trial: super::Trial,
        origin: impl Into<super::HelloOrigin>,
    ) -> Result<(), DeliveryError> {
        use tokio::io::AsyncWriteExt;
        let info = crate::relay::socket_observer::Snapshot::sample(
            std::time::Instant::now(),
            &socket.split().0,
        );
        let mss = info
            .validated_info()
            .ok_or_else(|| io::Error::other("Media socket MSS unavailable"))?
            .Mss;
        let (first, last, rest) = match trial {
            super::Trial::Original => {
                let (a, b) = record.split_at(super::first_write(record, mss as usize, origin)?);
                (a, b, &[][..])
            }
            super::Trial::Flight => super::flight::split(record, mss as usize, origin)?,
        };
        if socket.local_addr()? != flow.local.into() || socket.peer_addr()? != flow.peer.into() {
            return Err(io::Error::other("Wrong media socket").into());
        }
        socket
            .write_all(first)
            .await
            .map_err(DeliveryError::write)?;
        let a = self.capture(flow, first)?;
        socket.write_all(last).await.map_err(DeliveryError::write)?;
        let b = self.capture(flow, last)?;
        if !super::adjacent(a.sequence, first.len(), b.sequence) {
            return Err(io::Error::other("Non-contiguous ClientHello segments").into());
        }
        if trial == super::Trial::Flight {
            let flight = super::flight::Flight::prepare(flow, a.address.interface, &a.bytes)?;
            // Fixed, bounded trial on our own public sticker connection.
            // No other transmissions until the active handle has closed.
            let mut part = a;
            part.bytes = flight.preface;
            for _ in 0..8 {
                self.send(&mut part)?;
            }
            part.bytes = flight.first;
            self.release(part)?;
            self.release(b)?;
            self.finish_transmit()?;
            return socket.write_all(rest).await.map_err(DeliveryError::write);
        }
        // Observe SACKs passively. Waiting here perturbs Windows' own
        // retransmission timing and cannot certify a complete response.
        self.expected = Some(super::Tail {
            missing: a.sequence,
            left: b.sequence,
            right: b.sequence.wrapping_add(last.len() as u32),
        });
        self.release(b)?;
        self.release(a)?;
        Ok(())
    }

    pub(super) fn inbound(&self, flow: &Flow) -> io::Result<String> {
        let mut ingress = Ingress {
            expected: self.expected,
            ..Default::default()
        };
        self.drain(1024, |addr, packet| {
            if addr.flags & 0x001fffff != (1 << 16) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            ingress.observe(flow, addr.interface, packet)
        })?;
        Ok(ingress.summary())
    }

    fn drain(
        &self,
        limit: usize,
        mut record: impl FnMut(&Address, &[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        // Stop queueing new copies before reading. The receive-only handle
        // returns ERROR_NO_DATA once the last queued copy is consumed.
        const SHUTDOWN_RECV: i32 = 1;
        if unsafe { (self.shutdown)(self.passive, SHUTDOWN_RECV) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut packet = vec![0u8; 65535];
        for _ in 0..limit {
            let mut addr = Address::default();
            let mut n = 0;
            let mut size = size_of::<Address>() as u32;
            // SAFETY: synchronous, bounded to one packet and one address.
            let ok = unsafe {
                (self.recv)(
                    self.passive,
                    packet.as_mut_ptr(),
                    packet.len() as u32,
                    &mut n,
                    0,
                    &mut addr,
                    &mut size,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                let err = io::Error::last_os_error();
                return if err.raw_os_error() == Some(ERROR_NO_DATA as i32) {
                    Ok(())
                } else {
                    Err(err)
                };
            }
            if size != size_of::<Address>() as u32 || (n as usize) > packet.len() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            record(&addr, &packet[..n as usize])?;
        }
        Err(io::Error::other(
            "Inbound observation reached its packet limit",
        ))
    }
    pub(super) fn finish_transmit(&mut self) -> io::Result<()> {
        let handle = std::mem::replace(&mut self.raw, ptr::null_mut());
        if !handle.is_null() && unsafe { (self.close)(handle) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    fn finish(&mut self) -> io::Result<()> {
        let sent = self.finish_transmit();
        let passive = std::mem::replace(&mut self.passive, ptr::null_mut());
        if !passive.is_null() && unsafe { (self.close)(passive) } == 0 {
            return Err(io::Error::last_os_error());
        }
        sent
    }
    pub(super) fn close(mut self) -> io::Result<()> {
        self.finish()
    }
}
impl Drop for Observer {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}

use super::voice::{window::Window, wire::Report};
use std::net::Ipv4Addr;

// Intentionally expose no forwarding or injection API. Both receive
// directions use one bounded queue on the original physical adapter.
pub(super) struct VoiceObserver {
    reader: Observer,
    window: Window,
    source: Ipv4Addr,
    index: u32,
}

impl VoiceObserver {
    pub(super) fn open(
        dir: &Path,
        window: Window,
        source: Ipv4Addr,
        index: u32,
    ) -> io::Result<Self> {
        let filter = CString::new(window.filter(source, index))?;
        let reader = Observer::open_handles(dir, None, Some(filter))?;
        Ok(Self {
            reader,
            window,
            source,
            index,
        })
    }

    pub(super) fn read(&self) -> io::Result<Report> {
        let mut report = Report::default();
        self.reader.drain(32, |addr, bytes| {
            const SNIFFED: u32 = 1 << 16;
            const OUTBOUND: u32 = 1 << 17;
            if addr.interface != self.index || (addr.flags & 0x001fffff & !OUTBOUND) != SNIFFED {
                return Err(io::ErrorKind::InvalidData.into());
            }
            report.observe(
                self.source,
                self.window.ports(),
                addr.flags & OUTBOUND != 0,
                bytes,
            )
        })?;
        Ok(report)
    }

    pub(super) fn close(self) -> io::Result<()> {
        self.reader.close()
    }
}
