//! Read-only egress confirmation for an exclusive socket, WinDivert 2.2.
//! No route, packet modification, send API, reusable filter or implicit install.
use super::{stage::DLL, Flow};
use slipstream_windows_adapter::packet_adapter::open_lab_dependency;
use std::{ffi::CString, fs::File, io, os::windows::ffi::OsStrExt, path::Path, ptr};
use windows_sys::{
    core::w,
    Win32::{
        Foundation::{
            CloseHandle, FreeLibrary, ERROR_IO_PENDING, HANDLE, HMODULE, INVALID_HANDLE_VALUE,
            WAIT_OBJECT_0, WAIT_TIMEOUT,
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
type Close = unsafe extern "system" fn(HANDLE) -> i32;

// WINDIVERT_ADDRESS, NETWORK union field first. Only the interface is used.
#[repr(C)]
#[derive(Default)]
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

pub(super) struct Observer {
    raw: HANDLE,
    recv: Receive,
    close: Close,
    _image: Module,
    _dll: File,
    _dirs: Vec<File>,
}
impl Observer {
    pub(super) fn open(dir: &Path, flow: Option<&Flow>) -> io::Result<Self> {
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
        const SNIFF: u64 = 1;
        const RECV_ONLY: u64 = 4;
        const NO_INSTALL: u64 = 16;
        let raw = unsafe { open(filter.as_ptr(), 0, 0, SNIFF | RECV_ONLY | NO_INSTALL) };
        if raw == INVALID_HANDLE_VALUE || raw.is_null() {
            return Err(io::Error::other(format!(
                "Open read-only observer: {}",
                io::Error::last_os_error()
            )));
        }
        Ok(Self {
            raw,
            recv,
            close,
            _image: image,
            _dll: dll,
            _dirs: dirs,
        })
    }
    // Called only during the standalone diagnostic. There is no concurrent
    // connection on this runtime. Always reap pending I/O before stack drop.
    pub(super) fn confirm(&self, flow: &Flow, prefix: &[u8]) -> io::Result<()> {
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
            || !packet
                .get(..n as usize)
                .is_some_and(|p| flow.matches(addr.interface, p, prefix))
        {
            return Err(io::Error::other(
                "First TCP payload did not match the owned TLS prefix",
            ));
        }
        Ok(())
    }
    fn finish(&mut self) -> io::Result<()> {
        let handle = std::mem::replace(&mut self.raw, ptr::null_mut());
        if !handle.is_null() && unsafe { (self.close)(handle) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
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
