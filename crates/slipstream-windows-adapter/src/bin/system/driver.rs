//! Refuse even a stopped external registration. The upstream DLL otherwise
//! opens an existing WinDivert service and may start and delete it. Retain
//! only a handle returned from our own successful CreateServiceW.
use std::io::{self, Write};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};
use windows_sys::core::w;
use windows_sys::Win32::{
    Foundation::{
        GetLastError, ERROR_BUSY, ERROR_FILE_NOT_FOUND, ERROR_SERVICE_CANNOT_ACCEPT_CTRL,
        ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_NOT_ACTIVE, ERROR_SHARING_VIOLATION,
    },
    Storage::FileSystem::{QueryDosDeviceW, DELETE},
    System::Services::*,
};

const NAME: *const u16 = w!("WinDivert");

struct Handle(SC_HANDLE);
impl Handle {
    fn new(raw: SC_HANDLE) -> io::Result<Self> {
        if raw.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(raw))
        }
    }
}
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}

fn device_present(name: *const u16) -> io::Result<bool> {
    let mut device = [0u16; 512];
    if unsafe { QueryDosDeviceW(name, device.as_mut_ptr(), device.len() as u32) } != 0 {
        return Ok(true);
    }
    let code = unsafe { GetLastError() };
    if code == ERROR_FILE_NOT_FOUND {
        Ok(false)
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

pub(crate) fn absent() -> io::Result<()> {
    let manager = Handle::new(unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) })?;
    for (name, label) in [(NAME, "WinDivert"), (w!("WinDivert14"), "WinDivert14")] {
        let handle = unsafe { OpenServiceW(manager.0, name, SERVICE_QUERY_STATUS) };
        if !handle.is_null() {
            drop(Handle(handle));
            return Err(io::Error::other(format!(
                "{label} already registered. No adoption of an external driver."
            )));
        }
        let code = unsafe { GetLastError() };
        if code != ERROR_SERVICE_DOES_NOT_EXIST {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
    }
    // A previous application can mark its service for deletion and still
    // have a live device. A running zapret service must also stay untouched.
    let service = unsafe { OpenServiceW(manager.0, w!("zapret"), SERVICE_QUERY_STATUS) };
    if service.is_null() {
        let code = unsafe { GetLastError() };
        if code != ERROR_SERVICE_DOES_NOT_EXIST {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
    } else {
        let service = Handle(service);
        let mut status = SERVICE_STATUS::default();
        if unsafe { QueryServiceStatus(service.0, &mut status) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if status.dwCurrentState != SERVICE_STOPPED {
            return Err(io::Error::other("External zapret is active"));
        }
    }
    if device_present(NAME)? || device_present(w!("WinDivert14"))? {
        return Err(io::Error::other("External WinDivert device is active"));
    }
    Ok(())
}

pub(crate) struct Driver {
    service: Option<Handle>,
    marked: bool,
    started: bool,
}

impl Driver {
    pub(crate) fn start(dir: &Path) -> io::Result<Self> {
        absent()?;
        let path: Vec<u16> = dir
            .join("WinDivert64.sys")
            .as_os_str()
            .encode_wide()
            .chain([0])
            .collect();
        let manager =
            Handle::new(unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CREATE_SERVICE) })?;
        // Never open the name on failure, even in a race with another app.
        let handle = Handle::new(unsafe {
            CreateServiceW(
                manager.0,
                NAME,
                NAME,
                SERVICE_START | SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE,
                SERVICE_KERNEL_DRIVER,
                SERVICE_DEMAND_START,
                SERVICE_ERROR_NORMAL,
                path.as_ptr(),
                null(),
                null_mut(),
                null(),
                null(),
                null(),
            )
        })?;
        let mut driver = Self {
            service: Some(handle),
            marked: false,
            started: false,
        };
        let raw = driver.service.as_ref().unwrap().0;
        if unsafe { StartServiceW(raw, 0, null()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        driver.started = true;
        // Do not leave a reusable service entry behind if the parent exits.
        if unsafe { DeleteService(raw) } == 0 {
            return Err(io::Error::last_os_error());
        }
        driver.marked = true;
        if !device_present(NAME)? {
            return Err(io::Error::other("Driver started without a device"));
        }
        Ok(driver)
    }

    fn stop_owned(service: &Handle) -> io::Result<()> {
        let start = Instant::now();
        loop {
            let mut status = SERVICE_STATUS::default();
            if unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut status) } != 0 {
                return Ok(());
            }
            let code = unsafe { GetLastError() };
            if code == ERROR_SERVICE_NOT_ACTIVE {
                return Ok(());
            }
            if !matches!(
                code,
                ERROR_BUSY | ERROR_SHARING_VIOLATION | ERROR_SERVICE_CANNOT_ACCEPT_CTRL
            ) || start.elapsed() >= Duration::from_millis(600)
            {
                return Err(io::Error::from_raw_os_error(code as i32));
            }
            if unsafe { QueryServiceStatus(service.0, &mut status) } == 0 {
                return Err(io::Error::last_os_error());
            }
            if matches!(
                status.dwCurrentState,
                SERVICE_STOPPED | SERVICE_STOP_PENDING
            ) {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn cleanup(&mut self) -> io::Result<()> {
        let Some(service) = self.service.take() else {
            return Ok(());
        };
        let mut result = if self.started {
            Self::stop_owned(&service)
        } else {
            Ok(())
        };
        if !self.marked && unsafe { DeleteService(service.0) } == 0 {
            result = Err(io::Error::last_os_error());
        }
        drop(service);
        // A failed STOP does not prove that the service is still running.
        // Check registration and device absence even on error. Never reopen
        // the name for control after releasing our own handle.
        let start = Instant::now();
        while let Err(error) = absent() {
            if start.elapsed() >= Duration::from_secs(3) {
                let context = result.err().map(|e| format!(" ({e})")).unwrap_or_default();
                return Err(io::Error::other(format!(
                    "Driver cleanup not confirmed{context}: {error}"
                )));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        result
    }

    pub(crate) fn close(mut self) -> io::Result<()> {
        self.cleanup()
    }
}
impl Drop for Driver {
    fn drop(&mut self) {
        if let Err(e) = self.cleanup() {
            let _ = writeln!(io::stderr(), "Driver cleanup failed: {e}");
        }
    }
}
