//! Optional, user-selected Geph child. All standard streams are closed.
//! Only the client reads its configuration. The preview gets a loopback port.
use crate::owner::listener_owner;
use std::{
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    path::{Component, Path, Prefix},
    process::{Child, Command},
    ptr::null,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT},
    System::{JobObjects::*, Threading::WaitForSingleObject},
};

#[path = "geph_process.rs"]
mod geph_process;
#[path = "job_attributes.rs"]
mod job_attributes;

/// A stop request can arrive while the worker is in a synchronous UAC
/// dialog. Close the only job handle once, without waiting on that worker.
#[derive(Clone)]
pub(crate) struct Shutdown(Arc<Mutex<Option<OwnedHandle>>>);

impl Shutdown {
    pub(crate) fn signal(&self) {
        let handle = self.0.lock().unwrap_or_else(|e| e.into_inner()).take();
        drop(handle);
    }
}

pub(crate) struct Managed {
    process: OwnedHandle,
    pid: u32,
    pub(crate) shutdown: Shutdown,
}

impl Managed {
    pub(crate) fn id(&self) -> u32 {
        self.pid
    }

    fn ended(&self, ms: u32) -> io::Result<bool> {
        // SAFETY: this is the original process object, held across the wait.
        match unsafe { WaitForSingleObject(self.process.as_raw_handle(), ms) } {
            WAIT_TIMEOUT => Ok(false),
            WAIT_OBJECT_0 => Ok(true),
            _ => Err(io::Error::last_os_error()),
        }
    }

    pub(crate) fn listening(&self, port: u16) -> io::Result<bool> {
        Ok(listener_owner(port) == Some(self.id()) && !self.ended(0)?)
    }
}

impl Drop for Managed {
    fn drop(&mut self) {
        self.shutdown.signal();
        let _ = self.ended(5000);
    }
}

fn local_file(path: &Path) -> bool {
    path.is_absolute()
        && matches!(path.components().next(), Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_)))
        && path.is_file()
}

pub(crate) fn job() -> io::Result<OwnedHandle> {
    // A non-inheritable handle gives the child the lifetime of the preview,
    // including termination of the preview without running Rust destructors.
    let raw = unsafe { CreateJobObjectW(null(), null()) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if unsafe {
        SetInformationJobObject(
            raw,
            JobObjectExtendedLimitInformation,
            (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            std::mem::size_of_val(&limits) as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(handle)
}

#[allow(dead_code)]
pub(crate) fn attach(handle: &OwnedHandle, child: &Child) -> io::Result<()> {
    if unsafe { AssignProcessToJobObject(handle.as_raw_handle(), child.as_raw_handle()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(crate) fn start(
    exe: &Path,
    config: &Path,
    port: u16,
    cancelled: impl Fn() -> bool,
) -> io::Result<Managed> {
    if port == 0 || !local_file(exe) || !local_file(config) {
        return Err(io::Error::other(
            "Choose a local Geph executable, configuration file and SOCKS port.",
        ));
    }
    // A port conflict must not be interpreted as permission to adopt a peer.
    drop(std::net::TcpListener::bind((
        std::net::Ipv4Addr::LOCALHOST,
        port,
    ))?);
    if cancelled() {
        return Err(io::ErrorKind::Interrupted.into());
    }
    launch(
        Command::new(exe).arg("--config").arg(config),
        port,
        cancelled,
    )
}

pub(super) fn launch(
    command: &mut Command,
    port: u16,
    cancelled: impl Fn() -> bool,
) -> io::Result<Managed> {
    let handle = job()?;
    let (process, pid) = geph_process::spawn_in_job(command, &handle)?;
    let guard = Managed {
        process,
        pid,
        shutdown: Shutdown(Arc::new(Mutex::new(Some(handle)))),
    };
    let deadline = Instant::now() + Duration::from_secs(12);
    while Instant::now() < deadline {
        if cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if guard.ended(0)? {
            return Err(io::Error::other(
                "Geph exited before opening SOCKS. Check the client configuration.",
            ));
        }
        if let Some(pid) = listener_owner(port) {
            if pid != guard.id() {
                return Err(io::Error::other(
                    "Another process owns the requested Geph port.",
                ));
            }
            return Ok(guard);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err(io::Error::other(
        "Geph did not open the requested loopback SOCKS port in time.",
    ))
}

#[cfg(all(test, feature = "desktop"))]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, TcpListener};

    fn free_port() -> u16 {
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    #[test]
    fn desktop_geph_job_ends_with_the_controller_without_drop() {
        const CONTROLLER: &str = "SLIPSTREAM_TEST_GEPH_CONTROLLER_PORT";
        let exe = std::env::current_exe().unwrap();
        if let Ok(value) = std::env::var(CONTROLLER) {
            let port = value.parse::<u16>().unwrap();
            let guard = launch(
                Command::new(exe)
                    .arg("desktop_geph_owns_only_its_child_and_releases_the_port")
                    .env("SLIPSTREAM_TEST_GEPH_CHILD_PORT", value),
                port,
                || false,
            )
            .unwrap();
            assert!(guard.listening(port).unwrap());
            // Deliberately skip all Rust destructors in this test process.
            std::process::exit(62);
        }
        let port = free_port();
        let status = Command::new(exe)
            .arg("desktop_geph_job_ends_with_the_controller_without_drop")
            .env(CONTROLLER, port.to_string())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(62));
        let deadline = Instant::now() + Duration::from_secs(3);
        while listener_owner(port).is_some() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(listener_owner(port), None);
        let _reuse = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).unwrap();
    }

    #[test]
    fn desktop_geph_owns_only_its_child_and_releases_the_port() {
        // Spawn the same test binary as a silent loopback-only listener.
        // No real config, client, elevation, broker or external target.
        const PORT_KEY: &str = "SLIPSTREAM_TEST_GEPH_CHILD_PORT";
        if let Ok(value) = std::env::var(PORT_KEY) {
            let _server =
                TcpListener::bind((Ipv4Addr::LOCALHOST, value.parse::<u16>().unwrap())).unwrap();
            std::thread::sleep(Duration::from_secs(20));
            return;
        }
        let exe = std::env::current_exe().unwrap();
        let child = |port: u16| {
            let mut command = Command::new(&exe);
            command
                .arg("desktop_geph_owns_only_its_child_and_releases_the_port")
                .env(PORT_KEY, port.to_string());
            command
        };
        let external = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let other = external.local_addr().unwrap().port();
        assert!(start(&exe, &exe, other, || false).is_err());
        assert_eq!(listener_owner(other), Some(std::process::id()));
        let port = free_port();
        let guard = launch(&mut child(port), port, || false).unwrap();
        assert!(guard.listening(port).unwrap());
        assert!(!guard.listening(other).unwrap());
        assert_ne!(guard.id(), std::process::id());
        let cancel = guard.shutdown.clone();
        std::thread::spawn(move || {
            cancel.signal();
            cancel.signal();
        })
        .join()
        .unwrap();
        assert!(guard.ended(5000).unwrap());
        drop(guard);
        assert_eq!(listener_owner(port), None);
        let _reuse = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).unwrap();
        assert_eq!(listener_owner(other), Some(std::process::id()));

        let other_port = free_port();
        let cancelled = launch(&mut child(other_port), other_port, || true);
        assert!(matches!(cancelled, Err(e) if e.kind() == io::ErrorKind::Interrupted));
        assert_eq!(listener_owner(other_port), None);
        assert_eq!(listener_owner(other), Some(std::process::id()));
    }
}
