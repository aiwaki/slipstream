//! Optional, user-selected Geph child. All standard streams are closed.
//! Only the client reads its configuration. The preview gets a loopback port.
use super::{geph::Geph, owner::listener_owner};
use std::io;
use std::os::windows::{
    io::{AsRawHandle, FromRawHandle, OwnedHandle},
    process::CommandExt,
};
use std::path::{Component, Path, Prefix};
use std::process::{Child, Command, Stdio};
use std::ptr::null;
use std::time::{Duration, Instant};
use windows_sys::Win32::System::{JobObjects::*, Threading::CREATE_NO_WINDOW};

pub(super) struct Managed {
    child: Child,
    job: Option<OwnedHandle>,
}

impl Drop for Managed {
    fn drop(&mut self) {
        // Only this process holds the unnamed job. Never stop a client
        // selected by listener, by image name, or by a recycled PID.
        drop(self.job.take());
        let _ = self.child.wait();
    }
}

fn local_file(path: &Path) -> bool {
    path.is_absolute()
        && matches!(path.components().next(), Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_)))
        && path.is_file()
}

pub(super) fn job() -> io::Result<OwnedHandle> {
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

pub(super) fn attach(handle: &OwnedHandle, child: &Child) -> io::Result<()> {
    if unsafe { AssignProcessToJobObject(handle.as_raw_handle(), child.as_raw_handle()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(super) fn start(exe: &Path, config: &Path, port: u16) -> io::Result<(Geph, Managed)> {
    if !Geph::valid_target(port, exe) || !local_file(exe) || !local_file(config) {
        return Err(io::Error::other(
            "Choose a local Geph executable, configuration file and SOCKS port.",
        ));
    }
    // A port conflict must not be interpreted as permission to adopt a peer.
    drop(std::net::TcpListener::bind((
        std::net::Ipv4Addr::LOCALHOST,
        port,
    ))?);
    let handle = job()?;
    let mut child = Command::new(exe)
        .arg("--config")
        .arg(config)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .env("RUST_LOG", "off")
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()?;
    if let Err(error) = attach(&handle, &child) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }
    let mut guard = Managed {
        child,
        job: Some(handle),
    };
    let deadline = Instant::now() + Duration::from_secs(12);
    while Instant::now() < deadline {
        if guard.child.try_wait()?.is_some() {
            return Err(io::Error::other(
                "Geph exited before opening SOCKS. Check the client configuration.",
            ));
        }
        if let Some(pid) = listener_owner(port) {
            if pid != guard.child.id() {
                return Err(io::Error::other(
                    "Another process owns the requested Geph port.",
                ));
            }
            let geph = Geph::verify(port, exe)?;
            if guard.child.try_wait()?.is_some() || listener_owner(port) != Some(pid) {
                return Err(io::Error::other("Geph changed during startup."));
            }
            return Ok((geph, guard));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err(io::Error::other(
        "Geph did not open the requested loopback SOCKS port in time.",
    ))
}

#[cfg(test)]
#[test]
#[ignore = "requires a caller-selected real Geph executable. Only talks to an ephemeral loopback echo server"]
fn real_client_lifetime_and_local_echo() {
    use std::{
        fs,
        io::{Read, Write},
        net::{Ipv4Addr, TcpListener, TcpStream},
    };
    let exe = std::env::var_os("SLIPSTREAM_PREVIEW_GEPH_EXE").unwrap();
    let exe = Path::new(&exe);
    let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = echo.local_addr().unwrap();
    let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let config =
        std::env::temp_dir().join(format!("preview-test-{}.json", crate::random_id().unwrap()));
    let mut temp = fs::File::create_new(&config).unwrap();
    write!(
        temp,
        "{}",
        serde_json::json!({
            "socks5_listen":format!("127.0.0.1:{port}"), "exit_constraint":"auto",
            "allow_direct":false, "allow_lan":true, "cache":":memory:"
        })
    )
    .unwrap();
    drop(temp);
    let result = start(exe, &config, port);
    fs::remove_file(config).unwrap();
    let (geph, guard) = result.unwrap();
    let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(6)))
        .unwrap();
    client.write_all(&[5, 1, 0]).unwrap();
    let mut method = [0; 2];
    client.read_exact(&mut method).unwrap();
    assert_eq!(method, [5, 0]);
    let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
    request.extend_from_slice(&addr.port().to_be_bytes());
    client.write_all(&request).unwrap();
    let mut reply = [0; 10];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    echo.set_nonblocking(true).unwrap();
    let (mut peer, _) = echo.accept().unwrap();
    peer.set_nonblocking(false).unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut buf = [0; 4];
    client.write_all(b"ping").unwrap();
    peer.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"ping");
    peer.write_all(b"pong").unwrap();
    client.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"pong");
    assert_eq!(listener_owner(port), Some(guard.child.id()));
    drop((client, peer, geph, guard));
    assert_eq!(listener_owner(port), None);
}
