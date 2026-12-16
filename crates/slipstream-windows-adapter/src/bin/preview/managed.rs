//! Browser-specific Geph selection. The desktop uses the same child lifetime.
use super::geph::Geph;
use std::{io, path::Path};
#[path = "managed_child.rs"]
mod child;
pub(super) use child::{attach, job};

#[cfg(test)]
pub(super) fn test_child(
    command: &mut std::process::Command,
    port: u16,
) -> io::Result<child::Managed> {
    child::launch(command, port, || false)
}

pub(super) fn start(exe: &Path, config: &Path, port: u16) -> io::Result<(Geph, child::Managed)> {
    if !Geph::valid_target(port, exe) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let guard = child::start(exe, config, port, || false)?;
    let geph = Geph::verify(port, exe)?;
    if !guard.listening(port)? {
        return Err(io::Error::other("Geph changed during startup."));
    }
    Ok((geph, guard))
}

#[cfg(test)]
#[test]
#[ignore = "requires a caller-selected real Geph executable. Only talks to an ephemeral loopback echo server"]
fn real_client_lifetime_and_local_echo() {
    use crate::owner::listener_owner;
    use std::{
        fs,
        io::{Read, Write},
        net::{Ipv4Addr, TcpListener, TcpStream},
        time::Duration,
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
    assert_eq!(listener_owner(port), Some(guard.id()));
    drop((client, peer, geph, guard));
    assert_eq!(listener_owner(port), None);
}
