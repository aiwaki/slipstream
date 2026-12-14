//! Explicit x64 qualification of one public APNG. Never used by --start,
//! --trial, --check-discord-media or an ordinary build. No client input.
#[cfg(all(windows, target_arch = "x86_64"))]
mod child;
#[cfg(not(test))]
mod driver;
#[cfg(all(windows, target_arch = "x86_64"))]
mod stage;

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, Ordering};

// Read-only snapshot. Keep the two activation-time checks even if this
// succeeds, since a different program may acquire the driver at any time.
#[cfg(not(test))]
pub(super) fn check_conflicts() -> io::Result<()> {
    driver::absent().map_err(|error| {
        io::Error::new(
            error.kind(),
            format!(
                "Cannot confirm an isolated packet check. Leave external services running. {error}"
            ),
        )
    })
}

fn check_cancel(cancel: &AtomicBool) -> io::Result<()> {
    if cancel.load(Ordering::Relaxed) {
        Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "Packet check interrupted",
        ))
    } else {
        Ok(())
    }
}

// Only cancel pending work. Driver, child and staging guards are held by
// the caller until explicit cleanup and the final baseline check finish.
pub(super) async fn interruptible<T>(
    cancel: &AtomicBool,
    task: impl std::future::Future<Output = io::Result<T>>,
) -> io::Result<T> {
    check_cancel(cancel)?;
    tokio::pin!(task);
    loop {
        tokio::select! {
            biased;
            result = &mut task => return result,
            _ = tokio::time::sleep(std::time::Duration::from_millis(20)) => check_cancel(cancel)?,
        }
    }
}

// A signalled process handle can precede release of the image file.
// Retry only deletion of an owned file, never activation or a transfer.
#[cfg(any(test, windows))]
fn release_image(mut remove: impl FnMut() -> io::Result<()>) -> io::Result<()> {
    for delay in [20, 50, 100, 200, 400, 800] {
        match remove() {
            Err(error) if matches!(error.raw_os_error(), Some(5 | 32)) => {
                std::thread::sleep(std::time::Duration::from_millis(delay));
            }
            other => return other,
        }
    }
    remove()
}

// WinDivert's local/remote fields are direction-independent at NETWORK.
// Match both directions of this one reservation including the handshake.
// No generic port filter, packet from a different socket or UDP.
fn arguments(source: Ipv4Addr, local: SocketAddr, dest: SocketAddrV4) -> io::Result<Vec<String>> {
    if source.is_unspecified()
        || source.is_loopback()
        || source.is_multicast()
        || source.is_broadcast()
        || source == *dest.ip()
        || local.ip() != source
        || local.port() == 0
        || !crate::public_ip(*dest.ip())
        || dest.port() != 443
    {
        return Err(io::Error::other("Unexpected media socket endpoints"));
    }
    // Only the TLS portion of Flowseal 1.9.6 ALT11. No batch files, site
    // lists, general filters, exclusions or externally supplied arguments.
    let filter = format!(
        "ip and tcp and !loopback and !impostor and localAddr == {source} and localPort == {} and remoteAddr == {} and remotePort == 443",
        local.port(), dest.ip()
    );
    Ok(vec![
        format!("--wf-raw={filter}"),
        "--filter-tcp=443".into(),
        format!("--hostlist-domains={}", crate::media_check::HOST),
        "--dpi-desync=fake,multisplit".into(),
        "--dpi-desync-split-seqovl=664".into(),
        "--dpi-desync-split-pos=1".into(),
        "--dpi-desync-fooling=ts".into(),
        "--dpi-desync-repeats=8".into(),
        "--dpi-desync-split-seqovl-pattern=tls_clienthello_max_ru.bin".into(),
        "--dpi-desync-fake-tls=tls_clienthello_max_ru.bin".into(),
    ])
}

fn verify_pair(
    local: SocketAddr,
    dest: SocketAddrV4,
    actual_local: SocketAddr,
    actual_peer: SocketAddr,
) -> io::Result<()> {
    if actual_local != local || actual_peer != SocketAddr::V4(dest) {
        return Err(io::Error::other("Media socket changed after reservation"));
    }
    Ok(())
}

#[cfg(not(test))]
pub(super) async fn run(
    dir: &std::path::Path,
    base: &crate::uplink::Baseline,
    dest: SocketAddrV4,
    cancel: &AtomicBool,
) -> io::Result<()> {
    use crate::media_check::{self, CheckProgress};
    use tokio::{
        io::copy_bidirectional,
        net::TcpSocket,
        time::{timeout, Duration},
    };

    check_cancel(cancel)?;
    driver::absent()?;
    let staging = stage::Stage::new(dir)?;
    let (reservation, source) = base.uplink.reserve_check(dest)?;
    let local = reservation
        .local_addr()?
        .as_socket()
        .ok_or(io::ErrorKind::InvalidInput)?;
    let args = arguments(source, local, dest)?;
    // The original handle outlives the filter, including on timeout.
    let socket = TcpSocket::from_std_stream(reservation.try_clone()?.into());
    base.unchanged(None)?;
    check_cancel(cancel)?;
    let driver = driver::Driver::start(staging.dir())?;
    let transfer = async {
        check_cancel(cancel)?;
        let mut engine = child::Child::spawn(staging.dir(), &args)?;
        let attempt = interruptible(cancel, async {
            engine.ready().await?;
            base.unchanged(None)?;
            let mut remote = timeout(Duration::from_secs(6), socket.connect(dest.into())).await??;
            verify_pair(local, dest, remote.local_addr()?, remote.peer_addr()?)?;
            engine.running()?;
            remote.set_nodelay(true)?;
            let mut progress = CheckProgress::default();
            let get = media_check::media_exchange(
                async |client| media_check::fetch(client, &mut progress).await,
                async |mut stream| {
                    copy_bidirectional(&mut stream, &mut remote).await?;
                    Ok(())
                },
            );
            let result = timeout(Duration::from_secs(18), get)
                .await
                .unwrap_or_else(|_| Err(progress.deadline_error()));
            engine.running()?;
            result
        })
        .await;
        engine.close()?;
        attempt
    }
    .await;
    let driver_result = driver.close();
    drop(reservation);
    let stage_result = staging.close();
    let baseline_result = base.unchanged(None);
    driver_result?;
    stage_result?;
    baseline_result?;
    transfer?;
    check_cancel(cancel)?;
    println!("Packet check only: Discord sticker, 471047 bytes, SHA-256 verified. Driver removed. Desktop not tested.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const SOURCE: Ipv4Addr = Ipv4Addr::new(192, 168, 0, 9);
    const LOCAL: SocketAddr = SocketAddr::V4(SocketAddrV4::new(SOURCE, 51017));
    const DEST: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 443);
    #[tokio::test]
    async fn cancellation_stops_waits_without_starting_or_replaying_work() {
        let flag = AtomicBool::new(true);
        let mut starts = 0;
        let before = interruptible(&flag, async {
            starts += 1;
            Ok(())
        })
        .await;
        assert_eq!(before.unwrap_err().kind(), io::ErrorKind::Interrupted);
        assert_eq!(starts, 0);
        flag.store(false, Ordering::Relaxed);
        let during = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            interruptible(&flag, async {
                starts += 1;
                flag.store(true, Ordering::Relaxed);
                std::future::pending::<io::Result<()>>().await
            }),
        )
        .await
        .unwrap();
        assert_eq!(during.unwrap_err().kind(), io::ErrorKind::Interrupted);
        assert_eq!(starts, 1);
        flag.store(false, Ordering::Relaxed);
        assert_eq!(interruptible(&flag, async { Ok(42) }).await.unwrap(), 42);
    }
    #[test]
    fn image_release_has_a_bound_and_keeps_unrelated_errors() {
        let mut errors = [5, 32, 3].into_iter();
        let error = release_image(|| Err(io::Error::from_raw_os_error(errors.next().unwrap())))
            .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(3));
        let mut calls = 0;
        release_image(|| {
            calls += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(calls, 1);
        let mut denied = 0;
        assert!(release_image(|| {
            denied += 1;
            Err(io::Error::from_raw_os_error(5))
        })
        .is_err());
        assert_eq!(denied, 7);
    }
    #[test]
    fn restrict_to_one_reserved_bidirectional_media_connection() {
        let args = arguments(SOURCE, LOCAL, DEST).unwrap();
        assert_eq!(args[0],"--wf-raw=ip and tcp and !loopback and !impostor and localAddr == 192.168.0.9 and localPort == 51017 and remoteAddr == 1.1.1.1 and remotePort == 443");
        assert_eq!(args.iter().filter(|a| a.starts_with("--wf-")).count(), 1);
        assert!(args.contains(&"--hostlist-domains=cdn.discordapp.com".into()));
        assert!(!args
            .iter()
            .any(|a| a.contains('@') || a.contains("udp") || a == "--new"));
        for local in ["192.168.0.9:0", "192.168.0.8:51017", "[::1]:51017"] {
            assert!(arguments(SOURCE, local.parse().unwrap(), DEST).is_err());
        }
        for dest in [
            "127.0.0.1:443",
            "10.0.0.1:443",
            "192.0.2.1:443",
            "1.1.1.1:80",
        ] {
            assert!(arguments(SOURCE, LOCAL, dest.parse().unwrap()).is_err());
        }
    }

    #[test]
    fn reject_changed_peer_or_local_port() {
        let peer = SocketAddr::V4(DEST);
        verify_pair(LOCAL, DEST, LOCAL, peer).unwrap();
        assert!(verify_pair(LOCAL, DEST, LOCAL, "1.1.1.2:443".parse().unwrap()).is_err());
        assert!(verify_pair(LOCAL, DEST, "192.168.0.9:51018".parse().unwrap(), peer).is_err());
    }
}
