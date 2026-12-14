use super::{driver, observe::Observer, owner::Owner, Flow, ProbePurpose};
use crate::{
    media_check::{self, CheckProgress, Site},
    media_series::{self, Probe, Sample, ENGINE_ORDER},
    runtime::{sample_connected, sample_site, MEDIA_CONNECT},
    uplink::Baseline,
};
use std::{
    io::{self, Write},
    net::{SocketAddr, SocketAddrV4},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use tokio::{
    io::{copy_bidirectional, AsyncReadExt},
    net::TcpSocket,
    time::timeout,
};

// No packet can match this test. The disposable CI also kills this process
// after the ready marker and verifies that the owner notices and cleans up.
fn lifecycle_test_allowed() -> bool {
    std::env::var("SLIPSTREAM_WINDOWS_DISPOSABLE_CI").as_deref() == Ok("1")
        && std::env::var("GITHUB_ACTIONS").as_deref() == Ok("true")
}
pub(crate) fn lifecycle(dir: &Path) -> io::Result<()> {
    if !lifecycle_test_allowed() {
        return Err(io::Error::other("Disposable CI only"));
    }
    let mut owner = Owner::start(dir)?;
    let handle = Observer::open(dir, None)?;
    owner.running()?;
    writeln!(io::stdout(), "MEDIA_ENGINE_READY")?;
    io::stdout().flush()?;
    std::thread::sleep(Duration::from_secs(3));
    handle.close()?;
    owner.close()?;
    driver::absent()
}

fn cancelled(cancel: &AtomicBool) -> io::Result<()> {
    if cancel.load(Ordering::Relaxed) {
        return Err(io::ErrorKind::Interrupted.into());
    }
    Ok(())
}

async fn interruptible<T>(
    cancel: &AtomicBool,
    task: impl std::future::Future<Output = io::Result<T>>,
) -> io::Result<T> {
    cancelled(cancel)?;
    tokio::select! {
        result = task => result,
        _ = async {
            while !cancel.load(Ordering::Relaxed) {
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
        } => Err(io::ErrorKind::Interrupted.into()),
    }
}

pub(crate) async fn compare(
    dir: &Path,
    base: &Baseline,
    dest: SocketAddrV4,
    cancel: &AtomicBool,
    trial: super::Trial,
) -> io::Result<String> {
    if trial == super::Trial::Flight {
        writeln!(
            io::stderr(),
            "TLS trial based on zapret v72.9\n{}",
            super::flight::NOTICE
        )?;
    }
    media_series::compare(
        dest,
        &ENGINE_ORDER,
        || {
            // Always sample both after a cancelled transfer.
            let routing = base.unchanged(None);
            let detached = driver::absent();
            routing?;
            detached?;
            cancelled(cancel)
        },
        async |probe, peer| probe_once(dir, base, peer, cancel, trial, probe).await,
    )
    .await
}

async fn measure(
    dir: &Path,
    base: &Baseline,
    peer: SocketAddrV4,
    cancel: &AtomicBool,
    trial: super::Trial,
    purpose: ProbePurpose,
    site: Site,
) -> io::Result<Sample> {
    let (reservation, source) = base.uplink.reserve_check(peer)?;
    let local = reservation
        .local_addr()?
        .as_socket_ipv4()
        .ok_or(io::ErrorKind::InvalidInput)?;
    let flow = Flow::new(base.uplink.index(), source, local, peer)?;
    let socket = TcpSocket::from_std_stream(reservation.try_clone()?.into());
    let mut owner = Owner::start(dir)?;
    let connected = async |mut remote: tokio::net::TcpStream| {
        if remote.local_addr()? != SocketAddr::V4(local)
            || remote.peer_addr()? != SocketAddr::V4(peer)
        {
            return Err(io::Error::other("Media engine socket mismatch"));
        }
        remote.set_nodelay(true)?;
        let session = crate::relay::Session::new(SocketAddr::from(([127, 0, 0, 1], 0)), "", None);
        let policy = session
            .classify(site.host())
            .filter(crate::adaptive::discord_asset)
            .ok_or_else(|| io::Error::other("Discord media policy unavailable"))?;
        crate::relay::configure_media_retransmission(&remote, &policy);
        let mut observer = Observer::open(dir, Some(&flow))?;
        let mut progress = CheckProgress::default();
        let start = Instant::now();
        let mut seen = Err(io::Error::other("No confirmed TCP delivery"));
        let exchange = media_check::media_exchange(
            async |client| media_check::fetch_site(client, &mut progress, site).await,
            async |mut stream| {
                let record = read_hello(&mut stream).await?;
                let delivered = observer
                    .deliver(&flow, &mut remote, &record, trial, site)
                    .await;
                let close = observer.finish_transmit();
                seen = close.and(delivered);
                if seen.is_err() {
                    return Err(io::Error::other("Media engine delivery failed"));
                }
                copy_bidirectional(&mut stream, &mut remote).await?;
                Ok(())
            },
        );
        let result = interruptible(cancel, async {
            Ok(timeout(Duration::from_secs(8), exchange).await)
        })
        .await;
        let elapsed = start.elapsed();
        let tcp = crate::relay::socket_observer::Snapshot::sample(start, &remote.split().0)
            .report("engine");
        observer.finish_transmit()?;
        let stats = observer.inbound(&flow);
        observer.close()?;
        let _ = writeln!(io::stderr(), "{} | {}", stats?, tcp);
        let response = result?.unwrap_or_else(|_| Err(progress.deadline_error()));
        seen?;
        Ok(Sample { elapsed, response })
    };
    let transfer = async {
        base.unchanged(None)?;
        owner.running()?;
        let open = interruptible(cancel, socket.connect(peer.into()));
        let result = purpose.sample(open, MEDIA_CONNECT, connected).await;
        // A failed TCP open may be a sample, but losing the owner is fatal.
        owner.running()?;
        result
    }
    .await;
    owner.close()?;
    drop(reservation);
    transfer
}

async fn probe_once(
    dir: &Path,
    base: &Baseline,
    peer: SocketAddrV4,
    cancel: &AtomicBool,
    trial: super::Trial,
    probe: Probe,
) -> io::Result<Sample> {
    match probe {
        Probe::Relay => {
            let socket = base.uplink.tcp_socket(peer)?;
            interruptible(
                cancel,
                media_series::ordinary_sample(
                    socket.connect(peer.into()),
                    MEDIA_CONNECT,
                    async |remote| sample_connected(peer, remote, probe).await,
                ),
            )
            .await
        }
        Probe::Engine => {
            measure(
                dir,
                base,
                peer,
                cancel,
                trial,
                ProbePurpose::Comparison,
                Site::Cdn,
            )
            .await
        }
        _ => Err(io::Error::other("Unexpected media engine comparison leg")),
    }
}

// Keep a handle only for this disposable probe. On cancellation or a
// truncated response, close our pending public GET promptly instead of
// routing while its socket is still waiting for a peer FIN. A successful
// response keeps normal TCP shutdown semantics.
struct PendingProbe(Option<socket2::Socket>);
impl Drop for PendingProbe {
    fn drop(&mut self) {
        if let Some(socket) = &self.0 {
            let _ = socket.set_linger(Some(Duration::ZERO));
        }
    }
}

async fn ordinary(
    base: &Baseline,
    peer: SocketAddrV4,
    cancel: &AtomicBool,
    site: Site,
) -> io::Result<Sample> {
    let socket = base.uplink.tcp_socket(peer)?;
    let result = interruptible(
        cancel,
        media_series::ordinary_sample(socket.connect(peer.into()), MEDIA_CONNECT, async |remote| {
            let mut probe = PendingProbe(Some(socket2::SockRef::from(&remote).try_clone()?));
            let sample = sample_site(peer, remote, Probe::Relay, site).await?;
            if sample.response.is_ok() {
                probe.0 = None;
            }
            Ok(sample)
        }),
    )
    .await?;
    let _ = writeln!(
        io::stderr(),
        "Public sticker Relay {} ms verified={}",
        result.elapsed.as_millis(),
        result.response.is_ok()
    );
    Ok(result)
}

// This capability never outlives the internal public trial. Neither the
// ordinary system mode nor a request from a browser can construct it.
pub(crate) struct Verified {
    strategies: super::Strategies,
    dir: std::path::PathBuf,
    index: u32,
    start: Instant,
    // WinDivert's pinned DLL must be unloaded before the next open.
    // Only the initial writes need the lock, not the responses.
    handshake: tokio::sync::Mutex<()>,
}
pub(crate) struct Lease(Owner);

impl Lease {
    pub(crate) fn close(mut self) -> io::Result<()> {
        let alive = self.0.running();
        let cleanup = self.0.close();
        cleanup.and(alive)
    }
}

async fn select_one(
    dir: &Path,
    base: &Baseline,
    peer: SocketAddrV4,
    cancel: &AtomicBool,
    site: Site,
    active: &tokio::sync::Mutex<bool>,
    plan: super::ProbePlan,
) -> io::Result<(Option<super::Trial>, Duration, Instant)> {
    let check = || {
        let routes = base.unchanged(None);
        let stopped = driver::absent();
        routes?;
        stopped?;
        cancelled(cancel)
    };
    cancelled(cancel)?;
    let started = Instant::now();
    let result = super::choose_with_gate(
        Box::pin(ordinary(base, peer, cancel, site)),
        async |trial| {
            check()?;
            if trial == super::Trial::Flight {
                writeln!(
                    io::stderr(),
                    "TLS trial based on zapret v72.9\n{}",
                    super::flight::NOTICE
                )?;
            }
            let result = Box::pin(measure(
                dir,
                base,
                peer,
                cancel,
                trial,
                ProbePurpose::Selection,
                site,
            ))
            .await;
            check()?;
            let sample = result?;
            let _ = writeln!(
                io::stderr(),
                "Public sticker {trial:?} {} ms verified={}",
                sample.elapsed.as_millis(),
                sample.response.is_ok()
            );
            Ok(sample)
        },
        plan,
        active,
    )
    .await;
    let (choice, elapsed) = result?;
    cancelled(cancel)?;
    let _ = writeln!(
        io::stderr(),
        "Public sticker selection {} ms {site:?} relay head start {} ms first {:?}",
        started.elapsed().as_millis(),
        plan.head_start.as_millis(),
        plan.trials[0]
    );
    Ok((choice, elapsed, Instant::now()))
}

pub(crate) async fn select(
    dir: &Path,
    base: &Baseline,
    endpoints: &[super::Endpoint],
    cancel: &AtomicBool,
) -> io::Result<Option<(Verified, Lease)>> {
    let peers = super::routes_for(endpoints)?;
    if !base
        .prefixes
        .iter()
        .copied()
        .eq(peers.iter().map(|p| crate::routes::Net(*p.ip(), 32)))
    {
        return Err(io::Error::other("Media selection outside trial routes"));
    }
    let check = || {
        let routes = base.unchanged(None);
        let stopped = driver::absent();
        super::finish_batch(vec![routes, stopped], cancelled(cancel)).map(|_| ())
    };
    let mut strategies = super::Strategies::default();
    let mut first_verified: Option<Instant> = None;
    let active = tokio::sync::Mutex::new(true);
    let selection_start = Instant::now();
    // Let two ordinary head starts overlap without leaving any background
    // worker on error. Use join, never try_join, to await both cleanups.
    for batch in endpoints.chunks(2) {
        check()?;
        // Do not store two inline chains of TLS futures inside join!.
        // The native x64 entry thread has a 1 MiB stack, also used by
        // the executor, Windows and the certificate provider.
        let one = |(site, peer)| {
            Box::pin(select_one(
                dir,
                base,
                peer,
                cancel,
                site,
                &active,
                strategies.plan(site),
            ))
        };
        let results = match *batch {
            [a, b] => {
                let (x, y) = tokio::join!(one(a), one(b));
                vec![x, y]
            }
            [a] => vec![one(a).await],
            _ => return Err(io::ErrorKind::InvalidInput.into()),
        };
        let results = super::finish_batch(results, check())?;
        let earliest = results
            .iter()
            .map(|(_, _, instant)| *instant)
            .min()
            .ok_or(io::ErrorKind::InvalidData)?;
        let first = first_verified.get_or_insert(earliest);
        *first = (*first).min(earliest);
        if first.elapsed() >= Duration::from_secs(9) {
            return Err(io::Error::other("Stale public media selection"));
        }
        for (&endpoint, (selected, elapsed, _)) in batch.iter().zip(results) {
            let name = match selected {
                None => "Relay",
                Some(super::Trial::Flight) => "Flight",
                Some(super::Trial::Original) => "Original",
            };
            let _ = writeln!(io::stdout(), "Selected public media strategy {name}");
            strategies.record(endpoint, selected, elapsed);
        }
    }
    let _ = writeln!(
        io::stderr(),
        "Public sticker selection total {} ms",
        selection_start.elapsed().as_millis()
    );
    let idle_start = Instant::now();
    interruptible(
        cancel,
        super::wait_idle(|| base.check_stickers_idle(), Duration::from_secs(12)),
    )
    .await?;
    check()?;
    let _ = writeln!(
        io::stderr(),
        "Public sticker idle after {} ms",
        idle_start.elapsed().as_millis()
    );
    let ordinary_only = strategies.all_relay(endpoints)?;
    if endpoints.first().map(|e| e.0) != endpoints.last().map(|e| e.0) {
        for site in [Site::Cdn, Site::Mirror] {
            let label = super::label(site);
            let preferred = strategies
                .preferred(site)
                .ok_or(io::ErrorKind::InvalidData)?;
            writeln!(
                io::stdout(),
                "Adaptive desktop preferred {label} {}",
                preferred.ip()
            )?;
        }
    }
    if ordinary_only {
        return Ok(None);
    }
    let start = first_verified.ok_or(io::ErrorKind::InvalidInput)?;
    if start.elapsed() >= Duration::from_secs(36) {
        return Err(io::Error::other("Expired public media selection"));
    }
    let mut owner = Owner::start(dir)?;
    owner.running()?;
    Ok(Some((
        Verified {
            strategies,
            dir: dir.to_owned(),
            index: base.uplink.index(),
            start,
            handshake: tokio::sync::Mutex::new(()),
        },
        Lease(owner),
    )))
}

impl Verified {
    pub(crate) fn strategy(&self, peer: super::Endpoint) -> Option<super::Trial> {
        self.strategies.trial(peer)
    }

    pub(crate) fn covers_window(&self, window: Duration) -> bool {
        self.start.elapsed().saturating_add(window) < Duration::from_secs(36)
    }
    pub(crate) async fn relay(
        &self,
        uplink: &crate::uplink::Uplink,
        (site, peer): super::Endpoint,
        mut stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
        connected: impl FnOnce(),
    ) -> io::Result<()> {
        let trial = self
            .strategy((site, peer))
            .ok_or_else(|| io::Error::other("Unverified Discord peer"))?;
        if uplink.index() != self.index || self.start.elapsed() >= Duration::from_secs(36) {
            return Err(io::Error::other("Expired or mismatched media result"));
        }
        // Never reuse the speculative connection. Only an exclusively
        // bound socket with the measured peer on the same uplink qualifies.
        let (reservation, source) = uplink.reserve_check(peer)?;
        let local = reservation
            .local_addr()?
            .as_socket_ipv4()
            .ok_or(io::ErrorKind::InvalidInput)?;
        let flow = Flow::new(self.index, source, local, peer)?;
        let socket = TcpSocket::from_std_stream(reservation.try_clone()?.into());
        let mut remote = timeout(MEDIA_CONNECT, socket.connect(peer.into())).await??;
        if remote.local_addr()? != SocketAddr::V4(local)
            || remote.peer_addr()? != SocketAddr::V4(peer)
        {
            return Err(io::Error::other("Verified media socket mismatch"));
        }
        remote.set_nodelay(true)?;
        let record = timeout(Duration::from_secs(2), read_hello(&mut stream)).await??;
        let handshake = self.handshake.lock().await;
        if self.start.elapsed() >= Duration::from_secs(36) {
            return Err(io::Error::other("Expired media result"));
        }
        let mut observer = Observer::open(&self.dir, Some(&flow))?;
        let transfer = observer
            .deliver(&flow, &mut remote, &record, trial, site)
            .await;
        observer.close()?;
        drop(handshake);
        transfer?;
        drop(reservation);
        connected();
        copy_bidirectional(&mut stream, &mut remote).await?;
        Ok(())
    }
}
async fn read_hello(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let mut header = [0; 5];
    stream.read_exact(&mut header).await?;
    let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
    if !(4..=16384).contains(&len) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut record = header.to_vec();
    record.resize(5 + len, 0);
    stream.read_exact(&mut record[5..]).await?;
    Ok(record)
}
