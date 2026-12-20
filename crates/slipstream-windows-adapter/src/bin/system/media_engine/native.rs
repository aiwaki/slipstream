mod session;
pub(crate) use session::{begin_desktop_media, SessionLink};

use super::{
    cancelled, continuity::DeliveryError, driver, interruptible, observe::Observer, owner::Owner,
    Decision, Flow, PendingProbe, ProbePurpose,
};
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

// The initial selection sees the original routes. Session probes must
// verify the complete installed set as well as the physical uplink.
#[derive(Clone, Copy)]
struct ProbeRoutes<'a> {
    base: &'a Baseline,
    active: Option<u32>,
    desktop: bool,
}
impl<'a> ProbeRoutes<'a> {
    fn preflight(base: &'a Baseline) -> Self {
        Self {
            base,
            active: None,
            desktop: false,
        }
    }

    fn check(self) -> io::Result<()> {
        self.base.unchanged(self.active)
    }

    fn socket_failure(self, failure: DeliveryError) -> io::Result<Sample> {
        match failure {
            DeliveryError::SocketFailure(error) if self.desktop => {
                Ok(Sample::new(Duration::ZERO, Err(error)))
            }
            other => Err(other.into()),
        }
    }
}

async fn measure(
    dir: &Path,
    routes: ProbeRoutes<'_>,
    peer: SocketAddrV4,
    cancel: &AtomicBool,
    trial: super::Trial,
    purpose: ProbePurpose,
    site: Site,
) -> io::Result<Sample> {
    let base = routes.base;
    let (reservation, source) = base.uplink.reserve_check(peer)?;
    let local = reservation
        .local_addr()?
        .as_socket_ipv4()
        .ok_or(io::ErrorKind::InvalidInput)?;
    let flow = Flow::new(base.uplink.index(), source, local, peer)?;
    let socket = TcpSocket::from_std_stream(reservation.try_clone()?.into());
    // Keep the original exclusive handle through observer and owner
    // teardown, even if the connected copy is cancelled first.
    let pending = PendingProbe(Some(reservation));
    let mut owner = Owner::start(dir)?;
    let connected = async |mut remote: tokio::net::TcpStream| {
        if let Err(error) = flow.check_socket(remote.local_addr(), remote.peer_addr()) {
            return routes.socket_failure(error);
        }
        let session = crate::relay::Session::new(SocketAddr::from(([127, 0, 0, 1], 0)), "", None);
        let policy = session
            .classify(site.host())
            .filter(crate::adaptive::discord_asset)
            .ok_or_else(|| io::Error::other("Discord media policy unavailable"))?;
        if let Err(error) = crate::relay::configure_engine_delivery(&remote, &policy, site.host()) {
            return routes.socket_failure(DeliveryError::socket(error));
        }
        let mut observer = Observer::open(dir, Some(&flow))?;
        let mut progress = CheckProgress::default();
        let start = Instant::now();
        let mut seen = None;
        let exchange = media_check::media_exchange(
            async |client| media_check::fetch_site(client, &mut progress, site).await,
            async |mut stream| {
                let record = read_hello(&mut stream).await?;
                let delivered = observer
                    .deliver(&flow, &mut remote, &record, trial, site)
                    .await;
                let close = observer.finish_transmit().map_err(DeliveryError::from);
                seen = Some(close.and(delivered));
                if matches!(seen, Some(Err(_))) {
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
        // Stamp the outcome now. Still finish the observer before
        // propagating any failure, including cancellation.
        let sample = result.map(|response| {
            Sample::new(
                start.elapsed(),
                response.unwrap_or_else(|_| Err(progress.deadline_error())),
            )
        });
        let tcp = crate::relay::socket_observer::Snapshot::sample(start, &remote.split().0)
            .report("engine");
        observer.finish_transmit()?;
        let stats = observer.inbound(&flow);
        observer.close()?;
        let _ = writeln!(io::stderr(), "{} | {}", stats?, tcp);
        super::continuity::probe_sample(routes.desktop, seen, sample)
    };
    let transfer = async {
        routes.check()?;
        owner.running()?;
        let open = interruptible(cancel, socket.connect(peer.into()));
        let result = purpose.sample(open, MEDIA_CONNECT, connected).await;
        // A failed TCP open may be a sample, but losing the owner is fatal.
        owner.running()?;
        result
    }
    .await;
    let cleanup = owner.close();
    let result = pending.finish(transfer);
    cleanup?;
    result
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
                ProbeRoutes::preflight(base),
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

async fn ordinary(
    routes: ProbeRoutes<'_>,
    peer: SocketAddrV4,
    cancel: &AtomicBool,
    site: Site,
) -> io::Result<Sample> {
    let socket = routes.base.uplink.tcp_socket(peer)?;
    let result = interruptible(
        cancel,
        media_series::ordinary_sample(socket.connect(peer.into()), MEDIA_CONNECT, async |remote| {
            let pending = PendingProbe(Some(socket2::SockRef::from(&remote).try_clone()?));
            let sample = sample_site(peer, remote, Probe::Relay, site)
                .await
                .or_else(|error| routes.socket_failure(DeliveryError::socket(error)));
            pending.finish(sample)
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
    session: bool,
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
    routes: ProbeRoutes<'_>,
    peer: SocketAddrV4,
    cancel: &AtomicBool,
    site: Site,
    active: &tokio::sync::Mutex<bool>,
    plan: super::ProbePlan,
) -> io::Result<super::Selection> {
    let check = || {
        let routes = routes.check();
        let stopped = driver::absent();
        routes?;
        stopped?;
        cancelled(cancel)
    };
    cancelled(cancel)?;
    routes.check()?;
    let started = Instant::now();
    let result = super::choose_with_gate(
        Box::pin(ordinary(routes, peer, cancel, site)),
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
                routes,
                peer,
                cancel,
                trial,
                ProbePurpose::Selection,
                site,
            ))
            .await;
            // A simultaneous stop must not replace a failed owner cleanup.
            let mut checked = super::finish_batch(vec![result], check())?;
            let sample = checked.pop().ok_or(io::ErrorKind::InvalidData)?;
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
    let selection = result?;
    cancelled(cancel)?;
    let _ = writeln!(
        io::stderr(),
        "Public sticker selection {} ms {site:?} relay head start {} ms first {:?}",
        started.elapsed().as_millis(),
        plan.head_start.as_millis(),
        plan.trials[0]
    );
    Ok(selection)
}

pub(crate) async fn select(
    dir: &Path,
    base: &Baseline,
    endpoints: &[super::Endpoint],
    cancel: &AtomicBool,
    session: bool,
) -> io::Result<(Verified, Option<Lease>)> {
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
    let active = tokio::sync::Mutex::new(true);
    let selection_start = Instant::now();
    let (strategies, start) = super::schedule::qualify(
        endpoints,
        |(site, peer), plan| {
            // Keep the TLS state off the native x64 entry stack.
            Box::pin(select_one(
                dir,
                ProbeRoutes::preflight(base),
                peer,
                cancel,
                site,
                &active,
                plan,
            ))
        },
        check,
        Instant::now,
    )
    .await?;
    let ordinary_only = strategies.all_relay(endpoints)?;
    for &endpoint in endpoints {
        let name = match strategies
            .decision(endpoint)
            .ok_or(io::ErrorKind::InvalidData)?
        {
            Decision::Relay => "Relay",
            Decision::Engine(super::Trial::Flight) => "Flight",
            Decision::Engine(super::Trial::Original) => "Original",
        };
        let _ = writeln!(io::stdout(), "Selected public media strategy {name}");
    }
    let _ = writeln!(
        io::stderr(),
        "Public sticker selection total {} ms",
        selection_start.elapsed().as_millis()
    );
    let idle_start = Instant::now();
    let deferred = interruptible(
        cancel,
        super::prepare_adapter(session, || base.check_stickers_idle(), start, Instant::now),
    )
    .await?;
    check()?;
    let _ = writeln!(
        io::stderr(),
        "Public sticker idle check {} ms deferred={deferred} proof_age_ms={}",
        idle_start.elapsed().as_millis(),
        start.elapsed().as_millis()
    );
    super::window_deadline(start, Instant::now())?;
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
    super::window_deadline(start, Instant::now())?;
    // Session handshakes use short-lived owners on a separate worker.
    let lease = if ordinary_only || session {
        None
    } else {
        let mut owner = Owner::start(dir)?;
        owner.running()?;
        Some(Lease(owner))
    };
    Ok((
        Verified {
            strategies,
            dir: dir.to_owned(),
            index: base.uplink.index(),
            start,
            handshake: tokio::sync::Mutex::new(()),
            session,
        },
        lease,
    ))
}

impl Verified {
    pub(crate) fn decision(
        &self,
        peer: super::Endpoint,
        uplink: &crate::uplink::Uplink,
    ) -> io::Result<Decision> {
        if self.session {
            return Err(io::Error::other("Missing live session admission"));
        }
        self.strategies
            .admit(peer, self.index, uplink.index(), self.start, Instant::now())
    }

    pub(crate) async fn wait_session_idle(
        &self,
        base: &Baseline,
        tun: u32,
        cancel: &AtomicBool,
    ) -> io::Result<Instant> {
        if !self.session || self.index != base.uplink.index() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let since = Instant::now();
        let mut busy = 0u32;
        let result = interruptible(
            cancel,
            super::session_idle(
                self.start,
                || base.before_routes(tun),
                || {
                    let snapshot = base.check_stickers_idle();
                    if matches!(&snapshot, Err(e) if e.kind() == io::ErrorKind::AddrInUse) {
                        busy += 1;
                    }
                    snapshot
                },
                Instant::now,
            ),
        )
        .await;
        let _ = writeln!(
            io::stderr(),
            "Discord session before routes proof_age_ms={} busy={busy} wait_ms={}",
            since.saturating_duration_since(self.start).as_millis(),
            since.elapsed().as_millis()
        );
        let checks = result?;
        writeln!(
            io::stdout(),
            "Discord session idle checks {checks} elapsed {} ms",
            since.elapsed().as_millis()
        )?;
        // The final DNS check spends the same budget as the idle check.
        Ok(self.start)
    }

    pub(crate) fn deadline(&self, now: Instant) -> io::Result<Instant> {
        super::window_deadline(self.start, now)
    }

    pub(crate) async fn relay(
        &self,
        uplink: &crate::uplink::Uplink,
        (site, peer): super::Endpoint,
        policy: &slipstream_core::routing_policy::RoutePolicyResult,
        mut stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
        connected: impl FnOnce(),
    ) -> io::Result<()> {
        let Decision::Engine(trial) = self.decision((site, peer), uplink)? else {
            return Err(io::Error::other("Ordinary relay selected"));
        };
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
        crate::relay::configure_engine_delivery(&remote, policy, site.host())?;
        let record = timeout(Duration::from_secs(2), read_hello(&mut stream)).await??;
        let handshake = self.handshake.lock().await;
        if self.start.elapsed() >= super::SELECTION_LIFETIME {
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
