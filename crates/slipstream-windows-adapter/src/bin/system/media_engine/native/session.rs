//! Dedicated owner for the private, fixed-duration Discord session.
//! A connection may stop waiting at any time. Only the owner can finish
//! an active measurement or delivery, and must report cleanup to the pump.
use super::*;
use crate::media_engine::{
    continuity::{finish_delivery, next_request, renew_pending, Book, Ticket, WriteResets},
    DiscordOrigins, Endpoint,
};
use crate::runtime::wintun_media;
use crate::uplink::Uplink;
use std::{sync::Arc, thread};
use tokio::{
    net::TcpStream,
    sync::{mpsc, oneshot},
};

const DURATION: Duration = Duration::from_secs(90);

enum Request {
    Select(Endpoint, oneshot::Sender<Ticket>),
    Confirm(Ticket, oneshot::Sender<io::Result<()>>),
    Deliver {
        ticket: Ticket,
        flow: Flow,
        remote: TcpStream,
        record: Vec<u8>,
        reply: oneshot::Sender<io::Result<TcpStream>>,
    },
}

#[derive(Clone)]
pub(crate) struct SessionLink {
    selects: mpsc::Sender<Request>,
    handoffs: mpsc::Sender<Request>,
}

fn stopped() -> io::Error {
    io::Error::other("Discord session worker stopped")
}

impl SessionLink {
    pub(crate) fn check(&self) -> io::Result<()> {
        if self.selects.is_closed() || self.handoffs.is_closed() {
            Err(stopped())
        } else {
            Ok(())
        }
    }

    pub(crate) async fn open(
        &self,
        uplink: &Uplink,
        endpoint: Endpoint,
        policy: &slipstream_core::routing_policy::RoutePolicyResult,
        stream: &mut (impl tokio::io::AsyncRead + Unpin),
    ) -> io::Result<(TcpStream, Decision)> {
        let (tx, rx) = oneshot::channel();
        self.selects
            .send(Request::Select(endpoint, tx))
            .await
            .map_err(|_| stopped())?;
        let ticket = rx.await.map_err(|_| stopped())?;
        let (_, peer) = endpoint;
        ticket.check(endpoint, uplink.index(), Instant::now())?;
        let remote = match ticket.decision {
            Decision::Relay => {
                let remote = timeout(MEDIA_CONNECT, uplink.tcp(peer)).await??;
                // A later caller could have replaced the decision during TCP open.
                let (reply, confirmed) = oneshot::channel();
                self.handoffs
                    .send(Request::Confirm(ticket, reply))
                    .await
                    .map_err(|_| stopped())?;
                confirmed.await.map_err(|_| stopped())??;
                remote
            }
            Decision::Engine(_) => {
                let (reservation, source) = uplink.reserve_check(peer)?;
                let local = reservation
                    .local_addr()?
                    .as_socket_ipv4()
                    .ok_or(io::ErrorKind::InvalidInput)?;
                let flow = Flow::new(uplink.index(), source, local, peer)?;
                let socket = TcpSocket::from_std_stream(reservation.into());
                let remote = timeout(MEDIA_CONNECT, socket.connect(peer.into())).await??;
                crate::relay::configure_engine_delivery(&remote, policy, endpoint.0.host())?;
                let record = timeout(Duration::from_secs(2), read_hello(stream)).await??;
                let (reply, delivered) = oneshot::channel();
                self.handoffs
                    .send(Request::Deliver {
                        ticket,
                        flow,
                        remote,
                        record,
                        reply,
                    })
                    .await
                    .map_err(|_| stopped())?;
                delivered.await.map_err(|_| stopped())??
            }
        };
        if remote.peer_addr()? != SocketAddr::V4(peer) {
            return Err(io::Error::other("Unexpected Discord upstream"));
        }
        ticket.check_handoff(endpoint, uplink.index(), Instant::now())?;
        Ok((remote, ticket.decision))
    }
}

pub(crate) struct Worker {
    link: SessionLink,
    deadline: Instant,
    cancel: Arc<AtomicBool>,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<io::Result<()>>>,
}

impl Worker {
    pub(crate) fn deadline(&self) -> Instant {
        self.deadline
    }
    pub(crate) fn link(&self) -> SessionLink {
        self.link.clone()
    }

    fn join(&mut self) -> io::Result<()> {
        self.cancel.store(true, Ordering::Relaxed);
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        let Some(worker) = self.thread.take() else {
            return Ok(());
        };
        let result = worker.join().unwrap_or_else(|_| Err(stopped()));
        crate::runtime::with_cleanup(result, driver::absent(), "Discord session driver")
    }
    pub(crate) fn finish(mut self) -> io::Result<()> {
        self.join()
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        if let Err(err) = self.join() {
            let _ = writeln!(io::stderr(), "Discord session cleanup: {err}");
        }
    }
}

struct Active {
    base: Baseline,
    tun: u32,
    dir: std::path::PathBuf,
    media: Vec<Endpoint>,
    origins: DiscordOrigins,
    book: Book,
    cancel: Arc<AtomicBool>,
    renewed: [u32; 2],
    write_resets: WriteResets,
}

impl Verified {
    pub(crate) fn is_session(&self) -> bool {
        self.session
    }
    pub(crate) fn begin(
        self,
        base: &Baseline,
        tun: u32,
        origins: &DiscordOrigins,
    ) -> io::Result<Worker> {
        if !self.session || !origins.enabled() || self.index != base.uplink.index() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut media: Vec<_> = self
            .strategies
            .verified
            .iter()
            .map(|p| p.endpoint)
            .collect();
        media.sort_unstable();
        if !base.prefixes.iter().copied().eq(origins
            .routes(&media)?
            .into_iter()
            .map(|p| crate::routes::Net(*p.ip(), 32)))
        {
            return Err(io::Error::other("Discord session scope changed"));
        }
        base.unchanged(Some(tun))?;
        driver::absent()?;
        let now = Instant::now();
        self.deadline(now)?;
        let deadline = now + DURATION;
        // At most one pending operation per flow. Backpressure here
        // affects new media opens only, never the adapter packet loop.
        // Reserve half of the same bounded queue budget for sockets
        // that have already connected. Keep one serialized driver owner.
        let (selects, requests) = mpsc::channel(16);
        let (handoffs, connected) = mpsc::channel(16);
        let (stop, shutdown) = oneshot::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let mut state = Active {
            base: base.clone(),
            tun,
            dir: self.dir,
            media,
            origins: origins.clone(),
            book: Book::new(self.strategies, self.index, deadline),
            cancel: cancel.clone(),
            renewed: [0; 2],
            write_resets: WriteResets::default(),
        };
        let worker = thread::Builder::new()
            .name("discord-media".into())
            .stack_size(4 * 1024 * 1024)
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                let result = runtime.block_on(state.run(requests, connected, shutdown));
                crate::media_engine::continuity::finish_request(
                    result,
                    state.cancel.load(Ordering::Relaxed),
                )?;
                state.write_resets.finish()?;
                let [cdn, mirror] = state.renewed;
                writeln!(
                    io::stderr(),
                    "Discord session fresh proofs CDN {cdn} Mirror {mirror}"
                )
            })?;
        Ok(Worker {
            link: SessionLink { selects, handoffs },
            deadline,
            cancel,
            stop: Some(stop),
            thread: Some(worker),
        })
    }
}

impl Active {
    async fn run(
        &mut self,
        mut requests: mpsc::Receiver<Request>,
        mut connected: mpsc::Receiver<Request>,
        mut stop: oneshot::Receiver<()>,
    ) -> io::Result<()> {
        let mut deferred = None;
        while let Some(request) =
            next_request(&mut deferred, &mut requests, &mut connected, &mut stop).await?
        {
            match request {
                Request::Confirm(ticket, reply) if !reply.is_closed() => {
                    self.base.unchanged(Some(self.tun))?;
                    let _ = reply.send(self.book.validate(ticket, Instant::now()));
                }
                Request::Select(endpoint, reply) if !reply.is_closed() => {
                    self.select(endpoint, reply, &mut requests, &mut deferred)
                        .await?;
                }
                Request::Deliver {
                    ticket,
                    flow,
                    mut remote,
                    record,
                    reply,
                } if !reply.is_closed() => {
                    // A refresh may have won while this TCP socket was
                    // opening. Reject only that flow before starting an owner.
                    if let Err(error) = self.book.validate(ticket, Instant::now()) {
                        let _ = reply.send(Err(error));
                        continue;
                    }
                    let admission = self
                        .deliver(ticket, flow, &mut remote, &record, &reply)
                        .await?;
                    let _ = reply.send(admission.map(|_| remote));
                }
                _ => {}
            }
        }
        Ok(())
    }

    async fn verify_scope(&self) -> io::Result<()> {
        let (current, origins) = interruptible(&self.cancel, async {
            tokio::try_join!(
                wintun_media::endpoints(&[Site::Cdn, Site::Mirror]),
                wintun_media::origins(true)
            )
        })
        .await?;
        if current != self.media || origins != self.origins {
            return Err(io::Error::other("Discord session DNS answers changed"));
        }
        self.base.unchanged(Some(self.tun))
    }

    async fn select(
        &mut self,
        endpoint: Endpoint,
        reply: oneshot::Sender<Ticket>,
        requests: &mut mpsc::Receiver<Request>,
        deferred: &mut Option<Request>,
    ) -> io::Result<()> {
        if let Some(ticket) = self.book.current(endpoint, Instant::now())? {
            let _ = reply.send(ticket);
            return Ok(());
        }
        // Pair only adjacent, already queued requests. The handoff queue
        // is independent and has priority again after this batch.
        let next = match requests.try_recv() {
            Ok(Request::Select(peer, tx)) if !tx.is_closed() => {
                if self.book.current(peer, Instant::now())?.is_some() {
                    // Its ticket might age out during the other probe.
                    // Re-evaluate it after any queued socket handoffs.
                    *deferred = Some(Request::Select(peer, tx));
                    None
                } else {
                    Some((peer, tx))
                }
            }
            Ok(Request::Select(..)) | Err(_) => None,
            Ok(_) => return Err(stopped()),
        };
        self.verify_scope().await?;
        let routes = ProbeRoutes {
            base: &self.base,
            active: Some(self.tun),
        };
        // Ordinary checks may overlap. Both alternatives share one
        // driver gate, exactly as during initial qualification.
        let gate = tokio::sync::Mutex::new(true);
        let started = Instant::now();
        let samples = renew_pending(
            endpoint,
            next.as_ref().map(|(peer, _)| *peer),
            |(site, peer)| {
                Box::pin(select_one(
                    &self.dir,
                    routes,
                    peer,
                    &self.cancel,
                    site,
                    &gate,
                    self.book.plan(site),
                ))
            },
            async {
                let absent = driver::absent();
                let scope = self.verify_scope().await;
                crate::runtime::with_cleanup(scope, absent, "Discord renewal driver")
            },
        )
        .await?;
        let now = Instant::now();
        let _ = writeln!(
            io::stderr(),
            "Discord session renewed {} in {} ms",
            samples.len(),
            started.elapsed().as_millis()
        );
        for (key, sample) in samples {
            self.book.record(key, sample, now)?;
            self.renewed[usize::from(key.0 == Site::Mirror)] += 1;
        }
        // A duplicate shares a proof only for the exact same name and
        // address. No ticket is handed out until both checks have drained.
        for (key, tx) in std::iter::once((endpoint, reply)).chain(next) {
            let _ = tx.send(self.book.current(key, now)?.ok_or_else(stopped)?);
        }
        Ok(())
    }

    async fn deliver(
        &mut self,
        ticket: Ticket,
        flow: Flow,
        remote: &mut TcpStream,
        record: &[u8],
        reply: &oneshot::Sender<io::Result<TcpStream>>,
    ) -> io::Result<io::Result<()>> {
        let Decision::Engine(trial) = ticket.decision else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        let (site, peer) = ticket.endpoint;
        if flow.peer != peer
            || flow.index != self.base.uplink.index()
            || remote.local_addr()? != SocketAddr::V4(flow.local)
            || remote.peer_addr()? != SocketAddr::V4(peer)
        {
            return Err(io::Error::other("Session media socket mismatch"));
        }
        let mut admission = Ok(());
        cancelled(&self.cancel)?;
        self.base.unchanged(Some(self.tun))?;
        driver::absent()?;
        let mut owner = Owner::start(&self.dir)?;
        let result = async {
            owner.running()?;
            if reply.is_closed() {
                return Ok(());
            }
            self.base.unchanged(Some(self.tun))?;
            let mut observer = Observer::open(&self.dir, Some(&flow))?;
            let sent = async {
                admission = self.book.validate(ticket, Instant::now());
                cancelled(&self.cancel)?;
                if admission.is_err() || reply.is_closed() {
                    return Ok(());
                }
                // The socket remains registered with the packet-pump runtime.
                // Its reactor need not keep running while the worker drains.
                let write = timeout(
                    Duration::from_secs(5),
                    observer.deliver(&flow, remote, record, trial, site),
                )
                .await?;
                self.write_resets.scope_send(write, &mut admission)
            }
            .await;
            crate::runtime::with_cleanup(sent, observer.close(), "Session observer")?;
            owner.running()
        }
        .await;
        let session = crate::runtime::with_cleanup(result, owner.close(), "Session owner");
        finish_delivery(admission, session)
    }
}
