//! A session may renew two queued endpoints with one driver owner. A new
//! connection needs a fresh proof, while an admitted handshake has a short
//! margin for its TCP open and owner startup.
use super::{
    Decision, Endpoint, NoVerifiedSelection, Proof, ProofHealth, Sample, Selection, Site,
    Strategies, MAX_MEDIA_PEERS, SELECTION_LIFETIME,
};
use std::time::{Duration, Instant};
use std::{io, net::SocketAddr};

pub(super) const SESSION_WINDOW: Duration = Duration::from_secs(90);
const REFRESH_AFTER: Duration = Duration::from_secs(26);

// Driver calls can surface the same OS error as a TCP socket. Only a
// socket operation can establish that a failure belongs to a single stream.
#[derive(Debug)]
pub(super) enum DeliveryError {
    SocketReset(io::Error),
    SocketFailure(io::Error),
    Session(io::Error),
}

impl From<io::Error> for DeliveryError {
    fn from(error: io::Error) -> Self {
        Self::Session(error)
    }
}

impl From<DeliveryError> for io::Error {
    fn from(error: DeliveryError) -> Self {
        match error {
            DeliveryError::Session(e)
            | DeliveryError::SocketReset(e)
            | DeliveryError::SocketFailure(e) => e,
        }
    }
}

impl DeliveryError {
    pub(super) fn socket(error: io::Error) -> Self {
        use io::ErrorKind::*;
        match error.kind() {
            ConnectionReset | ConnectionAborted | BrokenPipe | NotConnected | TimedOut
            | WriteZero => Self::SocketFailure(error),
            _ => Self::Session(error),
        }
    }

    pub(super) fn write(error: io::Error) -> Self {
        // Only a reset on a write counts in the fixed diagnostic.
        if error.kind() == io::ErrorKind::ConnectionReset {
            Self::SocketReset(error)
        } else {
            Self::socket(error)
        }
    }
}

impl super::Flow {
    // A disconnected socket can lose its peer while queued for the owner.
    // An actual address mismatch still invalidates the entire session.
    pub(super) fn check_socket(
        &self,
        local: io::Result<SocketAddr>,
        peer: io::Result<SocketAddr>,
    ) -> Result<(), DeliveryError> {
        if local.map_err(DeliveryError::socket)? != self.local.into()
            || peer.map_err(DeliveryError::socket)? != self.peer.into()
        {
            return Err(io::Error::other("Media engine socket mismatch").into());
        }
        Ok(())
    }
}

// A tray probe uses a disposable socket. A failed write must never vote for
// this candidate, even if the response verifier returned first. Driver errors
// (including a failed transmit close) take precedence over a concurrent stop.
pub(super) fn probe_sample(
    desktop: bool,
    delivery: Option<Result<(), DeliveryError>>,
    sample: io::Result<Sample>,
) -> io::Result<Sample> {
    match delivery {
        Some(Ok(())) => sample,
        Some(Err(DeliveryError::SocketReset(error) | DeliveryError::SocketFailure(error)))
            if desktop =>
        {
            let mut sample = sample?;
            sample.response = Err(error);
            Ok(sample)
        }
        Some(Err(error)) => Err(error.into()),
        None => {
            let sample = sample?;
            if desktop
                && matches!(&sample.response, Err(error) if error.kind() == io::ErrorKind::TimedOut)
            {
                return Ok(sample);
            }
            Err(io::Error::other("No confirmed TCP delivery"))
        }
    }
}

// The caller can close even after the oneshot accepts the reply. Record
// every reset here, independent of whether the caller consumes that reply.
#[derive(Default)]
pub(super) struct WriteResets(u64);

impl WriteResets {
    pub(super) fn scope_send(
        &mut self,
        sent: Result<(), DeliveryError>,
        admission: &mut io::Result<()>,
        desktop: bool,
        health: Option<&ProofHealth>,
    ) -> io::Result<()> {
        match sent {
            Err(DeliveryError::SocketReset(error)) => {
                if let Some(health) = health {
                    health.retire();
                }
                self.0 += 1;
                *admission = Err(error);
                Ok(())
            }
            Err(DeliveryError::SocketFailure(error)) if desktop => {
                *admission = Err(error);
                Ok(())
            }
            other => other.map_err(io::Error::from),
        }
    }

    pub(super) fn finish(self) -> io::Result<()> {
        if self.0 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                format!("Discord session media socket write resets {}", self.0),
            ));
        }
        Ok(())
    }
}

pub(super) fn finish_delivery(
    admission: io::Result<()>,
    session: io::Result<()>,
) -> io::Result<io::Result<()>> {
    match (admission, session) {
        (Err(flow), Err(fatal)) => Err(io::Error::new(
            fatal.kind(),
            format!("{flow}. Session: {fatal}"),
        )),
        (admission, status) => status.map(|_| admission),
    }
}

// Only the bare interruption from our own stop flag is expected. An OS
// error or a wrapped error can include a failed observer/owner cleanup.
pub(super) fn is_stop(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::Interrupted && e.get_ref().is_none() && e.raw_os_error().is_none()
}

pub(super) fn finish_request(result: io::Result<()>, stopping: bool) -> io::Result<()> {
    match result {
        Err(e) if stopping && is_stop(&e) => Ok(()),
        other => other,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Ticket {
    pub(crate) endpoint: Endpoint,
    pub(crate) decision: Decision,
    index: u32,
    completed_at: Instant,
    deadline: Instant,
}

impl Ticket {
    fn age(&self, now: Instant) -> io::Result<Duration> {
        if self.index == 0 || now >= self.deadline {
            return Err(io::Error::other("Inactive Discord media session"));
        }
        super::elapsed_since(self.completed_at, now)
            .ok_or_else(|| io::Error::other("Future Discord media proof"))
    }

    fn session_age(&self, endpoint: Endpoint, index: u32, now: Instant) -> io::Result<Duration> {
        if self.endpoint != endpoint || self.index != index {
            return Err(io::Error::other("Mismatched media result"));
        }
        self.age(now)
    }

    pub(crate) fn check(&self, endpoint: Endpoint, index: u32, now: Instant) -> io::Result<()> {
        if self.session_age(endpoint, index, now)? >= SELECTION_LIFETIME {
            return Err(io::Error::other("Expired media result"));
        }
        Ok(())
    }

    // Only after the worker returns a successful socket. Engine has already
    // validated and sent the hello. Cleanup can outlive that admission proof.
    // Relay still owes the first write. Both paths keep the session deadline.
    pub(crate) fn check_handoff(
        &self,
        endpoint: Endpoint,
        index: u32,
        now: Instant,
    ) -> io::Result<()> {
        match self.decision {
            Decision::Relay => self.check(endpoint, index, now),
            Decision::Engine(_) => self.session_age(endpoint, index, now).map(|_| ()),
        }
    }
}

// Never park a connected socket behind a batch of independent probes.
// Each selection creates at most one follow-up and no follow-up selects
// another endpoint, so a backlog of handoffs can only drain.
pub(super) async fn next_request<T>(
    deferred: &mut Option<T>,
    selects: &mut tokio::sync::mpsc::Receiver<T>,
    handoffs: &mut tokio::sync::mpsc::Receiver<T>,
    stop: &mut tokio::sync::oneshot::Receiver<()>,
) -> io::Result<Option<T>> {
    let next = tokio::select! {
        biased;
        _ = stop => return Ok(None),
        request = handoffs.recv() => request,
        request = async {
            match deferred.take() {
                Some(request) => Some(request),
                None => selects.recv().await,
            }
        } => request,
    };
    next.map(Some)
        .ok_or_else(|| io::Error::other("Discord session worker stopped"))
}

pub(super) struct Lookup {
    pub(super) endpoint: Endpoint,
    pub(super) reply: tokio::sync::oneshot::Sender<io::Result<Ticket>>,
    pub(super) current: std::sync::Arc<dyn Fn() -> bool + Send + Sync>,
}

impl Lookup {
    fn pending(&self) -> bool {
        !self.reply.is_closed() && (self.current)()
    }

    // Dropping an open sender would tell the caller that the worker died.
    pub(super) fn into_pending(self) -> Option<Self> {
        if self.pending() {
            return Some(self);
        }
        let _ = self.reply.send(Err(io::ErrorKind::Interrupted.into()));
        None
    }
}

pub(super) struct Batch {
    pub(super) waiters: Vec<Lookup>,
    pub(super) second: Option<Endpoint>,
}

impl Batch {
    // Never wait to fill the second lane. Limit the scan to the original
    // backlog so arriving duplicates cannot indefinitely postpone delivery.
    pub(super) fn gather(
        first: Lookup,
        book: &Book,
        queued: usize,
        mut next: impl FnMut() -> io::Result<Option<Lookup>>,
    ) -> io::Result<(Self, Option<Lookup>)> {
        let endpoint = first.endpoint;
        let mut batch = Self {
            waiters: vec![first],
            second: None,
        };
        let limit = if book.is_desktop() { queued } else { 1 };
        for _ in 0..limit {
            let Some(request) = next()? else { break };
            let Some(request) = request.into_pending() else {
                continue;
            };
            if book.current(request.endpoint, Instant::now())?.is_some() {
                // Check this cached ticket again after the probes drain
                // and after any connected sockets have been served.
                return Ok((batch, Some(request)));
            }
            if request.endpoint != endpoint {
                match batch.second {
                    Some(peer) if peer != request.endpoint => return Ok((batch, Some(request))),
                    Some(_) => {}
                    None => batch.second = Some(request.endpoint),
                }
            }
            batch.waiters.push(request);
        }
        Ok((batch, None))
    }

    pub(super) fn pending(&self, endpoint: Endpoint) -> bool {
        self.waiters
            .iter()
            .any(|q| q.endpoint == endpoint && q.pending())
    }
}

// Only requests already waiting for a fresh proof participate. Never
// hold up a single caller to fill the second slot. As in preflight,
// abandoning a sibling on error could drop a live driver operation.
pub(super) async fn renew_pending<T, F: std::future::Future<Output = io::Result<T>>>(
    first: Endpoint,
    next: Option<Endpoint>,
    probe: impl Fn(Endpoint) -> F,
    checked: impl std::future::Future<Output = io::Result<()>>,
) -> io::Result<Vec<(Endpoint, T)>> {
    let select = async |peer| probe(peer).await.map(|proof| (peer, proof));
    let results = match next {
        Some(second) if first != second => {
            let (a, b) = tokio::join!(select(first), select(second));
            vec![a, b]
        }
        _ => vec![select(first).await],
    };
    super::finish_batch(results, checked.await)
}

pub(super) enum Renewal {
    Cancelled,
    Checked(Option<Selection>),
}

// Unlike the fixed /32 diagnostic, a desktop connection supplies only one
// peer. Both DNS observations must contain that same site and address.
// The desktop resolver returns complete, validated answers.
// A DNS miss or an incomplete sample rejects the flow, never a sibling call.
#[cfg(test)]
async fn desktop_probe(
    endpoint: Endpoint,
    resolve: impl AsyncFn(Site) -> io::Result<Vec<Endpoint>>,
    probe: impl std::future::Future<Output = io::Result<Selection>>,
) -> io::Result<Option<Selection>> {
    match pending_desktop_probe(endpoint, || true, resolve, probe).await? {
        Renewal::Checked(result) => Ok(result),
        Renewal::Cancelled => unreachable!(),
    }
}

pub(super) async fn pending_desktop_probe(
    endpoint: Endpoint,
    pending: impl Fn() -> bool,
    resolve: impl AsyncFn(Site) -> io::Result<Vec<Endpoint>>,
    probe: impl std::future::Future<Output = io::Result<Selection>>,
) -> io::Result<Renewal> {
    let (site, peer) = endpoint;
    if peer.port() != 443 || !crate::public_ip(*peer.ip()) {
        return Ok(Renewal::Checked(None));
    }
    let present = async || match resolve(site).await {
        Ok(peers) => Ok(peers.contains(&endpoint)),
        Err(e) if is_stop(&e) => Err(e),
        Err(_) => Ok(false),
    };
    // Abandon an unused lookup before starting expensive work. Once
    // a candidate owns resources, always let it drain and check cleanup.
    if !pending() {
        return Ok(Renewal::Cancelled);
    }
    if !present().await? {
        return Ok(Renewal::Checked(None));
    }
    if !pending() {
        return Ok(Renewal::Cancelled);
    }
    let sample = match probe.await {
        Ok(sample) => sample,
        Err(e)
            if e.get_ref()
                .is_some_and(|inner| inner.is::<NoVerifiedSelection>()) =>
        {
            return Ok(Renewal::Checked(None));
        }
        Err(e) => return Err(e),
    };
    Ok(Renewal::Checked(present().await?.then_some(sample)))
}

pub(super) struct Book {
    // At most eight per site. The fixed diagnostic can only refresh an
    // existing slot. The tray can add a newly checked address after rotation.
    strategies: Strategies,
    index: u32,
    desktop: bool,
    // A long-running session never extends the lifetime of a single grant.
    deadline: Option<Instant>,
}

impl Book {
    pub(super) fn new(strategies: Strategies, index: u32, deadline: Option<Instant>) -> Self {
        Self {
            strategies,
            index,
            desktop: false,
            deadline,
        }
    }

    pub(super) fn desktop(index: u32) -> Self {
        Self {
            desktop: true,
            ..Self::new(Strategies::default(), index, None)
        }
    }

    pub(super) fn is_desktop(&self) -> bool {
        self.desktop
    }

    // A grant's deadline is stable across reads and concurrent handoffs.
    // Idle time cannot create a fresh grant. Only a new proof can do so.
    fn grant_deadline(&self, completed: Instant) -> Instant {
        self.deadline.unwrap_or_else(|| completed + SESSION_WINDOW)
    }

    fn ticket(&self, p: &Proof) -> Ticket {
        Ticket {
            endpoint: p.endpoint,
            decision: p.decision,
            completed_at: p.completed_at,
            index: self.index,
            deadline: self.grant_deadline(p.completed_at),
        }
    }

    // Past transfers only affect timing and order. They cannot authorize
    // a new connection or supply the result of any other peer's check.
    pub(super) fn plan(&self, site: super::Site) -> super::ProbePlan {
        self.strategies.plan(site)
    }

    pub(super) fn current(&self, endpoint: Endpoint, now: Instant) -> io::Result<Option<Ticket>> {
        let Some(proof) = self
            .strategies
            .proof(endpoint)
            .filter(|p| !p.health.retired())
        else {
            return if self.desktop {
                Ok(None)
            } else {
                Err(io::Error::other("Unverified Discord peer"))
            };
        };
        let ticket = self.ticket(proof);
        if self.deadline.is_none() && now >= ticket.deadline && ticket.index != 0 {
            return Ok(None);
        }
        Ok((ticket.age(now)? < REFRESH_AFTER).then_some(ticket))
    }

    // Both probes drain before publication. A slow sibling can consume
    // the first sample's lifetime. Retire only that exact desktop proof,
    // including any ticket still waiting for its TCP connection.
    pub(super) fn record_probe(
        &mut self,
        endpoint: Endpoint,
        outcome: Renewal,
        now: Instant,
    ) -> io::Result<bool> {
        // A cancelled refresh says nothing about a ticket already in flight.
        let Renewal::Checked(sample) = outcome else {
            return Ok(false);
        };
        if self.desktop
            && sample.is_none_or(|(_, _, completed)| {
                now.saturating_duration_since(completed) >= REFRESH_AFTER
            })
        {
            self.strategies.verified.retain(|p| p.endpoint != endpoint);
            return Ok(false);
        }
        self.record(
            endpoint,
            sample.ok_or_else(|| io::Error::other("Missing media result"))?,
            now,
        )?;
        Ok(true)
    }

    pub(super) fn record(
        &mut self,
        endpoint: Endpoint,
        sample: Selection,
        now: Instant,
    ) -> io::Result<Ticket> {
        // Keep the original timestamp even for retired proofs. A failed
        // connection cannot make an older measurement fresh again.
        let previous = self.strategies.proof(endpoint).map(|p| p.completed_at);
        if !self.desktop && previous.is_none() {
            return Err(io::Error::other("Unverified Discord peer"));
        }
        let (selected, elapsed, completed_at) = sample;
        let ticket = Ticket {
            endpoint,
            decision: selected.map_or(Decision::Relay, Decision::Engine),
            completed_at,
            index: self.index,
            deadline: self.grant_deadline(completed_at),
        };
        // Neither waiting in the queue nor finishing cleanup renews a proof.
        if previous.is_some_and(|old| completed_at <= old) || ticket.age(now)? >= REFRESH_AFTER {
            return Err(io::Error::other("Stale Discord media refresh"));
        }
        if previous.is_none() {
            // Proofs are ordered by completion. Evict only within this site,
            // so changing CDN answers cannot invalidate a mirror handoff.
            let proofs = &mut self.strategies.verified;
            let mut matching = proofs
                .iter()
                .enumerate()
                .filter(|(_, p)| p.endpoint.0 == endpoint.0);
            if let Some((oldest, _)) = matching.next() {
                if matching.count() >= MAX_MEDIA_PEERS - 1 {
                    proofs.remove(oldest);
                }
            }
        }
        self.strategies
            .record_at(endpoint, selected, elapsed, completed_at);
        Ok(ticket)
    }

    // Recheck ownership after waiting, even if the newer proof chose the
    // same strategy and the earlier ticket has time left.
    pub(super) fn validate(&self, ticket: Ticket, now: Instant) -> io::Result<Option<ProofHealth>> {
        let current = self
            .strategies
            .proof(ticket.endpoint)
            .ok_or_else(|| io::Error::other("Unverified Discord peer"))?;
        if self.ticket(current) != ticket || current.health.retired() {
            return Err(io::Error::other("Superseded Discord media proof"));
        }
        ticket.check(current.endpoint, self.index, now)?;
        Ok(self.desktop.then(|| current.health.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Site, Trial};
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV4};

    const INDEX: u32 = 7;
    const PEER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 443);
    const CDN: Endpoint = (Site::Cdn, PEER);
    const MIRROR: Endpoint = (Site::Mirror, PEER);
    const TICK: Duration = Duration::from_nanos(1);

    fn book(start: Instant) -> Book {
        let mut choices = Strategies::default();
        choices.record_at(CDN, None, Duration::ZERO, start);
        choices.record_at(MIRROR, Some(Trial::Flight), Duration::ZERO, start);
        Book::new(choices, INDEX, Some(start + SESSION_WINDOW))
    }

    #[test]
    fn desktop_key_media_write_reset_requires_new_proof_on_next_open() {
        let start = Instant::now();
        let mut book = Book::desktop(INDEX);
        let ticket = book
            .record(CDN, (Some(Trial::Flight), TICK, start), start)
            .unwrap();
        let mut resets = WriteResets::default();
        let mut admission = Ok(());
        let write = Err(DeliveryError::write(io::ErrorKind::ConnectionReset.into()));
        let health = book.validate(ticket, start).unwrap();
        resets
            .scope_send(write, &mut admission, book.is_desktop(), health.as_ref())
            .unwrap();
        assert!(admission.is_err());
        assert!(book.current(CDN, start + TICK).unwrap().is_none());
        assert!(book.validate(ticket, start + TICK).is_err());
        assert_eq!(
            resets.finish().unwrap_err().kind(),
            io::ErrorKind::ConnectionReset
        );
    }

    #[test]
    fn desktop_key_media_retirement_follows_the_proof_not_the_site_or_address() {
        let start = Instant::now();
        let second = (Site::Cdn, SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 2), 443));
        for choice in [None, Some(Trial::Flight), Some(Trial::Original)] {
            let mut session = Book::desktop(INDEX);
            let sample = (choice, TICK, start);
            let old = session.record(CDN, sample, start).unwrap();
            let sibling = session.record(second, sample, start).unwrap();
            let mirror = session.record(MIRROR, sample, start).unwrap();
            let a = session.validate(old, start).unwrap().unwrap();
            let b = session.validate(old, start).unwrap().unwrap();
            if choice.is_some() {
                assert!(
                    session.plan(Site::Cdn).head_start
                        < super::super::ProbePlan::default().head_start
                );
            }
            a.retire();
            let now = start + TICK;
            assert!(session.current(CDN, now).unwrap().is_none());
            assert!(session.validate(old, now).is_err());
            assert!(session.record(CDN, sample, now).is_err());
            assert_eq!(session.strategies.preferred(Site::Cdn), Some(second.1));
            assert_eq!(
                session.plan(Site::Cdn).head_start,
                super::super::ProbePlan::default().head_start
            );
            let new = session.record(CDN, (choice, TICK, now), now).unwrap();
            b.retire();
            for ticket in [new, sibling, mirror] {
                assert_eq!(session.current(ticket.endpoint, now).unwrap(), Some(ticket));
                session.validate(ticket, now).unwrap();
            }
        }
    }

    #[test]
    fn desktop_key_media_does_not_retire_for_cancellation_or_driver_errors() {
        let start = Instant::now();
        let fixed = book(start);
        assert!(fixed
            .validate(fixed.current(MIRROR, start).unwrap().unwrap(), start)
            .unwrap()
            .is_none());
        let mut session = Book::desktop(INDEX);
        let ticket = session
            .record(CDN, (Some(Trial::Flight), TICK, start), start)
            .unwrap();
        let health = session.validate(ticket, start).unwrap();
        let mut resets = WriteResets::default();
        for write in [
            Ok(()),
            Err(DeliveryError::socket(io::ErrorKind::ConnectionReset.into())),
            Err(DeliveryError::write(io::ErrorKind::BrokenPipe.into())),
        ] {
            resets
                .scope_send(write, &mut Ok(()), true, health.as_ref())
                .unwrap();
        }
        let driver = Err(DeliveryError::Session(
            io::ErrorKind::ConnectionReset.into(),
        ));
        assert!(resets
            .scope_send(driver, &mut Ok(()), true, health.as_ref())
            .is_err());
        assert_eq!(session.current(CDN, start + TICK).unwrap(), Some(ticket));
        resets.finish().unwrap();
    }

    #[test]
    fn desktop_key_media_requires_fresh_independent_proofs_and_keeps_fixed_scope_closed() {
        let start = Instant::now();
        let mut fixed = Book::new(Strategies::default(), INDEX, None);
        assert!(fixed.current(CDN, start).is_err());
        let sample = (Some(Trial::Flight), TICK, start);
        assert!(fixed.record(CDN, sample, start).is_err());

        let mut book = Book::desktop(INDEX);
        assert!(book.is_desktop());
        assert!(book.current(CDN, start).unwrap().is_none());
        let grant = book.record(CDN, sample, start).unwrap();
        assert_eq!(book.current(CDN, start).unwrap(), Some(grant));
        assert!(book.current(MIRROR, start).unwrap().is_none());
        let mirror = book.record(MIRROR, (None, TICK, start), start).unwrap();
        assert_eq!(mirror.decision, Decision::Relay);
        assert!(grant.check(MIRROR, INDEX, start).is_err());
        assert!(grant.check(CDN, INDEX + 1, start).is_err());
        assert!(book.current(CDN, start + REFRESH_AFTER).unwrap().is_none());
        assert!(book.validate(grant, start + SELECTION_LIFETIME).is_err());
        let later = start + Duration::from_secs(310);
        assert!(book.current(CDN, later).unwrap().is_none());
        assert!(book.record(CDN, sample, later).is_err());
        let update = book.record(CDN, (None, TICK, later), later).unwrap();
        assert_eq!(update.decision, Decision::Relay);
        assert!(book.validate(grant, later).is_err());
        assert!(book.current(MIRROR, later).unwrap().is_none());
    }

    #[test]
    fn desktop_key_media_slow_sibling_or_dns_loss_retires_only_the_failed_peer() {
        let start = Instant::now();
        let mut desktop = Book::desktop(INDEX);
        let old = desktop.record(CDN, (None, TICK, start), start).unwrap();
        let later = start + REFRESH_AFTER;
        assert!(desktop.validate(old, later).is_ok());
        assert!(!desktop
            .record_probe(CDN, Renewal::Checked(None), later)
            .unwrap());
        assert!(desktop.validate(old, later).is_err());
        let sample = || Renewal::Checked(Some((None, TICK, later)));
        let finish = later + REFRESH_AFTER;
        assert!(!desktop.record_probe(CDN, sample(), finish).unwrap());
        assert!(desktop
            .record_probe(
                MIRROR,
                Renewal::Checked(Some((Some(Trial::Flight), TICK, finish))),
                finish
            )
            .unwrap());
        assert!(desktop.current(CDN, finish).unwrap().is_none());
        assert!(desktop.current(MIRROR, finish).unwrap().is_some());
        assert!(book(start).record_probe(CDN, sample(), finish).is_err());
    }

    #[test]
    fn desktop_key_media_rotating_dns_bounds_history_per_site_and_retires_old_tickets() {
        let start = Instant::now();
        let mut book = Book::desktop(INDEX);
        let old = book.record(CDN, (None, TICK, start), start).unwrap();
        let mirror = book.record(MIRROR, (None, TICK, start), start).unwrap();
        for i in 2..=32 {
            let now = start + Duration::from_millis(i);
            let peer = SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, i as u8), 443);
            let ticket = book
                .record((Site::Cdn, peer), (None, TICK, now), now)
                .unwrap();
            book.validate(ticket, now).unwrap();
            book.validate(mirror, now).unwrap();
            assert!(book.strategies.verified.len() <= MAX_MEDIA_PEERS + 1);
        }
        let now = start + Duration::from_secs(1);
        assert!(book.current(CDN, now).unwrap().is_none());
        assert!(book.validate(old, now).is_err());
    }

    #[tokio::test]
    async fn desktop_key_media_checks_membership_twice_and_never_uses_another_hosts_address() {
        let sample = (Some(Trial::Flight), TICK, Instant::now());
        let attempts = std::cell::Cell::new(0);
        let measure = async || {
            attempts.set(attempts.get() + 1);
            Ok(sample)
        };
        for endpoint in [
            CDN,
            (Site::Cdn, SocketAddrV4::new(Ipv4Addr::LOCALHOST, 443)),
            (Site::Cdn, SocketAddrV4::new(*PEER.ip(), 80)),
        ] {
            assert!(
                desktop_probe(endpoint, async |_| Ok(vec![MIRROR]), measure())
                    .await
                    .unwrap()
                    .is_none()
            );
        }
        assert_eq!(attempts.get(), 0);
        let checked = std::cell::Cell::new(false);
        let changed = async |site| {
            assert_eq!(site, Site::Cdn);
            Ok(if checked.replace(true) {
                vec![]
            } else {
                vec![CDN]
            })
        };
        assert!(desktop_probe(CDN, changed, measure())
            .await
            .unwrap()
            .is_none());
        assert_eq!(attempts.get(), 1);
        assert_eq!(
            desktop_probe(CDN, async |_| Ok(vec![CDN]), measure())
                .await
                .unwrap(),
            Some(sample)
        );
        assert_eq!(attempts.get(), 2);
    }

    #[tokio::test]
    async fn desktop_key_media_failure_is_local_but_route_cleanup_or_stop_errors_are_fatal() {
        let resolve = async |_| Ok(vec![CDN]);
        let measure = async { Err(io::Error::other(NoVerifiedSelection)) };
        assert!(desktop_probe(CDN, resolve, measure)
            .await
            .unwrap()
            .is_none());
        let failed = async { Err(io::Error::other("owner cleanup failed")) };
        let err = desktop_probe(CDN, resolve, failed).await.unwrap_err();
        assert_eq!(err.to_string(), "owner cleanup failed");
        let dns = async |_| Err(io::ErrorKind::TimedOut.into());
        assert!(desktop_probe(CDN, dns, async { unreachable!() })
            .await
            .unwrap()
            .is_none());
        let stop = async |_| Err(io::ErrorKind::Interrupted.into());
        assert!(is_stop(
            &desktop_probe(CDN, stop, async { unreachable!() })
                .await
                .unwrap_err()
        ));

        let sample = (Some(Trial::Original), TICK, Instant::now());
        let pair = |key| async move { Ok((key == MIRROR).then_some(sample)) };
        let proofs = renew_pending(CDN, Some(MIRROR), pair, async { Ok(()) })
            .await
            .unwrap();
        assert_eq!(proofs, vec![(CDN, None), (MIRROR, Some(sample))]);
        assert!(renew_pending(CDN, Some(MIRROR), pair, async {
            Err(io::Error::other("route"))
        })
        .await
        .is_err());
    }

    #[test]
    fn foreground_refreshes_after_idle_without_extending_a_single_grant() {
        let start = Instant::now();
        let mut book = Book::new(book(start).strategies, INDEX, None);
        let first = book.current(MIRROR, start).unwrap().unwrap();
        let edge = start + SESSION_WINDOW;
        assert!(book
            .current(MIRROR, start + REFRESH_AFTER)
            .unwrap()
            .is_none());
        assert!(first.check_handoff(MIRROR, INDEX, edge).is_err());
        assert!(book
            .current(MIRROR, edge + SESSION_WINDOW)
            .unwrap()
            .is_none());
        let later = edge + SESSION_WINDOW * 3;
        let fresh = book
            .record(MIRROR, (Some(Trial::Flight), TICK, later), later)
            .unwrap();
        assert_eq!(fresh.deadline, later + SESSION_WINDOW);
        assert!(book.validate(first, later).is_err());
        assert_eq!(book.current(MIRROR, later + TICK).unwrap(), Some(fresh));
        book.validate(fresh, later + TICK).unwrap();
        assert!(book.current(CDN, later).unwrap().is_none());
        assert!(book.validate(fresh, later + SELECTION_LIFETIME).is_err());
        assert!(fresh.check_handoff(MIRROR, INDEX, fresh.deadline).is_err());
    }

    fn caller(endpoint: Endpoint) -> (Lookup, tokio::sync::oneshot::Receiver<io::Result<Ticket>>) {
        let (reply, rx) = tokio::sync::oneshot::channel();
        (
            Lookup {
                endpoint,
                reply,
                current: std::sync::Arc::new(|| true),
            },
            rx,
        )
    }

    #[tokio::test]
    async fn desktop_key_media_cancelled_or_duplicate_lookup_never_consumes_the_other_lane() {
        for case in ["closed", "expired", "duplicate", "live"] {
            let book = Book::desktop(INDEX);
            let (first, _a) = caller(CDN);
            let (mut abandoned, mut old) = caller(if case == "duplicate" { CDN } else { MIRROR });
            let (retry, _b) = caller(MIRROR);
            let (send, mut queue) = tokio::sync::mpsc::channel(16);
            match case {
                "closed" => old.close(),
                "expired" => abandoned.current = std::sync::Arc::new(|| false),
                _ => {}
            }
            if case != "live" {
                send.try_send(abandoned).unwrap();
            }
            send.try_send(retry).unwrap();
            let (batch, deferred) =
                Batch::gather(first, &book, queue.len(), || Ok(queue.try_recv().ok())).unwrap();
            assert!(deferred.is_none());
            if case == "expired" {
                assert!(is_stop(&old.try_recv().unwrap().unwrap_err()));
            }
            let started = std::cell::RefCell::new(Vec::new());
            let (release, held) = tokio::sync::oneshot::channel();
            let gate = tokio::sync::Notify::new();
            let measure = async |endpoint| {
                started.borrow_mut().push(endpoint);
                if endpoint == CDN {
                    gate.notified().await;
                }
                Ok(())
            };
            let renewal = renew_pending(CDN, batch.second, measure, async {
                held.await.unwrap();
                Ok(())
            });
            tokio::pin!(renewal);
            tokio::select! {
                biased;
                _=&mut renewal=>panic!("a pending check must drain"),
                ()=std::future::ready(())=>{}
            }
            assert_eq!(*started.borrow(), [CDN, MIRROR], "{case}");
            gate.notify_one();
            release.send(()).unwrap();
            assert_eq!(renewal.await.unwrap().len(), 2);
            assert_eq!(
                batch.waiters.len(),
                if case == "duplicate" { 3 } else { 2 },
                "{case}"
            );
            assert!(queue.is_empty());
        }
    }

    #[tokio::test]
    async fn desktop_key_media_superseded_during_dns_keeps_pending_handoff() {
        let mut book = Book::desktop(INDEX);
        let start = Instant::now() - REFRESH_AFTER;
        let old = book.record(CDN, (None, TICK, start), start).unwrap();
        let (first, mut first_rx) = caller(CDN);
        let (mut second, _other_rx) = caller(CDN);
        let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let live = flag.clone();
        second.current =
            std::sync::Arc::new(move || live.load(std::sync::atomic::Ordering::Acquire));
        let (third, _mirror_rx) = caller(MIRROR);
        let mut queue = [second, third].into_iter();
        let (batch, _) = Batch::gather(first, &book, queue.len(), || Ok(queue.next())).unwrap();
        first_rx.close();
        assert!(batch.pending(CDN));
        let result = pending_desktop_probe(
            CDN,
            || batch.pending(CDN),
            async |_| {
                flag.store(false, std::sync::atomic::Ordering::Release);
                Ok(vec![CDN])
            },
            async { panic!("no caller left after lookup") },
        )
        .await
        .unwrap();
        assert!(!batch.pending(CDN));
        assert!(batch.pending(MIRROR));
        let now = Instant::now();
        assert!(!book.record_probe(CDN, result, now).unwrap());
        book.validate(old, now).unwrap();
        assert!(book.current(CDN, now).unwrap().is_none());
        assert!(book.validate(old, start + SELECTION_LIFETIME).is_err());
    }

    #[test]
    fn desktop_key_media_retry_after_other_lane_holds_its_place() {
        let book = Book::desktop(INDEX);
        let (first, mut old) = caller(CDN);
        let (mirror, _mirror) = caller(MIRROR);
        let (retry, _retry) = caller(CDN);
        let (mirror_retry, _second) = caller(MIRROR);
        let third = (Site::Cdn, SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 2), 443));
        let (different, _third) = caller(third);
        let (last, _last) = caller(CDN);
        let mut queue = [mirror, retry, mirror_retry, different, last].into_iter();
        let (batch, deferred) =
            Batch::gather(first, &book, queue.len(), || Ok(queue.next())).unwrap();
        old.close();
        assert!(batch.pending(CDN));
        assert_eq!(batch.second, Some(MIRROR));
        assert_eq!(batch.waiters.len(), 4);
        assert_eq!(deferred.unwrap().endpoint, third);
        assert_eq!(queue.len(), 1);
    }

    #[test]
    fn desktop_key_media_backlog_stops_at_snapshot_or_warm_peer() {
        let mut desktop = Book::desktop(INDEX);
        let now = Instant::now();
        desktop.record(MIRROR, (None, TICK, now), now).unwrap();
        for limit in [1, 2] {
            let (first, _rx) = caller(CDN);
            let (duplicate, _a) = caller(CDN);
            let (warm, _b) = caller(MIRROR);
            let (tail, _c) = caller(CDN);
            let mut queue = [duplicate, warm, tail].into_iter();
            let (batch, deferred) =
                Batch::gather(first, &desktop, limit, || Ok(queue.next())).unwrap();
            assert_eq!(batch.waiters.len(), 2);
            assert!(batch.second.is_none());
            assert_eq!(deferred.map(|q| q.endpoint), (limit == 2).then_some(MIRROR));
            assert_eq!(queue.len(), 3 - limit);
        }
    }

    #[tokio::test]
    async fn renewal_overlaps_public_checks_but_keeps_proofs_separate() {
        // These names share the same IP. Neither result may stand in
        // for the other. A serialized implementation cannot pass the barrier.
        let both = tokio::sync::Barrier::new(2);
        let complete = std::cell::Cell::new(0);
        let started = Instant::now();
        let measure = async |endpoint| {
            both.wait().await;
            complete.set(complete.get() + 1);
            let trial = (endpoint == CDN).then_some(Trial::Original);
            Ok((trial, Duration::ZERO, started + REFRESH_AFTER))
        };
        let proofs = tokio::time::timeout(
            Duration::from_secs(2),
            renew_pending(CDN, Some(MIRROR), measure, async {
                assert_eq!(complete.get(), 2);
                Ok(())
            }),
        )
        .await
        .unwrap()
        .unwrap();
        let mut choices = book(started);
        let now = started + REFRESH_AFTER;
        for (endpoint, proof) in proofs {
            choices.record(endpoint, proof, now).unwrap();
        }
        assert_eq!(
            choices.current(CDN, now).unwrap().unwrap().decision,
            Decision::Engine(Trial::Original)
        );
        assert_eq!(
            choices.current(MIRROR, now).unwrap().unwrap().decision,
            Decision::Relay
        );
    }

    #[tokio::test]
    async fn renewal_of_the_same_peer_uses_one_measurement_without_a_wait() {
        for other in [None, Some(CDN)] {
            let calls = std::cell::Cell::new(0);
            let result = renew_pending::<Selection, _>(
                CDN,
                other,
                async |endpoint| {
                    assert_eq!(endpoint, CDN);
                    calls.set(calls.get() + 1);
                    Ok((None, Duration::ZERO, Instant::now()))
                },
                async { Ok(()) },
            )
            .await
            .unwrap();
            assert_eq!((calls.get(), result.len()), (1, 1));
        }
    }

    #[tokio::test]
    async fn renewal_stop_never_wraps_a_clean_stop_or_hides_a_cleanup_failure() {
        for other in [None, Some(MIRROR)] {
            for cleanup in [false, true] {
                let result = renew_pending::<Selection, _>(
                    CDN,
                    other,
                    async |ep| {
                        if ep == CDN && cleanup {
                            return Err(io::Error::other("observer cleanup failed"));
                        }
                        Err(io::ErrorKind::Interrupted.into())
                    },
                    async { Err(io::ErrorKind::Interrupted.into()) },
                )
                .await;
                let stopped = finish_request(result.map(drop), true);
                if cleanup {
                    assert!(stopped
                        .unwrap_err()
                        .to_string()
                        .contains("observer cleanup failed"));
                } else {
                    stopped.unwrap();
                }
            }
        }
    }

    #[tokio::test]
    async fn renewal_drains_a_sibling_and_reports_cleanup_on_failure() {
        let drained = std::cell::Cell::new(false);
        let error = renew_pending::<Selection, _>(
            CDN,
            Some(MIRROR),
            async |endpoint| {
                if endpoint == CDN {
                    return Err(io::Error::other("first probe failed"));
                }
                tokio::task::yield_now().await;
                drained.set(true);
                Ok((None, Duration::ZERO, Instant::now()))
            },
            async {
                assert!(drained.get());
                Err(io::Error::other("owner still active"))
            },
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(error.contains("first probe failed") && error.contains("owner still active"));
    }

    #[tokio::test]
    async fn shutdown_then_connected_sockets_then_new_measurements() {
        let mut deferred = None;
        let (select, mut selects) = tokio::sync::mpsc::channel(2);
        let (handoff, mut handoffs) = tokio::sync::mpsc::channel(2);
        let (stop, mut shutdown) = tokio::sync::oneshot::channel();
        select.try_send(1).unwrap();
        select.try_send(2).unwrap();
        handoff.try_send(3).unwrap();
        handoff.try_send(4).unwrap();
        for expected in [3, 4, 1] {
            assert_eq!(
                next_request(&mut deferred, &mut selects, &mut handoffs, &mut shutdown)
                    .await
                    .unwrap(),
                Some(expected)
            );
        }
        // The first select has started. Its handoff arrives while the
        // second select is still queued.
        deferred = Some(7);
        handoff.try_send(5).unwrap();
        assert_eq!(
            next_request(&mut deferred, &mut selects, &mut handoffs, &mut shutdown)
                .await
                .unwrap(),
            Some(5)
        );
        assert_eq!(deferred, Some(7));
        assert_eq!(
            next_request(&mut deferred, &mut selects, &mut handoffs, &mut shutdown)
                .await
                .unwrap(),
            Some(7)
        );
        assert!(deferred.is_none());
        handoff.try_send(6).unwrap();
        stop.send(()).unwrap();
        assert_eq!(
            next_request(&mut deferred, &mut selects, &mut handoffs, &mut shutdown)
                .await
                .unwrap(),
            None
        );
        let (_stop, mut shutdown) = tokio::sync::oneshot::channel();
        drop(handoff);
        assert_eq!(
            next_request(&mut deferred, &mut selects, &mut handoffs, &mut shutdown)
                .await
                .unwrap(),
            Some(6)
        );
        assert!(
            next_request(&mut deferred, &mut selects, &mut handoffs, &mut shutdown)
                .await
                .is_err()
        );
    }

    #[test]
    fn refresh_remembers_cost_but_never_reuses_an_expired_result() {
        let start = Instant::now();
        let other = (Site::Cdn, SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 2), 443));
        let mut choices = Strategies::default();
        for pair in [CDN, other] {
            choices.record_at(
                pair,
                Some(Trial::Original),
                Duration::from_millis(205),
                start,
            );
        }
        choices.record_at(MIRROR, None, Duration::ZERO, start);
        let mut book = Book::new(choices, INDEX, Some(start + SESSION_WINDOW));
        let at = start + Duration::from_secs(41);
        assert!(book.current(CDN, at).unwrap().is_none());
        assert_eq!(book.plan(Site::Cdn).head_start, Duration::from_millis(205));
        assert_eq!(book.plan(Site::Cdn).trials[0], Trial::Original);
        assert_eq!(book.plan(Site::Mirror), super::super::ProbePlan::default());
        assert!(book.record(CDN, (None, Duration::ZERO, start), at).is_err());
        assert_eq!(book.plan(Site::Cdn).head_start, Duration::from_millis(205));
        let ticket = book
            .record(CDN, (None, Duration::from_millis(55), at), at)
            .unwrap();
        assert_eq!(ticket.decision, Decision::Relay);
        assert_eq!(book.plan(Site::Cdn).head_start, Duration::from_millis(650));
        assert!(book.current(other, at).unwrap().is_none());
        assert!(book.current(MIRROR, at).unwrap().is_none());
        assert_eq!(book.strategies.verified.len(), 3);
    }

    #[test]
    fn only_known_pairs_on_the_selected_uplink_are_admitted() {
        let now = Instant::now();
        let mut book = book(now);
        let ticket = book.current(CDN, now).unwrap().unwrap();
        assert_eq!(ticket.decision, Decision::Relay);
        assert!(ticket.check(MIRROR, INDEX, now).is_err());
        assert!(ticket.check(CDN, INDEX + 1, now).is_err());
        assert!(ticket.check(CDN, INDEX, now - TICK).is_err());
        assert!(book.current(CDN, now - TICK).is_err());
        for peer in [
            SocketAddrV4::new(*PEER.ip(), 8443),
            SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 443),
        ] {
            let other = (Site::Cdn, peer);
            assert!(ticket.check(other, INDEX, now).is_err());
            assert!(book.current(other, now).is_err());
            assert!(book
                .record(other, (None, Duration::ZERO, now + TICK), now + TICK)
                .is_err());
        }
        book.validate(ticket, now).unwrap();
    }

    #[test]
    fn pending_owner_has_only_the_original_proof_and_session_lifetime() {
        let start = Instant::now();
        let mut book = book(start);
        for endpoint in [CDN, MIRROR] {
            let refresh = start + Duration::from_secs(26);
            let expires = start + Duration::from_secs(36);
            let pending = book.current(endpoint, refresh - TICK).unwrap().unwrap();
            assert!(book.current(endpoint, refresh).unwrap().is_none());
            book.validate(pending, expires - TICK).unwrap();
            assert!(book.validate(pending, expires).is_err());
            assert!(pending.check(endpoint, INDEX, expires).is_err());
            assert!(book.current(endpoint, expires).unwrap().is_none());
        }
        let deadline = start + Duration::from_secs(90);
        let at = deadline - Duration::from_secs(1);
        let fresh = book
            .record(CDN, (Some(Trial::Original), Duration::ZERO, at), at)
            .unwrap();
        book.validate(fresh, deadline - TICK).unwrap();
        assert!(fresh.check(CDN, INDEX, deadline).is_err());
        assert!(book.validate(fresh, deadline).is_err());
        assert!(book.current(CDN, deadline).is_err());
        assert!(book
            .record(CDN, (None, Duration::ZERO, deadline), deadline)
            .is_err());
    }

    #[test]
    fn stop_during_refresh_does_not_swallow_cleanup_or_io_errors() {
        let interrupted = io::ErrorKind::Interrupted;
        finish_request(Err(interrupted.into()), true).unwrap();
        assert!(finish_request(Err(interrupted.into()), false).is_err());
        assert!(finish_request(Err(io::Error::new(interrupted, "owner cleanup")), true).is_err());
        assert!(finish_request(Err(io::ErrorKind::TimedOut.into()), true).is_err());
        assert!(finish_request(Err(io::Error::from_raw_os_error(4)), true).is_err());
    }

    #[test]
    fn cleanup_may_cross_proof_expiry_only_after_engine_delivery() {
        let start = Instant::now();
        let book = book(start);
        let selected = start + REFRESH_AFTER - TICK;
        let engine = book.current(MIRROR, selected).unwrap().unwrap();
        let relay = book.current(CDN, selected).unwrap().unwrap();
        let expiry = start + SELECTION_LIFETIME;
        for ticket in [engine, relay] {
            book.validate(ticket, expiry - TICK).unwrap();
            ticket
                .check_handoff(ticket.endpoint, INDEX, expiry - TICK)
                .unwrap();
            assert!(book.validate(ticket, expiry).is_err());
            assert!(ticket.check(ticket.endpoint, INDEX, expiry).is_err());
        }
        assert!(relay.check_handoff(CDN, INDEX, expiry).is_err());
        engine.check_handoff(MIRROR, INDEX, expiry).unwrap();
        engine.check_handoff(MIRROR, INDEX, expiry + TICK).unwrap();
    }

    #[tokio::test]
    async fn desktop_key_media_probe_reset_leaves_the_driver_gate_open_for_the_next_trial() {
        let gate = tokio::sync::Mutex::new(true);
        let peer = desktop_probe(
            CDN,
            async |_| Ok(vec![CDN]),
            super::super::choose_with_gate(
                async { Ok(Sample::new(TICK, Err(io::ErrorKind::TimedOut.into()))) },
                async |trial| {
                    let sent = match trial {
                        Trial::Flight => {
                            Err(DeliveryError::write(io::ErrorKind::ConnectionReset.into()))
                        }
                        Trial::Original => Ok(()),
                    };
                    probe_sample(true, Some(sent), Ok(Sample::new(TICK, Ok(()))))
                },
                super::super::ProbePlan::default(),
                &gate,
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(peer.0, Some(Trial::Original));
    }

    #[test]
    fn desktop_key_media_closed_socket_is_not_an_address_mismatch_or_a_write_reset() {
        let local = SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 5), 51221);
        let flow = super::super::Flow::new(INDEX, *local.ip(), local, PEER).unwrap();
        let check = |peer| flow.check_socket(Ok(local.into()), peer);
        check(Ok(PEER.into())).unwrap();
        assert!(matches!(
            check(Ok(local.into())),
            Err(DeliveryError::Session(_))
        ));
        for kind in [io::ErrorKind::NotConnected, io::ErrorKind::ConnectionReset] {
            let closed = || check(Err(kind.into()));
            assert!(matches!(closed(), Err(DeliveryError::SocketFailure(_))));
            let mut resets = WriteResets::default();
            let mut admission = Ok(());
            resets
                .scope_send(closed(), &mut admission, true, None)
                .unwrap();
            assert_eq!(admission.unwrap_err().kind(), kind);
            assert!(resets
                .scope_send(closed(), &mut Ok(()), false, None)
                .is_err());
            resets.finish().unwrap();
        }
    }

    #[test]
    fn desktop_key_media_scopes_broken_writes_but_preserves_driver_failures() {
        use io::ErrorKind::*;
        let sample = || Ok(Sample::new(TICK, Ok(())));
        for kind in [
            ConnectionReset,
            ConnectionAborted,
            BrokenPipe,
            NotConnected,
            TimedOut,
            WriteZero,
        ] {
            let write = || Err(DeliveryError::write(kind.into()));
            let driver = || Err(DeliveryError::from(io::Error::from(kind)));
            let probe = probe_sample(true, Some(write()), sample()).unwrap();
            assert_eq!(probe.response.unwrap_err().kind(), kind);
            assert!(probe_sample(false, Some(write()), sample()).is_err());
            assert!(probe_sample(true, Some(driver()), sample()).is_err());

            let mut resets = WriteResets::default();
            let mut admission = Ok(());
            let result = resets.scope_send(write(), &mut admission, true, None);
            assert_eq!(
                finish_delivery(admission, result)
                    .unwrap()
                    .unwrap_err()
                    .kind(),
                kind
            );
            let mut next = Ok(());
            resets.scope_send(Ok(()), &mut next, true, None).unwrap();
            next.unwrap();
            assert!(resets
                .scope_send(driver(), &mut Ok(()), true, None)
                .is_err());
            if kind != ConnectionReset {
                assert!(resets
                    .scope_send(write(), &mut Ok(()), false, None)
                    .is_err());
            }
        }
    }

    #[test]
    fn desktop_key_media_probe_deadline_cannot_hide_a_driver_or_shutdown_error() {
        let deadline = || Ok(Sample::new(TICK, Err(io::ErrorKind::TimedOut.into())));
        let timed_out = probe_sample(true, None, deadline()).unwrap();
        assert_eq!(
            timed_out.response.unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert!(probe_sample(false, None, deadline()).is_err());
        assert!(probe_sample(true, None, Ok(Sample::new(TICK, Ok(())))).is_err());
        let stop = || Err(io::ErrorKind::Interrupted.into());
        assert!(matches!(probe_sample(true, None, stop()), Err(error) if is_stop(&error)));
        let cleanup = Some(Err(DeliveryError::from(io::Error::other("transmit close"))));
        assert!(
            matches!(probe_sample(true, cleanup, stop()), Err(error) if error.to_string() == "transmit close")
        );
    }

    #[test]
    fn a_reset_during_a_socket_write_fails_one_request_then_the_worker_can_continue() {
        let mut errors = WriteResets::default();
        let reset = io::ErrorKind::ConnectionReset;
        let mut results = Vec::new();
        for sent in [Err(DeliveryError::write(reset.into())), Ok(())] {
            let mut admission = Ok(());
            let session = errors.scope_send(sent, &mut admission, false, None);
            let reply = finish_delivery(admission, session).expect("worker stays alive");
            results.push(reply.err().map(|e| e.kind()));
        }
        assert_eq!(results, [Some(reset), None]);
        assert_eq!(errors.finish().unwrap_err().kind(), reset);
    }

    #[test]
    fn reset_survives_unread_reply_and_interrupted_shutdown() {
        let mut errors = WriteResets::default();
        let mut admission = Ok(());
        let (tx, rx) = tokio::sync::oneshot::channel();
        let reset = io::ErrorKind::ConnectionReset;
        errors
            .scope_send(
                Err(DeliveryError::write(reset.into())),
                &mut admission,
                false,
                None,
            )
            .unwrap();
        tx.send(finish_delivery(admission, Ok(())).unwrap())
            .unwrap();
        drop(rx);
        finish_request(Err(io::ErrorKind::Interrupted.into()), true).unwrap();
        assert_eq!(errors.finish().unwrap_err().kind(), reset);
        WriteResets::default().finish().unwrap();
    }

    #[test]
    fn driver_reset_and_cleanup_failure_remain_fatal() {
        let mut errors = WriteResets::default();
        let reset = io::ErrorKind::ConnectionReset;
        let mut admission = Ok(());
        for failure in [
            DeliveryError::from(io::Error::from(reset)),
            DeliveryError::write(io::ErrorKind::PermissionDenied.into()),
        ] {
            assert!(errors
                .scope_send(Err(failure), &mut admission, false, None)
                .is_err());
            assert!(admission.is_ok());
        }
        let failure = Err(DeliveryError::write(io::Error::new(reset, "TCP reset")));
        errors
            .scope_send(failure, &mut admission, false, None)
            .unwrap();
        let cleanup = Err(io::Error::new(reset, "observer cleanup"));
        let fatal = finish_delivery(admission, cleanup).unwrap_err();
        assert!(fatal.to_string().contains("observer cleanup"));
        assert!(fatal.to_string().contains("TCP reset"));
        assert_eq!(fatal.kind(), reset);
        let err = io::Error::from(DeliveryError::write(reset.into()));
        assert_eq!(err.kind(), reset);
    }

    #[test]
    fn engine_handoff_keeps_session_identity_and_deadline() {
        let start = Instant::now();
        let ticket = book(start).current(MIRROR, start).unwrap().unwrap();
        let now = start + SELECTION_LIFETIME;
        assert!(ticket.check_handoff(CDN, INDEX, now).is_err());
        let other = (Site::Mirror, SocketAddrV4::new(*PEER.ip(), 8443));
        assert!(ticket.check_handoff(other, INDEX, now).is_err());
        assert!(ticket.check_handoff(MIRROR, INDEX + 1, now).is_err());
        assert!(Ticket { index: 0, ..ticket }
            .check_handoff(MIRROR, 0, now)
            .is_err());
        assert!(ticket.check_handoff(MIRROR, INDEX, start - TICK).is_err());
        assert!(ticket
            .check_handoff(MIRROR, INDEX, ticket.deadline)
            .is_err());
    }

    #[test]
    fn queued_delivery_can_lose_admission_without_invalidating_the_session() {
        let start = Instant::now();
        let mut book = book(start);
        let at = start + REFRESH_AFTER;
        let pending = book.current(MIRROR, at - TICK).unwrap().unwrap();
        assert!(matches!(pending.decision, Decision::Engine(_)));
        let current = book.record(MIRROR, (None, Duration::ZERO, at), at).unwrap();
        assert!(book.validate(pending, at + TICK).is_err());
        assert_eq!(book.current(MIRROR, at + TICK).unwrap(), Some(current));
        book.validate(current, at + TICK).unwrap();
    }

    #[test]
    fn refreshing_one_site_never_renews_or_supersedes_its_sibling() {
        let start = Instant::now();
        let mut book = book(start);
        let old = book.current(CDN, start).unwrap().unwrap();
        let sibling = book.current(MIRROR, start).unwrap().unwrap();
        let at = start + Duration::from_secs(27);
        let new = book
            .record(CDN, (None, Duration::ZERO, at), at + TICK)
            .unwrap();
        assert_eq!(new.decision, old.decision);
        assert!(book.validate(old, at + TICK).is_err());
        book.validate(sibling, at + TICK).unwrap();
        let later = start + Duration::from_secs(36);
        assert!(book.validate(sibling, later).is_err());
        assert!(book.current(MIRROR, later).unwrap().is_none());
        assert_eq!(book.current(CDN, later).unwrap(), Some(new));
        assert!(book.current(CDN, at + REFRESH_AFTER).unwrap().is_none());
    }

    #[test]
    fn late_cleanup_cannot_publish_a_stale_equal_or_future_sample() {
        let start = Instant::now();
        let mut book = book(start);
        let at = start + Duration::from_secs(1);
        let now = at + Duration::from_secs(26);
        let ticket = book.current(MIRROR, start).unwrap().unwrap();
        for completed_at in [start - TICK, start, at, now + TICK] {
            assert!(book
                .record(MIRROR, (None, Duration::ZERO, completed_at), now)
                .is_err());
            book.validate(ticket, now).unwrap();
        }
        let refreshed = book
            .record(MIRROR, (None, Duration::ZERO, at + TICK), now)
            .unwrap();
        assert_eq!(refreshed.decision, Decision::Relay);
        assert!(book.validate(ticket, now).is_err());
        assert!(book.current(MIRROR, now + TICK).unwrap().is_none());
    }
}
