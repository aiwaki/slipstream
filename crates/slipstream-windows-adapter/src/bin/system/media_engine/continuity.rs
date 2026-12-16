//! A session may renew two queued endpoints with one driver owner. A new
//! connection needs a fresh proof, while an admitted handshake has a short
//! margin for its TCP open and owner startup.
use super::{Decision, Endpoint, Selection, Strategies, SELECTION_LIFETIME};
use std::io;
use std::time::{Duration, Instant};

pub(super) const SESSION_WINDOW: Duration = Duration::from_secs(90);
const REFRESH_AFTER: Duration = Duration::from_secs(26);

// Driver calls can surface the same OS error as a TCP socket. Only the
// write itself can establish that a reset belongs to a single stream.
#[derive(Debug)]
pub(super) enum DeliveryError {
    SocketReset(io::Error),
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
            DeliveryError::Session(e) | DeliveryError::SocketReset(e) => e,
        }
    }
}

impl DeliveryError {
    pub(super) fn write(error: io::Error) -> Self {
        if error.kind() == io::ErrorKind::ConnectionReset {
            Self::SocketReset(error)
        } else {
            Self::Session(error)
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
    ) -> io::Result<()> {
        match sent {
            Err(DeliveryError::SocketReset(error)) => {
                self.0 += 1;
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

// Only requests already waiting for a fresh proof participate. Never
// hold up a single caller to fill the second slot. As in preflight,
// abandoning a sibling on error could drop a live driver operation.
pub(super) async fn renew_pending<F: std::future::Future<Output = io::Result<Selection>>>(
    first: Endpoint,
    next: Option<Endpoint>,
    probe: impl Fn(Endpoint) -> F,
    checked: impl std::future::Future<Output = io::Result<()>>,
) -> io::Result<Vec<(Endpoint, Selection)>> {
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

pub(super) struct Book {
    // At most sixteen entries. Refreshing can only replace an existing slot.
    strategies: Strategies,
    index: u32,
    // Only the explicit paired foreground mode has no overall end time.
    deadline: Option<Instant>,
}

impl Book {
    pub(super) fn new(strategies: Strategies, index: u32, deadline: Option<Instant>) -> Self {
        Self {
            strategies,
            index,
            deadline,
        }
    }

    // A grant's deadline is stable across reads and concurrent handoffs.
    // Idle time cannot create a fresh grant. Only a new proof can do so.
    fn grant_deadline(&self, completed: Instant) -> Instant {
        self.deadline.unwrap_or_else(|| completed + SESSION_WINDOW)
    }

    fn ticket(&self, endpoint: Endpoint) -> io::Result<Ticket> {
        self.strategies
            .verified
            .iter()
            .find(|p| p.endpoint == endpoint)
            .map(|p| Ticket {
                endpoint,
                decision: p.decision,
                completed_at: p.completed_at,
                index: self.index,
                deadline: self.grant_deadline(p.completed_at),
            })
            .ok_or_else(|| io::Error::other("Unverified Discord peer"))
    }

    // Past transfers only affect timing and order. They cannot authorize
    // a new connection or supply the result of any other peer's check.
    pub(super) fn plan(&self, site: super::Site) -> super::ProbePlan {
        self.strategies.plan(site)
    }

    pub(super) fn current(&self, endpoint: Endpoint, now: Instant) -> io::Result<Option<Ticket>> {
        let ticket = self.ticket(endpoint)?;
        if self.deadline.is_none() && now >= ticket.deadline && ticket.index != 0 {
            return Ok(None);
        }
        Ok((ticket.age(now)? < REFRESH_AFTER).then_some(ticket))
    }

    pub(super) fn record(
        &mut self,
        endpoint: Endpoint,
        sample: Selection,
        now: Instant,
    ) -> io::Result<Ticket> {
        let previous = self.ticket(endpoint)?;
        let (selected, elapsed, completed_at) = sample;
        let ticket = Ticket {
            decision: selected.map_or(Decision::Relay, Decision::Engine),
            completed_at,
            deadline: self.grant_deadline(completed_at),
            ..previous
        };
        // Neither waiting in the queue nor finishing cleanup renews a proof.
        if completed_at <= previous.completed_at || ticket.age(now)? >= REFRESH_AFTER {
            return Err(io::Error::other("Stale Discord media refresh"));
        }
        self.strategies
            .record_at(endpoint, selected, elapsed, completed_at);
        Ok(ticket)
    }

    // Recheck ownership after waiting, even if the newer proof chose the
    // same strategy and the earlier ticket has time left.
    pub(super) fn validate(&self, ticket: Ticket, now: Instant) -> io::Result<()> {
        let current = self.ticket(ticket.endpoint)?;
        if current != ticket {
            return Err(io::Error::other("Superseded Discord media proof"));
        }
        ticket.check(current.endpoint, current.index, now)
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
            let result = renew_pending(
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
                let result = renew_pending(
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
        let error = renew_pending(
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

    #[test]
    fn a_reset_during_a_socket_write_fails_one_request_then_the_worker_can_continue() {
        let mut errors = WriteResets::default();
        let reset = io::ErrorKind::ConnectionReset;
        let mut results = Vec::new();
        for sent in [Err(DeliveryError::write(reset.into())), Ok(())] {
            let mut admission = Ok(());
            let session = errors.scope_send(sent, &mut admission);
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
            .scope_send(Err(DeliveryError::write(reset.into())), &mut admission)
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
            assert!(errors.scope_send(Err(failure), &mut admission).is_err());
            assert!(admission.is_ok());
        }
        let failure = Err(DeliveryError::write(io::Error::new(reset, "TCP reset")));
        errors.scope_send(failure, &mut admission).unwrap();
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
