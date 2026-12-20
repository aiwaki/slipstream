//! Private x64 compatibility trial for the initial Discord address exchange.
//! The fixed, zero-filled UDP prelude follows zapret v72.9 dp_fake_defaults
//! and the Flowseal 1.9.6 Discord profile. See zapret-LICENSE.txt.
//! No raw sockets, profiles, server arguments or application data copies.
use super::voice::window::Window;
use crate::voice_protocol::initial_request;
use std::net::SocketAddrV4;
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_millis(125);
// The passive observer has a separate three-generation lifetime budget.
const BURST: u32 = 3;
const PERIOD: Duration = Duration::from_secs(5);
const HISTORY: usize = 3;
// Includes every possible admission in one five-minute trial.
const TRACKED_PAIRS: usize = 183;
const PRELUDE: usize = 6;

#[derive(Clone, Copy)]
struct Pending {
    source: std::net::Ipv4Addr,
    peer: SocketAddrV4,
    ports: [u16; 2],
    since: Instant,
    observed: [u64; 2],
}

// Fixed per-pair history, even when both attempts finish between two
// console updates. No addresses, process identifiers or packet contents.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Decision {
    #[default]
    Unused,
    Waiting,
    Deadline,
    OwnerUnavailable,
    #[cfg(not(test))]
    WorkerBusy,
    NoUniquePair,
    Stale,
    BindingChanged,
    GenerationRejected,
    QueueChanged,
    Prepared,
    SendFailed,
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Counts {
    pub(crate) decisions: [Decision; HISTORY],
    pub(crate) expired_single: u32,
    pub(crate) limited_sockets: u32,
    pub(crate) checked: usize,
    pub(crate) admitted: usize,
    pub(crate) prepared: usize,
    pub(crate) expired: u32,
    pub(crate) sent: usize,
    pub(crate) failed: usize,
}

impl Counts {
    fn slot(&self) -> usize {
        self.checked.min(HISTORY) - 1
    }
}

#[derive(Default)]
struct Admission {
    last_charge: Option<Instant>,
    debt: Duration,
    // Keep admitted bindings across refills. For longer desktop sessions
    // reject either bind at or before the latest evicted creation time,
    // even if the Windows wall clock moves backwards.
    used: std::collections::VecDeque<Window>,
    retired_through: u64,
}

impl Admission {
    // One check costs PERIOD and the bucket refills at BURST times real
    // time. This keeps fractional credit without rounding a third of 5 s.
    fn debt_at(&self, now: Instant) -> Duration {
        let elapsed = self
            .last_charge
            .map_or(Duration::ZERO, |last| now.saturating_duration_since(last));
        self.debt.saturating_sub(elapsed.saturating_mul(BURST))
    }

    fn limited(&self, now: Instant) -> bool {
        self.debt_at(now) > PERIOD * (BURST - 1)
    }

    fn charge(&mut self, now: Instant) {
        self.debt = self.debt_at(now) + PERIOD;
        self.last_charge = Some(now);
    }

    fn admit(&mut self, window: Window, clock: u64) -> bool {
        let (first, _) = window.creation_range();
        if !window.can_start(clock)
            || first <= self.retired_through
            || self.used.iter().any(|w| w.shares_binding(window))
        {
            return false;
        }
        if self.used.len() == TRACKED_PAIRS {
            let (_, last) = self.used[0].creation_range();
            if first <= last {
                return false;
            }
            self.retired_through = self.retired_through.max(last);
            self.used.pop_front();
        }
        self.used.push_back(window);
        true
    }
}

pub(crate) struct Gate {
    pending: Option<Pending>,
    budget: Admission,
    pub(crate) counts: Counts,
    #[cfg(not(test))]
    pair: std::sync::Arc<super::paired::Pair>,
    #[cfg(not(test))]
    query: tokio::task::JoinSet<Result<(Window, Instant), Decision>>,
    #[cfg(test)]
    proof: Result<(Window, u64), Decision>,
}

impl Gate {
    #[cfg(not(test))]
    pub(super) fn new(pair: std::sync::Arc<super::paired::Pair>) -> Self {
        Self {
            pending: None,
            budget: Admission::default(),
            counts: Counts::default(),
            pair,
            query: tokio::task::JoinSet::new(),
        }
    }

    fn record(&mut self, decision: Decision) {
        self.counts.decisions[self.counts.slot()] = decision;
    }

    pub(crate) fn reject_queue(&mut self) {
        self.record(Decision::QueueChanged);
    }

    // Use the OS-assigned source and the actual connected peer. A failed
    // service send never causes retry or suppresses the client request.
    pub(crate) fn warm_up(&mut self, socket: &std::net::UdpSocket) -> usize {
        self.counts.admitted += 1;
        for i in 1..=PRELUDE {
            if !matches!(socket.send(&[0; 64]), Ok(64)) {
                self.counts.failed += 1;
                self.record(Decision::SendFailed);
                return i;
            }
            self.counts.sent += 1;
        }
        if self.counts.admitted % 2 == 0
            && self.counts.decisions[self.counts.slot()] != Decision::SendFailed
        {
            self.counts.prepared += 1;
            self.record(Decision::Prepared);
        }
        PRELUDE
    }

    // Only the very first datagram of a newly opened, connected mapping.
    // Wait for two independent sockets addressing the same voice endpoint.
    pub(crate) fn note(
        &mut self,
        local: SocketAddrV4,
        peer: SocketAddrV4,
        data: &[u8],
        now: Instant,
    ) {
        // The relay drains a new batch before poll(). Discard any old
        // waiter first so it cannot consume a port from a fresh pair.
        self.expire(now);
        if local.port() < 1024
            || !crate::public_ip(*peer.ip())
            || !matches!(peer.port(), 19294..=19344 | 50000..=50100)
            || initial_request(data).is_none()
        {
            return;
        }
        // Excess sockets keep the ordinary relay immediately. They are
        // neither queued for later preparation nor counted as proven pairs.
        if self.budget.limited(now) {
            self.counts.limited_sockets = self.counts.limited_sockets.saturating_add(1);
            return;
        }
        #[cfg(not(test))]
        let stamp = super::voice::clock();
        #[cfg(test)]
        let stamp = 110;
        let Some(p) = self.pending.as_mut() else {
            self.pending = Some(Pending {
                source: *local.ip(),
                peer,
                ports: [local.port(), 0],
                since: now,
                observed: [stamp, 0],
            });
            return;
        };
        if p.source != *local.ip()
            || p.peer != peer
            || p.ports[0] == local.port()
            || p.ports[1] != 0
        {
            return;
        }
        p.ports[1] = local.port();
        p.observed[1] = stamp;
        if p.ports[0] > p.ports[1] {
            p.ports.swap(0, 1);
            p.observed.swap(0, 1);
        }
        // Charge before attribution, including failed checks. One shared
        // monotonic bucket per launch, independent of destination or port.
        self.budget.charge(now);
        if self.counts.checked >= HISTORY {
            self.counts.decisions.rotate_left(1);
        }
        self.counts.checked += 1;
        self.record(Decision::Waiting);
        #[cfg(not(test))]
        {
            // A blocking Windows lookup may outlive its deadline. Never
            // detach a backlog of workers or reuse an expired result.
            if !self.query.is_empty() && self.query.try_join_next().is_none() {
                self.pending = None;
                self.record(Decision::WorkerBusy);
                return;
            }
            let pair = self.pair.clone();
            let address = *local.ip();
            self.query.spawn_blocking(move || {
                let (sample, stamp) = super::voice::sample_with_stamp(&pair, address)
                    .map_err(|_| Decision::OwnerUnavailable)?;
                let w = sample
                    .startup_window(pair.discord_start())
                    .ok_or(Decision::NoUniquePair)?;
                Ok((w, stamp))
            });
        }
    }

    pub(crate) fn waiting(&self, local: SocketAddrV4, peer: SocketAddrV4) -> bool {
        self.pending.is_some_and(|p| {
            p.source == *local.ip() && p.peer == peer && p.ports.contains(&local.port())
        })
    }

    // A held socket cannot drain its queue. A second packet permanently
    // rules it out before pairing. Leave charged two-port checks alone.
    pub(crate) fn discard_single(&mut self, local: SocketAddrV4, peer: SocketAddrV4, now: Instant) {
        self.expire(now);
        if self.pending.is_some_and(|p| {
            p.source == *local.ip() && p.peer == peer && p.ports == [local.port(), 0]
        }) {
            self.pending = None;
        }
    }

    // A worker carries no sockets. An expired result must never authorize
    // a later generation, even if Windows reuses both port numbers.
    fn expire(&mut self, now: Instant) {
        if let Some(p) = self.pending {
            if now.saturating_duration_since(p.since) < WAIT {
                return;
            }
            self.pending = None;
            self.counts.expired = self.counts.expired.saturating_add(1);
            if p.ports[1] == 0 {
                self.counts.expired_single = self.counts.expired_single.saturating_add(1);
            } else {
                self.record(Decision::Deadline);
            }
        }
    }

    pub(crate) fn poll(&mut self, now: Instant) -> Option<[(SocketAddrV4, SocketAddrV4); 2]> {
        self.expire(now);
        let p = self.pending?;
        if p.ports[1] == 0 {
            return None;
        }
        #[cfg(not(test))]
        let proof = {
            let result = self.query.try_join_next()?;
            self.expire(Instant::now());
            self.pending.take()?;
            result
                .unwrap_or(Err(Decision::OwnerUnavailable))
                .and_then(|(w, stamp)| {
                    if !super::paired::pair_alive(&self.pair).unwrap_or(false) {
                        return Err(Decision::OwnerUnavailable);
                    }
                    if stamp.elapsed() > Duration::from_millis(30) || p.since.elapsed() >= WAIT {
                        return Err(Decision::Stale);
                    }
                    Ok((w, super::voice::clock()))
                })
        };
        #[cfg(test)]
        let proof = {
            self.pending = None;
            self.proof
        };
        let (window, clock) = match proof {
            Ok(valid) => valid,
            Err(reason) => {
                self.record(reason);
                return None;
            }
        };
        if window.ports() != p.ports || !window.existed_by(p.observed) {
            self.record(Decision::BindingChanged);
            return None;
        }
        if !self.budget.admit(window, clock) {
            self.record(Decision::GenerationRejected);
            return None;
        }
        Some(
            p.ports
                .map(|port| (SocketAddrV4::new(p.source, port), p.peer)),
        )
    }
}

#[cfg(test)]
impl Gate {
    pub(crate) fn prove(&mut self, ports: [u16; 2]) {
        self.proof = Ok((super::voice::window::fixture(ports, 100), 110));
    }

    pub(crate) fn fixture(ports: [u16; 2]) -> Self {
        Self {
            pending: None,
            budget: Admission::default(),
            counts: Counts::default(),
            proof: Ok((super::voice::window::fixture(ports, 100), 110)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    const LOCAL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const HOST: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);
    const PEER: SocketAddrV4 = SocketAddrV4::new(HOST, 50001);

    fn discovery() -> [u8; 74] {
        let mut data = [0; 74];
        data[..8].copy_from_slice(&[0, 1, 0, 70, 0, 0, 1, 2]);
        data[72..].copy_from_slice(&53001u16.to_be_bytes());
        data
    }

    fn pair(gate: &mut Gate, now: Instant) {
        for port in [47002, 47001] {
            gate.note(SocketAddrV4::new(LOCAL, port), PEER, &discovery(), now);
        }
    }

    #[test]
    fn rejects_other_endpoints_and_non_discovery_data() {
        let mut gate = Gate::fixture([47001, 47002]);
        let now = Instant::now();
        let local = SocketAddrV4::new(LOCAL, 47001);
        let mut bad = discovery();
        bad[8] = 1;
        let mut no_id = discovery();
        no_id[4..8].fill(0);
        for request in [&bad[..], &no_id, &discovery()[..73], &[0; 74], b"audio"] {
            gate.note(local, PEER, request, now);
        }
        for peer in [
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 50001),
            SocketAddrV4::new(HOST, 443),
            SocketAddrV4::new(HOST, 50101),
        ] {
            gate.note(local, peer, &discovery(), now);
        }
        assert!(gate.pending.is_none());
        assert_eq!(gate.counts.checked, 0);
    }

    #[test]
    fn requires_both_ports_same_peer_fresh_proof_and_deadline() {
        let now = Instant::now();
        let mut gate = Gate::fixture([47001, 47002]);
        gate.note(SocketAddrV4::new(LOCAL, 47001), PEER, &discovery(), now);
        gate.note(
            SocketAddrV4::new(LOCAL, 47002),
            SocketAddrV4::new(HOST, 50002),
            &discovery(),
            now,
        );
        assert!(gate.poll(now).is_none());
        assert!(gate.waiting(SocketAddrV4::new(LOCAL, 47001), PEER));
        assert!(gate.poll(now + WAIT).is_none());
        assert!(!gate.waiting(SocketAddrV4::new(LOCAL, 47001), PEER));
        for mode in 0..5 {
            let mut gate = Gate::fixture([47001, 47002]);
            pair(&mut gate, now);
            match mode {
                0 => gate.proof = Err(Decision::OwnerUnavailable),
                1 => gate.proof.as_mut().unwrap().1 += 30_000_000,
                2 => gate.proof = Gate::fixture([47002, 47003]).proof,
                4 => {
                    gate.proof = Ok((
                        super::super::voice::window::fixture([47001, 47002], 111),
                        122,
                    ))
                }
                _ => {}
            }
            assert!(gate
                .poll(if mode == 3 { now + WAIT } else { now })
                .is_none());
            assert!(gate.pending.is_none());
        }
    }

    #[test]
    fn voice_start_keeps_each_result_separate_from_single_expirations() {
        let now = Instant::now();
        let mut gate = Gate::fixture([47001, 47002]);
        gate.note(SocketAddrV4::new(LOCAL, 47003), PEER, &discovery(), now);
        for (i, outcome) in [Decision::NoUniquePair, Decision::Stale, Decision::Deadline]
            .into_iter()
            .enumerate()
        {
            let at = now + WAIT * (i as u32 + 1);
            pair(&mut gate, at);
            gate.proof = Err(outcome);
            assert!(gate
                .poll(if outcome == Decision::Deadline {
                    at + WAIT
                } else {
                    at
                })
                .is_none());
        }
        assert_eq!(
            gate.counts.decisions,
            [Decision::NoUniquePair, Decision::Stale, Decision::Deadline]
        );
        assert_eq!(gate.counts.expired, 2);
        assert_eq!(gate.counts.expired_single, 1);
        assert_eq!(gate.counts.admitted, 0);
    }

    #[test]
    fn checks_charge_rejections_and_recover_one_slot_at_a_time() {
        let start = Instant::now();
        let mut gate = Gate::fixture([47001, 47002]);
        for outcome in [
            Decision::NoUniquePair,
            Decision::Stale,
            Decision::OwnerUnavailable,
        ] {
            pair(&mut gate, start);
            gate.proof = Err(outcome);
            assert!(gate.poll(start).is_none());
        }
        let edge = start + Duration::from_nanos(1_666_666_667);
        pair(&mut gate, edge - Duration::from_nanos(1));
        assert!(gate.pending.is_none());
        assert_eq!(gate.counts.limited_sockets, 2);
        gate.prove([47001, 47002]);
        pair(&mut gate, edge);
        assert!(gate.poll(edge).is_some());
        gate.reject_queue();
        assert_eq!(gate.counts.checked, 4);
        assert_eq!(
            gate.counts.decisions,
            [
                Decision::Stale,
                Decision::OwnerUnavailable,
                Decision::QueueChanged
            ]
        );
        pair(&mut gate, edge);
        assert!(gate.pending.is_none());
        assert_eq!(gate.counts.limited_sockets, 4);
        let t = start + Duration::from_nanos(3_333_333_334);
        pair(&mut gate, t);
        assert!(gate.poll(t).is_none());
        assert_eq!(gate.counts.decisions[2], Decision::GenerationRejected);
        assert_eq!(gate.counts.checked, 5);
    }

    #[test]
    fn new_pair_must_not_reuse_either_bind_even_after_another_generation() {
        use super::super::voice::window::fixture;
        let mut budget = Admission::default();
        for ports in [[47001, 47002], [47003, 47004]] {
            assert!(budget.admit(fixture(ports, 100), 110));
        }
        for ports in [[47001, 47002], [47002, 47005], [47000, 47004]] {
            assert!(!budget.admit(fixture(ports, 100), 110));
        }
        assert!(budget.admit(fixture([47001, 47002], 111), 120));
        assert!(!budget.admit(fixture([47006, 47007], 100), 30_000_000));
    }

    #[test]
    fn desktop_history_is_bounded_and_clock_rollback_cannot_replay_an_evicted_binding() {
        use super::super::voice::window::fixture;
        let mut budget = Admission::default();
        // A backwards adjustment can make the second eviction older than
        // the first. Forgetting the first timestamp could admit it again.
        assert!(budget.admit(fixture([40001, 40002], 150), 160));
        assert!(budget.admit(fixture([40003, 40004], 120), 130));
        for i in 2..TRACKED_PAIRS + 2 {
            let created = 200 + i as u64;
            assert!(budget.admit(fixture([40001, 40002], created), created));
        }
        assert_eq!(budget.used.len(), TRACKED_PAIRS);
        assert_eq!(budget.retired_through, 150);
        assert!(!budget.admit(fixture([40001, 40006], 150), 151));
        assert!(!budget.admit(fixture([40007, 40004], 120), 121));
        for i in 0..(TRACKED_PAIRS * 4) as u64 {
            let created = 1000 + i;
            assert!(budget.admit(fixture([40001, 40002], created), created));
        }
        assert_eq!(budget.used.len(), TRACKED_PAIRS);
        assert!(!budget.admit(fixture([40001, 40009], 1200), 1201));
    }

    #[test]
    fn desktop_check_count_outgrows_the_old_trial_counter() {
        let now = Instant::now();
        let mut gate = Gate::fixture([47001, 47002]);
        gate.counts.checked = usize::from(u16::MAX);
        pair(&mut gate, now);
        assert!(gate.poll(now).is_some());
        assert_eq!(gate.counts.checked, 65536);
        assert_eq!(gate.counts.slot(), HISTORY - 1);
    }

    #[test]
    fn refill_preserves_fractional_credit_and_caps_idle_bursts() {
        let start = Instant::now();
        let mut budget = Admission::default();
        let mut checked = 0;
        for ms in 0..=300_000 {
            let t = start + Duration::from_millis(ms);
            while !budget.limited(t) {
                budget.charge(t);
                checked += 1;
                assert!(checked <= TRACKED_PAIRS as u64);
            }
            assert_eq!(checked, 3 + ms * 3 / 5000);
        }
        let idle = start + Duration::from_secs(600);
        for _ in 0..3 {
            assert!(!budget.limited(idle));
            budget.charge(idle);
        }
        assert!(budget.limited(idle));
    }

    #[test]
    fn generation_and_burst_bounds_prevent_replay() {
        let now = Instant::now();
        let mut gate = Gate::fixture([47001, 47002]);
        pair(&mut gate, now);
        assert!(gate.poll(now).is_some());
        assert!(gate.poll(now).is_none());
        pair(&mut gate, now);
        assert!(gate.poll(now).is_none());
        gate.proof = Ok((
            super::super::voice::window::fixture([47001, 47002], 105),
            125,
        ));
        pair(&mut gate, now);
        assert!(gate.poll(now).is_some());
        pair(&mut gate, now);
        assert!(gate.pending.is_none());
        assert_eq!(gate.counts.checked, 3);
    }
}
