//! Private x64 compatibility trial for the initial Discord address exchange.
//! The fixed, zero-filled UDP prelude follows zapret v72.9 dp_fake_defaults
//! and the Flowseal 1.9.6 Discord profile. See zapret-LICENSE.txt.
//! No raw sockets, profiles, server arguments or application data copies.
use super::voice::window::{Budget, Window};
use crate::voice_protocol::initial_request;
use std::net::SocketAddrV4;
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_millis(125);
const MAX_CHECKS: u8 = 3;
const PRELUDE: usize = 6;

#[derive(Clone, Copy)]
struct Pending {
    source: std::net::Ipv4Addr,
    peer: SocketAddrV4,
    ports: [u16; 2],
    since: Instant,
    observed: [u64; 2],
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Counts {
    pub(crate) checked: u8,
    pub(crate) admitted: u8,
    pub(crate) expired: u8,
    pub(crate) sent: u8,
    pub(crate) failed: u8,
}

pub(crate) struct Gate {
    pending: Option<Pending>,
    budget: Budget,
    pub(crate) counts: Counts,
    #[cfg(not(test))]
    pair: std::sync::Arc<super::paired::Pair>,
    #[cfg(not(test))]
    query: tokio::task::JoinSet<Option<(Window, Instant)>>,
    #[cfg(test)]
    proof: Option<(Window, u64)>,
}

impl Gate {
    #[cfg(not(test))]
    pub(super) fn new(pair: std::sync::Arc<super::paired::Pair>) -> Self {
        Self {
            pending: None,
            budget: Budget::default(),
            counts: Counts::default(),
            pair,
            query: tokio::task::JoinSet::new(),
        }
    }

    // Use the OS-assigned source and the actual connected peer. A failed
    // service send never causes retry or suppresses the client request.
    pub(crate) fn warm_up(&mut self, socket: &std::net::UdpSocket) -> usize {
        self.counts.admitted += 1;
        for i in 1..=PRELUDE {
            if !matches!(socket.send(&[0; 64]), Ok(64)) {
                self.counts.failed += 1;
                return i;
            }
            self.counts.sent += 1;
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
        if self.counts.checked >= MAX_CHECKS
            || local.port() < 1024
            || !crate::public_ip(*peer.ip())
            || !matches!(peer.port(), 19294..=19344 | 50000..=50100)
            || initial_request(data).is_none()
        {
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
        self.counts.checked += 1;
        #[cfg(not(test))]
        {
            let pair = self.pair.clone();
            let address = *local.ip();
            self.query.spawn_blocking(move || {
                let w = super::voice::sample(&pair, address).ok()?.window()?;
                w.after_login(pair.discord_start())
                    .then(|| (w, Instant::now()))
            });
        }
    }

    pub(crate) fn waiting(&self, local: SocketAddrV4, peer: SocketAddrV4) -> bool {
        self.pending.is_some_and(|p| {
            p.source == *local.ip() && p.peer == peer && p.ports.contains(&local.port())
        })
    }

    // A worker carries no sockets. An expired result must never authorize
    // a later generation, even if Windows reuses both port numbers.
    pub(crate) fn poll(&mut self, now: Instant) -> Option<[(SocketAddrV4, SocketAddrV4); 2]> {
        let p = self.pending?;
        if now.saturating_duration_since(p.since) >= WAIT {
            self.pending = None;
            self.counts.expired = self.counts.expired.saturating_add(1);
            #[cfg(not(test))]
            {
                self.query = tokio::task::JoinSet::new();
            }
            return None;
        }
        if p.ports[1] == 0 {
            return None;
        }
        #[cfg(not(test))]
        let (window, clock) = {
            let result = self.query.try_join_next()?;
            self.pending = None;
            let (w, stamp) = result.ok()??;
            if stamp.elapsed() > Duration::from_millis(30)
                || p.since.elapsed() >= WAIT
                || !super::paired::pair_alive(&self.pair).unwrap_or(false)
            {
                return None;
            }
            (w, super::voice::clock())
        };
        #[cfg(test)]
        let (window, clock) = {
            self.pending = None;
            self.proof?
        };
        if window.ports() != p.ports
            || !window.existed_by(p.observed)
            || !self.budget.admit(window, clock)
        {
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
    pub(crate) fn fixture(ports: [u16; 2]) -> Self {
        Self {
            pending: None,
            budget: Budget::default(),
            counts: Counts::default(),
            proof: Some((super::voice::window::fixture(ports, 100), 110)),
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
                0 => gate.proof = None,
                1 => gate.proof.as_mut().unwrap().1 += 30_000_000,
                2 => gate.proof = Gate::fixture([47002, 47003]).proof,
                4 => {
                    gate.proof = Some((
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
    fn generation_and_session_bounds_prevent_replay() {
        let now = Instant::now();
        let mut gate = Gate::fixture([47001, 47002]);
        pair(&mut gate, now);
        assert!(gate.poll(now).is_some());
        assert!(gate.poll(now).is_none());
        pair(&mut gate, now);
        assert!(gate.poll(now).is_none());
        gate.proof = Some((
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
