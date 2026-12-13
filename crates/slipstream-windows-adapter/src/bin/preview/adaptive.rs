//! In-memory, exact-host learning for the browser preview. A change only
//! applies to the next CONNECT. No captured request can be dialled twice.
use slipstream_core::{
    routing_policy::{RouteClass, RoutePolicyResult, ServiceGroup, StrategySet},
    routing_recovery::{
        reduce_connection_outcome, ConnectionOutcome, RecoveryActionKind, RecoveryContext,
    },
};
use std::collections::HashMap;
use std::net::SocketAddr;
use tokio::time::{Duration, Instant};

const CAPACITY: usize = 256;
const MEMORY: Duration = Duration::from_secs(300);
const DIRECT_RECHECK: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Mode {
    Plain,
    Split64,
    Split16,
    Split5,
}

impl Mode {
    pub(super) fn cap(self) -> Option<usize> {
        match self {
            Self::Plain => None,
            Self::Split64 => Some(64),
            Self::Split16 => Some(16),
            Self::Split5 => Some(5),
        }
    }

    fn next(self, protected_control: bool) -> Self {
        match self {
            Self::Plain => Self::Split64,
            Self::Split64 => Self::Split16,
            Self::Split16 => Self::Split5,
            Self::Split5 if protected_control => Self::Split64,
            Self::Split5 => Self::Plain,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct Attempt {
    pub mode: Mode,
    generation: u64,
}

struct Entry {
    attempt: Attempt,
    expires: Instant,
    direct_retry: Option<Instant>,
    short_close: bool,
    peers: Peers,
}

#[derive(Clone, Default)]
pub(super) struct Peers {
    good: Option<SocketAddr>,
    failed: Vec<SocketAddr>,
}

impl Peers {
    // Neither promote an address absent from the current answer nor
    // filter out a legitimate answer when all choices have failed.
    pub(super) fn rank(&self, endpoints: &mut [SocketAddr]) {
        endpoints.sort_by_key(|addr| {
            if self.good == Some(*addr) {
                return 0;
            }
            self.failed
                .iter()
                .position(|old| old == addr)
                .map_or(1, |i| i + 2)
        });
    }

    fn demote(&mut self, peer: SocketAddr) {
        if self.good == Some(peer) {
            self.good = None;
        }
        self.failed.retain(|p| *p != peer);
        if self.failed.len() >= 16 {
            self.failed.remove(0);
        }
        self.failed.push(peer);
    }
}

#[derive(Default)]
pub(super) struct Transport {
    pub received: u64,
    pub elapsed: Duration,
    pub peer: Option<SocketAddr>,
}

#[derive(Default)]
pub(super) struct Learning {
    entries: HashMap<String, Entry>,
    generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Outcome {
    Ignore,
    Progress,
    ShortClose,
    Failure,
}

impl Learning {
    // All operations are synchronous. A stale tunnel cannot demote a newer
    // strategy or recreate an entry after eviction.
    fn ticket(&mut self, mode: Mode) -> Attempt {
        self.generation = self.generation.wrapping_add(1);
        Attempt {
            mode,
            generation: self.generation,
        }
    }

    pub(super) fn begin(&mut self, policy: &RoutePolicyResult, now: Instant) -> Option<Attempt> {
        let first = match (policy.route_class, policy.strategy_set) {
            (RouteClass::LocalBypass, StrategySet::FakeOnly)
                if policy.service_group == ServiceGroup::Discord =>
            {
                Mode::Split5
            }
            (RouteClass::LocalBypass, StrategySet::FakeOnly) => Mode::Split64,
            (RouteClass::DirectFirst, StrategySet::DirectFirst)
            | (RouteClass::Unknown, StrategySet::General) => Mode::Plain,
            _ => return None,
        };
        if let Some(entry) = self.entries.get(&policy.host) {
            if now < entry.expires && entry.direct_retry.is_none_or(|t| now < t) {
                return Some(entry.attempt);
            }
        }
        self.entries
            .retain(|host, entry| now < entry.expires && *host != policy.host);
        if self.entries.len() >= CAPACITY {
            let oldest = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.expires)
                .unwrap()
                .0
                .clone();
            self.entries.remove(&oldest);
        }
        let attempt = self.ticket(first);
        self.entries.insert(
            policy.host.clone(),
            Entry {
                attempt,
                expires: now + MEMORY,
                direct_retry: None,
                short_close: false,
                peers: Peers::default(),
            },
        );
        Some(attempt)
    }

    pub(super) fn peers(&self, policy: &RoutePolicyResult, now: Instant) -> Peers {
        self.entries
            .get(&policy.host)
            .filter(|entry| now < entry.expires && entry.direct_retry.is_none_or(|t| now < t))
            .map(|entry| entry.peers.clone())
            .unwrap_or_default()
    }

    pub(super) fn progressing(
        &mut self,
        policy: &RoutePolicyResult,
        attempt: Attempt,
        now: Instant,
        peer: SocketAddr,
    ) {
        if let Some(entry) = self.entries.get_mut(&policy.host) {
            if entry.attempt == attempt && now < entry.expires {
                entry.peers.good = Some(peer);
                entry.peers.failed.retain(|p| *p != peer);
            }
        }
    }

    pub(super) fn finish(
        &mut self,
        policy: &RoutePolicyResult,
        attempt: Attempt,
        outcome: Outcome,
        now: Instant,
        transport: Transport,
    ) -> bool {
        let Some(entry) = self.entries.get_mut(&policy.host) else {
            return false;
        };
        if entry.attempt != attempt || now >= entry.expires {
            return false;
        }
        match outcome {
            Outcome::Ignore => return false,
            Outcome::Progress => {
                entry.short_close = false;
                entry.expires = now + MEMORY;
                return false;
            }
            Outcome::ShortClose if !entry.short_close => {
                entry.short_close = true;
                return false;
            }
            Outcome::Failure | Outcome::ShortClose => {}
        }
        let outcome = ConnectionOutcome {
            host: policy.host.clone(),
            service_group: policy.service_group,
            route_class: policy.route_class,
            backend: "local_engine".into(),
            failure_phase: "relay".into(),
            bytes_received: transport.received,
            duration: transport.elapsed.as_secs_f64(),
            reason: "local_transport_failure".into(),
            ok: false,
        };
        if policy.service_group.is_protected_local_bypass() {
            let actions = reduce_connection_outcome(&outcome, &RecoveryContext::default());
            if !actions.iter().any(|action| {
                action.kind == RecoveryActionKind::ResweepExactHost && action.target == policy.host
            }) {
                return false;
            }
        }
        let mut peers = std::mem::take(&mut entry.peers);
        let first_address_failure = peers.failed.is_empty();
        if let Some(peer) = transport.peer {
            peers.demote(peer);
        }
        // A reply that stalls after a completed handshake merits trying
        // another address with the same framing once. Then change framing.
        let next = if first_address_failure
            && transport.peer.is_some()
            && transport.received >= 4096
            && policy.route_class == RouteClass::LocalBypass
        {
            attempt.mode
        } else {
            attempt
                .mode
                .next(policy.route_class == RouteClass::LocalBypass)
        };
        let direct_retry = if policy.route_class == RouteClass::DirectFirst && next != Mode::Plain {
            Some(entry.direct_retry.unwrap_or(now + DIRECT_RECHECK))
        } else {
            None
        };
        let attempt = self.ticket(next);
        self.entries.insert(
            policy.host.clone(),
            Entry {
                attempt,
                expires: now + MEMORY,
                direct_retry,
                short_close: false,
                peers,
            },
        );
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use slipstream_core::routing_policy::{bundled_policy_v1, classify_route_policy};

    fn route(host: &str) -> RoutePolicyResult {
        classify_route_policy(host, &bundled_policy_v1())
    }

    #[test]
    fn exact_hosts_no_plain_control_and_no_stale_feedback() {
        let now = Instant::now();
        let mut book = Learning::default();
        for host in [
            "discord.com",
            "updates.discord.com",
            "gateway.discord.gg",
            "www.youtube.com",
            "i.ytimg.com",
        ] {
            let policy = route(host);
            let modes = if policy.service_group == ServiceGroup::Discord {
                [Mode::Split5, Mode::Split64, Mode::Split16, Mode::Split5]
            } else {
                [Mode::Split64, Mode::Split16, Mode::Split5, Mode::Split64]
            };
            for mode in modes {
                let attempt = book.begin(&policy, now).unwrap();
                assert_eq!(attempt.mode, mode);
                let concurrent = book.begin(&policy, now).unwrap();
                assert!(!book.finish(
                    &policy,
                    attempt,
                    Outcome::ShortClose,
                    now,
                    Transport::default()
                ));
                assert!(book.finish(
                    &policy,
                    attempt,
                    Outcome::ShortClose,
                    now,
                    Transport::default()
                ));
                assert!(!book.finish(
                    &policy,
                    concurrent,
                    Outcome::Failure,
                    now,
                    Transport::default()
                ));
            }
            assert_eq!(book.begin(&policy, now + MEMORY).unwrap().mode, modes[0]);
        }
    }

    #[test]
    fn failed_peer_only_affects_the_same_host_during_the_cooldown() {
        let now = Instant::now();
        let mut book = Learning::default();
        let policy = route("r1.googlevideo.com");
        let a = "1.1.1.1:443".parse().unwrap();
        let peer = Some(a);
        let attempt = book.begin(&policy, now).unwrap();
        assert!(book.finish(
            &policy,
            attempt,
            Outcome::Failure,
            now,
            Transport {
                peer,
                ..Default::default()
            }
        ));
        let b = "1.1.1.2:443".parse().unwrap();
        let c = "1.1.1.3:443".parse().unwrap();
        let ranked = |book: &Learning, host: &RoutePolicyResult, time: Instant| {
            let mut list = [a, b, c];
            book.peers(host, time).rank(&mut list);
            list
        };
        assert_eq!(ranked(&book, &policy, now), [b, c, a]);
        assert_eq!(ranked(&book, &route("r2.googlevideo.com"), now), [a, b, c]);
        book.progressing(&policy, attempt, now, a);
        assert_eq!(ranked(&book, &policy, now), [b, c, a]);
        let current = book.begin(&policy, now).unwrap();
        book.progressing(&policy, current, now, c);
        assert_eq!(ranked(&book, &policy, now), [c, b, a]);
        let mut changed = [b];
        book.peers(&policy, now).rank(&mut changed);
        assert_eq!(changed, [b]);
        assert!(book.finish(
            &policy,
            current,
            Outcome::Failure,
            now,
            Transport {
                peer: Some(c),
                ..Default::default()
            }
        ));
        assert_eq!(ranked(&book, &policy, now), [b, a, c]);
        assert_eq!(ranked(&book, &policy, now + DIRECT_RECHECK), [a, b, c]);
    }

    #[test]
    fn media_is_direct_first_and_rechecks_after_cooldown() {
        let now = Instant::now();
        let mut book = Learning::default();
        let policy = route("r1.googlevideo.com");
        let attempt = book.begin(&policy, now).unwrap();
        assert_eq!(attempt.mode, Mode::Plain);
        assert!(book.finish(
            &policy,
            attempt,
            Outcome::Failure,
            now,
            Transport::default()
        ));
        let local = book.begin(&policy, now).unwrap();
        assert_eq!(local.mode, Mode::Split64);
        assert!(!book.finish(&policy, local, Outcome::Progress, now, Transport::default()));
        assert_eq!(
            book.begin(&route("r2.googlevideo.com"), now).unwrap().mode,
            Mode::Plain
        );
        assert_eq!(
            book.begin(&policy, now + DIRECT_RECHECK).unwrap().mode,
            Mode::Plain
        );
        assert!(book.begin(&route("github.com"), now).is_none());
        assert!(book.begin(&route("chatgpt.com"), now).is_none());
    }

    #[test]
    fn bounded_and_evicted_connections_cannot_repopulate() {
        let mut book = Learning::default();
        let now = Instant::now();
        let host = route("one.example");
        let first = book.begin(&host, now).unwrap();
        for n in 0..CAPACITY {
            book.begin(
                &route(&format!("host{n}.example")),
                now + Duration::from_secs(1),
            );
        }
        assert_eq!(book.entries.len(), CAPACITY);
        assert!(!book.finish(
            &host,
            first,
            Outcome::Failure,
            now + Duration::from_secs(2),
            Transport::default()
        ));
        assert_ne!(
            book.begin(&host, now + Duration::from_secs(3)).unwrap(),
            first
        );
    }
}
