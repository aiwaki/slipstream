//! Admission for the short, passive handshake window. A closed socket or
//! a reused local port must never inherit the previous observation.
use super::{Binding, Snapshot};
use std::net::Ipv4Addr;

const TICKS_PER_MS: u64 = 10_000;
const MAX_START_MS: u64 = 2_500;
const END_MS: u64 = 4_900;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::media_engine) struct Window([Binding; 2]);

impl Snapshot {
    pub(in crate::media_engine) fn window(&self) -> Option<Window> {
        let [a, b] = self.bindings.as_slice() else {
            return None;
        };
        if a.pid == 0
            || a.pid == self.root
            || a.pid != b.pid
            || [a, b]
                .iter()
                .any(|r| !r.local.is_unspecified() || r.port < 1024 || r.created == 0)
            || a.port == b.port
            || a.created.abs_diff(b.created) > 1_100 * TICKS_PER_MS
        {
            return None;
        }
        let mut rows = [*a, *b];
        rows.sort_unstable_by_key(|r| r.port);
        Some(Window(rows))
    }
}

impl Window {
    pub(in crate::media_engine) fn ports(self) -> [u16; 2] {
        self.0.map(|r| r.port)
    }

    fn elapsed(self, now: u64) -> Option<u64> {
        let [a, b] = self.0;
        if now < a.created.max(b.created) {
            return None;
        }
        Some((now - a.created.min(b.created)) / TICKS_PER_MS)
    }

    pub(in crate::media_engine) fn can_start(self, now: u64) -> bool {
        self.elapsed(now).is_some_and(|age| age <= MAX_START_MS)
    }

    pub(in crate::media_engine) fn remaining_ms(self, now: u64) -> u64 {
        self.elapsed(now)
            .map_or(0, |age| END_MS.saturating_sub(age).min(3600))
    }

    // Only copies of candidate setup datagrams on the two local endpoints.
    // The parser still validates framing and peer consistency independently.
    pub(in crate::media_engine) fn filter(self, source: Ipv4Addr, index: u32) -> String {
        let [a, b] = self.ports();
        format!("ip and udp and !loopback and !impostor and ifIdx == {index} and \
            (udp.PayloadLength == 74 or (udp.PayloadLength >= 20 and udp.PayloadLength <= 1024 and udp.Payload32[1] == 0x2112a442)) and \
            ((outbound and ip.SrcAddr == {source} and (udp.SrcPort == {a} or udp.SrcPort == {b})) or \
            (inbound and ip.DstAddr == {source} and (udp.DstPort == {a} or udp.DstPort == {b})))")
    }
}

// One observation for each distinct generation. Do not retry an interrupted
// sample or start a driver on every tick of an established call.
#[derive(Default)]
pub(in crate::media_engine) struct Budget {
    last: Option<Window>,
    used: u8,
}

impl Budget {
    pub(in crate::media_engine) fn admit(&mut self, w: Window, now: u64) -> bool {
        if self.used >= 3 || self.last == Some(w) || !w.can_start(now) {
            return false;
        }
        self.used += 1;
        self.last = Some(w);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const T: u64 = 5000 * TICKS_PER_MS;

    fn sample() -> Snapshot {
        let a = Binding {
            local: Ipv4Addr::UNSPECIFIED,
            port: 47003,
            pid: 7,
            created: T,
        };
        Snapshot {
            bindings: vec![a, Binding { port: 47002, ..a }],
            root: 1,
        }
    }

    #[test]
    fn only_a_single_fresh_wildcard_pair_from_one_child() {
        let mut s = sample();
        let w = s.window().unwrap();
        assert_eq!(w.ports(), [47002, 47003]);
        assert!(!w.can_start(T - 1));
        assert!(w.can_start(T));
        assert!(!w.can_start(T + 2501 * TICKS_PER_MS));
        assert_eq!(w.remaining_ms(T), 3600);
        assert_eq!(w.remaining_ms(T + 4700 * TICKS_PER_MS), 200);
        assert_eq!(w.remaining_ms(T + 5000 * TICKS_PER_MS), 0);
        assert_eq!(w.remaining_ms(T - 1), 0);
        let filter = w.filter(Ipv4Addr::new(192, 0, 2, 7), 17);
        for term in [
            "ifIdx == 17 ",
            "ip.SrcAddr == 192.0.2.7 ",
            "ip.DstAddr == 192.0.2.7 ",
            "udp.SrcPort == 47002",
            "udp.DstPort == 47003",
            "udp.Payload32[1] == 0x2112a442",
        ] {
            assert!(filter.contains(term));
        }
        let saved = s.bindings[0];
        for bad in [
            Binding { pid: 8, ..saved },
            Binding {
                port: 47002,
                ..saved
            },
            Binding { port: 53, ..saved },
            Binding {
                created: T + 1101 * TICKS_PER_MS,
                ..saved
            },
            Binding {
                local: Ipv4Addr::LOCALHOST,
                ..saved
            },
        ] {
            s.bindings[0] = bad;
            assert!(s.window().is_none());
        }
        s.bindings[0] = saved;
        s.root = saved.pid;
        assert!(s.window().is_none());
        s.root = 1;
        s.bindings.push(saved);
        assert!(s.window().is_none());
        s.bindings.truncate(1);
        assert!(s.window().is_none());
    }

    #[test]
    fn port_reuse_requires_new_generation_and_observations_are_bounded() {
        let mut b = Budget::default();
        for n in 0..5 {
            let mut s = sample();
            for r in &mut s.bindings {
                r.created += n;
            }
            let w = s.window().unwrap();
            assert_eq!(b.admit(w, T + n), n < 3);
            assert!(!b.admit(w, T + n));
        }
    }
}
