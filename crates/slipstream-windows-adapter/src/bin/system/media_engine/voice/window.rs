//! Admission for the short, passive handshake window. A closed socket or
//! a reused local port must never inherit the previous observation.
use super::{Binding, Snapshot};
use std::net::Ipv4Addr;

const TICKS_PER_MS: u64 = 10_000;
const MAX_START_MS: u64 = 2_500;
const END_MS: u64 = 4_900;
const LOGIN: u64 = 6_000 * TICKS_PER_MS;
const PAIR_SPAN: u64 = 1_100 * TICKS_PER_MS;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::media_engine) struct Window([Binding; 2]);

impl Snapshot {
    pub(in crate::media_engine) fn window(&self) -> Option<Window> {
        self.select_pair(None)
    }

    // Only the active trial also verifies the exact two observed source
    // ports. The passive observer must still reject any third recent bind.
    pub(in crate::media_engine) fn startup_window(&self, launch: u64) -> Option<Window> {
        self.select_pair(Some(launch))
            .filter(|w| w.after_login(launch))
    }

    fn select_pair(&self, launch: Option<u64>) -> Option<Window> {
        if !self.stable_set {
            return None;
        }
        // Desktop can leave one background socket open while the call
        // creates a new pair. Only consider the newest setup generation.
        // Never pick two out of three contemporaneous bindings.
        let latest = self.bindings.iter().map(|r| r.created).max()?;
        let mut recent = self
            .bindings
            .iter()
            .filter(|r| latest - r.created <= END_MS * TICKS_PER_MS);
        let (a, b) = (recent.next()?, recent.next()?);
        let (a, b) = if let Some(c) = recent.next() {
            // A login socket can outlive login. Exclude at most one, only
            // if it belongs to the same child and predates BOTH candidates
            // by more than a full pair interval. Never split a close group.
            let start = launch?;
            let mut rows = [a, b, c];
            rows.sort_unstable_by_key(|row| row.created);
            let [old, first, second] = rows;
            if recent.next().is_some()
                || old.pid != first.pid
                || !old.local.is_unspecified()
                || old.port < 1024
                || old.port == first.port
                || old.port == second.port
                || old.created < start
                || old.created - start >= LOGIN
                || first.created - old.created <= PAIR_SPAN
            {
                return None;
            }
            (first, second)
        } else {
            (a, b)
        };
        if a.pid == 0
            || a.pid == self.root
            || a.pid != b.pid
            || [a, b]
                .iter()
                .any(|r| !r.local.is_unspecified() || r.port < 1024 || r.created == 0)
            || a.port == b.port
            || a.created.abs_diff(b.created) > PAIR_SPAN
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

    // A changed peer or a different partner does not make an old bind new.
    // Binding identity includes the process, endpoint and Windows birth time.
    pub(in crate::media_engine) fn shares_binding(self, other: Self) -> bool {
        self.0.iter().any(|binding| other.0.contains(binding))
    }

    // Match each observed bind against the first packet on that port.
    // A replacement created while the ownership check was pending is stale.
    pub(in crate::media_engine) fn existed_by(self, times: [u64; 2]) -> bool {
        self.0
            .iter()
            .zip(times)
            .all(|(binding, t)| binding.created <= t)
    }

    // Two pairs can be created during login, before any voice
    // connection. Do not spend the bounded observations on that burst.
    pub(in crate::media_engine) fn after_login(self, launch: u64) -> bool {
        launch != 0
            && self
                .0
                .iter()
                .all(|r| r.created.saturating_sub(launch) >= LOGIN)
    }

    pub(in crate::media_engine) fn creation_range(self) -> (u64, u64) {
        let [a, b] = self.0;
        (a.created.min(b.created), a.created.max(b.created))
    }

    fn elapsed(self, now: u64) -> Option<u64> {
        let (first, last) = self.creation_range();
        if now < last {
            return None;
        }
        Some((now - first) / TICKS_PER_MS)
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
pub(in crate::media_engine) fn fixture(ports: [u16; 2], created: u64) -> Window {
    Window(ports.map(|port| Binding {
        local: Ipv4Addr::UNSPECIFIED,
        port,
        pid: 7,
        created,
    }))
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
            stable_set: true,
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
    fn only_a_stable_pair_separate_from_background_and_login_can_start() {
        let mut s = sample();
        for b in &mut s.bindings {
            b.created += 15_000 * TICKS_PER_MS;
        }
        let fresh = s.window().unwrap();
        assert!(fresh.after_login(T));
        assert!(!fresh.after_login(T + 10_000 * TICKS_PER_MS));
        assert!(!fresh.after_login(0));
        s.bindings.insert(
            1,
            Binding {
                created: T,
                port: 47004,
                ..s.bindings[0]
            },
        );
        assert!(s.window() == Some(fresh));
        s.stable_set = false;
        assert!(s.window().is_none());
        s.stable_set = true;
        s.bindings[1].created = s.bindings[0].created - END_MS * TICKS_PER_MS;
        assert!(s.window().is_none());
        s.bindings[1].created += 1;
        assert!(s.window().is_none());
        s.bindings[1].created = s.bindings[0].created + (END_MS + 1) * TICKS_PER_MS;
        assert!(s.window().is_none());
    }

    #[test]
    fn voice_start_distinguishes_an_older_login_bind_from_three_current_binds() {
        let mut s = sample();
        for row in &mut s.bindings {
            row.created += 9700 * TICKS_PER_MS;
        }
        let fresh = s.window().unwrap();
        s.bindings.insert(
            0,
            Binding {
                port: 47004,
                created: T + 5200 * TICKS_PER_MS,
                ..s.bindings[0]
            },
        );
        assert!(s.window().is_none());
        assert!(s.startup_window(T) == Some(fresh));
        s.bindings.rotate_left(1);
        assert!(s.startup_window(T) == Some(fresh));
        s.stable_set = false;
        assert!(s.startup_window(T).is_none());
        s.stable_set = true;
        let old = s.bindings[2];
        for ambiguous in [
            Binding {
                created: T + LOGIN,
                ..old
            },
            Binding {
                pid: old.pid + 1,
                ..old
            },
            Binding {
                port: s.bindings[0].port,
                ..old
            },
            Binding {
                local: Ipv4Addr::LOCALHOST,
                ..old
            },
        ] {
            s.bindings[2] = ambiguous;
            assert!(s.startup_window(T).is_none());
        }
        s.bindings[2] = old;
        s.bindings.push(Binding { port: 47005, ..old });
        assert!(s.startup_window(T).is_none());
        s.bindings.pop();
        s.bindings[0].created = old.created + PAIR_SPAN;
        s.bindings[1].created = s.bindings[0].created;
        assert!(s.startup_window(T).is_none());
        s.bindings[0].created = old.created;
        s.bindings.pop();
        assert!(s.startup_window(T).is_none());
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
