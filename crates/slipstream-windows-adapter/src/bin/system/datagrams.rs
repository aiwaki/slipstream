//! Translate admitted IPv4 datagrams through connected, interface-bound
//! sockets. Only a client retry of an unanswered IP discovery can change
//! the local socket, never the destination or the application's datagram.
use super::stack::{Stack, UDP_IDLE, UDP_LIMIT, UDP_PAYLOAD};
use super::voice_protocol::{discovery_request, initial_request, Exchange};
use std::collections::{HashMap, VecDeque};
use std::io::{self, ErrorKind};
use std::net::{SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};
#[cfg(windows)]
use windows_sys::Win32::Networking::WinSock::WSAEMSGSIZE;

type Pair = (SocketAddrV4, SocketAddrV4);

#[cfg(all(
    feature = "media-engine",
    any(test, all(windows, target_arch = "x86_64"))
))]
pub(crate) mod activity;

// Cap both work per tick and latency behind a busy port. The pending queue
// holds only whole datagrams. Failed/partial sends are never replayed.
const IO_BUDGET: usize = 512;
const BURST: usize = 8;
const PENDING: usize = 16;

const RETRY_AFTER: Duration = Duration::from_millis(750);
// One grace period per silent flow, never extended by another retry.
const LATE_REPLY_GRACE: Duration = Duration::from_secs(2);

/// Evidence for the last owner-checked pair only. Exchanged means that
/// one matching IP discovery reply entered the stack, not that audio works.
#[cfg(all(
    feature = "media-engine",
    any(test, all(windows, target_arch = "x86_64"))
))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum VoiceObservation {
    Prepared,
    Waiting,
    Exchanged,
    Expired,
    Unknown,
}

#[cfg(all(
    feature = "media-engine",
    any(test, all(windows, target_arch = "x86_64"))
))]
struct VoiceAttempt {
    approved: Instant,
    pairs: [Pair; 2],
    keys: [crate::voice_protocol::DiscoveryKey; 2],
    states: [VoiceObservation; 2],
}

#[cfg(all(
    feature = "media-engine",
    any(test, all(windows, target_arch = "x86_64"))
))]
impl VoiceAttempt {
    // Bound the *whole* observation, even if client retries keep refreshing
    // an individual Exchange. Forget it before either mapping can be reused.
    const WINDOW: Duration = Duration::from_secs(30);
    const KEEP: Duration = Duration::from_secs(40);

    fn active_leg(&self, pair: Pair, now: Instant) -> Option<usize> {
        if now.checked_duration_since(self.approved)? >= Self::WINDOW {
            return None;
        }
        self.pairs.iter().position(|&p| p == pair)
    }

    fn sent(&mut self, pair: Pair, data: &[u8], now: Instant) {
        use VoiceObservation::*;
        let Some(i) = self.active_leg(pair, now) else {
            return;
        };
        if matches!(self.states[i], Prepared | Waiting) {
            // A reply echoes only the SSRC. After a different request on
            // this mapping it can no longer prove the original exchange.
            self.states[i] = if initial_request(data) == Some(self.keys[i]) {
                Waiting
            } else {
                Unknown
            };
        }
    }

    // Only the first successful transition can start a socket observation.
    fn matched(&mut self, pair: Pair, queued: bool, now: Instant) -> bool {
        let Some(i) = self.active_leg(pair, now) else {
            return false;
        };
        if self.states[i] != VoiceObservation::Waiting {
            return false;
        }
        self.states[i] = if queued {
            VoiceObservation::Exchanged
        } else {
            VoiceObservation::Unknown
        };
        queued
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Discovery {
    pub(super) requests: u64,
    pub(super) sent: u64,
    pub(super) replies: u64,
    pub(super) queued: u64,
    pub(super) rebound: u64,
    pub(super) restored: u64,
    // Complete inbound datagrams on a socket still waiting for a match.
    pub(super) unmatched: u64,
}

// Aggregate reasons only. A mapping can send several early retries,
// but can lose eligibility permanently only once.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct RetrySkips {
    pub(super) early: u64,
    pub(super) invalid: u64,
    pub(super) changed_id: u64,
    pub(super) changed_port: u64,
    pub(super) mixed: u64,
    pub(super) queue_check: u64,
    pub(super) open_failed: u64,
}

struct Previous {
    socket: UdpSocket,
    discovery: Exchange,
    replaced: Instant,
}

struct Flow {
    #[cfg(all(
        feature = "media-engine",
        any(test, all(windows, target_arch = "x86_64"))
    ))]
    activity: Option<activity::Leg>,
    previous: Option<Previous>,
    socket: UdpSocket,
    last: Instant,
    pending: VecDeque<Vec<u8>>,
    discovery: Exchange,
    // Permanently cleared after traffic other than initial discovery, an
    // inbound datagram, or one attempt to obtain a new source port.
    may_rebind: bool,
}

impl Flow {
    fn mark_active(&mut self, stack: &mut Stack, pair: Pair, now: Instant) {
        self.last = now;
        stack.note_udp_activity(pair, now);
    }

    fn receive_queue_empty(&self) -> bool {
        matches!(self.socket.peek(&mut [0; UDP_PAYLOAD + 1]), Err(e) if e.kind() == ErrorKind::WouldBlock)
    }

    fn retry_discovery(
        &mut self,
        now: Instant,
        open: impl FnOnce() -> io::Result<UdpSocket>,
        skips: &mut RetrySkips,
    ) -> bool {
        if !self.may_rebind {
            return false;
        }
        let Some(data) = self.pending.front() else {
            return false;
        };
        let Some(key) = initial_request(data) else {
            if discovery_request(data).is_some() {
                skips.invalid = skips.invalid.saturating_add(1);
            } else if self.discovery.pending().is_some() {
                skips.mixed = skips.mixed.saturating_add(1);
            }
            self.may_rebind = false;
            return false;
        };
        let Some((previous, sent)) = self.discovery.pending() else {
            return false;
        };
        if previous != key {
            if previous.same_ssrc(key) {
                skips.changed_port = skips.changed_port.saturating_add(1);
            } else {
                skips.changed_id = skips.changed_id.saturating_add(1);
            }
            self.may_rebind = false;
            return false;
        }
        if now.saturating_duration_since(sent) < RETRY_AFTER {
            return false;
        }
        self.may_rebind = false;
        // Never discard an already queued response. Keep the existing
        // mapping if allocation fails. No synthetic traffic or replay.
        if !self.receive_queue_empty() {
            skips.queue_check = skips.queue_check.saturating_add(1);
            return false;
        }
        let Ok(next) = open() else {
            skips.open_failed = skips.open_failed.saturating_add(1);
            return false;
        };
        // Route validation, bind and connect can take long enough for a
        // reply to arrive. Leave it on the original socket for pump().
        if !self.receive_queue_empty() {
            skips.queue_check = skips.queue_check.saturating_add(1);
            return false;
        }
        self.previous = Some(Previous {
            socket: std::mem::replace(&mut self.socket, next),
            discovery: std::mem::take(&mut self.discovery),
            replaced: now,
        });
        true
    }

    // The reply advertises the mapping of the socket it arrived on.
    // Prefer the active socket. Restore the original only for a matching
    // delayed reply to the same outstanding exchange, never for media.
    fn receive(
        &mut self,
        buf: &mut [u8],
        now: Instant,
        budget: &mut usize,
        counters: &mut Discovery,
    ) -> io::Result<usize> {
        match self.socket.recv(buf) {
            Err(e) if e.kind() == ErrorKind::WouldBlock && *budget > 0 => {
                let Some(old) = &mut self.previous else {
                    return Err(e);
                };
                *budget -= 1;
                let n = old.socket.recv(buf)?;
                if !old.discovery.matches(&buf[..n], now) {
                    counters.unmatched = counters.unmatched.saturating_add(1);
                    return Err(e);
                }
                std::mem::swap(&mut self.socket, &mut old.socket);
                std::mem::swap(&mut self.discovery, &mut old.discovery);
                self.previous = None;
                counters.restored = counters.restored.saturating_add(1);
                Ok(n)
            }
            result => {
                if result.is_ok() {
                    self.previous = None;
                }
                result
            }
        }
    }
}

#[derive(Default)]
pub(super) struct Datagrams {
    flows: HashMap<Pair, Flow>,
    rotation: Rotation,
    pub(super) sent: u64,
    pub(super) received: u64,
    pub(super) dropped: u64,
    pub(super) discovery: Discovery,
    pub(super) retry_skips: RetrySkips,
    #[cfg(all(
        feature = "media-engine",
        any(test, all(windows, target_arch = "x86_64"))
    ))]
    pub(super) voice_start: Option<crate::media_engine::voice_start::Gate>,
    #[cfg(all(
        feature = "media-engine",
        any(test, all(windows, target_arch = "x86_64"))
    ))]
    voice_attempt: Option<VoiceAttempt>,
}

impl Datagrams {
    #[cfg(all(
        feature = "media-engine",
        any(test, all(windows, target_arch = "x86_64"))
    ))]
    pub(crate) fn voice_observation(&self, now: Instant) -> Option<VoiceObservation> {
        use VoiceObservation::*;
        let attempt = self.voice_attempt.as_ref()?;
        let age = now.checked_duration_since(attempt.approved)?;
        if age >= VoiceAttempt::KEEP {
            return None;
        }
        Some(if attempt.states.contains(&Exchanged) {
            Exchanged
        } else if attempt.states.contains(&Unknown) {
            Unknown
        } else if age >= VoiceAttempt::WINDOW {
            Expired
        } else if attempt.states.contains(&Waiting) {
            Waiting
        } else {
            Prepared
        })
    }

    /// Called once per tick, including when only the remote end is sending.
    /// The caller connects each new socket to its peer on the original uplink.
    /// A failed socket is local to this tuple, never fatal to unrelated calls.
    pub(super) fn pump(
        &mut self,
        stack: &mut Stack,
        now: Instant,
        mut open: impl FnMut(SocketAddrV4) -> io::Result<UdpSocket>,
    ) -> io::Result<()> {
        self.flows.retain(|pair, flow| {
            if flow.previous.as_mut().is_some_and(|old| {
                now.saturating_duration_since(old.replaced) >= LATE_REPLY_GRACE
                    || old.discovery.expire(now)
            }) {
                flow.previous = None;
            }
            if flow.discovery.expire(now) {
                flow.may_rebind = false;
            }
            if now.saturating_duration_since(flow.last) >= UDP_IDLE {
                // The native deadline can pass during an adapter flush,
                // after tick_io admitted a retry on the same addresses.
                stack.invalidate_udp_replies(*pair);
                self.dropped = self.dropped.saturating_add(flow.pending.len() as u64);
                false
            } else {
                true
            }
        });
        self.rotation.retain(|pair| self.flows.contains_key(pair));
        let mut rejected = false;
        for (client, peer, data) in stack.take_udp() {
            if discovery_request(&data).is_some() {
                self.discovery.requests = self.discovery.requests.saturating_add(1);
            }
            let pair = (client, peer);
            let available = self.flows.len() < UDP_LIMIT;
            let flow = match self.flows.entry(pair) {
                std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
                std::collections::hash_map::Entry::Vacant(e) => {
                    if !available {
                        rejected = true;
                        self.dropped = self.dropped.saturating_add(1);
                        continue;
                    }
                    let Ok(socket) = open(peer) else {
                        rejected = true;
                        self.dropped = self.dropped.saturating_add(1);
                        continue;
                    };
                    #[cfg(all(
                        feature = "media-engine",
                        any(test, all(windows, target_arch = "x86_64"))
                    ))]
                    if let Some(start) = &mut self.voice_start {
                        start.note(client, peer, &data, now);
                    }
                    // Match the native lifetime even if a delayed flush or the
                    // voice gate defers the first successful send.
                    stack.note_udp_activity(pair, now);
                    self.rotation.order.push_back(pair);
                    e.insert(Flow {
                        #[cfg(all(
                            feature = "media-engine",
                            any(test, all(windows, target_arch = "x86_64"))
                        ))]
                        activity: None,
                        previous: None,
                        socket,
                        last: now,
                        pending: VecDeque::new(),
                        discovery: Exchange::default(),
                        may_rebind: true,
                    })
                }
            };
            #[cfg(all(
                feature = "media-engine",
                any(test, all(windows, target_arch = "x86_64"))
            ))]
            if flow.pending.len() == 1 {
                if let Some(start) = &mut self.voice_start {
                    start.discard_single(client, peer, now);
                }
            }
            // Even a mixed packet discarded by the queue ends the grace period.
            if flow.previous.as_ref().is_some_and(|old| {
                old.discovery.pending().map(|(key, _)| key) != initial_request(&data)
            }) {
                flow.previous = None;
            }
            // A valid retry is byte-identical to the initial request. A
            // different packet behind it rules out a silent mapping, even
            // if this packet won't fit. Check before sending the first one.
            if flow.may_rebind && flow.pending.front().is_some_and(|first| first != &data) {
                if flow.discovery.pending().is_some()
                    || flow
                        .pending
                        .front()
                        .is_some_and(|first| discovery_request(first).is_some())
                    || discovery_request(&data).is_some()
                {
                    self.retry_skips.mixed = self.retry_skips.mixed.saturating_add(1);
                }
                flow.may_rebind = false;
            }
            if flow.pending.len() >= PENDING {
                self.dropped = self.dropped.saturating_add(1);
            } else {
                flow.pending.push_back(data);
            }
        }

        // A later packet for the same pair can succeed in this batch.
        // Release only reservations with no socket after all opens.
        if rejected {
            stack.retain_udp_flows(|pair| self.flows.contains_key(pair));
        }

        // The two mappings must still contain only their original
        // Discovery datagrams. A mixed queue disqualifies both sockets.
        #[cfg(all(
            feature = "media-engine",
            any(test, all(windows, target_arch = "x86_64"))
        ))]
        let approved = self.voice_start.as_mut().and_then(|start| {
            let pairs = start.poll(now)?;
            let clean_key = |pair: &Pair| {
                let f = self.flows.get(pair)?;
                if !f.may_rebind || f.discovery.pending().is_some() || f.pending.len() != 1 {
                    return None;
                }
                let key = initial_request(&f.pending[0])?;
                f.receive_queue_empty().then_some(key)
            };
            let checked = || Some([clean_key(&pairs[0])?, clean_key(&pairs[1])?]);
            let Some(keys) = checked() else {
                start.reject_queue();
                return None;
            };
            self.voice_attempt = Some(VoiceAttempt {
                approved: now,
                pairs,
                keys,
                states: [VoiceObservation::Prepared; 2],
            });
            Some(pairs)
        });

        #[cfg(all(
            feature = "media-engine",
            any(test, all(windows, target_arch = "x86_64"))
        ))]
        if let Some(pairs) = approved {
            // Supersede the old pair even if it is still busy. The new
            // flows are unarmed until their own matching replies queue.
            for flow in self.flows.values_mut() {
                flow.activity = None;
            }
            self.rotation.prioritize(pairs);
        } else if self.voice_attempt.as_ref().is_some_and(|attempt| {
            now.saturating_duration_since(attempt.approved) >= VoiceAttempt::KEEP
        }) {
            self.voice_attempt = None;
        }

        let mut buf = [0; UDP_PAYLOAD + 1];
        let draining = stack.draining_udp();
        let turn = |pair: Pair, budget: &mut usize| {
            let flow = self
                .flows
                .get_mut(&pair)
                .ok_or_else(|| io::Error::other("missing UDP flow"))?;
            let sends = BURST;
            #[cfg(all(
                feature = "media-engine",
                any(test, all(windows, target_arch = "x86_64"))
            ))]
            let sends = if let Some(start) = &mut self.voice_start {
                if start.waiting(pair.0, pair.1) {
                    return Ok(Turn::Done);
                }
                if approved.is_some_and(|pairs| pairs.contains(&pair)) {
                    // Once per fresh socket. Keep the mapping stable even
                    // on a short write. The original always gets its turn.
                    flow.may_rebind = false;
                    let used = start.warm_up(&flow.socket);
                    *budget -= used;
                    sends - used
                } else {
                    sends
                }
            } else {
                sends
            };
            for _ in 0..sends {
                if flow.retry_discovery(now, || open(pair.1), &mut self.retry_skips) {
                    self.discovery.rebound = self.discovery.rebound.saturating_add(1);
                }
                let Some(data) = flow.pending.front() else {
                    break;
                };
                *budget -= 1;
                match flow.socket.send(data) {
                    Ok(n) if n == data.len() => {
                        self.sent = self.sent.saturating_add(1);
                        #[cfg(all(
                            feature = "media-engine",
                            any(test, all(windows, target_arch = "x86_64"))
                        ))]
                        activity::sent(&mut flow.activity, data, now);
                        if let Some(key) = discovery_request(data) {
                            // Only a too-early repeat retains both the pending
                            // request and eligibility. Count after a full send
                            // so a blocked socket cannot inflate the count.
                            if flow.may_rebind && flow.discovery.pending().is_some() {
                                self.retry_skips.early = self.retry_skips.early.saturating_add(1);
                            }
                            flow.discovery.sent(key, now);
                            #[cfg(all(
                                feature = "media-engine",
                                any(test, all(windows, target_arch = "x86_64"))
                            ))]
                            if let Some(attempt) = &mut self.voice_attempt {
                                attempt.sent(pair, data, now);
                            }
                            self.discovery.sent = self.discovery.sent.saturating_add(1);
                        }
                        flow.mark_active(stack, pair, now);
                    }
                    Err(e)
                        if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) =>
                    {
                        break
                    }
                    _ => self.dropped = self.dropped.saturating_add(1),
                }
                flow.pending.pop_front();
            }
            if draining {
                return Ok(Turn::Done);
            }
            // Each visit has at least BURST operations left. A check of
            // the previous socket also consumes one of those operations.
            let stop_at = *budget - BURST;
            let mut read = false;
            while *budget > stop_at {
                *budget -= 1;
                // Leave the datagram on its native socket until this shared
                // port can enqueue a complete reply. Other ports still run.
                if stack.udp_reply_backpressured(pair.0, pair.1) {
                    return Ok(if read { Turn::Partial } else { Turn::PortFull });
                }
                read = true;
                match flow.receive(&mut buf, now, budget, &mut self.discovery) {
                    Ok(n) if n <= UDP_PAYLOAD => {
                        flow.may_rebind = false;
                        let data = &buf[..n];
                        let matched = flow.discovery.reply(data, now);
                        if matched {
                            self.discovery.replies = self.discovery.replies.saturating_add(1);
                        } else if flow.discovery.pending().is_some() {
                            // reply() expires stale requests. An unrelated packet must
                            // neither consume the pending match nor stop delivery.
                            self.discovery.unmatched = self.discovery.unmatched.saturating_add(1);
                        }
                        let queued = stack.reply_udp(pair.0, pair.1, data);
                        #[cfg(all(
                            feature = "media-engine",
                            any(test, all(windows, target_arch = "x86_64"))
                        ))]
                        if matched {
                            if self
                                .voice_attempt
                                .as_mut()
                                .is_some_and(|attempt| attempt.matched(pair, queued, now))
                            {
                                flow.activity = Some(activity::Leg::default());
                            }
                        } else if queued {
                            if let Some(leg) = &mut flow.activity {
                                leg.queued(data, now);
                            }
                        }
                        if queued {
                            flow.mark_active(stack, pair, now);
                            self.received = self.received.saturating_add(1);
                            if matched {
                                self.discovery.queued = self.discovery.queued.saturating_add(1);
                            }
                        } else {
                            self.dropped = self.dropped.saturating_add(1);
                        }
                    }
                    Ok(_) => {
                        flow.may_rebind = false;
                        self.dropped = self.dropped.saturating_add(1);
                    }
                    Err(e) => {
                        if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) {
                            break;
                        }
                        // Winsock consumes an oversized datagram on WSAEMSGSIZE.
                        // As with Ok(_) above, this mapping has received traffic.
                        #[cfg(windows)]
                        if e.raw_os_error() == Some(WSAEMSGSIZE) {
                            flow.previous = None;
                            flow.may_rebind = false;
                        }
                        self.dropped = self.dropped.saturating_add(1);
                        break;
                    }
                }
            }
            Ok(Turn::Done)
        };
        if draining {
            self.rotation.send_only(turn)
        } else {
            self.rotation.visit(turn)
        }
    }
}

enum Turn {
    Done,
    Partial,
    PortFull,
}

#[derive(Default)]
struct Rotation {
    order: VecDeque<Pair>,
    // A busy lap can span multiple ticks. Keep visited pairs out of the
    // current lap until every remaining receiver has had its turn.
    visited: VecDeque<Pair>,
    // Keep unfinished turns in FIFO order ahead of completed bursts.
    deferred: VecDeque<Pair>,
    partial: bool,
    // During a full adapter drain no port can accept a new reply.
    // Keep outgoing traffic moving without spending any receiver's turn.
    next_send: Option<Pair>,
}

impl Rotation {
    // A waiting flow may already be in the visited half of a lap. Put
    // both mappings in this tick's budget or a one-tick grant could be
    // consumed by only one of them. Preserve every other flow's order.
    #[cfg(all(
        feature = "media-engine",
        any(test, all(windows, target_arch = "x86_64"))
    ))]
    fn prioritize(&mut self, pairs: [Pair; 2]) {
        self.next_send = None;
        self.order.retain(|p| !pairs.contains(p));
        self.visited.retain(|p| !pairs.contains(p));
        self.deferred.retain(|p| !pairs.contains(p));
        for pair in pairs.into_iter().rev() {
            self.order.push_front(pair);
        }
    }

    fn retain(&mut self, live: impl Fn(&Pair) -> bool) {
        self.order.retain(&live);
        self.visited.retain(&live);
        self.deferred.retain(&live);
        self.next_send = self.next_send.filter(live);
        // The unvisited tail may have expired between ticks.
        self.advance_if_complete();
    }

    fn advance_if_complete(&mut self) {
        if !self.order.is_empty() {
            return;
        }
        if !self.deferred.is_empty() {
            std::mem::swap(&mut self.order, &mut self.deferred);
            self.order.append(&mut self.visited);
        } else if !self.visited.is_empty() {
            std::mem::swap(&mut self.order, &mut self.visited);
            if !self.partial {
                self.order.rotate_left(1);
            }
        }
        self.partial = false;
    }

    fn send_only(
        &mut self,
        mut turn: impl FnMut(Pair, &mut usize) -> io::Result<Turn>,
    ) -> io::Result<()> {
        // A drain can last several ticks, even partway through a lap.
        // Resume by tuple so that new and expired sockets cannot shift it.
        let pairs = self
            .order
            .iter()
            .chain(&self.deferred)
            .chain(&self.visited)
            .copied();
        let start = self
            .next_send
            .take()
            .and_then(|next| pairs.clone().position(|p| p == next))
            .unwrap_or(0);
        let mut budget = IO_BUDGET;
        for pair in pairs.clone().skip(start).chain(pairs.take(start)) {
            if budget < BURST {
                self.next_send = Some(pair);
                break;
            }
            turn(pair, &mut budget)?;
        }
        Ok(())
    }

    fn visit(
        &mut self,
        mut turn: impl FnMut(Pair, &mut usize) -> io::Result<Turn>,
    ) -> io::Result<()> {
        self.next_send = None;
        let mut budget = IO_BUDGET;
        // Reserve a full send and receive burst. On exhaustion the
        // first unvisited pair stays at the front for the next tick.
        while budget >= BURST * 2 {
            let Some(pair) = self.order.pop_front() else {
                break;
            };
            match turn(pair, &mut budget)? {
                Turn::Done => self.visited.push_back(pair),
                // Continue a cut-short burst ahead of later misses on
                // this port. Putting it after them can pin the same flow
                // to the single remaining slot on every lap (8/8/1/0/0).
                Turn::Partial if self.visited.iter().any(|p| p.1.port() == pair.1.port()) => {
                    self.deferred.push_back(pair);
                }
                // A port with room for less than one burst must still
                // rotate its first receiver behind those that got none.
                Turn::Partial => {
                    self.partial = true;
                    self.visited.push_front(pair);
                }
                Turn::PortFull => self.deferred.push_back(pair),
            }
        }
        self.advance_if_complete();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(id: u16) -> Pair {
        let client = SocketAddrV4::new([192, 0, 2, 1].into(), 10000 + id);
        let port = if id % 63 < 9 { id / 63 } else { id };
        (
            client,
            SocketAddrV4::new([192, 0, 2, 2].into(), 50000 + port),
        )
    }

    #[cfg(feature = "media-engine")]
    #[test]
    fn voice_observation_requires_a_full_send_and_retries_do_not_extend_it() {
        use VoiceObservation::*;
        let approved = Instant::now();
        let mut data = [0; 74];
        data[..8].copy_from_slice(&[0, 1, 0, 70, 1, 2, 3, 4]);
        let mut relay = Datagrams {
            voice_attempt: Some(VoiceAttempt {
                approved,
                pairs: [pair(1), pair(2)],
                keys: [initial_request(&data).unwrap(); 2],
                states: [Prepared; 2],
            }),
            ..Datagrams::default()
        };
        let expiry = approved + VoiceAttempt::WINDOW;
        relay
            .voice_attempt
            .as_mut()
            .unwrap()
            .matched(pair(1), true, approved);
        assert_eq!(relay.voice_observation(approved), Some(Prepared));
        let attempt = relay.voice_attempt.as_mut().unwrap();
        attempt.sent(pair(1), &data, approved);
        attempt.sent(pair(1), &data, expiry - Duration::from_millis(1));
        attempt.matched(pair(1), true, expiry);
        assert_eq!(relay.voice_observation(expiry), Some(Expired));
    }

    #[cfg(feature = "media-engine")]
    #[test]
    fn voice_start_keeps_both_ports_together_across_a_busy_lap() -> io::Result<()> {
        let mut r = Rotation::default();
        r.order.extend((0..100).map(pair));
        r.visit(|_, budget| {
            *budget -= 2 * BURST;
            Ok(Turn::Done)
        })?;
        let slots = [pair(1), pair(99)];
        assert!(r.visited.contains(&slots[0]) && r.order.contains(&slots[1]));
        r.prioritize(slots);
        let mut observed = Vec::new();
        r.visit(|p, budget| {
            observed.push(p);
            *budget -= 2 * BURST;
            Ok(Turn::Done)
        })?;
        assert_eq!(&observed[..2], &slots);
        let remaining: std::collections::HashSet<_> = r.order.iter().chain(&r.visited).collect();
        assert_eq!(remaining.len(), 100);
        assert_eq!(r.order.len() + r.visited.len(), 100);
        Ok(())
    }

    #[test]
    #[cfg(feature = "media-engine")]
    fn voice_pair_preempts_drain_sends_and_keeps_both_receive_turns() -> io::Result<()> {
        let mut r = Rotation::default();
        r.order.extend((0..110).map(pair));
        r.visit(|p, budget| {
            *budget -= 2 * BURST;
            Ok(if p == pair(4) {
                Turn::PortFull
            } else {
                Turn::Done
            })
        })?;
        r.send_only(|_, budget| {
            *budget -= BURST;
            Ok(Turn::Done)
        })?;
        assert_eq!(r.next_send, Some(pair(96)));
        let approved = [pair(4), pair(7)];
        r.prioritize(approved);
        let mut sends = Vec::new();
        r.send_only(|p, budget| {
            *budget -= BURST;
            sends.push(p);
            Ok(Turn::Done)
        })?;
        assert_eq!(&sends[..2], &approved);
        let mut reads = Vec::new();
        r.visit(|p, _| {
            reads.push(p);
            Ok(Turn::Done)
        })?;
        assert_eq!(&reads[..2], &approved);
        assert_eq!(r.order.len(), 110);
        assert_eq!(
            r.order
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len(),
            110
        );
        Ok(())
    }

    #[test]
    fn udp_drain_sends_resume_without_consuming_an_interrupted_receive_lap() -> io::Result<()> {
        let mut r = Rotation::default();
        r.order.extend((0..130).map(pair));
        r.visit(|p, budget| {
            *budget -= 2 * BURST;
            Ok(if p == pair(1) {
                Turn::PortFull
            } else {
                Turn::Done
            })
        })?;
        assert_eq!(r.order.front(), Some(&pair(32)));
        let mut sent = Vec::new();
        for _ in 0..2 {
            r.send_only(|p, budget| {
                *budget -= BURST;
                sent.push(p);
                Ok(Turn::Done)
            })?;
            // An earlier expiration must not shift the send cursor.
            r.retain(|p| *p != pair(35));
        }
        let expected = (32..130)
            .chain([1, 0])
            .chain(2..30)
            .map(pair)
            .collect::<Vec<_>>();
        assert_eq!(sent, expected);
        assert_eq!(r.next_send, Some(pair(30)));
        assert_eq!(r.order.front(), Some(&pair(32)));
        r.retain(|p| *p != pair(30));
        assert_eq!(r.next_send, None);
        r.visit(|_, _| Ok(Turn::Done))?;
        assert_eq!(r.order.front(), Some(&pair(1)));
        assert_eq!(r.order.len(), 128);
        Ok(())
    }

    #[test]
    fn udp_deferred_receivers_lead_in_order_regardless_of_other_ports() -> io::Result<()> {
        let mut r = Rotation::default();
        // Two shared ports and 42 unrelated flows. One port has room
        // for a single packet, the other for two bursts plus one.
        r.order.extend((0..3).chain(63..66).chain(10..52).map(pair));
        let mut delivered = [[0; 3]; 2];
        for _ in 0..6 {
            let mut slots = [1, BURST * 2 + 1];
            r.visit(|p, budget| {
                let port = usize::from(p.1.port() - 50000);
                if port >= 2 {
                    *budget -= BURST;
                    return Ok(Turn::Done);
                }
                let n = slots[port].min(BURST);
                slots[port] -= n;
                *budget -= (n + 1).min(BURST);
                delivered[port][usize::from(p.0.port() - 10000) % 63] += n;
                Ok(match n {
                    0 => Turn::PortFull,
                    BURST => Turn::Done,
                    _ => Turn::Partial,
                })
            })?;
        }
        assert_eq!(delivered[0], [2; 3]);
        assert_eq!(delivered[1], [34; 3]);
        Ok(())
    }

    #[test]
    fn udp_shared_port_does_not_pin_one_receiver_to_the_partial_burst() -> io::Result<()> {
        let mut r = Rotation::default();
        r.order.extend((0..5).map(pair));
        let mut delivered = [0; 5];
        // A 64 KiB port admits 17 replies of 3800 bytes. The two
        // skipped receivers alternate with the two full bursts, leaving
        // the same receiver stuck in the middle unless it gets a turn.
        for _ in 0..10 {
            let mut slots = 2 * BURST + 1;
            r.visit(|p, budget| {
                let n = slots.min(BURST);
                slots -= n;
                *budget -= (n + 1).min(BURST);
                delivered[usize::from(p.0.port() - 10000)] += n;
                Ok(match n {
                    0 => Turn::PortFull,
                    BURST => Turn::Done,
                    _ => Turn::Partial,
                })
            })?;
            assert_eq!(slots, 0);
        }
        assert_eq!(delivered, [34; 5]);
        Ok(())
    }

    #[test]
    fn udp_rotation_shares_ports_even_when_a_lap_spans_multiple_budgets() -> io::Result<()> {
        let mut rotation = Rotation::default();
        rotation.order.extend((0..126).map(pair));
        let mut delivered = [0; 126];
        // Each half contains nine receivers sharing 64 slots, followed by
        // 54 independent receivers. 62 full bursts plus one blocked read
        // leave 15 operations, too few to start a new turn.
        for _ in 0..4 {
            let mut slots = HashMap::new();
            let mut seen = [false; 126];
            rotation.visit(|(client, peer), budget| {
                let i = usize::from(client.port() - 10000);
                assert!(!seen[i]);
                seen[i] = true;
                assert!(*budget >= BURST * 2);
                let left = slots.entry(peer.port()).or_insert(64);
                let n = BURST.min(*left);
                *budget -= n.max(1);
                *left -= n;
                delivered[i] += n;
                Ok(if n == 0 { Turn::PortFull } else { Turn::Done })
            })?;
        }
        for (i, count) in delivered.into_iter().enumerate() {
            assert!(count > 0, "shared-port receiver {i} starved");
        }
        Ok(())
    }

    #[test]
    fn udp_rotation_expires_both_halves_of_an_interrupted_lap() -> io::Result<()> {
        let mut rotation = Rotation::default();
        rotation.order.extend((0..34).map(pair));
        let mut seen = Vec::new();
        rotation.visit(|p, budget| {
            seen.push(p);
            *budget -= BURST * 2;
            Ok(Turn::Done)
        })?;
        assert_eq!(seen, (0..32).map(pair).collect::<Vec<_>>());
        // Expire a visited pair and the entire unvisited tail. A new
        // mapping with the same tuple must get exactly one turn.
        rotation.retain(|p| p.0.port() < 10032 && *p != pair(1));
        rotation.order.push_back(pair(1));
        seen.clear();
        rotation.visit(|p, _| {
            seen.push(p);
            Ok(Turn::Done)
        })?;
        let expected = (2..32).chain([0, 1]).map(pair).collect::<Vec<_>>();
        assert_eq!(seen, expected);
        Ok(())
    }
}
