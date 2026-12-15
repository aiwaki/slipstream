//! Translate admitted IPv4 datagrams through connected, interface-bound
//! sockets. Only a client retry of an unanswered IP discovery can change
//! the local socket, never the destination or the application's datagram.
use super::stack::{Stack, UDP_IDLE, UDP_LIMIT, UDP_PAYLOAD};
use std::collections::{HashMap, VecDeque};
use std::io::{self, ErrorKind};
use std::net::{IpAddr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};
#[cfg(windows)]
use windows_sys::Win32::Networking::WinSock::WSAEMSGSIZE;

type Pair = (SocketAddrV4, SocketAddrV4);

// Cap both work per tick and latency behind a busy port. The pending queue
// holds only whole datagrams. Failed/partial sends are never replayed.
const IO_BUDGET: usize = 512;
const BURST: usize = 8;
const PENDING: usize = 16;

// https://docs.discord.com/developers/topics/voice-connections#ip-discovery
// This identifies the wire format, not a process or an established call.
const DISCOVERY_WINDOW: Duration = Duration::from_secs(30);
const RETRY_AFTER: Duration = Duration::from_millis(750);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Discovery {
    pub(super) requests: u64,
    pub(super) sent: u64,
    pub(super) replies: u64,
    pub(super) queued: u64,
    pub(super) rebound: u64,
}

fn discovery_request(data: &[u8]) -> Option<[u8; 4]> {
    if data.len() != 74 || data[..4] != [0, 1, 0, 70] {
        return None;
    }
    data[4..8].try_into().ok()
}

fn discovery_reply(data: &[u8], ssrc: [u8; 4]) -> bool {
    if data.len() != 74 || data[..4] != [0, 2, 0, 70] || data[4..8] != ssrc || data[72..] == [0, 0]
    {
        return false;
    }
    let address = &data[8..72];
    let Some(end) = address.iter().position(|&b| b == 0) else {
        return false;
    };
    std::str::from_utf8(&address[..end]).is_ok_and(|s| s.parse::<IpAddr>().is_ok())
}

struct Flow {
    socket: UdpSocket,
    last: Instant,
    pending: VecDeque<Vec<u8>>,
    // Only the latest successful request on this socket. Consume it once,
    // expire it even on a busy flow and never retain the returned address.
    awaiting_discovery: Option<([u8; 4], Instant)>,
    // Permanently cleared after traffic other than initial discovery, an
    // inbound datagram, or one attempt to obtain a new source port.
    may_rebind: bool,
}

impl Flow {
    fn receive_queue_empty(&self) -> bool {
        matches!(self.socket.peek(&mut [0; UDP_PAYLOAD + 1]), Err(e) if e.kind() == ErrorKind::WouldBlock)
    }

    fn retry_discovery(
        &mut self,
        now: Instant,
        open: impl FnOnce() -> io::Result<UdpSocket>,
    ) -> bool {
        if !self.may_rebind {
            return false;
        }
        let Some(data) = self.pending.front() else {
            return false;
        };
        let Some(ssrc) =
            discovery_request(data).filter(|id| *id != [0; 4] && data[8..].iter().all(|&b| b == 0))
        else {
            self.may_rebind = false;
            return false;
        };
        let Some((previous, sent)) = self.awaiting_discovery else {
            return false;
        };
        if previous != ssrc {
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
            return false;
        }
        let Ok(next) = open() else {
            return false;
        };
        // Route validation, bind and connect can take long enough for a
        // reply to arrive. Leave it on the original socket for pump().
        if !self.receive_queue_empty() {
            return false;
        }
        self.socket = next;
        self.awaiting_discovery = None;
        true
    }
}

#[derive(Default)]
pub(super) struct Datagrams {
    flows: HashMap<Pair, Flow>,
    rotation: VecDeque<Pair>,
    pub(super) sent: u64,
    pub(super) received: u64,
    pub(super) dropped: u64,
    pub(super) discovery: Discovery,
}

impl Datagrams {
    /// Called once per tick, including when only the remote end is sending.
    /// The caller connects each new socket to its peer on the original uplink.
    /// A failed socket is local to this tuple, never fatal to unrelated calls.
    pub(super) fn pump(
        &mut self,
        stack: &mut Stack,
        now: Instant,
        mut open: impl FnMut(SocketAddrV4) -> io::Result<UdpSocket>,
    ) -> io::Result<()> {
        self.flows.retain(|_, flow| {
            if flow
                .awaiting_discovery
                .is_some_and(|(_, sent)| now.saturating_duration_since(sent) >= DISCOVERY_WINDOW)
            {
                flow.awaiting_discovery = None;
                flow.may_rebind = false;
            }
            if now.saturating_duration_since(flow.last) >= UDP_IDLE {
                self.dropped = self.dropped.saturating_add(flow.pending.len() as u64);
                false
            } else {
                true
            }
        });
        self.rotation.retain(|pair| self.flows.contains_key(pair));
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
                        self.dropped = self.dropped.saturating_add(1);
                        continue;
                    }
                    let Ok(socket) = open(peer) else {
                        self.dropped = self.dropped.saturating_add(1);
                        continue;
                    };
                    self.rotation.push_back(pair);
                    e.insert(Flow {
                        socket,
                        last: now,
                        pending: VecDeque::new(),
                        awaiting_discovery: None,
                        may_rebind: true,
                    })
                }
            };
            // A valid retry is byte-identical to the initial request. A
            // different packet behind it rules out a silent mapping, even
            // if this packet won't fit. Check before sending the first one.
            if flow.may_rebind && flow.pending.front().is_some_and(|first| first != &data) {
                flow.may_rebind = false;
            }
            if flow.pending.len() >= PENDING {
                self.dropped = self.dropped.saturating_add(1);
            } else {
                flow.pending.push_back(data);
            }
        }

        let mut budget = IO_BUDGET;
        let mut buf = [0; UDP_PAYLOAD + 1];
        for _ in 0..self.rotation.len() {
            // Reserve a full send and receive turn. An always-busy sender
            // must not repeatedly consume the last receiver's budget.
            if budget < BURST * 2 {
                // The first unvisited pair already leads the next turn.
                return Ok(());
            }
            let pair = self
                .rotation
                .pop_front()
                .ok_or_else(|| io::Error::other("missing UDP rotation entry"))?;
            self.rotation.push_back(pair);
            let flow = self
                .flows
                .get_mut(&pair)
                .ok_or_else(|| io::Error::other("missing UDP flow"))?;
            for _ in 0..BURST {
                if flow.retry_discovery(now, || open(pair.1)) {
                    self.discovery.rebound = self.discovery.rebound.saturating_add(1);
                }
                let Some(data) = flow.pending.front() else {
                    break;
                };
                budget -= 1;
                match flow.socket.send(data) {
                    Ok(n) if n == data.len() => {
                        flow.last = now;
                        self.sent = self.sent.saturating_add(1);
                        if let Some(ssrc) = discovery_request(data) {
                            flow.awaiting_discovery = Some((ssrc, now));
                            self.discovery.sent = self.discovery.sent.saturating_add(1);
                        }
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
            for _ in 0..BURST {
                budget -= 1;
                // Leave the datagram on its native socket until this shared
                // port can enqueue a complete reply. Other ports still run.
                if stack.udp_reply_backpressured(pair.0, pair.1) {
                    break;
                }
                match flow.socket.recv(&mut buf) {
                    Ok(n) if n <= UDP_PAYLOAD => {
                        flow.may_rebind = false;
                        let data = &buf[..n];
                        let matched = flow
                            .awaiting_discovery
                            .is_some_and(|(ssrc, _)| discovery_reply(data, ssrc));
                        if matched {
                            flow.awaiting_discovery = None;
                            self.discovery.replies = self.discovery.replies.saturating_add(1);
                        }
                        if stack.reply_udp(pair.0, pair.1, data) {
                            flow.last = now;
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
                            flow.may_rebind = false;
                        }
                        self.dropped = self.dropped.saturating_add(1);
                        break;
                    }
                }
            }
        }
        // A complete lap restores the original order. Change the leader so
        // the same busy pairs cannot monopolize a shared port every tick.
        if self.rotation.len() > 1 {
            self.rotation.rotate_left(1);
        }
        Ok(())
    }
}
