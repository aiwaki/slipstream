//! Translate admitted IPv4 datagrams through connected, interface-bound
//! sockets. No DNS, stream tunnelling, payload interpretation or Geph here.
use super::stack::{Stack, UDP_IDLE, UDP_LIMIT, UDP_PAYLOAD};
use std::collections::{HashMap, VecDeque};
use std::io::{self, ErrorKind};
use std::net::{SocketAddrV4, UdpSocket};
use std::time::Instant;

type Pair = (SocketAddrV4, SocketAddrV4);

// Cap both work per tick and latency behind a busy port. The pending queue
// holds only whole datagrams. Failed/partial sends are never replayed.
const IO_BUDGET: usize = 512;
const BURST: usize = 8;
const PENDING: usize = 16;

struct Flow {
    socket: UdpSocket,
    last: Instant,
    pending: VecDeque<Vec<u8>>,
}

#[derive(Default)]
pub(super) struct Datagrams {
    flows: HashMap<Pair, Flow>,
    rotation: VecDeque<Pair>,
    pub(super) sent: u64,
    pub(super) received: u64,
    pub(super) dropped: u64,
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
            if now.saturating_duration_since(flow.last) >= UDP_IDLE {
                self.dropped = self.dropped.saturating_add(flow.pending.len() as u64);
                false
            } else {
                true
            }
        });
        self.rotation.retain(|pair| self.flows.contains_key(pair));
        for (client, peer, data) in stack.take_udp() {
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
                    })
                }
            };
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
                break;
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
                let Some(data) = flow.pending.front() else {
                    break;
                };
                budget -= 1;
                match flow.socket.send(data) {
                    Ok(n) if n == data.len() => {
                        flow.last = now;
                        self.sent = self.sent.saturating_add(1);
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
                match flow.socket.recv(&mut buf) {
                    Ok(n) if n <= UDP_PAYLOAD && stack.reply_udp(pair.0, pair.1, &buf[..n]) => {
                        flow.last = now;
                        self.received = self.received.saturating_add(1);
                    }
                    Ok(_) => self.dropped = self.dropped.saturating_add(1),
                    Err(e)
                        if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) =>
                    {
                        break
                    }
                    Err(_) => {
                        // Includes WSAEMSGSIZE, which consumes the oversized
                        // datagram. Never forward a truncated prefix.
                        self.dropped = self.dropped.saturating_add(1);
                        break;
                    }
                }
            }
        }
        Ok(())
    }
}
