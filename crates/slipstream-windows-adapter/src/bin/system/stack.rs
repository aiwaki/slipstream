//! An in-memory IPv4 endpoint for an owned layer-3 adapter. Only raw packets
//! enter here. The caller owns all native sockets and drives tick regularly,
//! including when the adapter receives no packets.
use smoltcp::{
    iface::{Config, Interface, SocketHandle, SocketSet},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::{raw, tcp, udp},
    time::Instant as Clock,
    wire::{
        HardwareAddress, IpCidr, IpProtocol, IpVersion, Ipv4Packet, TcpPacket, UdpPacket, UdpRepr,
    },
};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    hash::{BuildHasher, RandomState},
    io,
    net::{Ipv4Addr, SocketAddrV4},
    pin::Pin,
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};
use tokio::io::{duplex, AsyncRead, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::oneshot;
use tokio::task::JoinSet;

const MTU: usize = 1420;
const PACKETS: usize = 512;
const TCP_LIMIT: usize = 256;
const TCP_BUFFER: usize = 64 * 1024;
const PIPE_BUFFER: usize = 32 * 1024;
const FINAL_FLUSH: Duration = Duration::from_secs(30);
pub(super) const UDP_LIMIT: usize = 256;
pub(super) const UDP_IDLE: Duration = Duration::from_secs(300);
// Reserve space for both headers in the configured 4096-byte fragment buffer.
pub(super) const UDP_PAYLOAD: usize = 4096 - 20 - 8;
const UDP_SLOTS: usize = 64;
const UDP_BUFFER: usize = 64 * 1024;

type Pair = (SocketAddrV4, SocketAddrV4); // original client, public peer
type Datagram = (SocketAddrV4, SocketAddrV4, Vec<u8>);

pub(super) async fn stop_flows(flows: &mut JoinSet<()>) -> io::Result<()> {
    // JoinSet::shutdown discards panics between the last tick and stop.
    // Keep the first failure but drain every task before adapter teardown.
    flows.abort_all();
    let mut result = Ok(());
    while let Some(joined) = flows.join_next().await {
        if let Err(error) = joined {
            if !error.is_cancelled() && result.is_ok() {
                result = Err(io::Error::other(error));
            }
        }
    }
    result
}

// Wintun reports WouldBlock before reserving space. Wait once per
// bounded tick batch, retaining the current packet in order. Never
// resubmit a packet the adapter accepted, even on a later error.
pub(super) async fn flush_to_adapter(
    batch: Vec<Vec<u8>>,
    mut send: impl FnMut(&[u8]) -> io::Result<()>,
    drops: &mut u64,
    stopping: impl Fn() -> bool,
) -> io::Result<bool> {
    let mut waited = false;
    for packet in batch {
        let mut result = send(&packet);
        if !waited
            && result
                .as_ref()
                .is_err_and(|e| e.kind() == io::ErrorKind::WouldBlock)
        {
            waited = true;
            tokio::time::sleep(Duration::from_millis(1)).await;
            if stopping() {
                break;
            }
            result = send(&packet);
        }
        if let Err(e) = result {
            if e.kind() != io::ErrorKind::WouldBlock {
                return Err(e);
            }
            *drops += 1;
        }
    }
    Ok(waited)
}

#[derive(Default)]
struct Link {
    inbound: VecDeque<Vec<u8>>,
    outbound: Vec<Vec<u8>>,
    egress_start: Option<usize>,
    tx_blocked: bool,
}

impl Link {
    // smoltcp 0.13.1 shares one outgoing IPv4 fragment buffer across
    // sockets. Each egress pass emits at most one continuation before
    // polling sockets, and a new datagram could overwrite the tail.
    fn fragment_in_progress(&self) -> bool {
        self.egress_start
            .is_some_and(|start| start < self.outbound.len())
            && self.outbound.last().is_some_and(|frame| {
                Ipv4Packet::new_checked(frame.as_slice()).is_ok_and(|ip| ip.more_frags())
            })
    }
}

struct Input(Vec<u8>);
struct Output<'a>(&'a mut Vec<Vec<u8>>);

impl RxToken for Input {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl TxToken for Output<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut frame = vec![0; len];
        let result = f(&mut frame);
        self.0.push(frame);
        result
    }
}

impl Device for Link {
    type RxToken<'a> = Input;
    type TxToken<'a> = Output<'a>;

    fn receive(&mut self, _: Clock) -> Option<(Input, Output<'_>)> {
        if self.outbound.len() >= PACKETS {
            return None;
        }
        Some((Input(self.inbound.pop_front()?), Output(&mut self.outbound)))
    }

    fn transmit(&mut self, _: Clock) -> Option<Output<'_>> {
        if self.outbound.len() >= PACKETS {
            self.tx_blocked = true;
            return None;
        }
        (!self.fragment_in_progress()).then_some(Output(&mut self.outbound))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = MTU;
        caps
    }
}

fn interface(link: &mut Link, address: Ipv4Addr) -> Interface {
    let mut config = Config::new(HardwareAddress::Ip);
    config.random_seed = RandomState::new().hash_one(address);
    let mut iface = Interface::new(config, link, Clock::ZERO);
    iface.update_ip_addrs(|ips| {
        ips.push(IpCidr::new(address.into(), 32)).unwrap();
    });
    iface.routes_mut().add_default_ipv4_route(address).unwrap();
    iface
}

struct UploadTail {
    pipe: DuplexStream,
    bytes: Vec<u8>,
}

pub(super) struct TcpRelay {
    pub(super) source: SocketAddrV4,
    destination: SocketAddrV4,
    stream: DuplexStream,
    closed: oneshot::Receiver<Option<UploadTail>>,
}

impl TcpRelay {
    pub(super) async fn run(
        self,
        forward: impl AsyncFnOnce(DuplexStream, SocketAddrV4) -> io::Result<()>,
    ) -> io::Result<()> {
        let relay = forward(self.stream, self.destination);
        tokio::pin!(relay);
        // A dropped sender means this exact flow was reset or expired. EOF on
        // the pipe alone cannot wake a relay waiting for a silent server.
        tokio::select! {
            biased;
            end = self.closed => {
                let Ok(tail) = end else {
                    return Ok(());
                };
                // Both FINs were exchanged. Keep the same relay reading while
                // any final bytes enter the pipe, sharing one flush deadline.
                tokio::time::timeout(FINAL_FLUSH, async {
                    let drain = async move {
                        if let Some(mut tail) = tail {
                            tail.pipe.write_all(&tail.bytes).await?;
                            tail.pipe.shutdown().await?;
                        }
                        Ok::<_, io::Error>(())
                    };
                    tokio::try_join!(relay, drain)?;
                    Ok(())
                }).await?
            }
            result = &mut relay => result,
        }
    }
}

struct TcpFlow {
    handle: SocketHandle,
    activity: Instant,
    pipe: Option<(DuplexStream, oneshot::Sender<Option<UploadTail>>)>,
    fin_sent: bool,
    relay_gone: bool,
    replied: bool,
}

impl TcpFlow {
    fn idle_budget(&self, socket: &tcp::Socket<'_>) -> Duration {
        let Some((_, closed)) = &self.pipe else {
            return Duration::from_secs(15);
        };
        // A silent client never writes into the dropped pipe, so BrokenPipe
        // alone misses an exited worker. FIN-WAIT-2 confirms the peer ACKed
        // the reply and our FIN. A live worker can still accept an upload.
        let finished = socket.state() == tcp::State::FinWait2 && closed.is_closed();
        if (self.relay_gone || finished) && socket.send_queue() == 0 {
            FINAL_FLUSH
        } else {
            Duration::from_secs(600)
        }
    }

    fn finish(&mut self, socket: &mut tcp::Socket<'_>) {
        let Some((pipe, closed)) = self.pipe.take() else {
            return;
        };
        // When the relay sends FIN first, the client's FIN can leave bytes
        // behind a full pipe in TIME-WAIT. Detach just the unread TCP ring
        // (at most TCP_BUFFER) before smoltcp's close timer clears it.
        let tail = if !self.relay_gone && socket.can_recv() && !closed.is_closed() {
            let mut bytes = vec![0; socket.recv_queue()];
            if socket.recv_slice(&mut bytes) != Ok(bytes.len()) {
                return;
            }
            Some(UploadTail { pipe, bytes })
        } else {
            None
        };
        let _ = closed.send(tail);
    }

    async fn pump(&mut self, socket: &mut tcp::Socket<'_>, now: Instant) {
        let Some((pipe, _)) = &mut self.pipe else {
            return;
        };
        // The timer is the readiness source for this side. Smoltcp advances
        // its ring cursors only by the actual DuplexStream transfer count.
        if socket.can_recv() && !self.relay_gone {
            pipe_turn().await;
            let cx = &mut Context::from_waker(Waker::noop());
            let wrote = socket.recv(|bytes| match Pin::new(&mut *pipe).poll_write(cx, bytes) {
                Poll::Ready(Ok(n)) => (n, Some(n)),
                // Stop accepting uploads, but drain any final reply queued
                // in the other half of the pipe before closing this socket.
                Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::BrokenPipe => {
                    self.relay_gone = true;
                    (0, Some(0))
                }
                Poll::Ready(Err(_)) => (0, None),
                Poll::Pending => (0, Some(0)),
            });
            match wrote {
                Ok(Some(0)) => {}
                Ok(Some(_)) => self.activity = now,
                _ => {
                    socket.abort();
                    return;
                }
            }
        }
        // FIN may arrive together with the last bytes. Propagate it only
        // after those bytes have passed into the relay.
        if !self.fin_sent && !socket.may_recv() {
            pipe_turn().await;
            let cx = &mut Context::from_waker(Waker::noop());
            if Pin::new(&mut *pipe).poll_shutdown(cx).is_ready() {
                self.fin_sent = true;
                self.activity = now;
            }
        }
        if socket.can_send() {
            pipe_turn().await;
            let cx = &mut Context::from_waker(Waker::noop());
            let read = socket.send(|space| {
                let mut buf = ReadBuf::new(space);
                match Pin::new(&mut *pipe).poll_read(cx, &mut buf) {
                    Poll::Ready(Ok(())) => {
                        (buf.filled().len(), Poll::Ready(Ok(buf.filled().len())))
                    }
                    Poll::Ready(Err(e)) => (0, Poll::Ready(Err(e))),
                    Poll::Pending => (0, Poll::Pending),
                }
            });
            match read {
                Ok(Poll::Pending) => {}
                Ok(Poll::Ready(Ok(0))) => {
                    // Entering LAST-ACK now would let the final ACK remove
                    // this socket with unread client bytes behind a full pipe.
                    if !self.relay_gone
                        && socket.state() == tcp::State::CloseWait
                        && socket.can_recv()
                    {
                        return;
                    }
                    socket.close();
                    self.activity = now;
                }
                Ok(Poll::Ready(Ok(_))) => {
                    self.replied = true;
                    self.activity = now;
                }
                _ => socket.abort(),
            }
        }
        // Preserve the reset for a rejected connection with no response.
        if self.relay_gone && !self.replied && !socket.may_send() {
            socket.abort();
        }
    }
}

// A manual pipe poll with a noop waker cannot tell an exhausted Tokio
// budget from socket backpressure. Yield with the real task waker at
// that boundary and resume at this direction of this flow.
async fn pipe_turn() {
    if !tokio::task::coop::has_budget_remaining() {
        tokio::task::coop::consume_budget().await;
    }
}

struct UdpPort {
    handle: SocketHandle,
    activity: Instant,
    // One entry per accepted datagram (including empty ones), bounded by
    // the socket's UDP_SLOTS. A retired owner leaves its place in line.
    replies: VecDeque<Option<Pair>>,
    // Bytes written since the payload ring last emptied. After a partial
    // drain, wrapping can cost an extra metadata slot for padding.
    tx_tail: usize,
}

pub(super) struct Stack {
    source: Ipv4Addr,
    start: Instant,
    last_tick: Instant,
    link: Link,
    iface: Interface,
    sockets: SocketSet<'static>,
    tcp: HashMap<Pair, TcpFlow>,
    udp_rx: SocketHandle,
    udp: HashMap<u16, UdpPort>,
    // smoltcp can hold one IPv4 continuation outside the socket queues.
    udp_tail: Option<Pair>,
    draining_udp: bool,
    pairs: HashMap<Pair, Instant>,
    opened: Vec<TcpRelay>,
    datagrams: Vec<Datagram>,
}

impl Stack {
    pub(super) fn new(source: Ipv4Addr) -> Self {
        let mut link = Link::default();
        // This address exists only in smoltcp. It is not assigned on Windows.
        let mut iface = interface(&mut link, Ipv4Addr::new(192, 0, 2, 254));
        iface.set_any_ip(true);
        // In-memory only. One ingress poll can complete at most one UDP
        // packet. Read it after IPv4 reassembly, before allocating a port.
        let mut sockets = SocketSet::new(vec![]);
        let udp_rx = sockets.add(raw::Socket::new(
            Some(IpVersion::Ipv4),
            Some(IpProtocol::Udp),
            raw::PacketBuffer::new(
                vec![raw::PacketMetadata::EMPTY; 1],
                vec![0; UDP_PAYLOAD + 28],
            ),
            raw::PacketBuffer::new(vec![], vec![]),
        ));
        let start = Instant::now();
        Self {
            source,
            start,
            last_tick: start,
            link,
            iface,
            sockets,
            udp_rx,
            tcp: HashMap::new(),
            udp: HashMap::new(),
            udp_tail: None,
            draining_udp: false,
            pairs: HashMap::new(),
            opened: vec![],
            datagrams: vec![],
        }
    }

    pub(super) fn ingest(&mut self, packet: &[u8]) {
        if packet.len() <= MTU && self.link.inbound.len() < PACKETS {
            self.link.inbound.push_back(packet.to_vec());
        }
    }

    pub(super) fn take_open(&mut self) -> Vec<TcpRelay> {
        std::mem::take(&mut self.opened)
    }

    pub(super) fn take_udp(&mut self) -> Vec<Datagram> {
        std::mem::take(&mut self.datagrams)
    }

    pub(super) fn retain_udp_flows(&mut self, live: impl Fn(&Pair) -> bool) {
        self.retain_udp_pairs(|pair, _| live(pair));
        self.reclaim_unmapped_ports();
    }

    fn reclaim_unmapped_ports(&mut self) {
        let used: HashSet<_> = self.pairs.keys().map(|(_, peer)| peer.port()).collect();
        self.udp.retain(|port, entry| {
            if used.contains(port) || !entry.replies.is_empty() {
                return true;
            }
            self.sockets.remove(entry.handle);
            false
        });
    }

    pub(super) fn draining_udp(&self) -> bool {
        self.draining_udp
    }

    pub(super) fn udp_reply_backpressured(&self, client: SocketAddrV4, peer: SocketAddrV4) -> bool {
        // Missing mappings must still be rejected and counted by reply_udp.
        if !self.pairs.contains_key(&(client, peer)) {
            return false;
        }
        let Some(port) = self.udp.get(&peer.port()) else {
            return false;
        };
        let socket = self.sockets.get::<udp::Socket>(port.handle);
        // can_send checks metadata only. Reserve contiguous space for any
        // admitted datagram before consuming it from the native socket.
        self.draining_udp
            || !socket.can_send()
            || (socket.send_queue() != 0
                && socket.payload_send_capacity().saturating_sub(port.tx_tail) < UDP_PAYLOAD)
    }

    pub(super) fn reply_udp(
        &mut self,
        client: SocketAddrV4,
        peer: SocketAddrV4,
        data: &[u8],
    ) -> bool {
        if data.len() > UDP_PAYLOAD {
            return false;
        }
        if !self.pairs.contains_key(&(client, peer)) {
            return false;
        }
        let Some(port) = self.udp.get_mut(&peer.port()) else {
            return false;
        };
        let mut metadata = udp::UdpMetadata::from(client);
        metadata.local_address = Some((*peer.ip()).into());
        let socket = self.sockets.get_mut::<udp::Socket>(port.handle);
        let tail = if socket.send_queue() == 0 {
            0
        } else {
            port.tx_tail
        };
        if socket.send_slice(data, metadata).is_err() {
            return false;
        }
        port.replies.push_back(Some((client, peer)));
        port.tx_tail = tail.saturating_add(data.len());
        true
    }

    pub(super) fn note_udp_activity(&mut self, pair: Pair, now: Instant) {
        // A send or queued reply may occur after the adapter flush. Advance
        // only existing mappings, never grant admission to a missing pair.
        if let (Some(last), Some(port)) =
            (self.pairs.get_mut(&pair), self.udp.get_mut(&pair.1.port()))
        {
            *last = (*last).max(now);
            port.activity = port.activity.max(now);
        }
    }

    fn listen(&mut self, pair: Pair, now: Instant) {
        if self.tcp.len() >= TCP_LIMIT || self.tcp.contains_key(&pair) {
            return;
        }
        let buffer = || tcp::SocketBuffer::new(vec![0; TCP_BUFFER]);
        let mut socket = tcp::Socket::new(buffer(), buffer());
        socket.set_nagle_enabled(false);
        socket.set_ack_delay(None);
        if socket.listen(pair.1).is_ok() {
            self.tcp.insert(
                pair,
                TcpFlow {
                    handle: self.sockets.add(socket),
                    activity: now,
                    pipe: None,
                    fin_sent: false,
                    relay_gone: false,
                    replied: false,
                },
            );
        }
    }

    fn bind(&mut self, port: u16, now: Instant) -> bool {
        if self.udp.contains_key(&port) {
            return true;
        }
        if self.udp.len() >= UDP_LIMIT || self.pairs.len() >= UDP_LIMIT {
            return false;
        }
        // Reply-only. UDP input has one shared receive queue.
        let mut socket = udp::Socket::new(
            udp::PacketBuffer::new(vec![], vec![]),
            udp::PacketBuffer::new(
                vec![udp::PacketMetadata::EMPTY; UDP_SLOTS],
                vec![0; UDP_BUFFER],
            ),
        );
        if socket.bind(port).is_err() {
            return false;
        }
        self.udp.insert(
            port,
            UdpPort {
                handle: self.sockets.add(socket),
                activity: now,
                replies: VecDeque::new(),
                tx_tail: 0,
            },
        );
        true
    }

    fn ingress(&mut self, clock: Clock, now: Instant) {
        while self.link.outbound.len() < PACKETS {
            let Some(frame) = self.link.inbound.front() else {
                break;
            };
            let Some(admission) = admit(frame, self.source) else {
                self.link.inbound.pop_front();
                continue;
            };
            if let Admission::Syn(pair) = admission {
                self.listen(pair, now);
            }
            // Install each listener just before its own SYN. A later SYN,
            // even in this batch, must not steal an unused listener.
            self.iface
                .poll_ingress_single(clock, &mut self.link, &mut self.sockets);
            if let Admission::Tcp(pair) | Admission::Reset(pair) | Admission::Syn(pair) = admission
            {
                if let Some(flow) = self.tcp.get_mut(&pair) {
                    let socket = self.sockets.get_mut::<tcp::Socket>(flow.handle);
                    if matches!(socket.state(), tcp::State::Listen | tcp::State::Closed) {
                        // Only act on a reset accepted by smoltcp. The final
                        // ACK of a normal LAST-ACK socket also closes it.
                        if !matches!(admission, Admission::Reset(_)) {
                            flow.finish(socket);
                        }
                        self.sockets.remove(flow.handle);
                        self.tcp.remove(&pair);
                    }
                }
            } else {
                self.receive_udp(now);
            }
        }
    }

    fn receive_udp(&mut self, now: Instant) {
        let Ok(bytes) = self.sockets.get_mut::<raw::Socket>(self.udp_rx).recv() else {
            return;
        };
        // Raw delivery precedes smoltcp's UDP validation. Check the complete
        // datagram here, including when its last fragment arrived first.
        let Ok(ip) = Ipv4Packet::new_checked(bytes) else {
            return;
        };
        let src = ip.src_addr();
        let dst = ip.dst_addr();
        let Ok(udp) = UdpPacket::new_checked(ip.payload()) else {
            return;
        };
        if usize::from(ip.total_len()) != bytes.len()
            || src != self.source
            || !super::public_ip(dst)
            || dst == src
            || udp.src_port() == 0
            || usize::from(udp.len()) != ip.payload().len()
            || udp.payload().len() > UDP_PAYLOAD
            || self.datagrams.len() >= PACKETS
            || UdpRepr::parse(&udp, &src.into(), &dst.into(), &Default::default()).is_err()
        {
            return;
        }
        let pair = (
            SocketAddrV4::new(src, udp.src_port()),
            SocketAddrV4::new(dst, udp.dst_port()),
        );
        if self.pairs.len() >= UDP_LIMIT && !self.pairs.contains_key(&pair) {
            return;
        }
        let data = udp.payload().to_vec();
        if !self.bind(pair.1.port(), now) {
            return;
        }
        // Only a native open, successful send or queued reply renews a
        // mapping. Input alone cannot keep a failed socket's slot alive.
        if let std::collections::hash_map::Entry::Vacant(slot) = self.pairs.entry(pair) {
            slot.insert(now);
            self.udp
                .get_mut(&pair.1.port())
                .expect("bound UDP port")
                .activity = now;
        }
        self.datagrams.push((pair.0, pair.1, data));
    }

    // Leave the socket and its neighbours in place. The same addresses
    // may already be reserved for a retry on a new native socket.
    pub(super) fn invalidate_udp_replies(&mut self, pair: Pair) {
        if let Some(port) = self.udp.get_mut(&pair.1.port()) {
            for owner in &mut port.replies {
                if *owner == Some(pair) {
                    *owner = None;
                }
            }
        }
        if self.udp_tail == Some(pair) {
            self.udp_tail = None;
        }
    }

    fn retain_udp_pairs(&mut self, live: impl Fn(&Pair, Instant) -> bool) {
        let mut retired = Vec::new();
        self.pairs.retain(|pair, last| {
            let keep = live(pair, *last);
            if !keep {
                retired.push(*pair);
            }
            keep
        });
        for pair in retired {
            self.invalidate_udp_replies(pair);
        }
    }

    fn retire_udp(&mut self, now: Instant) {
        self.retain_udp_pairs(|_, last| now.saturating_duration_since(last) < UDP_IDLE);
        self.udp.retain(|_, entry| {
            if now.saturating_duration_since(entry.activity) >= UDP_IDLE {
                self.sockets.remove(entry.handle);
                false
            } else {
                true
            }
        });
    }

    fn keep_reply(&mut self, frame: &[u8]) -> bool {
        let Ok(ip) = Ipv4Packet::new_checked(frame) else {
            return true;
        };
        if ip.next_header() != IpProtocol::Udp {
            return true;
        }
        let owner = if ip.frag_offset() == 0 {
            // Only the first fragment contains ports. Its UDP length can
            // exceed this frame, so read just the fixed header.
            if ip.payload().len() < 8 {
                self.udp_tail = None;
                return false;
            }
            let udp = UdpPacket::new_unchecked(ip.payload());
            let pair = (
                SocketAddrV4::new(ip.dst_addr(), udp.dst_port()),
                SocketAddrV4::new(ip.src_addr(), udp.src_port()),
            );
            self.udp
                .get_mut(&udp.src_port())
                .and_then(|port| port.replies.pop_front())
                .flatten()
                .filter(|queued| *queued == pair)
        } else {
            self.udp_tail.take()
        };
        self.udp_tail = if ip.more_frags() { owner } else { None };
        owner.is_some()
    }

    pub(super) async fn tick_io(&mut self, now: Instant) -> Vec<Vec<u8>> {
        let now = self.last_tick.max(now);
        self.last_tick = now;
        let clock =
            Clock::from_micros(now.saturating_duration_since(self.start).as_micros() as i64);
        // Reclaim both limits before the first packet needs a port and pair.
        self.retire_udp(now);
        if !self.link.inbound.is_empty()
            && self.udp.len() == UDP_LIMIT
            && self.pairs.len() < UDP_LIMIT
        {
            self.reclaim_unmapped_ports();
        }
        self.ingress(clock, now);
        for (&(source, destination), flow) in &mut self.tcp {
            let socket = self.sockets.get_mut::<tcp::Socket>(flow.handle);
            if socket.may_send() && flow.pipe.is_none() {
                if self.opened.len() >= TCP_LIMIT {
                    socket.abort();
                    continue;
                }
                let (local, remote) = duplex(PIPE_BUFFER);
                let (sender, closed) = oneshot::channel();
                flow.pipe = Some((local, sender));
                self.opened.push(TcpRelay {
                    source,
                    destination,
                    stream: remote,
                    closed,
                });
                flow.activity = now;
            }
            flow.pump(socket, now).await;
            if now.saturating_duration_since(flow.activity) >= flow.idle_budget(socket) {
                socket.abort();
            }
        }
        // All ingress must go through admit(). A continuation alone may
        // return PollResult::None, so use actual frames to bound progress.
        self.iface.poll_maintenance(clock);
        while self.link.outbound.len() < PACKETS {
            let before = self.link.outbound.len();
            self.link.egress_start = Some(before);
            self.iface
                .poll_egress(clock, &mut self.link, &mut self.sockets);
            if self.link.outbound.len() == before {
                break;
            }
        }
        self.link.egress_start = None;
        // SocketSet starts each pass at the first port. If this batch
        // filled with fragments, let the remaining replies drain before
        // refilling those early ports from the native sockets.
        let mut batch = std::mem::take(&mut self.link.outbound);
        let full = batch.len() == PACKETS;
        // A final fragment can take the last slot and leave the UDP
        // queues empty. If a later socket actually asked to transmit,
        // let it run before the next refill. Include FIN and ACK, which
        // need no queued payload. A TCP-only batch must not throttle UDP.
        let blocked_by_udp = std::mem::take(&mut self.link.tx_blocked)
            && !self.tcp.is_empty()
            && (self.udp_tail.is_some() || self.udp.values().any(|port| !port.replies.is_empty()));
        batch.retain(|frame| self.keep_reply(frame));
        self.draining_udp =
            full && (blocked_by_udp || self.udp.values().any(|port| !port.replies.is_empty()));
        self.tcp.retain(|_, flow| {
            let socket = self.sockets.get_mut::<tcp::Socket>(flow.handle);
            if socket.is_active() {
                true
            } else {
                if socket.state() == tcp::State::TimeWait {
                    flow.finish(socket);
                }
                self.sockets.remove(flow.handle);
                false
            }
        });
        batch
    }
}

enum Admission {
    Tcp(Pair),
    Reset(Pair),
    Syn(Pair),
    Udp,
}

// A host route also attracts other applications using the same CDN address.
// Only the explicitly reserved TCP tuples may enter the trial's stack.
pub(super) struct MediaScope {
    pub peer: SocketAddrV4,
    sources: Box<[SocketAddrV4]>,
}

impl MediaScope {
    pub fn new(peer: SocketAddrV4, sources: Vec<SocketAddrV4>) -> io::Result<Self> {
        let pair = sources.len() == 2;
        let gallery =
            cfg!(all(feature = "media-engine", target_arch = "x86_64")) && sources.len() == 16;
        if !(pair || gallery)
            || peer.port() != 443
            || !super::public_ip(*peer.ip())
            || sources.iter().enumerate().any(|(i, addr)| {
                addr.port() == 0 || addr.ip() != sources[0].ip() || sources[..i].contains(addr)
            })
        {
            return Err(io::Error::other("Invalid trial scope"));
        }
        Ok(Self {
            peer,
            sources: sources.into_boxed_slice(),
        })
    }

    pub fn accepts(&self, bytes: &[u8]) -> bool {
        matches!(
            admit(bytes, *self.sources[0].ip()),
            Some(Admission::Syn((src, dst)) | Admission::Tcp((src, dst)) | Admission::Reset((src, dst)))
                if self.sources.contains(&src) && dst == self.peer
        )
    }
}

fn admit(bytes: &[u8], source: Ipv4Addr) -> Option<Admission> {
    let ip = Ipv4Packet::new_checked(bytes).ok()?;
    if ip.version() != 4
        || usize::from(ip.total_len()) != bytes.len()
        || ip.src_addr() != source
        || !super::public_ip(ip.dst_addr())
        || ip.dst_addr() == source
        || !ip.verify_checksum()
    {
        return None;
    }
    let payload = ip.payload();
    match ip.next_header() {
        IpProtocol::Tcp if !ip.more_frags() && ip.frag_offset() == 0 => {
            let tcp = TcpPacket::new_checked(payload).ok()?;
            if tcp.src_port() == 0 || tcp.dst_port() == 0 {
                return None;
            }
            let pair = (
                SocketAddrV4::new(source, tcp.src_port()),
                SocketAddrV4::new(ip.dst_addr(), tcp.dst_port()),
            );
            if tcp.syn() && !tcp.ack() && !tcp.rst() && !tcp.fin() {
                if !tcp.verify_checksum(&source.into(), &ip.dst_addr().into()) {
                    return None;
                }
                Some(Admission::Syn(pair))
            } else if tcp.rst() {
                Some(Admission::Reset(pair))
            } else {
                Some(Admission::Tcp(pair))
            }
        }
        IpProtocol::Udp => {
            if payload.is_empty()
                || ip.more_frags() && payload.len() % 8 != 0
                || usize::from(ip.frag_offset()) + payload.len() > UDP_PAYLOAD + 8
            {
                return None;
            }
            if ip.frag_offset() != 0 {
                return Some(Admission::Udp);
            }
            if payload.len() < 8 {
                return None;
            }
            let udp = UdpPacket::new_unchecked(payload);
            if udp.src_port() == 0
                || udp.dst_port() == 0
                || udp.len() < 8
                || !ip.more_frags() && usize::from(udp.len()) != payload.len()
                || usize::from(udp.len()) > UDP_PAYLOAD + 8
            {
                return None;
            }
            Some(Admission::Udp)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests;
