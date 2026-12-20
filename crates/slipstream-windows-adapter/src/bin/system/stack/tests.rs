use super::*;
use std::future::Future;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const HOST: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);
const REMOTE: SocketAddrV4 = SocketAddrV4::new(HOST, 443);

#[tokio::test]
async fn stop_flows_accepts_requested_cancellation() {
    let mut flows = JoinSet::new();
    let pending = flows.spawn(std::future::pending());
    stop_flows(&mut flows).await.unwrap();
    assert!(pending.is_finished());
    assert!(flows.is_empty());
}

#[tokio::test]
async fn stop_flows_reports_a_late_panic_and_drains_other_tasks() {
    let mut flows = JoinSet::new();
    let crashed = flows.spawn(async { panic!("late flow failure") });
    // Complete after the last periodic join but before shutdown.
    while !crashed.is_finished() {
        tokio::task::yield_now().await;
    }
    let pending = flows.spawn(std::future::pending());
    let error = stop_flows(&mut flows).await.unwrap_err();
    assert!(error
        .get_ref()
        .and_then(|e| e.downcast_ref::<tokio::task::JoinError>())
        .is_some_and(tokio::task::JoinError::is_panic));
    assert!(pending.is_finished());
    assert!(flows.is_empty());
}

// Synchronous virtual-clock fixtures have no executor to resume a yield.
// The saturation tests below drive the normal cooperative tick directly.
impl Stack {
    fn tick(&mut self, now: Instant) -> Vec<Vec<u8>> {
        let tick = tokio::task::coop::unconstrained(self.tick_io(now));
        match std::pin::pin!(tick).poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(frames) => frames,
            Poll::Pending => panic!("a virtual tick cannot wait for socket readiness"),
        }
    }
}

struct Client {
    link: Link,
    iface: Interface,
    sockets: SocketSet<'static>,
    time: u64,
    start: Instant,
}

impl Client {
    fn new() -> Self {
        let mut link = Link::default();
        Self {
            iface: interface(&mut link, SOURCE),
            link,
            sockets: SocketSet::new(vec![]),
            time: 0,
            start: Instant::now(),
        }
    }

    fn send_to_stack(&mut self, stack: &mut Stack) {
        self.iface.poll(
            Clock::from_millis(self.time as i64),
            &mut self.link,
            &mut self.sockets,
        );
        for packet in self.link.outbound.drain(..) {
            assert!(packet.len() <= MTU);
            stack.ingest(&packet);
        }
    }

    fn step(&mut self, stack: &mut Stack) {
        self.send_to_stack(stack);
        self.link
            .inbound
            .extend(stack.tick(self.start + Duration::from_millis(self.time)));
        self.time += 2;
    }

    async fn step_io(&mut self, stack: &mut Stack) {
        self.send_to_stack(stack);
        let now = self.start + Duration::from_millis(self.time);
        self.link.inbound.extend(stack.tick_io(now).await);
        self.time += 2;
    }

    fn tcp(&mut self, src_port: u16) -> SocketHandle {
        let buf = || tcp::SocketBuffer::new(vec![0; TCP_BUFFER]);
        let mut sock = tcp::Socket::new(buf(), buf());
        sock.set_ack_delay(None);
        sock.connect(self.iface.context(), REMOTE, src_port)
            .unwrap();
        self.sockets.add(sock)
    }

    fn udp(&mut self, src_port: u16) -> SocketHandle {
        let buf = || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0; 8192]);
        let mut sock = udp::Socket::new(buf(), buf());
        sock.bind(src_port).unwrap();
        self.sockets.add(sock)
    }
}

fn handshake() -> (Client, Stack, SocketHandle, DuplexStream) {
    let (client, server, handle, relay) = handshake_relay();
    (client, server, handle, relay.stream)
}

fn handshake_relay() -> (Client, Stack, SocketHandle, TcpRelay) {
    let mut server = Stack::new(SOURCE);
    let mut client = Client::new();
    let handle = client.tcp(31000);
    for _ in 0..6 {
        client.step(&mut server);
    }
    let mut opened = server.take_open();
    assert_eq!(opened.len(), 1);
    let relay = opened.pop().unwrap();
    assert_eq!(relay.source, SocketAddrV4::new(SOURCE, 31000));
    assert_eq!(relay.destination, REMOTE);
    (client, server, handle, relay)
}

#[test]
fn media_trial_admits_only_reserved_tcp_connections() {
    let mut client = Client::new();
    let mut scope = MediaScope::new(
        REMOTE,
        [31000, 31001]
            .map(|port| SocketAddrV4::new(SOURCE, port))
            .into(),
    )
    .unwrap();
    for port in [31000, 31001, 31002] {
        client.tcp(port);
    }
    let udp = client.udp(31000);
    client
        .sockets
        .get_mut::<udp::Socket>(udp)
        .send_slice(b"test", REMOTE)
        .unwrap();
    client
        .iface
        .poll(Clock::from_millis(0), &mut client.link, &mut client.sockets);
    let packets = &client.link.outbound;
    assert_eq!(packets.len(), 4);
    assert_eq!(packets.iter().filter(|p| scope.accepts(p)).count(), 2);
    scope.peer.set_port(80);
    assert!(packets.iter().all(|p| !scope.accepts(p)));
    scope.peer = SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 443);
    assert!(packets.iter().all(|p| !scope.accepts(p)));
    assert!(!scope.accepts(&[]));
}

#[tokio::test]
async fn tcp_client_hello_tail_survives_busy_neighbours() {
    let mut stack = Stack::new(SOURCE);
    let mut client = Client::new();
    let ports: HashMap<_, _> = (31000..31129).map(|p| (p, client.tcp(p))).collect();
    for _ in 0..6 {
        client.step_io(&mut stack).await;
    }
    let mut relays = stack.take_open();
    assert_eq!(relays.len(), ports.len());
    // Choose the final socket in this map regardless of the random seed.
    let pair = *stack.tcp.keys().last().unwrap();
    let mut tail = relays.swap_remove(relays.iter().position(|f| f.source == pair.0).unwrap());
    let handle = ports[&tail.source.port()];
    let send = |client: &mut Client, bytes: &[u8]| {
        assert_eq!(
            client
                .sockets
                .get_mut::<tcp::Socket>(handle)
                .send_slice(bytes)
                .unwrap(),
            bytes.len()
        );
    };
    send(&mut client, &[22]);
    client.step_io(&mut stack).await;
    let mut first = [0];
    tail.stream.read_exact(&mut first).await.unwrap();
    assert_eq!(first, [22]);
    send(&mut client, &[3, 1, 0, 1, 1]);
    for _ in 0..6 {
        for relay in &mut relays {
            relay.stream.write_all(&[1]).await.unwrap();
        }
        tokio::task::yield_now().await;
        client.step_io(&mut stack).await;
    }
    let socket = stack.sockets.get::<tcp::Socket>(stack.tcp[&pair].handle);
    assert_eq!(socket.recv_queue(), 0, "queued client bytes starved");
    let mut reply = [0; 5];
    tokio::time::timeout(Duration::from_secs(1), tail.stream.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply, [3, 1, 0, 1, 1]);
}

#[tokio::test]
async fn tcp_full_table_pumps_both_directions_in_one_tick() {
    let mut stack = Stack::new(SOURCE);
    let mut client = Client::new();
    let handles: Vec<_> = (0..TCP_LIMIT)
        .map(|i| client.tcp(31000 + i as u16))
        .collect();
    for _ in 0..6 {
        client.step_io(&mut stack).await;
    }
    let mut relays = stack.take_open();
    assert_eq!(relays.len(), TCP_LIMIT);
    for relay in &mut relays {
        let port = relay.source.port();
        let handle = handles[usize::from(port - 31000)];
        let sock = client.sockets.get_mut::<tcp::Socket>(handle);
        assert_eq!(sock.send_slice(&port.to_be_bytes()).unwrap(), 2);
        relay.stream.write_all(&port.to_le_bytes()).await.unwrap();
    }
    // Prime the task so that a budget boundary can also fall between
    // the two directions of one socket.
    tokio::task::yield_now().await;
    tokio::task::coop::consume_budget().await;
    client.step_io(&mut stack).await;
    client.send_to_stack(&mut stack);
    for relay in &relays {
        let port = relay.source.port();
        let handle = handles[usize::from(port - 31000)];
        let mut bytes = [0; 2];
        let sock = client.sockets.get_mut::<tcp::Socket>(handle);
        assert_eq!(sock.recv_slice(&mut bytes).unwrap(), 2);
        assert_eq!(bytes, port.to_le_bytes());
    }
    tokio::time::timeout(Duration::from_secs(2), async {
        for relay in &mut relays {
            let mut bytes = [0; 2];
            relay.stream.read_exact(&mut bytes).await.unwrap();
            assert_eq!(bytes, relay.source.port().to_be_bytes());
        }
    })
    .await
    .unwrap();
}

#[test]
fn media_trial_rejects_invalid_reservations() {
    let first = SocketAddrV4::new(SOURCE, 31000);
    for sources in [
        vec![],
        vec![first],
        vec![first, first],
        vec![first, SocketAddrV4::new(SOURCE, 0)],
        vec![first, SocketAddrV4::new(Ipv4Addr::LOCALHOST, 31001)],
    ] {
        assert!(MediaScope::new(REMOTE, sources).is_err());
    }
    let sources = |count| {
        (0..count)
            .map(|i| SocketAddrV4::new(SOURCE, 31000 + i))
            .collect()
    };
    for n in [3, 15, 17] {
        assert!(MediaScope::new(REMOTE, sources(n)).is_err());
    }
    assert!(MediaScope::new(SocketAddrV4::new(HOST, 80), sources(2)).is_err());
    assert!(MediaScope::new(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 443), sources(2)).is_err());
    assert_eq!(
        MediaScope::new(REMOTE, sources(16)).is_ok(),
        cfg!(all(feature = "media-engine", target_arch = "x86_64"))
    );
}

#[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
#[test]
fn gallery_admits_only_the_sixteen_exact_tcp_tuples() {
    let mut client = Client::new();
    // Interleave unused ports with the reserved ones. A contiguous port range
    // or a destination-only match would let another client into the trial.
    let reserved: Vec<_> = (0..16)
        .map(|i| SocketAddrV4::new(SOURCE, 31000 + 2 * i))
        .collect();
    let scope = MediaScope::new(REMOTE, reserved.clone()).unwrap();
    for port in 31000..31032 {
        client.tcp(port);
    }
    let udp = client.udp(31030);
    client
        .sockets
        .get_mut::<udp::Socket>(udp)
        .send_slice(b"test", REMOTE)
        .unwrap();
    client
        .iface
        .poll(Clock::from_millis(0), &mut client.link, &mut client.sockets);
    assert_eq!(client.link.outbound.len(), 33);
    let mut accepted: Vec<_> = client
        .link
        .outbound
        .iter()
        .filter(|p| scope.accepts(p))
        .map(|packet| {
            let ip = Ipv4Packet::new_checked(packet.as_slice()).unwrap();
            let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
            SocketAddrV4::new(ip.src_addr(), tcp.src_port())
        })
        .collect();
    accepted.sort_unstable();
    assert_eq!(accepted, reserved);
}

#[tokio::test]
async fn concurrent_same_peer_syns_keep_separate_streams() {
    let mut server = Stack::new(SOURCE);
    let mut client = Client::new();
    let handles = [client.tcp(31000), client.tcp(31001)];
    client.send_to_stack(&mut server);
    assert_eq!(server.link.inbound.len(), 2);
    // Retransmission of first SYN should not create a third listener.
    server.ingest(&server.link.inbound[0].clone());
    for _ in 0..6 {
        client.step(&mut server);
    }
    let mut opened = server.take_open();
    assert_eq!(opened.len(), 2);
    for (i, handle) in handles.into_iter().enumerate() {
        client
            .sockets
            .get_mut::<tcp::Socket>(handle)
            .send_slice(&[i as u8])
            .unwrap();
    }
    for _ in 0..6 {
        client.step(&mut server);
    }
    let mut seen = Vec::new();
    for TcpRelay {
        source,
        destination,
        mut stream,
        ..
    } in opened.drain(..)
    {
        assert_eq!(destination, REMOTE);
        let id = tokio::time::timeout(Duration::from_secs(1), stream.read_u8())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(source, SocketAddrV4::new(SOURCE, 31000 + u16::from(id)));
        seen.push(id);
        stream.write_all(&[id + 20]).await.unwrap();
    }
    seen.sort();
    assert_eq!(seen, [0, 1]);
    for _ in 0..8 {
        client.step(&mut server);
    }
    for (i, handle) in handles.into_iter().enumerate() {
        let mut got = [0];
        let sock = client.sockets.get_mut::<tcp::Socket>(handle);
        assert_eq!(sock.recv_slice(&mut got).unwrap(), 1);
        assert_eq!(got, [i as u8 + 20]);
        assert!(!sock.may_recv());
    }
}

#[tokio::test]
async fn late_client_write_does_not_discard_the_final_buffered_reply() {
    let (mut client, mut server, handle, mut stream) = handshake();
    let reply: Vec<u8> = (0..PIPE_BUFFER).map(|i| (i % 251) as u8).collect();
    stream.write_all(&reply).await.unwrap();
    drop(stream);

    let sock = client.sockets.get_mut::<tcp::Socket>(handle);
    assert_eq!(sock.send_slice(b"late").unwrap(), 4);
    sock.close();
    for _ in 0..50 {
        client.step(&mut server);
    }
    let sock = client.sockets.get_mut::<tcp::Socket>(handle);
    let mut received = vec![0; reply.len()];
    assert_eq!(sock.recv_slice(&mut received).unwrap(), reply.len());
    assert!(received == reply);
    assert!(!sock.may_recv());
    assert!(server.tcp.is_empty());
}

#[tokio::test]
async fn live_flow_still_transfers_both_ways_after_34_idle_seconds() {
    let (mut client, mut server, handle, mut relay) = handshake_relay();
    for (idle_ms, byte) in [(0, 1), (34_000, 2)] {
        // Tick before sending anything so fresh activity cannot mask an idle expiry.
        client.time += idle_ms;
        client.step(&mut server);
        assert_eq!(server.tcp.len(), 1);
        let socket = client.sockets.get_mut::<tcp::Socket>(handle);
        assert_eq!(socket.send_slice(&[byte]).unwrap(), 1);
        relay.stream.write_u8(byte + 10).await.unwrap();
        for _ in 0..8 {
            client.step(&mut server);
        }
        let received = tokio::time::timeout(Duration::from_secs(1), relay.stream.read_u8())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, byte);
        let socket = client.sockets.get_mut::<tcp::Socket>(handle);
        let mut reply = [0];
        assert_eq!(socket.recv_slice(&mut reply).unwrap(), 1);
        assert_eq!(reply, [byte + 10]);
        assert_eq!(socket.send_queue(), 0);
        let flow = server.tcp.values().next().unwrap();
        assert_eq!(
            server.sockets.get::<tcp::Socket>(flow.handle).send_queue(),
            0
        );
        assert!(server.take_open().is_empty());
    }
}

#[tokio::test]
async fn client_holding_its_writer_open_only_keeps_a_live_relay() {
    for live in [false, true] {
        let (mut client, mut server, handle, mut relay) = handshake_relay();
        relay.stream.write_all(b"last").await.unwrap();
        relay.stream.shutdown().await.unwrap();
        // A live half-closed worker can still read. A worker that returned
        // on a broken upstream reply dropped both the pipe and its receiver.
        let mut active = live.then_some(relay);
        for _ in 0..10 {
            client.step(&mut server);
        }
        let socket = client.sockets.get_mut::<tcp::Socket>(handle);
        let mut reply = [0; 4];
        assert_eq!(socket.recv_slice(&mut reply).unwrap(), 4);
        assert_eq!(&reply, b"last");
        assert!(!socket.may_recv() && socket.may_send());
        assert_eq!(server.tcp.len(), 1);
        client.time += FINAL_FLUSH.as_millis() as u64 + 100;
        client.step(&mut server);
        assert_eq!(server.tcp.len(), usize::from(live));
        if let Some(worker) = active.as_mut() {
            let socket = client.sockets.get_mut::<tcp::Socket>(handle);
            assert_eq!(socket.send_slice(b"tail").unwrap(), 4);
            for _ in 0..6 {
                client.step(&mut server);
            }
            let mut tail = [0; 4];
            tokio::time::timeout(Duration::from_secs(1), worker.stream.read_exact(&mut tail))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&tail, b"tail");
        }
    }
}

#[tokio::test]
async fn dropped_relay_without_a_reply_does_not_accept_an_upload() {
    let (mut client, mut server, handle, stream) = handshake();
    drop(stream);
    let sock = client.sockets.get_mut::<tcp::Socket>(handle);
    assert_eq!(sock.send_slice(b"late").unwrap(), 4);
    for _ in 0..8 {
        client.step(&mut server);
    }
    assert!(server.tcp.is_empty());
    assert!(!client.sockets.get::<tcp::Socket>(handle).may_send());
}

fn copy_worker(
    relay: TcpRelay,
    capacity: usize,
) -> (tokio::task::JoinHandle<io::Result<()>>, DuplexStream) {
    let (mut upstream, peer) = duplex(capacity);
    let worker = tokio::spawn(relay.run(async move |mut stream, _| {
        tokio::io::copy_bidirectional(&mut stream, &mut upstream)
            .await
            .map(|_| ())
    }));
    (worker, peer)
}

#[tokio::test]
async fn client_reset_releases_only_its_worker_while_upstream_stays_silent() {
    let (mut client, mut server, handle, relay) = handshake_relay();
    let (worker, _silent_peer) = copy_worker(relay, 64);
    let other = client.tcp(31001);
    for _ in 0..6 {
        client.step(&mut server);
    }
    let (other_worker, mut peer) = copy_worker(server.take_open().pop().unwrap(), 64);
    tokio::task::yield_now().await;
    assert!(!worker.is_finished());
    client.sockets.get_mut::<tcp::Socket>(handle).abort();
    for _ in 0..6 {
        client.step(&mut server);
    }
    assert_eq!(server.tcp.len(), 1);
    tokio::time::timeout(Duration::from_secs(1), worker)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(!other_worker.is_finished());
    peer.write_all(b"ok").await.unwrap();
    for _ in 0..6 {
        tokio::task::yield_now().await;
        client.step(&mut server);
    }
    let mut buf = [0; 2];
    assert_eq!(
        client
            .sockets
            .get_mut::<tcp::Socket>(other)
            .recv_slice(&mut buf)
            .unwrap(),
        2
    );
    assert_eq!(&buf, b"ok");
    drop(server);
    other_worker.await.unwrap().unwrap();
}

#[tokio::test]
async fn expired_flow_cannot_dial_when_its_worker_starts_late() {
    let (client, mut server, _, relay) = handshake_relay();
    server.tick(client.start + Duration::from_secs(601));
    assert!(server.tcp.is_empty());
    relay
        .run(async |_, _| panic!("expired flow attempted to dial"))
        .await
        .unwrap();
}

#[tokio::test]
async fn client_fin_keeps_worker_alive_but_subsequent_reset_cancels_it() {
    let (mut client, mut server, handle, relay) = handshake_relay();
    let (worker, mut peer) = copy_worker(relay, 64);
    client.sockets.get_mut::<tcp::Socket>(handle).close();
    for _ in 0..6 {
        client.step(&mut server);
    }
    let mut buf = [0];
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), peer.read(&mut buf))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    assert!(!worker.is_finished());
    client.sockets.get_mut::<tcp::Socket>(handle).abort();
    for _ in 0..6 {
        client.step(&mut server);
    }
    assert!(server.tcp.is_empty());
    tokio::time::timeout(Duration::from_secs(1), worker)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn normal_close_allows_upstream_to_finish_reading_the_buffered_request() {
    for client_first in [true, false] {
        let (mut client, mut server, handle, relay) = handshake_relay();
        let (worker, mut peer) = copy_worker(relay, 1);
        if !client_first {
            peer.shutdown().await.unwrap();
            tokio::task::yield_now().await;
            for _ in 0..6 {
                client.step(&mut server);
            }
            assert!(!client.sockets.get::<tcp::Socket>(handle).may_recv());
        }
        let sock = client.sockets.get_mut::<tcp::Socket>(handle);
        assert_eq!(sock.send_slice(b"trailer").unwrap(), 7);
        sock.close();
        for _ in 0..6 {
            client.step(&mut server);
        }
        if client_first {
            peer.shutdown().await.unwrap();
        }
        for _ in 0..8 {
            tokio::task::yield_now().await;
            client.step(&mut server);
        }
        assert!(server.tcp.is_empty());
        assert!(!worker.is_finished());
        let mut received = vec![];
        tokio::time::timeout(Duration::from_secs(1), peer.read_to_end(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, b"trailer");
        worker.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn relay_first_fin_preserves_upload_behind_full_pipe_past_time_wait() {
    let (mut client, mut server, handle, relay) = handshake_relay();
    let (worker, mut peer) = copy_worker(relay, 512);
    peer.shutdown().await.unwrap();
    tokio::task::yield_now().await;
    for _ in 0..6 {
        client.step(&mut server);
    }

    let sock = client.sockets.get_mut::<tcp::Socket>(handle);
    assert!(!sock.may_recv());
    let payload: Vec<u8> = (0..PIPE_BUFFER + 8192).map(|i| (i % 251) as u8).collect();
    assert_eq!(sock.send_slice(&payload).unwrap(), payload.len());
    sock.close();
    for _ in 0..50 {
        client.step(&mut server);
    }
    // Keep the worker blocked beyond smoltcp's 10 s TIME-WAIT timer.
    client.time += 11_000;
    for _ in 0..3 {
        client.step(&mut server);
    }
    let mut received = vec![];
    tokio::time::timeout(Duration::from_secs(2), peer.read_to_end(&mut received))
        .await
        .unwrap()
        .unwrap();
    worker.await.unwrap().unwrap();
    assert_eq!(received.len(), payload.len());
    assert!(received == payload);
    assert!(server.tcp.is_empty());
}

#[tokio::test]
async fn relay_fin_in_close_wait_preserves_client_tail_behind_a_full_pipe() {
    let (mut client, mut server, handle, mut stream) = handshake();
    let payload = vec![0x4d; PIPE_BUFFER + 8192];
    let sock = client.sockets.get_mut::<tcp::Socket>(handle);
    assert_eq!(sock.send_slice(&payload).unwrap(), payload.len());
    sock.close();
    for _ in 0..50 {
        client.step(&mut server);
    }
    let flow = server.tcp.values().next().unwrap();
    let sock = server.sockets.get::<tcp::Socket>(flow.handle);
    assert_eq!(sock.state(), tcp::State::CloseWait);
    assert!(sock.can_recv());

    stream.shutdown().await.unwrap();
    for _ in 0..8 {
        client.step(&mut server);
    }
    let mut received = vec![0; PIPE_BUFFER];
    stream.read_exact(&mut received).await.unwrap();
    for _ in 0..8 {
        client.step(&mut server);
    }
    tokio::time::timeout(Duration::from_secs(1), stream.read_to_end(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received.len(), payload.len());
    assert!(received == payload);
    assert!(server.tcp.is_empty());
}

#[tokio::test]
async fn client_fin_after_backpressure_retains_every_byte_and_allows_late_reply() {
    let (mut client, mut server, handle, mut stream) = handshake();
    let data: Vec<u8> = (0..TCP_BUFFER * 4 + 17).map(|i| (i % 251) as u8).collect();
    let mut sent = 0;
    let mut received = vec![];
    let mut cx = Context::from_waker(Waker::noop());
    let mut chunk = [0; 5003];
    let mut fin = false;
    for step in 0..2000 {
        let sock = client.sockets.get_mut::<tcp::Socket>(handle);
        if sent < data.len() && sock.can_send() {
            sent += sock.send_slice(&data[sent..]).unwrap();
            if sent == data.len() {
                sock.close();
            }
        }
        client.step(&mut server);
        if step < 100 {
            continue;
        }
        if step == 100 {
            assert!(
                sent < data.len(),
                "blocking relay must backpressure the client"
            );
        }
        let mut buf = ReadBuf::new(&mut chunk);
        if let Poll::Ready(result) = Pin::new(&mut stream).poll_read(&mut cx, &mut buf) {
            result.unwrap();
            if buf.filled().is_empty() {
                fin = true;
                break;
            }
            received.extend_from_slice(buf.filled());
        }
        tokio::task::yield_now().await;
    }
    assert!(fin);
    assert!(received == data);
    stream.write_all(b"later").await.unwrap();
    stream.shutdown().await.unwrap();
    for _ in 0..10 {
        client.step(&mut server);
    }
    let sock = client.sockets.get_mut::<tcp::Socket>(handle);
    let mut data = [0; 8];
    assert_eq!(sock.recv_slice(&mut data).unwrap(), 5);
    assert_eq!(&data[..5], b"later");
    assert!(!sock.may_recv());
    assert!(server.take_open().is_empty());
}

#[tokio::test]
async fn relay_fin_still_accepts_client_bytes() {
    let (mut client, mut server, handle, mut stream) = handshake();
    stream.shutdown().await.unwrap();
    for _ in 0..6 {
        client.step(&mut server);
    }
    let socket = client.sockets.get_mut::<tcp::Socket>(handle);
    assert!(!socket.may_recv());
    assert_eq!(socket.send_slice(b"trailer").unwrap(), 7);
    socket.close();
    for _ in 0..8 {
        client.step(&mut server);
    }
    let mut data = vec![];
    tokio::time::timeout(Duration::from_secs(1), stream.read_to_end(&mut data))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(data, b"trailer");
}

#[test]
fn udp_echo_preserves_pairs_and_datagram_boundaries_on_shared_port() {
    let mut server = Stack::new(SOURCE);
    let mut client = Client::new();
    let peers = [
        SocketAddrV4::new(HOST, 50001),
        SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 50001),
    ];
    let handle = client.udp(31200);
    let src = SocketAddrV4::new(SOURCE, 31200);
    assert!(!server.reply_udp(src, peers[0], b"unsolicited"));
    for (i, &peer) in peers.iter().enumerate() {
        client
            .sockets
            .get_mut::<udp::Socket>(handle)
            .send_slice(&vec![i as u8; 1200 + i], peer)
            .unwrap();
    }
    for _ in 0..8 {
        client.step(&mut server);
    }
    let packets = server.take_udp();
    assert_eq!(packets.len(), 2);
    for (i, (client_addr, peer, payload)) in packets.iter().enumerate() {
        assert_eq!((*client_addr, *peer), (src, peers[i]));
        assert_eq!(payload, &vec![i as u8; 1200 + i]);
        assert!(!server.reply_udp(SocketAddrV4::new(SOURCE, 31201), *peer, payload));
        assert!(!server.reply_udp(src, *peer, &[0; UDP_PAYLOAD + 1]));
        assert!(server.reply_udp(src, *peer, payload));
    }
    for _ in 0..8 {
        client.step(&mut server);
    }
    let socket = client.sockets.get_mut::<udp::Socket>(handle);
    for (i, &peer) in peers.iter().enumerate() {
        let (data, meta) = socket.recv().unwrap();
        assert_eq!(meta.endpoint, peer.into());
        assert_eq!(data, vec![i as u8; 1200 + i]);
    }
    assert!(!socket.can_recv());
    server.tick(Instant::now() + UDP_IDLE + Duration::from_secs(1));
    assert!(!server.reply_udp(src, peers[0], b"stale"));
    assert!(server.udp.is_empty());
}

// Queue one adapter read batch before driving the stack. Keep each client
// within its own relay queue while all clients share one destination port.
fn udp_ingress_burst(fillers: usize, bytes: usize) {
    let mut server = Stack::new(SOURCE);
    let mut client = Client::new();
    let peer = SocketAddrV4::new(HOST, 50001);
    // Even the first sub-batch must see capacity freed in this tick.
    for i in 0..UDP_LIMIT {
        let src = SocketAddrV4::new(SOURCE, 32000 + i as u16);
        server.pairs.insert((src, peer), server.last_tick);
    }
    let mut expected = Vec::new();
    let mut sockets = HashMap::new();
    for i in 0..=fillers {
        let (port, data) = if i == fillers {
            (31300, discovery_packets().0.to_vec())
        } else {
            (31200 + (i / 16) as u16, vec![i as u8; bytes])
        };
        let socket = *sockets.entry(port).or_insert_with(|| client.udp(port));
        client
            .sockets
            .get_mut::<udp::Socket>(socket)
            .send_slice(&data, peer)
            .unwrap();
        client.send_to_stack(&mut server);
        expected.push((SocketAddrV4::new(SOURCE, port), peer, data));
    }
    server.tick(client.start + UDP_IDLE);
    let received = server.take_udp();
    assert_eq!(received.len(), expected.len());
    assert_eq!(received, expected);
}

#[test]
fn udp_ingress_reclaims_expired_port_before_first_packet() {
    let mut server = Stack::new(SOURCE);
    let mut client = Client::new();
    let now = server.last_tick + UDP_IDLE;
    for i in 0..UDP_LIMIT {
        let last = if i == 0 { server.last_tick } else { now };
        assert!(server.bind(32_000 + i as u16, last));
    }
    let peer = SocketAddrV4::new(HOST, 50001);
    let socket = client.udp(31300);
    let discovery = discovery_packets().0;
    client
        .sockets
        .get_mut::<udp::Socket>(socket)
        .send_slice(&discovery, peer)
        .unwrap();
    client.send_to_stack(&mut server);
    server.tick(now);
    assert_eq!(
        server.take_udp(),
        [(SocketAddrV4::new(SOURCE, 31300), peer, discovery.to_vec())]
    );
    assert_eq!(server.udp.len(), UDP_LIMIT);
    assert!(!server.udp.contains_key(&32_000));
}

fn send_udp(client: &mut Client, stack: &mut Stack, src: u16, dst: u16, payload: &[u8]) {
    let handle = client.udp(src);
    client
        .sockets
        .get_mut::<udp::Socket>(handle)
        .send_slice(payload, SocketAddrV4::new(HOST, dst))
        .unwrap();
    client.send_to_stack(stack);
    client.sockets.remove(handle);
}

#[test]
fn udp_failed_opens_do_not_block_the_next_discovery() {
    use super::super::datagrams::Datagrams;
    use std::net::UdpSocket;
    let mut server = Stack::new(SOURCE);
    let mut client = Client::new();
    let mut relay = Datagrams::default();
    let now = server.last_tick;
    for batch in 0..2 {
        for i in 0..UDP_LIMIT / 2 {
            let port = 32000 + (batch * (UDP_LIMIT / 2) + i) as u16;
            send_udp(&mut client, &mut server, port, 50001, b"fail");
        }
        server.tick(now);
        relay
            .pump(&mut server, now, |_| {
                Err(io::ErrorKind::NetworkUnreachable.into())
            })
            .unwrap();
    }
    assert_eq!(relay.dropped, UDP_LIMIT as u64);
    let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
    let request = discovery_packets().0;
    // A second packet can succeed on the same pair within one pump.
    for _ in 0..2 {
        send_udp(&mut client, &mut server, 31000, 50001, &request);
    }
    server.tick(now);
    let mut attempts = 0;
    relay
        .pump(&mut server, now, |_| {
            attempts += 1;
            if attempts == 1 {
                return Err(io::ErrorKind::NetworkUnreachable.into());
            }
            let socket = UdpSocket::bind("127.0.0.1:0")?;
            socket.connect(sink.local_addr()?)?;
            socket.set_nonblocking(true)?;
            Ok(socket)
        })
        .unwrap();
    assert_eq!((attempts, relay.sent, relay.discovery.sent), (2, 1, 1));
    let src = SocketAddrV4::new(SOURCE, 31000);
    let dst = SocketAddrV4::new(HOST, 50001);
    assert_eq!(server.pairs.len(), 1);
    assert!(server.reply_udp(src, dst, b"ok"));
}

#[test]
fn udp_failed_send_cannot_keep_a_dead_mapping_ahead_of_discovery() -> io::Result<()> {
    use super::super::datagrams::Datagrams;
    use std::net::UdpSocket;
    let mut server = Stack::new(SOURCE);
    let mut client = Client::new();
    let mut relay = Datagrams::default();
    let start = server.last_tick;
    let peer = SocketAddrV4::new(HOST, 50001);
    let delay = Duration::from_millis(5);
    let open = start + delay;
    // send() on an unconnected socket fails, without network traffic.
    for now in [start, start + UDP_IDLE - Duration::from_secs(1)] {
        send_udp(&mut client, &mut server, 31000, peer.port(), b"fail");
        server.tick(now);
        relay.pump(&mut server, now + delay, |_| {
            let socket = UdpSocket::bind("127.0.0.1:0")?;
            socket.set_nonblocking(true)?;
            Ok(socket)
        })?;
    }
    assert_eq!(relay.sent, 0);
    assert!(relay.dropped >= 2);
    // Fill the other slots with fresh mappings sharing this port.
    for i in 1..UDP_LIMIT {
        send_udp(
            &mut client,
            &mut server,
            32000 + i as u16,
            peer.port(),
            b"fresh",
        );
    }
    // The timer starts at open, not at the earlier adapter tick.
    server.tick(start + UDP_IDLE);
    assert_eq!(server.take_udp().len(), UDP_LIMIT - 1);
    assert_eq!(server.pairs.len(), UDP_LIMIT);
    let request = discovery_packets().0;
    send_udp(&mut client, &mut server, 31001, peer.port(), &request);
    server.tick(open + UDP_IDLE);
    assert_eq!(
        server.take_udp(),
        [(SocketAddrV4::new(SOURCE, 31001), peer, request.to_vec())]
    );
    assert!(!server
        .pairs
        .contains_key(&(SocketAddrV4::new(SOURCE, 31000), peer)));
    Ok(())
}

#[test]
fn udp_reassembly_checks_the_whole_datagram_before_binding() {
    let mut server = Stack::new(SOURCE);
    let mut client = Client::new();
    let now = server.last_tick;
    for (i, (bad_tail, short, omitted)) in [
        (true, false, false),
        (false, true, true),
        (false, false, true),
        (false, false, false),
    ]
    .into_iter()
    .enumerate()
    {
        let port = 50001 + i as u16;
        let body = vec![i as u8; UDP_PAYLOAD];
        send_udp(&mut client, &mut server, 31000, port, &body);
        client.send_to_stack(&mut server);
        let packets = server.link.inbound.make_contiguous();
        assert_eq!(packets.len(), 3);
        if bad_tail {
            *packets.last_mut().unwrap().last_mut().unwrap() ^= 1;
        }
        if omitted {
            // IPv4 permits an omitted UDP checksum, but not a short
            // datagram claiming only part of the reassembled payload.
            let mut first = Ipv4Packet::new_checked(packets[0].as_mut_slice()).unwrap();
            let mut udp = UdpPacket::new_unchecked(first.payload_mut());
            udp.set_checksum(0);
            if short {
                udp.set_len(udp.len() - 1);
            }
        }
        packets.reverse();
        assert!(server.tick(now).is_empty());
        if bad_tail || short {
            assert!(server.take_udp().is_empty());
            assert!(server.udp.is_empty() && server.pairs.is_empty());
        } else {
            assert_eq!(
                server.take_udp(),
                [(
                    SocketAddrV4::new(SOURCE, 31000),
                    SocketAddrV4::new(HOST, port),
                    body
                )]
            );
        }
    }
}

#[test]
fn udp_full_reassembler_cannot_starve_discovery_of_ports() {
    let mut server = Stack::new(SOURCE);
    let mut client = Client::new();
    let now = server.last_tick;
    let mut tails = Vec::new();
    // Hold both reassembly buffers, then offer more than enough distinct
    // first fragments to fill the port table if they reserve listeners.
    for i in 0..UDP_LIMIT {
        send_udp(
            &mut client,
            &mut server,
            31000,
            50001 + i as u16,
            &[i as u8; UDP_PAYLOAD],
        );
        client.send_to_stack(&mut server);
        if i < 2 {
            assert_eq!(server.link.inbound.len(), 3);
            tails.push(server.link.inbound.split_off(1));
        }
        if i < 2 || (i + 1) % 32 == 0 {
            server.tick(now);
            assert!(server.take_udp().is_empty());
        }
    }
    let request = discovery_packets().0;
    send_udp(&mut client, &mut server, 31001, 52001, &request);
    server.tick(now);
    assert_eq!(
        server.take_udp(),
        [(
            SocketAddrV4::new(SOURCE, 31001),
            SocketAddrV4::new(HOST, 52001),
            request.to_vec()
        )]
    );
    for (i, tail) in tails.into_iter().enumerate() {
        server.link.inbound.extend(tail);
        server.tick(now);
        assert_eq!(
            server.take_udp(),
            [(
                SocketAddrV4::new(SOURCE, 31000),
                SocketAddrV4::new(HOST, 50001 + i as u16),
                vec![i as u8; UDP_PAYLOAD]
            )]
        );
    }
}

#[test]
fn udp_failed_fragmented_opens_release_ports_before_reassembly_timeout() {
    use super::super::datagrams::Datagrams;
    let mut server = Stack::new(SOURCE);
    let mut client = Client::new();
    let mut relay = Datagrams::default();
    let now = server.last_tick;
    for i in 0..UDP_LIMIT {
        send_udp(
            &mut client,
            &mut server,
            31000,
            50001 + i as u16,
            &[7; UDP_PAYLOAD],
        );
        client.send_to_stack(&mut server);
        if (i + 1) % 32 == 0 {
            server.tick(now);
            relay
                .pump(&mut server, now, |_| {
                    Err(io::ErrorKind::NetworkUnreachable.into())
                })
                .unwrap();
        }
    }
    assert_eq!(relay.dropped, UDP_LIMIT as u64);
    let (request, _) = discovery_packets();
    send_udp(&mut client, &mut server, 31000, 52001, &request);
    server.tick(now);
    assert_eq!(server.take_udp().len(), 1);
}

#[test]
fn udp_failed_open_keeps_an_unfinished_packet_on_the_shared_port() {
    use super::super::datagrams::Datagrams;
    let mut server = Stack::new(SOURCE);
    let mut client = Client::new();
    let mut relay = Datagrams::default();
    let now = server.last_tick;
    let body = vec![7; UDP_PAYLOAD];
    send_udp(&mut client, &mut server, 31000, 50001, &body);
    client.send_to_stack(&mut server);
    assert_eq!(server.link.inbound.len(), 3);
    let tail = server.link.inbound.split_off(1);
    send_udp(&mut client, &mut server, 31001, 50001, &body);
    client.send_to_stack(&mut server);
    send_udp(&mut client, &mut server, 31001, 50001, b"fail");
    send_udp(&mut client, &mut server, 31001, 50002, b"fail");
    server.tick(now);
    relay
        .pump(&mut server, now, |_| {
            Err(io::ErrorKind::NetworkUnreachable.into())
        })
        .unwrap();
    assert_eq!(relay.dropped, 3);
    assert!(server.pairs.is_empty());
    // Reassembly remains in the interface without reserving a port.
    assert!(server.udp.is_empty());
    server.link.inbound.extend(tail);
    server.tick(now + Duration::from_secs(1));
    assert_eq!(
        server.take_udp(),
        [(
            SocketAddrV4::new(SOURCE, 31000),
            SocketAddrV4::new(HOST, 50001),
            body
        )]
    );
}

#[test]
fn udp_rejected_ports_do_not_survive_the_full_pair_table() {
    let mut server = Stack::new(SOURCE);
    let mut client = Client::new();
    let start = server.last_tick;
    for i in 0..UDP_LIMIT {
        send_udp(&mut client, &mut server, 31000 + i as u16, 50001, b"ok");
    }
    server.tick(start);
    assert_eq!(server.take_udp().len(), UDP_LIMIT);
    send_udp(&mut client, &mut server, 31000, 50001, b"active");
    for i in 1..UDP_LIMIT {
        send_udp(
            &mut client,
            &mut server,
            31000,
            50001 + i as u16,
            b"declined",
        );
    }
    let sent = start + UDP_IDLE - Duration::from_secs(1);
    server.tick(sent);
    let active = server.take_udp();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].2, b"active");
    server.note_udp_activity((active[0].0, active[0].1), sent);
    let request = discovery_packets().0;
    send_udp(&mut client, &mut server, 31001, 55000, &request);
    server.tick(start + UDP_IDLE + Duration::from_secs(1));
    assert_eq!(
        server.take_udp(),
        [(
            SocketAddrV4::new(SOURCE, 31001),
            SocketAddrV4::new(HOST, 55000),
            request.to_vec()
        )]
    );
    assert_eq!(server.udp.len(), 2);
    assert!(server.reply_udp(
        SocketAddrV4::new(SOURCE, 31000),
        SocketAddrV4::new(HOST, 50001),
        b"ok"
    ));
}

#[test]
fn udp_ingress_preserves_discovery_after_64_packets() {
    udp_ingress_burst(64, 1);
}

#[test]
fn udp_ingress_preserves_discovery_after_49_large_packets() {
    udp_ingress_burst(49, 1337);
}

#[test]
fn udp_ingress_drains_reassembled_datagrams_across_batches() {
    udp_ingress_burst(17, UDP_PAYLOAD);
}

#[test]
fn udp_fragment_round_trip_is_atomic() {
    let mut server = Stack::new(SOURCE);
    let mut client = Client::new();
    let handle = client.udp(31200);
    let bytes: Vec<_> = (0..UDP_PAYLOAD).map(|i| i as u8).collect();
    client
        .sockets
        .get_mut::<udp::Socket>(handle)
        .send_slice(&bytes, REMOTE)
        .unwrap();
    for _ in 0..10 {
        client.step(&mut server);
    }
    let mut datagrams = server.take_udp();
    assert_eq!(datagrams.len(), 1);
    let (src, peer, data) = datagrams.pop().unwrap();
    assert_eq!(data, bytes);
    assert!(server.reply_udp(src, peer, &bytes));
    for _ in 0..10 {
        client.step(&mut server);
    }
    let (got, info) = client
        .sockets
        .get_mut::<udp::Socket>(handle)
        .recv()
        .unwrap();
    assert_eq!(info.endpoint, REMOTE.into());
    assert_eq!(got, bytes);
}

fn consecutive_udp_replies(ports: [u16; 2], bytes: usize, available: usize) {
    let mut server = Stack::new(SOURCE);
    let mut client = Client::new();
    let src = SocketAddrV4::new(SOURCE, 31200);
    let handle = client.udp(src.port());
    let now = server.last_tick;
    let peers = ports.map(|port| SocketAddrV4::new(HOST, port));
    for (i, peer) in peers.into_iter().enumerate() {
        assert!(server.bind(peer.port(), now));
        server.pairs.insert((src, peer), now);
        assert!(server.reply_udp(src, peer, &vec![1 + i as u8; bytes]));
    }
    // A nearly full batch can end immediately after the first or second
    // fragment. Skip only the packets that predate these two replies.
    server.link.outbound.resize(PACKETS - available, vec![]);
    let first = server.tick(now);
    assert!(first.len() <= PACKETS);
    client
        .link
        .inbound
        .extend(first.into_iter().skip(PACKETS - available));
    for _ in 0..5 {
        client.link.inbound.extend(server.tick(now));
    }
    assert_eq!(
        client.link.inbound.len(),
        2 * (bytes + 8).div_ceil((MTU - 20) & !7)
    );
    client.send_to_stack(&mut server);
    let socket = client.sockets.get_mut::<udp::Socket>(handle);
    let mut seen = [false; 2];
    for _ in 0..2 {
        let (got, info) = socket.recv().unwrap();
        let i = usize::from(got[0] - 1);
        assert!(!seen[i]);
        assert_eq!(got, vec![1 + i as u8; bytes]);
        assert_eq!(info.endpoint, peers[i].into());
        seen[i] = true;
    }
    assert!(!socket.can_recv());
}

#[test]
fn udp_empty_reply_is_pending_across_a_full_batch() {
    let mut stack = Stack::new(SOURCE);
    let now = stack.last_tick;
    let peer = SocketAddrV4::new(HOST, 50001);
    let client = SocketAddrV4::new(SOURCE, 31000);
    assert!(stack.bind(peer.port(), now));
    stack.pairs.insert((client, peer), now);
    assert!(stack.reply_udp(client, peer, b""));
    stack.link.outbound.resize(PACKETS, vec![]);
    assert_eq!(stack.tick(now).len(), PACKETS);
    assert!(stack.draining_udp());
    let batch = stack.tick(now);
    assert_eq!(batch.len(), 1);
    assert!(!stack.draining_udp());
    let ip = Ipv4Packet::new_checked(batch[0].as_slice()).unwrap();
    assert!(UdpPacket::new_checked(ip.payload())
        .unwrap()
        .payload()
        .is_empty());
}

#[test]
fn udp_native_expiry_during_adapter_flush_retires_queued_replies() -> io::Result<()> {
    use super::super::datagrams::Datagrams;
    use std::net::UdpSocket;

    for reopen in [true, false] {
        let mut stack = Stack::new(SOURCE);
        let mut relay = Datagrams::default();
        let now = stack.last_tick;
        let peer = SocketAddrV4::new(HOST, 50001);
        let client = SocketAddrV4::new(SOURCE, 31000);
        let remote = UdpSocket::bind("127.0.0.1:0")?;
        let open = |_| {
            let socket = UdpSocket::bind("127.0.0.1:0")?;
            socket.connect(remote.local_addr()?)?;
            socket.set_nonblocking(true)?;
            Ok(socket)
        };
        send_udp(
            &mut Client::new(),
            &mut stack,
            client.port(),
            peer.port(),
            b"first",
        );
        stack.tick(now);
        relay.pump(&mut stack, now, open)?;
        assert!(stack.reply_udp(client, peer, &[7; UDP_PAYLOAD]));
        assert!(stack.reply_udp(client, peer, b"old"));
        // The last frame starts a fragmented reply. During the adapter
        // flush the native socket expires before it can process the retry.
        stack.link.outbound.resize(PACKETS - 1, vec![]);
        send_udp(
            &mut Client::new(),
            &mut stack,
            client.port(),
            peer.port(),
            b"retry",
        );
        let end = now + UDP_IDLE;
        assert_eq!(stack.tick(end - Duration::from_millis(1)).len(), PACKETS);
        assert_eq!(stack.datagrams.len(), 1);
        relay.pump(&mut stack, end, |addr| {
            if reopen {
                open(addr)
            } else {
                Err(io::Error::other("offline"))
            }
        })?;
        assert_eq!(stack.pairs.contains_key(&(client, peer)), reopen);
        assert!(
            stack.tick(end).is_empty(),
            "old reply after reopen={reopen}"
        );
        if reopen {
            assert!(stack.reply_udp(client, peer, b"fresh"));
            assert_eq!(stack.tick(end).len(), 1);
        }
    }
    Ok(())
}

#[test]
fn udp_expired_reply_cannot_reach_a_reused_tuple_on_a_live_port() {
    let mut server = Stack::new(SOURCE);
    let now = server.last_tick;
    let peer = SocketAddrV4::new(HOST, 50001);
    let a = SocketAddrV4::new(SOURCE, 31000);
    let b = SocketAddrV4::new(SOURCE, 31001);
    assert!(server.bind(peer.port(), now));
    for who in [a, b] {
        server.pairs.insert((who, peer), now);
    }
    // Both clients have replies behind a full batch. Only B continues
    // to send while the adapter drains. Leave an empty packet in line.
    assert!(server.reply_udp(a, peer, b"old"));
    assert!(server.reply_udp(b, peer, b""));
    assert!(server.reply_udp(a, peer, &[7; UDP_PAYLOAD]));
    assert!(server.reply_udp(b, peer, b"live"));
    server.link.outbound.resize(PACKETS, vec![]);
    let later = now + Duration::from_secs(1);
    assert_eq!(server.tick(later).len(), PACKETS);
    server.note_udp_activity((b, peer), later);
    send_udp(
        &mut Client::new(),
        &mut server,
        a.port(),
        peer.port(),
        b"reopen",
    );
    let batch = server.tick(now + UDP_IDLE);
    assert_eq!(server.take_udp(), [(a, peer, b"reopen".to_vec())]);
    assert_eq!(batch.len(), 2);
    for (frame, expected) in batch.iter().zip([b"".as_slice(), b"live"]) {
        let ip = Ipv4Packet::new_checked(frame.as_slice()).unwrap();
        let packet = UdpPacket::new_checked(ip.payload()).unwrap();
        assert_eq!(packet.dst_port(), b.port());
        assert_eq!(packet.payload(), expected);
    }
    assert!(server.reply_udp(a, peer, b"fresh"));
    let frames = server.tick(now + UDP_IDLE);
    assert_eq!(frames.len(), 1);
    let ip = Ipv4Packet::new_checked(frames[0].as_slice()).unwrap();
    assert_eq!(
        UdpPacket::new_checked(ip.payload()).unwrap().payload(),
        b"fresh"
    );
}

#[test]
fn udp_fragment_tail_cannot_survive_its_mapping() {
    for available in [1, 2] {
        let mut server = Stack::new(SOURCE);
        let now = server.last_tick;
        let peer = SocketAddrV4::new(HOST, 50001);
        let src = SocketAddrV4::new(SOURCE, 31000);
        assert!(server.bind(peer.port(), now));
        server.pairs.insert((src, peer), now);
        assert!(server.reply_udp(src, peer, &[7; UDP_PAYLOAD]));
        server.link.outbound.resize(PACKETS - available, vec![]);
        let first = server.tick(now);
        assert!(Ipv4Packet::new_checked(first.last().unwrap().as_slice())
            .unwrap()
            .more_frags());
        send_udp(
            &mut Client::new(),
            &mut server,
            src.port(),
            peer.port(),
            b"reopen",
        );
        let tail = server.tick(now + UDP_IDLE);
        assert_eq!(server.take_udp().len(), 1);
        assert!(tail.is_empty(), "{} stale fragments", tail.len());
    }
}

#[test]
fn udp_busy_early_ports_cannot_starve_a_queued_discovery() {
    let mut server = Stack::new(SOURCE);
    let src = SocketAddrV4::new(SOURCE, 31200);
    let now = server.last_tick;
    let voice = SocketAddrV4::new(HOST, 52001);
    let busy: Vec<_> = (51000..51022).map(|p| SocketAddrV4::new(HOST, p)).collect();
    for &peer in busy.iter().chain([&voice]) {
        assert!(server.bind(peer.port(), now));
        server.pairs.insert((src, peer), now);
    }
    let (_, reply) = discovery_packets();
    assert!(server.reply_udp(src, voice, &reply));
    // The first 22 sockets alone can fill a whole output batch. Give
    // them another burst before draining the rest, as in the runtime.
    let mut deliveries = 0;
    for _ in 0..2 {
        for &peer in &busy {
            for _ in 0..8 {
                if server.udp_reply_backpressured(src, peer) {
                    break;
                }
                assert!(server.reply_udp(src, peer, &[7; UDP_PAYLOAD]));
            }
        }
        for frame in server.tick(now) {
            let ip = Ipv4Packet::new_checked(frame.as_slice()).unwrap();
            if ip.frag_offset() == 0 {
                let packet = UdpPacket::new_unchecked(ip.payload());
                if packet.src_port() == voice.port() {
                    assert_eq!(packet.payload(), reply);
                    deliveries += 1;
                }
            }
        }
    }
    assert_eq!(deliveries, 1);
    assert!(!server.udp_reply_backpressured(src, busy[0]));
}

#[tokio::test]
async fn udp_exact_batches_allow_later_tcp_data_to_leave() {
    exact_udp_batches(Some(b"ready")).await;
}

#[tokio::test]
async fn udp_exact_batches_allow_later_tcp_fin_to_leave() {
    exact_udp_batches(Some(b"")).await;
}

#[tokio::test]
async fn udp_exact_batches_continue_when_tcp_is_idle() {
    exact_udp_batches(None).await;
}

async fn exact_udp_batches(response: Option<&[u8]>) {
    let src = SocketAddrV4::new(SOURCE, 31200);
    let busy: Vec<_> = (51000..51022).map(|p| SocketAddrV4::new(HOST, p)).collect();
    let mut server = Stack::new(SOURCE);
    let mut client = Client::new();
    let now = server.last_tick;
    for &peer in &busy {
        assert!(server.bind(peer.port(), now));
        server.pairs.insert((src, peer), now);
    }
    let tcp = client.tcp(31000);
    for _ in 0..6 {
        client.step(&mut server);
    }
    let mut relay = server.take_open().pop().unwrap();
    match response {
        Some([]) => relay.stream.shutdown().await.unwrap(),
        Some(bytes) => relay.stream.write_all(bytes).await.unwrap(),
        None => {}
    }
    for turn in 0..2 {
        // 170 three-fragment replies and one two-fragment reply
        // exactly fill the adapter. No UDP entry remains queued.
        for i in 0..171 {
            let peer = busy[i / 8];
            if server.udp_reply_backpressured(src, peer) {
                break;
            }
            let len = if i == 170 { 1800 } else { UDP_PAYLOAD };
            assert!(server.reply_udp(src, peer, &[7; UDP_PAYLOAD][..len]));
        }
        let batch = server
            .tick_io(now + Duration::from_millis(20 + turn * 2))
            .await;
        if turn == 0 || response.is_none() {
            assert_eq!(batch.len(), PACKETS);
            assert!(server.udp.values().all(|port| port.replies.is_empty()));
        }
        for frame in batch {
            if Ipv4Packet::new_checked(frame.as_slice())
                .unwrap()
                .next_header()
                == IpProtocol::Tcp
            {
                client.link.inbound.push_back(frame);
            }
        }
    }
    client.send_to_stack(&mut server);
    let socket = client.sockets.get_mut::<tcp::Socket>(tcp);
    match response {
        Some([]) => assert!(!socket.may_recv(), "waiting for FIN"),
        Some(bytes) => {
            let mut answer = [0; 5];
            assert_eq!(socket.recv_slice(&mut answer).unwrap(), bytes.len());
            assert_eq!(answer, bytes);
        }
        None => assert!(socket.may_recv() && !socket.can_recv()),
    }
    assert!(!server.draining_udp());
}

#[tokio::test]
async fn tcp_exhaustion_alone_does_not_pause_udp_receives() {
    let (mut client, mut server, _, mut stream) = handshake();
    // Two segments are ready, with room for just the first one.
    server.link.outbound.resize(PACKETS - 1, vec![]);
    stream.write_all(&[1; 2 * MTU]).await.unwrap();
    client.step_io(&mut server).await;
    assert_eq!(client.link.inbound.len(), PACKETS);
    assert!(!server.draining_udp());
    client.link.inbound.clear();
    client.step_io(&mut server).await;
    assert!(!client.link.inbound.is_empty());
}

#[test]
fn udp_consecutive_large_replies_on_one_port_keep_both_tails() {
    for available in [PACKETS, 1, 2, 3, 4, 5] {
        consecutive_udp_replies([50002, 50002], UDP_PAYLOAD, available);
    }
}

#[test]
fn udp_consecutive_large_replies_on_two_ports_keep_both_tails() {
    for available in [PACKETS, 1, 2, 3] {
        consecutive_udp_replies([50002, 50003], 1500, available);
    }
}

#[tokio::test]
async fn adapter_ring_busy_mid_udp_reply_preserves_fragments_once() -> io::Result<()> {
    let mut server = Stack::new(SOURCE);
    let mut client = Client::new();
    let handle = client.udp(31200);
    let src = SocketAddrV4::new(SOURCE, 31200);
    let now = server.last_tick;
    assert!(server.bind(REMOTE.port(), now));
    server.pairs.insert((src, REMOTE), now);
    let bytes: Vec<_> = (0..UDP_PAYLOAD).map(|i| i as u8).collect();
    assert!(server.reply_udp(src, REMOTE, &bytes));
    let batch: Vec<_> = (0..5).flat_map(|_| server.tick(now)).collect();
    assert_eq!(batch.len(), 3);
    let expected = batch.clone();
    let mut calls = 0;
    let mut drops = 0;
    let waited = flush_to_adapter(
        batch,
        |packet| {
            calls += 1;
            if calls == 2 {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            client.link.inbound.push_back(packet.to_vec());
            Ok(())
        },
        &mut drops,
        || false,
    )
    .await?;
    assert_eq!(client.link.inbound.len(), expected.len());
    assert_eq!(client.link.inbound, expected);
    assert!(waited);
    assert_eq!((calls, drops), (4, 0));
    client.send_to_stack(&mut server);
    let socket = client.sockets.get_mut::<udp::Socket>(handle);
    let (got, info) = socket.recv().unwrap();
    assert_eq!(info.endpoint, REMOTE.into());
    assert_eq!(got, bytes);
    assert!(!socket.can_recv());
    Ok(())
}

#[tokio::test]
async fn adapter_ring_limits_waits_and_propagates_device_failure() -> io::Result<()> {
    let mut attempts = Vec::new();
    let mut drops = 0;
    let waited = flush_to_adapter(
        vec![vec![1], vec![2], vec![3]],
        |packet| {
            attempts.push(packet[0]);
            if packet[0] == 3 {
                Ok(())
            } else {
                Err(io::ErrorKind::WouldBlock.into())
            }
        },
        &mut drops,
        || false,
    )
    .await?;
    assert_eq!(attempts, [1, 1, 2, 3]);
    assert!(waited);
    assert_eq!(drops, 2);

    let mut calls = 0;
    let error = flush_to_adapter(
        vec![vec![1], vec![2]],
        |_| {
            calls += 1;
            Err(if calls == 1 {
                io::ErrorKind::WouldBlock
            } else {
                io::ErrorKind::BrokenPipe
            }
            .into())
        },
        &mut drops,
        || false,
    )
    .await
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    assert_eq!((calls, drops), (2, 2));
    Ok(())
}

#[tokio::test]
async fn adapter_ring_stop_during_wait_skips_retry_and_tail() -> io::Result<()> {
    let mut calls = 0;
    let mut drops = 0;
    let waited = flush_to_adapter(
        vec![vec![1], vec![2]],
        |_| {
            calls += 1;
            Err(io::ErrorKind::WouldBlock.into())
        },
        &mut drops,
        || true,
    )
    .await?;
    assert!(waited);
    assert_eq!((calls, drops), (1, 0));
    Ok(())
}

#[test]
fn invalid_packets_and_wrong_source_do_not_open_flows() {
    let mut server = Stack::new(SOURCE);
    let mut client = Client::new();
    let handle = client.udp(31200);
    {
        let socket = client.sockets.get_mut::<udp::Socket>(handle);
        socket
            .send_slice(b"local", SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 443))
            .unwrap();
        socket.send_slice(b"bad", REMOTE).unwrap();
    }
    client.tcp(31201);
    client
        .iface
        .poll(Clock::ZERO, &mut client.link, &mut client.sockets);
    let mut wrong = Stack::new(Ipv4Addr::new(192, 0, 2, 2));
    assert_eq!(client.link.outbound.len(), 3);
    for mut packet in client.link.outbound.drain(..) {
        wrong.ingest(&packet);
        for end in 0..packet.len() {
            server.ingest(&packet[..end]);
        }
        if Ipv4Packet::new_checked(&packet).unwrap().dst_addr() == HOST {
            *packet.last_mut().unwrap() ^= 1;
        }
        server.ingest(&packet);
    }
    for stack in [&mut server, &mut wrong] {
        assert!(stack.tick(Instant::now()).is_empty());
        assert!(stack.take_udp().is_empty());
        assert!(stack.udp.is_empty() && stack.pairs.is_empty());
        assert!(stack.take_open().is_empty());
        assert!(stack.tcp.is_empty());
    }
}

#[test]
fn ingress_is_bounded_and_pending_handshake_expires() {
    let mut server = Stack::new(SOURCE);
    for _ in 0..PACKETS + 3 {
        server.ingest(&[0; MTU]);
    }
    assert_eq!(server.link.inbound.len(), PACKETS);
    let now = Instant::now();
    server.tick(now);
    let mut client = Client::new();
    client.tcp(31005);
    client.send_to_stack(&mut server);
    assert!(!server.tick(now).is_empty());
    assert_eq!(server.tcp.len(), 1);
    assert!(server.take_open().is_empty());
    server.tick(now + Duration::from_secs(16));
    assert!(server.tcp.is_empty());
}

// Exercise the entire adapter boundary with a real unprivileged socket pair.
// Mapping the test peer to numeric loopback keeps the test off the Internet.
#[test]
fn native_udp_relay_keeps_a_mapping_for_receive_only_media_and_releases_it() {
    use super::super::datagrams::Datagrams;
    use std::net::UdpSocket;
    let mut server = Stack::new(SOURCE);
    let mut client = Client::new();
    let mut relay = Datagrams::default();
    let handle = client.udp(33003);
    let peer = SocketAddrV4::new(HOST, 50002);
    let echo = UdpSocket::bind("127.0.0.1:0").unwrap();
    echo.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut opened = 0;
    let mut open = |dst| {
        assert_eq!(dst, peer);
        opened += 1;
        let s = UdpSocket::bind("127.0.0.1:0")?;
        s.connect(echo.local_addr()?)?;
        s.set_nonblocking(true)?;
        Ok(s)
    };
    let start = Instant::now();
    for message in [b"discover".as_slice(), b"request"] {
        client
            .sockets
            .get_mut::<udp::Socket>(handle)
            .send_slice(message, peer)
            .unwrap();
    }
    for _ in 0..6 {
        client.step(&mut server);
        relay.pump(&mut server, start, &mut open).unwrap();
    }
    assert_eq!(opened, 1);
    let mut req = [0; 16];
    let (n, endpoint) = echo.recv_from(&mut req).unwrap();
    assert_eq!(&req[..n], b"discover");
    let (n, again) = echo.recv_from(&mut req).unwrap();
    assert_eq!(endpoint, again);
    assert_eq!(&req[..n], b"request");
    assert_eq!(relay.sent, 2);

    let never = |_| -> std::io::Result<UdpSocket> { panic!("unexpected UDP mapping") };
    echo.send_to(&[0xAA; UDP_PAYLOAD + 27], endpoint).unwrap();
    for burst in 1..=2 {
        // Only inbound traffic for over five minutes. Intervening media
        // keeps the original endpoint alive even without an outbound packet.
        let now = start + Duration::from_secs(burst * 200);
        client.time = burst * 200 * 1000;
        client.step(&mut server);
        let body = vec![burst as u8; 1200];
        echo.send_to(&body, endpoint).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while relay.received < burst {
            assert!(Instant::now() < deadline);
            relay.pump(&mut server, now, never).unwrap();
            std::thread::yield_now();
        }
        for _ in 0..4 {
            client.step(&mut server);
        }
        let socket = client.sockets.get_mut::<udp::Socket>(handle);
        let (got, info) = socket.recv().unwrap();
        assert_eq!(got, body);
        assert_eq!(info.endpoint, peer.into());
        assert!(!socket.can_recv());
    }
    assert_eq!(relay.dropped, 1);
    relay
        .pump(&mut server, start + Duration::from_secs(701), never)
        .unwrap();
    let rebound = UdpSocket::bind(endpoint).unwrap();
    assert_eq!(rebound.local_addr().unwrap(), endpoint);
}

#[test]
fn native_udp_relay_delivers_two_fragmented_replies_and_discovery_together() -> io::Result<()> {
    use super::super::datagrams::Datagrams;
    use std::net::UdpSocket;
    let mut stack = Stack::new(SOURCE);
    let now = stack.last_tick;
    let mut client = Client::new();
    let mut relay = Datagrams::default();
    let remote = UdpSocket::bind("127.0.0.1:0")?;
    remote.set_read_timeout(Some(Duration::from_secs(2)))?;
    let (request, reply) = discovery_packets();
    let peer = SocketAddrV4::new(HOST, 50001);
    let handle = client.udp(31200);
    client
        .sockets
        .get_mut::<udp::Socket>(handle)
        .send_slice(&request, peer)
        .unwrap();
    client.step(&mut stack);
    relay.pump(&mut stack, now, |_| {
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        socket.connect(remote.local_addr()?)?;
        socket.set_nonblocking(true)?;
        Ok(socket)
    })?;
    let mut buf = [0; 75];
    let (n, src) = remote.recv_from(&mut buf)?;
    assert_eq!(&buf[..n], request);
    let replies = [vec![11; 3000], vec![22; 3000], reply.to_vec()];
    for data in &replies {
        assert_eq!(remote.send_to(data, src)?, data.len());
    }
    // Keep all three datagrams in the stack until the same adapter batch.
    let deadline = Instant::now() + Duration::from_secs(2);
    while relay.received < 3 {
        assert!(Instant::now() < deadline);
        relay.pump(&mut stack, now, |_| panic!("unexpected new mapping"))?;
        std::thread::yield_now();
    }
    assert_eq!((relay.discovery.queued, relay.dropped), (1, 0));
    for _ in 0..5 {
        client.step(&mut stack);
    }
    let socket = client.sockets.get_mut::<udp::Socket>(handle);
    for expected in replies {
        let (got, info) = socket.recv().unwrap();
        assert_eq!(got, expected);
        assert_eq!(info.endpoint, peer.into());
    }
    assert!(!socket.can_recv());
    Ok(())
}

#[test]
fn native_udp_relay_isolates_open_errors_and_accounts_for_queue_backpressure() {
    use super::super::datagrams::Datagrams;
    use std::net::UdpSocket;
    let mut server = Stack::new(SOURCE);
    let mut relay = Datagrams::default();
    let src = SocketAddrV4::new(SOURCE, 33112);
    let peer = SocketAddrV4::new(HOST, 50002);
    let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
    server.datagrams.push((src, REMOTE, b"fail".to_vec()));
    for i in 0..20 {
        server.datagrams.push((src, peer, vec![i]));
    }
    let mut endpoint = None;
    let now = Instant::now();
    for _ in 0..4 {
        relay
            .pump(&mut server, now, |dst| {
                if dst == REMOTE {
                    return Err(std::io::Error::other("test error"));
                }
                assert_eq!(dst, peer);
                let s = UdpSocket::bind("127.0.0.1:0")?;
                s.connect(sink.local_addr()?)?;
                s.set_nonblocking(true)?;
                endpoint = Some(s.local_addr()?);
                Ok(s)
            })
            .unwrap();
    }
    assert!(relay.sent > 0);
    assert!(relay.dropped > 1);
    assert_eq!(relay.sent + relay.dropped, 21);
    drop(relay);
    UdpSocket::bind(endpoint.unwrap()).unwrap();
}

fn discovery_packets() -> ([u8; 74], [u8; 74]) {
    let mut request = [0; 74];
    request[..8].copy_from_slice(&[0, 1, 0, 70, 1, 2, 3, 4]);
    let mut reply = request;
    reply[1] = 2;
    reply[8..19].copy_from_slice(b"192.0.2.123");
    reply[72..].copy_from_slice(&50001u16.to_be_bytes());
    (request, reply)
}

fn wait_for_udp_reply(socket: &std::net::UdpSocket) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(2);
    while let Err(e) = socket.peek(&mut [0; 75]) {
        if e.kind() != io::ErrorKind::WouldBlock || Instant::now() >= deadline {
            return Err(e);
        }
        std::thread::yield_now();
    }
    Ok(())
}

#[test]
fn udp_mapping_uses_pump_time_after_a_delayed_adapter_flush() -> io::Result<()> {
    use super::super::datagrams::Datagrams;
    use std::net::UdpSocket;

    let mut stack = Stack::new(SOURCE);
    let mut relay = Datagrams::default();
    let start = stack.last_tick;
    let peer = SocketAddrV4::new(HOST, 50001);
    let client = SocketAddrV4::new(SOURCE, 33012);
    assert!(stack.bind(peer.port(), start));
    stack.pairs.insert((client, peer), start);
    stack.datagrams.push((client, peer, b"open".to_vec()));

    let remote = UdpSocket::bind("127.0.0.1:0")?;
    let native = UdpSocket::bind("127.0.0.1:0")?;
    native.connect(remote.local_addr()?)?;
    native.set_nonblocking(true)?;
    let endpoint = native.local_addr()?;
    let delay = Duration::from_millis(2);
    relay.pump(&mut stack, start + delay, |_| native.try_clone())?;
    let never = |_| panic!("unexpected new mapping");
    // Ticks are exactly UDP_IDLE apart, but the decreasing flush delays
    // keep the actual send, first reply and second reply just inside it.
    for (round, wait) in [(1, delay / 2), (2, Duration::ZERO)] {
        let tick = start + UDP_IDLE * round;
        stack.tick(tick);
        remote.send_to(b"voice", endpoint)?;
        wait_for_udp_reply(&native)?;
        relay.pump(&mut stack, tick + wait, never)?;
        assert_eq!(relay.received, u64::from(round));
        assert_eq!(relay.dropped, 0);
    }
    drop(native);
    let expired = start + UDP_IDLE * 3;
    stack.tick(expired);
    relay.pump(&mut stack, expired, never)?;
    assert!(stack.pairs.is_empty() && stack.udp.is_empty());
    UdpSocket::bind(endpoint)?;
    Ok(())
}

#[test]
fn udp_shared_port_rotates_first_receiver_under_continuous_load() -> io::Result<()> {
    shared_port_receivers(false)
}

#[test]
fn udp_shared_port_keeps_next_receiver_while_adapter_drains() -> io::Result<()> {
    shared_port_receivers(true)
}

fn shared_port_receivers(drain: bool) -> io::Result<()> {
    use super::super::datagrams::Datagrams;
    use std::net::UdpSocket;

    let mut stack = Stack::new(SOURCE);
    let mut relay = Datagrams::default();
    let now = stack.last_tick;
    let peer = SocketAddrV4::new(HOST, 50001);
    let clients = [33012, 33013].map(|p| SocketAddrV4::new(SOURCE, p));
    assert!(stack.bind(peer.port(), now));
    for client in clients {
        stack.pairs.insert((client, peer), now);
        stack.datagrams.push((client, peer, b"open".to_vec()));
    }
    let remote = UdpSocket::bind("127.0.0.1:0")?;
    let mut receivers = Vec::new();
    relay.pump(&mut stack, now, |_| {
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        socket.connect(remote.local_addr()?)?;
        socket.set_nonblocking(true)?;
        receivers.push(socket.try_clone()?);
        Ok(socket)
    })?;
    assert_eq!(receivers.len(), 2);
    for socket in &receivers {
        remote.send_to(b"1", socket.local_addr()?)?;
        wait_for_udp_reply(socket)?;
    }
    let ports = if drain { 20 } else { 0 };
    let busy: Vec<_> = (51000..51000 + ports)
        .map(|p| SocketAddrV4::new(HOST, p))
        .collect();
    for &other in &busy {
        assert!(stack.bind(other.port(), now));
        stack.pairs.insert((clients[0], other), now);
    }
    // Leave just one slot each turn. Replenish the winner immediately,
    // so an unchanged rotation would starve the other pair indefinitely.
    let mut wins = [0; 2];
    for _ in 0..2 {
        stack.tick(now);
        for _ in 0..63 {
            assert!(stack.reply_udp(clients[0], peer, b"filler"));
        }
        for &other in &busy {
            for _ in 0..8 {
                assert!(stack.reply_udp(clients[0], other, &[7; UDP_PAYLOAD]));
            }
        }
        relay.pump(&mut stack, now, |_| panic!("unexpected new mapping"))?;
        for (i, socket) in receivers.iter().enumerate() {
            if let Err(e) = socket.peek(&mut [0; 1]) {
                assert_eq!(e.kind(), io::ErrorKind::WouldBlock);
                wins[i] += 1;
                remote.send_to(b"2", socket.local_addr()?)?;
                wait_for_udp_reply(socket)?;
            }
        }
        if drain {
            // 64 short replies and 20 * 8 three-fragment replies. The
            // intervening pump cannot receive but must still send.
            assert_eq!(stack.tick(now).len(), PACKETS);
            assert!(stack.draining_udp);
            let before = (relay.sent, relay.received);
            stack.datagrams.push((clients[1], peer, b"send".to_vec()));
            relay.pump(&mut stack, now, |_| panic!("unexpected new mapping"))?;
            assert_eq!((relay.sent, relay.received), (before.0 + 1, before.1));
            assert_eq!(stack.tick(now).len(), 32);
            assert!(!stack.draining_udp);
        }
    }
    assert_eq!((relay.received, relay.dropped), (2, 0));
    assert_eq!(wins, [1, 1]);
    Ok(())
}

// Exercise real UDP sockets, per-port backpressure and emitted IPv4 packets.
// Two groups each consume 497 operations. The ninth shared receiver in
// each group must still make progress on the next pass.
#[test]
fn udp_shared_ports_reach_every_client_across_multiple_ticks() -> io::Result<()> {
    use super::super::datagrams::Datagrams;
    use std::net::UdpSocket;

    let mut stack = Stack::new(SOURCE);
    let mut relay = Datagrams::default();
    let now = stack.last_tick;
    let remote = UdpSocket::bind("127.0.0.1:0")?;
    // The first pump opens all mappings and advances the leader once.
    for id in std::iter::once(125u16).chain(0..125) {
        let client = SocketAddrV4::new(SOURCE, 33000 + id);
        let port = if id % 63 < 9 { id / 63 } else { id };
        let peer = SocketAddrV4::new(HOST, 50000 + port);
        assert!(stack.bind(peer.port(), now));
        stack.pairs.insert((client, peer), now);
        stack.datagrams.push((client, peer, vec![id as u8]));
    }
    let mut sockets = Vec::new();
    relay.pump(&mut stack, now, |_| {
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        socket.connect(remote.local_addr()?)?;
        socket.set_nonblocking(true)?;
        sockets.push(socket.try_clone()?);
        Ok(socket)
    })?;
    assert_eq!(sockets.len(), 126);
    for (id, socket) in std::iter::once(125u8).chain(0..125).zip(sockets) {
        for _ in 0..16 {
            remote.send_to(&[id], socket.local_addr()?)?;
        }
        wait_for_udp_reply(&socket)?;
    }

    let mut counts = [0; 126];
    for _ in 0..4 {
        relay.pump(&mut stack, now, |_| panic!("unexpected new mapping"))?;
        for frame in stack.tick(now) {
            let packet = Ipv4Packet::new_checked(&frame[..]).unwrap();
            let udp = UdpPacket::new_checked(packet.payload()).unwrap();
            let id = usize::from(udp.dst_port() - 33000);
            assert_eq!(udp.payload(), &[id as u8]);
            counts[id] += 1;
        }
    }
    assert_eq!(relay.dropped, 0);
    for (id, count) in counts.into_iter().enumerate() {
        assert!(count > 0, "no UDP reply delivered to client {id}");
    }
    Ok(())
}

fn backpressured_discovery(fillers: usize, bytes: usize) -> io::Result<()> {
    use super::super::datagrams::Datagrams;
    use std::net::UdpSocket;

    let mut stack = Stack::new(SOURCE);
    let mut client = Client::new();
    let mut relay = Datagrams::default();
    let peer = SocketAddrV4::new(HOST, 50001);
    let shared = SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), peer.port());
    let filler = client.udp(33009);
    let target = client.udp(33010);
    let other = client.udp(33011);
    let (request, reply) = discovery_packets();
    let remote = UdpSocket::bind("127.0.0.1:0")?;
    remote.set_read_timeout(Some(Duration::from_secs(2)))?;

    // Establish an unrelated pair sharing the same stack transmit queue.
    client
        .sockets
        .get_mut::<udp::Socket>(filler)
        .send_slice(b"open", shared)
        .unwrap();
    client.step(&mut stack);
    assert_eq!(stack.take_udp().len(), 1);
    for (handle, dest, packet) in [
        (target, peer, request.as_slice()),
        (other, REMOTE, b"other"),
    ] {
        client
            .sockets
            .get_mut::<udp::Socket>(handle)
            .send_slice(packet, dest)
            .unwrap();
    }
    client.step(&mut stack);
    let mut receivers = Vec::new();
    let now = stack.last_tick;
    relay.pump(&mut stack, now, |dest| {
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        socket.connect(remote.local_addr()?)?;
        socket.set_nonblocking(true)?;
        receivers.push((dest, socket.try_clone()?));
        Ok(socket)
    })?;
    assert_eq!(relay.sent, 2);
    for _ in 0..fillers {
        assert!(stack.reply_udp(SocketAddrV4::new(SOURCE, 33009), shared, &vec![9; bytes]));
    }

    let mut buf = [0; 75];
    for _ in 0..2 {
        let (n, source) = remote.recv_from(&mut buf)?;
        let response = if buf[..n] == request {
            reply.as_slice()
        } else {
            b"OK"
        };
        remote.send_to(response, source)?;
    }
    for (_, socket) in &receivers {
        wait_for_udp_reply(socket)?;
    }
    let never = |_| panic!("unexpected new mapping");
    relay.pump(&mut stack, now, never)?;
    assert_eq!((relay.received, relay.dropped), (1, 0));
    assert_eq!(relay.discovery.replies, 0);
    let (_, waiting) = receivers.iter().find(|(dest, _)| *dest == peer).unwrap();
    assert_eq!(waiting.peek(&mut buf)?, reply.len());
    assert_eq!(&buf[..reply.len()], reply);
    client.step(&mut stack);
    client.step(&mut stack);
    assert!(!client.sockets.get::<udp::Socket>(target).can_recv());
    let (got, meta) = client.sockets.get_mut::<udp::Socket>(other).recv().unwrap();
    assert_eq!(got, b"OK");
    assert_eq!(meta.endpoint, REMOTE.into());

    for _ in 0..3 {
        let now = stack.last_tick;
        relay.pump(&mut stack, now, never)?;
        client.step(&mut stack);
    }
    let socket = client.sockets.get_mut::<udp::Socket>(target);
    let (got, meta) = socket.recv().unwrap();
    assert_eq!(got, reply);
    assert_eq!(meta.endpoint, peer.into());
    assert!(!socket.can_recv());
    assert_eq!((relay.discovery.replies, relay.discovery.queued), (1, 1));
    assert_eq!((relay.received, relay.dropped), (2, 0));
    Ok(())
}

#[test]
fn udp_shared_port_preserves_discovery_when_packet_slots_are_full() -> io::Result<()> {
    backpressured_discovery(64, 1)
}

#[test]
fn udp_shared_port_preserves_discovery_when_payload_bytes_run_low() -> io::Result<()> {
    // 49 frames leave 23 bytes in the 64 KiB ring, with 15 free metadata slots.
    backpressured_discovery(49, 1337)
}

// Exercise the real socket lifetime on demand, separate from the fast
// virtual-clock checks. No driver, public network, account or audio input.
#[test]
#[ignore = "75 seconds of wall-clock UDP loopback"]
fn voice_resumes_after_silence_during_live_udp_stream() -> io::Result<()> {
    use super::super::datagrams::Datagrams;
    use std::net::UdpSocket;

    let mut client = Client::new();
    let mut stack = Stack::new(SOURCE);
    let voice = client.udp(33022);
    let video = client.udp(33023);
    let peer = SocketAddrV4::new(HOST, 50001);
    let mut relay = Datagrams::default();
    let remote = UdpSocket::bind("127.0.0.1:0")?;
    remote.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut sockets = 0;
    let mut open = |dst| {
        assert_eq!(dst, peer);
        sockets += 1;
        let s = UdpSocket::bind("127.0.0.1:0")?;
        s.connect(remote.local_addr()?)?;
        s.set_nonblocking(true)?;
        Ok(s)
    };
    client
        .sockets
        .get_mut::<udp::Socket>(video)
        .send_slice(b"video", peer)
        .unwrap();
    client.step(&mut stack);
    relay.pump(&mut stack, Instant::now(), &mut open)?;
    let mut buf = [0; 256];
    let (n, video_port) = remote.recv_from(&mut buf)?;
    assert_eq!(&buf[..n], b"video");
    let mut voice_port = None;
    let mut voice_frames = 0;
    let mut received = 0;
    let start = Instant::now();
    let mut last_voice = start;
    let mut silence = Duration::ZERO;
    let mut longest_gap = Duration::ZERO;
    let mut last_frame = start;
    for frame in 0..=3750u32 {
        let mut due = start + Duration::from_millis(u64::from(frame) * 20);
        // A late wake on the last pre-pause packet must not shorten the
        // actual silence. Never infer the gap from the frame number alone.
        if frame == 3250 {
            due = due.max(last_voice + Duration::from_secs(60));
        }
        while let Some(left) = due.checked_duration_since(Instant::now()) {
            std::thread::sleep(left);
        }
        let speaking = !(250..3250).contains(&frame);
        let mut audio = [0x31; 160];
        audio[..4].copy_from_slice(&frame.to_be_bytes());
        if speaking {
            client
                .sockets
                .get_mut::<udp::Socket>(voice)
                .send_slice(&audio, peer)
                .unwrap();
        }
        client.time = client.start.elapsed().as_millis() as u64;
        client.step(&mut stack);
        relay.pump(&mut stack, Instant::now(), &mut open)?;
        if speaking {
            let (n, port) = remote.recv_from(&mut buf)?;
            assert_eq!(port, *voice_port.get_or_insert(port));
            assert_ne!(port, video_port);
            assert_eq!(&buf[..n], audio);
            let arrived = Instant::now();
            if frame == 3250 {
                silence = arrived.duration_since(last_voice);
            }
            last_voice = arrived;
            audio[4] = 0x72;
            remote.send_to(&audio, port)?;
            voice_frames += 1;
            received += 1;
        }
        let mut picture = [0x43; 1200];
        picture[..4].copy_from_slice(&frame.to_be_bytes());
        remote.send_to(&picture, video_port)?;
        received += 1;
        let deadline = Instant::now() + Duration::from_secs(2);
        while relay.received < received {
            assert!(Instant::now() < deadline, "UDP stopped at frame {frame}");
            relay.pump(&mut stack, Instant::now(), &mut open)?;
            std::thread::yield_now();
        }
        for _ in 0..3 {
            client.step(&mut stack);
        }
        for (handle, data) in [(video, picture.as_slice()), (voice, audio.as_slice())] {
            let socket = client.sockets.get_mut::<udp::Socket>(handle);
            if handle == video || speaking {
                let (payload, meta) = socket.recv().unwrap();
                assert_eq!(payload, data);
                assert_eq!(meta.endpoint, peer.into());
            }
            assert!(!socket.can_recv());
        }
        longest_gap = longest_gap.max(last_frame.elapsed());
        last_frame = Instant::now();
    }
    assert_eq!(sockets, 2);
    assert_eq!(voice_frames, 751);
    assert_eq!((relay.sent, relay.received, relay.dropped), (752, 4502, 0));
    assert!(start.elapsed() >= Duration::from_secs(75));
    assert!(silence >= Duration::from_secs(60));
    eprintln!("UDP loopback: video=3751 voice_each_way={voice_frames} silence_ms={} max_frame_gap_ms={} drops=0",
        silence.as_millis(), longest_gap.as_millis());
    Ok(())
}

#[test]
fn voice_retry_on_shared_peer_preserves_receive_only_stream() -> io::Result<()> {
    use super::super::datagrams::{Datagrams, Discovery};
    use std::net::UdpSocket;

    // Both virtual clients use the same destination. Only the loopback
    // socket sees real traffic. Advance the stack's clock without sleeping.
    let mut client = Client::new();
    let mut stack = Stack::new(SOURCE);
    let voice = client.udp(33020);
    let stream = client.udp(33021);
    let peer = SocketAddrV4::new(HOST, 50001);
    let mut relay = Datagrams::default();
    let remote = UdpSocket::bind("127.0.0.1:0")?;
    remote.set_read_timeout(Some(Duration::from_secs(2)))?;
    let open = |dst| {
        assert_eq!(dst, peer);
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        socket.connect(remote.local_addr()?)?;
        socket.set_nonblocking(true)?;
        Ok(socket)
    };
    let (request, reply) = discovery_packets();
    let mut send = |handle, data: &[u8], at: u64| -> io::Result<_> {
        client.time = at;
        client
            .sockets
            .get_mut::<udp::Socket>(handle)
            .send_slice(data, peer)
            .unwrap();
        client.step(&mut stack);
        relay.pump(&mut stack, client.start + Duration::from_millis(at), open)?;
        let mut bytes = [0; 128];
        let (size, endpoint) = remote.recv_from(&mut bytes)?;
        assert_eq!(&bytes[..size], data);
        Ok(endpoint)
    };
    let video_peer = send(stream, b"start", 0)?;
    let silent = send(voice, &request, 10)?;
    // No answer to the first discovery. Stream data is already arriving
    // while the application retries on the other mapping.
    remote.send_to(&[1; 1200], video_peer)?;
    let voice_peer = send(voice, &request, 800)?;
    assert_ne!(voice_peer, silent);
    assert_ne!(voice_peer, video_peer);
    remote.send_to(&reply, voice_peer)?;

    // A receive-only stream spans more than UDP_IDLE. Each active
    // endpoint must survive, even when the other one changed its port.
    for (round, at) in [810, 120_000, 240_000, 360_000].into_iter().enumerate() {
        let marker = 1 + round as u8;
        let video = vec![marker; 1200];
        let audio = if round == 0 {
            reply.to_vec()
        } else {
            vec![marker; 160]
        };
        if round != 0 {
            remote.send_to(&video, video_peer)?;
            remote.send_to(&audio, voice_peer)?;
        }
        client.time = at;
        let deadline = Instant::now() + Duration::from_secs(2);
        while relay.received < (round as u64 + 1) * 2 {
            assert!(Instant::now() < deadline, "missing media in round {round}");
            let now = client.start + Duration::from_millis(client.time);
            client.step(&mut stack);
            relay.pump(&mut stack, now, |_| panic!("unexpected new mapping"))?;
            std::thread::yield_now();
        }
        for _ in 0..3 {
            client.step(&mut stack);
        }
        for (handle, expected) in [(voice, audio), (stream, video)] {
            let socket = client.sockets.get_mut::<udp::Socket>(handle);
            let (payload, meta) = socket.recv().unwrap();
            assert_eq!(payload, expected);
            assert_eq!(meta.endpoint, peer.into());
            assert!(!socket.can_recv());
        }
    }
    assert_eq!((relay.sent, relay.received, relay.dropped), (3, 8, 0));
    assert_eq!(
        relay.discovery,
        Discovery {
            requests: 2,
            sent: 2,
            replies: 1,
            queued: 1,
            rebound: 1,
            unmatched: 0,
            restored: 0
        }
    );
    Ok(())
}

#[test]
fn discord_discovery_same_ssrc_rebinds_only_the_silent_socket() -> io::Result<()> {
    use super::super::datagrams::{Datagrams, Discovery};
    use std::net::UdpSocket;

    let mut client = Client::new();
    let mut stack = Stack::new(SOURCE);
    let mut relay = Datagrams::default();
    let handles = [client.udp(33022), client.udp(33023)];
    let peer = SocketAddrV4::new(HOST, 50001);
    let remote = UdpSocket::bind("127.0.0.1:0")?;
    remote.set_read_timeout(Some(Duration::from_secs(2)))?;
    let (request, reply) = discovery_packets();
    // Same SSRC and destination. The two opaque port fields identify
    // packets at the loopback sink independently of delivery order.
    let requests = [53031u16, 53032].map(|port| {
        let mut data = request;
        data[72..].copy_from_slice(&port.to_be_bytes());
        data
    });
    let receive = || -> io::Result<_> {
        let mut buf = [0; 75];
        let (size, from) = remote.recv_from(&mut buf)?;
        assert_eq!(size, 74);
        Ok((buf[..size].to_vec(), from))
    };
    let mut ports = Vec::new();
    for (round, at) in [0, 1000].into_iter().enumerate() {
        client.time = at;
        for (handle, data) in handles.into_iter().zip(requests) {
            client
                .sockets
                .get_mut::<udp::Socket>(handle)
                .send_slice(&data, peer)
                .unwrap();
        }
        client.step(&mut stack);
        let now = stack.last_tick;
        relay.pump(&mut stack, now, |dest| {
            assert_eq!(dest, peer);
            let socket = UdpSocket::bind("127.0.0.1:0")?;
            socket.connect(remote.local_addr()?)?;
            socket.set_nonblocking(true)?;
            Ok(socket)
        })?;
        let mut sent = [receive()?, receive()?];
        sent.sort_by_key(|(bytes, _)| bytes[73]);
        assert_eq!(sent[0].0, requests[0]);
        assert_eq!(sent[1].0, requests[1]);
        assert_ne!(sent[0].1, sent[1].1);
        ports.push(sent.each_ref().map(|(_, from)| from.port()));

        // Only the first socket gets a reply before both clients retry.
        // The second reply must reach the other client via its new port.
        remote.send_to(&reply, sent[round].1)?;
        let deadline = Instant::now() + Duration::from_secs(2);
        while relay.received <= round as u64 {
            assert!(Instant::now() < deadline);
            relay.pump(&mut stack, now, |_| panic!("unexpected new mapping"))?;
            std::thread::yield_now();
        }
        client.step(&mut stack);
        client.step(&mut stack);
        for (index, handle) in handles.into_iter().enumerate() {
            let socket = client.sockets.get_mut::<udp::Socket>(handle);
            if index == round {
                let (payload, meta) = socket.recv().unwrap();
                assert_eq!(payload, reply);
                assert_eq!(meta.endpoint, peer.into());
            }
            assert!(!socket.can_recv());
        }
    }
    assert_eq!(ports[0][0], ports[1][0]);
    assert_ne!(ports[0][1], ports[1][1]);
    assert_eq!((relay.sent, relay.received, relay.dropped), (4, 2, 0));
    assert_eq!(
        relay.discovery,
        Discovery {
            requests: 4,
            sent: 4,
            replies: 2,
            queued: 2,
            rebound: 1,
            unmatched: 0,
            restored: 0
        }
    );
    Ok(())
}

#[test]
fn discord_discovery_counts_only_matching_replies_and_relays_all_datagrams_intact() {
    use super::super::datagrams::{Datagrams, Discovery};
    use std::net::UdpSocket;
    let mut server = Stack::new(SOURCE);
    let mut client = Client::new();
    let mut relay = Datagrams::default();
    let peer = SocketAddrV4::new(HOST, 50001);
    let sender = client.udp(33004);
    let other = client.udp(33005);
    let (request, reply) = discovery_packets();
    // Same public peer, different clients. A 74-byte unrelated message
    // must not authorize the second flow to claim the first one's reply.
    for (handle, data) in [(sender, request), (other, [0; 74])] {
        client
            .sockets
            .get_mut::<udp::Socket>(handle)
            .send_slice(&data, peer)
            .unwrap();
    }
    let echo = UdpSocket::bind("127.0.0.1:0").unwrap();
    echo.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let now = Instant::now();
    client.step(&mut server);
    relay
        .pump(&mut server, now, |dest| {
            assert_eq!(dest, peer);
            let s = UdpSocket::bind("127.0.0.1:0")?;
            s.connect(echo.local_addr()?)?;
            s.set_nonblocking(true)?;
            Ok(s)
        })
        .unwrap();
    assert_eq!(relay.sent, 2);
    assert_eq!(
        relay.discovery,
        Discovery {
            requests: 1,
            sent: 1,
            ..Discovery::default()
        }
    );
    let receive = || {
        let mut bytes = [0; 75];
        let (n, endpoint) = echo.recv_from(&mut bytes).unwrap();
        assert_eq!(n, 74);
        (bytes[..n].to_vec(), endpoint)
    };
    let mut sent = [receive(), receive()];
    sent.sort_by_key(|(bytes, _)| bytes[1]);
    assert_eq!(sent[0].0, [0; 74]);
    assert_eq!(sent[1].0, request);
    assert_ne!(sent[0].1, sent[1].1);

    let mut wrong_id = reply;
    wrong_id[7] ^= 1;
    let mut wrong_length = reply;
    wrong_length[3] = 69;
    let mut missing_nul = reply;
    missing_nul[8..72].fill(b'1');
    let mut invalid_ip = reply;
    invalid_ip[8] = b'x';
    let mut no_port = reply;
    no_port[72..].fill(0);
    for (endpoint, handle, data, matched) in [
        (sent[0].1, other, reply, 0),
        (sent[1].1, sender, request, 0),
        (sent[1].1, sender, wrong_id, 0),
        (sent[1].1, sender, wrong_length, 0),
        (sent[1].1, sender, missing_nul, 0),
        (sent[1].1, sender, invalid_ip, 0),
        (sent[1].1, sender, no_port, 0),
        (sent[1].1, sender, reply, 1),
        (sent[1].1, sender, reply, 1),
    ] {
        let before = relay.received;
        echo.send_to(&data, endpoint).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while relay.received == before {
            assert!(Instant::now() < deadline);
            relay
                .pump(&mut server, now, |_| panic!("unexpected new mapping"))
                .unwrap();
            std::thread::yield_now();
        }
        assert_eq!(
            (relay.discovery.replies, relay.discovery.queued),
            (matched, matched)
        );
        client.step(&mut server);
        client.step(&mut server);
        let (got, info) = client
            .sockets
            .get_mut::<udp::Socket>(handle)
            .recv()
            .unwrap();
        assert_eq!(info.endpoint, peer.into());
        assert_eq!(got, data);
    }
    // Only the six nonmatching packets on the pending socket count.
    // The other socket and the duplicate after a match have no pending key.
    assert_eq!(relay.discovery.unmatched, 6);
    assert_eq!(relay.dropped, 0);
}

#[test]
fn discord_discovery_distinguishes_open_failure_expiry_and_failed_queue() {
    use super::super::datagrams::{Datagrams, Discovery};
    use std::net::UdpSocket;
    let mut stack = Stack::new(SOURCE);
    let mut relay = Datagrams::default();
    let src = SocketAddrV4::new(SOURCE, 33006);
    let peer = SocketAddrV4::new(HOST, 50001);
    let (request, reply) = discovery_packets();
    let start = Instant::now();
    let send = |stack: &mut Stack| stack.datagrams.push((src, peer, request.to_vec()));
    send(&mut stack);
    relay
        .pump(&mut stack, start, |_| {
            Err(std::io::Error::other("open failed"))
        })
        .unwrap();
    assert_eq!(
        relay.discovery,
        Discovery {
            requests: 1,
            ..Discovery::default()
        }
    );
    // Feed the relay directly so Stack has no pair and rejects every reply.
    let echo = UdpSocket::bind("127.0.0.1:0").unwrap();
    echo.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    for (attempt, delay) in [31, 1].into_iter().enumerate() {
        let now = start + Duration::from_secs(60 * attempt as u64);
        send(&mut stack);
        relay
            .pump(&mut stack, now, |_| {
                let s = UdpSocket::bind("127.0.0.1:0")?;
                s.connect(echo.local_addr()?)?;
                s.set_nonblocking(true)?;
                Ok(s)
            })
            .unwrap();
        let (_, endpoint) = echo.recv_from(&mut [0; 74]).unwrap();
        let before = relay.dropped;
        echo.send_to(&reply, endpoint).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while relay.dropped == before {
            assert!(Instant::now() < deadline);
            relay
                .pump(&mut stack, now + Duration::from_secs(delay), |_| {
                    panic!("unexpected new mapping")
                })
                .unwrap();
            std::thread::yield_now();
        }
        assert_eq!(relay.discovery.replies, attempt as u64);
    }
    assert_eq!(
        relay.discovery,
        Discovery {
            requests: 3,
            sent: 2,
            replies: 1,
            queued: 0,
            rebound: 0,
            unmatched: 0,
            restored: 0
        }
    );
    assert_eq!(relay.dropped, 3);
}

#[test]
fn discord_discovery_reply_arriving_during_rebind_returns_once_to_client() -> io::Result<()> {
    use super::super::datagrams::{Datagrams, Discovery};
    use std::net::UdpSocket;

    let mut stack = Stack::new(SOURCE);
    let mut client = Client::new();
    let mut relay = Datagrams::default();
    let sender = client.udp(33008);
    let peer = SocketAddrV4::new(HOST, 50001);
    let (request, reply) = discovery_packets();
    let remote = UdpSocket::bind("127.0.0.1:0")?;
    remote.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut watch: Option<UdpSocket> = None;
    let mut original = None;

    for (ms, data) in [
        (0, request.as_slice()),
        (1_000, &request),
        (1_100, b"voice"),
    ] {
        client.time = ms;
        client
            .sockets
            .get_mut::<udp::Socket>(sender)
            .send_slice(data, peer)
            .unwrap();
        client.step(&mut stack);
        let now = stack.last_tick;
        relay.pump(&mut stack, now, |destination| {
            assert_eq!(destination, peer);
            let next = UdpSocket::bind("127.0.0.1:0")?;
            next.connect(remote.local_addr()?)?;
            next.set_nonblocking(true)?;
            if ms == 0 {
                watch = Some(next.try_clone()?);
            } else {
                assert_eq!(ms, 1_000);
                // Deliver the initial response during the second bind,
                // after the relay has checked the old socket for input.
                let old = watch.take().unwrap();
                remote.send_to(&reply, old.local_addr()?)?;
                let deadline = Instant::now() + Duration::from_secs(2);
                let mut buf = [0; 74];
                while let Err(e) = old.peek(&mut buf) {
                    if e.kind() != io::ErrorKind::WouldBlock || Instant::now() >= deadline {
                        return Err(e);
                    }
                    std::thread::yield_now();
                }
                assert_eq!(buf, reply);
            }
            Ok(next)
        })?;
        let mut buf = [0; 75];
        let (n, endpoint) = remote.recv_from(&mut buf)?;
        assert_eq!(&buf[..n], data);
        assert_eq!(
            endpoint,
            *original.get_or_insert(endpoint),
            "lost original discovery mapping"
        );
        // One tick emits the IP frame. The next feeds it to the client.
        client.step(&mut stack);
        client.step(&mut stack);
        let socket = client.sockets.get_mut::<udp::Socket>(sender);
        if ms == 1_000 {
            let (got, metadata) = socket.recv().unwrap();
            assert_eq!(got, reply);
            assert_eq!(metadata.endpoint, peer.into());
        }
        assert!(!socket.can_recv());
    }
    assert_eq!(
        relay.discovery,
        Discovery {
            requests: 2,
            sent: 2,
            replies: 1,
            queued: 1,
            rebound: 0,
            unmatched: 0,
            restored: 0
        }
    );
    assert_eq!((relay.sent, relay.received, relay.dropped), (3, 1, 0));
    assert_eq!(relay.retry_skips.queue_check, 1);
    Ok(())
}

#[test]
fn discord_discovery_late_reply_after_rebind_restores_the_answering_port() -> io::Result<()> {
    check_late_discovery(10, false, 0)
}

#[test]
fn discord_discovery_expired_or_mismatched_old_reply_cannot_reclaim_the_port() -> io::Result<()> {
    check_late_discovery(2000, false, 1)?;
    check_late_discovery(10, true, 1)
}

fn check_late_discovery(delay: u64, wrong_id: bool, winner: usize) -> io::Result<()> {
    use super::super::datagrams::Datagrams;
    use std::net::UdpSocket;

    let mut stack = Stack::new(SOURCE);
    let mut client = Client::new();
    let mut relay = Datagrams::default();
    let sender = client.udp(33008);
    let peer = SocketAddrV4::new(HOST, 50001);
    let (mut request, reply) = discovery_packets();
    request[72..].copy_from_slice(&53031u16.to_be_bytes());
    let remote = UdpSocket::bind("127.0.0.1:0")?;
    remote.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut endpoints = Vec::new();
    let mut buf = [0; 75];
    for at in [0, 1000] {
        client.time = at;
        client
            .sockets
            .get_mut::<udp::Socket>(sender)
            .send_slice(&request, peer)
            .unwrap();
        client.step(&mut stack);
        let now = stack.last_tick;
        relay.pump(&mut stack, now, |destination| {
            assert_eq!(destination, peer);
            let socket = UdpSocket::bind("127.0.0.1:0")?;
            socket.connect(remote.local_addr()?)?;
            socket.set_nonblocking(true)?;
            Ok(socket)
        })?;
        let (size, from) = remote.recv_from(&mut buf)?;
        assert_eq!(&buf[..size], request);
        endpoints.push(from);
    }
    assert_ne!(endpoints[0], endpoints[1]);
    assert_eq!(relay.discovery.rebound, 1);

    // A reply after the retry has already reached the remote host.
    let mut late = reply;
    late[7] ^= u8::from(wrong_id);
    remote.send_to(&late, endpoints[0])?;
    let now = stack.last_tick + Duration::from_millis(delay);
    if winner == 1 {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            relay.pump(&mut stack, now, |_| panic!("unexpected new mapping"))?;
            assert_eq!(relay.received, 0);
            if !wrong_id || relay.discovery.unmatched != 0 {
                break;
            }
            assert!(Instant::now() < deadline, "wrong ID was not observed");
            std::thread::yield_now();
        }
        remote.send_to(&reply, endpoints[1])?;
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    while relay.received == 0 {
        assert!(Instant::now() < deadline, "lost late Discovery reply");
        relay.pump(&mut stack, now, |_| panic!("unexpected new mapping"))?;
        std::thread::yield_now();
    }
    client.time = 1000 + delay;
    client.step(&mut stack);
    client.step(&mut stack);
    let socket = client.sockets.get_mut::<udp::Socket>(sender);
    let (payload, metadata) = socket.recv().unwrap();
    assert_eq!(payload, reply);
    assert_eq!(metadata.endpoint, peer.into());
    assert!(!socket.can_recv());
    assert_eq!((relay.discovery.replies, relay.discovery.queued), (1, 1));

    assert_eq!(relay.discovery.restored, u64::from(winner == 0));
    // Keep using the socket whose mapping was delivered.
    socket.send_slice(b"media", peer).unwrap();
    client.step(&mut stack);
    let now = stack.last_tick;
    relay.pump(&mut stack, now, |_| panic!("unexpected new mapping"))?;
    let (size, from) = remote.recv_from(&mut buf)?;
    assert_eq!(&buf[..size], b"media");
    assert_eq!(from, endpoints[winner]);
    assert_eq!((relay.sent, relay.received, relay.dropped), (3, 1, 0));
    Ok(())
}

#[test]
fn oversized_udp_reply_keeps_the_discovery_port_without_forwarding_a_prefix() -> io::Result<()> {
    use super::super::datagrams::{Datagrams, Discovery};
    use std::net::UdpSocket;

    let mut stack = Stack::new(SOURCE);
    let mut client = Client::new();
    let mut relay = Datagrams::default();
    let sender = client.udp(33009);
    let peer = SocketAddrV4::new(HOST, 50001);
    let (request, reply) = discovery_packets();
    let remote = UdpSocket::bind("127.0.0.1:0")?;
    remote.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut original = None;
    let mut opens = 0;

    // The first datagram exceeds even the relay's one-byte oversize probe.
    // Wait until it has been consumed before the client retries discovery.
    for (ms, response) in [(0, &[0xAA; UDP_PAYLOAD + 27][..]), (1_050, &reply[..])] {
        client.time = ms;
        client
            .sockets
            .get_mut::<udp::Socket>(sender)
            .send_slice(&request, peer)
            .unwrap();
        client.step(&mut stack);
        let now = stack.last_tick;
        relay.pump(&mut stack, now, |destination| {
            assert_eq!(destination, peer);
            opens += 1;
            let socket = UdpSocket::bind("127.0.0.1:0")?;
            socket.connect(remote.local_addr()?)?;
            socket.set_nonblocking(true)?;
            Ok(socket)
        })?;
        let mut buf = [0; 75];
        let (n, endpoint) = remote.recv_from(&mut buf)?;
        assert_eq!(&buf[..n], &request);
        assert_eq!(endpoint, *original.get_or_insert(endpoint));
        let before = relay.received + relay.dropped;
        remote.send_to(response, endpoint)?;
        let deadline = Instant::now() + Duration::from_secs(2);
        while relay.received + relay.dropped == before {
            assert!(Instant::now() < deadline);
            relay.pump(&mut stack, now, |_| panic!("unexpected new mapping"))?;
            std::thread::yield_now();
        }
        client.step(&mut stack);
        client.step(&mut stack);
        let socket = client.sockets.get_mut::<udp::Socket>(sender);
        if ms != 0 {
            let (data, info) = socket.recv().unwrap();
            assert_eq!(data, reply);
            assert_eq!(info.endpoint, peer.into());
        }
        assert!(!socket.can_recv());
    }
    assert_eq!(opens, 1);
    assert_eq!((relay.sent, relay.received, relay.dropped), (2, 1, 1));
    assert_eq!(
        relay.discovery,
        Discovery {
            requests: 2,
            sent: 2,
            replies: 1,
            queued: 1,
            rebound: 0,
            unmatched: 0,
            restored: 0
        }
    );
    Ok(())
}

fn discovery_batch(retries: usize, tail: &[u8], delay_ms: u64, rebind: bool) -> io::Result<()> {
    use super::super::datagrams::Datagrams;
    use std::net::UdpSocket;
    let mut stack = Stack::new(SOURCE);
    let mut relay = Datagrams::default();
    let src = SocketAddrV4::new(SOURCE, 33008);
    let peer = SocketAddrV4::new(HOST, 50001);
    let (request, _) = discovery_packets();
    let sink = UdpSocket::bind("127.0.0.1:0")?;
    sink.set_read_timeout(Some(Duration::from_secs(2)))?;
    let open = |destination| {
        assert_eq!(destination, peer);
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        socket.connect(sink.local_addr()?)?;
        socket.set_nonblocking(true)?;
        Ok(socket)
    };
    let receive = |expected: &[u8]| -> io::Result<_> {
        let mut buf = [0; 80];
        let (n, addr) = sink.recv_from(&mut buf)?;
        assert_eq!(&buf[..n], expected);
        Ok(addr)
    };
    let start = Instant::now();
    stack.datagrams.push((src, peer, request.to_vec()));
    relay.pump(&mut stack, start, open)?;
    let original = receive(&request)?;

    let retry = start + Duration::from_millis(delay_ms);
    for _ in 0..retries {
        stack.datagrams.push((src, peer, request.to_vec()));
    }
    stack.datagrams.push((src, peer, tail.to_vec()));
    relay.pump(&mut stack, retry, open)?;
    assert_eq!(relay.sent, 1 + (retries + 1).min(8) as u64);
    relay.pump(&mut stack, retry, open)?;
    assert_eq!(relay.dropped, u64::from(retries == 16));
    assert_eq!(relay.sent, 1 + (retries + 1).min(16) as u64);
    let current = receive(&request)?;
    assert_eq!(current != original, rebind && delay_ms >= 750);
    for _ in 1..retries {
        assert_eq!(receive(&request)?, current);
    }
    if retries < 16 {
        assert_eq!(receive(tail)?, current);
    }
    // A pure early batch may rebind on the next retry. A discarded,
    // different tail permanently ends eligibility.
    stack.datagrams.push((src, peer, request.to_vec()));
    relay.pump(&mut stack, retry + Duration::from_millis(750), open)?;
    let last = receive(&request)?;
    assert_eq!(last != original, rebind);
    if current != original {
        assert_eq!(last, current);
    }
    assert_eq!(relay.discovery.rebound, u64::from(rebind));
    assert_eq!(relay.retry_skips.mixed, u64::from(!rebind));
    Ok(())
}

#[test]
fn discord_discovery_mixed_batch_preserves_port() -> io::Result<()> {
    let (mut different, _) = discovery_packets();
    different[7] ^= 1;
    discovery_batch(1, b"client data", 750, false)?;
    discovery_batch(1, &different, 750, false)?;
    different[7] ^= 1;
    different[8] = 1;
    discovery_batch(1, &different, 750, false)
}

#[test]
fn discord_discovery_overflow_preserves_port_for_mixed_traffic_only() -> io::Result<()> {
    let (request, _) = discovery_packets();
    discovery_batch(16, &request, 750, true)?;
    discovery_batch(16, &request, 749, true)?;
    discovery_batch(16, b"client data", 750, false)?;
    discovery_batch(16, b"client data", 749, false)
}

#[test]
fn silent_discovery_pairs_rebind_independently_at_client_cadence() -> io::Result<()> {
    use super::super::datagrams::Datagrams;
    use std::net::UdpSocket;

    // Nine attempts from the physical trial. Recreate only the cadence
    // and socket count. All identities and payloads here are synthetic.
    let sink = UdpSocket::bind("127.0.0.1:0")?;
    sink.set_read_timeout(Some(Duration::from_secs(2)))?;
    let peer = SocketAddrV4::new(HOST, 50001);
    let start = Instant::now();
    for change_key in [false, true] {
        let mut stack = Stack::new(SOURCE);
        let mut relay = Datagrams::default();
        for (pair, offset) in [0, 9, 19, 34, 50, 67, 83, 100, 116].into_iter().enumerate() {
            let mut last = [None; 2];
            for delay in [0, 1, 3] {
                let mut expected = Vec::new();
                for slot in 0..2 {
                    let port = 33000 + 2 * pair as u16 + slot;
                    let (mut data, _) = discovery_packets();
                    let field = port + u16::from(change_key && delay > 0) * 100;
                    data[72..].copy_from_slice(&field.to_be_bytes());
                    stack
                        .datagrams
                        .push((SocketAddrV4::new(SOURCE, port), peer, data.to_vec()));
                    expected.push(data);
                }
                let at = start + Duration::from_secs(offset + delay);
                relay.pump(&mut stack, at, |dst| {
                    assert_eq!(dst, peer);
                    let socket = UdpSocket::bind("127.0.0.1:0")?;
                    socket.connect(sink.local_addr()?)?;
                    socket.set_nonblocking(true)?;
                    Ok(socket)
                })?;
                let mut seen = [false; 2];
                for _ in 0..2 {
                    let mut data = [0; 75];
                    let (n, from) = sink.recv_from(&mut data)?;
                    let slot = expected
                        .iter()
                        .position(|v| v[..] == data[..n])
                        .expect("modified datagram");
                    assert!(!seen[slot], "duplicate send");
                    seen[slot] = true;
                    if let Some(old) = last[slot].replace(from) {
                        assert_eq!(old != from, delay == 1 && !change_key);
                    }
                }
            }
        }
        assert_eq!((relay.sent, relay.received, relay.dropped), (54, 0, 0));
        assert_eq!(relay.discovery.rebound, if change_key { 0 } else { 18 });
        assert_eq!(
            relay.retry_skips,
            super::super::datagrams::RetrySkips {
                changed_port: if change_key { 18 } else { 0 },
                ..Default::default()
            }
        );
    }
    Ok(())
}

#[test]
fn only_client_retransmission_of_unanswered_discovery_gets_one_new_mapping() {
    use super::super::datagrams::Datagrams;
    use std::net::UdpSocket;
    let src = SocketAddrV4::new(SOURCE, 33007);
    let peer = SocketAddrV4::new(HOST, 50001);
    let (request, reply) = discovery_packets();
    let echo = UdpSocket::bind("127.0.0.1:0").unwrap();
    echo.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut different = request;
    different[7] ^= 1;
    let mut nonempty = request;
    nonempty[8] = 1;
    let mut with_port = request;
    with_port[72..].copy_from_slice(&53031u16.to_be_bytes());
    let mut other_port = with_port;
    other_port[73] ^= 1;
    let mut zero_id = with_port;
    zero_id[4..8].fill(0);
    for (first, retry, respond, fail, expect_open) in [
        (with_port, with_port, false, false, true),
        (with_port, with_port, false, true, true),
        (with_port, with_port, true, false, false),
        (with_port, other_port, false, false, false),
        (request, with_port, false, false, false),
        (with_port, request, false, false, false),
        (zero_id, zero_id, false, false, false),
        (request, request, false, false, true),
        (request, request, false, true, true),
        (request, request, true, false, false),
        (request, different, false, false, false),
        (nonempty, request, false, false, false),
        (request, nonempty, false, false, false),
        ([0; 74], request, false, false, false),
    ] {
        let mut stack = Stack::new(SOURCE);
        let mut relay = Datagrams::default();
        let start = Instant::now();
        let mut opens = 0;
        let mut observed = Vec::new();
        for (elapsed, data) in [(0, first), (50, first), (1050, retry), (3050, retry)] {
            stack.datagrams.push((src, peer, data.to_vec()));
            relay
                .pump(
                    &mut stack,
                    start + Duration::from_millis(elapsed),
                    |destination| {
                        assert_eq!(destination, peer);
                        opens += 1;
                        if opens > 1 && fail {
                            return Err(std::io::Error::other("no fresh socket"));
                        }
                        let socket = UdpSocket::bind("127.0.0.1:0")?;
                        socket.connect(echo.local_addr()?)?;
                        socket.set_nonblocking(true)?;
                        Ok(socket)
                    },
                )
                .unwrap();
            let mut buf = [0; 80];
            let (n, addr) = echo.recv_from(&mut buf).unwrap();
            assert_eq!(buf[..n], data);
            observed.push(addr);
            if respond && elapsed == 0 {
                echo.send_to(&reply, addr).unwrap();
                let deadline = Instant::now() + Duration::from_secs(2);
                while relay.discovery.replies == 0 {
                    assert!(Instant::now() < deadline);
                    relay
                        .pump(&mut stack, start, |_| panic!("unexpected new mapping"))
                        .unwrap();
                    std::thread::yield_now();
                }
            }
        }
        assert_eq!(opens, 1 + usize::from(expect_open));
        assert_eq!(observed[0], observed[1]);
        assert_eq!(observed[1] != observed[2], expect_open && !fail);
        assert_eq!(observed[2], observed[3]);
        assert_eq!(relay.discovery.rebound, u64::from(expect_open && !fail));
        let skips = relay.retry_skips;
        assert_eq!(skips.open_failed, u64::from(fail));
        assert_eq!(
            skips.early,
            u64::from(!respond && (first == request || first == with_port))
        );
        assert_eq!(skips.changed_id, u64::from(retry == different));
        assert_eq!(skips.changed_port, u64::from(first[72..] != retry[72..]));
        assert_eq!(
            skips.invalid,
            u64::from(first == zero_id || first == nonempty || retry == nonempty)
        );
        assert_eq!(relay.sent, 4);
    }
}

#[tokio::test]
async fn large_download_drains_before_fin_even_when_client_stops_reading() {
    let (mut client, mut server, handle, mut stream) = handshake();
    // Exceed the client window, server transmit ring and in-memory pipe together.
    let data: Vec<u8> = (0..471_047).map(|i| (i % 251) as u8).collect();
    let mut sent = 0;
    let mut received = vec![];
    let mut cx = Context::from_waker(Waker::noop());
    let mut chunk = [0; 4079];
    for step in 0..2000 {
        if sent < data.len() {
            if let Poll::Ready(result) = Pin::new(&mut stream).poll_write(&mut cx, &data[sent..]) {
                let n = result.unwrap();
                assert_ne!(n, 0);
                sent += n;
                if sent == data.len() {
                    stream.shutdown().await.unwrap();
                }
            }
        }
        client.step(&mut server);
        if step == 100 {
            assert!(
                sent < data.len(),
                "a full client window must stall the writer"
            );
        }
        if step >= 100 {
            let sock = client.sockets.get_mut::<tcp::Socket>(handle);
            if sock.can_recv() {
                let n = sock.recv_slice(&mut chunk).unwrap();
                received.extend_from_slice(&chunk[..n]);
            }
            if !sock.may_recv() {
                assert_eq!(received.len(), data.len());
                assert!(received == data);
                return;
            }
        }
        tokio::task::yield_now().await;
    }
    panic!(
        "download stalled before FIN: sent {sent}, received {}",
        received.len()
    );
}

#[tokio::test]
async fn duplex_udp_continues_while_a_large_tcp_response_is_backpressured() {
    // Drive one virtual minute at 20 ms intervals without a real clock,
    // network, microphone or account. Hold the TCP window shut for half
    // of it, then verify the complete response while UDP is still active.
    let (mut client, mut server, tcp_handle, mut stream) = handshake();
    let udp_handle = client.udp(31200);
    let source = SocketAddrV4::new(SOURCE, 31200);
    let peer = SocketAddrV4::new(HOST, 50001);
    let (request, reply) = discovery_packets();
    let body: Vec<_> = (0..471_047).map(|i| (i % 251) as u8).collect();
    let mut received = Vec::new();
    let mut sent = 0;
    let mut closed = false;
    let mut cx = Context::from_waker(Waker::noop());
    for round in 0..=3000u32 {
        let mut outgoing = [0x31; 96];
        outgoing[..4].copy_from_slice(&round.to_be_bytes());
        let voice: &[u8] = if round == 0 { &request } else { &outgoing };
        client
            .sockets
            .get_mut::<udp::Socket>(udp_handle)
            .send_slice(voice, peer)
            .unwrap();
        if sent < body.len() {
            if let Poll::Ready(result) = Pin::new(&mut stream).poll_write(&mut cx, &body[sent..]) {
                let n = result.unwrap();
                assert_ne!(n, 0);
                sent += n;
                if sent == body.len() {
                    stream.shutdown().await.unwrap();
                }
            }
        }
        client.step(&mut server);
        let batch = server.take_udp();
        assert_eq!(batch.len(), 1);
        assert_eq!(
            (batch[0].0, batch[0].1, batch[0].2.as_slice()),
            (source, peer, voice)
        );
        let mut incoming = [0x72; 1200];
        incoming[..4].copy_from_slice(&round.to_be_bytes());
        let frame: &[u8] = if round == 0 { &reply } else { &incoming };
        assert!(server.reply_udp(source, peer, frame));
        for _ in 1..10 {
            client.step(&mut server);
        }
        let udp = client.sockets.get_mut::<udp::Socket>(udp_handle);
        let (packet, meta) = udp.recv().unwrap();
        assert_eq!(meta.endpoint, peer.into());
        assert_eq!(packet, frame);
        assert!(!udp.can_recv());
        if round == 1500 {
            assert!(sent > 0 && sent < body.len());
        }
        if round >= 1500 && !closed {
            let tcp = client.sockets.get_mut::<tcp::Socket>(tcp_handle);
            if tcp.can_recv() {
                let mut chunk = [0; 4079];
                let n = tcp.recv_slice(&mut chunk).unwrap();
                received.extend_from_slice(&chunk[..n]);
            }
            closed = !tcp.may_recv();
        }
        tokio::task::yield_now().await;
    }
    assert!(closed, "sent {sent}, received {}", received.len());
    assert_eq!(sent, body.len());
    assert!(received == body);
}

#[tokio::test]
async fn lost_last_segment_is_retransmitted_after_client_fin() {
    const RESPONSE_LEN: usize = 471_047;
    let (mut client, mut server, handle, relay) = handshake_relay();
    let (worker, mut peer) = copy_worker(relay, 8192);
    let sock = client.sockets.get_mut::<tcp::Socket>(handle);
    assert_eq!(sock.send_slice(b"request").unwrap(), 7);
    sock.close();

    let writer = tokio::spawn(async move {
        let mut request = vec![];
        peer.read_to_end(&mut request).await.unwrap();
        assert_eq!(request, b"request");
        // Mark only the last byte so the loss is independent of segmentation.
        let mut data: Vec<u8> = (0..RESPONSE_LEN - 1).map(|i| (i % 251) as u8).collect();
        data.push(0xff);
        peer.write_all(&data).await.unwrap();
        peer.shutdown().await.unwrap();
        data
    });

    let mut tails = 0;
    let mut received = vec![];
    let mut chunk = [0; 4079];
    for step in 0..5000 {
        client.step(&mut server);
        // Drop one adapter write. Deliver any separate FIN normally.
        client.link.inbound.retain(|packet| {
            let ip = Ipv4Packet::new_checked(packet.as_slice()).unwrap();
            let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
            if tcp.payload().last() == Some(&0xff) {
                tails += 1;
                return tails != 1;
            }
            true
        });
        tokio::task::yield_now().await;

        let sock = client.sockets.get_mut::<tcp::Socket>(handle);
        if step < 100 {
            continue;
        }
        if step == 100 {
            assert!(sock.recv_queue() >= TCP_BUFFER - MTU);
            assert!(
                !writer.is_finished(),
                "full receive window must stall writer"
            );
        }
        if sock.can_recv() {
            let n = sock.recv_slice(&mut chunk).unwrap();
            received.extend_from_slice(&chunk[..n]);
        }
        if !sock.may_recv() {
            assert_eq!(sock.state(), tcp::State::TimeWait);
            assert!(tails >= 2, "missing retransmission of the last data byte");
            assert_eq!(received.len(), RESPONSE_LEN);
            assert!(received == writer.await.unwrap());
            assert!(server.tcp.is_empty());
            tokio::time::timeout(Duration::from_secs(1), worker)
                .await
                .expect("relay did not exit after both FINs")
                .unwrap()
                .unwrap();
            return;
        }
    }
    panic!(
        "missing FIN: {} bytes, {tails} copies of last byte",
        received.len()
    );
}

#[cfg(feature = "media-engine")]
#[test]
fn voice_start_expired_single_cannot_take_a_port_from_a_fresh_pair() -> io::Result<()> {
    use crate::{datagrams::Datagrams, media_engine::voice_start::Gate};
    use std::net::UdpSocket;
    let sink = UdpSocket::bind("127.0.0.1:0")?;
    sink.set_read_timeout(Some(Duration::from_secs(2)))?;
    let peer = SocketAddrV4::new(HOST, 50001);
    let start = Instant::now();
    let mut stack = Stack::new(SOURCE);
    let mut relay = Datagrams::default();
    let ports = [47001, 47002];
    relay.voice_start = Some(Gate::fixture(ports));
    let (request, _) = discovery_packets();
    let open = |dest| {
        assert_eq!(dest, peer);
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        socket.connect(sink.local_addr()?)?;
        socket.set_nonblocking(true)?;
        Ok(socket)
    };
    for (ms, arrivals) in [(0, &[47000][..]), (125, &ports[..])] {
        for &port in arrivals {
            stack
                .datagrams
                .push((SocketAddrV4::new(SOURCE, port), peer, request.to_vec()));
        }
        relay.pump(&mut stack, start + Duration::from_millis(ms), open)?;
    }
    let stats = relay.voice_start.as_ref().unwrap().counts;
    assert_eq!((stats.checked, stats.admitted, stats.expired), (1, 2, 1));
    assert_eq!(stats.expired_single, 1);
    assert_eq!(
        stats.decisions[0],
        crate::media_engine::voice_start::Decision::Prepared
    );
    assert_eq!((relay.sent, relay.dropped, relay.discovery.sent), (3, 0, 3));
    let mut before = std::collections::HashMap::new();
    let mut arrived = Vec::new();
    for _ in 0..15 {
        let mut buf = [0xff; 128];
        let (n, from) = sink.recv_from(&mut buf)?;
        let prepared = before.entry(from).or_insert(0);
        if buf[..n] == request {
            arrived.push(*prepared);
        } else {
            assert_eq!(&buf[..n], &[0; 64]);
            *prepared += 1;
        }
    }
    arrived.sort_unstable();
    assert_eq!(before.len(), 3);
    assert_eq!(arrived, [0, 6, 6]);
    use crate::datagrams::VoiceObservation::*;
    let approved = start + Duration::from_millis(125);
    assert_eq!(relay.voice_observation(approved), Some(Waiting));
    assert_eq!(
        relay.voice_observation(approved + Duration::from_secs(30)),
        Some(Expired)
    );
    assert_eq!(
        relay.voice_observation(approved + Duration::from_secs(40)),
        None
    );
    Ok(())
}

#[cfg(feature = "media-engine")]
#[test]
fn voice_start_duplicate_single_cannot_take_a_port_from_a_fresh_pair() -> io::Result<()> {
    use crate::{datagrams::Datagrams, media_engine::voice_start::Gate};
    use std::net::UdpSocket;
    let sink = UdpSocket::bind("127.0.0.1:0")?;
    sink.set_read_timeout(Some(Duration::from_secs(2)))?;
    let peer = SocketAddrV4::new(HOST, 50001);
    let mut stack = Stack::new(SOURCE);
    let mut relay = Datagrams::default();
    relay.voice_start = Some(Gate::fixture([47000, 47001]));
    let request = |port: u16| {
        let (mut data, _) = discovery_packets();
        data[72..].copy_from_slice(&port.to_be_bytes());
        data
    };
    // The second packet disqualifies the singleton before either fresh
    // socket arrives. Its requests still belong on the ordinary relay.
    for port in [46999, 46999, 47000, 47001] {
        stack.datagrams.push((
            SocketAddrV4::new(SOURCE, port),
            peer,
            request(port).to_vec(),
        ));
    }
    relay.pump(&mut stack, Instant::now(), |dest| {
        assert_eq!(dest, peer);
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        socket.connect(sink.local_addr()?)?;
        socket.set_nonblocking(true)?;
        Ok(socket)
    })?;
    let stats = relay.voice_start.as_ref().unwrap().counts;
    assert_eq!((relay.sent, relay.dropped, relay.discovery.sent), (4, 0, 4));
    let mut before = std::collections::HashMap::new();
    let mut arrived = Vec::new();
    for _ in 0..4 + stats.sent {
        let mut buf = [0; 128];
        let (n, from) = sink.recv_from(&mut buf)?;
        let prepared = before.entry(from).or_insert(0);
        if buf[..n] == [0; 64] {
            *prepared += 1;
        } else {
            let port = u16::from_be_bytes([buf[72], buf[73]]);
            assert_eq!(buf[..n], request(port));
            arrived.push((port, *prepared));
        }
    }
    arrived.sort_unstable();
    assert_eq!(before.len(), 3);
    assert_eq!(arrived, [(46999, 0), (46999, 0), (47000, 6), (47001, 6)]);
    assert_eq!((stats.checked, stats.admitted, stats.expired), (1, 2, 0));
    Ok(())
}

#[cfg(feature = "media-engine")]
#[test]
fn voice_observation_rejects_an_owned_pair_with_a_changed_queue() -> io::Result<()> {
    use crate::datagrams::Datagrams;
    use crate::media_engine::voice_start::{Decision, Gate};
    use std::net::UdpSocket;
    let sink = UdpSocket::bind("127.0.0.1:0")?;
    let mut relay = Datagrams::default();
    relay.voice_start = Some(Gate::fixture([47000, 47001]));
    let mut stack = Stack::new(SOURCE);
    let now = Instant::now();
    let peer = SocketAddrV4::new(HOST, 50001);
    let (request, _) = discovery_packets();
    for port in [47000, 47001, 47001] {
        stack
            .datagrams
            .push((SocketAddrV4::new(SOURCE, port), peer, request.to_vec()));
    }
    relay.pump(&mut stack, now, |_| {
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        socket.connect(sink.local_addr()?)?;
        socket.set_nonblocking(true)?;
        Ok(socket)
    })?;
    assert_eq!(
        relay.voice_start.as_ref().unwrap().counts.decisions[0],
        Decision::QueueChanged
    );
    assert_eq!(relay.discovery.sent, 3);
    assert_eq!(relay.voice_observation(now), None);
    Ok(())
}

#[cfg(feature = "media-engine")]
#[test]
fn voice_observation_matches_only_the_latest_approved_pair_and_original_key() -> io::Result<()> {
    use crate::datagrams::activity::Activity;
    use crate::datagrams::{Datagrams, VoiceObservation::*};
    use crate::media_engine::voice_start::Gate;
    use std::net::UdpSocket;
    let sink = UdpSocket::bind("127.0.0.1:0")?;
    sink.set_read_timeout(Some(Duration::from_secs(2)))?;
    let peer = SocketAddrV4::new(HOST, 50001);
    let mut stack = Stack::new(SOURCE);
    let mut client = Client::new();
    let mut relay = Datagrams::default();
    let (request, reply) = discovery_packets();
    let start = Instant::now();
    relay.voice_start = Some(Gate::fixture([47000, 47001]));
    let mut endpoints = Vec::new();
    for (i, ports) in [[47000, 47001], [47002, 47003]].into_iter().enumerate() {
        relay.voice_start.as_mut().unwrap().prove(ports);
        for port in ports {
            let handle = client.udp(port);
            client
                .sockets
                .get_mut::<udp::Socket>(handle)
                .send_slice(&request, peer)
                .unwrap();
        }
        client.step(&mut stack);
        relay.pump(&mut stack, start + Duration::from_secs(i as u64), |_| {
            let socket = UdpSocket::bind("127.0.0.1:0")?;
            socket.connect(sink.local_addr()?)?;
            socket.set_nonblocking(true)?;
            Ok(socket)
        })?;
        for _ in 0..14 {
            let mut data = [0; 128];
            let (n, from) = sink.recv_from(&mut data)?;
            if data[..n] == request {
                endpoints.push(from);
            }
        }
        assert_eq!(endpoints.len(), 2 * (i + 1));
    }

    let now = start + Duration::from_secs(2);
    let receive =
        |relay: &mut Datagrams, stack: &mut Stack, index: usize, data: &[u8]| -> io::Result<()> {
            let before = relay.received;
            sink.send_to(data, endpoints[index])?;
            let deadline = Instant::now() + Duration::from_secs(2);
            while relay.received == before {
                assert!(Instant::now() < deadline);
                relay.pump(stack, now, |_| panic!("new socket"))?;
            }
            Ok(())
        };
    // The old reply is genuinely delivered. Its SSRC matches both new
    // requests but must never upgrade the current pair.
    receive(&mut relay, &mut stack, 0, &reply)?;
    assert_eq!(relay.discovery.queued, 1);
    receive(&mut relay, &mut stack, 2, b"ordinary UDP")?;
    let mut wrong = reply;
    wrong[7] ^= 1;
    receive(&mut relay, &mut stack, 3, &wrong)?;
    assert_eq!(relay.voice_observation(now), Some(Waiting));
    assert_eq!(relay.voice_activity(now), Activity::Idle);

    // Even the same SSRC on the same socket can denote another request.
    // Find the affected mapping by its observed endpoint, not arrival order.
    let mut changed = request;
    changed[73] ^= 1;
    stack
        .datagrams
        .push((SocketAddrV4::new(SOURCE, 47002), peer, changed.to_vec()));
    relay.pump(&mut stack, now, |_| panic!("new socket"))?;
    let (_, from) = sink.recv_from(&mut [0; 128])?;
    let changed = endpoints.iter().position(|&addr| addr == from).unwrap();
    assert!(matches!(changed, 2 | 3));
    receive(&mut relay, &mut stack, changed, &reply)?;
    assert_eq!(relay.discovery.queued, 2);
    assert_eq!(relay.voice_observation(now), Some(Unknown));
    receive(&mut relay, &mut stack, changed, b"unconfirmed data")?;
    assert_eq!(relay.voice_activity(now), Activity::Idle);
    receive(&mut relay, &mut stack, changed ^ 1, &reply)?;
    assert_eq!(relay.discovery.queued, 3);
    assert_eq!(relay.voice_observation(now), Some(Exchanged));
    assert_eq!(relay.voice_activity(now), Activity::Quiet);
    assert_eq!(relay.voice_observation(now + Duration::from_secs(39)), None);
    Ok(())
}

#[cfg(feature = "media-engine")]
#[test]
fn voice_activity_requires_same_live_socket_and_ages_each_direction() -> io::Result<()> {
    use crate::datagrams::{activity::Activity::*, Datagrams};
    use crate::media_engine::voice_start::Gate;
    use std::net::UdpSocket;

    let mut relay = Datagrams::default();
    let mut stack = Stack::new(SOURCE);
    let mut client = Client::new();
    let ports = [47000, 47001];
    relay.voice_start = Some(Gate::fixture(ports));
    let start = Instant::now();
    let peer = SocketAddrV4::new(HOST, 50001);
    let sink = UdpSocket::bind("127.0.0.1:0")?;
    sink.set_read_timeout(Some(Duration::from_secs(2)))?;
    let (request, reply) = discovery_packets();
    for port in ports {
        let handle = client.udp(port);
        client
            .sockets
            .get_mut::<udp::Socket>(handle)
            .send_slice(&request, peer)
            .unwrap();
    }
    client.step(&mut stack);
    relay.pump(&mut stack, start, |_| {
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        socket.connect(sink.local_addr()?)?;
        socket.set_nonblocking(true)?;
        Ok(socket)
    })?;
    let mut buf = [0; 128];
    let mut endpoints = Vec::new();
    for _ in 0..14 {
        let (n, from) = sink.recv_from(&mut buf)?;
        if buf[..n] == request {
            endpoints.push(from);
        }
    }
    assert_eq!(endpoints.len(), 2);
    let at = |s| start + Duration::from_secs(s);
    let no_open = |_| panic!("unexpected socket");
    let inbound =
        |relay: &mut Datagrams, stack: &mut Stack, from, bytes: &[u8], s| -> io::Result<()> {
            sink.send_to(bytes, from)?;
            let before = relay.received + relay.dropped;
            let deadline = Instant::now() + Duration::from_secs(2);
            while relay.received + relay.dropped == before {
                assert!(Instant::now() < deadline);
                relay.pump(stack, at(s), no_open)?;
            }
            Ok(())
        };
    for &endpoint in &endpoints {
        inbound(&mut relay, &mut stack, endpoint, &reply, 1)?;
        inbound(&mut relay, &mut stack, endpoint, &reply, 2)?;
    }
    assert_eq!(relay.discovery.queued, 2);
    assert_eq!(relay.voice_activity(at(2)), Quiet);
    // Let the discovery result age out, including a minute of silence.
    let source = SocketAddrV4::new(SOURCE, ports[0]);
    stack.datagrams.push((source, peer, vec![1; 96]));
    relay.pump(&mut stack, at(62), no_open)?;
    let (n, first) = sink.recv_from(&mut buf)?;
    assert_eq!(n, 96);
    let other = *endpoints.iter().find(|&&addr| addr != first).unwrap();
    assert_eq!(relay.voice_observation(at(62)), None);
    assert_eq!(relay.voice_activity(at(62)), Sent);
    inbound(&mut relay, &mut stack, other, &[2; 96], 63)?;
    assert_eq!(relay.voice_activity(at(63)), Split);
    inbound(&mut relay, &mut stack, first, &[3; 96], 64)?;
    assert_eq!(relay.voice_activity(at(71)), Duplex);
    assert_eq!(relay.voice_activity(at(72)), Queued);
    assert_eq!(relay.voice_activity(at(74)), Quiet);

    // A native read without admission into the reply queue is not delivery.
    stack.pairs.remove(&(source, peer)).unwrap();
    inbound(&mut relay, &mut stack, first, &[4; 96], 75)?;
    assert_eq!(relay.dropped, 1);
    assert_eq!(relay.voice_activity(at(75)), Quiet);
    assert_eq!(relay.voice_activity(at(364)), Idle);
    Ok(())
}

#[cfg(feature = "media-engine")]
#[test]
fn voice_start_repeated_fresh_pairs_follow_227_cadence_on_loopback() -> io::Result<()> {
    exercise_voice_joins(
        [
            0, 12, 13, 16, 25, 34, 38, 46, 58, 74, 90, 107, 123, 139, 156, 172, 188, 205, 222, 239,
            255, 272, 288,
        ]
        .map(Duration::from_secs),
    )
}

#[cfg(feature = "media-engine")]
#[test]
fn voice_start_rapid_rejoins_follow_228_cadence_on_loopback() -> io::Result<()> {
    // Native attempt timestamps relative to the first join. Joins 8–11
    // span 4.762 s, despite the slower average over the entire trial.
    exercise_voice_joins(
        [
            0, 2545, 4463, 6418, 8033, 9667, 11458, 14784, 15945, 17571, 19546, 25615, 27923,
            31094, 32810,
        ]
        .map(Duration::from_millis),
    )
}

#[cfg(feature = "media-engine")]
fn exercise_voice_joins<const N: usize>(offsets: [Duration; N]) -> io::Result<()> {
    use crate::datagrams::VoiceObservation::*;
    use crate::{datagrams::Datagrams, media_engine::voice_start::Gate};
    use std::net::UdpSocket;
    // Simulated ownership, new client ports and a fixed synthetic peer.
    // No real voice endpoint or client bytes are used.
    let total = 2 * N as u64;
    let start = Instant::now();
    let mut stack = Stack::new(SOURCE);
    let mut client = Client::new();
    let mut relay = Datagrams::default();
    relay.voice_start = Some(Gate::fixture([47000, 47001]));
    let sink = UdpSocket::bind("127.0.0.1:0")?;
    sink.set_read_timeout(Some(Duration::from_secs(2)))?;
    let peer = SocketAddrV4::new(HOST, 50001);
    let (request, reply) = discovery_packets();
    for (i, offset) in offsets.into_iter().enumerate() {
        let t = start + offset;
        let port = 47000 + i as u16 * 2;
        let ports = [port, port + 1];
        relay.voice_start.as_mut().unwrap().prove(ports);
        let handles = ports.map(|port| client.udp(port));
        for handle in handles {
            client
                .sockets
                .get_mut::<udp::Socket>(handle)
                .send_slice(&request, peer)
                .unwrap();
        }
        client.step(&mut stack);
        relay.pump(&mut stack, t, |dst| {
            assert_eq!(dst, peer);
            let socket = UdpSocket::bind("127.0.0.1:0")?;
            socket.connect(sink.local_addr()?)?;
            socket.set_nonblocking(true)?;
            Ok(socket)
        })?;
        let n = i + 1;
        assert_eq!(relay.voice_observation(t), Some(Waiting));
        assert_eq!(
            relay.voice_activity(t),
            crate::datagrams::activity::Activity::Idle
        );
        let stats = relay.voice_start.as_ref().unwrap().counts;
        assert_eq!(stats.admitted, 2 * n, "attempt {n} at +{offset:?}");
        assert_eq!(stats.sent, 12 * n);
        assert_eq!(stats.prepared, n);
        assert_eq!(stats.limited_sockets, 0);
        let mut counts = std::collections::HashMap::new();
        for _ in 0..14 {
            let mut buf = [0xff; 128];
            let (len, from) = sink.recv_from(&mut buf)?;
            let index = counts.entry(from).or_insert(0);
            if *index < 6 {
                assert_eq!(&buf[..len], &[0; 64]);
            } else {
                assert_eq!(&buf[..len], &request);
                sink.send_to(&reply, from)?;
            }
            *index += 1;
        }
        assert_eq!(counts.len(), 2);
        assert!(counts.values().all(|count| *count == 7));
        let deadline = Instant::now() + Duration::from_secs(2);
        while relay.discovery.replies < 2 * n as u64 {
            assert!(Instant::now() < deadline);
            relay.pump(&mut stack, t + Duration::from_millis(10), |_| {
                panic!("new socket")
            })?;
        }
        assert_eq!(
            relay.voice_observation(t + Duration::from_millis(10)),
            Some(Exchanged)
        );
        assert_eq!(
            relay.voice_activity(t + Duration::from_millis(10)),
            crate::datagrams::activity::Activity::Quiet
        );
        client.step(&mut stack);
        client.step(&mut stack);
        for handle in handles {
            let (got, info) = client
                .sockets
                .get_mut::<udp::Socket>(handle)
                .recv()
                .unwrap();
            assert_eq!(info.endpoint, peer.into());
            assert_eq!(got, reply);
        }
    }
    assert_eq!(
        (relay.sent, relay.dropped, relay.discovery.replies),
        (total, 0, total)
    );
    Ok(())
}

#[cfg(feature = "media-engine")]
#[test]
fn voice_start_is_once_per_matching_socket_and_preserves_client_bytes() -> io::Result<()> {
    use crate::datagrams::VoiceObservation::*;
    use crate::{datagrams::Datagrams, media_engine::voice_start::Gate};
    use std::net::UdpSocket;
    let sink = UdpSocket::bind("127.0.0.1:0")?;
    sink.set_read_timeout(Some(Duration::from_secs(2)))?;
    let peer = SocketAddrV4::new(HOST, 50001);
    let start = Instant::now();
    for admitted in [false, true] {
        let mut stack = Stack::new(SOURCE);
        let mut relay = Datagrams::default();
        let ports = [47001, 47002];
        relay.voice_start = Some(Gate::fixture(if admitted { ports } else { [47002, 47003] }));
        let (request, reply) = discovery_packets();
        let open = |dest| {
            assert_eq!(dest, peer);
            let socket = UdpSocket::bind("127.0.0.1:0")?;
            socket.connect(sink.local_addr()?)?;
            socket.set_nonblocking(true)?;
            Ok(socket)
        };
        let mut counts = std::collections::HashMap::new();
        for (i, port) in ports.into_iter().enumerate() {
            stack
                .datagrams
                .push((SocketAddrV4::new(SOURCE, port), peer, request.to_vec()));
            relay.pump(&mut stack, start + Duration::from_millis(i as u64), open)?;
            if i == 0 {
                assert_eq!(relay.sent, 0);
                assert_eq!(relay.voice_observation(start), None);
            }
        }
        let repeats = if admitted { 6 } else { 0 };
        for _ in 0..(2 * (repeats + 1)) {
            let mut buf = [0xff; 128];
            let (n, from) = sink.recv_from(&mut buf)?;
            let index = counts.entry(from).or_insert(0);
            if *index < repeats {
                assert_eq!(&buf[..n], &[0; 64]);
            } else {
                assert_eq!(&buf[..n], &request);
            }
            *index += 1;
        }
        assert_eq!(counts.len(), 2);
        assert!(counts.values().all(|n| *n == repeats + 1));
        assert_eq!((relay.sent, relay.dropped, relay.discovery.sent), (2, 0, 2));
        let stats = relay.voice_start.as_ref().unwrap().counts;
        assert_eq!(stats.sent, 2 * repeats);
        assert_eq!(stats.admitted, if admitted { 2 } else { 0 });
        use crate::media_engine::voice_start::Decision;
        assert_eq!(
            stats.decisions[0],
            if admitted {
                Decision::Prepared
            } else {
                Decision::BindingChanged
            }
        );
        for sender in counts.keys() {
            sink.send_to(&reply, sender)?;
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while relay.discovery.replies < 2 {
            assert!(Instant::now() < deadline);
            relay.pump(&mut stack, start + Duration::from_millis(10), open)?;
        }
        // No stack mappings were registered for these injected requests.
        // Matching on the wire alone is insufficient even for an approved pair.
        assert_eq!(relay.discovery.queued, 0);
        assert_eq!(
            relay.voice_observation(start + Duration::from_millis(10)),
            admitted.then_some(Unknown)
        );
        for port in ports {
            stack
                .datagrams
                .push((SocketAddrV4::new(SOURCE, port), peer, request.to_vec()));
        }
        relay.pump(&mut stack, start + Duration::from_secs(1), |_| {
            panic!("new socket")
        })?;
        for _ in 0..2 {
            let mut buf = [0; 128];
            let (n, from) = sink.recv_from(&mut buf)?;
            assert_eq!(&buf[..n], &request);
            assert!(counts.remove(&from).is_some());
        }
        assert!(relay.voice_start.as_ref().unwrap().counts == stats);
    }
    Ok(())
}
