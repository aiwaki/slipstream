use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const HOST: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);
const REMOTE: SocketAddrV4 = SocketAddrV4::new(HOST, 443);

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
    let mut server = Stack::new(SOURCE);
    let mut client = Client::new();
    let handle = client.tcp(31000);
    for _ in 0..6 {
        client.step(&mut server);
    }
    let mut opened = server.take_open();
    assert_eq!(opened.len(), 1);
    let (dst, stream) = opened.pop().unwrap();
    assert_eq!(dst, REMOTE);
    (client, server, handle, stream)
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
    for (destination, mut stream) in opened.drain(..) {
        assert_eq!(destination, REMOTE);
        let id = tokio::time::timeout(Duration::from_secs(1), stream.read_u8())
            .await
            .unwrap()
            .unwrap();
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
