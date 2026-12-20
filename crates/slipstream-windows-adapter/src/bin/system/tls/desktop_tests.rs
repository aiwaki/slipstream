use crate::media_check::Site;
use std::net::SocketAddrV4;

#[tokio::test]
async fn discord_origins_cannot_borrow_media_delivery_or_another_names_dns() {
    let login = SocketAddrV4::new([1, 1, 1, 1].into(), 443);
    let gateway = SocketAddrV4::new([8, 8, 8, 8].into(), 443);
    let origins = crate::media_engine::DiscordOrigins::new(vec![login], vec![gateway]).unwrap();
    let bytes = Arc::new(AtomicU64::default());
    let media = [((Site::Cdn, login), bytes.clone())];
    for (host, peer, valid) in [
        ("discord.com", login, true),
        ("gateway.discord.gg", gateway, true),
        ("gateway.discord.gg", login, false),
        ("discord.com", gateway, false),
        ("discord.com.invalid", login, false),
        (Site::Cdn.host(), login, false),
    ] {
        let wire = record(&sni(host.as_bytes()));
        let (mut client, stream) = duplex(512);
        client.write_all(&wire).await.unwrap();
        client.shutdown().await.unwrap();
        let (_, mut replay) = inspect_now(stream).await.unwrap();
        assert_eq!(replay.visible_origin("discord.com"), host == "discord.com");
        assert_eq!(
            replay.gateway_hello(),
            (host == "gateway.discord.gg").then_some(GatewayHello::Clear)
        );
        assert_eq!(
            replay.visible_origin("gateway.discord.gg"),
            host == "gateway.discord.gg"
        );
        assert_eq!(replay.discord_origin(&origins, peer, host), valid);
        assert!(!replay.discord_origin(&origins, peer, "updates.discord.com"));
        assert!(!replay.discord_origin(
            &origins,
            peer,
            if host == "discord.com" {
                "gateway.discord.gg"
            } else {
                "discord.com"
            }
        ));
        assert!(!replay.discord_origin(&Default::default(), peer, host));
        assert_eq!(
            replay.desktop_admit(peer, &media, Some(host)).1,
            (host == Site::Cdn.host()).then_some(Site::Cdn)
        );
        let mut actual = Vec::new();
        replay.read_to_end(&mut actual).await.unwrap();
        assert_eq!(actual, wire);
        replay.write_all(b"reply").await.unwrap();
        assert_eq!(
            bytes.load(Ordering::Relaxed),
            if host == Site::Cdn.host() { 5 } else { 0 }
        );
    }
}

#[tokio::test]
async fn updater_accepts_only_visible_exact_name_and_pinned_original_peer() {
    use crate::media_engine::DiscordOrigins;
    let a = SocketAddrV4::new([1, 1, 1, 1].into(), 443);
    let b = SocketAddrV4::new([8, 8, 8, 8].into(), 443);
    let base = DiscordOrigins::new(vec![a, b], vec![b]).unwrap();
    let origins = base.clone().with_updater(vec![a]).unwrap();
    let host = DiscordOrigins::UPDATER;
    let clear = sni(host.as_bytes());
    let ech = outer_hello(host);
    for (ext, ok) in [
        (clear, true),
        (ech, false),
        (sni(b"updates.discord.com.invalid"), false),
        (sni(b"discord.com"), false),
    ] {
        let wire = record(&ext);
        let (mut client, stream) = duplex(512);
        client.write_all(&wire).await.unwrap();
        client.shutdown().await.unwrap();
        let (_, mut replay) = inspect_now(stream).await.unwrap();
        assert_eq!(replay.discord_origin(&origins, a, host), ok);
        assert!(!replay.discord_origin(&base, a, host));
        assert!(!replay.discord_origin(&origins, b, host));
        assert!(!replay.visible_origin(host));
        assert!(replay
            .desktop_admit(a, &[((Site::Cdn, a), Arc::default())], Some(host))
            .1
            .is_none());
        let mut actual = Vec::new();
        replay.read_to_end(&mut actual).await.unwrap();
        assert_eq!(actual, wire);
    }
}

fn cdn_only(replay: &mut Replay) -> DesktopHello {
    let peer = SocketAddrV4::new([127, 0, 0, 1].into(), 443);
    replay
        .desktop_admit(
            peer,
            &[((Site::Cdn, peer), Arc::default())],
            Some(Site::Cdn.host()),
        )
        .0
}

#[tokio::test]
async fn desktop_counts_only_accepted_response_bytes_on_its_own_stream() {
    let (reader, writer) = duplex(3);
    let mut stream = Replay::new(writer, vec![]);
    let count = Arc::new(AtomicU64::default());
    stream.count_delivery(count.clone());
    assert_eq!(stream.write(b"abcdef").await.unwrap(), 3);
    assert_eq!(count.load(Ordering::Relaxed), 3);
    drop(reader);
    assert!(stream.write(b"def").await.is_err());
    let (_other, writer) = duplex(32);
    Replay::new(writer, vec![])
        .write_all(b"other")
        .await
        .unwrap();
    assert_eq!(count.load(Ordering::Relaxed), 3);
}

#[tokio::test]
async fn desktop_cdn_rejects_ambiguous_or_incomplete_hellos_without_losing_bytes() {
    let name = sni(b"cdn.discordapp.com");
    let hello = record(&name);
    let body = &hello[HEADER..];
    let mut ech = name;
    ech.extend([0xfe, 0x0d, 0, 1, 0]);
    for wire in [
        record(&ech),
        record(&sni(b"media.discordapp.net")),
        record(&sni(b"cdn.discordapp.com.example.org")),
        fragments(&[&body[..1], &body[1..]]),
        hello[..hello.len() - 1].to_vec(),
        record(&[]),
        b"opaque".to_vec(),
    ] {
        let (mut client, stream) = duplex(512);
        client.write_all(&wire).await.unwrap();
        client.shutdown().await.unwrap();
        let (_, mut replay) = inspect_now(stream).await.unwrap();
        assert_ne!(cdn_only(&mut replay), DesktopHello::Exact);
        let mut got = Vec::new();
        replay.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, wire);
    }
}

#[tokio::test]
async fn desktop_same_ip_late_unrelated_hello_preserves_request_and_reply_after_fin() {
    async fn flow(
        (upstream, mut peer): (TcpStream, TcpStream),
        name: &[u8],
        local: Option<Site>,
        expected: Option<Site>,
        counters: &[(crate::media_engine::Endpoint, Arc<AtomicU64>)],
        delayed: bool,
    ) {
        let std::net::SocketAddr::V4(original) = upstream.peer_addr().unwrap() else {
            unreachable!()
        };
        let (mut client, stream) = duplex(3);
        let mut wire = record(&sni(name));
        wire.extend([20, 3, 3, 0, 1, 1, 23, 3, 3, 0, 2, 42, 43]);
        let (tx, rx) = tokio::sync::oneshot::channel();
        let send = async {
            if delayed {
                rx.await.unwrap(); // Wait for the speculative connection.
            }
            client.write_all(&wire).await.unwrap();
            client.shutdown().await.unwrap();
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, name);
        };
        let forward = async {
            let mut socket = Some(upstream);
            let dial = async {
                assert!(delayed);
                tx.send(()).unwrap();
                Ok(socket.take().unwrap())
            };
            let (_, mut replay, early) = inspect(stream, dial, media).await.unwrap();
            let (kind, admitted) = replay.desktop_admit(original, counters, local.map(Site::host));
            assert_eq!(admitted, expected);
            assert_eq!(kind == DesktopHello::Exact, expected.is_some());
            if admitted.is_some() {
                let mut remote = socket.take().unwrap();
                tokio::io::copy_bidirectional(&mut replay, &mut remote)
                    .await
                    .unwrap();
            } else {
                let mut connections = 0;
                let stats = Forwarded::default();
                let ordinary =
                    async { Ok(socket.take().expect("second dial on a live connection")) };
                replay
                    .forward_original(early, ordinary, || connections += 1, &stats)
                    .await
                    .unwrap();
                assert_eq!(connections, 1);
                assert_eq!(
                    stats.report(1),
                    "empty 0 request-only 0 reply-only 0 both 1 errors 0 unfinished 0"
                );
            }
        };
        let respond = async {
            let mut got = Vec::new();
            peer.read_to_end(&mut got).await.unwrap(); // FIN must arrive before the reply.
            assert_eq!(got, wire);
            peer.write_all(name).await.unwrap();
            peer.shutdown().await.unwrap();
        };
        tokio::join!(send, forward, respond);
    }
    // All clients share the same listening socket, including its port.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let std::net::SocketAddr::V4(addr) = listener.local_addr().unwrap() else {
        unreachable!()
    };
    let pair = async || {
        let (remote, accepted) = tokio::join!(TcpStream::connect(addr), listener.accept());
        (remote.unwrap(), accepted.unwrap().0)
    };
    let [cdn, mirror] = [Site::Cdn, Site::Mirror].map(Some);
    let peers = [Site::Cdn, Site::Mirror].map(|s| ((s, addr), Arc::<AtomicU64>::default()));
    let (a, b, c, d, e) = (
        pair().await,
        pair().await,
        pair().await,
        pair().await,
        pair().await,
    );
    timeout(Duration::from_secs(8), async {
        tokio::join!(
            flow(a, b"cdn.discordapp.com", cdn, cdn, &peers, false),
            flow(b, b"example.org", None, None, &peers, true),
            flow(c, b"media.discordapp.net", mirror, mirror, &peers, false),
            flow(d, b"cdn.discordapp.com", None, None, &peers, false),
            flow(e, b"media.discordapp.net", mirror, None, &peers[..1], false),
        );
    })
    .await
    .unwrap();
    for ((site, _), counter) in peers {
        assert_eq!(counter.load(Ordering::Relaxed), site.host().len() as u64);
    }
}

fn outer_hello(name: &str) -> Vec<u8> {
    // Shape of an outer ECH extension. The contents are opaque to the relay.
    let mut outer = vec![0, 0, 1, 0, 1, 42];
    outer.extend(framed(&[7; 32]));
    outer.extend(framed(&[9; 144]));
    let mut ext = sni(name.as_bytes());
    ext.extend([0xfe, 0x0d]);
    ext.extend(framed(&outer));
    ext
}

#[tokio::test]
async fn paired_gateway_fragments_only_identify_the_unread_gateway() {
    let name = "gateway.discord.gg";
    for (ext, kind) in [
        (sni(name.as_bytes()), GatewayHello::Clear),
        (outer_hello(name), GatewayHello::Outer),
    ] {
        let hello = record(&ext);
        let body = &hello[HEADER..];
        for at in 1..body.len() {
            let mut wire = fragments(&[&body[..at], &body[at..]]);
            wire.extend([20, 3, 3, 0, 1, 1]); // following CCS
            let (mut client, stream) = duplex(512);
            client.write_all(&wire).await.unwrap();
            client.shutdown().await.unwrap();
            let (host, mut replay) = inspect_for(stream, vec![], HELLO_BUDGET, |h| h == name)
                .await
                .unwrap();
            assert_eq!(host.as_deref(), Some(name));
            assert_eq!(replay.gateway_hello(), Some(kind));
            assert!(!replay.visible_origin(name));
            assert!(!replay.supports_gateway());
            assert_eq!(replay.tray_media_site(name), None);
            let mut output = vec![replay.read_u8().await.unwrap()];
            assert_eq!(replay.gateway_hello(), None);
            replay.read_to_end(&mut output).await.unwrap();
            assert_eq!(replay.gateway_hello(), None);
            assert_eq!(output, wire);
        }
    }
}

#[tokio::test]
async fn paired_gateway_fragments_require_exact_name_scope_and_strict_hello() {
    let name = "gateway.discord.gg";
    let sni_ext = sni(name.as_bytes());
    let split = |ext: &[u8]| {
        let hello = record(ext);
        fragments(&[&hello[HEADER..7], &hello[7..]])
    };
    let hello = record(&sni_ext);
    let msg = &hello[HEADER..];
    let mut remainder = msg[2..].to_vec();
    remainder.push(0);
    let mut parts = msg[..MAX_HELLO_RECORDS].chunks(1).collect::<Vec<_>>();
    parts.push(&msg[MAX_HELLO_RECORDS..]);
    let mut malformed = sni_ext.clone();
    malformed.extend([0xfe, 0x0d, 0, 1, 0]);
    for (wire, paired) in [
        (split(&sni_ext), false),
        (split(&sni(b"gateway.discord.gg.example")), true),
        (split(&sni(b"discord.com")), true),
        (split(&sni_ext.repeat(2)), true),
        (split(&malformed), true),
        (fragments(&[&msg[..2], &remainder]), true),
        (fragments(&parts), true),
        (fragments(&[&[1], &[0, 0x40, 1]]), true),
    ] {
        let (mut client, stream) = duplex(512);
        client.write_all(&wire).await.unwrap();
        client.shutdown().await.unwrap();
        let (host, mut replay) = inspect_for(stream, vec![], HELLO_BUDGET, |h| paired && h == name)
            .await
            .unwrap();
        assert_eq!(host, None);
        assert_eq!(replay.gateway_hello(), None);
        let mut output = vec![];
        replay.read_to_end(&mut output).await.unwrap();
        assert_eq!(output, wire);
    }
}

#[tokio::test]
async fn paired_gateway_fragments_reject_late_and_unfinished_proof() {
    let name = "gateway.discord.gg";
    let hello = record(&outer_hello(name));
    let wire = fragments(&[&hello[HEADER..7], &hello[7..]]);
    for (end, budget) in [
        (wire.len(), Duration::ZERO),
        (wire.len() - 1, Duration::from_millis(10)),
    ] {
        let (mut client, stream) = duplex(512);
        client.write_all(&wire[..end]).await.unwrap();
        let (host, mut replay) = inspect_for(stream, vec![], budget, |h| h == name)
            .await
            .unwrap();
        assert_eq!(host, None);
        assert_eq!(replay.gateway_hello(), None);
        client.write_all(&wire[end..]).await.unwrap();
        client.shutdown().await.unwrap();
        let mut output = vec![];
        replay.read_to_end(&mut output).await.unwrap();
        assert_eq!(output, wire);
    }
}

#[tokio::test]
async fn desktop_outer_extension_requires_an_intact_deliverable_gateway_prefix() {
    let name = "gateway.discord.gg";
    let mut ext = outer_hello(name);
    let good = record(&ext);
    let mut ambiguous = good.clone();
    ambiguous[11..11 + name.len()].copy_from_slice(name.as_bytes());
    ext.extend([0, 21]); // TLS padding
    ext.extend(framed(&[0; 2920]));
    for wire in [record(&ext), ambiguous, good.clone()] {
        let (_client, stream) = duplex(8);
        let mut replay = Replay::new(stream, wire.clone());
        assert!(super::outer_gateway_hello(&wire));
        assert_eq!(replay.gateway_hello(), Some(GatewayHello::Outer));
        assert!(!replay.visible_origin(name));
        assert_eq!(replay.supports_gateway(), wire == good);
        assert_eq!(replay.read_u8().await.unwrap(), 22);
        assert_eq!(replay.gateway_hello(), None);
        assert!(!replay.supports_gateway());
    }
}

#[tokio::test]
async fn desktop_outer_extension_login_requires_an_intact_role_specific_prefix() {
    let name = "discord.com";
    let good = record(&outer_hello(name));
    let gateway = record(&outer_hello("gateway.discord.gg"));
    let mut ambiguous = good.clone();
    ambiguous[11..11 + name.len()].copy_from_slice(name.as_bytes());
    let mut padded = outer_hello(name);
    padded.extend([0, 21]);
    padded.extend(framed(&[0; 2920]));
    let mut malformed = sni(name.as_bytes());
    malformed.extend([0xfe, 0x0d, 0, 1, 0]);
    for (wire, login_ok, gateway_ok) in [
        (good.clone(), true, false),
        (gateway, false, true),
        (ambiguous, false, false),
        (record(&padded), false, false),
        (record(&sni(name.as_bytes())), false, false),
        (record(&malformed), false, false),
        (record(&outer_hello("discord.com.invalid")), false, false),
        (record(&outer_hello("cdn.discordapp.com")), false, false),
        ([good.as_slice(), good.as_slice()].concat(), false, false),
    ] {
        let (client, stream) = duplex(8);
        drop(client);
        let mut replay = Replay::new(stream, wire.clone());
        assert_eq!(replay.supports_login(), login_ok);
        assert_eq!(replay.supports_gateway(), gateway_ok);
        assert_eq!(replay.read_u8().await.unwrap(), 22);
        assert!(!replay.supports_login());
        assert!(!replay.supports_gateway());
        let mut tail = Vec::new();
        replay.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, wire[1..]);
    }
}

#[tokio::test]
async fn desktop_outer_extension_keeps_the_exact_name_and_every_byte() {
    for (name, eligible) in [
        ("cdn.discordapp.com", true),
        ("other.example", false),
        ("discord.com", false),
        ("gateway.discord.gg", false),
        ("media.discordapp.net", false),
    ] {
        let wire = record(&outer_hello(name));
        let (mut client, stream) = duplex(512);
        client.write_all(&wire).await.unwrap();
        client.shutdown().await.unwrap();
        let (_, mut replay) = inspect_now(stream).await.unwrap();
        assert_eq!(replay.supports_login(), name == "discord.com");
        assert_eq!(replay.supports_gateway(), name == "gateway.discord.gg");
        assert!(!replay.visible_origin("discord.com"));
        assert!(!replay.visible_origin("gateway.discord.gg"));
        assert_eq!(
            cdn_only(&mut replay),
            if eligible {
                DesktopHello::Exact
            } else {
                DesktopHello::OtherEch
            }
        );
        let peer = SocketAddrV4::new([127, 0, 0, 1].into(), 443);
        assert_eq!(
            replay
                .desktop_admit(
                    peer,
                    &[((Site::Mirror, peer), Arc::default())],
                    Some(Site::Mirror.host())
                )
                .1,
            (name == Site::Mirror.host()).then_some(Site::Mirror)
        );
        let mut got = Vec::new();
        replay.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, wire);
    }
}

#[tokio::test]
async fn empty_passthrough_needs_two_finished_halves_and_no_payload() {
    let stats = Forwarded::default();
    for (request, reply) in [(b"".as_slice(), b"".as_slice()), (b"a", b""), (b"", b"b")] {
        let (mut client, stream) = duplex(8);
        let (upstream, mut peer) = tcp_pair().await;
        client.write_all(request).await.unwrap();
        client.shutdown().await.unwrap();
        peer.write_all(reply).await.unwrap();
        peer.shutdown().await.unwrap();
        let mut replay = Replay::new(stream, vec![]);
        replay
            .forward_original(None, async { Ok(upstream) }, || (), &stats)
            .await
            .unwrap();
        let mut received = Vec::new();
        client.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, reply);
        received.clear();
        peer.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, request);
    }
    let (_client, stream) = duplex(8);
    let mut replay = Replay::new(stream, vec![]);
    let failed = replay
        .forward_original(
            None,
            async { Err(io::ErrorKind::ConnectionRefused.into()) },
            || panic!("no socket"),
            &stats,
        )
        .await;
    assert_eq!(failed.unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
    // A fifth attempt with no outcome has not finished.
    assert_eq!(
        stats.report(5),
        "empty 1 request-only 1 reply-only 1 both 0 errors 1 unfinished 1 | dial 1 no-reply 0 after-reply 0 | reset 0 aborted 0 timeout 0 other 1"
    );
}

#[tokio::test]
async fn passthrough_errors_retain_the_last_delivery_stage() {
    let stats = Forwarded::default();
    let (mut client, stream) = duplex(8);
    let mut replay = Replay::new(stream, vec![]);
    let reset = Err(io::Error::from(io::ErrorKind::ConnectionReset));
    assert_eq!(replay.write(&[]).await.unwrap(), 0);
    stats.record(&reset, true, replay.has_reply);
    replay.write_all(b"hello").await.unwrap();
    let mut received = [0; 5];
    client.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, b"hello");
    stats.record(
        &Err(io::ErrorKind::ConnectionAborted.into()),
        true,
        replay.has_reply,
    );
    stats.record(&Err(io::ErrorKind::TimedOut.into()), false, false);
    assert_eq!(stats.report(3), "empty 0 request-only 0 reply-only 0 both 0 errors 3 unfinished 0 | dial 1 no-reply 1 after-reply 1 | reset 1 aborted 1 timeout 1 other 0");
}
