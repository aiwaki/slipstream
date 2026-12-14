use crate::media_check::Site;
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
        assert!(replay.desktop_hello(Site::Cdn) != DesktopHello::Exact);
        let mut got = Vec::new();
        replay.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, wire);
    }
}

#[tokio::test]
async fn desktop_same_ip_late_unrelated_hello_preserves_request_and_reply_after_fin() {
    async fn flow((upstream, mut peer): (TcpStream, TcpStream), name: &[u8], cdn: bool) {
        let (mut client, stream) = duplex(3);
        let mut wire = record(&sni(name));
        wire.extend([20, 3, 3, 0, 1, 1, 23, 3, 3, 0, 2, 42, 43]);
        let (tx, rx) = tokio::sync::oneshot::channel();
        let send = async {
            if !cdn {
                rx.await.unwrap(); // Wait for the speculative connection.
            }
            client.write_all(&wire).await.unwrap();
            client.shutdown().await.unwrap();
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, name);
        };
        let forward = async {
            let (mut replay, mut remote) = if cdn {
                (inspect_now(stream).await.unwrap().1, upstream)
            } else {
                let dial = async {
                    tx.send(()).unwrap();
                    Ok(upstream)
                };
                let (_, replay, original) = inspect(stream, dial, media).await.unwrap();
                (replay, original.unwrap())
            };
            assert_eq!(replay.desktop_hello(Site::Cdn) == DesktopHello::Exact, cdn);
            tokio::io::copy_bidirectional(&mut replay, &mut remote)
                .await
                .unwrap();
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
    let a = tcp_pair().await;
    let b = tcp_pair().await;
    assert_eq!(a.0.peer_addr().unwrap().ip(), b.0.peer_addr().unwrap().ip());
    timeout(Duration::from_secs(6), async {
        tokio::join!(
            flow(a, b"cdn.discordapp.com", true),
            flow(b, b"example.org", false)
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn desktop_outer_extension_keeps_the_exact_name_and_every_byte() {
    // Shape of an outer ECH extension. The contents are opaque to the relay.
    let mut outer = vec![0, 0, 1, 0, 1, 42];
    outer.extend(framed(&[7; 32]));
    outer.extend(framed(&[9; 144]));
    for (name, eligible) in [
        ("cdn.discordapp.com", true),
        ("other.example", false),
        ("media.discordapp.net", false),
    ] {
        let mut ext = sni(name.as_bytes());
        ext.extend([0xfe, 0x0d]);
        ext.extend(framed(&outer));
        let wire = record(&ext);
        let (mut client, stream) = duplex(512);
        client.write_all(&wire).await.unwrap();
        client.shutdown().await.unwrap();
        let (_, mut replay) = inspect_now(stream).await.unwrap();
        assert_eq!(
            replay.desktop_hello(Site::Cdn),
            if eligible {
                DesktopHello::Exact
            } else {
                DesktopHello::OtherEch
            }
        );
        assert_eq!(
            replay.desktop_hello(Site::Mirror) == DesktopHello::Exact,
            name == Site::Mirror.host()
        );
        let mut got = Vec::new();
        replay.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, wire);
    }
}
