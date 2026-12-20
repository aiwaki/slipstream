use super::*;

const REPLY: &[u8] = &[23, 3, 3, 0, 1, 7, 23, 3, 3, 0, 2, 8];

fn reset(stream: TcpStream) {
    socket2::SockRef::from(&stream)
        .set_linger(Some(Duration::ZERO))
        .unwrap();
}

#[derive(Clone, Copy)]
enum End {
    Eof,
    Reset,
    ClientReset,
}

async fn exchange(engine: bool, reply: &[u8], end: End, revoke: bool) {
    let s = session();
    let host = if engine {
        "cdn.discordapp.com"
    } else {
        "media.discordapp.net"
    };
    let policy = s.classify(host).unwrap();
    let ticket = || s.learning.lock().unwrap().begin(&policy, Instant::now());
    let before = ticket();
    let failures = AtomicU64::new(0);
    let signals = AtomicU64::new(0);
    let on_failure = || {
        signals.fetch_add(1, Ordering::Relaxed);
    };
    let (mut client, inbound) = pair().await;
    let (mut outbound, mut server) = pair().await;
    let started = engine.then(|| Instant::now() - LOCAL_HELLO_TIMEOUT);
    if engine {
        outbound.write_all(b"first").await.unwrap();
    }
    let relay = s.relay_paired_asset(inbound, outbound, &policy, &failures, started, &on_failure);
    let traffic = async {
        if engine {
            client.write_all(b"tail").await.unwrap();
            let mut upload = [0; 9];
            server.read_exact(&mut upload).await.unwrap();
            assert_eq!(&upload, b"firsttail");
        } else {
            exchange_test_hello(&mut client, &mut server).await;
        }
        server.write_all(reply).await.unwrap();
        let mut delivered = vec![0; reply.len()];
        client.read_exact(&mut delivered).await.unwrap();
        assert_eq!(delivered, reply);
        assert_eq!(signals.load(Ordering::Relaxed), 0);
        match end {
            End::Eof => server.shutdown().await.unwrap(),
            End::Reset => reset(server),
            End::ClientReset => {
                reset(client);
                // Keep the upstream open until the relay observes the cancellation.
                let _ = server.read(&mut [0]).await;
                return;
            }
        }
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(signals.load(Ordering::Relaxed), u64::from(revoke));
    };
    timeout(Duration::from_secs(3), async {
        tokio::join!(relay, traffic)
    })
    .await
    .unwrap();
    assert_eq!(signals.load(Ordering::Relaxed), u64::from(revoke));
    assert_eq!(before, ticket());
    if revoke {
        assert_eq!(failures.load(Ordering::Relaxed), 1);
    }
}

#[tokio::test]
async fn paired_media_only_retires_on_upstream_loss_inside_a_record() {
    for engine in [false, true] {
        for end in [End::Eof, End::Reset] {
            exchange(engine, REPLY, end, true).await;
            exchange(engine, &REPLY[..6], end, false).await;
        }
        exchange(engine, REPLY, End::ClientReset, false).await;
        exchange(engine, &[], End::Eof, false).await;
    }
}

#[tokio::test]
async fn paired_media_large_reply_needs_a_record_boundary_even_after_progress() {
    let mut record = vec![0; 16_389];
    record[..5].copy_from_slice(&[23, 3, 3, 64, 0]);
    let large = record.repeat(17);
    for engine in [false, true] {
        exchange(engine, &large[..24 * 1024], End::Eof, true).await;
        exchange(engine, &large[..large.len() - 1], End::Eof, true).await;
        exchange(engine, &large, End::Eof, false).await;
    }
}

#[tokio::test]
async fn paired_media_reports_before_shutdown_but_never_on_cancellation_alone() {
    for engine in [false, true] {
        for eof in [false, true] {
            let s = session();
            let policy = s.classify("cdn.discordapp.com").unwrap();
            let (mut client, inbound) = tokio::io::duplex(1);
            // Buffer the whole reply until shutdown, or pass it through
            // immediately and cancel with an open upstream.
            let inbound = tokio::io::BufWriter::with_capacity(if eof { 128 } else { 1 }, inbound);
            let (outbound, mut server) = pair().await;
            let failures = AtomicU64::new(0);
            let signals = AtomicU64::new(0);
            let on_failure = || {
                signals.fetch_add(1, Ordering::Relaxed);
            };
            let relay = s.relay_paired_asset(
                inbound,
                outbound,
                &policy,
                &failures,
                engine.then(Instant::now),
                &on_failure,
            );
            let traffic = async {
                if !engine {
                    exchange_test_hello(&mut client, &mut server).await;
                }
                server.write_all(REPLY).await.unwrap();
                if eof {
                    server.shutdown().await.unwrap();
                    // The client has seen only the start of the final flush.
                    assert_eq!(client.read_u8().await.unwrap(), REPLY[0]);
                } else {
                    let mut delivered = vec![0; REPLY.len()];
                    client.read_exact(&mut delivered).await.unwrap();
                    assert_eq!(delivered, REPLY);
                }
                assert_eq!(s.stats.lock().unwrap().active, 1);
                assert_eq!(signals.load(Ordering::Relaxed), u64::from(eof));
            };
            tokio::select! {
                _ = relay => panic!("relay finished before cancellation"),
                _ = traffic => {}
                _ = tokio::time::sleep(Duration::from_secs(3)) => panic!("no pending delivery"),
            }
            assert_eq!(s.stats.lock().unwrap().active, 0);
            assert_eq!(signals.load(Ordering::Relaxed), u64::from(eof));
            assert_eq!(failures.load(Ordering::Relaxed), u64::from(eof));
        }
    }
}

#[tokio::test]
async fn paired_media_refuses_other_origins_and_future_engine_handoffs() {
    let s = session();
    let failures = AtomicU64::new(0);
    for (host, started) in [
        ("discord.com", None),
        ("gateway.discord.gg", Some(Instant::now())),
        ("cdn.discordapp.com", Some(Instant::now() + IO_TIMEOUT)),
    ] {
        let (outbound, _server) = pair().await;
        let (_client, inbound) = pair().await;
        let policy = s.classify(host).unwrap();
        timeout(
            Duration::from_secs(1),
            s.relay_paired_asset(inbound, outbound, &policy, &failures, started, &|| {
                panic!("no media proof was issued")
            }),
        )
        .await
        .unwrap();
    }
    assert_eq!(failures.load(Ordering::Relaxed), 3);
    assert_eq!(s.stats.lock().unwrap().opened, 0);
}
