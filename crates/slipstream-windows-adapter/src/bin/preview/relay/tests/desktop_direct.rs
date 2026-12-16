use super::*;

// A system socket has already connected. It has no CONNECT header, and
// the TLS prefix and any following records must reach that socket once.
const PREFIX: &[u8] = &[22, 3, 1, 0, 4, 1, 0, 0, 0, 20, 3, 3, 0, 1, 1];
const PARTIAL: &[u8] = &[23, 3, 3, 0, 2, 1];
const WHOLE: &[u8] = &[23, 3, 3, 0, 1, 1];

async fn exchange(s: &Session, host: Option<&str>, reply: &[u8], failures: &AtomicU64) {
    let (mut client, stream) = tokio::io::duplex(128);
    let (remote, mut server) = pair().await;
    let visible = host.map(|h| s.classify(h).unwrap());
    timeout(Duration::from_secs(3), async {
        let (result, (), ()) = tokio::join!(
            s.relay_desktop_default(stream, remote, visible.as_ref(), failures),
            async {
                client.write_all(PREFIX).await.unwrap();
                if reply == PARTIAL {
                    // A client FIN must still allow a final response.
                    client.shutdown().await.unwrap();
                }
                let mut bytes = vec![];
                client.read_to_end(&mut bytes).await.unwrap();
                assert_eq!(bytes, reply);
                client.shutdown().await.unwrap();
            },
            async {
                let mut request = [0; PREFIX.len()];
                server.read_exact(&mut request).await.unwrap();
                assert_eq!(request, PREFIX);
                if reply == PARTIAL {
                    assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
                }
                server.write_all(reply).await.unwrap();
                server.shutdown().await.unwrap();
                assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
            },
        );
        result.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn incomplete_eof_is_reported_once_and_only_changes_the_next_exact_host() {
    for host in ["one.example", "spotify.com"] {
        let s = session();
        let failures = AtomicU64::new(0);
        exchange(&s, Some(host), PARTIAL, &failures).await;
        assert_eq!(s.relay_ends().partial_eof, 1);
        assert_eq!(failures.load(Ordering::Relaxed), 1);
        let mode = |h| {
            s.learning
                .lock()
                .unwrap()
                .begin(&s.classify(h).unwrap(), Instant::now())
                .unwrap()
                .mode
        };
        assert!(mode(host).cap().is_some());
        assert_eq!(mode("other.example").cap(), None);
        exchange(&s, Some("other.example"), WHOLE, &failures).await;
        assert_eq!(failures.load(Ordering::Relaxed), 1);
        assert_eq!(s.stats.lock().unwrap().geph, 0);
    }
}

#[tokio::test]
async fn full_protected_history_still_detects_a_partial_reply() {
    let s = session();
    let failures = AtomicU64::new(0);
    for i in 0..256 {
        let p = s.classify(&format!("r{i}.googlevideo.com")).unwrap();
        s.learning
            .lock()
            .unwrap()
            .begin(&p, Instant::now())
            .unwrap();
    }
    exchange(&s, Some("one.example"), PARTIAL, &failures).await;
    assert_eq!(s.relay_ends().partial_eof, 1);
    assert_eq!(failures.load(Ordering::Relaxed), 1);
    assert_eq!(s.stats.lock().unwrap().switches, 0);
}

#[tokio::test]
async fn repeated_short_replies_and_complete_alerts_do_not_change_framing() {
    let s = session();
    let failures = AtomicU64::new(0);
    for reply in [WHOLE, WHOLE, &[21, 3, 3, 0, 2, 2, 40]] {
        exchange(&s, Some("one.example"), reply, &failures).await;
    }
    assert_eq!(s.stats.lock().unwrap().switches, 0);
    assert_eq!(failures.load(Ordering::Relaxed), 0);
}

#[test]
fn server_reset_at_a_record_boundary_does_not_change_framing() {
    let mut progress = Progress {
        server_failed: true,
        replied: true,
        ..Default::default()
    };
    progress.downstream.record(WHOLE);
    let outcome = progress.outcome(false);
    assert_eq!(outcome, Outcome::Failure);
    assert_eq!(progress.desktop_feedback(outcome), Outcome::Ignore);
    progress.downstream.record(PARTIAL);
    assert_eq!(progress.desktop_feedback(outcome), Outcome::Failure);
}

#[tokio::test]
async fn passthrough_hidden_and_geo_traffic_stay_byte_transparent() {
    let s = session();
    let failures = AtomicU64::new(0);
    for host in [None, Some("github.com"), Some("chatgpt.com")] {
        exchange(&s, host, PARTIAL, &failures).await;
    }
    assert_eq!(s.stats.lock().unwrap().opened, 0);
    assert_eq!(failures.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn stalled_record_expires_while_a_complete_record_can_still_receive_a_reply() {
    let s = session();
    let failures = AtomicU64::new(0);
    let check = |host, record: &'static [u8]| {
        let s = &s;
        let failures = &failures;
        async move {
            let policy = s.classify(host).unwrap();
            let (mut client, stream) = tokio::io::duplex(128);
            let (remote, mut server) = pair().await;
            let (result, ()) = tokio::join!(
                s.relay_desktop_default(stream, remote, Some(&policy), failures),
                async {
                    client.write_all(PREFIX).await.unwrap();
                    let mut request = [0; PREFIX.len()];
                    server.read_exact(&mut request).await.unwrap();
                    assert_eq!(request, PREFIX);
                    server.write_all(record).await.unwrap();
                    let mut received = [0; WHOLE.len()];
                    client.read_exact(&mut received).await.unwrap();
                    assert_eq!(received, record);
                    if record == PARTIAL {
                        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
                        assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
                    } else {
                        tokio::time::sleep(RECORD_GAP + Duration::from_secs(1)).await;
                        server.write_all(WHOLE).await.unwrap();
                        server.shutdown().await.unwrap();
                        client.read_exact(&mut received).await.unwrap();
                        assert_eq!(received, WHOLE);
                        client.shutdown().await.unwrap();
                    }
                },
            );
            result.unwrap();
        }
    };
    timeout(RECORD_GAP + Duration::from_secs(5), async {
        tokio::join!(check("one.example", PARTIAL), check("two.example", WHOLE));
    })
    .await
    .unwrap();
    assert_eq!(s.relay_ends().record_timeout, 1);
    assert_eq!(failures.load(Ordering::Relaxed), 1);
}
