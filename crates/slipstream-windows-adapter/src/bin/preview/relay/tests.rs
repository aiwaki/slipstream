use super::*;
use tokio::net::TcpListener;

#[cfg(feature = "media-engine")]
#[path = "tests/desktop_direct.rs"]
mod desktop_direct;

#[cfg(feature = "media-engine")]
#[path = "paired_asset_tests.rs"]
mod paired_asset_tests;

#[cfg(windows)]
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires an active public Discord voice host and Edge or Chrome"]
async fn public_discord_voice_hello() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wait = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let session = std::sync::Arc::new(Session::discord_client(
        listener.local_addr().unwrap(),
        "test",
    ));
    let page = DiscordPage::Voice(wait.local_addr().unwrap().port());
    assert!(render_discord(&listener, &session, page).await);
}

#[test]
fn discord_client_voice_is_scoped_to_one_label_and_separate_from_media() {
    let local = "127.0.0.1:41411".parse().unwrap();
    let desktop = Session::discord_client(local, "test");
    let gallery = Session::media_only(local, "test");
    for h in ["eu-west101.discord.media:443", "FOO2.DISCORD.MEDIA:443"] {
        let Request::Connect(policy) = desktop.route(h) else {
            panic!("voice rejected")
        };
        assert_eq!(policy.service_group, ServiceGroup::Discord);
        assert!(Learning::initial_mode(&policy).unwrap().cap().is_some());
        assert!(!discord_asset(&policy));
        assert!(desktop.scoped_order(&policy, &mut []).is_none());
        assert!(matches!(gallery.route(h), Request::Reject(_)));
    }
    for h in [
        "discord.media:443",
        "foo.bar.discord.media:443",
        "a.discord.media.evil.org:443",
        "x-discord.media:443",
        "bad_.discord.media:443",
        "-bad.discord.media:443",
        "x.discord.media:80",
        "x.discord.media:444",
        "a.discord.media.:443",
        "discord.com:443",
        "gateway.discord.gg:443",
        "127.0.0.1:443",
        "example.org:443",
    ] {
        assert!(matches!(desktop.route(h), Request::Reject(_)), "{h}");
    }
    assert!(desktop.geph.is_none());
    for h in ["cdn.discordapp.com:443", "media.discordapp.net:443"] {
        assert!(matches!(desktop.route(h), Request::Connect(_)));
    }
}

#[test]
fn gallery_requires_complete_render_and_system_handoff() {
    let session = session();
    for (decoded, exited, system, local, geph, valid) in [
        (true, true, 14, 14, 0, true),
        (true, true, 2, 2, 0, true),
        (false, true, 14, 14, 0, false),
        (true, false, 14, 14, 0, false),
        (true, true, 1, 1, 0, false),
        (true, true, 0, 14, 0, false),
        (true, true, 13, 14, 0, false),
        (true, true, 14, 14, 1, false),
    ] {
        *session.stats.lock().unwrap() = Stats {
            system_media: system,
            local,
            geph,
            ..Stats::default()
        };
        let mut output = Vec::new();
        assert_eq!(
            session
                .report_gallery(decoded, exited, &mut output, io::sink())
                .is_ok(),
            valid
        );
        assert_eq!(String::from_utf8(output).unwrap(), format!(
            "paired_gallery={decoded} system_media={system} local={local} geph={geph} exit_ok={exited}\n"
        ));
    }
}

#[test]
fn scoped_gallery_shares_only_a_short_burst_within_each_fresh_answer() {
    let now = Instant::now();
    let [a, b, c] = [1, 2, 3].map(|n| SocketAddr::from(([1, 1, 1, n], 443)));
    let local = "127.0.0.1:41411".parse().unwrap();
    let ordinary = session();
    let first = |s: &Session, host: &str, ms: u64, mut dns: [SocketAddr; 2]| {
        let p = classify_route_policy(host, &s.tables);
        let hint = s
            .learning
            .lock()
            .unwrap()
            .rank(&p, now + Duration::from_millis(ms), &mut dns);
        assert!(hint.is_none());
        dns[0]
    };
    let cdn = "cdn.discordapp.com";
    let mirror = "media.discordapp.net";
    for scoped in [
        Session::media_only(local, "test"),
        Session::discord_client(local, "test"),
    ] {
        assert_eq!(first(&scoped, cdn, 0, [a, b]), a);
        assert_eq!(first(&scoped, mirror, 10, [b, a]), b);
        for ms in [50, 500, 1999] {
            assert_eq!(first(&scoped, cdn, ms, [b, a]), a);
            assert_eq!(first(&scoped, mirror, ms, [a, b]), b);
        }
        assert_eq!(first(&scoped, cdn, 2000, [a, b]), b);
        assert_eq!(first(&scoped, cdn, 2050, [c, a]), c);
    }
    assert_eq!(first(&ordinary, cdn, 0, [a, b]), a);
    assert_eq!(first(&ordinary, cdn, 1, [a, b]), b);
}

#[test]
fn scoped_gallery_accepts_only_the_two_media_authorities() {
    let s = Session::media_only("127.0.0.1:41411".parse().unwrap(), "test");
    for host in ["cdn.discordapp.com", "media.discordapp.net"] {
        assert!(matches!(
            s.route(&format!("{host}:443")),
            Request::Connect(_)
        ));
    }
    for target in [
        "discord.com:443",
        "gateway.discord.gg:443",
        "example.org:443",
        "media.discordapp.net.example.org:443",
        "foo.cdn.discordapp.com:443",
        "cdn.discordapp.com:80",
        "127.0.0.1:443",
        "chatgpt.com:443",
    ] {
        assert!(matches!(s.route(target), Request::Reject(_)), "{target}");
    }
}

#[test]
fn scoped_gallery_counts_extra_dials_separately_from_delivery() {
    for scoped in [false, true] {
        let s = if scoped {
            Session::media_only("127.0.0.1:41411".parse().unwrap(), "test")
        } else {
            session()
        };
        for first in [true, false, false, true] {
            s.media_candidate(first);
        }
        let stats = s.stats.lock().unwrap();
        let counts = (stats.media_requests, stats.media_candidates);
        assert_eq!(counts, if scoped { (2, 4) } else { (0, 0) });
        assert_eq!((stats.system_media, stats.local), (0, 0));
        assert_eq!(stats.media_hosts, [false; 2]);
    }
}

#[tokio::test]
async fn scoped_gallery_observes_two_empty_race_losers_on_loopback() {
    let s = Session::media_only("127.0.0.1:41411".parse().unwrap(), "test");
    let policy = s.classify("cdn.discordapp.com").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let mut peers = [1, 2, 3].map(|n| SocketAddr::from(([127, 0, 0, n], target.port())));
    let winner = peers[2];
    let connected = std::sync::Arc::new(tokio::sync::Barrier::new(3));
    let mut stream = crate::connect::connect_ranked(&policy, &s, &mut peers, |peer| {
        let connected = connected.clone();
        async move {
            let socket = TcpStream::connect(target).await?;
            // Hold the first two completions until the final candidate is
            // connected. No upstream bytes have been written on any socket.
            connected.wait().await;
            if peer != winner {
                std::future::pending::<()>().await;
            }
            Ok(socket)
        }
    })
    .await
    .unwrap();
    stream.write_all(b"x").await.unwrap();
    stream.shutdown().await.unwrap();
    let mut sizes = Vec::new();
    for _ in 0..3 {
        let mut bytes = Vec::new();
        let size = timeout(Duration::from_secs(2), async {
            let (mut socket, _) = listener.accept().await?;
            socket.read_to_end(&mut bytes).await
        })
        .await
        .unwrap()
        .unwrap();
        sizes.push(size);
    }
    sizes.sort_unstable();
    assert_eq!(sizes, [0, 0, 1]);
    let stats = s.stats.lock().unwrap();
    assert_eq!((stats.media_requests, stats.media_candidates), (1, 3));
    assert_eq!(stats.system_media, 0);
}

#[test]
fn scoped_gallery_requires_system_handoffs_for_both_hosts() {
    let s = Session::media_only("127.0.0.1:41411".parse().unwrap(), "test");
    for hosts in [[false, false], [true, false], [false, true], [true, true]] {
        *s.stats.lock().unwrap() = Stats {
            system_media: 4,
            local: 4,
            media_hosts: hosts,
            ..Stats::default()
        };
        let mut output = Vec::new();
        let mut diagnostics = Vec::new();
        let valid = s
            .report_gallery(true, true, &mut output, &mut diagnostics)
            .is_ok();
        assert_eq!(valid, hosts == [true, true]);
        if !valid {
            let [cdn, mirror] = hosts;
            assert_eq!(
                String::from_utf8(diagnostics).unwrap(),
                format!("gallery_render verified=true cdn_handoff={cdn} mirror_handoff={mirror}\n")
            );
        }
        assert!(String::from_utf8(output)
            .unwrap()
            .starts_with(&format!("paired_gallery={valid} ")));
    }
}

#[test]
fn scoped_gallery_separates_rendering_from_zero_exact_handoffs() {
    let s = Session::media_only("127.0.0.1:41411".parse().unwrap(), "test");
    s.stats.lock().unwrap().local = 14;
    for decoded in [false, true] {
        let (mut output, mut diagnostics) = (Vec::new(), Vec::new());
        assert!(s
            .report_gallery(decoded, true, &mut output, &mut diagnostics)
            .is_err());
        assert_eq!(
            output,
            b"paired_gallery=false system_media=0 local=14 geph=0 exit_ok=true\n"
        );
        if decoded {
            assert_eq!(
                diagnostics,
                b"gallery_render verified=true cdn_handoff=false mirror_handoff=false\n"
            );
        } else {
            assert!(diagnostics.is_empty());
        }
    }
}

fn session() -> Session {
    Session::new("127.0.0.1:41411".parse().unwrap(), "test", None)
}

#[test]
fn paired_gateway_fragmented_policy_only_extends_local_assets_for_paired_launches() {
    let session = session();
    for paired in [false, true] {
        assert_eq!(
            session.allow_fragmented("gateway.discord.gg", paired),
            paired
        );
        for host in ["cdn.discordapp.com", "media.discordapp.net"] {
            assert!(session.allow_fragmented(host, paired), "{host}");
        }
        for host in [
            "discord.com",
            "updates.discord.com",
            "gateway.discord.gg.example",
            "sub.gateway.discord.gg",
            "chatgpt.com",
            "www.youtube.com",
            "example.org",
        ] {
            assert!(!session.allow_fragmented(host, paired), "{host}");
        }
    }
}

// The relay sends these four handshake bytes in three records. Consume
// all 19 bytes before replying. Closing with unread input can reset
// Winsock before the reply reaches the relay, even after write_all.
async fn exchange_test_hello(client: &mut (impl AsyncWrite + Unpin), server: &mut TcpStream) {
    client
        .write_all(&[22, 3, 1, 0, 4, 1, 0, 0, 0])
        .await
        .unwrap();
    let mut flight = [0; 19];
    server.read_exact(&mut flight).await.unwrap();
    assert_eq!(
        flight,
        [22, 3, 1, 0, 1, 1, 22, 3, 1, 0, 1, 0, 22, 3, 1, 0, 2, 0, 0]
    );
}

async fn pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (client, server) = tokio::join!(
        TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept()
    );
    (client.unwrap(), server.unwrap().0)
}

#[cfg(all(windows, feature = "system-preview"))]
#[tokio::test]
async fn media_observer_preserves_the_stream_and_publishes_only_on_drop() {
    let mut s = session();
    assert!(s.media_trace.is_none());
    s.media_trace = Some(Default::default());
    let (mut client, mut peer) = pair().await;
    let (reader, _writer) = client.split();
    let mut reader = socket_observer::Observed::new(reader, s.media_trace.as_ref());
    peer.write_all(b"fixture").await.unwrap();
    peer.shutdown().await.unwrap();
    let mut buf = vec![];
    reader.read_to_end(&mut buf).await.unwrap();
    assert_eq!(buf, b"fixture");
    assert!(s.media_observation().is_none());
    drop(reader);
    let (trace, forwarded) = s.media_observation().unwrap();
    assert!(trace.starts_with("TCP last_data "));
    assert!(trace.contains("\nTCP reader_end "));
    assert!(trace.ends_with(" end_peek=skipped socket_end=eof read=7"));
    assert_eq!(s.media_socket_error(), None);
    assert!(!trace.contains("fixture"));
    assert_eq!(forwarded, 0);
}

#[cfg(all(windows, feature = "system-preview"))]
#[tokio::test]
async fn media_observer_distinguishes_peer_reset_from_dropped_pending_read() {
    for reset in [false, true] {
        let mut s = session();
        s.media_trace = Some(Default::default());
        let (mut client, mut peer) = pair().await;
        let (reader, _writer) = client.split();
        let mut reader = socket_observer::Observed::new(reader, s.media_trace.as_ref());
        peer.write_all(b"fixture").await.unwrap();
        reader.read_exact(&mut [0; 7]).await.unwrap();
        if reset {
            socket2::SockRef::from(&peer)
                .set_linger(Some(Duration::ZERO))
                .unwrap();
            drop(peer);
            let error = timeout(Duration::from_secs(2), reader.read_u8())
                .await
                .unwrap()
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
            drop(reader);
            assert_eq!(s.media_socket_error(), Some(error.kind()));
            let (trace, _) = s.media_observation().unwrap();
            let code = error.raw_os_error().expect("native Winsock error");
            assert!(trace.ends_with(&format!(
                " end_peek=skipped socket_end=ConnectionReset os_code={code} read=7"
            )));
        } else {
            assert!(timeout(Duration::from_millis(50), reader.read_u8())
                .await
                .is_err());
            drop(reader);
            assert_eq!(s.media_socket_error(), None);
            let (trace, _) = s.media_observation().unwrap();
            assert!(trace.ends_with(" end_peek=would_block socket_end=unobserved read=7"));
        }
    }
}

#[cfg(all(windows, feature = "system-preview"))]
#[tokio::test]
async fn media_observer_final_peek_preserves_pending_data_and_distinguishes_fin() {
    for (send, expected) in [(true, "readable"), (false, "eof")] {
        let mut s = session();
        s.media_trace = Some(Default::default());
        let (mut client, mut peer) = pair().await;
        if send {
            peer.write_all(b"fixture").await.unwrap();
        }
        peer.shutdown().await.unwrap();
        let pending = timeout(Duration::from_secs(2), client.peek(&mut [0]))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pending, usize::from(send));
        let (reader, _) = client.split();
        drop(socket_observer::Observed::new(
            reader,
            s.media_trace.as_ref(),
        ));
        let (trace, _) = s.media_observation().unwrap();
        assert!(trace.ends_with(&format!(
            " end_peek={expected} socket_end=unobserved read=0"
        )));
        assert!(!trace.contains("fixture"));
        assert_eq!(s.media_socket_error(), None);
        let mut buf = vec![];
        client.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, if send { &b"fixture"[..] } else { &[] });
    }
}

#[test]
fn short_login_first_flight_keeps_longer_clients_and_other_strategies_unchanged() {
    let s = session();
    let mut login = s.classify("discord.com").unwrap();
    for (bytes, paced) in [(468, true), (512, true), (513, false), (1600, false)] {
        assert_eq!(pace_header(&login, 5, bytes), paced);
    }
    for cap in [16, 64] {
        assert!(!pace_header(&login, cap, 468));
    }
    for host in [
        "discord.com.example.org",
        "www.discord.com",
        "voice.discord.media",
        "youtube.com",
    ] {
        assert!(!pace_header(&s.classify(host).unwrap(), 5, 468));
    }
    login.route_class = RouteClass::DirectFirst;
    assert!(!pace_header(&login, 5, 468));
}

#[test]
fn pace_only_the_verified_local_discord_origins() {
    let s = session();
    for host in [
        "updates.discord.com",
        "gateway.discord.gg",
        "cdn.discordapp.com",
        "MEDIA.DISCORDAPP.NET",
    ] {
        let mut policy = s.classify(host).unwrap();
        assert!(pace_header(&policy, 5, 1600), "{host}");
        for cap in [16, 64] {
            assert_eq!(
                pace_header(&policy, cap, 1600),
                !matches!(host, "updates.discord.com" | "gateway.discord.gg"),
                "{host}"
            );
        }
        let peers = [
            "1.1.1.1:443".parse().unwrap(),
            "8.8.8.8:443".parse().unwrap(),
        ];
        assert!(!cold::eligible(&policy, &peers), "{host}");
        policy.route_class = RouteClass::DirectFirst;
        assert!(!pace_header(&policy, 5, 1600));
    }
    for host in [
        "discord.com",
        "gateway.discord.gg.example.org",
        "other.discord.gg",
        "voice.discord.media",
        "cdn.discordapp.com.example.org",
        "media.discordapp.net.example.org",
        "www.youtube.com",
    ] {
        assert!(!pace_header(&s.classify(host).unwrap(), 5, 1600), "{host}");
    }
}

#[test]
fn only_public_https_names_on_supported_routes() {
    let s = session();
    for host in [
        "github.com",
        "example.com",
        "www.testglider.com",
        "www.google.com",
        "updates.discord.com",
        "i.ytimg.com",
        "cdn.discordapp.com",
        "discord.com",
        "gateway.discord.gg",
        "www.youtube.com",
        "r1.googlevideo.com",
    ] {
        assert_eq!(
            s.route(&format!("{host}:443")),
            Request::Connect(classify_route_policy(host, &s.tables)),
            "{host}"
        );
    }
    assert_eq!(s.route("chatgpt.com:443"), Request::Reject("geph_off"));
    for target in [
        "example.com:80",
        "local:443",
        "user@example.org:443",
        "127.0.0.1:443",
        "[::1]:443",
        "test.localhost:443",
        "work.local:443",
        "foo.home.arpa:443",
        "127.1:443",
        "example.com.:443",
    ] {
        assert_eq!(s.route(target), Request::Reject("target"));
    }
}

#[test]
fn transparent_classification_never_assumes_geph_is_enabled() {
    let s = session();
    assert_eq!(
        s.classify("ChatGPT.com"),
        Some(classify_route_policy("chatgpt.com", &s.tables))
    );
    assert_eq!(s.route("chatgpt.com:443"), Request::Reject("geph_off"));
    for invalid in [
        "localhost",
        "127.0.0.1",
        "discord.com:443",
        "discord.com/",
        "x.home.arpa",
    ] {
        assert!(s.classify(invalid).is_none());
    }
}

#[tokio::test]
async fn transparent_client_starts_at_tls_and_receives_no_proxy_headers() {
    let s = session();
    let policy = s.classify("discord.com").unwrap();
    let (mut client, inbound) = tokio::io::duplex(1024);
    let (outbound, mut server) = pair().await;
    let mut hello = vec![22, 3, 1, 0, 100, 1, 0, 0, 96];
    hello.resize(105, 0);
    let reply = [22, 3, 3, 0, 2, 2, 1];
    timeout(Duration::from_secs(3), async {
        tokio::join!(
            s.relay_tls(inbound, outbound, &policy),
            async {
                client.write_all(&hello).await.unwrap();
                client.shutdown().await.unwrap();
                let mut bytes = Vec::new();
                client.read_to_end(&mut bytes).await.unwrap();
                assert_eq!(bytes, reply);
            },
            async {
                let mut bytes = Vec::new();
                server.read_to_end(&mut bytes).await.unwrap();
                assert_eq!(bytes.len(), hello.len() + 10);
                assert_eq!(&bytes[..5], &[22, 3, 1, 0, 5]);
                server.write_all(&reply).await.unwrap();
                server.shutdown().await.unwrap();
            }
        );
    })
    .await
    .unwrap();
    let stats = s.stats.lock().unwrap();
    assert_eq!((stats.opened, stats.local, stats.geph), (1, 1, 0));
}

#[test]
fn rejects_ambiguous_or_extra_input() {
    let s = session();
    let start = "CONNECT EXAMPLE.com:443 HTTP/1.1\r\n";
    let host = "Host: example.com:443\r\n";
    assert_eq!(
        s.parse(format!("{start}{host}\r\n").as_bytes()),
        Some(Request::Connect(classify_route_policy(
            "example.com",
            &s.tables
        )))
    );
    for suffix in [
        "\r\n",
        "Host: x.com:443\r\n\r\n",
        &format!("{host}{host}\r\n"),
        &format!("{host}Content-Length: 0\r\n\r\n"),
        &format!("{host}Transfer-Encoding: chunked\r\n\r\n"),
        &format!("{host}\r\nx"),
    ] {
        assert_eq!(s.parse(format!("{start}{suffix}").as_bytes()), None);
    }
}

async fn request(s: &Session, req: &str) -> Vec<u8> {
    let (mut client, peer) = pair().await;
    let (_, result) = tokio::join!(s.handle(peer), async {
        let mut result = Vec::new();
        for part in req.as_bytes().chunks(7) {
            client.write_all(part).await.unwrap();
        }
        client.read_to_end(&mut result).await.unwrap();
        result
    });
    result
}

#[tokio::test(flavor = "current_thread")]
async fn local_page_is_scoped_and_reports_denials_without_history() {
    let s = session();
    for (path, host) in [
        ("/whatever/", "127.0.0.1:41411"),
        ("/test/", "other.example"),
        ("/test/status.json?extra", "127.0.0.1:41411"),
    ] {
        let response = request(&s, &format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n")).await;
        assert!(response.starts_with(b"HTTP/1.1 404"));
    }
    let page = request(&s, "GET /test/ HTTP/1.1\r\nHost: 127.0.0.1:41411\r\n\r\n").await;
    let text = std::str::from_utf8(&page).unwrap();
    assert!(
        text.contains("Referrer-Policy: no-referrer")
            && text.contains("Slipstream Browser Preview")
    );
    let denied = request(
        &s,
        "CONNECT chatgpt.com:443 HTTP/1.1\r\nHost: chatgpt.com:443\r\n\r\n",
    )
    .await;
    assert!(denied.starts_with(b"HTTP/1.1 403"));
    let status = request(
        &s,
        "GET /test/status.json HTTP/1.1\r\nHost: 127.0.0.1:41411\r\n\r\n",
    )
    .await;
    let json = std::str::from_utf8(&status)
        .unwrap()
        .split_once("\r\n\r\n")
        .unwrap()
        .1;
    assert!(!json.contains("chatgpt"));
    let value: serde_json::Value = serde_json::from_str(json).unwrap();
    assert_eq!(value["last_error"], "geph_off");
    assert_eq!(value["unsupported"], 1);
    assert_eq!(value["opened"], 0);
}

#[tokio::test(flavor = "current_thread")]
async fn drains_large_download_after_client_half_close() {
    let s = session();
    let (mut client, inbound) = pair().await;
    let (outbound, mut server) = pair().await;
    let policy = classify_route_policy("github.com", &s.tables);
    let bytes = vec![0xa7; 512 * 1024 + 17];
    timeout(Duration::from_secs(6), async {
        tokio::join!(
            s.tunnel(inbound, outbound, &policy),
            async {
                let mut response = Vec::new();
                client.write_all(b"request").await.unwrap();
                client.shutdown().await.unwrap();
                client.read_to_end(&mut response).await.unwrap();
                assert_eq!(
                    response.strip_prefix(b"HTTP/1.1 200 Connection Established\r\n\r\n"),
                    Some(bytes.as_slice())
                );
            },
            async {
                let mut input = Vec::new();
                server.read_to_end(&mut input).await.unwrap();
                assert_eq!(input, b"request");
                server.write_all(&bytes).await.unwrap();
                server.shutdown().await.unwrap();
            }
        );
    })
    .await
    .unwrap();
    let stats = s.stats.lock().unwrap();
    assert_eq!(
        (stats.opened, stats.active, stats.failed, stats.received),
        (1, 0, 0, bytes.len() as u64)
    );
}

#[test]
fn more_uploads_do_not_postpone_first_response_deadline() {
    let mut p = Progress::default();
    p.record(false);
    let deadline = p.deadline();
    p.record(false);
    assert_eq!(p.deadline(), deadline);
    p.record(true);
    assert!(p.deadline() > deadline);
    p.record(false);
    assert!(p.deadline() > deadline);
}

// curl can finish (or hit its own deadline) while the remote peer keeps
// its half of the tunnel open. Keep both outcomes for the failure report.
async fn observe_transfer<T>(
    client: impl std::future::Future<Output = T>,
    relay: impl std::future::Future<Output = ()>,
    budget: Duration,
) -> (Option<T>, bool) {
    let (client, relay) = tokio::join!(timeout(budget, client), timeout(budget, relay));
    (client.ok(), relay.is_ok())
}

#[tokio::test(flavor = "current_thread")]
async fn stalled_peer_preserves_client_result() {
    let result = observe_transfer(
        std::future::ready((28, 17_898)),
        std::future::pending(),
        Duration::ZERO,
    )
    .await;
    assert_eq!(result, (Some((28, 17_898)), false));
}

// Manual public-site check, separate from offline CI. Windows requires the
// child PID. The host test only accepts a single fixed CONNECT target.
#[tokio::test(flavor = "current_thread")]
#[ignore = "opens three public HTTPS pages via the preview relay"]
async fn public_https_pages() {
    check_public(&[
        ("https://example.com/", "Example Domain"),
        ("https://github.com/", "GitHub"),
        ("https://www.testglider.com/en", "TestGlider"),
    ])
    .await;
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "opens YouTube and Discord over public HTTPS without authentication"]
async fn public_media_pages() {
    check_public(MEDIA).await;
}

const MEDIA: &[(&str, &str)] = &[
    ("https://www.youtube.com/", "YouTube"),
    ("https://discord.com/login", "Discord"),
];

#[cfg(windows)]
#[tokio::test(flavor = "current_thread")]
#[ignore = "renders the public Discord sign-in form in a fresh headless browser"]
async fn public_discord_render() {
    assert!(check_discord(1, DiscordPage::Login).await);
}

#[cfg(windows)]
#[tokio::test(flavor = "current_thread")]
#[ignore = "loads three public images in a fresh browser without a Discord account"]
async fn public_discord_avatars() {
    assert!(check_discord(1, DiscordPage::Avatars).await);
}

#[cfg(windows)]
#[tokio::test(flavor = "current_thread")]
#[ignore = "renders twelve public Discord stickers in a fresh browser without signing in"]
async fn public_discord_stickers() {
    assert!(check_discord(1, DiscordPage::Stickers).await);
}

#[cfg(windows)]
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires an active paired system media trial and two public animation proofs"]
async fn public_discord_system_gallery() {
    crate::run(crate::options(["--check-discord-gallery".into()].into_iter()).unwrap())
        .await
        .unwrap();
}

#[cfg(windows)]
#[tokio::test(flavor = "current_thread")]
#[ignore = "renders public images after forcing both local fallback modes"]
async fn public_discord_avatars_after_failure() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let session = std::sync::Arc::new(Session::new(
        listener.local_addr().unwrap(),
        &crate::random_id().unwrap(),
        None,
    ));
    let policy = session.classify("cdn.discordapp.com").unwrap();
    let mut passed = 0;
    for cap in [64, 16] {
        {
            let now = Instant::now();
            let mut book = session.learning.lock().unwrap();
            for _ in 0..3 {
                let ticket = book.begin(&policy, now).unwrap();
                if ticket.mode.cap() == Some(cap) {
                    break;
                }
                book.finish(&policy, ticket, Outcome::Failure, now, Transport::default());
            }
            assert_eq!(book.begin(&policy, now).unwrap().mode.cap(), Some(cap));
        }
        *session.stats.lock().unwrap() = Stats::default();
        passed += usize::from(render_discord(&listener, &session, DiscordPage::Avatars).await);
    }
    assert_eq!(passed, 2);
}

#[cfg(windows)]
use crate::browser::DiscordPage;

#[cfg(windows)]
#[tokio::test(flavor = "current_thread")]
#[ignore = "opens the public app entry in a new browser and checks its sign-in form"]
async fn public_discord_app() {
    assert!(check_discord(1, DiscordPage::App).await);
}

#[cfg(windows)]
#[tokio::test(flavor = "current_thread")]
#[ignore = "public updater origin in Edge, no installation identifiers or manifest requests"]
async fn public_discord_update_origin() {
    assert!(check_discord(1, DiscordPage::Updater).await);
}

#[cfg(windows)]
#[tokio::test(flavor = "current_thread")]
#[ignore = "up to three fresh renders reusing only the relay's in-memory route history"]
async fn public_discord_recovery() {
    assert!(check_discord(3, DiscordPage::Login).await);
}

#[cfg(windows)]
async fn check_discord(limit: usize, page: DiscordPage) -> bool {
    use std::sync::Arc;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local = listener.local_addr().unwrap();
    let session = Arc::new(Session::new(local, &crate::random_id().unwrap(), None));
    for pass in 1..=limit {
        println!("render {pass}/{limit}");
        *session.stats.lock().unwrap() = Stats::default();
        if render_discord(&listener, &session, page).await {
            return true;
        }
        if session.stats.lock().unwrap().switches == 0 {
            break;
        }
    }
    false
}

#[cfg(windows)]
async fn render_discord(
    listener: &TcpListener,
    session: &std::sync::Arc<Session>,
    page: DiscordPage,
) -> bool {
    use std::io::Read;
    use tokio::task::JoinSet;
    let local = listener.local_addr().unwrap();
    let mut browser = crate::browser::discord_render(local.port(), page).unwrap();
    let pid = browser.child.id();
    let mut tasks = JoinSet::new();
    let stdout = browser.child.stdout.take().unwrap();
    let read = tokio::task::spawn_blocking(move || {
        let mut bytes = Vec::new();
        stdout
            .take(8 * 1024 * 1024)
            .read_to_end(&mut bytes)
            .unwrap();
        let html = String::from_utf8_lossy(&bytes);
        (
            bytes.len(),
            html.contains("<input") && html.contains("type=\"password\"") && html.contains("<form"),
            // This public root currently returns a nine-byte text/plain 404.
            // An Edge error page also contains text, but not the expected body.
            html.contains(">Not Found</pre>"),
            html.matches("alt=\"256\"").count(),
            html.matches("alt=\"160x160\"").count(),
            html.matches("alt=\"failed\"").count(),
            html.matches("alt=\"pending\"").count(),
            ["hello", "pending", "opened", "error", "timeout", "other"]
                .into_iter()
                .find(|state| html.contains(&format!("data-voice=\"{state}\""))),
        )
    });
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    let deadline = Instant::now() + Duration::from_secs(60);
    let status = loop {
        tokio::select! {
            _=tick.tick()=>{
                if let Some(exit)=browser.child.try_wait().unwrap() { break exit.success(); }
                if Instant::now() >= deadline {
                    browser.child.kill().unwrap();
                    browser.child.wait().unwrap();
                    break false
                }
            }
            Some(r)=tasks.join_next(), if !tasks.is_empty()=>r.unwrap(),
            pair=listener.accept()=>{
                let (socket, peer)=pair.unwrap();
                let shared=session.clone();
                tasks.spawn(async move {
                    if matches!(timeout(Duration::from_secs(10),socket.peek(&mut [0])).await,Ok(Ok(1))) &&
                        tokio::task::spawn_blocking(move || crate::owner::belongs_to_browser(peer,local,pid)).await.unwrap() {
                        shared.handle(socket).await
                    }
                });
            }
        }
    };
    tasks.shutdown().await;
    browser.cleanup().unwrap();
    let (size, form, origin, images, stickers, failed, pending, voice) = read.await.unwrap();
    let s = session.stats.lock().unwrap();
    if matches!(page, DiscordPage::Voice(_)) {
        println!(
            "voice={voice:?} exit_ok={status} received={} local={} voice_opens={} geph={} error={:?}",
            s.received, s.local, s.voice_opens, s.geph, s.last_error
        );
        // Chromium may make an additional speculative connection.
        return status
            && voice == Some("hello")
            && s.local > 0
            && s.voice_opens == s.local
            && s.received > 0
            && s.geph == 0;
    }
    if matches!(page, DiscordPage::Stickers | DiscordPage::Avatars) {
        println!("system_media={}", s.system_media);
    }
    if page == DiscordPage::Stickers {
        println!(
            "stickers={stickers}/12 failed={failed} pending={pending} exit_ok={status} local={} geph={} error={:?}",
            s.local, s.geph, s.last_error
        );
        return status
            && stickers == 12
            && failed == 0
            && pending == 0
            && s.local > 0
            && s.geph == 0;
    }
    if page == DiscordPage::Avatars {
        println!(
            "avatars={images}/3 exit_ok={status} dom_bytes={size} local={} geph={} error={:?}",
            s.local, s.geph, s.last_error
        );
        return status && images == 3 && s.local > 0 && s.geph == 0;
    }
    if page == DiscordPage::Updater {
        println!(
            "updater_origin={origin} exit_ok={status} dom_bytes={size} local={} geph={} error={:?}",
            s.local, s.geph, s.last_error
        );
        return status && origin && s.local > 0 && s.geph == 0;
    }
    println!("exit_ok={status} dom_bytes={size} form={form} relay={} opened={} local={} geph={} switches={} error={:?}",s.received,s.opened,s.local,s.geph,s.switches,s.last_error);
    status && form && s.local > 0 && s.geph == 0
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "separate diagnostic: at most three fresh GETs per public page on learned mode changes"]
async fn public_media_recovery() {
    check_attempts(MEDIA, 3).await;
}

async fn check_public(pages: &[(&str, &str)]) {
    check_attempts(pages, 1).await;
}

const CATALOG: &str = "https://discord.com/api/v10/sticker-packs";

fn catalog_complete(bytes: &[u8]) -> bool {
    let Ok(doc) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return false;
    };
    doc["sticker_packs"].as_array().is_some_and(|packs| {
        packs.iter().any(|pack| {
            pack["stickers"]
                .as_array()
                .is_some_and(|items| items.iter().any(|item| item["id"] == "749054660769218631"))
        })
    })
}

#[test]
fn catalog_requires_complete_json_and_the_public_wave_entry() {
    let valid = br#"{"sticker_packs":[{"stickers":[{"id":"749054660769218631"}]}]}"#;
    assert!(catalog_complete(valid));
    assert!(!catalog_complete(&valid[..valid.len() - 1]));
    assert!(!catalog_complete(
        br#"{"sticker_packs":[{"id":"749054660769218631"}]}"#
    ));
    assert!(!catalog_complete(br#"{"sticker_packs":[]}"#));
}

#[tokio::test]
#[ignore = "two public sticker catalog transfers through independent local relays"]
async fn public_discord_sticker_catalog() {
    // Same host as the UI. Deliberately run both cases even if one fails.
    let (a, b) = tokio::join!(
        check_transfers(&[(CATALOG, "sticker_packs")], 1, true),
        check_transfers(&[(CATALOG, "sticker_packs")], 1, false)
    );
    assert!(
        a.is_empty() && b.is_empty(),
        "catalog failures compressed={a:?} identity={b:?}"
    );
}

#[cfg(windows)]
#[tokio::test]
#[ignore = "one public catalog check per address for up to five discord.com IPv4 answers"]
async fn public_discord_catalog_origins() {
    use std::{
        path::PathBuf,
        process::{Command, Stdio},
    };
    let curl = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join(r"System32\curl.exe");
    let addrs = crate::connect::resolve("discord.com.".into(), true)
        .await
        .unwrap();
    let peers = addrs
        .into_iter()
        .filter(SocketAddr::is_ipv4)
        .take(5)
        .collect::<Vec<_>>();
    assert!(!peers.is_empty());
    let total = peers.len();
    let mut passed = 0;
    for (index, peer) in peers.into_iter().enumerate() {
        let local = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bound = local.local_addr().unwrap();
        let s = Session::new(bound, "unused", None);
        let child = Command::new(&curl)
            .args([
                "-q",
                "--compressed",
                "--silent",
                "--fail",
                "--noproxy",
                "nonmatch.invalid",
                "--max-time",
                "8",
                "--max-filesize",
                "4194304",
                "--proxy",
                &format!("http://{bound}"),
                CATALOG,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        let proc = tokio::task::spawn_blocking(move || child.wait_with_output().unwrap());
        let start = Instant::now();
        let (mut client, source) = timeout(Duration::from_secs(3), local.accept())
            .await
            .unwrap()
            .unwrap();
        drop(local);
        assert!(source.ip().is_loopback());
        let req = timeout(Duration::from_secs(2), read_header(&mut client))
            .await
            .unwrap()
            .unwrap();
        assert!(crate::owner::belongs_to_browser(source, bound, pid));
        assert!(
            matches!(s.parse(&req),Some(Request::Connect(p)) if crate::adaptive::discord_origin(&p))
        );
        let Ok(Ok(server)) = timeout(Duration::from_secs(3), TcpStream::connect(peer)).await else {
            drop(client);
            let _ = proc.await;
            eprintln!("origin {} TCP open failed", index + 1);
            continue;
        };
        server.set_nodelay(true).unwrap();
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();

        let policy = s.classify("discord.com").unwrap();
        let failures = AtomicU64::default();
        let (result, drained) = observe_transfer(
            proc,
            s.relay_trial(client, server, &policy, &failures, TrialPath::Ordinary),
            Duration::from_secs(11),
        )
        .await;
        let result = result.unwrap().unwrap();
        let valid = catalog_complete(&result.stdout);
        let errs = failures.load(Ordering::Relaxed);
        eprintln!(
            "origin {} exit={:?} decoded={} valid={} drained={} errors={} ms={}",
            index + 1,
            result.status.code(),
            result.stdout.len(),
            valid,
            drained,
            errs,
            start.elapsed().as_millis()
        );
        if valid && result.status.success() && drained && errs == 0 {
            passed += 1;
        }
    }
    assert_eq!(passed, total);
}

async fn check_attempts(pages: &[(&str, &str)], limit: usize) {
    let failures = check_transfers(pages, limit, false).await;
    assert!(failures.is_empty(), "Failed public pages: {failures:?}");
}

async fn check_transfers<'a>(
    pages: &[(&'a str, &str)],
    limit: usize,
    compressed: bool,
) -> Vec<&'a str> {
    use std::{
        path::PathBuf,
        process::{Command, Stdio},
    };
    #[cfg(not(windows))]
    let curl = PathBuf::from("/usr/bin/curl");
    let mut failures = Vec::new();
    #[cfg(windows)]
    let curl = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join(r"System32\curl.exe");
    'page: for &(url, marker) in pages {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = listener.local_addr().unwrap();
        let session = Session::new(local, "unused", None);
        for attempt in 1..=limit {
            *session.stats.lock().unwrap() = Stats::default();
            let mut cmd = Command::new(&curl);
            cmd.arg("-q");
            if compressed {
                cmd.arg("--compressed");
            }
            let child = cmd
                .args([
                    "--silent",
                    "--show-error",
                    "--fail",
                    "--noproxy",
                    "nonmatch.invalid",
                    "--max-time",
                    "25",
                    "--max-filesize",
                    "4194304",
                    "--proxy",
                    &format!("http://{local}"),
                    url,
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            #[cfg(windows)]
            let pid = child.id();
            let output = tokio::task::spawn_blocking(move || child.wait_with_output().unwrap());
            let serve = async {
                let (socket, peer) = listener.accept().await.unwrap();
                assert!(peer.ip().is_loopback());
                #[cfg(windows)]
                {
                    socket.peek(&mut [0]).await.unwrap();
                    assert!(crate::owner::belongs_to_browser(peer, local, pid));
                }
                #[cfg(not(windows))]
                {
                    let expected = url.split('/').nth(2).unwrap();
                    let mut header = vec![0; MAX_HEADER];
                    loop {
                        let n = socket.peek(&mut header).await.unwrap();
                        assert!(n > 0 && n < MAX_HEADER);
                        if header[..n].windows(4).any(|s| s == b"\r\n\r\n") {
                            assert_eq!(
                                session.parse(&header[..n]),
                                Some(Request::Connect(classify_route_policy(
                                    expected,
                                    &session.tables
                                )))
                            );
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                }
                session.handle(socket).await
            };
            let (output, drained) = observe_transfer(output, serve, Duration::from_secs(30)).await;
            let stats = session.stats.lock().unwrap();
            let Some(Ok(output)) = output else {
                println!(
                    "{url} curl result unavailable relay={} opened={} drained={drained} error={:?}",
                    stats.received, stats.opened, stats.last_error
                );
                failures.push(url);
                continue 'page;
            };
            println!(
                "{url} compressed={compressed} attempt={attempt} exit={:?} body={} relay={} opened={} local={} geph={} switches={} drained={drained} error={:?}",
                output.status.code(),
                output.stdout.len(),
                stats.received,
                stats.opened,
                stats.local,
                stats.geph,
                stats.switches,
                stats.last_error
            );
            if !output.status.success()
                || !drained
                || stats.opened != 1
                || stats.geph != 0
                || (matches!(
                    url,
                    "https://www.youtube.com/" | "https://discord.com/login" | CATALOG
                ) && stats.local != 1)
                || stats.received == 0
                || (!compressed && stats.received < output.stdout.len() as u64)
                || (url == CATALOG && !catalog_complete(&output.stdout))
                || !String::from_utf8_lossy(&output.stdout).contains(marker)
            {
                if attempt < limit && stats.switches == 1 && stats.geph == 0 && drained {
                    continue;
                }
                failures.push(url);
            }
            break;
        }
    }
    failures
}

#[tokio::test]
async fn server_truncation_moves_only_the_next_connection_to_another_local_mode() {
    let s = session();
    let policy = classify_route_policy("www.youtube.com", &s.tables);
    for first_len in [64u8, 16] {
        let (mut client, inbound) = pair().await;
        let (outbound, mut server) = pair().await;
        let mut hello = vec![22, 3, 1, 0, 150, 1, 0, 0, 146];
        hello.resize(155, 0);
        timeout(Duration::from_secs(3), async {
            tokio::join!(
                s.tunnel(inbound, outbound, &policy),
                async {
                    let head = read_header(&mut client).await.unwrap();
                    assert!(head.starts_with(b"HTTP/1.1 200"));
                    for chunk in hello.chunks(7) {
                        client.write_all(chunk).await.unwrap();
                    }
                    let mut data = Vec::new();
                    client.read_to_end(&mut data).await.unwrap();
                    assert_eq!(data, [22, 3, 3, 0, 9, 2]);
                    client.shutdown().await.unwrap();
                },
                async {
                    // Exactly one initial handshake, then an incomplete server record.
                    let mut bytes = vec![0; hello.len() + 10];
                    server.read_exact(&mut bytes).await.unwrap();
                    assert_eq!(&bytes[..5], &[22, 3, 1, 0, first_len]);
                    server.write_all(&[22, 3, 3, 0, 9, 2]).await.unwrap();
                    server.shutdown().await.unwrap();
                    assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
                }
            );
        })
        .await
        .unwrap();
    }
    assert_eq!(s.relay_ends().partial_eof, 2);
    let stats = s.stats.lock().unwrap();
    assert_eq!(
        (
            stats.opened,
            stats.local,
            stats.switches,
            stats.geph,
            stats.failed
        ),
        (2, 2, 2, 0, 2)
    );
    assert_eq!(stats.active, 0);
}

#[tokio::test]
async fn cancelled_browser_preconnection_does_not_demote_the_host() {
    let s = session();
    let policy = classify_route_policy("cdn.discordapp.com", &s.tables);
    let (mut client, inbound) = pair().await;
    let (outbound, mut server) = pair().await;
    timeout(Duration::from_secs(3), async {
        tokio::join!(s.tunnel(inbound, outbound, &policy), async {
            assert!(read_header(&mut client)
                .await
                .unwrap()
                .starts_with(b"HTTP/1.1 200"));
            client.shutdown().await.unwrap();
            assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
            server.shutdown().await.unwrap();
        });
    })
    .await
    .unwrap();
    assert_eq!(s.relay_ends().unused, 1);
    let stats = s.stats.lock().unwrap();
    assert_eq!((stats.switches, stats.failed, stats.active), (0, 0, 0));
}

#[test]
fn relay_ends_count_one_signal_without_promoting_a_record_boundary() {
    let mut ends = RelayEnds::default();
    let mut p = Progress::default();
    p.record(false);
    p.server_first = true;
    p.server_eof = true;
    ends.observe(&p, None);
    p.record(true);
    p.downstream.record(&[23, 3, 3, 0, 2, 1]);
    ends.observe(&p, Some(io::ErrorKind::BrokenPipe));
    p.server_eof = false;
    p.download_failed = true;
    p.server_failed = true;
    ends.observe(&p, Some(io::ErrorKind::TimedOut));
    p.read_gap_expired = true;
    ends.observe(&p, Some(io::ErrorKind::TimedOut));
    p.read_gap_expired = false;
    ends.observe(&p, Some(io::ErrorKind::ConnectionReset));
    p.server_failed = false;
    ends.observe(&p, Some(io::ErrorKind::TimedOut));
    ends.observe(&p, Some(io::ErrorKind::BrokenPipe));
    p.download_failed = false;
    p.downstream.record(&[2]);
    ends.observe(&p, None);
    assert_eq!(
        ends,
        RelayEnds {
            record_timeout: 1,
            socket_record_timeout: 1,
            partial_eof: 1,
            empty_eof: 1,
            upstream_read: 1,
            delivery_timeout: 1,
            delivery_error: 1,
            ..Default::default()
        }
    );

    let s = session();
    s.stats.lock().unwrap().active = 1;
    // Cancelling in the middle of a record is not itself proof of EOF.
    let mut pending = Progress::default();
    pending.record(true);
    pending.downstream.record(&[23, 3, 3, 0, 9, 1]);
    drop(ActiveRelay {
        #[cfg(feature = "media-engine")]
        session_gateway: false,
        stats: &s.stats,
        progress: Mutex::new(pending),
    });
    assert_eq!(
        s.relay_ends(),
        RelayEnds {
            cancelled: 1,
            ..Default::default()
        }
    );
    let stats = s.stats.lock().unwrap();
    assert_eq!((stats.active, stats.failed), (0, 0));
    assert!(serde_json::to_value(&*stats).unwrap().get("ends").is_none());
}

#[test]
fn short_record_gap_only_during_early_discord_download() {
    let s = session();
    let discord = s.classify("discord.com").unwrap();
    let mut data = records::Downstream::default();
    assert_eq!(record_gap(&discord, &data), None);
    // First record occupies 16 KiB including its header. The second
    // needs two more bytes when the total crosses the 32 KiB limit.
    let mut record = vec![23, 3, 3, 0x3f, 0xfb];
    record.resize(16 * 1024, 0);
    data.record(&record);
    assert_eq!(record_gap(&discord, &data), None);
    record[4] += 2;
    data.record(&record);
    assert_eq!(data.bytes, 32 * 1024);
    assert_eq!(record_gap(&discord, &data), Some(Duration::from_secs(3)));
    for host in ["www.youtube.com", "example.org", "chatgpt.com"] {
        assert_eq!(
            record_gap(&s.classify(host).unwrap(), &data),
            Some(RECORD_GAP)
        );
    }
    data.record(&[0]);
    assert_eq!(record_gap(&discord, &data), Some(RECORD_GAP));
    data.record(&[0]);
    assert_eq!(record_gap(&discord, &data), None);
}

#[cfg(feature = "media-engine")]
async fn login_reply_then_reset(
    s: &Session,
    sockets: (TcpStream, TcpStream),
    failures: &AtomicU64,
    path: LoginPath,
    len: usize,
) {
    let policy = s.classify("discord.com").unwrap();
    let (mut client, inbound) = tokio::io::duplex(256);
    let (outbound, mut server) = sockets;
    let reply = &[23, 3, 3, 0, 1, 1, 23, 3, 3, 0, 2, 1][..len];
    timeout(Duration::from_secs(4), async {
        tokio::join!(
            s.relay_trial(inbound, outbound, &policy, failures, TrialPath::Login(path)),
            async {
                exchange_test_hello(&mut client, &mut server).await;
                server.write_all(reply).await.unwrap();
                let mut delivered = vec![0; len];
                client.read_exact(&mut delivered).await.unwrap();
                assert_eq!(delivered, reply);
                socket2::SockRef::from(&server)
                    .set_linger(Some(Duration::ZERO))
                    .unwrap();
                drop(server);
            }
        );
    })
    .await
    .unwrap();
}

#[cfg(feature = "media-engine")]
#[tokio::test]
async fn original_login_reset_cannot_revoke_a_verified_peer_on_the_same_socket_address() {
    for (path, preserve) in [(LoginPath::OuterEch, true), (LoginPath::Preferred, false)] {
        let s = session();
        let policy = s.classify("discord.com").unwrap();
        let failures = AtomicU64::new(0);
        let sockets = pair().await;
        let peer = sockets.0.peer_addr().unwrap();
        let preference = || {
            s.learning
                .lock()
                .unwrap()
                .rank(&policy, Instant::now(), &mut [peer])
        };
        let ticket = s
            .learning
            .lock()
            .unwrap()
            .begin(&policy, Instant::now())
            .unwrap();
        s.learning
            .lock()
            .unwrap()
            .seed(&policy, ticket, Instant::now(), peer);
        let original = preference().unwrap();
        login_reply_then_reset(&s, sockets, &failures, path, 6).await;
        assert_eq!(failures.load(Ordering::Relaxed), 1);
        assert_eq!(s.login_paths()[&path].resets, 1);
        assert_eq!(preference(), preserve.then_some(original), "{path:?}");
    }
}

#[cfg(feature = "media-engine")]
#[tokio::test]
async fn original_login_progress_cannot_seed_a_peer_for_other_logins() {
    let s = session();
    let policy = s.classify("discord.com").unwrap();
    let failures = AtomicU64::new(0);
    let (mut client, inbound) = tokio::io::duplex(4096);
    let (outbound, mut server) = pair().await;
    let peer = outbound.peer_addr().unwrap();
    let path = TrialPath::Login(LoginPath::OuterEch);
    timeout(Duration::from_secs(5), async {
        tokio::join!(
            s.relay_trial(inbound, outbound, &policy, &failures, path),
            async {
                exchange_test_hello(&mut client, &mut server).await;
                let mut record = vec![23, 3, 3, 64, 0];
                record.resize(16384 + 5, 1);
                let mut bytes = vec![0; record.len()];
                for _ in 0..17 {
                    server.write_all(&record).await.unwrap();
                    client.read_exact(&mut bytes).await.unwrap();
                    assert_eq!(bytes, record);
                }
                server.shutdown().await.unwrap();
                client.shutdown().await.unwrap();
            }
        );
    })
    .await
    .unwrap();
    assert_eq!(failures.load(Ordering::Relaxed), 0);
    assert_eq!(
        s.learning
            .lock()
            .unwrap()
            .rank(&policy, Instant::now(), &mut [peer]),
        None
    );
}

#[cfg(feature = "media-engine")]
#[tokio::test]
async fn discord_read_errors_track_login_resets_by_open_path_without_overwriting_other_paths() {
    let s = session();
    let failures = AtomicU64::new(0);
    for (path, len) in [
        (LoginPath::OuterEch, 12),
        (LoginPath::Preferred, 6),
        (LoginPath::OuterEch, 6),
    ] {
        login_reply_then_reset(&s, pair().await, &failures, path, len).await;
    }
    assert_eq!(failures.load(Ordering::Relaxed), 3);
    assert_eq!(s.discord_read_errors()[0], (0, 3, 3));
    let paths = s.login_paths();
    assert_eq!(paths.len(), 2);
    assert_eq!(
        paths[&LoginPath::OuterEch],
        LoginStats {
            opens: 2,
            resets: 2,
            partial: 1,
            largest: 12,
            complete: 6,
            ..Default::default()
        }
    );
    assert_eq!(
        paths[&LoginPath::Preferred],
        LoginStats {
            opens: 1,
            resets: 1,
            partial: 0,
            largest: 6,
            complete: 6,
            ..Default::default()
        }
    );
}

#[cfg(feature = "media-engine")]
#[test]
fn login_diagnostics_only_requires_a_confirmed_upstream_error() {
    let mut p = Progress::default();
    p.record(false);
    let failed = |p: &Progress, error| {
        p.login_upstream_failed(p.outcome(error == io::ErrorKind::TimedOut), Some(error))
    };
    for kind in [io::ErrorKind::ConnectionReset, io::ErrorKind::TimedOut] {
        p.upload_failed = true;
        assert!(failed(&p, kind));
        assert!(!failed(&p, io::ErrorKind::Other));
        p.client_done = true;
        assert!(!failed(&p, kind)); // shutdown after FIN
        p.upload_failed = false;
        p.client_read_failed = true;
        assert!(!failed(&p, kind));
        p.client_done = false;
        p.client_read_failed = false;
        p.download_failed = true;
        assert!(!failed(&p, kind)); // delivery to client
        p.server_failed = true;
        assert!(failed(&p, kind));
        p.server_failed = false;
        p.download_failed = false;
    }
    p.record(true);
    assert!(!failed(&p, io::ErrorKind::TimedOut)); // idle between records
    p.downstream.record(&[23, 3, 3, 0, 3, 1]);
    p.server_failed = true;
    p.read_gap_expired = true;
    assert!(failed(&p, io::ErrorKind::TimedOut));
}

#[cfg(feature = "media-engine")]
#[tokio::test]
async fn login_diagnostics_only_handoff_continues_once_and_reports_incomplete_eof() {
    let s = session();
    let policy = s.classify("discord.com").unwrap();
    let failures = AtomicU64::new(0);
    for truncated in [false, true] {
        let (mut client, inbound) = tokio::io::duplex(128);
        let (mut outbound, mut server) = pair().await;
        let started = Instant::now();
        outbound.write_all(b"first").await.unwrap();
        client.write_all(b"tail").await.unwrap();
        let exchange = async {
            let mut flight = [0; 9];
            server.read_exact(&mut flight).await.unwrap();
            assert_eq!(&flight, b"firsttail");
            let reply = [23, 3, 3, 0, 1 + u8::from(truncated), 7];
            server.write_all(&reply).await.unwrap();
            server.shutdown().await.unwrap();
            let mut delivered = Vec::new();
            client.read_to_end(&mut delivered).await.unwrap();
            assert_eq!(delivered, reply);
            if !truncated {
                client.shutdown().await.unwrap();
            }
            assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
        };
        let signals = AtomicU64::new(0);
        let on_failure = || {
            signals.fetch_add(1, Ordering::Relaxed);
        };
        timeout(Duration::from_secs(2), async {
            let relay =
                s.relay_login_handoff(inbound, outbound, &policy, &failures, started, &on_failure);
            tokio::join!(relay, exchange);
        })
        .await
        .unwrap();
        assert_eq!(signals.load(Ordering::Relaxed), u64::from(truncated));
    }
    assert_eq!(failures.load(Ordering::Relaxed), 1);
    assert_eq!(s.login_paths()[&LoginPath::OuterHandoff].opens, 2);
    assert_eq!(s.relay_ends().partial_eof, 1);
    assert_eq!(s.fixed_gateway(), (0, 0));
}

#[cfg(feature = "media-engine")]
#[tokio::test]
async fn login_diagnostics_only_publishes_failure_before_cancelled_client_drain() {
    let s = session();
    let policy = s.classify("discord.com").unwrap();
    let (mut client, inbound) = tokio::io::duplex(128);
    // Accept the partial record in full but block the subsequent shutdown
    // flush. The caller cancels without ever returning from the relay.
    let inbound = tokio::io::BufWriter::with_capacity(2048, inbound);
    let (outbound, mut server) = pair().await;
    let failures = AtomicU64::new(0);
    let signals = AtomicU64::new(0);
    let on_failure = || {
        signals.fetch_add(1, Ordering::Relaxed);
    };
    let mut reply = [7; 1029];
    reply[..5].copy_from_slice(&[23, 3, 3, 4, 1]); // one byte missing
    let started = Instant::now();
    server.write_all(&reply).await.unwrap();
    server.shutdown().await.unwrap();
    {
        let relay =
            s.relay_login_handoff(inbound, outbound, &policy, &failures, started, &on_failure);
        tokio::pin!(relay);
        tokio::select! {
            _ = &mut relay => panic!("relay finished before pending delivery"),
            byte = client.read_u8() => {
                assert_eq!(byte.unwrap(), reply[0]);
                assert_eq!(s.stats.lock().unwrap().active, 1);
                assert_eq!(signals.load(Ordering::Relaxed), 1);
            }
            _ = tokio::time::sleep(Duration::from_secs(2)) => panic!("no pending delivery"),
        }
    }
    assert_eq!(signals.load(Ordering::Relaxed), 1);
    assert_eq!(failures.load(Ordering::Relaxed), 1);
    assert_eq!(s.stats.lock().unwrap().active, 0);
    assert_eq!(s.relay_ends().cancelled, 0);
}

#[cfg(feature = "media-engine")]
#[tokio::test]
async fn login_diagnostics_only_handoff_preserves_deadline_and_requires_origin_policy() {
    let s = session();
    let failures = AtomicU64::new(0);
    let policy = s.classify("discord.com").unwrap();
    let ticket = || s.learning.lock().unwrap().begin(&policy, Instant::now());
    let before = ticket();
    for host in ["gateway.discord.gg", "cdn.discordapp.com", "discord.com"] {
        let target = s.classify(host).unwrap();
        let (_client, inbound) = tokio::io::duplex(128);
        let (outbound, _server) = pair().await;
        let started = Instant::now() - LOCAL_HELLO_TIMEOUT;
        let signals = AtomicU64::new(0);
        let on_failure = || {
            signals.fetch_add(1, Ordering::Relaxed);
        };
        timeout(
            Duration::from_secs(1),
            s.relay_login_handoff(inbound, outbound, &target, &failures, started, &on_failure),
        )
        .await
        .unwrap();
        assert_eq!(
            signals.load(Ordering::Relaxed),
            u64::from(host == "discord.com")
        );
    }
    assert_eq!(before, ticket());
    assert_eq!(failures.load(Ordering::Relaxed), 3);
    let stats = s.stats.lock().unwrap();
    assert_eq!(
        (stats.opened, stats.active, stats.ends.other_timeout),
        (1, 0, 1)
    );
    assert_eq!((stats.failed, stats.unsupported, stats.switches), (1, 2, 0));
}

#[cfg(feature = "media-engine")]
#[test]
fn discord_read_errors_distinguish_client_input_from_remote_write_and_shutdown() {
    let policy = session().classify("discord.com").unwrap();
    for (client_done, client_read_failed, upload_failed, expected) in [
        (false, false, false, [1, 0, 0]), // before the first TLS write
        (true, true, false, [1, 0, 0]),   // client read failed during transfer
        (false, false, true, [0, 1, 0]),  // upstream write
        (true, false, true, [0, 0, 1]),   // shutdown after client FIN
        (true, false, false, [0, 0, 1]),  // shutdown of an unused connection
    ] {
        let mut stats = Stats::default();
        let p = Progress {
            client_done,
            client_read_failed,
            upload_failed,
            ..Default::default()
        };
        stats.observe_end(
            &policy,
            &p,
            Some(io::ErrorKind::ConnectionReset),
            Some(TrialPath::Login(LoginPath::OuterEch)),
        );
        assert_eq!(stats.ends.upload_error, 1);
        assert_eq!(stats.ends.upstream_read, 0);
        let row = stats.login_paths[&LoginPath::OuterEch];
        assert_eq!(
            [row.input_errors, row.write_errors, row.shutdown_errors],
            expected
        );
    }
}

#[cfg(feature = "media-engine")]
#[tokio::test]
async fn discord_read_errors_reject_bad_login_input_without_blame_on_the_server() {
    let s = session();
    let policy = s.classify("discord.com").unwrap();
    let (outbound, mut server) = pair().await;
    let failures = AtomicU64::new(0);
    let client = tokio::io::join(ReadFault(io::ErrorKind::ConnectionReset), tokio::io::sink());
    timeout(Duration::from_secs(3), async {
        s.relay_trial(
            client,
            outbound,
            &policy,
            &failures,
            TrialPath::Login(LoginPath::OuterEch),
        )
        .await;
        assert_eq!(server.read(&mut [0; 1]).await.unwrap(), 0);
    })
    .await
    .unwrap();
    assert_eq!(failures.load(Ordering::Relaxed), 0);
    assert_eq!(
        s.login_paths()[&LoginPath::OuterEch],
        LoginStats {
            opens: 1,
            input_errors: 1,
            ..Default::default()
        }
    );
}

#[cfg(feature = "media-engine")]
#[test]
fn discord_read_errors_keep_upload_and_non_login_failures_out_of_login_resets() {
    let s = session();
    let mut stats = s.stats.lock().unwrap();
    let path = Some(TrialPath::Login(LoginPath::Changed));
    let reset = Some(io::ErrorKind::ConnectionReset);
    let mut p = Progress {
        upload_failed: true,
        ..Default::default()
    };
    stats.observe_end(&s.classify("discord.com").unwrap(), &p, reset, path);
    p.server_failed = true;
    for host in ["gateway.discord.gg", "cdn.discordapp.com"] {
        stats.observe_end(&s.classify(host).unwrap(), &p, reset, path);
    }
    stats.observe_end(&s.classify("discord.com").unwrap(), &p, reset, None);
    assert_eq!(stats.login_paths.len(), 1);
    assert_eq!(
        stats.login_paths[&LoginPath::Changed],
        LoginStats {
            write_errors: 1,
            ..Default::default()
        }
    );
    assert_eq!(stats.ends.upload_error, 1);
    assert_eq!(stats.ends.upstream_read, 3);
}

#[cfg(feature = "media-engine")]
#[test]
fn discord_read_errors_split_first_byte_and_count_resets_in_each_scope() {
    use io::ErrorKind::{ConnectionAborted, ConnectionReset};
    let s = session();
    let mut stats = s.stats.lock().unwrap();
    for (host, replied, kind) in [
        ("discord.com", false, ConnectionReset),
        ("gateway.discord.gg", true, ConnectionReset),
        ("gateway.discord.gg", true, ConnectionAborted),
        ("cdn.discordapp.com", false, ConnectionAborted),
        ("media.discordapp.net", true, ConnectionReset),
    ] {
        let mut p = Progress {
            server_failed: true,
            ..Default::default()
        };
        p.record(false);
        if replied {
            p.record(true);
            // Even the first byte of a record is a reply.
            p.downstream.record(&[23]);
        }
        stats.observe_end(&s.classify(host).unwrap(), &p, Some(kind), None);
    }
    assert_eq!(stats.ends.upstream_read, 5);
    drop(stats);
    assert_eq!(s.discord_read_errors(), [(1, 0, 1), (0, 2, 1), (1, 1, 1)]);
}

#[cfg(feature = "media-engine")]
#[test]
fn discord_read_errors_exclude_other_policies_timeouts_and_client_errors() {
    let s = session();
    let reset = Some(io::ErrorKind::ConnectionReset);
    let mut p = Progress {
        server_failed: true,
        ..Default::default()
    };
    let mut stats = s.stats.lock().unwrap();
    for host in [
        "example.org",
        "updates.discord.com",
        "gateway.discord.gg.example.org",
    ] {
        stats.observe_end(&s.classify(host).unwrap(), &p, reset, None);
    }
    let mut direct = s.classify("discord.com").unwrap();
    direct.route_class = RouteClass::DirectFirst;
    stats.observe_end(&direct, &p, reset, None);
    let gateway = s.classify("gateway.discord.gg").unwrap();
    stats.observe_end(&gateway, &p, Some(io::ErrorKind::TimedOut), None);
    p.record(true);
    p.downstream.record(&[23]);
    p.read_gap_expired = true;
    stats.observe_end(&gateway, &p, Some(io::ErrorKind::TimedOut), None);
    p.server_failed = false;
    p.download_failed = true;
    stats.observe_end(&gateway, &p, reset, None);
    assert_eq!(stats.ends.upstream_read, 4);
    assert_eq!(stats.ends.other_timeout, 1);
    assert_eq!(stats.ends.record_timeout, 1);
    assert_eq!(stats.ends.delivery_error, 1);
    drop(stats);
    assert_eq!(s.discord_read_errors(), [(0, 0, 0); 3]);
}

#[cfg(feature = "media-engine")]
#[test]
fn gateway_diagnostics_only_keep_timing_from_the_largest_reset() {
    let s = session();
    let policy = s.classify("gateway.discord.gg").unwrap();
    let mut stats = Stats::default();
    let mut sample = |bytes: u8, fin: bool| {
        let mut p = Progress {
            server_failed: true,
            client_done: fin,
            ..Default::default()
        };
        p.record(true);
        p.downstream.record(&[23, 3, 3, 0, bytes]);
        p.downstream.record(&vec![1; usize::from(bytes)]);
        p.last_reply -= Duration::from_secs(4);
        stats.observe_end(
            &policy,
            &p,
            Some(io::ErrorKind::ConnectionReset),
            Some(TrialPath::FixedGateway),
        );
        stats.gateway_reset.clone().unwrap()
    };
    let first = sample(4, true);
    assert!(first.client_done);
    assert_eq!(
        first.since_reply - first.since_progress,
        Duration::from_secs(4)
    );
    assert_eq!(sample(3, false), first);
    assert_eq!(sample(4, false), first);
    let last = sample(5, false);
    assert!(!last.client_done);
    assert_eq!((last.bytes, last.complete), (10, 10));
}

#[cfg(feature = "media-engine")]
#[test]
fn gateway_diagnostics_only_count_local_partial_record_expiry() {
    let s = session();
    let gateway = s.classify("gateway.discord.gg").unwrap();
    let other = s.classify("discord.com").unwrap();
    let mut p = Progress::default();
    p.downstream.record(&[23, 3, 3, 0, 1, 1, 23, 3, 3, 0, 2, 1]);
    p.server_failed = true;
    let mut stats = s.stats.lock().unwrap();
    let timed = Some(io::ErrorKind::TimedOut);
    stats.observe_end(&gateway, &p, timed, None);
    p.read_gap_expired = true;
    stats.observe_end(&other, &p, timed, None);
    assert_eq!(stats.gateway_gaps, (0, 0, 0));
    stats.observe_end(&gateway, &p, timed, None);
    drop(stats);
    assert_eq!(s.gateway_gaps(), (1, 12, 6));
}

#[cfg(feature = "media-engine")]
#[test]
fn voice_gateway_excludes_other_routes_and_keeps_failures_separate() {
    let s = session();
    let gateway = s.classify("gateway.discord.gg").unwrap();
    let mut direct = gateway.clone();
    direct.route_class = RouteClass::DirectFirst;
    let mut other_group = gateway.clone();
    other_group.service_group = ServiceGroup::YoutubeVideo;
    let mut stats = Stats::default();
    let reset = Some(io::ErrorKind::ConnectionReset);
    let voice = Some(TrialPath::VoiceGateway);
    let p = Progress {
        server_failed: true,
        ..Default::default()
    };
    for policy in [
        direct,
        other_group,
        s.classify("discord.com").unwrap(),
        s.classify("updates.discord.com").unwrap(),
        s.classify("cdn.discordapp.com").unwrap(),
    ] {
        assert!(!local_gateway(&policy));
        stats.observe_end(&policy, &p, reset, voice);
    }
    stats.observe_end(&gateway, &p, reset, None);
    assert_eq!(stats.voice_gateway.1, RelayEnds::default());
    assert!(local_gateway(&gateway));
    stats.observe_end(&gateway, &p, reset, voice);
    assert_eq!(stats.voice_gateway.1.upstream_read, 1);
    assert_eq!(stats.voice_gateway.1.record_timeout, 0);
}

#[test]
fn gateway_between_complete_records_survives_the_33_second_gap() {
    let policy = session().classify("gateway.discord.gg").unwrap();
    let mut progress = Progress::default();
    progress.record(false);
    progress.downstream.record(&[23, 3, 3, 0, 1, 0]);
    progress.record(true);
    progress.record(false);
    assert_eq!(record_gap(&policy, &progress.downstream), None);
    assert_eq!(
        progress.deadline(),
        progress.last + Duration::from_secs(300)
    );
}

#[tokio::test]
async fn discord_stalled_record_expires_but_idle_websocket_survives() {
    check_record_stall("discord.com", DISCORD_START_RECORD_GAP, &[]).await;
}

#[tokio::test]
async fn media_read_still_expires_inside_a_record_after_progress() {
    let mut record = vec![23, 3, 3, 0x3f, 0xfb];
    record.resize(16 * 1024, 0);
    check_record_stall("media.discordapp.net", DISCORD_PROGRESS_GAP, &record).await;
}

#[tokio::test]
#[ignore = "waits for the actual 12-second partial-record deadline"]
async fn stalled_record_expires_but_idle_websocket_survives() {
    check_record_stall("www.youtube.com", RECORD_GAP, &[]).await;
}

async fn check_record_stall(host: &str, gap: Duration, delivered: &[u8]) {
    let policy = session().classify(host).unwrap();
    let (a, mut a_peer) = pair().await;
    let (b, mut b_peer) = pair().await;
    let mut partial = records::Downstream::default();
    let mut complete = records::Downstream::default();
    partial.record(delivered);
    complete.record(delivered);
    a_peer.write_all(&[23, 3, 3, 0, 2, 1]).await.unwrap();
    b_peer.write_all(&[23, 3, 3, 0, 1, 1]).await.unwrap();
    let a_pump = pump(
        a,
        tokio::io::sink(),
        PumpStart::Immediate,
        |data| {
            partial.record(data);
            record_gap(&policy, &partial)
        },
        |failed| assert!(failed),
    );
    let b_pump = pump(
        b,
        tokio::io::sink(),
        PumpStart::Immediate,
        |data| {
            complete.record(data);
            record_gap(&policy, &complete)
        },
        |failed| assert!(!failed),
    );
    tokio::pin!(b_pump);
    let start = Instant::now();
    tokio::select! {
        result=timeout(gap+Duration::from_secs(3), a_pump)=>{
            assert_eq!(result.unwrap().unwrap_err().kind(),io::ErrorKind::TimedOut);
            assert!(start.elapsed() >= gap);
        },
        _=&mut b_pump => panic!("a complete record must allow idle time"),
    }
    b_peer.write_all(&[23, 3, 3, 0, 1, 2]).await.unwrap();
    b_peer.shutdown().await.unwrap();
    timeout(Duration::from_secs(3), b_pump)
        .await
        .unwrap()
        .unwrap();
}

#[test]
fn delivery_stall_inside_a_record_never_demotes_the_upstream() {
    let mut p = Progress::default();
    p.record(false);
    p.record(true);
    p.downstream.record(&[23, 3, 3, 0, 9, 1]);
    p.download_failed = true; // client write, no upstream read failure
    assert_eq!(p.outcome(true), Outcome::Ignore);
    p.server_failed = true;
    p.server_first = true;
    assert_eq!(p.outcome(true), Outcome::Failure);
}

#[cfg(windows)]
#[tokio::test]
async fn media_retransmission_limit_is_per_socket_and_allows_idle_reuse() {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{getsockopt, IPPROTO_TCP, TCP_MAXRT};
    fn seconds(socket: &TcpStream) -> u32 {
        let mut value = 0u32;
        let mut len = std::mem::size_of_val(&value) as i32;
        // SAFETY: both output pointers refer to live, writable values.
        let rc = unsafe {
            getsockopt(
                socket.as_raw_socket() as _,
                IPPROTO_TCP,
                TCP_MAXRT,
                std::ptr::from_mut(&mut value).cast(),
                &mut len,
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(len, 4);
        value
    }
    let s = session();
    let (mut asset, mut peer) = pair().await;
    let original = seconds(&peer);
    #[cfg(feature = "media-engine")]
    for host in ["media.discordapp.net", "cdn.discordapp.com"] {
        let (socket, other) = pair().await;
        let mut policy = s.classify(host).unwrap();
        let wrong = if host.starts_with("cdn.") {
            "media.discordapp.net"
        } else {
            "cdn.discordapp.com"
        };
        assert!(configure_engine_delivery(&other, &policy, wrong).is_err());
        configure_engine_delivery(&socket, &policy, host).unwrap();
        assert!(socket.nodelay().unwrap());
        assert_eq!(seconds(&socket), 4, "engine delivery {host}");
        policy.route_class = RouteClass::DirectFirst;
        assert!(configure_engine_delivery(&other, &policy, host).is_err());
        assert_eq!(seconds(&other), original);
    }
    for host in [
        "discord.com",
        "gateway.discord.gg",
        "www.youtube.com",
        "cdn.discordapp.com.example.org",
    ] {
        configure_media_retransmission(&peer, &s.classify(host).unwrap());
        assert_eq!(seconds(&peer), original, "{host}");
    }
    for host in ["media.discordapp.net", "cdn.discordapp.com"] {
        let mut policy = s.classify(host).unwrap();
        configure_media_retransmission(&asset, &policy);
        assert_eq!(seconds(&asset), 4, "{host}");
        policy.route_class = RouteClass::DirectFirst;
        configure_media_retransmission(&peer, &policy);
        assert_eq!(seconds(&peer), original);
    }
    asset.write_all(&[1]).await.unwrap();
    assert_eq!(peer.read_u8().await.unwrap(), 1);
    tokio::time::sleep(Duration::from_secs(5)).await;
    peer.write_all(&[2]).await.unwrap();
    assert_eq!(
        timeout(Duration::from_secs(2), asset.read_u8())
            .await
            .unwrap()
            .unwrap(),
        2
    );
}

#[tokio::test]
async fn media_reuse_delivers_the_same_seven_replies_as_separate_connections() {
    // Payload sizes from the HTTP/1.1 WebP comparison. Use synthetic TLS
    // records on loopback so an upstream stall cannot mask a relay bug.
    let sizes = [6114u16, 4730, 4864, 7146, 4480, 3256, 6922];
    for per_connection in [sizes.len(), 1] {
        let s = session();
        let policy = s.classify("cdn.discordapp.com").unwrap();
        for batch in sizes.chunks(per_connection) {
            let (mut client, inbound) = tokio::io::duplex(1024);
            let (outbound, mut server) = pair().await;
            server.set_nodelay(true).unwrap();
            let mut hello = [0; 105];
            hello[..9].copy_from_slice(&[22, 3, 1, 0, 100, 1, 0, 0, 96]);
            timeout(Duration::from_secs(5), async {
                tokio::join!(s.relay_tls(inbound, outbound, &policy), async {
                    client.write_all(&hello).await.unwrap();
                    server.read_exact(&mut [0; 115]).await.unwrap();
                    for &size in batch {
                        let [high, low] = size.to_be_bytes();
                        let request = [23, 3, 3, 0, 2, high, low];
                        client.write_all(&request).await.unwrap();
                        let mut seen = [0; 7];
                        server.read_exact(&mut seen).await.unwrap();
                        assert_eq!(seen, request);
                        let mut reply = vec![low; 5 + usize::from(size)];
                        reply[..5].copy_from_slice(&[23, 3, 3, high, low]);
                        let mut received = vec![0; reply.len()];
                        server.write_all(&reply[..3]).await.unwrap();
                        client.read_exact(&mut received[..3]).await.unwrap();
                        server.write_all(&reply[3..]).await.unwrap();
                        client.read_exact(&mut received[3..]).await.unwrap();
                        assert_eq!(received, reply);
                    }
                    client.shutdown().await.unwrap();
                    server.shutdown().await.unwrap();
                });
            })
            .await
            .unwrap();
        }
        assert_eq!(s.relay_ends(), RelayEnds::default());
        let stats = s.stats.lock().unwrap();
        assert_eq!(
            stats.received,
            sizes.iter().map(|n| u64::from(*n) + 5).sum::<u64>()
        );
        assert_eq!(stats.local, (sizes.len() / per_connection) as u64);
        assert_eq!((stats.failed, stats.geph, stats.active), (0, 0, 0));
    }
}

#[tokio::test]
async fn media_first_read_stops_the_hello_clock_before_delivery() {
    let s = session();
    let policy = s.classify("cdn.discordapp.com").unwrap();
    let (mut client, inbound) = tokio::io::duplex(128);
    let (outbound, mut server) = pair().await;
    let mut hello = [0; 105];
    hello[..9].copy_from_slice(&[22, 3, 1, 0, 100, 1, 0, 0, 96]);
    let mut record = [0; 205];
    record[..5].copy_from_slice(&[22, 3, 3, 0, 200]);
    client.write_all(&hello).await.unwrap();
    timeout(LOCAL_HELLO_TIMEOUT + Duration::from_secs(4), async {
        tokio::join!(s.relay_tls(inbound, outbound, &policy), async {
            server.read_exact(&mut [0; 115]).await.unwrap();
            server.write_all(&record).await.unwrap();
            // Block the first delivery beyond the hello budget, well
            // within the writer budget. The server replied on time.
            tokio::time::sleep(LOCAL_HELLO_TIMEOUT + Duration::from_millis(250)).await;
            client.shutdown().await.unwrap();
            server.shutdown().await.unwrap();
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, record);
        });
    })
    .await
    .unwrap();
    assert_eq!(s.relay_ends(), RelayEnds::default());
    assert_eq!(s.stats.lock().unwrap().failed, 0);
}

#[tokio::test]
async fn media_browser_failed_open_releases_only_the_selected_preference() {
    check_browser_open("cdn.discordapp.com", true).await;
    check_browser_open("cdn.discordapp.com", false).await;
}

#[tokio::test]
async fn login_preference_released_only_for_completed_tcp_errors() {
    check_browser_open("discord.com", false).await;
}

async fn check_browser_open(host: &str, scoped: bool) {
    use io::ErrorKind::{ConnectionRefused, ConnectionReset, PermissionDenied, TimedOut};
    for (error, withdraw) in [
        (ConnectionRefused, true),
        (ConnectionReset, true),
        (TimedOut, true),
        (PermissionDenied, false),
    ] {
        let s = if scoped {
            Session::media_only("127.0.0.1:41411".parse().unwrap(), "test")
        } else {
            session()
        };
        let policy = s.classify(host).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let other = listener.local_addr().unwrap();
        let preferred = SocketAddr::from(([127, 0, 0, 2], other.port()));
        let now = Instant::now();
        if !scoped {
            let mut book = s.learning.lock().unwrap();
            let ticket = book.begin(&policy, now).unwrap();
            if host == "discord.com" {
                book.seed(&policy, ticket, now, preferred);
            } else {
                assert!(book.progressing(&policy, ticket, now, preferred).is_some());
            }
        }
        let mut endpoints = if scoped {
            [preferred, other]
        } else {
            [other, preferred]
        };
        let stream =
            crate::connect::connect_ranked(&policy, &s, &mut endpoints, |peer| async move {
                if peer == preferred {
                    return Err(error.into());
                }
                TcpStream::connect(peer).await
            })
            .await
            .unwrap();
        assert_eq!(endpoints[0], preferred);
        assert_eq!(stream.peer_addr().unwrap(), other);
        s.learning
            .lock()
            .unwrap()
            .rank(&policy, Instant::now(), &mut endpoints);
        assert_eq!(
            endpoints[0],
            if withdraw { other } else { preferred },
            "{host} {error:?}"
        );
        assert_eq!(
            s.stats.lock().unwrap().media_revocations,
            u64::from(!scoped && withdraw && host == "cdn.discordapp.com")
        );
    }
}

#[tokio::test]
async fn trial_relay_counts_failed_responses_even_after_large_successful_transfers() {
    let s = session();
    let failures = AtomicU64::new(0);
    let mut record = vec![0; 16389];
    record[..5].copy_from_slice(&[23, 3, 3, 64, 0]);
    let complete = record.repeat(29);
    let partial = &record[..17];
    for (name, reply, expected) in [
        ("updates.discord.com", complete.as_slice(), 0),
        ("cdn.discordapp.com", complete.as_slice(), 0),
        ("media.discordapp.net", complete.as_slice(), 0),
        ("cdn.discordapp.com", partial, 1),
        ("media.discordapp.net", partial, 2),
        ("discord.com", &[][..], 3),
        ("gateway.discord.gg", partial, 4),
    ] {
        let policy = s.classify(name).unwrap();
        let (mut client, inbound) = tokio::io::duplex(8192);
        let (outbound, mut server) = pair().await;
        timeout(Duration::from_secs(5), async {
            tokio::join!(
                s.relay_trial(inbound, outbound, &policy, &failures, TrialPath::Ordinary),
                async {
                    let mut hello = [0; 105];
                    hello[..9].copy_from_slice(&[22, 3, 1, 0, 100, 1, 0, 0, 96]);
                    client.write_all(&hello).await.unwrap();
                    client.shutdown().await.unwrap();
                    let mut wire = Vec::new();
                    server.read_to_end(&mut wire).await.unwrap();
                    assert!(!wire.is_empty());
                    let mut received = Vec::new();
                    tokio::try_join!(
                        async {
                            server.write_all(reply).await?;
                            server.shutdown().await
                        },
                        client.read_to_end(&mut received)
                    )
                    .unwrap();
                    assert_eq!(received, reply);
                }
            );
        })
        .await
        .unwrap();
        assert_eq!(failures.load(Ordering::Relaxed), expected, "{name}");
    }
    let stats = s.stats.lock().unwrap();
    assert_eq!((stats.ends.partial_eof, stats.ends.empty_eof), (3, 1));
    assert_eq!((stats.failed, stats.active), (4, 0));
}

#[cfg(feature = "media-engine")]
#[tokio::test]
async fn gateway_clean_short_replies_do_not_retire_a_parallel_connection_ticket() {
    for path in [TrialPath::EligibleGateway, TrialPath::FixedGateway] {
        let s = session();
        let policy = s.classify("gateway.discord.gg").unwrap();
        let failures = AtomicU64::new(0);
        let ticket = || {
            s.learning
                .lock()
                .unwrap()
                .begin(&policy, Instant::now())
                .unwrap()
        };
        let active = ticket();
        // Two complete small replies with clean upstream FINs. Both
        // finish while another connection still holds the original ticket.
        for _ in 0..2 {
            let (mut client, inbound) = tokio::io::duplex(8192);
            let (outbound, mut server) = pair().await;
            let mut reply = vec![23, 3, 3, 0x13, 0x83];
            reply.resize(5000, 0);
            timeout(Duration::from_secs(3), async {
                tokio::join!(
                    s.relay_trial(inbound, outbound, &policy, &failures, path),
                    async {
                        exchange_test_hello(&mut client, &mut server).await;
                        server.write_all(&reply).await.unwrap();
                        server.shutdown().await.unwrap();
                        let mut bytes = Vec::new();
                        client.read_to_end(&mut bytes).await.unwrap();
                        client.shutdown().await.unwrap();
                        assert_eq!(bytes, reply);
                    }
                );
            })
            .await
            .unwrap();
        }
        assert_eq!(failures.load(Ordering::Relaxed), 0);
        assert_eq!(ticket(), active);
    }
}

#[cfg(feature = "media-engine")]
#[tokio::test]
async fn gateway_client_reset_after_reply_is_not_an_upstream_reset() {
    for path in [
        TrialPath::EligibleGateway,
        TrialPath::FixedGateway,
        TrialPath::PairedGateway,
    ] {
        let s = session();
        let policy = s.classify("gateway.discord.gg").unwrap();
        let failures = AtomicU64::new(0);
        let ticket = || {
            s.learning
                .lock()
                .unwrap()
                .begin(&policy, Instant::now())
                .unwrap()
        };
        let initial = ticket();
        let (mut client, inbound) = tokio::io::duplex(8192);
        let (reader, writer) = tokio::io::split(inbound);
        let inbound = tokio::io::join(
            reader.chain(ReadFault(io::ErrorKind::ConnectionReset)),
            writer,
        );
        let (outbound, mut server) = pair().await;
        timeout(Duration::from_secs(3), async {
            tokio::join!(
                s.relay_trial(inbound, outbound, &policy, &failures, path),
                async {
                    exchange_test_hello(&mut client, &mut server).await;
                    let reply = [23, 3, 3, 0, 1, 7];
                    server.write_all(&reply).await.unwrap();
                    let mut bytes = [0; 6];
                    client.read_exact(&mut bytes).await.unwrap();
                    assert_eq!(bytes, reply);
                    // The chained reader now reports a client RST. The
                    // server stays open until the relay returns.
                    client.shutdown().await.unwrap();
                }
            );
        })
        .await
        .unwrap();
        assert_eq!(ticket(), initial);
        assert_eq!(s.gateway_reset(), None);
        assert_eq!(s.fixed_gateway(), (0, 0));
        if path.paired_gateway() {
            assert_eq!(
                s.voice_gateway_stats().1,
                RelayEnds {
                    upload_error: 1,
                    input_errors: 1,
                    ..Default::default()
                }
            );
        }
        assert_eq!(failures.load(Ordering::Relaxed), 0);
    }
}

#[cfg(feature = "media-engine")]
#[test]
fn gateway_diagnostics_only_keep_the_cancelled_transfer_and_its_timing_together() {
    // Same total as the cancelled gateway in the physical trial. No
    // endpoint, application data or live timeout is needed.
    let s = session();
    let cancel = |size: usize, pending: bool| {
        let mut p = Progress::default();
        p.record(true);
        p.downstream.record(&[23, 3, 3, 64, 0]);
        p.downstream.record(&[0; 16384]);
        let len = (size - 16389 - 5) as u16;
        p.downstream.record(&[23, 3, 3]);
        p.downstream.record(&len.to_be_bytes());
        p.downstream.record(&vec![0; usize::from(len)]);
        if pending {
            p.last -= Duration::from_secs(12);
            p.last_reply = p.last;
            p.partial_upload = Some((3, p.last + Duration::from_secs(8)));
            p.delivering = true;
        } else {
            p.client_done = true;
        }
        s.stats.lock().unwrap().active += 1;
        drop(ActiveRelay {
            session_gateway: true,
            stats: &s.stats,
            progress: Mutex::new(p),
        });
        s.gateway_cancelled()
    };
    let first = cancel(22_781, true);
    assert_eq!(
        (first.count, first.largest, first.complete),
        (1, 22_781, 22_781)
    );
    assert_eq!(
        first.since_reply - first.since_progress,
        Duration::from_secs(8)
    );
    assert_eq!(first.partial_upload, 3);
    assert!(first.delivering && !first.client_done);
    assert_eq!(
        cancel(22_780, false),
        GatewayCancellation { count: 2, ..first }
    );
    assert_eq!(
        cancel(22_781, false),
        GatewayCancellation { count: 3, ..first }
    );
    let last = cancel(22_782, false);
    assert_eq!(
        (last.count, last.largest, last.complete),
        (4, 22_782, 22_782)
    );
    assert_eq!(last.since_reply, last.since_progress);
    assert_eq!(last.partial_upload, 0);
    assert!(!last.delivering && last.client_done);
    assert_eq!(s.gateway_reset(), None);
    let stats = s.stats.lock().unwrap();
    assert_eq!((stats.active, stats.failed, stats.switches), (0, 0, 0));
    assert!(serde_json::to_value(&*stats)
        .unwrap()
        .get("gateway_cancelled")
        .is_none());
}

#[cfg(feature = "media-engine")]
#[tokio::test]
async fn gateway_diagnostics_only_handoff_continues_on_the_original_socket_once() {
    let s = session();
    let policy = s.classify("gateway.discord.gg").unwrap();
    let failures = AtomicU64::new(0);
    let (mut client, inbound) = tokio::io::duplex(128);
    let (mut outbound, mut server) = pair().await;
    let first = [22, 3, 1, 0, 4, 1, 0, 0, 0];
    let tail = [23, 3, 3, 0, 3, 1, 2, 3];
    let reply = [23, 3, 3, 0, 2, 4, 5];
    let started = Instant::now();
    outbound.write_all(&first).await.unwrap();
    client.write_all(&tail).await.unwrap();
    let exchange = async {
        let mut flight = [0; 17];
        server.read_exact(&mut flight).await.unwrap();
        assert_eq!(&flight[..first.len()], first);
        assert_eq!(&flight[first.len()..], tail);
        server.write_all(&reply).await.unwrap();
        let mut copy = [0; 7];
        client.read_exact(&mut copy).await.unwrap();
        assert_eq!(copy, reply);
        assert_eq!(s.stats.lock().unwrap().active, 1);
        client.shutdown().await.unwrap();
        assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
        server.shutdown().await.unwrap();
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
    };
    timeout(Duration::from_secs(2), async {
        tokio::join!(
            s.relay_gateway_handoff(inbound, outbound, &policy, &failures, started),
            exchange
        );
    })
    .await
    .unwrap();
    assert_eq!(failures.load(Ordering::Relaxed), 0);
    let stats = s.stats.lock().unwrap();
    assert_eq!((stats.opened, stats.active, stats.local), (1, 0, 1));
    assert_eq!((stats.system_media, stats.geph, stats.failed), (0, 0, 0));
    assert_eq!(stats.received, reply.len() as u64);
    assert_eq!(stats.ends.cancelled, 0);
}

#[cfg(feature = "media-engine")]
#[tokio::test]
async fn gateway_diagnostics_only_handoff_keeps_the_first_byte_deadline_without_learning() {
    let s = session();
    let policy = s.classify("gateway.discord.gg").unwrap();
    let ticket = || {
        s.outer_origins
            .lock()
            .unwrap()
            .begin(&policy, Instant::now())
            .unwrap()
    };
    let before = ticket();
    let failures = AtomicU64::new(0);
    let (_client, inbound) = tokio::io::duplex(128);
    let (outbound, _server) = pair().await;
    // No follow-up client bytes. Waiting began on the caller's first write.
    let started = Instant::now() - LOCAL_HELLO_TIMEOUT;
    timeout(
        Duration::from_secs(1),
        s.relay_gateway_handoff(inbound, outbound, &policy, &failures, started),
    )
    .await
    .unwrap();
    assert_eq!(ticket(), before);
    assert_eq!(failures.load(Ordering::Relaxed), 1);
    let stats = s.stats.lock().unwrap();
    assert_eq!(
        (stats.active, stats.failed, stats.ends.other_timeout),
        (0, 1, 1)
    );
    assert_eq!(
        (stats.system_media, stats.switches, stats.ends.cancelled),
        (0, 0, 0)
    );
}

#[cfg(feature = "media-engine")]
#[tokio::test]
async fn gateway_diagnostics_only_handoff_tracks_truncated_reply_without_rotating() {
    let s = session();
    let policy = s.classify("gateway.discord.gg").unwrap();
    let failures = AtomicU64::new(0);
    let (mut client, inbound) = tokio::io::duplex(128);
    let (outbound, mut server) = pair().await;
    let partial = [23, 3, 3, 0, 5, 1];
    server.write_all(&partial).await.unwrap();
    server.shutdown().await.unwrap();
    timeout(
        Duration::from_secs(1),
        s.relay_gateway_handoff(inbound, outbound, &policy, &failures, Instant::now()),
    )
    .await
    .unwrap();
    let mut copy = Vec::new();
    client.read_to_end(&mut copy).await.unwrap();
    assert_eq!(copy, partial);
    assert_eq!(s.relay_ends().partial_eof, 1);
    assert_eq!(s.fixed_gateway(), (1, 0));
    assert_eq!(failures.load(Ordering::Relaxed), 1);
    let stats = s.stats.lock().unwrap();
    assert_eq!((stats.failed, stats.switches, stats.active), (1, 0, 0));
    assert_eq!(stats.received, partial.len() as u64);
}

#[cfg(feature = "media-engine")]
#[tokio::test]
async fn gateway_diagnostics_only_handoff_rejects_other_hosts_before_reading() {
    let s = session();
    let failures = AtomicU64::new(0);
    for host in ["discord.com", "cdn.discordapp.com", "media.discordapp.net"] {
        let policy = s.classify(host).unwrap();
        let (_client, inbound) = tokio::io::duplex(128);
        let (outbound, _server) = pair().await;
        timeout(
            Duration::from_secs(1),
            s.relay_gateway_handoff(inbound, outbound, &policy, &failures, Instant::now()),
        )
        .await
        .unwrap();
    }
    assert_eq!(failures.load(Ordering::Relaxed), 3);
    let stats = s.stats.lock().unwrap();
    assert_eq!((stats.opened, stats.system_media, stats.local), (0, 0, 0));
    assert_eq!(stats.last_error, Some("policy"));
}

#[cfg(feature = "media-engine")]
#[tokio::test]
async fn gateway_diagnostics_only_count_live_session_relays_on_cancel() {
    let s = session();
    let failures = AtomicU64::new(0);
    for (path, host, expected) in [
        (TrialPath::Ordinary, "gateway.discord.gg", (0, 0, 0)),
        (TrialPath::OuterGateway, "discord.com", (0, 0, 0)),
        (TrialPath::OuterGateway, "gateway.discord.gg", (1, 10, 7)),
        (TrialPath::EligibleGateway, "gateway.discord.gg", (2, 10, 7)),
    ] {
        let policy = s.classify(host).unwrap();
        let (mut client, inbound) = tokio::io::duplex(128);
        let (outbound, mut server) = pair().await;
        timeout(Duration::from_secs(2), async {
            tokio::select! {
                _ = s.relay_trial(inbound, outbound, &policy, &failures, path) =>
                    panic!("unexpected end before cancellation"),
                _ = async {
                    exchange_test_hello(&mut client, &mut server).await;
                    let reply = [23, 3, 3, 0, 2, 1, 2, 23, 3, 3];
                    server.write_all(&reply).await.unwrap();
                    let mut copy = [0; 10];
                    client.read_exact(&mut copy).await.unwrap();
                    assert_eq!(copy, reply);
                } => {}
            }
        })
        .await
        .unwrap();
        let c = s.gateway_cancelled();
        assert_eq!((c.count, c.largest, c.complete), expected);
        assert!(!c.delivering && !c.client_done);
        assert_eq!(c.partial_upload, 0);
        assert_eq!(s.gateway_gaps(), (0, 0, 0));
        assert_eq!(s.gateway_reset(), None);
        assert_eq!(failures.load(Ordering::Relaxed), 0);
    }
    assert_eq!(s.relay_ends().cancelled, 4);
}

#[cfg(feature = "media-engine")]
#[tokio::test]
async fn gateway_diagnostics_only_report_accepted_upload_prefix_if_cancelled() {
    let progress = Mutex::new(Progress::default());
    let before = {
        let mut p = progress.lock().unwrap();
        p.record(true);
        p.last -= Duration::from_secs(7);
        p.deadline()
    };
    let (writer, mut reader) = tokio::io::duplex(3);
    {
        let transfer = pump(
            &b"abcdefg"[..],
            writer,
            PumpStart::GatewayUpload(&progress),
            |_| panic!("incomplete upload"),
            |_| {},
        );
        tokio::pin!(transfer);
        tokio::select! {
            _ = &mut transfer => panic!("writer should be blocked"),
            byte = reader.read_u8() => assert_eq!(byte.unwrap(), b'a'),
        }
    }
    let mut tail = Vec::new();
    reader.read_to_end(&mut tail).await.unwrap();
    assert_eq!(tail, b"bc");
    let mut p = progress.lock().unwrap();
    p.server_failed = true;
    let mut stats = Stats::default();
    let policy = session().classify("gateway.discord.gg").unwrap();
    p.downstream.record(&[23, 3, 3, 0, 1, 0]);
    stats.observe_end(
        &policy,
        &p,
        Some(io::ErrorKind::ConnectionReset),
        Some(TrialPath::OuterGateway),
    );
    let reset = stats.gateway_reset.unwrap();
    assert_eq!(reset.partial_upload, 3);
    assert!(p.last_transfer() > p.last);
    assert_eq!(p.deadline(), before);
}

#[cfg(feature = "media-engine")]
#[tokio::test]
async fn gateway_diagnostics_only_clear_prefix_when_the_upload_finishes() {
    let progress = Mutex::new(Progress::default());
    let (mut writer, mut reader) = tokio::io::duplex(3);
    let block = b"abcdefg";
    let mut received = [0; 7];
    let start = PumpStart::GatewayUpload(&progress);
    let (written, read) = tokio::join!(
        start.write_block(&mut writer, block, |_| None),
        reader.read_exact(&mut received),
    );
    written.unwrap();
    read.unwrap();
    assert_eq!(&received, block);
    assert!(progress.lock().unwrap().partial_upload.is_none());
}

#[cfg(all(windows, feature = "media-engine"))]
#[tokio::test]
async fn gateway_diagnostics_only_quiet_snapshot_survives_only_a_reset_on_the_same_pause() {
    let s = session();
    let policy = s.classify("gateway.discord.gg").unwrap();
    let failures = AtomicU64::new(0);
    let (mut client, inbound) = tokio::io::duplex(32_768);
    let (outbound, mut server) = pair().await;
    let relay = s.relay_trial(
        inbound,
        outbound,
        &policy,
        &failures,
        TrialPath::OuterGateway,
    );
    let mut reply = vec![23, 3, 3, 0x40, 0];
    reply.resize(16_389, 0);
    timeout(Duration::from_secs(14), async {
        tokio::join!(relay, async {
            exchange_test_hello(&mut client, &mut server).await;
            server.write_all(&reply).await.unwrap();
            let mut delivered = vec![0; reply.len()];
            client.read_exact(&mut delivered).await.unwrap();
            assert_eq!(delivered, reply);
            // Let the first sample expire on a later write without any
            // further inbound data, as in the 136 desktop transfer.
            tokio::time::sleep(Duration::from_millis(3500)).await;
            client.write_all(b"next").await.unwrap();
            let mut upload = [0; 4];
            server.read_exact(&mut upload).await.unwrap();
            assert_eq!(&upload, b"next");
            tokio::time::sleep(Duration::from_secs(4)).await;
            assert!(s.gateway_reset().is_none());
            socket2::SockRef::from(&server)
                .set_linger(Some(Duration::ZERO))
                .unwrap();
            drop(server);
        });
    })
    .await
    .unwrap();
    let r = s.gateway_reset().unwrap();
    assert_eq!((r.bytes, r.complete), (16_389, 16_389));
    assert!(!r.client_done);
    let line = r.quiet.unwrap();
    let observed = line
        .strip_prefix("TCP quiet ms=")
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse::<u128>()
        .unwrap();
    assert!((3000..=r.since_progress.as_millis()).contains(&observed));
    assert!(line.contains(" queued=0 "));
    assert!(
        line.contains(" unacked=0 ") || line.contains(" info_error="),
        "{line}"
    );
    assert!(!line.contains("127.0.0.1") && !line.contains("next"));
    assert_eq!(s.gateway_gaps(), (0, 0, 0));
    assert!(s.gateway_socket().is_none());
}

#[cfg(all(windows, feature = "media-engine"))]
#[tokio::test]
async fn gateway_diagnostics_only_discard_old_samples_and_skip_incomplete_records() {
    let (mut socket, _peer) = pair().await;
    let progress = Mutex::new(Progress::default());
    let mut reader = socket_observer::Observed::new(socket.split().0, None).watch_gateway(
        &progress,
        TrialPath::OuterGateway,
        Instant::now(),
    );
    let mut buf = [0; 1];
    for n in 0..4 {
        {
            let mut p = progress.lock().unwrap();
            match n {
                0 => {
                    p.downstream.record(&[23, 3, 3, 0x40, 0]);
                    p.downstream.record(&[1; 16_383]);
                }
                1 => p.downstream.record(&[1]),
                _ => {
                    p.record(false);
                    assert!(p.quiet.is_none());
                }
            }
            p.last -= Duration::from_secs(5);
        }
        assert!(timeout(Duration::from_millis(60), reader.read(&mut buf))
            .await
            .is_err());
        assert_eq!(progress.lock().unwrap().quiet.is_some(), matches!(n, 1 | 2));
    }
}

#[cfg(feature = "media-engine")]
#[test]
fn fixed_gateway_does_not_repeat_a_mode_after_upstream_write_reset() {
    use io::ErrorKind::{BrokenPipe, ConnectionReset};
    for fixed in [true, false] {
        let s = session();
        let policy = s.classify("gateway.discord.gg").unwrap();
        let peer = SocketAddr::from(([127, 0, 0, 1], 443));
        let now = Instant::now();
        let mut book = s.learning.lock().unwrap();
        let first = book.begin(&policy, now).unwrap();
        let mut p = Progress::default();
        p.record(true);
        p.upload_failed = true;
        let skip = |p: &Progress, kind| p.skip_same_gateway_mode(fixed, Some(kind), false);
        // Read from the server, but no bytes delivered yet.
        assert!(!skip(&p, ConnectionReset));
        let mut reply = vec![23, 3, 3, 0x13, 0x83];
        reply.resize(5000, 0);
        p.downstream.record(&reply);
        assert!(!p.downstream.truncated());
        assert!(!skip(&p, BrokenPipe));
        p.client_done = true;
        assert!(!skip(&p, ConnectionReset), "shutdown after client FIN");
        p.client_done = false;
        assert_eq!(p.outcome(false), Outcome::Failure);
        book.record_outcome(
            &policy,
            first,
            p.outcome(false),
            now,
            Transport {
                received: p.downstream.bytes,
                elapsed: Duration::from_secs(1),
                peer: Some(peer),
                hint_id: None,
                last_reply: None,
            },
            skip(&p, ConnectionReset),
        );
        assert_ne!(book.begin(&policy, now).unwrap().mode, first.mode);
        drop(book);
        assert_eq!(
            s.gateway_retry(
                &policy,
                peer,
                &[peer, SocketAddr::from(([127, 0, 0, 2], 443))]
            ),
            Err(crate::adaptive::GatewaySkip::NoStall)
        );
    }
}

#[test]
fn paired_gateway_only_skips_the_retry_on_an_early_upstream_failure() {
    use io::ErrorKind::{ConnectionReset, TimedOut};
    let mut p = Progress {
        replied: true,
        server_failed: true,
        ..Default::default()
    };
    p.downstream.record(&[23, 3, 3, 0x40, 0]);
    p.downstream.record(&[0; 16384]);
    let at = Duration::from_secs(46);
    assert!(p.paired_start_failed(at, Some(ConnectionReset), false));
    assert!(p.paired_start_failed(at, Some(TimedOut), true));
    assert!(!p.paired_start_failed(at, Some(TimedOut), false));
    p.read_gap_expired = true;
    assert!(!p.paired_start_failed(at, Some(TimedOut), false));
    assert!(!p.paired_start_failed(GATEWAY_START_LIMIT, Some(ConnectionReset), false));
    p.client_done = true;
    assert!(!p.paired_start_failed(at, Some(ConnectionReset), false));
    p.client_done = false;
    p.server_failed = false;
    assert!(!p.paired_start_failed(at, Some(ConnectionReset), false));
    p.server_failed = true;
    p.downstream.record(&[23, 3, 3, 0x40, 0]);
    assert!(p.paired_start_failed(at, Some(TimedOut), false));
    p.read_gap_expired = false;
    assert!(!p.paired_start_failed(at, Some(TimedOut), false));
    p.downstream.record(&[0; 16384]);
    assert!(!p.paired_start_failed(at, Some(ConnectionReset), false));
}

#[cfg(feature = "media-engine")]
#[test]
fn paired_gateway_trickle_spends_only_one_wait_per_kib() {
    let mut timer = GatewayRecordWait::new(Instant::now());
    let mut p = Progress::default();
    let gap = DISCORD_START_RECORD_GAP;
    let step = Duration::from_secs(2);
    p.downstream.record(&[23, 3, 3, 64, 0]);
    p.downstream.record(&[0; 4995]);
    assert_eq!(timer.limit(&p, gap, None), gap);
    for i in 1..=15 {
        p.downstream.record(&[0]);
        assert_eq!(
            timer.limit(&p, gap, Some(step)),
            gap.min(IO_TIMEOUT - step * i)
        );
    }
    assert_eq!(timer.remaining, Duration::ZERO);

    // Bytes in the same record earn another interval at exactly 1 KiB.
    p.downstream.record(&[0; 1008]);
    assert_eq!(timer.limit(&p, gap, Some(Duration::ZERO)), Duration::ZERO);
    p.downstream.record(&[0]);
    assert_eq!(timer.limit(&p, gap, Some(Duration::ZERO)), gap);
    assert_eq!(timer.remaining, IO_TIMEOUT);
}

#[cfg(feature = "media-engine")]
#[test]
fn paired_gateway_record_wait_resets_even_when_next_header_shares_a_read() {
    let mut p = Progress::default();
    let mut timer = GatewayRecordWait::new(Instant::now());
    let gap = DISCORD_PROGRESS_GAP;
    // The last two bytes of a record and the first byte of another
    // arrive together. This is progress even if far less than 1 KiB.
    p.downstream.record(&[23, 3, 3, 0, 4, 1, 2]);
    assert_eq!(timer.limit(&p, gap, None), gap);
    p.downstream.record(&[3]);
    assert_eq!(
        timer.limit(&p, gap, Some(IO_TIMEOUT - Duration::from_secs(1))),
        Duration::from_secs(1)
    );
    p.downstream.record(&[4, 23]);
    assert_eq!(timer.limit(&p, gap, Some(Duration::from_millis(900))), gap);
    assert_eq!(timer.remaining, IO_TIMEOUT);

    // Waiting between records or blocking on the client writer does
    // not count against the server's unfinished record.
    p.downstream.record(&[3, 3, 0, 1, 0]);
    assert!(!p.downstream.truncated());
    p.downstream.record(&[23, 3]);
    assert_eq!(timer.limit(&p, gap, None), gap);
    timer.started -= Duration::from_secs(40);
    p.downstream.record(&[3]);
    assert_eq!(timer.limit(&p, gap, Some(Duration::from_secs(2))), gap);
    assert_eq!(timer.remaining, IO_TIMEOUT - Duration::from_secs(2));
}

#[cfg(feature = "media-engine")]
#[test]
fn paired_gateway_record_wait_does_not_shorten_established_or_closing_reads() {
    let mut p = Progress::default();
    let gap = DISCORD_PROGRESS_GAP;
    let mut timer = GatewayRecordWait::new(Instant::now() - GATEWAY_START_LIMIT);
    p.downstream.record(&[23, 3, 3, 64, 0, 1]);
    timer.limit(&p, gap, None);
    assert_eq!(timer.limit(&p, gap, Some(IO_TIMEOUT)), gap);
    timer.started = Instant::now();
    p.client_done = true;
    assert_eq!(timer.limit(&p, gap, Some(IO_TIMEOUT)), gap);
    p.client_done = false;
    p.downstream.record(&[0; 16383]);
    p.downstream.record(&[23, 3, 3, 64, 0]);
    p.downstream.record(&[0; 16373]);
    timer.limit(&p, gap, None);
    assert_eq!(p.downstream.bytes, 32767);
    assert_eq!(timer.limit(&p, gap, Some(IO_TIMEOUT)), Duration::ZERO);
    p.downstream.record(&[0]);
    assert_eq!(timer.limit(&p, gap, Some(IO_TIMEOUT)), gap);
}

#[cfg(feature = "media-engine")]
#[tokio::test]
async fn paired_gateway_client_fin_while_reading_restores_original_gap() {
    let progress = Mutex::new(Progress::default());
    let stats = Mutex::new(Stats::default());
    let mut reply = PumpStart::Reply {
        progress: &progress,
        stats: &stats,
        live: true,
        startup: Some(GatewayRecordWait::new(Instant::now())),
        proxy: None,
    };
    let gap = DISCORD_START_RECORD_GAP;
    let short = Some(Duration::ZERO);
    // The limit was already chosen. Observe FIN only after polling the
    // upstream read, which then takes longer than the remaining budget.
    for fin in [false, true] {
        let read = async {
            progress.lock().unwrap().client_done = fin;
            if !fin {
                return std::future::pending().await;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            Ok(7)
        };
        let result = reply
            .read_with_gap(read, gap, short)
            .await
            .transpose()
            .unwrap();
        assert_eq!(result, fin.then_some(7));
    }
    let socket_timeout = async { Err(io::Error::from(io::ErrorKind::TimedOut)) };
    assert_eq!(
        reply
            .read_with_gap(socket_timeout, gap, short)
            .await
            .unwrap()
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut,
    );
}

#[cfg(feature = "media-engine")]
#[test]
fn paired_gateway_eof_requires_an_open_client_and_a_truncated_early_reply() {
    let mut p = Progress {
        replied: true,
        server_first: true,
        server_eof: true,
        ..Default::default()
    };
    let early = Duration::from_secs(30);
    p.downstream.record(&[23, 3, 3, 0, 1, 0]);
    assert!(!p.paired_start_failed(early, None, false));
    p.downstream.record(&[23, 3, 3, 64, 0, 1]);
    assert!(p.paired_start_failed(early, None, false));
    assert!(!p.paired_start_failed(GATEWAY_START_LIMIT, None, false));
    p.upload_failed = true;
    assert!(!p.paired_start_failed(early, None, false));
    p.upload_failed = false;
    p.client_done = true;
    assert!(!p.paired_start_failed(early, None, false));
    p.client_done = false;
    p.downstream.record(&[0; 16_383]);
    p.downstream.record(&[23, 3, 3, 64, 0]);
    p.downstream.record(&[0; 16_368]);
    assert!(p.downstream.truncated());
    assert_eq!(p.downstream.bytes, 32 * 1024);
    assert!(!p.paired_start_failed(early, None, false));
}

#[cfg(feature = "media-engine")]
enum GatewayEnd {
    Complete,
    ClientFin,
    EarlyEof,
    Reset,
}

#[cfg(feature = "media-engine")]
async fn paired_gateway_exchange(
    s: &Session,
    listener: &TcpListener,
    failures: &AtomicU64,
    path: TrialPath,
    expected: u8,
    reply: &[u8],
    end: GatewayEnd,
) {
    let policy = s.classify("gateway.discord.gg").unwrap();
    let (outbound, (mut server, _)) = timeout(Duration::from_secs(5), async {
        tokio::try_join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        )
    })
    .await
    .unwrap()
    .unwrap();
    let (mut client, inbound) = tokio::io::duplex(512);
    let relay = s.relay_trial(inbound, outbound, &policy, failures, path);
    let exchange = async {
        let mut hello = [0; 155];
        hello[..9].copy_from_slice(&[22, 3, 1, 0, 150, 1, 0, 0, 146]);
        client.write_all(&hello).await.unwrap();
        let mut flight = [0; 165];
        server.read_exact(&mut flight).await.unwrap();
        assert_eq!(flight[..5], [22, 3, 1, 0, expected]);

        let mut received = vec![0; reply.len()];
        tokio::try_join!(server.write_all(reply), client.read_exact(&mut received)).unwrap();
        assert_eq!(received, reply);
        if matches!(end, GatewayEnd::Reset) {
            socket2::SockRef::from(&server)
                .set_linger(Some(Duration::ZERO))
                .unwrap();
            drop(server);
        } else {
            if matches!(end, GatewayEnd::Complete | GatewayEnd::ClientFin) {
                client.shutdown().await.unwrap();
            }
            if matches!(end, GatewayEnd::ClientFin) {
                // Observe the upload FIN before closing the reply. Merely
                // calling shutdown on both halves would race the relay.
                assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
            }
            server.shutdown().await.unwrap();
        }
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
    };
    timeout(Duration::from_secs(5), async {
        tokio::join!(relay, exchange)
    })
    .await
    .unwrap();
}

#[cfg(feature = "media-engine")]
#[test]
fn paired_gateway_write_failure_requires_an_early_delivered_reply_and_open_client() {
    use io::ErrorKind::{BrokenPipe, ConnectionReset, TimedOut};
    let mut p = Progress {
        replied: true,
        upload_failed: true,
        ..Default::default()
    };
    let early = Duration::from_secs(51);
    let failed = |p: &Progress, error| p.paired_start_failed(early, Some(error), false);
    assert!(!failed(&p, ConnectionReset));
    p.downstream.record(&[23, 3, 3, 0, 1, 7]);
    p.read_bytes = p.downstream.bytes;
    for error in [ConnectionReset, BrokenPipe] {
        assert!(failed(&p, error));
        assert!(!p.paired_start_failed(GATEWAY_START_LIMIT, Some(error), false));
        p.client_done = true;
        assert!(!failed(&p, error));
        p.client_done = false;
        p.read_bytes = 32768;
        assert!(!failed(&p, error));
        p.read_bytes = p.downstream.bytes;
    }
    assert!(!failed(&p, TimedOut));
    p.upload_failed = false;
    p.download_failed = true;
    assert!(!failed(&p, ConnectionReset));
}

#[cfg(feature = "media-engine")]
#[tokio::test]
async fn paired_gateway_broken_client_hello_is_an_input_error_before_pump() {
    for path in [TrialPath::PairedGateway, TrialPath::PairedOuterGateway] {
        let s = session();
        let policy = s.classify("gateway.discord.gg").unwrap();
        let failures = AtomicU64::new(0);
        let (outbound, mut server) = pair().await;
        let input = (&[22, 3, 1][..]).chain(ReadFault(io::ErrorKind::ConnectionReset));
        let client = tokio::io::join(input, tokio::io::sink());
        timeout(Duration::from_secs(3), async {
            s.relay_trial(client, outbound, &policy, &failures, path)
                .await;
            assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
        })
        .await
        .unwrap();
        assert_eq!(
            s.voice_gateway_stats().1,
            RelayEnds {
                upload_error: 1,
                input_errors: 1,
                ..Default::default()
            }
        );
        assert_eq!(failures.load(Ordering::Relaxed), 0);
        assert_eq!(s.paired_gateway_progress(), (false, false));
    }
}

#[cfg(feature = "media-engine")]
#[test]
fn paired_gateway_shutdown_after_fin_counts_only_the_winning_error() {
    let policy = session().classify("gateway.discord.gg").unwrap();
    let path = Some(TrialPath::PairedGateway);
    let mut stats = Stats::default();
    let mut p = Progress {
        client_done: true,
        upload_failed: true,
        ..Default::default()
    };
    stats.observe_end(&policy, &p, Some(io::ErrorKind::BrokenPipe), path);
    // Neither a timeout nor a server read error is a second shutdown error.
    stats.observe_end(&policy, &p, Some(io::ErrorKind::TimedOut), path);
    p.server_failed = true;
    stats.observe_end(&policy, &p, Some(io::ErrorKind::ConnectionReset), path);
    assert_eq!(
        stats.voice_gateway.1,
        RelayEnds {
            upload_error: 1,
            shutdown_errors: 1,
            other_timeout: 1,
            upstream_read: 1,
            ..Default::default()
        }
    );
}

#[cfg(feature = "media-engine")]
#[tokio::test]
async fn paired_gateway_write_reset_advances_while_the_client_is_still_reading() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    for path in [TrialPath::PairedGateway, TrialPath::PairedOuterGateway] {
        let s = session();
        let policy = s.classify("gateway.discord.gg").unwrap();
        let failures = AtomicU64::new(0);
        let (outbound, (mut server, _)) = tokio::try_join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        )
        .unwrap();
        let (mut client, inbound) = tokio::io::duplex(128);
        let relay = s.relay_trial(inbound, outbound, &policy, &failures, path);
        let exchange = async {
            let mut hello = [0; 155];
            hello[..9].copy_from_slice(&[22, 3, 1, 0, 150, 1, 0, 0, 146]);
            client.write_all(&hello).await.unwrap();
            let mut flight = [0; 165];
            server.read_exact(&mut flight).await.unwrap();
            assert_eq!(flight[..5], [22, 3, 1, 0, 5]);
            let mut reply = [0; 5000];
            reply[..5].copy_from_slice(&[23, 3, 3, 0x13, 0x83]);
            server.write_all(&reply).await.unwrap();
            client.read_exact(&mut reply).await.unwrap();
            // Hold the download pump inside a client write. The next
            // upstream write, not a read, must observe the socket reset.
            server.write_all(&reply).await.unwrap();
            assert_eq!(client.read_u8().await.unwrap(), 23);
            socket2::SockRef::from(&server)
                .set_linger(Some(Duration::ZERO))
                .unwrap();
            drop(server);
            while s.voice_gateway_stats().1.upload_error == 0 {
                client.write_all(b"next").await.unwrap();
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(
                s.voice_gateway_stats().1,
                RelayEnds {
                    upload_error: 1,
                    write_errors: 1,
                    ..Default::default()
                }
            );
            assert_eq!(s.paired_gateway_progress(), (true, false));
            // Discord can reconnect before the original delivery finishes.
            paired_gateway_exchange(
                &s,
                &listener,
                &failures,
                path,
                64,
                &[23, 3, 3, 0, 1, 7],
                GatewayEnd::Complete,
            )
            .await;
            let mut tail = Vec::new();
            client.read_to_end(&mut tail).await.unwrap();
            assert!(!tail.is_empty() && reply[1..].starts_with(&tail));
        };
        timeout(Duration::from_secs(5), async {
            tokio::join!(relay, exchange)
        })
        .await
        .unwrap();
        assert_eq!(failures.load(Ordering::Relaxed), 1);
        assert_eq!(s.paired_gateway_progress(), (true, true));
    }
}

// Fill the client pipe with one whole record. The final byte, the start
// of the next header, can only be delivered after the client reads.
const RECORD_PIPE: usize = 256;

#[tokio::test]
async fn paired_media_one_read_reports_the_record_before_a_blocked_header() {
    // A TCP reader can split the input at the record boundary. A slice
    // makes the record and one byte of the next header a single read.
    let reply = record_with_next_header();
    let progress = Mutex::new(Progress::default());
    let stats = Mutex::new(Stats::default());
    let (writer, mut reader) = tokio::io::duplex(RECORD_PIPE);
    let observations = std::cell::RefCell::new(Vec::new());
    let transfer = pump(
        &reply[..],
        writer,
        PumpStart::Reply {
            progress: &progress,
            stats: &stats,
            live: true,
            startup: None,
            proxy: None,
        },
        |bytes| {
            observations.borrow_mut().push(bytes.len());
            None
        },
        |failed| assert!(!failed),
    );
    tokio::pin!(transfer);
    tokio::select! {
        biased;
        result = &mut transfer => panic!("tail must be blocked: {result:?}"),
        () = std::future::ready(()) => {}
    }
    assert_eq!(*observations.borrow(), [RECORD_PIPE]);
    let mut delivered = Vec::new();
    tokio::try_join!(transfer, reader.read_to_end(&mut delivered)).unwrap();
    assert_eq!(delivered, reply);
    assert_eq!(*observations.borrow(), [RECORD_PIPE, 1]);
    assert_eq!(stats.lock().unwrap().received, reply.len() as u64);
}

fn record_with_next_header() -> [u8; RECORD_PIPE + 1] {
    let mut reply = [0; RECORD_PIPE + 1];
    reply[..5].copy_from_slice(&[23, 3, 3, 0, (RECORD_PIPE - 5) as u8]);
    reply[RECORD_PIPE] = 23;
    reply
}

async fn block_next_header(s: &Session, server: &mut TcpStream) -> [u8; RECORD_PIPE + 1] {
    let reply = record_with_next_header();
    let target = s.stats.lock().unwrap().received + RECORD_PIPE as u64;
    server.write_all(&reply).await.unwrap();
    while s.stats.lock().unwrap().received < target {
        tokio::task::yield_now().await;
    }
    reply
}

#[cfg(feature = "media-engine")]
enum RetryWindow {
    Pending,
    Issued,
    OtherPeerThreshold,
    // Both clients close before the competing failure. Only the
    // second case has new downstream data after the reservation.
    OldReply,
    FreshReply,
    // The competing failure arrives while the client can still send.
    FreshHalfClose,
    OldHalfClose,
    ShortHalfClose,
    StillOpen,
    LiveComplete,
    LivePartial,
    BlockedHeader,
}

#[cfg(feature = "media-engine")]
async fn overlapping_paired_gateway(path: TrialPath, window: RetryWindow) {
    let s = session();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let policy = s.classify("gateway.discord.gg").unwrap();
    let failures = AtomicU64::new(0);
    let (outbound, (mut server, _)) = tokio::try_join!(
        TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept()
    )
    .unwrap();
    let (mut client, inbound) = tokio::io::duplex(8192);
    // Both relays and the next open can be alive together. Keep the two
    // large pump futures off the test thread's stack in debug builds.
    let relay = Box::pin(s.relay_trial(inbound, outbound, &policy, &failures, path));
    let complete = [23, 3, 3, 0, 1, 7];
    let exchange = async {
        // Keep one connection open on the original ticket. A parallel
        // transfer fails after a client FIN, earning one same-mode retry.
        exchange_test_hello(&mut client, &mut server).await;
        let mut partial = [0; 8192];
        partial[..5].copy_from_slice(&[23, 3, 3, 64, 0]);
        let reserve = paired_gateway_exchange(
            &s,
            &listener,
            &failures,
            path,
            5,
            &partial[..5000],
            GatewayEnd::ClientFin,
        );
        // Keep this upload open when its reply is truncated. The other
        // connection may still be live when this failure is reported.
        let mut truncate = Some(async {
            server.write_all(&partial).await.unwrap();
            client.read_exact(&mut [0; 8192]).await.unwrap();
            server.shutdown().await.unwrap();
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        });
        let blocked = matches!(window, RetryWindow::BlockedHeader);
        let live =
            blocked || matches!(window, RetryWindow::LiveComplete | RetryWindow::LivePartial);
        if !matches!(window, RetryWindow::Pending | RetryWindow::Issued) {
            let other = if matches!(window, RetryWindow::OtherPeerThreshold) {
                Some(TcpListener::bind("127.0.0.1:0").await.unwrap())
            } else {
                None
            };
            let parallel_listener = other.as_ref().unwrap_or(&listener);
            let (out, (mut peer, _)) = tokio::try_join!(
                TcpStream::connect(parallel_listener.local_addr().unwrap()),
                parallel_listener.accept()
            )
            .unwrap();
            let (mut user, stream) = tokio::io::duplex(if blocked { RECORD_PIPE } else { 8192 });
            let parallel = Box::pin(s.relay_trial(stream, out, &policy, &failures, path));
            let close = async {
                exchange_test_hello(&mut user, &mut peer).await;
                let mut record = vec![0; 16_384];
                record[..5].copy_from_slice(&[23, 3, 3, 63, 251]);
                let mut delivered = vec![0; record.len()];
                let late_record = matches!(
                    window,
                    RetryWindow::FreshHalfClose
                        | RetryWindow::ShortHalfClose
                        | RetryWindow::StillOpen
                        | RetryWindow::OtherPeerThreshold
                );
                let count = if live {
                    16
                } else if other.is_some() {
                    // The other peer crosses 256 KiB with the record
                    // delivered after the first failure reserved a retry.
                    15
                } else if late_record {
                    1
                } else {
                    2
                };
                for _ in 0..count {
                    tokio::try_join!(peer.write_all(&record), user.read_exact(&mut delivered))
                        .unwrap();
                    assert_eq!(delivered, record);
                }
                if live {
                    // This stream has already delivered 256 KiB. Only a
                    // complete new record can protect the reserved retry.
                    let n = if blocked {
                        let reply = block_next_header(&s, &mut peer).await;
                        reserve.await;
                        user.read_exact(&mut delivered[..reply.len()])
                            .await
                            .unwrap();
                        assert_eq!(delivered[..reply.len()], reply);
                        1
                    } else {
                        reserve.await;
                        let n = if matches!(window, RetryWindow::LiveComplete) {
                            6
                        } else {
                            5
                        };
                        peer.write_all(&complete[..n]).await.unwrap();
                        user.read_exact(&mut delivered[..n]).await.unwrap();
                        n
                    };
                    assert_eq!(s.paired_gateway_progress(), (false, false));
                    truncate.take().unwrap().await;
                    peer.write_all(&complete[n..]).await.unwrap();
                    user.read_exact(&mut delivered[n..6]).await.unwrap();
                    peer.shutdown().await.unwrap();
                    assert_eq!(user.read(&mut [0]).await.unwrap(), 0);
                } else if late_record || matches!(window, RetryWindow::OldHalfClose) {
                    reserve.await;
                    if late_record {
                        if matches!(window, RetryWindow::ShortHalfClose) {
                            record.pop();
                            record[4] -= 1;
                            delivered.pop();
                        }
                        tokio::try_join!(peer.write_all(&record), user.read_exact(&mut delivered))
                            .unwrap();
                        assert_eq!(record, delivered);
                    }
                    if matches!(window, RetryWindow::StillOpen) {
                        truncate.take().unwrap().await;
                    }
                    peer.shutdown().await.unwrap();
                    assert_eq!(user.read(&mut [0]).await.unwrap(), 0);
                    if let Some(fail) = truncate.take() {
                        fail.await;
                    }
                } else if matches!(window, RetryWindow::FreshReply) {
                    reserve.await;
                    peer.write_all(&complete).await.unwrap();
                    user.read_exact(&mut [0; 6]).await.unwrap();
                    peer.shutdown().await.unwrap();
                    assert_eq!(user.read(&mut [0]).await.unwrap(), 0);
                } else {
                    peer.shutdown().await.unwrap();
                    assert_eq!(user.read(&mut [0]).await.unwrap(), 0);
                    reserve.await;
                }
                user.shutdown().await.unwrap();
            };
            tokio::join!(parallel, close);
        } else {
            reserve.await;
        }
        let Some(truncate) = truncate else { return };
        assert_eq!(s.paired_gateway_progress(), (false, false));
        if matches!(window, RetryWindow::Issued) {
            paired_gateway_exchange(
                &s,
                &listener,
                &failures,
                path,
                5,
                &complete,
                GatewayEnd::Complete,
            )
            .await;
        }
        truncate.await;
    };
    timeout(Duration::from_secs(5), async {
        tokio::join!(relay, exchange)
    })
    .await
    .unwrap();
    assert_eq!(failures.load(Ordering::Relaxed), 2);
    assert_eq!(s.paired_gateway_progress(), (true, false));
    if matches!(window, RetryWindow::OtherPeerThreshold) {
        // The large transfer protected this retry against the second
        // failure. It cannot protect the next one without fresh progress.
        paired_gateway_exchange(
            &s,
            &listener,
            &failures,
            path,
            5,
            &[23, 3, 3, 64, 0],
            GatewayEnd::EarlyEof,
        )
        .await;
        assert_eq!(failures.load(Ordering::Relaxed), 3);
    }
    let advance = matches!(
        window,
        RetryWindow::Pending
            | RetryWindow::OtherPeerThreshold
            | RetryWindow::OldReply
            | RetryWindow::OldHalfClose
            | RetryWindow::ShortHalfClose
            | RetryWindow::StillOpen
            | RetryWindow::LivePartial
            | RetryWindow::BlockedHeader
    );
    paired_gateway_exchange(
        &s,
        &listener,
        &failures,
        path,
        if advance { 64 } else { 5 },
        &complete,
        GatewayEnd::Complete,
    )
    .await;
    assert_eq!(s.paired_gateway_progress(), (true, advance));
}

#[cfg(feature = "media-engine")]
#[tokio::test]
async fn paired_gateway_independent_delivery_protects_only_one_new_connection() {
    for path in [TrialPath::PairedGateway, TrialPath::PairedOuterGateway] {
        overlapping_paired_gateway(path, RetryWindow::OtherPeerThreshold).await;
    }
}

#[cfg(feature = "media-engine")]
#[tokio::test]
async fn paired_gateway_early_failure_replaces_only_an_unissued_same_mode_retry() {
    overlapping_paired_gateway(TrialPath::PairedGateway, RetryWindow::Issued).await;
    overlapping_paired_gateway(TrialPath::PairedGateway, RetryWindow::Pending).await;
}

#[cfg(feature = "media-engine")]
#[tokio::test]
async fn paired_gateway_outer_early_failure_replaces_only_an_unissued_same_mode_retry() {
    overlapping_paired_gateway(TrialPath::PairedOuterGateway, RetryWindow::Issued).await;
    overlapping_paired_gateway(TrialPath::PairedOuterGateway, RetryWindow::Pending).await;
}

#[cfg(feature = "media-engine")]
#[tokio::test]
async fn paired_gateway_completed_reply_protects_retry_before_client_fin() {
    for path in [TrialPath::PairedGateway, TrialPath::PairedOuterGateway] {
        overlapping_paired_gateway(path, RetryWindow::FreshHalfClose).await;
        overlapping_paired_gateway(path, RetryWindow::OldHalfClose).await;
        overlapping_paired_gateway(path, RetryWindow::ShortHalfClose).await;
        overlapping_paired_gateway(path, RetryWindow::StillOpen).await;
    }
}

#[cfg(feature = "media-engine")]
#[tokio::test]
async fn paired_gateway_delayed_client_fin_does_not_make_an_old_reply_fresh() {
    for path in [TrialPath::PairedGateway, TrialPath::PairedOuterGateway] {
        overlapping_paired_gateway(path, RetryWindow::FreshReply).await;
        overlapping_paired_gateway(path, RetryWindow::OldReply).await;
    }
}

#[cfg(feature = "media-engine")]
#[tokio::test]
async fn paired_gateway_live_progress_after_threshold_needs_a_complete_new_record() {
    for path in [TrialPath::PairedGateway, TrialPath::PairedOuterGateway] {
        overlapping_paired_gateway(path, RetryWindow::LivePartial).await;
        overlapping_paired_gateway(path, RetryWindow::LiveComplete).await;
    }
}

#[cfg(feature = "media-engine")]
#[tokio::test]
async fn paired_media_blocked_header_cannot_protect_a_gateway_retry() {
    for path in [TrialPath::PairedGateway, TrialPath::PairedOuterGateway] {
        overlapping_paired_gateway(path, RetryWindow::BlockedHeader).await;
    }
}

#[cfg(feature = "media-engine")]
#[tokio::test]
async fn paired_gateway_live_mode_requires_complete_delivery_on_an_admitted_path() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut record = vec![0; 16_384];
    record[..5].copy_from_slice(&[23, 3, 3, 63, 251]);
    for path in [
        TrialPath::PairedGateway,
        TrialPath::PairedOuterGateway,
        TrialPath::UnverifiedGateway,
    ] {
        for complete in [true, false] {
            let s = session();
            let policy = s.classify("gateway.discord.gg").unwrap();
            let learning = match path {
                TrialPath::PairedGateway => &s.learning,
                TrialPath::PairedOuterGateway => &s.outer_origins,
                _ => &s.unverified_gateway,
            };
            let start = Instant::now() - Duration::from_secs(1);
            let attempt = learning.lock().unwrap().begin(&policy, start).unwrap();
            let failures = AtomicU64::new(0);
            let (outbound, (mut server, _)) = tokio::try_join!(
                TcpStream::connect(listener.local_addr().unwrap()),
                listener.accept()
            )
            .unwrap();
            let (mut client, inbound) = tokio::io::duplex(8192);
            let relay = s.relay_trial(inbound, outbound, &policy, &failures, path);
            let exchange = async {
                let mut hello = [0; 155];
                hello[..9].copy_from_slice(&[22, 3, 1, 0, 150, 1, 0, 0, 146]);
                client.write_all(&hello).await.unwrap();
                server.read_exact(&mut [0; 165]).await.unwrap();
                // Both replies deliver exactly 256 KiB. Only one completes
                // the final record. Keep the stream live across the check.
                let mut reply = record.repeat(16);
                if !complete {
                    reply[15 * record.len() + 4] += 1;
                }
                let mut received = vec![0; reply.len()];
                tokio::try_join!(server.write_all(&reply), client.read_exact(&mut received))
                    .unwrap();
                assert!(received == reply);
                let reopen = start + Duration::from_secs(300);
                let next = learning.lock().unwrap().begin(&policy, reopen).unwrap();
                assert_eq!(next == attempt, path.paired_gateway() && complete);
            };
            tokio::select! {
                () = relay => panic!("relay ended before reconnect"),
                result = timeout(Duration::from_secs(5), exchange) => result.unwrap(),
            }
        }
    }
}

#[cfg(feature = "media-engine")]
#[tokio::test]
async fn paired_gateway_previous_transfer_cannot_pin_repeated_failed_connections() {
    let good = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let other = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut record = vec![0; 16_389];
    record[..5].copy_from_slice(&[23, 3, 3, 64, 0]);
    let full = record.repeat(16);
    let mut partial = record.clone();
    partial.extend(&record[..5296]);
    for path in [TrialPath::PairedGateway, TrialPath::PairedOuterGateway] {
        let s = session();
        let failures = AtomicU64::new(0);
        paired_gateway_exchange(&s, &good, &failures, path, 5, &full, GatewayEnd::Complete).await;
        // Only one retry may rely on the other endpoint's past progress.
        for expected in [5, 5, 64, 16, 5] {
            paired_gateway_exchange(
                &s,
                &other,
                &failures,
                path,
                expected,
                &partial,
                GatewayEnd::Reset,
            )
            .await;
        }
        assert_eq!(failures.load(Ordering::Relaxed), 5);
        assert_eq!(s.paired_gateway_progress(), (true, true));
    }
}

#[cfg(feature = "media-engine")]
#[tokio::test]
async fn paired_gateway_change_after_empty_eof_is_separate_from_fast_failure() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s = session();
    let failures = AtomicU64::new(0);
    let path = TrialPath::PairedGateway;
    paired_gateway_exchange(&s, &listener, &failures, path, 5, &[], GatewayEnd::EarlyEof).await;
    assert_eq!(s.paired_gateway_progress(), (false, false));
    assert_eq!(s.voice_gateway_stats().1.empty_eof, 1);
    let complete = [23, 3, 3, 0, 1, 7];
    paired_gateway_exchange(
        &s,
        &listener,
        &failures,
        path,
        64,
        &complete,
        GatewayEnd::Complete,
    )
    .await;
    assert_eq!(s.paired_gateway_progress(), (false, true));

    // A previous success on a different peer must not turn a series of
    // empty replies into unlimited retries of the same strategy either.
    let other = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s = session();
    let mut record = vec![0; 16_389];
    record[..5].copy_from_slice(&[23, 3, 3, 64, 0]);
    paired_gateway_exchange(
        &s,
        &other,
        &failures,
        path,
        5,
        &record.repeat(16),
        GatewayEnd::Complete,
    )
    .await;
    for expected in [5, 5, 64] {
        paired_gateway_exchange(
            &s,
            &listener,
            &failures,
            path,
            expected,
            &[],
            GatewayEnd::EarlyEof,
        )
        .await;
    }
    assert_eq!(s.paired_gateway_progress(), (false, true));
}

#[cfg(feature = "media-engine")]
#[tokio::test]
async fn paired_gateway_partial_eof_does_not_repeat_the_same_failed_startup() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut partial = vec![0; 8192];
    partial[..5].copy_from_slice(&[23, 3, 3, 64, 0]);
    for path in [TrialPath::PairedGateway, TrialPath::PairedOuterGateway] {
        let s = session();
        let failures = AtomicU64::new(0);
        paired_gateway_exchange(
            &s,
            &listener,
            &failures,
            path,
            5,
            &partial,
            GatewayEnd::EarlyEof,
        )
        .await;
        assert_eq!(s.voice_gateway_stats().1.partial_eof, 1);
        paired_gateway_exchange(
            &s,
            &listener,
            &failures,
            path,
            64,
            &partial,
            GatewayEnd::EarlyEof,
        )
        .await;
        assert_eq!(s.paired_gateway_progress(), (true, true));
    }
}

#[cfg(feature = "media-engine")]
#[tokio::test]
async fn paired_gateway_unknown_socket_cannot_consume_a_verified_retry() {
    use TrialPath::{PairedGateway, PairedOuterGateway, UnverifiedGateway};
    let s = session();
    let failures = AtomicU64::new(0);
    // Interleave admitted and rejected opens on one listener. A short
    // truncated record trains only its own socket class. No application
    // requests, DNS, external connections or captured payloads are used.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    for (path, expected, changed) in [
        (PairedGateway, 5, false),
        (UnverifiedGateway, 5, false),
        (UnverifiedGateway, 64, false),
        (PairedOuterGateway, 5, false),
        (PairedGateway, 64, true),
        (PairedOuterGateway, 64, true),
    ] {
        let response = [23, 3, 3, 0, 2, 1];
        paired_gateway_exchange(
            &s,
            &listener,
            &failures,
            path,
            expected,
            &response,
            GatewayEnd::Reset,
        )
        .await;
        assert_eq!(s.paired_gateway_progress(), (true, changed));
    }
    assert_eq!(failures.load(Ordering::Relaxed), 6);
    assert_eq!(s.voice_gateway_stats(), (6, s.relay_ends()));
}

#[cfg(feature = "media-engine")]
#[tokio::test]
async fn fixed_gateway_does_not_spend_the_next_connection_retrying_an_unchanged_peer_and_mode() {
    // A read reset at a complete boundary (physical 86b) is still an
    // error. Reproduce the total with dummy records, never client bytes.
    use TrialPath::{
        EligibleGateway, FixedGateway, OuterGateway, PairedGateway, PairedOuterGateway,
    };
    enum End {
        Reset,
        Gap,
        Fin,
        #[cfg(windows)]
        Ack,
        #[cfg(windows)]
        LateAck,
    }
    for (path, end, bytes, boundary) in [
        #[cfg(windows)]
        (OuterGateway, End::Ack, 21_711, true),
        #[cfg(windows)]
        (PairedGateway, End::Ack, 21_711, true),
        #[cfg(windows)]
        (PairedOuterGateway, End::Ack, 21_711, true),
        #[cfg(windows)]
        (PairedOuterGateway, End::LateAck, 21_711, true),
        (PairedGateway, End::Reset, 21_685, true),
        (PairedOuterGateway, End::Reset, 21_685, true),
        (PairedOuterGateway, End::Gap, 22_761, false),
        (OuterGateway, End::Fin, 22_779, false),
        (FixedGateway, End::Fin, 22_779, false),
        (EligibleGateway, End::Fin, 22_779, false),
        (OuterGateway, End::Reset, 22_706, true),
        (OuterGateway, End::Gap, 22_761, false),
        (EligibleGateway, End::Reset, 21_683usize, true),
        (EligibleGateway, End::Reset, 23_651, false),
        (FixedGateway, End::Reset, 21_683, true),
        (FixedGateway, End::Reset, 23_651, false),
        (FixedGateway, End::Gap, 23_651, false),
    ] {
        let reset = matches!(end, End::Reset);
        let gap = matches!(end, End::Gap);
        let fin = matches!(end, End::Fin);
        #[cfg(windows)]
        let ack = matches!(end, End::Ack | End::LateAck);
        #[cfg(not(windows))]
        let ack = false;
        let s = session();
        let policy = s.classify("gateway.discord.gg").unwrap();
        let failures = AtomicU64::new(0);
        let (mut client, inbound) = tokio::io::duplex(32768);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open = || async {
            let (client, server) = tokio::join!(
                TcpStream::connect(listener.local_addr().unwrap()),
                listener.accept()
            );
            (client.unwrap(), server.unwrap().0)
        };
        let (outbound, mut server) = open().await;
        let peer = outbound.peer_addr().unwrap();
        let first = s
            .learning
            .lock()
            .unwrap()
            .begin(&policy, Instant::now())
            .unwrap();
        let mut reply = vec![23, 3, 3, 0x40, 0];
        reply.resize(16389, 0);
        // The desktop client in 115 stopped 1,424 bytes into another
        // record. Reproduce only the lengths with synthetic payloads.
        if path == OuterGateway && gap {
            let size = (21_337 - reply.len() - 5) as u16;
            reply.extend([23, 3, 3]);
            reply.extend(size.to_be_bytes());
            reply.resize(21_337, 0);
        }
        let last = if boundary {
            (bytes - reply.len() - 5) as u16
        } else {
            16_384
        };
        reply.extend([23, 3, 3]);
        reply.extend(last.to_be_bytes());
        reply.resize(bytes, 0);
        let relay = s.relay_trial(inbound, outbound, &policy, &failures, path);
        #[cfg(windows)]
        let relay = async {
            if ack {
                // In the late case the first sample sees an outstanding
                // write before any timeout. Two later samples must agree.
                let first_sample = matches!(end, End::Ack).then_some(0);
                socket_observer::ACK_SAMPLES
                    .scope(std::cell::Cell::new(first_sample), relay)
                    .await
            } else {
                relay.await
            }
        };
        #[cfg(windows)]
        let slack = match end {
            End::Ack => 7,
            End::LateAck => 10,
            _ => 3,
        };
        #[cfg(not(windows))]
        let slack = 3;
        timeout(DISCORD_PROGRESS_GAP + Duration::from_secs(slack), async {
            tokio::join!(relay, async {
                exchange_test_hello(&mut client, &mut server).await;
                server.write_all(&reply).await.unwrap();
                if ack {
                    // Physical 143. Keep the upload open after a fresh write
                    // following two complete reply records. No client FIN.
                    let mut delivered = vec![0; reply.len()];
                    client.read_exact(&mut delivered).await.unwrap();
                    assert_eq!(delivered, reply);
                    let mut upload = [0; 139];
                    upload[..5].copy_from_slice(&[23, 3, 3, 0, 134]);
                    client.write_all(&upload).await.unwrap();
                    let mut received = [0; 139];
                    server.read_exact(&mut received).await.unwrap();
                    assert_eq!(received, upload);
                    assert_eq!(client.read(&mut received).await.unwrap(), 0);
                    return;
                }
                if fin {
                    server.shutdown().await.unwrap();
                    client.shutdown().await.unwrap();
                }
                if reset {
                    let mut delivered = vec![0; reply.len()];
                    client.read_exact(&mut delivered).await.unwrap();
                    assert_eq!(delivered, reply);
                    socket2::SockRef::from(&server)
                        .set_linger(Some(Duration::ZERO))
                        .unwrap();
                    drop(server);
                    return;
                }
                let mut received = Vec::new();
                client.read_to_end(&mut received).await.unwrap();
                assert_eq!(received, reply);
            });
        })
        .await
        .unwrap();
        assert_eq!(failures.load(Ordering::Relaxed), 1);
        if path == OuterGateway && gap {
            assert_eq!(s.gateway_gaps(), (1, 22_761, 21_337));
        }
        #[cfg(windows)]
        match s.gateway_socket() {
            Some(line) => {
                assert!(gap);
                assert!(line.starts_with(&format!("Discord gateway delivered {bytes} TCP at_gap ")));
                assert!(line.contains(" queued=0 "));
                assert!(line.ends_with(&format!(" cap=5 read={bytes}")));
                assert!(!line.contains("127.0.0.1"));
                assert!(!line.contains("peek"));
            }
            None => assert!(!gap || path.paired_gateway()),
        }
        assert_eq!(s.gateway_cancelled(), GatewayCancellation::default());
        #[cfg(windows)]
        assert_eq!(
            s.gateway_ack_stalls(),
            if ack { (1, 139, 139) } else { (0, 0, 0) }
        );
        assert_eq!(s.relay_ends().other_timeout, u64::from(ack));
        assert_eq!(s.relay_ends().record_timeout, u64::from(gap));
        assert_eq!(s.relay_ends().partial_eof, u64::from(fin));
        assert_eq!(s.relay_ends().upstream_read, u64::from(reset));
        let fixed = u64::from(matches!(path, FixedGateway | OuterGateway));
        let paired = path.paired_gateway();
        assert_eq!(s.paired_gateway_progress(), (paired, false));
        if paired {
            assert_eq!(s.voice_gateway_stats(), (1, s.relay_ends()));
        }
        if reset {
            let sample = s.gateway_reset().unwrap();
            assert_eq!(sample.bytes, bytes as u64);
            assert_eq!(
                sample.complete,
                if boundary { bytes as u64 } else { 16_389 }
            );
            assert!(!sample.client_done);
            assert_eq!(sample.since_reply, sample.since_progress);
        } else {
            assert_eq!(s.gateway_reset(), None);
        }
        let candidates = [peer, SocketAddr::from(([127, 0, 0, 2], peer.port()))];
        assert_eq!(
            s.gateway_retry(&policy, peer, &candidates),
            Err(crate::adaptive::GatewaySkip::NoStall)
        );
        let later = Instant::now() + Duration::from_secs(60);
        let visible = s.learning.lock().unwrap().begin(&policy, later).unwrap();
        let outer = s
            .outer_origins
            .lock()
            .unwrap()
            .begin(&policy, later)
            .unwrap();
        if matches!(path, OuterGateway | PairedOuterGateway) {
            assert_eq!(outer.mode.cap(), Some(64));
            assert_eq!(outer.paired_gateway_retry, paired);
            assert!(!visible.paired_gateway_retry);
            assert_eq!(
                first.mode, visible.mode,
                "outer reset changed the visible gateway"
            );
            assert_ne!(first.mode, outer.mode);
        } else {
            assert_ne!(first.mode, visible.mode);
            assert_eq!(outer.mode, first.mode);
            assert_eq!(visible.paired_gateway_retry, paired);
            assert!(!outer.paired_gateway_retry);
        }
        assert_eq!(s.fixed_gateway(), (fixed, 0));
        // A new client open goes to the same listening port. Confirm the
        // new mode on the wire and finish a complete response on it.
        let (outbound, mut server) = open().await;
        assert_eq!(outbound.peer_addr().unwrap(), peer);
        let (mut client, inbound) = tokio::io::duplex(32768);
        let mut hello = vec![22, 3, 1, 0, 150, 1, 0, 0, 146];
        hello.resize(155, 0);
        let response = [23, 3, 3, 0, 1, 7];
        timeout(Duration::from_secs(3), async {
            tokio::join!(
                s.relay_trial(inbound, outbound, &policy, &failures, path),
                async {
                    client.write_all(&hello).await.unwrap();
                    client.shutdown().await.unwrap();
                    let mut data = Vec::new();
                    client.read_to_end(&mut data).await.unwrap();
                    assert_eq!(data, response);
                },
                async {
                    let mut bytes = Vec::new();
                    server.read_to_end(&mut bytes).await.unwrap();
                    assert_eq!(bytes.len(), hello.len() + 10);
                    assert_eq!(&bytes[..5], &[22, 3, 1, 0, 64]);
                    server.write_all(&response).await.unwrap();
                    server.shutdown().await.unwrap();
                }
            );
        })
        .await
        .unwrap();
        assert_eq!(s.fixed_gateway(), (fixed, fixed));
        assert_eq!(s.paired_gateway_progress(), (paired, paired));
        assert_eq!(failures.load(Ordering::Relaxed), 1);
    }
}

#[cfg(feature = "media-engine")]
#[tokio::test]
async fn gateway_diagnostics_only_release_broken_half_closed_connections() {
    use TrialPath::{EligibleGateway, FixedGateway, OuterGateway, VoiceGateway};
    for path in [VoiceGateway, OuterGateway, FixedGateway, EligibleGateway] {
        for (response, partial, empty) in [
            (&[23, 3, 3, 0, 5, 1][..], 1, 0),
            (&[][..], 0, 1),
            (&[23, 3, 3, 0, 1, 1][..], 0, 0),
        ] {
            let s = session();
            let policy = s.classify("gateway.discord.gg").unwrap();
            let failures = AtomicU64::new(0);
            let (mut client, inbound) = tokio::io::duplex(128);
            let (outbound, mut server) = pair().await;
            let relay = s.relay_trial(inbound, outbound, &policy, &failures, path);
            let exchange = async {
                exchange_test_hello(&mut client, &mut server).await;
                server.write_all(response).await.unwrap();
                server.shutdown().await.unwrap();
                let mut received = Vec::new();
                client.read_to_end(&mut received).await.unwrap();
                assert_eq!(received, response);
                if partial + empty == 0 {
                    // A complete record permits the client to finish uploading.
                    client.write_all(b"tail").await.unwrap();
                    let mut tail = [0; 4];
                    server.read_exact(&mut tail).await.unwrap();
                    assert_eq!(&tail, b"tail");
                    client.shutdown().await.unwrap();
                }
                // Otherwise the relay must close even if the client never sends FIN.
                assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
            };
            timeout(Duration::from_secs(2), async {
                tokio::join!(relay, exchange)
            })
            .await
            .expect("gateway kept the upstream open after a failed EOF");
            let ends = s.relay_ends();
            assert_eq!((ends.partial_eof, ends.empty_eof), (partial, empty));
            assert_eq!(failures.load(Ordering::Relaxed), partial + empty);
            if path == TrialPath::VoiceGateway {
                assert_eq!(s.voice_gateway_stats(), (1, ends));
                assert_eq!(s.fixed_gateway(), (0, 0));
            } else {
                assert_eq!(s.voice_gateway_stats(), (0, RelayEnds::default()));
            }
            assert_eq!(s.stats.lock().unwrap().active, 0);
            assert_eq!(s.gateway_gaps(), (0, 0, 0));
        }
    }
}

#[tokio::test]
async fn trial_relay_counts_a_partial_record_timeout_without_waiting_for_eof() {
    let s = session();
    let policy = s.classify("gateway.discord.gg").unwrap();
    let failures = AtomicU64::new(0);
    let (mut client, inbound) = tokio::io::duplex(128);
    let (outbound, mut server) = pair().await;
    #[cfg(feature = "media-engine")]
    let peers = {
        let peer = outbound.peer_addr().unwrap();
        [peer, SocketAddr::from(([127, 0, 0, 2], peer.port()))]
    };
    let relay = s.relay_trial(
        inbound,
        outbound,
        &policy,
        &failures,
        TrialPath::EligibleGateway,
    );
    timeout(DISCORD_START_RECORD_GAP + Duration::from_secs(3), async {
        tokio::join!(relay, async {
            exchange_test_hello(&mut client, &mut server).await;
            #[cfg(feature = "media-engine")]
            {
                // A complete short reply must leave the same address eligible.
                let reply = [23, 3, 3, 0, 1, 7];
                server.write_all(&reply).await.unwrap();
                let mut received = [0; 6];
                client.read_exact(&mut received).await.unwrap();
                assert_eq!(received, reply);
                assert_eq!(
                    s.gateway_retry(&policy, peers[0], &peers),
                    Err(crate::adaptive::GatewaySkip::NoStall)
                );
            }
            server.write_all(&[23, 3, 3, 0, 5, 1]).await.unwrap();
            let mut received = Vec::new();
            client.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, [23, 3, 3, 0, 5, 1]);
        });
    })
    .await
    .unwrap();
    assert_eq!(failures.load(Ordering::Relaxed), 1);
    assert_eq!(s.relay_ends().record_timeout, 1);
    #[cfg(feature = "media-engine")]
    {
        // The failed stream ended. Only a new open on that gateway may move.
        let [original, other] = peers;
        assert_eq!(
            s.gateway_retry(&policy, original, &peers).map(|c| c.peer),
            Ok(other)
        );
        assert_eq!(
            s.gateway_retry(&policy, original, &[original]),
            Err(crate::adaptive::GatewaySkip::NoAlternative)
        );
        assert_eq!(
            s.gateway_retry(&policy, other, &peers),
            Err(crate::adaptive::GatewaySkip::DifferentPeer)
        );
        let login = s.classify("discord.com").unwrap();
        assert_eq!(
            s.gateway_retry(&login, original, &peers),
            Err(crate::adaptive::GatewaySkip::OutOfScope)
        );
    }
}

#[tokio::test]
async fn trial_relay_reports_a_confirmed_eof_before_cancellation_but_ignores_unused_connections() {
    let s = session();
    let policy = s.classify("gateway.discord.gg").unwrap();
    let failures = AtomicU64::new(0);
    for used in [false, true] {
        let (mut client, inbound) = tokio::io::duplex(128);
        let (outbound, mut server) = pair().await;
        let relay = s.relay_trial(inbound, outbound, &policy, &failures, TrialPath::Ordinary);
        timeout(Duration::from_secs(3), async {
            if used {
                tokio::select! {
                    _ = relay => panic!("the client kept its upload open"),
                    _ = async {
                        exchange_test_hello(&mut client, &mut server).await;
                        server.write_all(&[23, 3, 3, 0, 5, 1]).await.unwrap();
                        server.shutdown().await.unwrap();
                        let mut received = Vec::new();
                        client.read_to_end(&mut received).await.unwrap();
                        assert_eq!(received.len(), 6);
                        assert_eq!(failures.load(Ordering::Relaxed), 1);
                    } => {}
                }
            } else {
                tokio::join!(relay, async {
                    client.shutdown().await.unwrap();
                    assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
                    server.shutdown().await.unwrap();
                });
                assert_eq!(failures.load(Ordering::Relaxed), 0);
            }
        })
        .await
        .unwrap();
    }
    let stats = s.stats.lock().unwrap();
    assert_eq!((stats.ends.unused, stats.ends.partial_eof), (1, 1));
    assert_eq!((stats.active, stats.failed), (0, 1));
}

#[tokio::test]
async fn discord_client_voice_releases_failed_eof_but_preserves_clean_half_close() {
    let proxy = || Session::discord_client("127.0.0.1:41411".parse().unwrap(), "test");
    check_control_close(proxy, "eu-west101.discord.media", false, true).await;
    check_control_close(session, "eu-west101.discord.media", false, false).await;
}

#[tokio::test]
async fn discord_client_paired_control_releases_failed_eof_only_on_visible_local_origins() {
    for host in [
        "updates.discord.com",
        "discord.com",
        "eu-west101.discord.media",
    ] {
        check_control_close(session, host, true, true).await;
        check_control_close(session, host, false, false).await;
    }
    for host in ["discord.gg", "sub.eu-west101.discord.media"] {
        check_control_close(session, host, true, false).await;
    }
}

async fn check_control_close(
    make: impl Fn() -> Session,
    host: &str,
    visible_paired: bool,
    release_failed: bool,
) {
    let complete = [23, 3, 3, 0, 1, 7];
    let truncated = [23, 3, 3, 0, 9, 8];
    for tail in [truncated.as_slice(), &[][..], complete.as_slice()] {
        let s = make();
        let release = release_failed && tail != complete;
        let policy = s.classify(host).unwrap();
        let (mut client, inbound) = tokio::io::duplex(128);
        let (outbound, mut server) = pair().await;
        let exchange = async {
            exchange_test_hello(&mut client, &mut server).await;
            if !tail.is_empty() {
                server.write_all(&complete).await.unwrap();
                let mut first = [0; 6];
                client.read_exact(&mut first).await.unwrap();
                assert_eq!(first, complete);
                server.write_all(tail).await.unwrap();
            }
            server.shutdown().await.unwrap();
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, tail);
            if !release {
                client.write_u8(42).await.unwrap();
                assert_eq!(server.read_u8().await.unwrap(), 42);
                client.shutdown().await.unwrap();
            }
            assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
        };
        timeout(Duration::from_secs(3), async {
            tokio::join!(
                s.relay_routed_tls(inbound, outbound, &policy, visible_paired),
                exchange
            );
        })
        .await
        .unwrap_or_else(|_| {
            panic!("relay stuck for {host}, paired={visible_paired}, tail={tail:?}")
        });
        let stats = s.stats.lock().unwrap();
        assert_eq!(stats.active, 0);
        assert_eq!(stats.ends.partial_eof, u64::from(tail == truncated));
        assert_eq!(stats.ends.empty_eof, u64::from(tail.is_empty()));
        assert_eq!(stats.failed, stats.ends.partial_eof + stats.ends.empty_eof);
    }
}

#[tokio::test]
async fn media_failed_eof_frees_the_relay_but_clean_half_close_keeps_upload_open() {
    let partial = [23, 3, 3, 0, 9, 1];
    let complete = [23, 3, 3, 0, 1, 1];
    for (response, partial_eof, empty_eof, cancelled) in [
        (partial.as_slice(), 1, 0, 0),
        (&[][..], 0, 1, 0),
        (complete.as_slice(), 0, 0, 1),
    ] {
        let s = session();
        let policy = s.classify("cdn.discordapp.com").unwrap();
        let (mut client, stream) = tokio::io::duplex(128);
        let (outbound, mut server) = pair().await;
        let peer = outbound.peer_addr().unwrap();
        let other = "127.0.0.2:443".parse().unwrap();
        let mut hello = [0; 105];
        hello[..9].copy_from_slice(&[22, 3, 1, 0, 100, 1, 0, 0, 96]);
        client.write_all(&hello).await.unwrap();
        // The client keeps its writer alive even after seeing EOF. A
        // broken reply must release the socket and the relay slot anyway.
        let mut peers = [peer, other];
        let failure = partial_eof + empty_eof;
        timeout(Duration::from_secs(3), async {
            let relay = s.relay_tls(stream, outbound, &policy);
            let exchange = async {
                server.read_exact(&mut [0; 115]).await.unwrap();
                server.write_all(response).await.unwrap();
                server.shutdown().await.unwrap();
                let mut reply = Vec::new();
                client.read_to_end(&mut reply).await.unwrap();
                assert_eq!(reply, response);
                s.learning
                    .lock()
                    .unwrap()
                    .rank(&policy, Instant::now(), &mut peers);
                if failure == 1 {
                    assert_eq!(server.read(&mut [0; 1]).await.unwrap(), 0);
                } else {
                    client.write_all(b"tail").await.unwrap();
                    let mut tail = [0; 4];
                    server.read_exact(&mut tail).await.unwrap();
                    assert_eq!(&tail, b"tail");
                }
            };
            if failure == 1 {
                tokio::join!(relay, exchange);
            } else {
                tokio::select! {
                    _ = relay => panic!("clean half-close cut off the upload"),
                    _ = exchange => {}
                }
            }
        })
        .await
        .expect("relay retained a broken media connection");
        assert_eq!(
            peers,
            if failure == 1 {
                [other, peer]
            } else {
                [peer, other]
            }
        );
        assert_eq!(
            s.relay_ends(),
            RelayEnds {
                partial_eof,
                empty_eof,
                cancelled,
                ..Default::default()
            }
        );
        let stats = s.stats.lock().unwrap();
        assert_eq!(
            (stats.active, stats.failed, stats.switches),
            (0, failure, failure)
        );
    }
}

#[tokio::test]
async fn media_partial_eof_after_client_fin_still_demotes_the_peer() {
    let s = session();
    let policy = s.classify("cdn.discordapp.com").unwrap();
    let (mut client, inbound) = tokio::io::duplex(128);
    let (outbound, mut server) = pair().await;
    let mut hello = [0; 105];
    hello[..9].copy_from_slice(&[22, 3, 1, 0, 100, 1, 0, 0, 96]);
    client.write_all(&hello).await.unwrap();
    client.shutdown().await.unwrap();
    timeout(Duration::from_secs(3), async {
        tokio::join!(s.relay_tls(inbound, outbound, &policy), async {
            let mut request = Vec::new();
            server.read_to_end(&mut request).await.unwrap();
            assert_eq!(request.len(), hello.len() + 10);
            server.write_all(&[23, 3, 3, 0, 9, 1]).await.unwrap();
            server.shutdown().await.unwrap();
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply.len(), 6);
        });
    })
    .await
    .unwrap();
    assert_eq!(s.relay_ends().partial_eof, 1);
    let stats = s.stats.lock().unwrap();
    assert_eq!((stats.failed, stats.switches), (1, 1));
}

#[tokio::test]
async fn media_silent_peer_after_client_fin_loses_preference() {
    let s = session();
    let policy = s.classify("cdn.discordapp.com").unwrap();
    let (mut client, inbound) = tokio::io::duplex(128);
    let (outbound, mut server) = pair().await;
    let silent = outbound.peer_addr().unwrap();
    let mut peers = preferred_pair(&s, &policy, silent);
    let other = peers[1];

    let mut hello = [0; 105];
    hello[..9].copy_from_slice(&[22, 3, 1, 0, 100, 1, 0, 0, 96]);
    client.write_all(&hello).await.unwrap();
    client.shutdown().await.unwrap();
    timeout(LOCAL_HELLO_TIMEOUT * 2 + Duration::from_secs(2), async {
        tokio::join!(s.relay_tls(inbound, outbound, &policy), async {
            let mut request = Vec::new();
            server.read_to_end(&mut request).await.unwrap();
            assert_eq!(request.len(), hello.len() + 10);
            // Hold the server writer open until the relay times out.
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        });
    })
    .await
    .unwrap();
    assert_eq!(s.relay_ends().other_timeout, 1);
    s.learning
        .lock()
        .unwrap()
        .rank(&policy, Instant::now(), &mut peers);
    assert_eq!(peers, [other, silent]);
    let stats = s.stats.lock().unwrap();
    assert_eq!((stats.active, stats.failed, stats.switches), (0, 1, 1));
}

fn preferred_pair(s: &Session, policy: &RoutePolicyResult, peer: SocketAddr) -> [SocketAddr; 2] {
    let mut book = s.learning.lock().unwrap();
    let now = Instant::now();
    let ticket = book.begin(policy, now).unwrap();
    book.progressing(policy, ticket, now, peer);
    let other = "127.0.0.2:443".parse().unwrap();
    let mut peers = [other, peer];
    book.rank(policy, now, &mut peers);
    assert_eq!(peers, [peer, other]);
    peers
}

#[tokio::test]
async fn media_retry_on_close_observes_a_mid_record_timeout() {
    // Sample the next connection's ranking at the instant the client
    // stream is dropped, rather than after relay_tls returns.
    struct ObserveClose<'a> {
        session: &'a Session,
        policy: &'a RoutePolicyResult,
        peers: &'a mut [SocketAddr; 2],
    }
    impl AsyncRead for ObserveClose<'_> {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }
    impl Drop for ObserveClose<'_> {
        fn drop(&mut self) {
            self.session
                .learning
                .lock()
                .unwrap()
                .rank(self.policy, Instant::now(), self.peers);
        }
    }
    let s = session();
    let policy = s.classify("cdn.discordapp.com").unwrap();
    let (outbound, mut server) = pair().await;
    let peer = outbound.peer_addr().unwrap();
    let mut peers = preferred_pair(&s, &policy, peer);
    let other = peers[1];
    let mut hello = [0; 105];
    hello[..9].copy_from_slice(&[22, 3, 1, 0, 100, 1, 0, 0, 96]);
    let mut reply = vec![1; 23_634];
    for offset in [0, 16_389] {
        reply[offset..offset + 5].copy_from_slice(&[23, 3, 3, 64, 0]);
    }
    let mut received = Vec::new();
    let reader = hello.as_slice().chain(ObserveClose {
        session: &s,
        policy: &policy,
        peers: &mut peers,
    });
    let client = tokio::io::join(reader, &mut received);
    timeout(DISCORD_PROGRESS_GAP + Duration::from_secs(3), async {
        tokio::join!(s.relay_tls(client, outbound, &policy), async {
            let mut request = Vec::new();
            server.read_to_end(&mut request).await.unwrap();
            assert_eq!(request.len(), hello.len() + 10);
            server.write_all(&reply).await.unwrap();
        });
    })
    .await
    .unwrap();
    assert_eq!(received, reply);
    assert_eq!(s.relay_ends().record_timeout, 1);
    assert_eq!(peers, [other, peer]);
    assert_eq!(s.stats.lock().unwrap().switches, 1);
}

#[tokio::test]
async fn media_read_distinguishes_socket_timeout_from_record_deadline() {
    async fn classify(tail: impl AsyncRead + Unpin) -> RelayEnds {
        let progress = Mutex::new(Progress::default());
        let partial = [23, 3, 3, 0, 9, 1];
        let error = pump(
            partial.as_slice().chain(tail),
            tokio::io::sink(),
            PumpStart::Reply {
                progress: &progress,
                stats: &Mutex::new(Stats::default()),
                live: false,
                startup: None,
                proxy: None,
            },
            |bytes| {
                progress.lock().unwrap().downstream.record(bytes);
                Some(Duration::from_millis(10))
            },
            |failed| progress.lock().unwrap().server_failed = failed,
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        let mut ends = RelayEnds::default();
        ends.observe(&progress.into_inner().unwrap(), Some(error.kind()));
        ends
    }

    let (silent, _keep_open) = tokio::io::duplex(1);
    assert_eq!(
        classify(silent).await,
        RelayEnds {
            record_timeout: 1,
            ..Default::default()
        }
    );
    assert_eq!(
        classify(ReadFault(io::ErrorKind::TimedOut)).await,
        RelayEnds {
            socket_record_timeout: 1,
            ..Default::default()
        }
    );
}

#[tokio::test]
async fn media_read_timeout_after_client_fin_is_counted_once() {
    let s = session();
    let policy = s.classify("cdn.discordapp.com").unwrap();
    let (mut client, inbound) = tokio::io::duplex(128);
    let (outbound, mut server) = pair().await;
    let mut hello = [0; 105];
    hello[..9].copy_from_slice(&[22, 3, 1, 0, 100, 1, 0, 0, 96]);
    let partial = [23, 3, 3, 0, 9, 1];
    client.write_all(&hello).await.unwrap();
    client.shutdown().await.unwrap();
    timeout(DISCORD_START_RECORD_GAP + Duration::from_secs(3), async {
        tokio::join!(s.relay_tls(inbound, outbound, &policy), async {
            let mut request = Vec::new();
            server.read_to_end(&mut request).await.unwrap();
            assert_eq!(request.len(), hello.len() + 10);
            server.write_all(&partial).await.unwrap();
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, partial);
        });
    })
    .await
    .unwrap();
    assert_eq!(
        s.relay_ends(),
        RelayEnds {
            record_timeout: 1,
            ..Default::default()
        }
    );
    let stats = s.stats.lock().unwrap();
    assert_eq!((stats.active, stats.failed, stats.switches), (0, 1, 1));
}

#[test]
fn malformed_reply_never_counts_as_download_progress() {
    let mut p = Progress::default();
    p.record(false);
    p.record(true);
    p.downstream.record(&[0xa7; 32768]);
    p.server_eof = true;
    assert_eq!(p.outcome(false), Outcome::Ignore);
}

#[tokio::test]
async fn measured_media_uses_fresh_wire_framing_without_reading_or_training_sibling_history() {
    for name in ["cdn.discordapp.com", "media.discordapp.net"] {
        let s = session();
        let policy = s.classify(name).unwrap();
        let mut hello = [0; 155];
        hello[..9].copy_from_slice(&[22, 3, 1, 0, 150, 1, 0, 0, 146]);
        hello[90..90 + name.len()].copy_from_slice(name.as_bytes());
        let mut record = vec![0; 16389];
        record[..5].copy_from_slice(&[23, 3, 3, 64, 0]);
        let large = record.repeat(16);
        let partial = &record[..11];
        let mut sibling = None;
        // Two truncated replies exhaust the normal Split5 retry. The next
        // two sockets must use the separately verified Relay choice.
        for (measured, cap, reply) in [
            (false, 5, partial),
            (false, 5, partial),
            (true, 5, large.as_slice()),
            (true, 5, partial),
            (false, 64, partial),
        ] {
            let (mut client, inbound) = tokio::io::duplex(8192);
            let (outbound, mut server) = pair().await;
            let peer = outbound.peer_addr().unwrap();
            if measured && sibling.is_none() {
                let mut book = s.learning.lock().unwrap();
                let now = Instant::now();
                let ticket = book.begin(&policy, now).unwrap();
                assert_eq!(ticket.mode.cap(), Some(64));
                let other = SocketAddr::from(([127, 0, 0, 2], peer.port()));
                let hint = book.progressing(&policy, ticket, now, other).unwrap();
                sibling = Some((ticket, other, hint));
            }
            let relay = async {
                if measured {
                    s.relay_measured_media(inbound, outbound, &policy).await;
                } else {
                    s.relay_tls(inbound, outbound, &policy).await;
                }
            };
            timeout(Duration::from_secs(5), async {
                tokio::join!(relay, async {
                    client.write_all(&hello).await.unwrap();
                    client.shutdown().await.unwrap();
                    let mut wire = Vec::new();
                    server.read_to_end(&mut wire).await.unwrap();
                    let expected = records::browser_record(&mut &hello[..], Some((name, cap)))
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(&wire[..5], &[22, 3, 1, 0, cap as u8]);
                    assert_eq!(wire, expected);
                    let mut received = vec![0; reply.len()];
                    tokio::try_join!(server.write_all(reply), client.read_exact(&mut received))
                        .unwrap();
                    assert_eq!(received, reply);
                    server.shutdown().await.unwrap();
                });
            })
            .await
            .unwrap();
            if measured {
                let (ticket, other, hint) = sibling.unwrap();
                let mut book = s.learning.lock().unwrap();
                let now = Instant::now();
                assert_eq!(book.begin(&policy, now), Some(ticket));
                let mut peers = [peer, other];
                assert_eq!(book.rank(&policy, now, &mut peers), Some(hint));
                assert_eq!(peers[0], other);
            }
        }
        let stats = s.stats.lock().unwrap();
        assert_eq!(
            (stats.opened, stats.local, stats.geph, stats.active),
            (5, 5, 0, 0)
        );
        assert_eq!(
            (stats.ends.partial_eof, stats.failed, stats.switches),
            (4, 4, 3)
        );
        assert_eq!(stats.received, (large.len() + 4 * partial.len()) as u64);
    }
}

#[tokio::test]
async fn measured_media_rejects_hosts_and_policies_outside_the_two_local_assets() {
    let s = session();
    let mut invalid = s.classify("cdn.discordapp.com").unwrap();
    invalid.strategy_set = StrategySet::Geph;
    for policy in [
        s.classify("cdn.discordapp.com.example.org").unwrap(),
        s.classify("gateway.discord.gg").unwrap(),
        s.classify("www.youtube.com").unwrap(),
        s.classify("chatgpt.com").unwrap(),
        invalid,
    ] {
        let (mut client, inbound) = tokio::io::duplex(128);
        let (outbound, mut server) = pair().await;
        client
            .write_all(&[22, 3, 1, 0, 4, 1, 0, 0, 0])
            .await
            .unwrap();
        client.shutdown().await.unwrap();
        timeout(
            Duration::from_secs(2),
            s.relay_measured_media(inbound, outbound, &policy),
        )
        .await
        .unwrap();
        assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
    }
    let stats = s.stats.lock().unwrap();
    assert_eq!((stats.opened, stats.geph, stats.unsupported), (0, 0, 5));
}

#[test]
fn paired_media_reserves_cold_selection_time_only_for_the_first_reply() {
    let class = RouteClass::LocalBypass;
    let first_byte = Framing::PairedMedia.first_response_limit(class);
    assert_eq!(first_byte, Duration::from_secs(30));
    assert_eq!(
        Framing::SystemHandoff.first_response_limit(class),
        RECORD_GAP
    );
    assert_eq!(
        Framing::Adaptive.first_response_limit(class),
        LOCAL_HELLO_TIMEOUT
    );
    let mut progress = Progress {
        first_byte,
        ..Default::default()
    };
    progress.record(false);
    let deadline = progress.last + first_byte;
    progress.record(false);
    assert_eq!(progress.deadline(), deadline);
    progress.record(true);
    assert!(progress.waiting.is_none());
}

#[tokio::test]
async fn adapter_handoff_keeps_the_hello_intact_and_does_not_teach_browser_framing() {
    for paired in [false, true] {
        check_adapter_handoff(paired).await;
    }
}

async fn check_adapter_handoff(paired: bool) {
    for name in ["cdn.discordapp.com", "media.discordapp.net"] {
        let s = session();
        let policy = s.classify(name).unwrap();
        let (mut client, inbound) = tokio::io::duplex(8192);
        let (outbound, mut server) = pair().await;
        let mut hello = [0; 105];
        hello[..9].copy_from_slice(&[22, 3, 1, 0, 100, 1, 0, 0, 96]);
        let mut record = vec![0; 16389];
        record[..5].copy_from_slice(&[23, 3, 3, 64, 0]);
        let reply = record.repeat(16);
        let mut received = vec![0; reply.len()];
        timeout(Duration::from_secs(5), async {
            let mode = if paired {
                Framing::PairedMedia
            } else {
                Framing::SystemHandoff
            };
            let relay = s.transfer(inbound, outbound, &policy, mode, None);
            tokio::join!(relay, async {
                client.write_all(&hello).await.unwrap();
                client.shutdown().await.unwrap();
                let mut wire = Vec::new();
                server.read_to_end(&mut wire).await.unwrap();
                assert_eq!(wire, hello);
                tokio::try_join!(server.write_all(&reply), client.read_exact(&mut received))
                    .unwrap();
                assert_eq!(received, reply);
                server.shutdown().await.unwrap();
            });
        })
        .await
        .unwrap();
        let stats = s.stats.lock().unwrap();
        assert_eq!(
            (stats.system_media, stats.local, stats.geph, stats.switches),
            (1, 1, 0, 0)
        );
        drop(stats);
        assert!(s
            .learning
            .lock()
            .unwrap()
            .cold_attempt(&policy, Instant::now())
            .is_some());
    }
}

#[tokio::test]
async fn adapter_handoff_allows_queued_proof_renewal_before_the_first_reply() {
    let s = session();
    let policy = s.classify("cdn.discordapp.com").unwrap();
    let (mut client, inbound) = tokio::io::duplex(8192);
    let (outbound, mut server) = pair().await;
    let hello = [22, 3, 1, 0, 4, 1, 0, 0, 0];
    let reply = [23, 3, 3, 0, 2, 1, 2];
    timeout(Duration::from_secs(10), async {
        let relay = s.transfer(inbound, outbound, &policy, Framing::SystemHandoff, None);
        tokio::join!(relay, async {
            client.write_all(&hello).await.unwrap();
            let mut wire = [0; 9];
            server.read_exact(&mut wire).await.unwrap();
            assert_eq!(wire, hello);
            // A burst of expired selections for both origins can hold
            // this socket past the ordinary five-second first-byte limit.
            let mut received = [0; 7];
            tokio::select! {
                _ = tokio::time::sleep(LOCAL_HELLO_TIMEOUT + Duration::from_secs(1)) => {}
                result = client.read(&mut received) => panic!("handoff closed while queued: {result:?}"),
            }
            server.write_all(&reply).await.unwrap();
            client.read_exact(&mut received).await.unwrap();
            assert_eq!(received, reply);
            client.shutdown().await.unwrap();
            server.shutdown().await.unwrap();
        });
    }).await.unwrap();
    let stats = s.stats.lock().unwrap();
    assert_eq!(
        (stats.system_media, stats.failed, stats.switches),
        (1, 0, 0)
    );
    assert_eq!(stats.ends.other_timeout, 0);
}

#[tokio::test]
async fn adapter_handoff_still_rejects_non_tls_bytes() {
    let s = session();
    let policy = s.classify("cdn.discordapp.com").unwrap();
    let (mut client, inbound) = tokio::io::duplex(8192);
    let (outbound, mut server) = pair().await;
    client.write_all(b"GET / HTTP/1.1").await.unwrap();
    client.shutdown().await.unwrap();
    timeout(
        Duration::from_secs(2),
        s.transfer(inbound, outbound, &policy, Framing::SystemHandoff, None),
    )
    .await
    .unwrap();
    let mut wire = Vec::new();
    server.read_to_end(&mut wire).await.unwrap();
    assert!(wire.is_empty());
    // Invalid client input never counts against the upstream route.
    assert_eq!(s.relay_ends().upload_error, 1);
    assert_eq!(s.stats.lock().unwrap().failed, 0);
}

#[tokio::test]
async fn live_discord_hint_requires_complete_records_across_the_threshold() {
    let s = session();
    let policy = s.classify("cdn.discordapp.com").unwrap();
    let (mut client, inbound) = tokio::io::duplex(8192);
    let (outbound, mut server) = pair().await;
    let mut hello = [0; 105];
    hello[..9].copy_from_slice(&[22, 3, 1, 0, 100, 1, 0, 0, 96]);
    let cold = || {
        s.learning
            .lock()
            .unwrap()
            .cold_attempt(&policy, Instant::now())
            .is_some()
    };
    let mut record = vec![0; 16389];
    record[..5].copy_from_slice(&[23, 3, 3, 64, 0]);
    let reply = record.repeat(16);
    let cut = 256 * 1024;
    let mut received = vec![0; reply.len()];
    timeout(Duration::from_secs(5), async {
        tokio::join!(s.relay_tls(inbound, outbound, &policy), async {
            client.write_all(&hello).await.unwrap();
            server.read_exact(&mut [0; 115]).await.unwrap();
            tokio::try_join!(
                server.write_all(&reply[..cut]),
                client.read_exact(&mut received[..cut]),
            )
            .unwrap();
            assert!(cold(), "the last record is still missing 80 bytes");
            server.write_all(&reply[cut..]).await.unwrap();
            client.read_exact(&mut received[cut..]).await.unwrap();
            assert_eq!(received, reply);
            assert!(!cold(), "the final record is now complete");
            client.shutdown().await.unwrap();
            server.shutdown().await.unwrap();
        });
    })
    .await
    .unwrap();
}

fn deliver_large_media_reply(p: &mut Progress) {
    p.record(true);
    // Cross the live address preference threshold on complete TLS records.
    for _ in 0..16 {
        p.downstream.record(&[23, 3, 3, 64, 0]);
        p.downstream.record(&[1; 16_384]);
    }
    assert!(p.downstream.progress_bytes() >= 256 * 1024);
    assert!(!p.downstream.truncated());
}

#[test]
fn upstream_reset_at_record_boundary_after_client_fin_is_a_failure() {
    let mut p = Progress::default();
    p.record(false);
    p.client_done = true;
    deliver_large_media_reply(&mut p);
    p.server_eof = true;
    assert_eq!(p.outcome(false), Outcome::Progress);
    p.server_eof = false;
    p.download_failed = true; // client write failed
    assert_eq!(p.outcome(false), Outcome::Ignore);
    p.server_failed = true; // upstream read failed instead
    assert_eq!(p.outcome(false), Outcome::Failure);
}

#[test]
fn media_client_reset_preserves_confirmed_server_outcome() {
    let mut p = Progress::default();
    p.record(false);
    deliver_large_media_reply(&mut p);
    p.client_done = true;
    p.client_read_failed = true;
    assert_eq!(p.outcome(false), Outcome::Ignore);
    p.server_first = true;
    p.server_eof = true;
    assert_eq!(p.outcome(false), Outcome::Progress);
    p.server_eof = false;
    p.server_failed = true;
    assert_eq!(p.outcome(false), Outcome::Failure);
}

#[test]
fn media_client_abort_after_large_reply_cannot_renew_a_spent_retry() {
    let policy = session().classify("cdn.discordapp.com").unwrap();
    let peer = "127.0.0.1:443".parse().unwrap();
    let now = Instant::now();
    let later = now + Duration::from_secs(10);
    for (aborted, timed_out) in [(false, false), (true, false), (true, true)] {
        let mut book = Learning::default();
        let first = book.begin(&policy, now).unwrap();
        let failure = || Transport {
            peer: Some(peer),
            received: 23_601,
            ..Transport::default()
        };
        assert!(book.finish(&policy, first, Outcome::Failure, now, failure()));
        let retry = book.begin(&policy, now).unwrap();
        assert_eq!(retry.mode, first.mode);

        let mut p = Progress::default();
        p.record(false);
        deliver_large_media_reply(&mut p);
        let hint = book.progressing(&policy, retry, later, peer).unwrap();
        p.client_done = true;
        p.client_read_failed = aborted;
        p.server_eof = !aborted;
        assert!(!book.finish(
            &policy,
            retry,
            p.outcome(timed_out),
            later,
            Transport {
                peer: Some(peer),
                received: p.downstream.bytes,
                hint_id: Some(hint),
                ..Transport::default()
            },
        ));
        // The delivered bytes still count. Only a clean end earns another retry.
        assert_eq!(book.rank(&policy, later, &mut [peer]), Some(hint));
        assert!(book.finish(&policy, retry, Outcome::Failure, later, failure()));
        let next = book.begin(&policy, later).unwrap();
        assert_eq!(next.mode == retry.mode, !aborted, "aborted={aborted}");
    }
}

#[test]
fn truncated_reply_after_upload_fin_is_not_download_progress() {
    let mut p = Progress::default();
    p.record(false);
    p.client_done = true;
    p.record(true);
    for _ in 0..2 {
        p.downstream.record(&[23, 3, 3, 64, 0]);
        p.downstream.record(&[1; 16_384]);
    }
    p.downstream.record(&[23, 3, 3, 0, 9, 1]);
    p.download_failed = true;
    p.server_failed = true;
    assert_eq!(p.outcome(true), Outcome::Failure);
    p.server_failed = false;
    assert_eq!(p.outcome(true), Outcome::Ignore);
}

#[test]
fn transport_feedback_separates_upload_failure_and_client_cancel() {
    let mut p = Progress::default();
    p.record(false);
    p.upload_failed = true;
    assert_eq!(p.outcome(false), Outcome::Failure);
    p.upload_failed = false;
    p.client_done = true;
    assert_eq!(p.outcome(false), Outcome::Ignore);
    assert_eq!(p.outcome(true), Outcome::Failure);
    p.client_read_failed = true;
    assert_eq!(p.outcome(true), Outcome::Ignore);
    assert_eq!(p.outcome(false), Outcome::Ignore);
}

struct ReadFault(io::ErrorKind);
impl AsyncRead for ReadFault {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Err(self.0.into()))
    }
}

#[tokio::test]
async fn media_cancel_during_final_delivery_keeps_upstream_failure() {
    let s = session();
    let policy = s.classify("cdn.discordapp.com").unwrap();
    let (mut client, inbound) = tokio::io::duplex(128);
    let (outbound, mut server) = pair().await;
    let control = outbound.into_std().unwrap();
    let outbound = TcpStream::from_std(control.try_clone().unwrap()).unwrap();
    let mut hello = [0; 105];
    hello[..9].copy_from_slice(&[22, 3, 1, 0, 100, 1, 0, 0, 96]);
    let mut reply = [7; 1029];
    reply[..5].copy_from_slice(&[23, 3, 3, 4, 0]);
    {
        let relay = s.relay_tls(inbound, outbound, &policy);
        tokio::select! {
            _ = relay => panic!("relay finished with a pending client write"),
            _ = async {
                client.write_all(&hello).await.unwrap();
                server.read_exact(&mut [0; 115]).await.unwrap();
                server.write_all(&reply).await.unwrap();
                assert_eq!(client.read_u8().await.unwrap(), reply[0]);
                control.shutdown(std::net::Shutdown::Write).unwrap();
                client.write_all(b"next").await.unwrap();
                // The client stops reading. Cancel while the write is pending.
                while s.relay_ends().upload_error == 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                assert_eq!(s.stats.lock().unwrap().active, 1);
            } => {}
            _ = tokio::time::sleep(Duration::from_secs(3)) => {}
        }
    }
    let stats = s.stats.lock().unwrap();
    assert_eq!(stats.ends.upload_error, 1);
    assert_eq!(stats.ends.cancelled, 0);
    assert_eq!((stats.active, stats.failed, stats.switches), (0, 1, 1));
}

#[tokio::test]
async fn media_live_download_reclaims_a_vacant_hint_only_after_another_record() {
    check_parallel_media_recovery(Withdrawal::Truncated).await;
}

#[tokio::test]
async fn media_live_download_reclaims_a_hint_after_another_tcp_open_fails() {
    check_parallel_media_recovery(Withdrawal::OpenFailed).await;
}

#[tokio::test]
async fn paired_media_blocked_header_cannot_restore_an_old_cdn_hint() {
    check_parallel_media_recovery(Withdrawal::BlockedHeader).await;
}

#[tokio::test]
async fn media_surviving_download_reclaims_a_hint_after_two_truncations() {
    check_parallel_media_recovery(Withdrawal::LateTruncation).await;
}

#[tokio::test]
async fn media_surviving_download_first_reaches_threshold_between_failures() {
    check_parallel_media_recovery(Withdrawal::LateProgress).await;
}

#[derive(PartialEq)]
enum Withdrawal {
    Truncated,
    OpenFailed,
    BlockedHeader,
    LateTruncation,
    LateProgress,
}

async fn check_parallel_media_recovery(withdrawal: Withdrawal) {
    let blocked = withdrawal == Withdrawal::BlockedHeader;
    let open_failed = blocked || withdrawal == Withdrawal::OpenFailed;
    let delayed = withdrawal == Withdrawal::LateProgress;
    let late = delayed || withdrawal == Withdrawal::LateTruncation;
    let s = session();
    let policy = s.classify("cdn.discordapp.com").unwrap();
    let (mut client, inbound) = tokio::io::duplex(if blocked { RECORD_PIPE } else { 8192 });
    let (outbound, mut server) = pair().await;
    let a = outbound.peer_addr().unwrap();
    let (mut second, inbound_b) = tokio::io::duplex(8192);
    let (outbound_b, mut server_b) = pair().await;
    let b = outbound_b.peer_addr().unwrap();
    let c = "127.0.0.3:443".parse().unwrap();
    let rank = || {
        let mut peers = [c, a, b];
        let id = s
            .learning
            .lock()
            .unwrap()
            .rank(&policy, Instant::now(), &mut peers);
        (peers[0], id)
    };
    let mut hello = [0; 105];
    hello[..9].copy_from_slice(&[22, 3, 1, 0, 100, 1, 0, 0, 96]);
    let mut large = vec![0; 16_389];
    large[..5].copy_from_slice(&[23, 3, 3, 64, 0]);
    let prefix = large.repeat(16);
    let record = [23, 3, 3, 0, 1, 7];
    timeout(Duration::from_secs(5), async {
        tokio::join!(
            s.relay_tls(inbound, outbound, &policy),
            s.relay_tls(inbound_b, outbound_b, &policy),
            async {
                client.write_all(&hello).await.unwrap();
                second.write_all(&hello).await.unwrap();
                server.read_exact(&mut [0; 115]).await.unwrap();
                server_b.read_exact(&mut [0; 115]).await.unwrap();
                let mut first = vec![0; prefix.len()];
                let original = if delayed {
                    None
                } else {
                    tokio::try_join!(server.write_all(&prefix), client.read_exact(&mut first))
                        .unwrap();
                    assert_eq!(first, prefix);
                    let (selected, original) = rank();
                    assert_eq!(selected, a);
                    assert!(original.is_some());
                    original
                };
                tokio::try_join!(server_b.write_all(&prefix), second.read_exact(&mut first))
                    .unwrap();
                let (selected, hint) = rank();
                assert_eq!(selected, b);
                assert!(hint.is_some());
                server.write_all(&record).await.unwrap();
                client.read_exact(&mut [0; 6]).await.unwrap();
                assert_eq!(rank(), (b, hint));
                if late {
                    // A different socket fails while B still owns the hint.
                    // This advances the ticket without changing the mode.
                    let (mut third, inbound_c) = tokio::io::duplex(128);
                    let (outbound_c, mut server_c) = pair().await;
                    tokio::join!(s.relay_tls(inbound_c, outbound_c, &policy), async {
                        third.write_all(&hello).await.unwrap();
                        server_c.read_exact(&mut [0; 115]).await.unwrap();
                        server_c.write_all(&record[..5]).await.unwrap();
                        server_c.shutdown().await.unwrap();
                        third.read_to_end(&mut Vec::new()).await.unwrap();
                    });
                    assert_eq!(s.stats.lock().unwrap().switches, 1);
                    if delayed {
                        // A now crosses 256 KiB on the previous ticket.
                        // B still owns the slot, so A has never had a hint.
                        tokio::try_join!(server.write_all(&prefix), client.read_exact(&mut first))
                            .unwrap();
                        assert_eq!(first, prefix);
                        assert_eq!(rank(), (b, hint));
                    }
                    // A sees this change before B fails. A must be notified
                    // again when the old owner actually vacates the slot.
                    server.write_all(&record).await.unwrap();
                    client.read_exact(&mut [0; 6]).await.unwrap();
                    assert_eq!(rank(), (b, hint));
                }
                let queued = if blocked {
                    Some(block_next_header(&s, &mut server).await)
                } else {
                    None
                };
                if open_failed {
                    // A third connection tried to use B's preference. B's
                    // existing stream can still deliver data but cannot
                    // immediately undo the failed open to that same peer.
                    s.preferred_open_failed(&policy, b, hint.unwrap());
                    server_b.write_all(&record).await.unwrap();
                    second.read_exact(&mut [0; 6]).await.unwrap();
                    assert_eq!(s.stats.lock().unwrap().switches, 0);
                } else {
                    server_b.write_all(&record[..5]).await.unwrap();
                    server_b.shutdown().await.unwrap();
                    second.read_to_end(&mut Vec::new()).await.unwrap();
                }
                if let Some(reply) = queued {
                    client.read_exact(&mut first[..reply.len()]).await.unwrap();
                    assert_eq!(first[..reply.len()], reply);
                    server.write_all(&record[1..5]).await.unwrap();
                    client.read_exact(&mut [0; 4]).await.unwrap();
                } else {
                    server.write_all(&record[..5]).await.unwrap();
                    client.read_exact(&mut [0; 5]).await.unwrap();
                }
                // Rank once. It records the selected peer, rotating subsequent
                // requests even without any preference. The entire five-byte
                // header, including the formerly blocked byte, is still partial.
                assert_eq!(rank(), (c, None));
                server.write_all(&record[5..]).await.unwrap();
                client.read_exact(&mut [0; 1]).await.unwrap();
                let (selected, restored) = rank();
                assert_eq!(selected, a);
                assert!(restored.is_some());
                assert_ne!(restored, original);
                if open_failed {
                    s.preferred_open_failed(&policy, b, hint.unwrap());
                    assert_eq!(rank(), (a, restored));
                    second.shutdown().await.unwrap();
                    server_b.shutdown().await.unwrap();
                }
                // A subsequent truncation can withdraw only this restored hint.
                server.write_all(&record[..5]).await.unwrap();
                server.shutdown().await.unwrap();
                client.read_to_end(&mut Vec::new()).await.unwrap();
                assert_eq!(rank().1, None);
            }
        );
    })
    .await
    .unwrap();
    let stats = s.stats.lock().unwrap();
    assert_eq!(
        stats.ends.partial_eof,
        if open_failed {
            1
        } else if late {
            3
        } else {
            2
        }
    );
    assert_eq!(stats.switches, 1);
}

#[cfg(feature = "media-engine")]
#[tokio::test]
async fn gateway_diagnostics_only_count_reads_before_delivery() {
    let progress = Mutex::new(Progress::default());
    let stats = Mutex::new(Stats::default());
    let reply = [23u8, 3, 3, 0, 2, 8, 9];
    let (writer, mut reader) = tokio::io::duplex(3);
    let transfer = pump(
        &reply[..],
        writer,
        PumpStart::Reply {
            progress: &progress,
            stats: &stats,
            live: false,
            startup: None,
            proxy: None,
        },
        |_| panic!("short write cannot complete a block"),
        |_| {},
    );
    tokio::pin!(transfer);
    tokio::select! {
        _ = &mut transfer => panic!("writer should be blocked"),
        result = reader.read_u8() => assert_eq!(result.unwrap(), 23),
    }
    drop(reader);
    assert!(transfer.await.is_err());
    assert_eq!(progress.lock().unwrap().read_bytes, 7);
    assert_eq!(stats.lock().unwrap().received, 3);
}

#[tokio::test]
async fn media_delivery_counts_only_the_accepted_prefix_on_error_or_cancellation() {
    for cancel in [false, true] {
        let s = session();
        let policy = s.classify("cdn.discordapp.com").unwrap();
        let (outbound, mut server) = pair().await;
        let mut hello = [0; 105];
        hello[..9].copy_from_slice(&[22, 3, 1, 0, 100, 1, 0, 0, 96]);
        let (writer, mut reader) = tokio::io::duplex(3);
        let client = tokio::io::join(hello.as_slice(), writer);
        timeout(Duration::from_secs(3), async {
            let relay = s.relay_tls(client, outbound, &policy);
            tokio::pin!(relay);
            tokio::select! {
                _ = &mut relay => panic!("relay ended before the client read"),
                _ = async {
                    server.read_to_end(&mut Vec::new()).await.unwrap();
                    server.write_all(&[23, 3, 3, 0, 2, 1, 2]).await.unwrap();
                    let mut prefix = [0; 3];
                    reader.read_exact(&mut prefix).await.unwrap();
                    assert_eq!(prefix, [23, 3, 3]);
                } => {}
            }
            // The writer cannot be polled again until after the client closes.
            drop(reader);
            if !cancel {
                relay.await;
            }
        })
        .await
        .unwrap();
        let stats = s.stats.lock().unwrap();
        assert_eq!(stats.received, 3);
        assert_eq!(stats.ends.cancelled, u64::from(cancel));
        assert_eq!(stats.ends.delivery_error, u64::from(!cancel));
        assert_eq!((stats.active, stats.switches), (0, 0));
    }
}

#[tokio::test]
async fn media_upstream_write_error_preserves_pending_client_delivery() {
    let s = session();
    let policy = s.classify("cdn.discordapp.com").unwrap();
    let (mut client, inbound) = tokio::io::duplex(128);
    let (outbound, mut server) = pair().await;
    let peer = outbound.peer_addr().unwrap();
    let healthy = "127.0.0.2:443".parse().unwrap();
    let unused = "127.0.0.3:443".parse().unwrap();
    {
        let mut book = s.learning.lock().unwrap();
        let attempt = book.begin(&policy, Instant::now()).unwrap();
        book.progressing(&policy, attempt, Instant::now(), healthy);
    }
    let control = outbound.into_std().unwrap();
    let outbound = TcpStream::from_std(control.try_clone().unwrap()).unwrap();
    let mut hello = [0; 105];
    hello[..9].copy_from_slice(&[22, 3, 1, 0, 100, 1, 0, 0, 96]);
    let mut reply = [7; 1029];
    reply[..5].copy_from_slice(&[23, 3, 3, 4, 0]);
    // The final write would normally cross the live address hint threshold.
    let mut record = vec![0; 16_365];
    record[..5].copy_from_slice(&[23, 3, 3, 0x3f, 0xe8]);
    let prefix = record.repeat(16);
    timeout(Duration::from_secs(5), async {
        tokio::join!(s.relay_tls(inbound, outbound, &policy), async {
            client.write_all(&hello).await.unwrap();
            server.read_exact(&mut [0; 115]).await.unwrap();
            let mut first = vec![0; prefix.len()];
            tokio::try_join!(server.write_all(&prefix), client.read_exact(&mut first)).unwrap();
            assert_eq!(first, prefix);
            server.write_all(&reply).await.unwrap();
            // The response exceeds the client pipe. Stop reading while a
            // reused socket fails on its next upload, leaving the server
            // open to ensure cleanup doesn't wait for a new read or FIN.
            let mut received = vec![client.read_u8().await.unwrap()];
            control.shutdown(std::net::Shutdown::Write).unwrap();
            client.write_all(b"next").await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            client.read_to_end(&mut received).await.unwrap();
            assert_eq!(received.len(), reply.len());
            assert_eq!(received, reply);
        });
    })
    .await
    .unwrap();
    let mut peers = [unused, healthy, peer];
    s.learning
        .lock()
        .unwrap()
        .rank(&policy, Instant::now(), &mut peers);
    assert_eq!(peers, [healthy, unused, peer]);
    let stats = s.stats.lock().unwrap();
    assert_eq!(stats.ends.upload_error, 1);
    assert_eq!(stats.received, (prefix.len() + reply.len()) as u64);
    assert_eq!((stats.active, stats.failed, stats.switches), (0, 1, 1));
}

#[tokio::test]
async fn reused_media_write_error_withdraws_only_the_failed_peer() {
    for (frames, client_reset) in [(2, false), (16, false), (16, true)] {
        let s = session();
        let policy = s.classify("cdn.discordapp.com").unwrap();
        let (mut client, inbound) = tokio::io::duplex(8192);
        let (reader, writer) = tokio::io::split(inbound);
        let reset = ReadFault(io::ErrorKind::ConnectionReset);
        let inbound = tokio::io::join(reader.chain(reset), writer);
        let (outbound, mut server) = pair().await;
        let peer = outbound.peer_addr().unwrap();
        let control = outbound.into_std().unwrap();
        let outbound = TcpStream::from_std(control.try_clone().unwrap()).unwrap();
        let mut hello = [0; 105];
        hello[..9].copy_from_slice(&[22, 3, 1, 0, 100, 1, 0, 0, 96]);
        let mut record = vec![0; 16389];
        record[..5].copy_from_slice(&[23, 3, 3, 64, 0]);
        let reply = record.repeat(frames);
        let mut received = vec![0; reply.len()];
        timeout(Duration::from_secs(5), async {
            tokio::join!(s.relay_tls(inbound, outbound, &policy), async {
                client.write_all(&hello).await.unwrap();
                server.read_exact(&mut [0; 115]).await.unwrap();
                tokio::try_join!(server.write_all(&reply), client.read_exact(&mut received),)
                    .unwrap();
                assert_eq!(received, reply);
                if client_reset {
                    // Closing this input exposes the chained read error.
                    client.shutdown().await.unwrap();
                } else {
                    // Leave the upstream read half open so no reset or EOF
                    // can supply the failure signal on that side.
                    control.shutdown(std::net::Shutdown::Write).unwrap();
                    client.write_all(b"next").await.unwrap();
                }
            });
        })
        .await
        .unwrap();
        let other = "127.0.0.2:443".parse().unwrap();
        let mut peers = if client_reset {
            [other, peer]
        } else {
            [peer, other]
        };
        s.learning
            .lock()
            .unwrap()
            .rank(&policy, Instant::now(), &mut peers);
        let expected = if client_reset { peer } else { other };
        assert_eq!(
            peers[0], expected,
            "{frames} records, client reset={client_reset}"
        );
        let stats = s.stats.lock().unwrap();
        assert_eq!(stats.ends.upload_error, 1);
        assert_eq!((stats.failed, stats.geph), (u64::from(!client_reset), 0));
    }
}

#[tokio::test]
async fn media_batch_preserves_order_cap_and_later_writes() {
    // Each chained reader supplies one short read regardless of packet timing.
    let first = vec![1u8; 64];
    let second = vec![2u8; 92];
    let third = vec![3u8; 404];
    for batch in [true, false] {
        let input = first
            .as_slice()
            .chain(second.as_slice())
            .chain(third.as_slice());
        let mut writes = Vec::new();
        let mut bytes = vec![];
        pump(
            input,
            &mut bytes,
            PumpStart::upload(batch),
            |chunk| {
                writes.push(chunk.len());
                None
            },
            |failed| assert!(!failed),
        )
        .await
        .unwrap();
        assert_eq!(bytes, [&first[..], &second, &third].concat());
        assert_eq!(writes, if batch { vec![560] } else { vec![64, 92, 404] });
    }

    let tail = vec![4u8; 4096];
    let input = first
        .as_slice()
        .chain(tail.as_slice())
        .chain(third.as_slice());
    let mut writes = Vec::new();
    let mut bytes = vec![];
    pump(
        input,
        &mut bytes,
        PumpStart::Gather,
        |chunk| {
            writes.push(chunk.len());
            None
        },
        |failed| assert!(!failed),
    )
    .await
    .unwrap();
    assert_eq!(writes, [4096, 64, 404]);
    assert_eq!(bytes, [&first[..], &tail, &third].concat());
}

#[tokio::test]
async fn media_batch_does_not_wait_for_a_second_chunk_or_eof() {
    let (mut client, reader) = tokio::io::duplex(128);
    let (writer, mut server) = tokio::io::duplex(128);
    let upload = pump(
        reader,
        writer,
        PumpStart::Gather,
        |_| None,
        |failed| assert!(!failed),
    );
    let exercise = async {
        client.write_all(b"one").await.unwrap();
        let mut first = [0; 3];
        server.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"one");
        client.write_all(b"two").await.unwrap();
        client.shutdown().await.unwrap();
        let mut rest = Vec::new();
        server.read_to_end(&mut rest).await.unwrap();
        assert_eq!(&rest, b"two");
    };
    timeout(Duration::from_secs(1), async {
        let (result, ()) = tokio::join!(upload, exercise);
        result.unwrap()
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn media_batch_delivers_buffered_data_before_a_read_error() {
    let reset = ReadFault(io::ErrorKind::ConnectionReset);
    let input = b"first".as_slice().chain(reset);
    let mut bytes = vec![];
    let mut closed = false;
    let err = pump(
        input,
        &mut bytes,
        PumpStart::Gather,
        |_| None,
        |failed| closed = failed,
    )
    .await
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
    assert!(closed);
    assert_eq!(bytes, b"first");
}

#[test]
fn reply_grace_requires_completed_records_and_an_exact_local_host() {
    let s = session();
    let mut data = records::Downstream::default();
    let mut record = vec![23, 3, 3, 0x40, 0];
    record.resize(16 * 1024, 0);
    data.record(&record); // still missing the final five bytes of this record
    for host in [
        "cdn.discordapp.com",
        "media.discordapp.net",
        "gateway.discord.gg",
    ] {
        assert_eq!(
            record_gap(&s.classify(host).unwrap(), &data),
            Some(DISCORD_START_RECORD_GAP)
        );
    }
    data.record(&[0; 5]);
    assert_eq!(
        record_gap(&s.classify("cdn.discordapp.com").unwrap(), &data),
        None
    );
    data.record(&[23]);
    for host in [
        "cdn.discordapp.com",
        "media.discordapp.net",
        "gateway.discord.gg",
    ] {
        let mut policy = s.classify(host).unwrap();
        assert_eq!(record_gap(&policy, &data), Some(DISCORD_PROGRESS_GAP));
        policy.route_class = RouteClass::DirectFirst;
        assert_eq!(record_gap(&policy, &data), Some(RECORD_GAP));
    }
    for host in ["discord.com", "discord.gg", "updates.discord.com"] {
        assert_eq!(
            record_gap(&s.classify(host).unwrap(), &data),
            Some(DISCORD_START_RECORD_GAP)
        );
    }
}

// A TLS record split by an ordinary network pause can resume without
// a second connection. Compare the same bytes across a record boundary.
#[tokio::test]
async fn discord_media_resumes_after_a_brief_gap_in_a_large_reply() {
    async fn receive(cut: usize) -> (usize, bool) {
        let policy = session().classify("cdn.discordapp.com").unwrap();
        let mut frame = vec![23, 3, 3, 0x40, 0];
        frame.resize(16389, 0x76);
        let wire = frame.repeat(29);
        let (mut upstream, reader) = tokio::io::duplex(32768);
        let mut received = Vec::new();
        let mut progress = records::Downstream::default();
        let relay = pump(
            reader,
            &mut received,
            PumpStart::Immediate,
            |chunk| {
                progress.record(chunk);
                record_gap(&policy, &progress)
            },
            |_| {},
        );
        let server = async {
            upstream.write_all(&wire[..cut]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(3500)).await;
            if upstream.write_all(&wire[cut..]).await.is_ok() {
                let _ = upstream.shutdown().await;
            }
        };
        let (result, _) = tokio::join!(relay, server);
        assert_eq!(received, wire[..received.len()]);
        (received.len(), result.is_ok())
    }
    let (boundary, header, body) = tokio::join!(receive(16389), receive(16391), receive(24473));
    assert_eq!(boundary, (16389 * 29, true));
    assert_eq!(header, boundary);
    assert_eq!(body, boundary);
}

// Reproduce the exact progress counters of the first 90 s x64 check.
// Only the lengths matter. Use synthetic bytes, never a captured payload.
#[tokio::test]
async fn gateway_partial_record_can_resume_at_20183_but_a_permanent_stall_expires() {
    let policy = session().classify("gateway.discord.gg").unwrap();
    let frame = |size: usize| {
        let [hi, lo] = u16::try_from(size - 5).unwrap().to_be_bytes();
        let mut data = vec![23, 3, 3, hi, lo];
        data.resize(size, 0x61);
        data
    };
    let complete = [frame(16389), frame(2370)].concat();
    let wire = [complete.clone(), frame(4096)].concat();
    let (mut upstream, reader) = tokio::io::duplex(32768);
    let mut output = Vec::new();
    let mut data = records::Downstream::default();
    let relay = pump(
        reader,
        &mut output,
        PumpStart::Immediate,
        |chunk| {
            data.record(chunk);
            record_gap(&policy, &data)
        },
        |failed| assert!(!failed),
    );
    let server = async {
        upstream.write_all(&wire[..20183]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(3500)).await;
        upstream.write_all(&wire[20183..]).await.unwrap();
        upstream.shutdown().await.unwrap();
    };
    let (result, _, _) = tokio::join!(
        relay,
        server,
        check_record_stall("gateway.discord.gg", DISCORD_PROGRESS_GAP, &complete)
    );
    result.unwrap();
    assert_eq!(output, wire);
    assert_eq!(record_gap(&policy, &data), None);
}

// The first two lengths are the complete and delivered counters in
// physical run 125. The pause and all content are synthetic.
#[cfg(feature = "media-engine")]
#[tokio::test]
async fn gateway_diagnostics_wait_for_a_late_tail_in_desktop_and_voice_trials() {
    async fn receive(path: TrialPath, deliver_tail: bool) -> (usize, u64) {
        let s = session();
        let policy = s.classify("gateway.discord.gg").unwrap();
        let failures = AtomicU64::new(0);
        let (mut client, inbound) = tokio::io::duplex(32768);
        let (outbound, mut server) = pair().await;
        let mut response = vec![23, 3, 3];
        response.extend_from_slice(&(10_447u16 - 5).to_be_bytes());
        response.resize(10_447, 7);
        response.extend_from_slice(&[23, 3, 3, 0x40, 0]);
        response.resize(10_447 + 16_389, 9);
        let relay = s.relay_trial(inbound, outbound, &policy, &failures, path);
        let (_, data) = tokio::join!(relay, async {
            exchange_test_hello(&mut client, &mut server).await;
            server.write_all(&response[..20_415]).await.unwrap();
            let mut data = vec![0; 20_415];
            client.read_exact(&mut data).await.unwrap();
            if deliver_tail {
                tokio::time::sleep(Duration::from_millis(3500)).await;
                if matches!(path, TrialPath::Ordinary) {
                    // The control should already have expired. A late
                    // write may succeed locally or fail on that closed peer.
                    let _ = server.write_all(&response[20_415..]).await;
                } else {
                    server.write_all(&response[20_415..]).await.unwrap();
                    server.shutdown().await.unwrap();
                }
                drop(server);
                let _ = client.shutdown().await;
            }
            client.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, response[..data.len()]);
            data
        });
        let ends = s.relay_ends();
        if path == TrialPath::VoiceGateway {
            assert_eq!(s.voice_gateway_stats(), (1, ends));
            assert_eq!(s.fixed_gateway(), (0, 0));
            assert_eq!(failures.load(Ordering::Relaxed), u64::from(!deliver_tail));
        } else {
            assert_eq!(s.voice_gateway_stats(), (0, RelayEnds::default()));
        }
        (data.len(), ends.record_timeout)
    }
    let (session, control, stalled, voice, voice_stall) =
        timeout(DISCORD_PROGRESS_GAP + Duration::from_secs(3), async {
            tokio::join!(
                receive(TrialPath::OuterGateway, true),
                receive(TrialPath::Ordinary, true),
                receive(TrialPath::FixedGateway, false),
                receive(TrialPath::VoiceGateway, true),
                receive(TrialPath::VoiceGateway, false)
            )
        })
        .await
        .unwrap();
    assert_eq!(control, (20_415, 1));
    assert_eq!(session, (26_836, 0));
    assert_eq!(stalled, (20_415, 1));
    assert_eq!(voice, (26_836, 0));
    assert_eq!(voice_stall, (20_415, 1));
}
