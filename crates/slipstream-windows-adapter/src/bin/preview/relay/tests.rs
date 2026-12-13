use super::*;
use tokio::net::TcpListener;

fn session() -> Session {
    Session::new("127.0.0.1:41411".parse().unwrap(), "test", None)
}

async fn pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (client, server) = tokio::join!(
        TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept()
    );
    (client.unwrap(), server.unwrap().0)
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
    assert!(check_discord(1).await);
}

#[cfg(windows)]
#[tokio::test(flavor = "current_thread")]
#[ignore = "up to three fresh renders reusing only the relay's in-memory route history"]
async fn public_discord_recovery() {
    assert!(check_discord(3).await);
}

#[cfg(windows)]
async fn check_discord(limit: usize) -> bool {
    use std::sync::Arc;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local = listener.local_addr().unwrap();
    let session = Arc::new(Session::new(local, &crate::random_id().unwrap(), None));
    for pass in 1..=limit {
        println!("render {pass}/{limit}");
        *session.stats.lock().unwrap() = Stats::default();
        if render_discord(&listener, &session).await {
            return true;
        }
        if session.stats.lock().unwrap().switches == 0 {
            break;
        }
    }
    false
}

#[cfg(windows)]
async fn render_discord(listener: &TcpListener, session: &std::sync::Arc<Session>) -> bool {
    use std::io::Read;
    use tokio::task::JoinSet;
    let local = listener.local_addr().unwrap();
    let mut browser = crate::browser::discord_render(local.port()).unwrap();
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
    let (size, form) = read.await.unwrap();
    let s = session.stats.lock().unwrap();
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

async fn check_attempts(pages: &[(&str, &str)], limit: usize) {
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
            let child = Command::new(&curl)
                .args([
                    "-q",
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
                "{url} attempt={attempt} exit={:?} body={} relay={} opened={} local={} geph={} switches={} drained={drained} error={:?}",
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
                    "https://www.youtube.com/" | "https://discord.com/login"
                ) && stats.local != 1)
                || stats.received < output.stdout.len() as u64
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
    assert!(failures.is_empty(), "Failed public pages: {failures:?}");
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
    let stats = s.stats.lock().unwrap();
    assert_eq!((stats.switches, stats.failed, stats.active), (0, 0, 0));
}

#[tokio::test]
#[ignore = "waits for the actual 12-second partial-record deadline"]
async fn stalled_record_expires_but_idle_websocket_survives() {
    let (a, mut a_peer) = pair().await;
    let (b, mut b_peer) = pair().await;
    let mut partial = records::Downstream::default();
    let mut complete = records::Downstream::default();
    a_peer.write_all(&[23, 3, 3, 0, 2, 1]).await.unwrap();
    b_peer.write_all(&[23, 3, 3, 0, 1, 1]).await.unwrap();
    let a_pump = pump(
        a,
        tokio::io::sink(),
        |data| {
            partial.record(data);
            partial.truncated()
        },
        |failed| assert!(failed),
    );
    let b_pump = pump(
        b,
        tokio::io::sink(),
        |data| {
            complete.record(data);
            complete.truncated()
        },
        |failed| assert!(!failed),
    );
    tokio::pin!(b_pump);
    tokio::select! {
        result=timeout(RECORD_GAP+Duration::from_secs(3), a_pump)=>{
            assert_eq!(result.unwrap().unwrap_err().kind(),io::ErrorKind::TimedOut);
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
fn transport_feedback_separates_upload_failure_and_client_cancel() {
    let mut p = Progress::default();
    p.record(false);
    p.upload_failed = true;
    assert_eq!(p.outcome(false), Outcome::Failure);
    p.upload_failed = false;
    p.client_done = true;
    assert_eq!(p.outcome(false), Outcome::Ignore);
}
