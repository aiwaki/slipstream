use super::*;
use tokio::net::TcpListener;

fn session() -> Session {
    Session::new("127.0.0.1:41411".parse().unwrap(), "test")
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
    ] {
        assert_eq!(
            s.route(&format!("{host}:443")),
            Request::Connect(host.to_owned())
        );
    }
    for host in [
        "discord.com",
        "gateway.discord.gg",
        "www.youtube.com",
        "r1.googlevideo.com",
        "chatgpt.com",
    ] {
        assert_eq!(
            s.route(&format!("{host}:443")),
            Request::Reject("policy"),
            "{host}"
        );
    }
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
        Some(Request::Connect("example.com".into()))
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
        "CONNECT discord.com:443 HTTP/1.1\r\nHost: discord.com:443\r\n\r\n",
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
    assert!(!json.contains("discord"));
    let value: serde_json::Value = serde_json::from_str(json).unwrap();
    assert_eq!(value["last_error"], "policy");
    assert_eq!(value["unsupported"], 1);
    assert_eq!(value["opened"], 0);
}

#[tokio::test(flavor = "current_thread")]
async fn drains_large_download_after_client_half_close() {
    let s = session();
    let (mut client, inbound) = pair().await;
    let (outbound, mut server) = pair().await;
    let bytes = vec![0xa7; 512 * 1024 + 17];
    timeout(Duration::from_secs(6), async {
        tokio::join!(
            s.tunnel(inbound, outbound),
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
    use std::{
        path::PathBuf,
        process::{Command, Stdio},
    };
    #[cfg(not(windows))]
    let curl = PathBuf::from("/usr/bin/curl");
    let mut failures = Vec::new();
    #[cfg(windows)]
    let curl = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join(r"System32\curl.exe");
    for (url, marker) in [
        ("https://example.com/", "Example Domain"),
        ("https://github.com/", "GitHub"),
        ("https://www.testglider.com/en", "TestGlider"),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = listener.local_addr().unwrap();
        let session = Session::new(local, "unused");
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
                            Some(Request::Connect(expected.to_owned()))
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
            continue;
        };
        println!(
            "{url} exit={:?} body={} relay={} opened={} drained={drained} error={:?}",
            output.status.code(),
            output.stdout.len(),
            stats.received,
            stats.opened,
            stats.last_error
        );
        if !output.status.success()
            || !drained
            || stats.opened != 1
            || stats.received < output.stdout.len() as u64
            || !String::from_utf8_lossy(&output.stdout).contains(marker)
        {
            failures.push(url);
        }
    }
    assert!(failures.is_empty(), "Failed public pages: {failures:?}");
}
