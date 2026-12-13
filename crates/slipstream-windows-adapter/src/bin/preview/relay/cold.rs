//! One cold-start hint for the public Discord origin. A TCP open and
//! HTTP headers both succeeded on paths that stalled before 22 KiB.
//! Independent HTTPS client, no connection or data from the application.
use super::{RouteClass, RoutePolicyResult, ServiceGroup, StrategySet};
use crate::records;
use slipstream_windows_adapter::packet_egress::is_safe_public_destination;
use std::{future::Future, io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{copy_bidirectional, duplex, AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    task::JoinSet,
    time::{sleep, timeout},
};
use tokio_rustls::{
    rustls::{ClientConfig, RootCertStore},
    TlsConnector,
};

const HOST: &str = "discord.com";
const MAX_CHECKS: usize = 5;
const DEADLINE: Duration = Duration::from_millis(1600);
const SAMPLE: usize = 32 * 1024;
const HEADER_LIMIT: usize = 8192;
const REQUEST: &[u8] = b"GET /login HTTP/1.1\r\nHost: discord.com\r\nConnection: close\r\n\r\n";

pub(super) fn eligible(policy: &RoutePolicyResult, peers: &[SocketAddr]) -> bool {
    policy.host == HOST
        && policy.service_group == ServiceGroup::Discord
        && policy.route_class == RouteClass::LocalBypass
        && policy.strategy_set == StrategySet::FakeOnly
        && peers.len() > 1
        && peers
            .iter()
            .all(|p| p.port() == 443 && is_safe_public_destination(p.ip()))
}

pub(super) async fn select<F>(
    peers: &[SocketAddr],
    dial: impl Fn(SocketAddr) -> F,
) -> Option<SocketAddr>
where
    F: Future<Output = io::Result<TcpStream>> + Send + 'static,
{
    let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut config = ClientConfig::builder_with_provider(
        tokio_rustls::rustls::crypto::ring::default_provider().into(),
    )
    .with_safe_default_protocol_versions()
    .ok()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.resumption = tokio_rustls::rustls::client::Resumption::disabled();
    let connector = TlsConnector::from(Arc::new(config));
    let mut tasks = JoinSet::new();
    for (i, &peer) in peers.iter().take(MAX_CHECKS).enumerate() {
        let open = dial(peer);
        let connector = connector.clone();
        tasks.spawn(async move {
            sleep(Duration::from_millis(i as u64 * 100)).await;
            check(open.await?, connector).await?;
            Ok::<_, io::Error>(peer)
        });
    }
    // Dropping the set also cancels all remaining dials, TLS handshakes
    // and reads on cancellation, deadline or the first usable prefix.
    timeout(DEADLINE, async {
        while let Some(done) = tasks.join_next().await {
            if let Ok(Ok(peer)) = done {
                return Some(peer);
            }
        }
        None
    })
    .await
    .ok()
    .flatten()
}

async fn check(mut stream: TcpStream, connector: TlsConnector) -> io::Result<()> {
    stream.set_nodelay(true)?;
    let (client, mut wire) = duplex(16 * 1024);
    // This small independent ClientHello uses the short-client write
    // schedule. The browser/Electron handshake keeps its own schedule.
    let forward = async {
        let flight = records::first_record(&mut wire, HOST, 5)
            .await?
            .ok_or(io::ErrorKind::UnexpectedEof)?;
        records::write_flight(&mut stream, &flight, 5, true).await?;
        copy_bidirectional(&mut wire, &mut stream).await?;
        Err(io::ErrorKind::UnexpectedEof.into())
    };
    let get = async {
        let name = HOST.try_into().map_err(|_| io::ErrorKind::InvalidInput)?;
        let mut tls = connector.connect(name, client).await?;
        tls.write_all(REQUEST).await?;
        tls.flush().await?;
        sample(tls).await
    };
    tokio::select! { result = get => result, result = forward => result }
}

// A prefix provides a scheduling hint only. Never follow redirects, parse
// cookies, save response data, or infer login or full-transfer success.
async fn sample(mut reader: impl AsyncRead + Unpin) -> io::Result<()> {
    let mut buf = [0; HEADER_LIMIT];
    let mut used = 0;
    let mut remaining = loop {
        if used == HEADER_LIMIT {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let count = reader.read(&mut buf[used..]).await?;
        if count == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        used += count;
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut response = httparse::Response::new(&mut headers);
        let status = response
            .parse(&buf[..used])
            .map_err(|_| io::ErrorKind::InvalidData)?;
        if let httparse::Status::Complete(end) = status {
            if response.code != Some(200)
                || !response.headers.iter().any(|h| {
                    h.name.eq_ignore_ascii_case("content-type")
                        && h.value
                            .split(|b| *b == b';')
                            .next()
                            .is_some_and(|s| s.eq_ignore_ascii_case(b"text/html"))
                })
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
            break SAMPLE - (used - end);
        }
    };
    while remaining > 0 {
        let length = remaining.min(buf.len());
        reader.read_exact(&mut buf[..length]).await?;
        remaining -= length;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay::Session;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn response(code: usize, mime: &str, len: usize) -> Vec<u8> {
        let mut bytes =
            format!("HTTP/1.1 {code} status\r\nContent-Type: {mime}\r\n\r\n").into_bytes();
        bytes.resize(bytes.len() + len, b'x');
        bytes
    }

    #[tokio::test]
    async fn only_substantial_public_html_is_a_hint() {
        let body = response(200, "text/html; charset=utf-8", SAMPLE);
        sample(&body[..]).await.unwrap();
        for bytes in [
            response(200, "text/html", SAMPLE - 1),
            response(200, "text/html", 21_904),
            response(200, "text/html-extra", SAMPLE),
            response(403, "text/html", SAMPLE),
            response(302, "text/html", SAMPLE),
            response(200, &"x".repeat(HEADER_LIMIT), SAMPLE),
        ] {
            assert!(sample(&bytes[..]).await.is_err());
        }
    }

    #[tokio::test]
    async fn one_bounded_check_per_session_only_on_validated_apex() {
        let session = Session::new("127.0.0.1:1234".parse().unwrap(), "test", None);
        let count = AtomicUsize::new(0);
        let dial = |_| {
            count.fetch_add(1, Ordering::SeqCst);
            std::future::ready(Err(io::ErrorKind::ConnectionRefused.into()))
        };
        let mut peers = [1, 2, 3, 4, 5, 6].map(|n| SocketAddr::from(([1, 1, 1, n], 443)));
        for host in [
            "gateway.discord.gg",
            "updates.discord.com",
            "www.youtube.com",
            "discord.com.example",
            "example.org",
        ] {
            assert!(!eligible(&session.classify(host).unwrap(), &peers));
        }
        let policy = session.classify(HOST).unwrap();
        assert!(!eligible(&policy, &peers[..1]));
        let mut invalid = peers;
        invalid[5].set_port(8443);
        assert!(!eligible(&policy, &invalid));
        invalid[5] = SocketAddr::from(([127, 0, 0, 1], 443));
        assert!(!eligible(&policy, &invalid));
        let mut concurrent = peers;
        let original = peers;
        tokio::join!(
            session.peer_order(&policy, &mut peers, dial),
            session.peer_order(&policy, &mut concurrent, dial),
        );
        assert_eq!(count.load(Ordering::SeqCst), MAX_CHECKS);
        assert_eq!(peers, original);
        assert_eq!(concurrent[0], original[1]);
        let fresh = Session::new("127.0.0.1:1235".parse().unwrap(), "test", None);
        fresh.peer_order(&policy, &mut peers[..2], dial).await;
        assert_eq!(count.load(Ordering::SeqCst), MAX_CHECKS + 2);
    }

    #[tokio::test]
    async fn cancellation_releases_waiters_without_spending_another_batch() {
        let session = Session::new("127.0.0.1:1234".parse().unwrap(), "test", None);
        let policy = session.classify(HOST).unwrap();
        let mut peers = [1, 2].map(|n| SocketAddr::from(([1, 1, 1, n], 443)));
        let pending = |_| std::future::pending::<io::Result<TcpStream>>();
        assert!(timeout(
            Duration::from_millis(50),
            session.peer_order(&policy, &mut peers, pending)
        )
        .await
        .is_err());
        session
            .peer_order(
                &policy,
                &mut peers,
                |_| -> std::future::Pending<io::Result<TcpStream>> {
                    panic!("duplicate cold check")
                },
            )
            .await;
    }
}
