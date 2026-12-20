//! The gateway owns all client bytes until a single TCP open succeeds.
use std::future::Future;
use std::io;
use std::net::{SocketAddr, SocketAddrV4};
use std::time::Duration;
use tokio::time::{timeout_at, Instant};

// Only called for local assets, after resolve checked the whole DNS answer
// and peer_order ranked the distinct IPv4 endpoints in that answer.
pub(super) fn media_backup(original: SocketAddrV4, peers: &[SocketAddr]) -> Option<SocketAddrV4> {
    let [SocketAddr::V4(first), SocketAddr::V4(second), ..] = peers else {
        return None;
    };
    (*first == original
        && second != first
        && [first, second]
            .iter()
            .all(|addr| addr.port() == 443 && crate::public_ip(*addr.ip())))
    .then_some(*second)
}

pub(super) fn transient(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset | io::ErrorKind::TimedOut
    )
}

// Synchronous route lookup and bind can consume the remaining budget.
// An expired timeout alone can still poll the connect future once.
async fn poll_connect<T>(
    deadline: Instant,
    connect: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    timeout_at(deadline, connect).await?
}

// On a delayed poll the socket can win even when the timer is ready.
// Check the deadline again before handing over a connected stream.
fn accept_before<T>(deadline: Instant, stream: T) -> io::Result<T> {
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(stream)
}

async fn connect_before<T>(
    deadline: Instant,
    connect: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    accept_before(deadline, poll_connect(deadline, connect).await?)
}

// A ranked media peer can replace the original only after DNS validation.
// The existing 2 + 6 second budgets include socket preparation. A failed
// route check or bind is not evidence that the remote peer is unreachable.
pub(super) async fn ranked_media<T, F: Future<Output = io::Result<T>>>(
    dest: SocketAddrV4,
    original: SocketAddrV4,
    mut prepare: impl FnMut(SocketAddrV4) -> io::Result<F>,
) -> io::Result<T> {
    let first = Instant::now() + Duration::from_secs(2);
    match poll_connect(first, prepare(dest)?).await {
        // A late success is not a failed open and cannot trigger a retry.
        Ok(stream) => accept_before(first, stream),
        Err(error) if transient(&error) => {
            let fallback = Instant::now() + Duration::from_secs(6);
            connect_before(fallback, prepare(original)?).await
        }
        result => result,
    }
}

// Preserve the origin's existing fallback on *any* first-open error.
// Only prepare's socket future can report a failed preference. Setup and
// the overall deadline carry no information about the peer.
pub(super) async fn ranked_origin<T, F: Future<Output = io::Result<T>>>(
    dest: SocketAddrV4,
    original: SocketAddrV4,
    mut prepare: impl FnMut(SocketAddrV4) -> io::Result<F>,
) -> io::Result<T> {
    let first = Instant::now() + Duration::from_secs(2);
    if let Ok(connect) = prepare(dest) {
        if let Ok(stream) = poll_connect(first, connect).await {
            return accept_before(first, stream);
        }
    }
    let fallback = Instant::now() + Duration::from_secs(6);
    connect_before(fallback, prepare(original)?).await
}

pub(super) async fn original<T, F: Future<Output = io::Result<T>>>(
    dest: SocketAddrV4,
    backup: Option<SocketAddrV4>,
    mut prepare: impl FnMut(SocketAddrV4) -> io::Result<F>,
) -> io::Result<T> {
    // Socket setup (including interface validation) must succeed separately.
    // A Tokio deadline bounds both opens, only a socket error can retry.
    let deadline = Instant::now() + Duration::from_secs(8);
    let first = connect_before(deadline, prepare(dest)?).await;
    match (first, backup) {
        (Err(error), Some(other)) if transient(&error) && Instant::now() < deadline => {
            connect_before(deadline, prepare(other)?).await
        }
        (result, _) => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    const A: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 443);
    const B: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 443);

    #[test]
    fn only_a_distinct_public_second_peer_when_original_ranks_first() {
        assert_eq!(media_backup(A, &[A.into(), B.into()]), Some(B));
        for peers in [
            vec![],
            vec![A.into()],
            vec![B.into(), A.into()],
            vec![A.into(), A.into()],
            vec![A.into(), SocketAddr::from((Ipv4Addr::LOCALHOST, 443))],
            vec![A.into(), SocketAddr::from((*B.ip(), 80))],
        ] {
            assert_eq!(media_backup(A, &peers), None);
        }
    }

    #[tokio::test]
    async fn ranked_origin_keeps_the_original_fallback_and_never_replays_a_success() {
        use io::ErrorKind::{ConnectionRefused, PermissionDenied};
        for (setup, outcome) in [
            (false, Ok(A)),
            (true, Err(ConnectionRefused)),
            (true, Err(PermissionDenied)),
            (true, Ok(A)),
        ] {
            let mut attempts = Vec::new();
            let opened = ranked_origin(A, B, |addr| {
                attempts.push(addr);
                if addr == A && !setup {
                    return Err(PermissionDenied.into());
                }
                Ok(async move {
                    if addr == B {
                        Ok(B)
                    } else {
                        outcome.map_err(io::Error::from)
                    }
                })
            })
            .await
            .unwrap();
            if setup && outcome.is_ok() {
                assert_eq!((opened, attempts), (A, vec![A]));
            } else {
                assert_eq!((opened, attempts), (B, vec![A, B]));
            }
        }
    }

    #[tokio::test]
    async fn ranked_media_retries_only_after_a_prepared_socket_fails_to_connect() {
        use io::ErrorKind::{ConnectionRefused, ConnectionReset, PermissionDenied, TimedOut};
        for (setup, outcome, expected) in [
            (false, Err(ConnectionReset), Err(ConnectionReset)),
            (true, Err(PermissionDenied), Err(PermissionDenied)),
            (true, Ok(A), Ok(A)),
            (true, Err(TimedOut), Ok(B)),
            (true, Err(ConnectionRefused), Ok(B)),
            (true, Err(ConnectionReset), Ok(B)),
        ] {
            let mut attempts = Vec::new();
            let result = ranked_media(A, B, |addr| {
                attempts.push(addr);
                if !setup {
                    return Err(ConnectionReset.into());
                }
                Ok(async move {
                    if addr == B {
                        Ok(B)
                    } else {
                        outcome.map_err(io::Error::from)
                    }
                })
            })
            .await;
            assert_eq!(result.map_err(|error| error.kind()), expected);
            assert_eq!(
                attempts,
                if expected == Ok(B) {
                    vec![A, B]
                } else {
                    vec![A]
                }
            );
        }
    }

    #[tokio::test]
    async fn expired_during_bind_never_starts_connect() {
        let result: io::Result<()> = connect_before(Instant::now(), async {
            panic!("TCP open after the shared deadline");
        })
        .await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn delayed_poll_rejects_late_tcp_success_but_preserves_socket_error() {
        let deadline = Instant::now() + Duration::from_millis(100);
        let (ready, arrival) = tokio::sync::oneshot::channel();
        let (fail, failure) = tokio::sync::oneshot::channel();
        let late = connect_before(deadline, async { Ok(arrival.await.unwrap()) });
        let refused = connect_before(deadline, async {
            failure.await.unwrap();
            Err::<(), _>(io::ErrorKind::ConnectionRefused.into())
        });
        tokio::pin!(late, refused);
        // Start both opens, then let both socket and timer become ready
        // before polling either open again.
        tokio::select! {
            biased;
            _ = &mut late => panic!("unexpected early success"),
            _ = &mut refused => panic!("unexpected early failure"),
            _ = std::future::ready(()) => {}
        }
        tokio::time::sleep_until(deadline).await;
        ready.send(A).unwrap();
        fail.send(()).unwrap();
        assert_eq!(
            refused.await.unwrap_err().kind(),
            io::ErrorKind::ConnectionRefused
        );
        assert_eq!(late.await.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn late_ranked_media_and_origin_success_never_open_a_second_peer() {
        let ready = tokio::sync::Notify::new();
        let prepare = |addr| {
            assert_eq!(addr, A, "already connected to the preferred peer");
            Ok(async {
                ready.notified().await;
                Ok(A)
            })
        };
        let media = ranked_media(A, B, prepare);
        let origin = ranked_origin(A, B, prepare);
        tokio::pin!(media, origin);
        tokio::select! {
            biased;
            _ = &mut media => panic!("unexpected early media completion"),
            _ = &mut origin => panic!("unexpected early origin completion"),
            _ = std::future::ready(()) => {}
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        ready.notify_waiters();
        assert_eq!(media.await.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(origin.await.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn no_retry_on_success_setup_failure_unrelated_errors_or_missing_backup() {
        use io::ErrorKind::{ConnectionReset, PermissionDenied, TimedOut};
        for (setup, outcome, backup, count) in [
            (true, Ok(()), Some(B), 1),
            (false, Err(ConnectionReset), Some(B), 1),
            (true, Err(PermissionDenied), Some(B), 1),
            (true, Err(ConnectionReset), None, 1),
            (true, Err(ConnectionReset), Some(B), 2),
            (true, Err(TimedOut), Some(B), 2),
        ] {
            let mut attempts = Vec::new();
            let result = original(A, backup, |addr| {
                attempts.push(addr);
                if !setup {
                    return Err(ConnectionReset.into());
                }
                Ok(std::future::ready(outcome.map_err(io::Error::from)))
            })
            .await;
            assert_eq!(result.map_err(|e| e.kind()), outcome);
            assert_eq!(attempts, [A, B][..count]);
        }
    }

    #[tokio::test]
    async fn refused_first_open_uses_one_other_bound_socket_before_client_data() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let local = listener.local_addr().unwrap();
        let mut attempts = Vec::new();
        let backup = media_backup(A, &[A.into(), B.into()]);
        let mut stream = original(A, backup, |addr| {
            attempts.push(addr);
            Ok(async move {
                if addr == A {
                    return Err(io::ErrorKind::ConnectionRefused.into());
                }
                TcpStream::connect(local).await
            })
        })
        .await
        .unwrap();
        assert_eq!(attempts, [A, B]);
        let (mut incoming, _) = listener.accept().await.unwrap();
        stream.write_all(b"one message").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut bytes = Vec::new();
        incoming.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes, b"one message");
    }
}
