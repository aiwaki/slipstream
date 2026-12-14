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
async fn connect_before<T>(
    deadline: Instant,
    connect: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    timeout_at(deadline, connect).await?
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
    async fn expired_during_bind_never_starts_connect() {
        let result: io::Result<()> = connect_before(Instant::now(), async {
            panic!("TCP open after the shared deadline");
        })
        .await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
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
