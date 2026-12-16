//! Accept one checked system answer and race only its numeric endpoints.

use slipstream_core::address_attempts::{
    plan_address_attempts, AddressAttempt, AddressAttemptState, AddressCandidate,
    AddressDecisionKind, AddressFamily, AddressPlanContext,
};
use slipstream_core::routing_policy::RoutePolicyResult;
use slipstream_windows_adapter::packet_egress::is_safe_public_destination;
use std::future::Future;
use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::{timeout, timeout_at, Duration, Instant};

pub(super) const MAX_ENDPOINTS: usize = 16;
const DNS_TIMEOUT: Duration = Duration::from_secs(6);
const CONNECT_DEADLINE_MS: u64 = 8_000;
// Keep four of the runtime's blocking workers available for local socket
// ownership checks, even when the OS resolver is stalled.
pub(super) const BLOCKING_WORKERS: usize = 12;
static DNS_SLOTS: Semaphore = Semaphore::const_new(BLOCKING_WORKERS - 4);

fn with_tcp_recovery(
    primary: Result<Vec<SocketAddr>, &'static str>,
    protected: bool,
    fallback: impl FnOnce() -> Result<Vec<SocketAddr>, &'static str>,
) -> Result<Vec<SocketAddr>, &'static str> {
    // Never use recovery to replace a mixed/private answer or combine
    // different resolutions. Check the entire replacement just like the first.
    match primary {
        Err("dns") if protected => public_endpoints(fallback()?),
        result => result,
    }
}

pub(super) async fn resolve(
    fqdn: String,
    protected: bool,
) -> Result<Vec<SocketAddr>, &'static str> {
    let deadline = Instant::now() + DNS_TIMEOUT;
    let permit = DNS_SLOTS.acquire().await.map_err(|_| "busy")?;
    tokio::task::spawn_blocking(move || {
        // A timeout cannot stop getaddrinfo. Retain the slot in the worker
        // until it actually returns, including when its caller goes away.
        let _slot = permit;
        let result = (fqdn.as_str(), 443)
            .to_socket_addrs()
            .map_err(|_| "dns")
            .and_then(public_endpoints);
        with_tcp_recovery(result, protected && Instant::now() < deadline, || {
            #[cfg(windows)]
            {
                super::dns_tcp::resolve(&fqdn)
            }
            #[cfg(not(windows))]
            {
                Err("dns")
            }
        })
    })
    .await
    .map_err(|_| "dns")?
}

pub(super) async fn connect(
    policy: &RoutePolicyResult,
    session: &super::relay::Session,
) -> Result<TcpStream, &'static str> {
    // Absolute DNS names prevent resolver search suffixes from changing the host.
    let fqdn = format!("{}.", policy.host);
    let mut endpoints = timeout(
        DNS_TIMEOUT,
        resolve(fqdn, policy.service_group.is_protected_local_bypass()),
    )
    .await
    .map_err(|_| "timeout")??;
    connect_ranked(policy, session, &mut endpoints, TcpStream::connect).await
}

pub(super) async fn connect_ranked<Dial>(
    policy: &RoutePolicyResult,
    session: &super::relay::Session,
    endpoints: &mut [SocketAddr],
    dial: impl Fn(SocketAddr) -> Dial,
) -> Result<TcpStream, &'static str>
where
    Dial: Future<Output = io::Result<TcpStream>> + Send + 'static,
{
    let (hint, burst) = match session.scoped_order(policy, endpoints) {
        Some(order) => order,
        None => (session.peer_order(policy, endpoints, &dial).await, None),
    };
    let mut first = true;
    let counted_dial = |peer| {
        session.media_candidate(std::mem::take(&mut first));
        dial(peer)
    };
    race(endpoints, CONNECT_DEADLINE_MS, counted_dial, |peer| {
        if Some(&peer) == endpoints.first() {
            if let Some(id) = hint {
                session.preferred_open_failed(policy, peer, id);
            } else if let Some(id) = burst {
                session.release_burst(policy, id);
            }
        }
    })
    .await
}

fn public_endpoints(
    answers: impl IntoIterator<Item = SocketAddr>,
) -> Result<Vec<SocketAddr>, &'static str> {
    let mut endpoints = Vec::new();
    for answer in answers {
        // Check the whole answer set, including entries past the connection cap.
        if answer != SocketAddr::new(answer.ip(), 443) || !is_safe_public_destination(answer.ip()) {
            return Err("target");
        }
        if endpoints.len() < MAX_ENDPOINTS && !endpoints.contains(&answer) {
            endpoints.push(answer);
        }
    }
    if endpoints.is_empty() {
        return Err("dns");
    }
    Ok(endpoints)
}

async fn race<Dial>(
    endpoints: &[SocketAddr],
    deadline_at_ms: u64,
    mut dial: impl FnMut(SocketAddr) -> Dial,
    mut failed: impl FnMut(SocketAddr),
) -> Result<TcpStream, &'static str>
where
    Dial: Future<Output = io::Result<TcpStream>> + Send + 'static,
{
    let candidates: Vec<_> = endpoints
        .iter()
        .map(|endpoint| AddressCandidate {
            id: endpoint.to_string(),
            address: endpoint.ip().to_string(),
            family: if endpoint.is_ipv4() {
                AddressFamily::Ipv4
            } else {
                AddressFamily::Ipv6
            },
            source: "system".to_owned(),
            expires_at_ms: None,
        })
        .collect();
    let mut context = AddressPlanContext {
        now_ms: 0,
        started_at_ms: 0,
        deadline_at_ms,
        stagger_ms: 200,
        max_concurrent: 3,
        preferred_family: candidates.first().ok_or("dns")?.family,
    };
    let mut attempts = Vec::new();
    // Returning or dropping the race aborts every outstanding dial with the JoinSet.
    let mut tasks = JoinSet::new();
    let mut connected = None;
    let start = Instant::now();
    loop {
        context.now_ms = start.elapsed().as_millis() as u64;
        let decision = plan_address_attempts(&candidates, &attempts, &context)
            .map_err(|_| "connect")?
            .decision;
        match decision.kind {
            AddressDecisionKind::Start => {
                let index = candidates
                    .iter()
                    .position(|candidate| candidate.id == decision.candidate_id)
                    .ok_or("connect")?;
                let attempt_index = attempts.len();
                attempts.push(AddressAttempt {
                    candidate_id: decision.candidate_id,
                    state: AddressAttemptState::Running,
                    started_at_ms: context.now_ms,
                    completed_at_ms: None,
                });
                let future = dial(endpoints[index]);
                tasks.spawn(async move { (attempt_index, index, future.await) });
            }
            AddressDecisionKind::Wait => {
                let wake = start + Duration::from_millis(decision.wake_at_ms.ok_or("connect")?);
                let Ok(joined) = timeout_at(wake, tasks.join_next()).await else {
                    continue;
                };
                let (index, endpoint, result) = joined.ok_or("connect")?.map_err(|_| "connect")?;
                let completed = start.elapsed().as_millis() as u64;
                if completed >= deadline_at_ms {
                    return Err("timeout");
                }
                let attempt = &mut attempts[index];
                attempt.completed_at_ms = Some(completed);
                attempt.state = match result {
                    Ok(stream) => {
                        connected = Some((attempt.candidate_id.clone(), stream));
                        AddressAttemptState::Succeeded
                    }
                    Err(error) => {
                        // Only a completed socket error is evidence. A race
                        // loser or the shared deadline cannot demote a peer.
                        if matches!(
                            error.kind(),
                            io::ErrorKind::ConnectionRefused
                                | io::ErrorKind::ConnectionReset
                                | io::ErrorKind::TimedOut
                        ) {
                            failed(endpoints[endpoint]);
                        }
                        AddressAttemptState::Failed
                    }
                };
            }
            AddressDecisionKind::Select => {
                return connected
                    .filter(|(id, _)| id == &decision.candidate_id)
                    .map(|(_, stream)| stream)
                    .ok_or("connect");
            }
            AddressDecisionKind::Timeout => return Err("timeout"),
            AddressDecisionKind::Exhausted => return Err("connect"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::pending;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test(flavor = "current_thread")]
    async fn saturated_dns_waits_without_occupying_local_workers() {
        let permits = DNS_SLOTS
            .try_acquire_many((BLOCKING_WORKERS - 4) as u32)
            .unwrap();
        let mut lookup = Box::pin(resolve("127.0.0.1".to_owned(), true));
        assert!(timeout(Duration::from_millis(30), &mut lookup)
            .await
            .is_err());
        assert!(tokio::task::spawn_blocking(|| true).await.unwrap());
        drop(permits);
        assert_eq!(lookup.await, Err("target"));
    }

    #[test]
    fn tcp_recovery_only_replaces_a_missing_protected_answer() {
        let valid = SocketAddr::from(([1, 1, 1, 1], 443));
        let bad = SocketAddr::from(([127, 0, 0, 1], 443));
        for result in [Ok(vec![valid]), Err("target"), Err("busy"), Err("timeout")] {
            assert_eq!(
                with_tcp_recovery(result.clone(), true, || unreachable!()),
                result
            );
        }
        assert_eq!(
            with_tcp_recovery(Err("dns"), false, || unreachable!()),
            Err("dns")
        );
        assert_eq!(
            with_tcp_recovery(Err("dns"), true, || Ok(vec![valid, bad])),
            Err("target")
        );
        assert_eq!(
            with_tcp_recovery(Err("dns"), true, || Ok(vec![valid])),
            Ok(vec![valid])
        );
    }

    #[test]
    fn checks_all_answers_even_after_the_unique_endpoint_limit() {
        let answers: Vec<_> = (1..=20)
            .map(|n| SocketAddr::from(([1, 1, 1, n], 443)))
            .collect();
        let duplicates = answers.iter().flat_map(|&answer| [answer, answer]);
        assert_eq!(
            public_endpoints(duplicates).unwrap(),
            answers[..MAX_ENDPOINTS]
        );
        assert_eq!(public_endpoints([]), Err("dns"));
        for unsafe_answer in ["127.0.0.1:443", "[::1]:443", "10.0.0.1:443", "1.1.1.1:80"] {
            let mixed = answers
                .iter()
                .copied()
                .chain([unsafe_answer.parse().unwrap()]);
            assert_eq!(public_endpoints(mixed), Err("target"));
        }
    }

    #[tokio::test]
    async fn stalled_first_address_yields_to_a_real_loopback_stream() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        let stalled = SocketAddr::from(([127, 0, 0, 2], endpoint.port()));
        let mut started = Vec::new();
        let mut stream = race(
            &[stalled, endpoint],
            CONNECT_DEADLINE_MS,
            |address| {
                started.push((address, Instant::now()));
                async move {
                    if address == stalled {
                        return pending().await;
                    }
                    TcpStream::connect(address).await
                }
            },
            |_| panic!("cancelling an unfinished dial is not a failure"),
        )
        .await
        .unwrap();
        assert_eq!(started[0].0, stalled);
        assert_eq!(started[1].0, endpoint);
        assert!(started[1].1 - started[0].1 >= Duration::from_millis(199));
        let (mut peer, _) = listener.accept().await.unwrap();
        stream.write_all(b"ok").await.unwrap();
        let mut data = [0; 2];
        peer.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"ok");
    }

    #[tokio::test]
    async fn distinguishes_exhaustion_from_the_shared_deadline() {
        let endpoint = SocketAddr::from(([127, 0, 0, 1], 443));
        let failed = race(
            &[endpoint],
            CONNECT_DEADLINE_MS,
            |_| async { Err(io::Error::from(io::ErrorKind::ConnectionRefused)) },
            |peer| assert_eq!(peer, endpoint),
        )
        .await;
        assert_eq!(failed.unwrap_err(), "connect");
        let stalled = race(&[endpoint], 20, |_| pending(), |_| panic!("shared timeout")).await;
        assert_eq!(stalled.unwrap_err(), "timeout");
    }
}
