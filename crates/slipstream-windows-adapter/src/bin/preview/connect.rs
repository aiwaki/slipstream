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
use tokio::time::{timeout_at, Duration, Instant};

pub(super) const MAX_ENDPOINTS: usize = 16;
const DNS_TIMEOUT: Duration = Duration::from_secs(6);
const CONNECT_DEADLINE_MS: u64 = 8_000;
// Keep four of the runtime's blocking workers available for local socket
// ownership checks, even when the OS resolver is stalled.
pub(super) const BLOCKING_WORKERS: usize = 12;
const DNS_LIMIT: usize = BLOCKING_WORKERS - 4;
static DNS_SLOTS: Semaphore = Semaphore::const_new(DNS_LIMIT);

pub(super) fn relay_slot_available(tasks: &mut JoinSet<()>) -> io::Result<bool> {
    const LIMIT: usize = 256;
    // A relay can finish during an adapter flush or while accept wins
    // select! over join_next. Reclaim one slot without waiting for a task.
    if tasks.len() == LIMIT {
        if let Some(joined) = tasks.try_join_next() {
            joined.map_err(io::Error::other)?;
        }
    }
    Ok(tasks.len() < LIMIT)
}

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
    resolve_for(fqdn, protected, DNS_TIMEOUT).await
}

type Lookup = Result<Vec<SocketAddr>, &'static str>;

pub(super) async fn resolve_for(fqdn: String, protected: bool, budget: Duration) -> Lookup {
    resolve_system(fqdn, protected, budget, None).await
}

// During a paired launch, slow Discord assets can occupy every DNS worker
// before the Gateway gets its 500 ms to prove the original peer. Queue
// those requests before the shared pool, leaving one place for admission.
#[allow(dead_code)] // Only the paired x64 system component calls this entry point.
pub(super) async fn resolve_background(fqdn: String, protected: bool, budget: Duration) -> Lookup {
    static BACKGROUND: Semaphore = Semaphore::const_new(DNS_LIMIT - 1);
    resolve_system(fqdn, protected, budget, Some(&BACKGROUND)).await
}

async fn resolve_system(
    fqdn: String,
    protected: bool,
    budget: Duration,
    background: Option<&'static Semaphore>,
) -> Lookup {
    let deadline = Instant::now() + budget.min(DNS_TIMEOUT);
    resolve_with(
        &DNS_SLOTS,
        background,
        deadline,
        fqdn,
        protected,
        |host| {
            (host, 443)
                .to_socket_addrs()
                .map_err(|_| "dns")
                .and_then(public_endpoints)
        },
        |host| {
            #[cfg(windows)]
            {
                super::dns_tcp::resolve(host)
            }
            #[cfg(not(windows))]
            {
                let _ = host;
                Err("dns")
            }
        },
    )
    .await
}

async fn resolve_with(
    slots: &'static Semaphore,
    background: Option<&'static Semaphore>,
    deadline: Instant,
    fqdn: String,
    protected: bool,
    primary: impl FnOnce(&str) -> Lookup + Send + 'static,
    fallback: impl FnOnce(&str) -> Lookup + Send + 'static,
) -> Lookup {
    // Admission may end before the DNS deadline, e.g. if the socket owner
    // check fails. A dropped receiver also cancels work still in the queue.
    let lookup = async {
        let reservation = match background {
            Some(pool) => Some(pool.acquire().await.map_err(|_| "busy")?),
            None => None,
        };
        let permit = slots.acquire().await.map_err(|_| "busy")?;
        if Instant::now() >= deadline {
            return Err("timeout");
        }
        let (reply, result) = tokio::sync::oneshot::channel();
        tokio::task::spawn_blocking(move || {
            // Neither OS lookup can be interrupted. Keep both permits until
            // the worker returns, even if the caller stopped waiting.
            let _held = (permit, reservation);
            if reply.is_closed() || Instant::now() >= deadline {
                return;
            }
            let answer = primary(&fqdn);
            let recover = protected && !reply.is_closed() && Instant::now() < deadline;
            let _ = reply.send(with_tcp_recovery(answer, recover, || fallback(&fqdn)));
        });
        result.await.unwrap_or(Err("dns"))
    };
    let answer = timeout_at(deadline, lookup).await.map_err(|_| "timeout")?;
    // A ready result and the deadline can arrive in the same scheduler turn.
    if Instant::now() >= deadline {
        return Err("timeout");
    }
    answer
}

pub(super) async fn connect(
    policy: &RoutePolicyResult,
    session: &super::relay::Session,
) -> Result<TcpStream, &'static str> {
    // Absolute DNS names prevent resolver search suffixes from changing the host.
    let fqdn = format!("{}.", policy.host);
    let mut endpoints = resolve(fqdn, policy.service_group.is_protected_local_bypass()).await?;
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
    use tokio::time::timeout;

    async fn check_relay_slot(local: bool) {
        let mut tasks = JoinSet::new();
        let finished = if local {
            tasks.spawn_local(async {})
        } else {
            tasks.spawn(async {})
        };
        while !finished.is_finished() {
            tokio::task::yield_now().await;
        }
        assert!(relay_slot_available(&mut tasks).unwrap());
        assert_eq!(tasks.len(), 1);
        for _ in 1..256 {
            tasks.spawn(pending());
        }
        assert_eq!(tasks.len(), 256);
        assert!(relay_slot_available(&mut tasks).unwrap(), "local={local}");
        assert_eq!(tasks.len(), 255);
        let blocked = tasks.spawn(pending());
        assert!(!relay_slot_available(&mut tasks).unwrap());
        assert_eq!(tasks.len(), 256);
        blocked.abort();
        while !blocked.is_finished() {
            tokio::task::yield_now().await;
        }
        assert!(relay_slot_available(&mut tasks).is_err());
        assert_eq!(tasks.len(), 255);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn relay_slot_preview_reclaims_only_at_capacity() {
        check_relay_slot(false).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn relay_slot_system_reclaims_local_tasks_only_at_capacity() {
        tokio::task::LocalSet::new()
            .run_until(check_relay_slot(true))
            .await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn discord_client_gateway_has_room_during_a_paired_startup_burst() {
        static SLOTS: Semaphore = Semaphore::const_new(DNS_LIMIT);
        static BACKGROUND: Semaphore = Semaphore::const_new(DNS_LIMIT - 1);
        let peer = SocketAddr::from(([1, 1, 1, 1], 443));
        // A single desktop media lookup outside the background queue
        // defeats the reservation, even when every relay request uses it.
        let pool = Some(&BACKGROUND);
        for (relay, media, free) in [
            (None, &[][..], 0),
            (pool, &[][..], 1),
            (pool, &[None][..], 0),
            (pool, &[pool][..], 1),
            (pool, &[pool, pool][..], 1),
        ] {
            let (entered, mut started) = tokio::sync::mpsc::unbounded_channel();
            let mut workers = JoinSet::new();
            let mut release = Vec::new();
            for index in 0..DNS_LIMIT {
                let (host, queue) = match media.get(index) {
                    Some(queue) => (
                        ["cdn.discordapp.com.", "media.discordapp.net."][index],
                        *queue,
                    ),
                    None => ("discord.com.", relay),
                };
                let (resume, wait) = std::sync::mpsc::channel();
                release.push(resume);
                let entered = entered.clone();
                workers.spawn(resolve_with(
                    &SLOTS,
                    queue,
                    Instant::now() + DNS_TIMEOUT,
                    host.into(),
                    true,
                    move |_| {
                        entered.send(()).unwrap();
                        wait.recv_timeout(DNS_TIMEOUT).unwrap();
                        Ok(vec![peer])
                    },
                    |_| panic!("unexpected recovery"),
                ));
            }
            for _ in 0..DNS_LIMIT - free {
                timeout(DNS_TIMEOUT, started.recv()).await.unwrap().unwrap();
            }
            assert_eq!(SLOTS.available_permits(), free);
            let gateway = resolve_with(
                &SLOTS,
                None,
                Instant::now() + Duration::from_millis(500),
                "gateway.discord.gg.".into(),
                true,
                move |_| Ok(vec![peer]),
                |_| panic!("unexpected recovery"),
            )
            .await;
            if free == 1 {
                assert_eq!(gateway, Ok(vec![peer]));
            } else {
                assert_eq!(gateway, Err("timeout"));
            }

            // Cancelling all callers also removes any waiter. Neither
            // permit of a running worker can return until its OS call ends.
            workers.abort_all();
            while let Some(join) = workers.join_next().await {
                assert!(join.unwrap_err().is_cancelled());
            }
            if relay.is_some() {
                assert!(BACKGROUND.try_acquire().is_err());
            }
            let spare = timeout(DNS_TIMEOUT, SLOTS.acquire_many(free as u32))
                .await
                .unwrap()
                .unwrap();
            assert!(SLOTS.try_acquire().is_err());
            drop(spare);
            let resumed = release.into_iter().filter(|tx| tx.send(()).is_ok()).count();
            assert_eq!(resumed, DNS_LIMIT - free);
            for (pool, count) in [(&SLOTS, DNS_LIMIT), (&BACKGROUND, DNS_LIMIT - 1)] {
                drop(
                    timeout(DNS_TIMEOUT, pool.acquire_many(count as u32))
                        .await
                        .unwrap()
                        .unwrap(),
                );
            }
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn discord_client_background_deadline_covers_both_queues() {
        static SLOTS: Semaphore = Semaphore::const_new(1);
        static BACKGROUND: Semaphore = Semaphore::const_new(1);
        for held in [&BACKGROUND, &SLOTS] {
            let permit = held.try_acquire().unwrap();
            let result = timeout(
                DNS_TIMEOUT,
                resolve_with(
                    &SLOTS,
                    Some(&BACKGROUND),
                    Instant::now() + Duration::from_millis(30),
                    "cdn.discordapp.com.".into(),
                    true,
                    |_| panic!("queued primary"),
                    |_| panic!("queued recovery"),
                ),
            )
            .await
            .expect("lookup must expire while queued");
            assert_eq!(result, Err("timeout"));
            drop(permit);
            assert_eq!(BACKGROUND.available_permits(), 1);
            assert_eq!(SLOTS.available_permits(), 1);
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn cancelled_gateway_dns_keeps_its_slot_but_skips_recovery() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        static SLOTS: Semaphore = Semaphore::const_new(1);
        let (entered, started) = tokio::sync::oneshot::channel();
        let (resume, wait) = std::sync::mpsc::channel();
        let called = Arc::new(AtomicBool::new(false));
        let flag = called.clone();
        let lookup = tokio::spawn(resolve_with(
            &SLOTS,
            None,
            Instant::now() + DNS_TIMEOUT,
            "gateway.discord.gg.".into(),
            true,
            move |_| {
                entered.send(()).unwrap();
                wait.recv_timeout(DNS_TIMEOUT).unwrap();
                Err("dns")
            },
            move |_| {
                flag.store(true, Ordering::SeqCst);
                Err("dns")
            },
        ));
        started.await.unwrap();
        // The socket check can rule out admission before the DNS deadline.
        lookup.abort();
        assert!(lookup.await.unwrap_err().is_cancelled());
        assert!(SLOTS.try_acquire().is_err());
        resume.send(()).unwrap();
        let permit = timeout(DNS_TIMEOUT, SLOTS.acquire())
            .await
            .unwrap()
            .unwrap();
        assert!(!called.load(Ordering::SeqCst));
        drop(permit);
        let peer = SocketAddr::from(([1, 1, 1, 1], 443));
        let result = resolve_with(
            &SLOTS,
            None,
            Instant::now() + DNS_TIMEOUT,
            "gateway.discord.gg.".into(),
            true,
            |_| Err("dns"),
            move |name| {
                assert_eq!(name, "gateway.discord.gg.");
                Ok(vec![peer])
            },
        )
        .await;
        assert_eq!(result, Ok(vec![peer]));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn expired_gateway_dns_never_starts_a_lookup() {
        static SLOTS: Semaphore = Semaphore::const_new(1);
        let result = resolve_with(
            &SLOTS,
            None,
            Instant::now(),
            "gateway.discord.gg.".into(),
            true,
            |_| panic!("expired primary"),
            |_| panic!("expired recovery"),
        )
        .await;
        assert_eq!(result, Err("timeout"));
        assert_eq!(SLOTS.available_permits(), 1);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn queued_gateway_dns_uses_the_admission_deadline() {
        static SLOTS: Semaphore = Semaphore::const_new(1);
        let held = SLOTS.try_acquire().unwrap();
        let result = timeout(
            DNS_TIMEOUT,
            resolve_with(
                &SLOTS,
                None,
                Instant::now() + Duration::from_millis(30),
                "gateway.discord.gg.".into(),
                true,
                |_| panic!("queued primary"),
                |_| panic!("queued recovery"),
            ),
        )
        .await
        .expect("lookup must expire while queued");
        assert_eq!(result, Err("timeout"));
        drop(held);
        assert_eq!(SLOTS.available_permits(), 1);
    }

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
