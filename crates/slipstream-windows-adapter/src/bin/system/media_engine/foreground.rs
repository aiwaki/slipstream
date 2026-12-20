//! Lifetime only. Neither a process name nor a parent PID grants media access.
use super::continuity::SESSION_WINDOW;
use std::collections::HashMap;
use std::io;
use std::time::{Duration, Instant};
use tokio::{sync::watch, time::timeout_at};

// Subscribe to a single launch check for both media and Gateway. Never
// retain a watch borrow across I/O.
pub(crate) async fn wait_for_launcher<T: Clone>(
    mut pair: watch::Receiver<Option<T>>,
) -> io::Result<T> {
    let deadline = Instant::now() + Duration::from_secs(4);
    let launcher = timeout_at(deadline.into(), pair.wait_for(Option::is_some))
        .await
        .map_err(|_| io::ErrorKind::TimedOut)?
        .map_err(|_| io::ErrorKind::Interrupted)?;
    // A ready value can win over an expired timer on the same poll.
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    launcher
        .clone()
        .ok_or(io::ErrorKind::PermissionDenied.into())
}

pub(crate) async fn gateway_owner<T: Clone>(
    pair: watch::Receiver<Option<T>>,
    verify: impl AsyncFnOnce(T, Instant) -> bool,
) -> bool {
    let Ok(launcher) = wait_for_launcher(pair).await else {
        return false;
    };
    // Both TCP snapshots and the process-tree walk must still pass.
    // Their budget starts only once the launcher is available.
    let deadline = Instant::now() + Duration::from_secs(2);
    timeout_at(deadline.into(), verify(launcher, deadline))
        .await
        .unwrap_or(false)
        && Instant::now() < deadline
}

// DNS may rule out this Gateway connection while an owner probe is
// queued. Dropping a spawn_blocking handle alone does not cancel it.
// Check the receiver and absolute budget on the worker, then reject
// late results even if the foreground task was busy past its timer.
async fn probe<T: Send + 'static>(
    deadline: Instant,
    read: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    if Instant::now() >= deadline {
        return None;
    }
    let (reply, result) = tokio::sync::oneshot::channel();
    tokio::task::spawn_blocking(move || {
        if !reply.is_closed() && Instant::now() < deadline {
            let _ = reply.send(read());
        }
    });
    let value = timeout_at(deadline.into(), result).await.ok()?.ok()?;
    (Instant::now() < deadline).then_some(value)
}

pub(super) async fn verify_gateway_socket(
    deadline: Instant,
    owner: impl Fn() -> Option<u32> + Clone + Send + 'static,
    in_tree: impl FnOnce(u32) -> bool + Send + 'static,
) -> bool {
    let table_deadline = || deadline.min(Instant::now() + Duration::from_millis(500));
    let Some(Some(pid)) = probe(table_deadline(), owner.clone()).await else {
        return false;
    };
    pid != 0
        && probe(deadline, move || in_tree(pid)).await == Some(true)
        && probe(table_deadline(), owner).await == Some(Some(pid))
}

pub(crate) enum Client<T> {
    Waiting(Instant),
    Attached(T),
}

impl<T> Client<T> {
    pub(crate) fn waiting(announced: Instant) -> Self {
        Self::Waiting(announced + SESSION_WINDOW)
    }

    // Only the first pair can own the lifetime. Never adopt a replacement
    // after either side of the original launch has gone away.
    pub(crate) fn running(
        &mut self,
        now: Instant,
        find: impl FnOnce() -> io::Result<Option<T>>,
        alive: impl FnOnce(&T) -> io::Result<bool>,
    ) -> io::Result<bool> {
        if let Self::Waiting(deadline) = self {
            if now >= *deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "No paired Discord launch within 90 s. Start again with Open-Discord.cmd.",
                ));
            }
            let Some(pair) = find()? else {
                return Ok(true);
            };
            *self = Self::Attached(pair);
        }
        match self {
            Self::Attached(pair) => alive(pair),
            Self::Waiting(_) => unreachable!(),
        }
    }
}

// The system helper pins the tray controller for the session. A separately
// launched preview in the same folder can start during elevation, so
// recheck both parent edges with the original child handles held.
pub(super) fn pin_launch<T>(
    parents: &HashMap<u32, u32>,
    launcher: u32,
    discord: u32,
    controller: Option<u32>,
    open: impl Fn(u32) -> io::Result<T>,
    rescan: impl FnOnce() -> Option<HashMap<u32, u32>>,
) -> io::Result<(T, T)> {
    let linked = |map: &HashMap<u32, u32>| {
        map.get(&discord) == Some(&launcher)
            && controller
                .is_none_or(|pid| map.get(&launcher) == Some(&pid) && map.contains_key(&pid))
    };
    if !linked(parents) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let handles = (open(launcher)?, open(discord)?);
    if !rescan().as_ref().is_some_and(linked) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(handles)
}

// A process scan can finish just after the one-second route check.
// Collect the result on a controller tick without starting a second
// scan or granting access before the ordinary route and lifetime checks.
struct LaunchScan<T> {
    pending: tokio::task::JoinSet<io::Result<Option<T>>>,
    found: Option<T>,
}

impl<T: Send + 'static> LaunchScan<T> {
    fn idle() -> Self {
        Self {
            pending: tokio::task::JoinSet::new(),
            found: None,
        }
    }

    fn ready(&mut self) -> io::Result<bool> {
        if let Some(result) = self.pending.try_join_next() {
            self.found = result.map_err(io::Error::other)??;
        }
        Ok(self.found.is_some())
    }

    // Only the regular check may schedule work after an empty result.
    fn take_or_schedule(
        &mut self,
        scan: impl FnOnce() -> io::Result<Option<T>> + Send + 'static,
    ) -> io::Result<Option<T>> {
        if self.ready()? {
            return Ok(self.found.take());
        }
        if self.pending.is_empty() {
            self.pending.spawn_blocking(scan);
        }
        Ok(None)
    }
}

#[cfg(not(test))]
mod monitor {
    use super::{Client, Instant, LaunchScan, Launcher};
    use crate::media_engine::{
        paired::{discord_pair, pair_alive, Pair},
        voice,
    };
    use std::{
        io::{self, Write},
        net::Ipv4Addr,
        sync::Arc,
    };
    use tokio::task::JoinSet;

    // Never block the packet pump on Authenticode, ToolHelp or IP Helper.
    // One finite background job at a time. Dropping the monitor discards
    // pending results. Jobs do not own any network or driver resources.
    pub(crate) struct Monitor {
        client: Client<Arc<Pair>>,
        controller: Option<u32>,
        launch: LaunchScan<Pair>,
        sockets: JoinSet<io::Result<voice::Snapshot>>,
        previous: voice::Observation,
    }

    impl Monitor {
        pub(crate) fn launcher(&self) -> Option<Launcher> {
            match &self.client {
                Client::Waiting(_) => None,
                Client::Attached(pair) => Some(Launcher::new(pair)),
            }
        }

        pub(crate) fn waiting(now: Instant) -> Self {
            let mut monitor = Self::at_first_poll(now, None);
            monitor.launch.pending.spawn_blocking(|| discord_pair(None));
            monitor
        }

        // The tray calls voice_launch immediately. Let that call start
        // the first job so even an instant miss cannot start two scans.
        pub(crate) fn at_first_poll(now: Instant, controller: Option<u32>) -> Self {
            Self {
                client: Client::waiting(now),
                controller,
                launch: LaunchScan::idle(),
                sockets: JoinSet::new(),
                previous: voice::Observation::default(),
            }
        }

        pub(crate) fn launch_ready(&mut self) -> io::Result<bool> {
            Ok(matches!(self.client, Client::Waiting(_)) && self.launch.ready()?)
        }

        fn poll_launch(&mut self, now: Instant) -> io::Result<bool> {
            let waiting = matches!(self.client, Client::Waiting(_));
            let controller = self.controller;
            if !self.client.running(
                now,
                || {
                    Ok(self
                        .launch
                        .take_or_schedule(move || discord_pair(controller))?
                        .map(Arc::new))
                },
                |pair| pair_alive(pair),
            )? {
                return Ok(false);
            }
            if waiting && matches!(self.client, Client::Attached(_)) {
                let _ = writeln!(
                    io::stdout(),
                    "Discord attached. Quit Discord from the tray to stop system mode."
                );
            }
            Ok(true)
        }

        pub(crate) fn voice_launch(
            &mut self,
            now: Instant,
            start: &mut Option<crate::media_engine::voice_start::Gate>,
        ) -> io::Result<bool> {
            if !self.poll_launch(now)? {
                return Ok(false);
            }
            if let Client::Attached(pair) = &self.client {
                start.get_or_insert_with(|| {
                    crate::media_engine::voice_start::Gate::new(Arc::clone(pair))
                });
            }
            Ok(true)
        }

        pub(crate) fn running(
            &mut self,
            now: Instant,
            source: Ipv4Addr,
            link: &crate::media_engine::SessionLink,
        ) -> io::Result<bool> {
            if !self.poll_launch(now)? {
                return Ok(false);
            }
            if let Client::Attached(pair) = &self.client {
                if let Some(result) = self.sockets.try_join_next() {
                    // Unknown is not a zero count. A failed sample grants
                    // no authority and does not tear down working media.
                    self.previous
                        .record(result.ok().and_then(Result::ok), io::stdout());
                }
                if self.sockets.is_empty() {
                    let pair = Arc::clone(pair);
                    let link = link.clone();
                    self.sockets.spawn_blocking(move || {
                        let observed = voice::sample(&pair, source);
                        // Publish in the same tick. The queue retains only the latest
                        // generation, never a backlog of expired port numbers.
                        let window = observed.as_ref().ok().and_then(voice::Snapshot::window);
                        link.voice_window(pair, window);
                        observed
                    });
                }
            }
            Ok(true)
        }
    }
}

#[cfg(not(test))]
pub(crate) use super::paired::Launcher;
#[cfg(not(test))]
pub(crate) use monitor::Monitor;

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::timeout;

    #[test]
    fn desktop_key_launch_requires_both_parent_edges_before_and_after_pinning() {
        let valid = HashMap::from([(1, 0), (2, 1), (3, 2)]);
        let pin = |tree: &HashMap<u32, u32>, controller| {
            pin_launch(&valid, 2, 3, controller, Ok, || Some(tree.clone()))
        };
        assert_eq!(pin(&valid, Some(1)).unwrap(), (2, 3));
        for bad in [
            HashMap::from([(1, 0), (4, 0), (2, 4), (3, 2)]),
            HashMap::from([(2, 1), (3, 2)]),
            HashMap::from([(1, 0), (3, 2)]),
            HashMap::from([(1, 0), (2, 1), (3, 4)]),
            HashMap::from([(1, 0), (2, 1)]),
        ] {
            assert!(pin_launch::<u32>(&bad, 2, 3, Some(1), |_| panic!(), || panic!()).is_err());
            assert!(pin(&bad, Some(1)).is_err());
        }
        assert!(pin_launch(&valid, 2, 3, Some(1), Ok, || None).is_err());
    }

    #[test]
    fn foreground_trial_requires_the_original_launcher_without_a_tray() {
        let trial = HashMap::from([(2, 10), (3, 2)]);
        let check = |second| pin_launch(&trial, 2, 3, None, Ok, || Some(second));
        assert_eq!(check(trial.clone()).unwrap(), (2, 3));
        assert!(check(HashMap::from([(2, 10), (3, 5)])).is_err());
    }

    #[tokio::test]
    async fn desktop_key_gateway_consumes_a_finished_scan_before_the_next_route_tick() {
        let start = Instant::now();
        let mut client = Client::waiting(start);
        let mut scan = LaunchScan::<u32>::idle();
        assert!(client
            .running(start, || scan.take_or_schedule(|| Ok(None)), |_| panic!())
            .unwrap());
        assert_eq!(scan.pending.len(), 1);
        timeout(Duration::from_secs(5), async {
            while !scan.pending.is_empty() {
                assert!(!scan.ready().unwrap());
                tokio::task::yield_now().await;
            }
            // A controller tick cannot schedule another process walk.
            for _ in 0..10 {
                assert!(!scan.ready().unwrap());
                assert!(scan.pending.is_empty());
            }
            // The final regular scan starts one second before expiry.
            let last = start + SESSION_WINDOW - Duration::from_secs(1);
            assert!(client
                .running(last, || scan.take_or_schedule(|| Ok(Some(7))), |_| panic!())
                .unwrap());
            while !scan.ready().unwrap() {
                tokio::task::yield_now().await;
            }
            // An ordinary poll at last + 1s would hit the deadline.
            // The controller can now request an earlier route check.
            assert!(scan.ready().unwrap());
            assert!(client
                .running(
                    last + Duration::from_millis(100),
                    || scan.take_or_schedule(|| panic!("unexpected duplicate scan")),
                    |pair| Ok(*pair == 7),
                )
                .unwrap());
            assert!(matches!(client, Client::Attached(7)));
            assert!(scan.pending.is_empty());
            assert!(!scan.ready().unwrap());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn desktop_key_gateway_pending_scan_cannot_overlap_or_mask_an_error() {
        let (send, receive) = std::sync::mpsc::channel::<()>();
        let mut scan = LaunchScan::<u32>::idle();
        assert_eq!(
            scan.take_or_schedule(move || {
                receive.recv_timeout(Duration::from_secs(5)).unwrap();
                Err(io::ErrorKind::PermissionDenied.into())
            })
            .unwrap(),
            None
        );
        for _ in 0..3 {
            assert!(!scan.ready().unwrap());
            assert_eq!(
                scan.take_or_schedule(|| panic!("duplicate scan")).unwrap(),
                None
            );
            assert_eq!(scan.pending.len(), 1);
        }
        send.send(()).unwrap();
        timeout(Duration::from_secs(5), async {
            loop {
                match scan.ready() {
                    Ok(false) => tokio::task::yield_now().await,
                    Ok(true) => panic!("a failed scan cannot authorize a launch"),
                    Err(error) => {
                        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
                        break;
                    }
                }
            }
        })
        .await
        .unwrap();
    }

    #[test]
    fn desktop_key_gateway_cancelled_by_dns_skips_queued_owner_reads() {
        use crate::{tls::GatewayHello, tray_gateway::Admission};
        use std::sync::{
            atomic::{AtomicUsize, Ordering::SeqCst},
            mpsc, Arc,
        };

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        rt.block_on(async {
            // Hold the only blocking worker until DNS rejects every request.
            let (release, wait) = mpsc::channel();
            let (started, ready) = tokio::sync::oneshot::channel();
            let blocked = tokio::task::spawn_blocking(move || {
                started.send(()).unwrap();
                wait.recv_timeout(Duration::from_secs(8)).unwrap();
            });
            ready.await.unwrap();
            let calls = Arc::new(AtomicUsize::new(0));
            let check = || {
                let calls = calls.clone();
                verify_gateway_socket(
                    Instant::now() + Duration::from_secs(2),
                    move || {
                        calls.fetch_add(1, SeqCst);
                        Some(7)
                    },
                    |pid| pid == 7,
                )
            };
            let admission = Admission::default();
            for _ in 0..18 {
                let result = admission
                    .begin()
                    .select(
                        Some(GatewayHello::Clear),
                        check(),
                        async { false },
                        || Ok(true),
                        || true,
                    )
                    .await
                    .unwrap();
                assert!(result.is_none());
            }
            release.send(()).unwrap();
            blocked.await.unwrap();
            let next = admission
                .begin()
                .select(
                    Some(GatewayHello::Clear),
                    check(),
                    async { true },
                    || Ok(true),
                    || true,
                )
                .await
                .unwrap();
            assert_eq!(next, Some(GatewayHello::Clear));
            assert_eq!(calls.load(SeqCst), 2);
            assert_eq!(admission.first(), Some("GatewayFirstDnsMiss"));
        });
    }

    #[tokio::test]
    async fn desktop_key_gateway_requires_the_same_pid_around_the_tree_walk() {
        use std::sync::{
            atomic::{AtomicU32, Ordering::SeqCst},
            Arc,
        };
        for (first, related, second) in [(0, true, 0), (7, false, 7), (7, true, 8), (7, true, 7)] {
            let table = Arc::new(AtomicU32::new(first));
            let probe = table.clone();
            let ok = verify_gateway_socket(
                Instant::now() + Duration::from_secs(2),
                move || Some(probe.load(SeqCst)),
                move |pid| {
                    table.store(second, SeqCst);
                    pid == 7 && related
                },
            )
            .await;
            assert_eq!(ok, first == 7 && related && second == 7);
        }
    }

    #[tokio::test]
    async fn desktop_key_gateway_rejects_ready_results_after_scheduler_delay() {
        let (publish, waiting) = watch::channel(None);
        let (_keep, attached) = watch::channel(Some(7));
        let (send, answer) = tokio::sync::oneshot::channel();
        let launcher = wait_for_launcher(waiting);
        let proof = gateway_owner(attached, async move |_, _| answer.await.unwrap());
        let (release, read) = std::sync::mpsc::channel();
        let table = probe(Instant::now() + Duration::from_millis(500), move || {
            read.recv_timeout(Duration::from_secs(8)).unwrap()
        });
        tokio::pin!(launcher, proof, table);
        // Poll once, then withhold all three tasks past their deadlines.
        // Each underlying operation is ready before the next poll.
        tokio::select! {
            biased;
            _ = &mut launcher => panic!("launcher unavailable"),
            _ = &mut proof => panic!("no proof yet"),
            _ = &mut table => panic!("read still pending"),
            _ = std::future::ready(()) => {}
        }
        release.send(7).unwrap();
        tokio::time::sleep(Duration::from_secs(4)).await;
        publish.send(Some(7)).unwrap();
        send.send(true).unwrap();
        assert_eq!(launcher.await.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(!proof.await);
        assert!(table.await.is_none());
    }

    #[tokio::test]
    async fn desktop_key_gateway_waits_for_attachment_before_timing_socket_proof() {
        let (publish, waiting) = watch::channel(None);
        let (_keep, attached) = watch::channel(Some(7));
        let pending = gateway_owner(waiting, async |pid, _| pid == 7);
        tokio::pin!(pending);

        // A ready launch times out its stalled owner check while a cold
        // one is still waiting for the two monitor polls. Use the actual
        // owner deadline as the barrier, without a timing tolerance.
        tokio::select! {
            biased;
            _ = &mut pending => panic!("attachment spent the socket proof budget"),
            result = gateway_owner(attached, async |_, _| std::future::pending().await) => {
                assert!(!result);
            }
        }
        publish.send(Some(7)).unwrap();
        assert!(pending.await);
        assert!(!gateway_owner(publish.subscribe(), async |_, _| false).await);

        let (cancel, waiting) = watch::channel::<Option<u32>>(None);
        drop(cancel);
        assert!(!gateway_owner(waiting, async |_, _| panic!("no launcher")).await);
    }

    #[test]
    fn foreground_wait_is_bounded_even_if_the_client_never_starts() {
        let start = Instant::now();
        let mut session = Client::<u32>::waiting(start);
        let edge = start + SESSION_WINDOW;
        assert!(session
            .running(edge - Duration::from_millis(1), || Ok(None), |_| panic!())
            .unwrap());
        assert_eq!(
            session
                .running(edge, || panic!(), |_| panic!())
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        assert!(Client::<u32>::waiting(start)
            .running(start, || Err(io::Error::other("snapshot")), |_| panic!())
            .is_err());
    }

    #[test]
    fn foreground_ends_with_the_exact_launch_after_the_diagnostic_window() {
        let start = Instant::now();
        let mut session = Client::waiting(start);
        assert!(session
            .running(start, || Ok(Some((1, 2))), |_| Ok(true))
            .unwrap());
        let later = start + SESSION_WINDOW * 100;
        assert!(session
            .running(later, || panic!(), |pair| Ok(*pair == (1, 2)))
            .unwrap());
        assert!(!session.running(later, || panic!(), |_| Ok(false)).unwrap());
        assert!(session
            .running(later, || panic!(), |_| Err(io::Error::other("poll")))
            .is_err());
    }
}
