//! Lifetime only. Neither a process name nor a parent PID grants media access.
use super::continuity::SESSION_WINDOW;
use std::collections::HashMap;
use std::io;
use std::time::{Duration, Instant};
use tokio::{sync::watch, time::timeout};

// Subscribe to a single launch check for both media and Gateway. Never
// retain a watch borrow across I/O.
pub(crate) async fn wait_for_launcher<T: Clone>(
    mut pair: watch::Receiver<Option<T>>,
) -> io::Result<T> {
    let launcher = timeout(Duration::from_secs(4), pair.wait_for(Option::is_some))
        .await
        .map_err(|_| io::ErrorKind::TimedOut)?
        .map_err(|_| io::ErrorKind::Interrupted)?;
    launcher
        .clone()
        .ok_or(io::ErrorKind::PermissionDenied.into())
}

pub(crate) async fn gateway_owner<T: Clone>(
    pair: watch::Receiver<Option<T>>,
    verify: impl AsyncFnOnce(T) -> bool,
) -> bool {
    let Ok(launcher) = wait_for_launcher(pair).await else {
        return false;
    };
    // Both TCP snapshots and the process-tree walk must still pass.
    // Their budget starts only once the launcher is available.
    timeout(Duration::from_secs(2), verify(launcher))
        .await
        .unwrap_or(false)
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

    #[tokio::test]
    async fn desktop_key_gateway_waits_for_attachment_before_timing_socket_proof() {
        let (publish, waiting) = watch::channel(None);
        let (_keep, attached) = watch::channel(Some(7));
        let pending = gateway_owner(waiting, async |pid| pid == 7);
        tokio::pin!(pending);

        // A ready launch times out its stalled owner check while a cold
        // one is still waiting for the two monitor polls. Use the actual
        // owner deadline as the barrier, without a timing tolerance.
        tokio::select! {
            biased;
            _ = &mut pending => panic!("attachment spent the socket proof budget"),
            result = gateway_owner(attached, async |_| std::future::pending().await) => {
                assert!(!result);
            }
        }
        publish.send(Some(7)).unwrap();
        assert!(pending.await);
        assert!(!gateway_owner(publish.subscribe(), async |_| false).await);

        let (cancel, waiting) = watch::channel::<Option<u32>>(None);
        drop(cancel);
        assert!(!gateway_owner(waiting, async |_| panic!("no launcher")).await);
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
