//! Lifetime only. Neither a process name nor a parent PID grants media access.
use super::continuity::SESSION_WINDOW;
use std::io;
use std::time::{Duration, Instant};
use tokio::{sync::watch, time::timeout};

// A launch just after a process snapshot can take two one-second polls
// plus the signature check to reach Attached. Subscribe to that single
// job for both media and Gateway. Never retain a watch borrow across I/O.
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

#[cfg(not(test))]
mod monitor {
    use super::{Client, Instant, Launcher};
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
        launch: JoinSet<io::Result<Option<Pair>>>,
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
            let mut launch = JoinSet::new();
            launch.spawn_blocking(discord_pair);
            Self {
                client: Client::waiting(now),
                launch,
                sockets: JoinSet::new(),
                previous: voice::Observation::default(),
            }
        }

        fn poll_launch(&mut self, now: Instant) -> io::Result<bool> {
            let waiting = matches!(self.client, Client::Waiting(_));
            if !self.client.running(
                now,
                || {
                    let Some(result) = self.launch.try_join_next() else {
                        return Ok(None);
                    };
                    let pair = result.map_err(io::Error::other)??;
                    if pair.is_none() {
                        self.launch.spawn_blocking(discord_pair);
                    }
                    Ok(pair.map(Arc::new))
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
