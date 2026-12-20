//! A requested restart may precede Windows retiring a disabled interface.
//! Wait on the tray worker, before elevation. The privileged helper still
//! performs its independent, exclusive check before any route changes.
use std::{io, time::Duration};

const LIMIT: Duration = Duration::from_secs(360);

#[cfg(windows)]
use super::tables;
#[path = "../system/wintun/detached.rs"]
mod detached;
#[cfg(windows)]
pub(super) use detached::snapshot;
use detached::Link;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Next {
    Ready,
    Cancelled,
}

pub(super) const DISCORD_ACTIVE: &str =
    "Discord ещё открыт. Выйди из него через значок в трее и запусти из меню Slipstream.";

// An explicit start can race the last renderer exiting. Only wait for
// Discord. A conflicting helper or an incomplete process list is fatal.
pub(super) fn wait_for_discord(
    mut present: impl FnMut() -> io::Result<bool>,
    elapsed: impl Fn() -> Duration,
    cancelled: impl Fn() -> bool,
    notify: impl FnOnce(),
    mut pause: impl FnMut(),
) -> io::Result<Next> {
    let mut announce = Some(notify);
    let mut clear = false;
    loop {
        if cancelled() {
            return Ok(Next::Cancelled);
        }
        let running = present();
        if cancelled() {
            return Ok(Next::Cancelled);
        }
        let running = running?;
        if announce.is_some() && !running {
            return Ok(Next::Ready);
        }
        if elapsed() >= Duration::from_secs(3) {
            return Err(io::Error::other(DISCORD_ACTIVE));
        }
        // A single gap between the old and new processes of an updater
        // must not immediately trigger elevation. Never adopt either one.
        if !running && clear {
            return Ok(Next::Ready);
        }
        clear = !running;
        if let Some(notify) = announce.take() {
            notify();
        }
        pause();
    }
}

fn timeout() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        "Windows не освободила адаптер Slipstream за 6 минут. Запуск отменён.",
    )
}

// IP Helper can block in a native call. Only the read-only snapshot runs
// on this thread. It has no controller, session handles or launch callback.
// One reader can be stuck across starts. Never queue another behind it.
pub(super) fn wait_interruptible(
    mut read: impl FnMut(&[Link]) -> io::Result<Vec<Link>> + Send + 'static,
    elapsed: impl Fn() -> Duration,
    cancelled: impl Fn() -> bool,
    notify: impl FnOnce(),
    pause: impl FnMut(),
) -> io::Result<Next> {
    use std::sync::{
        mpsc::{sync_channel, RecvTimeoutError},
        Mutex,
    };
    static READING: Mutex<()> = Mutex::new(());
    let (request, work) = sync_channel::<Vec<Link>>(1);
    let (reply, result) = sync_channel(1);
    std::thread::Builder::new()
        .name("desktop-adapter-check".into())
        .spawn(move || {
            while let Ok(previous) = work.recv() {
                let snapshot = match READING.try_lock() {
                    Ok(_guard) => read(&previous),
                    Err(_) => Err(io::Error::other(
                        "Windows ещё выполняет предыдущую проверку адаптера Slipstream.",
                    )),
                };
                if reply.send(snapshot).is_err() {
                    break;
                }
            }
        })?;
    let closed = || io::Error::other("Проверка адаптера Slipstream прервана.");
    wait(
        |previous| {
            request.try_send(previous.to_vec()).map_err(|_| closed())?;
            loop {
                if cancelled() {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                let left = LIMIT.saturating_sub(elapsed());
                if left.is_zero() {
                    return Err(timeout());
                }
                match result.recv_timeout(left.min(Duration::from_millis(100))) {
                    Ok(value) => return value,
                    Err(RecvTimeoutError::Disconnected) => return Err(closed()),
                    Err(RecvTimeoutError::Timeout) => {}
                }
            }
        },
        &elapsed,
        &cancelled,
        notify,
        pause,
    )
}

fn wait(
    mut read: impl FnMut(&[Link]) -> io::Result<Vec<Link>>,
    elapsed: impl Fn() -> Duration,
    cancelled: impl Fn() -> bool,
    notify: impl FnOnce(),
    mut pause: impl FnMut(),
) -> io::Result<Next> {
    let within_limit = || {
        if elapsed() >= LIMIT {
            return Err(timeout());
        }
        Ok(())
    };
    let mut previous = Vec::new();
    let mut announce = Some(notify);
    loop {
        if cancelled() {
            return Ok(Next::Cancelled);
        }
        within_limit()?;
        // IP Helper can block while PnP retires a link. Discard a sample
        // completed after Stop, including an error from that read.
        let current = read(&previous);
        if cancelled() {
            return Ok(Next::Cancelled);
        }
        let current = current?;
        within_limit()?;
        if current.is_empty()
            || (!previous.is_empty() && detached::permits_restart(&previous, &current)?)
        {
            return Ok(Next::Ready);
        }
        previous = current;
        if let Some(notify) = announce.take() {
            notify();
        }
        if cancelled() {
            return Ok(Next::Cancelled);
        }
        pause();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn adapter_stop_and_deadline_do_not_wait_for_a_stuck_snapshot() {
        use std::sync::{
            atomic::{AtomicBool, Ordering::SeqCst},
            mpsc, Arc,
        };
        const BOUND: Duration = Duration::from_secs(2);
        for cancel in [true, false] {
            let (entered, pending) = mpsc::channel();
            let (release, stalled) = mpsc::channel();
            let (done, result) = mpsc::channel();
            let signal = Arc::new(AtomicBool::new(false));
            let requested = signal.clone();
            let worker = std::thread::spawn(move || {
                let outcome = wait_interruptible(
                    move |_| {
                        entered.send(()).unwrap();
                        stalled.recv_timeout(Duration::from_secs(8)).unwrap();
                        Ok(vec![])
                    },
                    || {
                        if !cancel && requested.load(SeqCst) {
                            LIMIT
                        } else {
                            Duration::ZERO
                        }
                    },
                    || cancel && requested.load(SeqCst),
                    || panic!("no snapshot returned"),
                    || panic!("no pause"),
                );
                done.send(outcome).unwrap();
            });
            pending.recv_timeout(BOUND).unwrap();
            signal.store(true, SeqCst);
            let outcome = result.recv_timeout(BOUND).unwrap();
            if cancel {
                assert_eq!(outcome.unwrap(), Next::Cancelled);
            } else {
                assert_eq!(outcome.unwrap_err().kind(), io::ErrorKind::TimedOut);
            }
            worker.join().unwrap();
            // Until the OS call returns, even a new attempt cannot issue
            // a second one. A stale empty table must never admit a launch.
            let conflict =
                wait_interruptible(|_| Ok(vec![]), || Duration::ZERO, || false, || {}, || {});
            assert!(conflict
                .unwrap_err()
                .to_string()
                .contains("предыдущую проверку"));
            release.send(()).unwrap();
            assert_eq!(
                pending.recv_timeout(BOUND),
                Err(mpsc::RecvTimeoutError::Disconnected)
            );
            let mut reads = [vec![FIRST, SECOND], vec![FIRST]].into_iter();
            let next = wait_interruptible(
                move |watch| {
                    let rows = reads.next().unwrap();
                    assert_eq!(watch.len(), if rows.len() == 2 { 0 } else { 2 });
                    Ok(rows)
                },
                || Duration::ZERO,
                || false,
                || {},
                || {},
            );
            assert_eq!(next.unwrap(), Next::Ready);
        }
    }

    #[test]
    fn discord_start_waits_for_exit_and_a_stable_gap_only_after_a_hit() {
        for (samples, notices) in [
            (vec![false], 0),
            (vec![true, false, false], 1),
            (vec![true, false, true, true, false, false], 1),
        ] {
            let mut observed = samples.iter().copied();
            let mut announced = 0;
            let mut waits = 0;
            let result = wait_for_discord(
                || Ok(observed.next().unwrap()),
                || Duration::ZERO,
                || false,
                || announced += 1,
                || waits += 1,
            );
            assert_eq!(result.unwrap(), Next::Ready);
            assert_eq!((announced, waits), (notices, samples.len() - 1));
        }
    }

    #[test]
    fn discord_start_rejects_a_persistent_or_unreadable_process_and_late_exit() {
        for stays in [false, true] {
            let now = Cell::new(Duration::ZERO);
            let err = wait_for_discord(
                || Ok(stays || now.get().is_zero()),
                || now.get(),
                || false,
                || {},
                || now.set(now.get() + Duration::from_millis(1500)),
            )
            .unwrap_err();
            assert_eq!(now.get(), Duration::from_secs(3));
            assert_eq!(err.to_string(), DISCORD_ACTIVE);
        }
        let err = wait_for_discord(
            || Err(io::ErrorKind::AlreadyExists.into()),
            || Duration::ZERO,
            || false,
            || panic!(),
            || panic!(),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
    }

    #[test]
    fn stop_interrupts_discord_wait_and_discards_the_last_process_scan() {
        for during_scan in [false, true] {
            let stopped = Cell::new(false);
            let mut scans = 0;
            let next = wait_for_discord(
                || {
                    scans += 1;
                    if during_scan {
                        stopped.set(true);
                        return Err(io::ErrorKind::Interrupted.into());
                    }
                    Ok(true)
                },
                || Duration::ZERO,
                || stopped.get(),
                || {},
                || stopped.set(true),
            );
            assert_eq!(next.unwrap(), Next::Cancelled);
            assert_eq!(scans, 1);
        }
    }

    const DOWN: Link = Link {
        luid: 7,
        index: 3,
        received: 1024,
        sent: 48,
        alias: [48; 16],
        guid: (1, 0, 0, [0; 8]),
        detached: false,
    };
    const FIRST: Link = Link {
        detached: true,
        ..DOWN
    };
    const SECOND: Link = Link {
        luid: 8,
        index: 4,
        alias: [49; 16],
        guid: (2, 0, 0, [0; 8]),
        ..FIRST
    };

    #[test]
    fn third_launch_waits_for_a_single_stable_survivor_in_either_order() {
        for survivor in [FIRST, SECOND] {
            let clock = Cell::new(0);
            let result = wait(
                |previous| {
                    if clock.get() == 0 {
                        assert!(previous.is_empty());
                        return Ok(vec![FIRST, SECOND]);
                    }
                    assert_eq!(previous.len(), 2);
                    Ok(if clock.get() == 152 {
                        vec![survivor]
                    } else {
                        vec![SECOND, FIRST]
                    })
                },
                || Duration::from_secs(clock.get()),
                || false,
                || {},
                || clock.set(clock.get() + 1),
            );
            assert_eq!(result.unwrap(), Next::Ready);
            assert_eq!(clock.get(), 152);
        }
    }

    #[test]
    fn multiple_rows_never_hide_replacement_traffic_rebinding_or_a_read_error() {
        for changed in [
            Link { luid: 9, ..FIRST },
            Link { index: 5, ..FIRST },
            Link {
                alias: [50; 16],
                ..FIRST
            },
            Link {
                guid: (3, 0, 0, [0; 8]),
                ..FIRST
            },
            Link {
                received: 1025,
                ..FIRST
            },
            Link { sent: 49, ..FIRST },
            DOWN,
        ] {
            let result = detached::permits_restart(&[FIRST, SECOND], &[SECOND, changed]);
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        }
        assert!(detached::permits_restart(&[FIRST], &[FIRST, SECOND]).is_err());
        assert!(!detached::permits_restart(&[SECOND, DOWN], &[FIRST]).unwrap());
        assert!(detached::permits_restart(&[FIRST, SECOND], &[]).unwrap());
        let err = wait(
            |previous| {
                if previous.is_empty() {
                    Ok(vec![FIRST, SECOND])
                } else {
                    Err(io::ErrorKind::PermissionDenied.into())
                }
            },
            || Duration::ZERO,
            || false,
            || {},
            || {},
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn ready_is_immediate_or_follows_removal_without_a_second_click() {
        for seconds in [0, 1, 298, 337] {
            let clock = Cell::new(0);
            let announced = Cell::new(false);
            let result = wait(
                |expected| {
                    assert!(expected == (clock.get() > 0).then_some(DOWN).as_slice());
                    Ok(if clock.get() < seconds {
                        vec![DOWN]
                    } else {
                        vec![]
                    })
                },
                || Duration::from_secs(clock.get()),
                || false,
                || announced.set(true),
                || clock.set(clock.get() + 1),
            );
            assert_eq!(result.unwrap(), Next::Ready);
            assert_eq!(announced.get(), seconds != 0);
            assert_eq!(clock.get(), seconds);
        }
    }

    #[test]
    fn require_two_detached_samples_before_starting_with_a_down_row() {
        let retired = Link {
            detached: true,
            ..DOWN
        };
        for pending in [0, 1, 152] {
            let ticks = Cell::new(0);
            let result = wait(
                |_| {
                    Ok(vec![if ticks.get() >= pending {
                        retired
                    } else {
                        DOWN
                    }])
                },
                || Duration::from_secs(ticks.get()),
                || false,
                || {},
                || ticks.set(ticks.get() + 1),
            );
            assert_eq!(result.unwrap(), Next::Ready);
            assert_eq!(ticks.get(), pending + 1);
        }
        for changed in [
            DOWN,
            Link {
                alias: [49; 16],
                ..retired
            },
            Link {
                guid: (2, 0, 0, [0; 8]),
                ..retired
            },
            Link {
                received: 1025,
                ..retired
            },
        ] {
            assert!(detached::permits_restart(&[retired], &[changed]).is_err());
        }
    }

    #[test]
    fn stop_interrupts_wait_before_another_read() {
        let stopped = Cell::new(false);
        assert_eq!(
            wait(
                |_| {
                    assert!(!stopped.get());
                    Ok(vec![DOWN])
                },
                || Duration::ZERO,
                || stopped.get(),
                || {},
                || stopped.set(true),
            )
            .unwrap(),
            Next::Cancelled
        );
        assert_eq!(
            wait(
                |_| panic!(),
                || Duration::ZERO,
                || true,
                || panic!(),
                || panic!()
            )
            .unwrap(),
            Next::Cancelled
        );
    }

    #[test]
    fn a_table_read_cannot_authorize_start_after_the_deadline() {
        for (slow_read, remaining) in [(0, vec![]), (1, vec![]), (1, vec![FIRST])] {
            let clock = Cell::new(Duration::ZERO);
            let mut reads = 0;
            let result = wait(
                |_| {
                    reads += 1;
                    if reads > slow_read {
                        clock.set(LIMIT);
                        Ok(remaining.clone())
                    } else {
                        Ok(vec![FIRST])
                    }
                },
                || clock.get(),
                || false,
                || {},
                || clock.set(LIMIT - Duration::from_millis(1)),
            );
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
            assert_eq!(reads, slow_read + 1);
        }
    }

    #[test]
    fn stop_during_table_read_wins_over_removal_or_an_unrelated_read_error() {
        for stop_at in [0, 1] {
            for failed in [false, true] {
                let stopped = Cell::new(false);
                let mut reads = 0;
                let result = wait(
                    |_| {
                        reads += 1;
                        if reads <= stop_at {
                            return Ok(vec![FIRST]);
                        }
                        stopped.set(true);
                        if failed {
                            return Err(io::ErrorKind::PermissionDenied.into());
                        }
                        Ok(vec![])
                    },
                    || Duration::ZERO,
                    || stopped.get(),
                    || assert!(!stopped.get()),
                    || assert!(!stopped.get()),
                );
                assert_eq!(result.unwrap(), Next::Cancelled);
                assert_eq!(reads, stop_at + 1);
            }
        }
    }

    #[test]
    fn no_launch_after_activity_replacement_read_error_or_deadline() {
        for change in [
            Link { luid: 8, ..DOWN },
            Link { index: 4, ..DOWN },
            Link {
                received: 1025,
                ..DOWN
            },
            Link { sent: 49, ..DOWN },
        ] {
            let mut rows = [DOWN, change].into_iter();
            assert_eq!(
                wait(
                    |_| Ok(vec![rows.next().unwrap()]),
                    || Duration::ZERO,
                    || false,
                    || {},
                    || {}
                )
                .unwrap_err()
                .kind(),
                io::ErrorKind::AlreadyExists
            );
        }
        assert_eq!(
            wait(
                |_| Err(io::ErrorKind::PermissionDenied.into()),
                || Duration::ZERO,
                || false,
                || panic!(),
                || panic!()
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            wait(|_| Ok(vec![DOWN]), || LIMIT, || false, || {}, || {})
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "read-only check immediately after a physical Discord session"]
    fn observe_real_link_retirement() {
        let start = std::time::Instant::now();
        let outcome = wait(
            snapshot,
            || start.elapsed(),
            || false,
            || println!("Observed disabled link without IPv4 rows"),
            || std::thread::sleep(Duration::from_secs(1)),
        )
        .unwrap();
        assert_eq!(outcome, Next::Ready);
        println!("Idle preflight cleared in {:?}", start.elapsed());
    }
}
