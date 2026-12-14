//! A slow address must not hold up unrelated checks. Poll both lanes on
//! the owning task so that a failure can drain its sibling before teardown.
use super::{finish_batch, Endpoint, ProbePlan, Selection, Strategies};
use std::cell::{Cell, RefCell};
use std::future::Future;
use std::io;
use std::time::{Duration, Instant};

pub(super) async fn qualify<F: Future<Output = io::Result<Selection>>>(
    endpoints: &[Endpoint],
    probe: impl Fn(Endpoint, ProbePlan) -> F,
    check: impl Fn() -> io::Result<()>,
    now: impl Fn() -> Instant,
) -> io::Result<(Strategies, Instant)> {
    check()?;
    let fresh = |since| {
        if now().saturating_duration_since(since) >= Duration::from_secs(9) {
            return Err(io::Error::other("Stale public media selection"));
        }
        Ok(())
    };
    let remaining = Cell::new(endpoints);
    let first = Cell::new(None::<Instant>);
    let verified = RefCell::new(Strategies::default());
    let worker = async || -> io::Result<()> {
        while let Some((&endpoint, rest)) = remaining.get().split_first() {
            remaining.set(rest);
            // Never borrow across an await. Only completed samples can
            // influence the next plan. The native driver still has one owner.
            let plan = verified.borrow().plan(endpoint.0);
            let result = probe(endpoint, plan).await;
            let (selected, elapsed, at) = match result {
                Ok(sample) => sample,
                Err(error) => {
                    remaining.set(&[]);
                    return Err(error);
                }
            };
            let since = first.get().map_or(at, |old| old.min(at));
            first.set(Some(since));
            if let Err(error) = fresh(since) {
                remaining.set(&[]);
                return Err(error);
            }
            verified
                .borrow_mut()
                .record_at(endpoint, selected, elapsed, at);
        }
        Ok(())
    };
    // A driver may be active when the ordinary probe in the other lane
    // completes. Check global driver absence only outside both workers.
    let (a, b) = tokio::join!(worker(), worker());
    finish_batch(vec![a, b], check())?;
    let start = first.get().ok_or(io::ErrorKind::InvalidInput)?;
    fresh(start)?;
    Ok((verified.into_inner(), start))
}

#[cfg(test)]
mod tests {
    use super::super::Trial;
    use super::*;
    use crate::media_check::Site;
    use std::{cell::Cell, net::SocketAddrV4};
    use tokio::sync::Notify;

    fn peer(last: u8) -> Endpoint {
        (Site::Cdn, SocketAddrV4::new([1, 1, 1, last].into(), 443))
    }

    #[tokio::test]
    async fn a_slow_first_address_does_not_block_fresh_choices() {
        let slow = Notify::new();
        let running = Cell::new(0);
        let started = Cell::new(0);
        let done = Cell::new(0);
        let sites = [
            peer(1),
            peer(2),
            peer(3),
            peer(4),
            (Site::Mirror, peer(4).1),
        ];
        let task = qualify(
            &sites,
            |ep, plan| {
                let slow = &slow;
                let (running, started, done) = (&running, &started, &done);
                async move {
                    started.set(started.get() + 1);
                    running.set(running.get() + 1);
                    assert!(running.get() <= 2);
                    if ep == peer(1) {
                        slow.notified().await;
                    } else if ep == peer(4) {
                        assert_eq!(done.get(), 2);
                        assert_eq!(plan.head_start, Duration::from_millis(170));
                        assert_eq!(plan.trials[0], Trial::Original);
                        slow.notify_one();
                    } else if ep.0 == Site::Mirror {
                        assert_eq!(plan, ProbePlan::default());
                    }
                    running.set(running.get() - 1);
                    done.set(done.get() + 1);
                    Ok((
                        Some(Trial::Original),
                        Duration::from_millis(170),
                        Instant::now(),
                    ))
                }
            },
            || Ok(()),
            Instant::now,
        );
        let (choices, _) = tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("waiting for a slow sibling left the other worker idle")
            .unwrap();
        assert_eq!(started.get(), sites.len());
        assert_eq!(running.get(), 0);
        assert!(!choices.all_relay(&sites).unwrap());
    }

    #[tokio::test]
    async fn late_cleanup_cannot_hide_a_more_recent_ordinary_win() {
        // One alternative completes before a sibling's ordinary transfer,
        // but gets reported after it. The two alternatives were not a streak.
        let start = Instant::now();
        let endpoints = [1, 2, 3, 4, 5, 6].map(peer);
        let release = Notify::new();
        let cleaned = Notify::new();
        let (release, cleaned) = (&release, &cleaned);
        let (choices, _) = qualify(
            &endpoints,
            |endpoint, _| async move {
                let n = endpoint.1.ip().octets()[3];
                let (strategy, stamp) = match n {
                    1..=3 => (Some(Trial::Flight), n),
                    4 => {
                        release.notified().await;
                        cleaned.notify_one();
                        (Some(Trial::Original), 4)
                    }
                    5 => {
                        release.notify_one();
                        (None, 5)
                    }
                    6 => {
                        cleaned.notified().await;
                        (Some(Trial::Original), 6)
                    }
                    _ => unreachable!(),
                };
                Ok((
                    strategy,
                    Duration::from_millis(200),
                    start + Duration::from_secs(stamp.into()),
                ))
            },
            || Ok(()),
            || start + Duration::from_secs(8),
        )
        .await
        .unwrap();
        assert_eq!(choices.plan(Site::Cdn), ProbePlan::default());
        assert_eq!(choices.plan(Site::Mirror), ProbePlan::default());
    }

    #[tokio::test]
    async fn failure_stops_new_work_and_keeps_both_cleanup_errors() {
        let sibling = Notify::new();
        let finished = Cell::new(false);
        let post = Cell::new(false);
        let answer = qualify(
            &[peer(1), peer(2), peer(3)],
            |ep, _| {
                let (sibling, finished) = (&sibling, &finished);
                async move {
                    if ep == peer(1) {
                        sibling.notified().await;
                        finished.set(true);
                        Err(io::Error::other("sibling"))
                    } else {
                        assert_eq!(ep, peer(2));
                        sibling.notify_one();
                        Err(io::Error::other("first"))
                    }
                }
            },
            || {
                if finished.get() {
                    post.set(true);
                    Err(io::Error::other("owner cleanup"))
                } else {
                    Ok(())
                }
            },
            Instant::now,
        )
        .await;
        let error = answer.err().unwrap().to_string();
        for why in ["sibling", "first", "owner cleanup"] {
            assert!(error.contains(why), "{error}");
        }
        assert!(post.get());
    }

    #[tokio::test]
    async fn include_the_final_route_check_in_freshness() {
        let start = Instant::now();
        let clock = Cell::new(start);
        let done = Cell::new(false);
        let answer = qualify(
            &[peer(1)],
            |_, _| async {
                done.set(true);
                Ok((None, Duration::ZERO, start))
            },
            || {
                if done.get() {
                    clock.set(start + Duration::from_secs(9));
                }
                Ok(())
            },
            || clock.get(),
        )
        .await;
        assert!(answer.err().unwrap().to_string().contains("Stale"));
    }

    #[tokio::test]
    async fn stale_result_stops_issuing_probes() {
        let stale = Instant::now().checked_sub(Duration::from_secs(10)).unwrap();
        let answer = qualify(
            &[peer(1), peer(2), peer(3)],
            |ep, _| async move {
                assert_ne!(ep, peer(3));
                Ok((None, Duration::from_millis(100), stale))
            },
            || Ok(()),
            Instant::now,
        )
        .await;
        assert!(answer.err().unwrap().to_string().contains("Stale"));
    }
}
