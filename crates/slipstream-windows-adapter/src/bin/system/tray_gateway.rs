//! Per-session admission. A route or the public name of an encrypted
//! hello alone cannot identify the application or its inner hostname.
use crate::tls::GatewayHello;
use std::future::{poll_fn, Future};
use std::io;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering::Relaxed};
use std::sync::OnceLock;
use std::task::Poll::{Pending, Ready};

const PAIRED: u8 = 1;
const OUTER: u8 = 2;
const UNVERIFIED: u8 = 4;
const UNBOUND: u8 = 8;
const DNS_MISS: u8 = 16;
const OPEN_ERROR: u8 = 32;

// The tray observes changes on the controller tick. Keep a pending
// console update until the normal log interval or the final flush.
#[derive(Default)]
pub(super) struct Reports<T> {
    last: Option<T>,
    pending: bool,
}

impl<T: Eq> Reports<T> {
    pub(super) fn observe(&mut self, current: T, console_due: bool) -> (bool, bool) {
        let publish = self.last.as_ref() != Some(&current);
        if publish {
            self.last = Some(current);
            self.pending = true;
        }
        let print = console_due && std::mem::take(&mut self.pending);
        (publish, print)
    }
}

#[derive(Default)]
pub(super) struct Admission {
    flags: AtomicU8,
    claimed: AtomicBool,
    first: OnceLock<&'static str>,
}

// Reserve the first *recognized* connection before any wait for its upstream.
// Neither completion order nor subsequent retries can change that result.
pub(super) struct Candidate<'a> {
    admission: &'a Admission,
    first: Option<&'a OnceLock<&'static str>>,
}

impl Admission {
    pub(super) fn begin(&self) -> Candidate<'_> {
        Candidate {
            admission: self,
            first: (!self.claimed.swap(true, Relaxed)).then_some(&self.first),
        }
    }

    pub(super) fn first(&self) -> Option<&'static str> {
        self.first.get().copied()
    }

    pub(super) fn flags(&self) -> [(&'static str, bool); 6] {
        let flags = self.flags.load(Relaxed);
        [
            ("GatewayPaired", flags & PAIRED != 0),
            ("GatewayOuter", flags & OUTER != 0),
            ("GatewayUnverified", flags & UNVERIFIED != 0),
            ("GatewayUnbound", flags & UNBOUND != 0),
            ("GatewayDnsMiss", flags & DNS_MISS != 0),
            ("GatewayOpenError", flags & OPEN_ERROR != 0),
        ]
    }
}

impl Drop for Candidate<'_> {
    fn drop(&mut self) {
        self.finish("GatewayFirstCancelled");
    }
}

impl Candidate<'_> {
    fn finish(&mut self, label: &'static str) {
        if let Some(first) = self.first.take() {
            let _ = first.set(label);
        }
    }

    pub(super) fn open_failed(mut self) {
        self.admission.flags.fetch_or(OPEN_ERROR, Relaxed);
        self.finish("GatewayFirstOpenError");
    }

    pub(super) async fn select(
        mut self,
        hello: Option<GatewayHello>,
        owner: impl Future<Output = bool>,
        lookup: impl Future<Output = bool>,
        controller: impl FnOnce() -> io::Result<bool>,
        launcher_active: impl FnOnce() -> bool,
    ) -> io::Result<Option<GatewayHello>> {
        let Some(kind) = hello else {
            self.admission.flags.fetch_or(UNVERIFIED, Relaxed);
            self.finish("GatewayFirstUnverified");
            return Ok(None);
        };
        let (mut owner, mut lookup) = (pin!(owner), pin!(lookup));
        let (mut owned, mut dns) = (Pending, Pending);
        // Keep both failures if they arrive together. A failed proof rules
        // out admission immediately, even while the launcher is attaching.
        // Never poll a completed proof again or count cancellation as failure.
        poll_fn(|cx| {
            if owned.is_pending() {
                owned = owner.as_mut().poll(cx);
            }
            if dns.is_pending() {
                dns = lookup.as_mut().poll(cx);
            }
            match (owned, dns) {
                (Ready(false), _) | (_, Ready(false)) | (Ready(true), Ready(true)) => Ready(()),
                _ => Pending,
            }
        })
        .await;

        if owned == Ready(true) {
            // Discord or its launcher can exit while the DNS check is still
            // pending, before the next controller tick notices the exit.
            let active =
                controller().inspect_err(|_| self.finish("GatewayFirstControllerError"))?;
            if !active || !launcher_active() {
                owned = Ready(false);
            }
        }
        let mut flags = if kind == GatewayHello::Outer {
            OUTER
        } else {
            0
        };
        let path = if owned == Ready(true) && dns == Ready(true) {
            flags |= PAIRED;
            Some(kind)
        } else {
            if owned == Ready(false) {
                flags |= UNBOUND;
            }
            if dns == Ready(false) {
                flags |= DNS_MISS;
            }
            None
        };
        self.admission.flags.fetch_or(flags, Relaxed);
        self.finish(match path {
            Some(GatewayHello::Outer) => "GatewayFirstPairedOuter",
            Some(GatewayHello::Clear) => "GatewayFirstPaired",
            None if owned == Ready(false) && dns == Ready(false) => "GatewayFirstBothMiss",
            None if owned == Ready(false) => "GatewayFirstUnbound",
            None => "GatewayFirstDnsMiss",
        });
        Ok(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::{pending, ready};

    #[test]
    fn desktop_key_gateway_tray_reports_before_console_and_flushes_once() {
        let mut reports = Reports::default();
        let failed = (Some("GatewayFirstPaired"), true, false);
        let changed = (failed.0, true, true);
        assert_eq!(reports.observe(failed, true), (true, true));
        // The retry wrote its first record just after the five-second log.
        assert_eq!(reports.observe(changed, false), (true, false));
        assert_eq!(reports.observe(changed, false), (false, false));
        // Next console interval or shutdown: print the latest state once.
        assert_eq!(reports.observe(changed, true), (false, true));
        assert_eq!(reports.observe(changed, true), (false, false));
    }

    #[tokio::test]
    async fn desktop_key_gateway_requires_both_proofs_and_keeps_outer_separate() {
        for hello in [None, Some(GatewayHello::Clear), Some(GatewayHello::Outer)] {
            for owned in [false, true] {
                for dns in [false, true] {
                    let admission = Admission::default();
                    let path = admission
                        .begin()
                        .select(hello, ready(owned), ready(dns), || Ok(true), || true)
                        .await
                        .unwrap();
                    let ok = hello.is_some() && owned && dns;
                    let expected = match (hello, owned, dns) {
                        (None, _, _) => "GatewayFirstUnverified",
                        (_, false, false) => "GatewayFirstBothMiss",
                        (_, false, true) => "GatewayFirstUnbound",
                        (_, true, false) => "GatewayFirstDnsMiss",
                        (Some(GatewayHello::Outer), true, true) => "GatewayFirstPairedOuter",
                        (Some(GatewayHello::Clear), true, true) => "GatewayFirstPaired",
                    };
                    assert_eq!(admission.first(), Some(expected));
                    assert_eq!(path, hello.filter(|_| owned && dns));
                    assert_eq!(
                        admission.flags().map(|(_, v)| v),
                        [
                            ok,
                            hello == Some(GatewayHello::Outer),
                            hello.is_none(),
                            hello.is_some() && !owned,
                            hello.is_some() && !dns,
                            false
                        ]
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn desktop_key_gateway_first_candidate_keeps_its_place_across_slow_open_and_dns() {
        let mut summary = None;
        for dns in [true, false] {
            for delay_open in [true, false] {
                let admission = Admission::default();
                let (tx, rx) = tokio::sync::oneshot::channel();
                let first = admission.begin().select(
                    Some(GatewayHello::Clear),
                    ready(true),
                    async { rx.await.unwrap() },
                    || Ok(true),
                    || true,
                );
                tokio::pin!(first);
                if !delay_open {
                    tokio::select! {
                        biased;
                        _ = &mut first => panic!("missing DNS answer"),
                        _ = ready(()) => (),
                    }
                }
                let second = admission
                    .begin()
                    .select(
                        Some(GatewayHello::Clear),
                        ready(true),
                        ready(!dns),
                        || Ok(true),
                        || true,
                    )
                    .await
                    .unwrap();
                assert_eq!(second.is_some(), !dns);
                assert_eq!(admission.first(), None);
                tx.send(dns).unwrap();
                assert_eq!(first.await.unwrap().is_some(), dns);
                assert_eq!(
                    admission.first(),
                    Some(if dns {
                        "GatewayFirstPaired"
                    } else {
                        "GatewayFirstDnsMiss"
                    })
                );
                assert_eq!(*summary.get_or_insert(admission.flags()), admission.flags());
            }
        }
    }

    #[tokio::test]
    async fn desktop_key_gateway_first_open_error_or_cancellation_is_not_a_dns_failure() {
        for error in [true, false] {
            let admission = Admission::default();
            let first = admission.begin();
            if error {
                first.open_failed();
            } else {
                let check = first.select(
                    Some(GatewayHello::Clear),
                    ready(true),
                    pending(),
                    || Ok(true),
                    || true,
                );
                tokio::select! {
                    biased;
                    _ = check => panic!("premature admission"),
                    _ = ready(()) => (),
                }
            }
            let flags = admission.flags();
            assert!(flags.contains(&("GatewayOpenError", error)));
            assert!(flags
                .iter()
                .all(|(name, set)| !set || *name == "GatewayOpenError"));
            let label = if error {
                "GatewayFirstOpenError"
            } else {
                "GatewayFirstCancelled"
            };
            assert_eq!(admission.first(), Some(label));
            admission
                .begin()
                .select(
                    Some(GatewayHello::Outer),
                    ready(true),
                    ready(true),
                    || Ok(true),
                    || true,
                )
                .await
                .unwrap();
            assert!(admission.flags()[0].1);
            assert!(admission.flags().contains(&("GatewayOpenError", error)));
            assert_eq!(admission.first(), Some(label));
        }
    }

    #[tokio::test]
    async fn desktop_key_gateway_later_open_error_survives_without_replacing_first_result() {
        for overlap in [false, true] {
            let admission = Admission::default();
            let first = admission.begin();
            drop(admission.begin());
            assert!(!admission.flags().contains(&("GatewayOpenError", true)));
            if overlap {
                admission.begin().open_failed();
                assert_eq!(admission.first(), None);
            }
            first
                .select(
                    Some(GatewayHello::Clear),
                    ready(true),
                    ready(true),
                    || Ok(true),
                    || true,
                )
                .await
                .unwrap();
            if !overlap {
                admission.begin().open_failed();
            }
            assert_eq!(admission.first(), Some("GatewayFirstPaired"));
            assert!(admission.flags().contains(&("GatewayOpenError", true)));
            assert!(admission.flags().contains(&("GatewayPaired", true)));
        }
    }

    #[tokio::test]
    async fn desktop_key_gateway_rechecks_the_pinned_pair_after_dns() {
        let admission = Admission::default();
        let alive = std::cell::Cell::new(true);
        let result = admission
            .begin()
            .select(
                Some(GatewayHello::Clear),
                async { alive.get() },
                async {
                    tokio::task::yield_now().await;
                    alive.set(false);
                    true
                },
                || Ok(true),
                || alive.get(),
            )
            .await
            .unwrap();
        assert_eq!(result, None);
        assert_eq!(admission.first(), Some("GatewayFirstUnbound"));
        assert_eq!(
            admission.flags().map(|(_, v)| v),
            [false, false, false, true, false, false]
        );
    }

    #[tokio::test]
    async fn desktop_key_gateway_rejection_does_not_wait_for_the_other_proof() {
        for dns_miss in [true, false] {
            let admission = Admission::default();
            let failed_or_pending = |fail| async move {
                if fail {
                    false
                } else {
                    pending().await
                }
            };
            let check = admission.begin().select(
                Some(GatewayHello::Outer),
                failed_or_pending(!dns_miss),
                failed_or_pending(dns_miss),
                || Ok(true),
                || true,
            );
            tokio::select! {
                biased;
                result = check => assert_eq!(result.unwrap(), None),
                _ = ready(()) => panic!("a failed proof waited for the other check (DNS miss: {dns_miss})"),
            }
            assert_eq!(
                admission.flags().map(|(_, v)| v),
                [false, true, false, !dns_miss, dns_miss, false]
            );
        }
    }

    #[tokio::test]
    async fn desktop_key_gateway_requires_both_proofs_and_a_still_active_controller() {
        use std::cell::Cell;

        for owner_first in [true, false] {
            let admission = Admission::default();
            let live = Cell::new(true);
            let proof = |first: bool| async move {
                if !first {
                    tokio::task::yield_now().await;
                }
                true
            };
            let check = admission.begin().select(
                Some(GatewayHello::Clear),
                proof(owner_first),
                proof(!owner_first),
                || Ok(live.get()),
                || true,
            );
            tokio::pin!(check);
            tokio::select! {
                biased;
                _ = &mut check => panic!("a single proof admitted a socket"),
                _ = ready(()) => live.set(false),
            }
            assert_eq!(check.await.unwrap(), None);
            assert_eq!(
                admission.flags().map(|(_, v)| v),
                [false, false, false, true, false, false]
            );
        }
        let admission = Admission::default();
        let error = admission
            .begin()
            .select(
                Some(GatewayHello::Clear),
                ready(true),
                ready(true),
                || Err(io::ErrorKind::Interrupted.into()),
                || true,
            )
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        assert_eq!(admission.first(), Some("GatewayFirstControllerError"));
        assert!(!admission.flags()[0].1);
    }
}
