//! Per-session admission. A route or the public name of an encrypted
//! hello alone cannot identify the application or its inner hostname.
use crate::tls::GatewayHello;
use std::future::{poll_fn, Future};
use std::io;
use std::pin::pin;
use std::sync::atomic::{AtomicU8, Ordering::Relaxed};
use std::task::Poll::{Pending, Ready};

const PAIRED: u8 = 1;
const OUTER: u8 = 2;
const UNVERIFIED: u8 = 4;
const UNBOUND: u8 = 8;
const DNS_MISS: u8 = 16;

#[derive(Default)]
pub(super) struct Admission(AtomicU8);

impl Admission {
    pub(super) async fn select(
        &self,
        hello: Option<GatewayHello>,
        owner: impl Future<Output = bool>,
        lookup: impl Future<Output = bool>,
        active: impl FnOnce() -> io::Result<bool>,
    ) -> io::Result<Option<GatewayHello>> {
        let Some(kind) = hello else {
            self.0.fetch_or(UNVERIFIED, Relaxed);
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

        if owned == Ready(true) && !active()? {
            owned = Ready(false);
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
        self.0.fetch_or(flags, Relaxed);
        Ok(path)
    }

    pub(super) fn flags(&self) -> [(&'static str, bool); 5] {
        let flags = self.0.load(Relaxed);
        [
            ("GatewayPaired", flags & PAIRED != 0),
            ("GatewayOuter", flags & OUTER != 0),
            ("GatewayUnverified", flags & UNVERIFIED != 0),
            ("GatewayUnbound", flags & UNBOUND != 0),
            ("GatewayDnsMiss", flags & DNS_MISS != 0),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::{pending, ready};

    #[tokio::test]
    async fn desktop_key_gateway_requires_both_proofs_and_keeps_outer_separate() {
        for hello in [None, Some(GatewayHello::Clear), Some(GatewayHello::Outer)] {
            for owned in [false, true] {
                for dns in [false, true] {
                    let admission = Admission::default();
                    let path = admission
                        .select(hello, ready(owned), ready(dns), || Ok(true))
                        .await
                        .unwrap();
                    let ok = hello.is_some() && owned && dns;
                    assert_eq!(path, hello.filter(|_| owned && dns));
                    assert_eq!(
                        admission.flags().map(|(_, v)| v),
                        [
                            ok,
                            hello == Some(GatewayHello::Outer),
                            hello.is_none(),
                            hello.is_some() && !owned,
                            hello.is_some() && !dns
                        ]
                    );
                }
            }
        }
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
            let check = admission.select(
                Some(GatewayHello::Outer),
                failed_or_pending(!dns_miss),
                failed_or_pending(dns_miss),
                || Ok(true),
            );
            tokio::select! {
                biased;
                result = check => assert_eq!(result.unwrap(), None),
                _ = ready(()) => panic!("a failed proof waited for the other check (DNS miss: {dns_miss})"),
            }
            assert_eq!(
                admission.flags().map(|(_, v)| v),
                [false, true, false, !dns_miss, dns_miss]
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
            let check = admission.select(
                Some(GatewayHello::Clear),
                proof(owner_first),
                proof(!owner_first),
                || Ok(live.get()),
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
                [false, false, false, true, false]
            );
        }
        let admission = Admission::default();
        let error = admission
            .select(Some(GatewayHello::Clear), ready(true), ready(true), || {
                Err(io::ErrorKind::Interrupted.into())
            })
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        assert!(!admission.flags()[0].1);
    }
}
