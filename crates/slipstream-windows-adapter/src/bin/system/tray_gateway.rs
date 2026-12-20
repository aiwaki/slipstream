//! Per-session counters only. A route or the public name of an encrypted
//! hello alone cannot identify the application or its inner hostname.
use crate::tls::GatewayHello;
use std::sync::atomic::{AtomicU8, Ordering::Relaxed};

const PAIRED: u8 = 1;
const OUTER: u8 = 2;
const UNVERIFIED: u8 = 4;
const UNBOUND: u8 = 8;
const DNS_MISS: u8 = 16;

#[derive(Default)]
pub(super) struct Admission(AtomicU8);

impl Admission {
    pub(super) fn select(
        &self,
        hello: Option<GatewayHello>,
        owned: bool,
        dns: bool,
    ) -> Option<GatewayHello> {
        let mut flags = 0;
        if hello == Some(GatewayHello::Outer) {
            flags |= OUTER;
        }
        let path = match (hello, owned, dns) {
            (None, _, _) => {
                flags |= UNVERIFIED;
                None
            }
            (Some(kind), true, true) => {
                flags |= PAIRED;
                Some(kind)
            }
            _ => {
                if !owned {
                    flags |= UNBOUND;
                }
                if !dns {
                    flags |= DNS_MISS;
                }
                None
            }
        };
        self.0.fetch_or(flags, Relaxed);
        path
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
    #[test]
    fn desktop_key_gateway_requires_both_proofs_and_keeps_outer_separate() {
        for hello in [None, Some(GatewayHello::Clear), Some(GatewayHello::Outer)] {
            for owned in [false, true] {
                for dns in [false, true] {
                    let admission = Admission::default();
                    let path = admission.select(hello, owned, dns);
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
}
