//! Public v4 space only. Never replace a route or opt in a second uplink.
use std::net::{Ipv4Addr, SocketAddrV4};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(super) struct Net(pub Ipv4Addr, pub u8);

impl Net {
    pub(super) fn contains(self, addr: Ipv4Addr) -> bool {
        (u32::from(self.0) ^ u32::from(addr)).leading_zeros() >= self.1.into()
    }
}

// Split only where the project's public-address predicate changes. Don't
// take private networks away from local routing even with no LAN route.
const OMIT: &[([u8; 4], u8)] = &[
    ([0, 0, 0, 0], 8),
    ([10, 0, 0, 0], 8),
    ([100, 64, 0, 0], 10),
    ([127, 0, 0, 0], 8),
    ([169, 254, 0, 0], 16),
    ([172, 16, 0, 0], 12),
    ([192, 0, 0, 0], 24),
    ([192, 0, 2, 0], 24),
    ([192, 88, 99, 0], 24),
    ([192, 168, 0, 0], 16),
    ([198, 18, 0, 0], 15),
    ([198, 51, 100, 0], 24),
    ([203, 0, 113, 0], 24),
    ([224, 0, 0, 0], 3),
];

pub(super) fn plan(existing: &[Net]) -> Vec<Net> {
    fn split(n: Net, existing: &[Net], out: &mut Vec<Net>) {
        if existing
            .iter()
            .any(|e| e.1 != 0 && e.1 <= n.1 && e.contains(n.0))
        {
            return;
        }
        let mut divide = false;
        for &(ip, bits) in OMIT {
            let subnet = Net(ip.into(), bits);
            if n.1 >= bits && subnet.contains(n.0) {
                return;
            }
            divide |= n.contains(subnet.0);
        }
        if divide {
            split(Net(n.0, n.1 + 1), existing, out);
            split(
                Net((u32::from(n.0) | (1 << (31 - n.1))).into(), n.1 + 1),
                existing,
                out,
            );
        } else {
            // Any more specific existing routes still win by longest prefix.
            out.push(n);
        }
    }
    let mut out = vec![];
    split(Net(Ipv4Addr::UNSPECIFIED, 0), existing, &mut out);
    out
}

// A host route would outrank subnets that the ordinary prefix plan leaves
// alone. Reject such a destination even if a broader planned prefix covers it.
pub(super) fn sticker_route(
    dest: SocketAddrV4,
    planned: &[Net],
    existing: impl Iterator<Item = Net>,
) -> Option<Net> {
    let ip = *dest.ip();
    if dest.port() != 443 || !crate::public_ip(ip) || !planned.iter().any(|n| n.contains(ip)) {
        return None;
    }
    let mut matching = existing.filter(|n| n.contains(ip));
    if matching.next() != Some(Net(Ipv4Addr::UNSPECIFIED, 0)) || matching.next().is_some() {
        return None;
    }
    Some(Net(ip, 32))
}

// IPv4 BASIC_CONNECTIONS is a DWORD count followed by five DWORDs per
// connection. uplink.rs checks the offsets against the Windows bindings.
// Match every port, including the peer of an inbound remote desktop session.
pub(super) fn sticker_tcp_idle(ip: Ipv4Addr, words: &[u32]) -> Option<bool> {
    let (&count, data) = words.split_first()?;
    let rows = data.chunks_exact(5);
    if count as usize > rows.len() {
        return None;
    }
    let remote = u32::from_ne_bytes(ip.octets());
    Some(
        rows.take(count as usize)
            .all(|row| row[3] != remote || matches!(row[0], 1 | 11)),
    ) // CLOSED, TIME_WAIT
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sticker_needs_default_route_and_planned_public_https() {
        let ip = Ipv4Addr::new(8, 8, 8, 8);
        let dest = SocketAddrV4::new(ip, 443);
        let default = Net(Ipv4Addr::UNSPECIFIED, 0);
        let plan = plan(&[default]);
        let base = [default];
        assert_eq!(
            sticker_route(dest, &plan, base.into_iter()),
            Some(Net(ip, 32))
        );
        assert_eq!(sticker_route(dest, &[], base.into_iter()), None);
        assert_eq!(sticker_route(dest, &plan, [].into_iter()), None);
        for conflict in [Net([8, 8, 8, 0].into(), 24), Net(ip, 32), default] {
            assert_eq!(
                sticker_route(dest, &plan, [default, conflict].into_iter()),
                None
            );
        }
        for invalid in [
            SocketAddrV4::new(ip, 80),
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 443),
        ] {
            assert_eq!(sticker_route(invalid, &base, base.into_iter()), None);
        }
    }

    #[test]
    fn sticker_does_not_displace_existing_connections() {
        let ip = Ipv4Addr::new(1, 2, 3, 4);
        let peer = u32::from_ne_bytes(ip.octets());
        assert_eq!(sticker_tcp_idle(ip, &[]), None);
        assert_eq!(sticker_tcp_idle(ip, &[u32::MAX]), None);
        assert_eq!(sticker_tcp_idle(ip, &[1, 5, 0, 0, peer]), None);
        assert_eq!(sticker_tcp_idle(ip, &[0]), Some(true));
        let mut table = [2, 5, peer, 0, 0, 0, 5, 0, 3389u16.to_be() as u32, peer, 0];
        for state in 0..=12 {
            table[6] = state;
            assert_eq!(sticker_tcp_idle(ip, &table), Some(matches!(state, 1 | 11)));
        }
        table[9] = peer.wrapping_add(1);
        assert_eq!(sticker_tcp_idle(ip, &table), Some(true));
    }

    #[test]
    fn disjoint_public_only() {
        let routes = plan(&[]);
        assert!(!routes.is_empty() && routes.len() <= 256);
        for (i, &n) in routes.iter().enumerate() {
            assert!(n.1 > 1);
            let last = (u32::from(n.0) | (u32::MAX >> n.1)).into();
            assert!(crate::public_ip(n.0) && crate::public_ip(last));
            assert!(routes[i + 1..]
                .iter()
                .all(|other| !n.contains(other.0) && !other.contains(n.0)));
        }
        for &(ip, bits) in OMIT {
            let first = u32::from_be_bytes(ip);
            let last = first | (u32::MAX >> bits);
            for sample in [first.wrapping_sub(1), first, last, last.wrapping_add(1)] {
                let addr = sample.into();
                assert_eq!(
                    routes.iter().any(|r| r.contains(addr)),
                    crate::public_ip(addr),
                    "{addr}"
                );
            }
        }
        let reserved = Net([8, 0, 0, 0].into(), 5);
        let routes = plan(&[reserved]);
        assert!(!routes.iter().any(|n| n.contains([8, 8, 8, 8].into())));
        assert!(routes.iter().any(|n| n.contains([1, 1, 1, 1].into())));
    }
}
