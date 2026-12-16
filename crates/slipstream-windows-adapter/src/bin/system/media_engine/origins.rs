//! DNS scope for application origins in the combined desktop trial.
//! Only the route table may merge addresses shared by different names.
use super::{Endpoint, Site};
use std::{
    io,
    net::{SocketAddr, SocketAddrV4},
};

#[derive(Clone, Default, Debug, Eq, PartialEq)]
pub(crate) struct DiscordOrigins {
    login: Vec<SocketAddrV4>,
    gateway: Vec<SocketAddrV4>,
    // Optional independent evidence. Never add an updater address to routes().
    updater: Vec<SocketAddrV4>,
}

impl DiscordOrigins {
    pub(crate) fn new(login: Vec<SocketAddrV4>, gateway: Vec<SocketAddrV4>) -> io::Result<Self> {
        Ok(Self {
            login: super::peers(login)?,
            gateway: super::peers(gateway)?,
            updater: Vec::new(),
        })
    }

    pub(crate) const UPDATER: &'static str = "updates.discord.com";

    pub(crate) fn with_updater(mut self, addresses: Vec<SocketAddrV4>) -> io::Result<Self> {
        if !self.enabled() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.updater = super::peers(addresses)?;
        Ok(self)
    }

    pub(crate) fn enabled(&self) -> bool {
        // Only the default instance has empty answers. Construction requires both.
        !self.login.is_empty()
    }

    pub(crate) fn contains(&self, host: &str, peer: SocketAddrV4) -> bool {
        let answer = match host {
            "discord.com" => &self.login,
            "gateway.discord.gg" => &self.gateway,
            // A cold client needs its manifest before it can reach the gateway.
            // The separate updater answer can only narrow existing login routes.
            Self::UPDATER if self.login.binary_search(&peer).is_ok() => &self.updater,
            _ => return false,
        };
        answer.binary_search(&peer).is_ok()
    }

    // Both sets have passed peers(), including the public address check.
    // Original membership alone cannot authorize a new DNS answer.
    pub(crate) fn login_candidates(
        &self,
        original: SocketAddrV4,
        fresh: &[SocketAddrV4],
    ) -> Option<Vec<SocketAddr>> {
        Self::candidates(&self.login, original, fresh)
    }

    // The pinned list is deduplicated by peers(). A one-address
    // gateway cannot offer a second destination, even on clear TLS.
    pub(crate) fn gateway_has_alternative(&self, original: SocketAddrV4) -> bool {
        self.gateway.len() > 1 && self.gateway.binary_search(&original).is_ok()
    }

    #[cfg(not(test))]
    pub(crate) fn pinned_gateway(&self) -> Vec<SocketAddr> {
        self.gateway.iter().copied().map(SocketAddr::V4).collect()
    }

    pub(crate) fn gateway_candidates(
        &self,
        original: SocketAddrV4,
        fresh: &[SocketAddrV4],
    ) -> Option<Vec<SocketAddr>> {
        Self::candidates(&self.gateway, original, fresh)
    }

    fn candidates(
        pinned: &[SocketAddrV4],
        original: SocketAddrV4,
        fresh: &[SocketAddrV4],
    ) -> Option<Vec<SocketAddr>> {
        (pinned.len() > 1 && pinned == fresh && pinned.binary_search(&original).is_ok())
            .then(|| pinned.iter().copied().map(SocketAddr::V4).collect())
    }

    pub(crate) fn routes(&self, media: &[Endpoint]) -> io::Result<Vec<SocketAddrV4>> {
        let mut routes = super::routes_for(media)?;
        if self.enabled() {
            for site in [Site::Cdn, Site::Mirror] {
                if !media.iter().any(|&(name, _)| name == site) {
                    return Err(io::Error::other(
                        "Discord application trial requires both media sites",
                    ));
                }
            }
            routes.extend_from_slice(&self.login);
            routes.extend_from_slice(&self.gateway);
            routes.sort_unstable();
            routes.dedup();
        }
        Ok(routes)
    }
}

/// A single original peer in the private gateway check. This is not
/// a media ticket and carries no learned or caller-supplied address.
#[derive(Debug)]
pub(crate) struct GatewayTrial {
    deadline: std::time::Instant,
    peer: std::sync::OnceLock<SocketAddrV4>,
}

impl GatewayTrial {
    pub(crate) fn new(deadline: std::time::Instant) -> Self {
        Self {
            deadline,
            peer: Default::default(),
        }
    }

    pub(crate) fn claim(
        &self,
        origins: &DiscordOrigins,
        original: SocketAddrV4,
        now: std::time::Instant,
    ) -> bool {
        now < self.deadline
            && origins.contains("gateway.discord.gg", original)
            && self.peer.set(original).is_ok()
    }

    pub(crate) fn validate(
        &self,
        origins: &DiscordOrigins,
        peer: SocketAddrV4,
        now: std::time::Instant,
    ) -> io::Result<()> {
        if now >= self.deadline
            || self.peer.get() != Some(&peer)
            || !origins.contains("gateway.discord.gg", peer)
        {
            return Err(io::Error::other(
                "Discord gateway trial expired or peer changed",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn peer(n: u8) -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, n), 443)
    }

    #[test]
    fn gateway_trial_accepts_one_original_peer_and_rejects_stale_scope() {
        let now = std::time::Instant::now();
        let end = now + std::time::Duration::from_secs(90);
        let (a, b, c) = (peer(1), peer(2), peer(3));
        let pins = DiscordOrigins::new(vec![a], vec![b, c]).unwrap();
        let trial = GatewayTrial::new(end);
        assert!(trial.validate(&pins, b, now).is_err());
        assert!(!trial.claim(&pins, a, now));
        assert!(trial.claim(&pins, b, now));
        assert!(!trial.claim(&pins, b, now));
        assert!(!trial.claim(&pins, c, now));
        trial.validate(&pins, b, now).unwrap();
        assert!(trial.validate(&pins, c, now).is_err());
        let moved = DiscordOrigins::new(vec![b], vec![c]).unwrap();
        assert!(trial.validate(&moved, b, now).is_err());
        assert!(trial.validate(&pins, b, end).is_err());
        assert!(!GatewayTrial::new(end).claim(&pins, b, end));
    }

    #[test]
    fn gateway_is_fixed_when_only_one_distinct_address_is_pinned() {
        let (a, b, c) = (peer(1), peer(2), peer(3));
        let single = DiscordOrigins::new(vec![a, b], vec![a, a]).unwrap();
        assert!(!single.gateway_has_alternative(a));
        assert!(single.gateway_candidates(a, &[a]).is_none());
        let pair = DiscordOrigins::new(vec![a, b], vec![a, c]).unwrap();
        assert!(pair.gateway_has_alternative(a));
        assert!(!pair.gateway_has_alternative(b));
    }

    #[test]
    fn gateway_recovery_cannot_borrow_the_login_set_even_on_a_shared_address() {
        let (a, b, c) = (peer(1), peer(2), peer(3));
        let origins = DiscordOrigins::new(vec![a, b], vec![a, c]).unwrap();
        assert_eq!(
            origins.gateway_candidates(a, &[a, c]),
            Some(vec![a.into(), c.into()])
        );
        assert!(origins.gateway_candidates(a, &[a, b]).is_none());
        assert!(origins.gateway_candidates(a, &[a]).is_none());
        assert!(origins.gateway_candidates(b, &[a, c]).is_none());
        assert!(origins.login_candidates(a, &[a, c]).is_none());
    }

    #[test]
    fn login_ranking_requires_the_same_complete_answer_and_the_original() {
        let (a, b, c) = (peer(1), peer(2), peer(3));
        let origins = DiscordOrigins::new(vec![b, a], vec![c]).unwrap();
        assert_eq!(
            origins.login_candidates(b, &[a, b]),
            Some(vec![a.into(), b.into()])
        );
        for fresh in [vec![], vec![a], vec![a, c], vec![a, b, c]] {
            assert!(origins.login_candidates(a, &fresh).is_none());
        }
        assert!(origins.login_candidates(c, &[a, b]).is_none());
        assert!(DiscordOrigins::new(vec![a], vec![c])
            .unwrap()
            .login_candidates(a, &[a])
            .is_none());
        assert!(DiscordOrigins::default().login_candidates(a, &[]).is_none());
    }

    #[test]
    fn default_keeps_media_only_scope() {
        let origins = DiscordOrigins::default();
        assert!(!origins.enabled());
        assert!(!origins.contains("discord.com", peer(1)));
        assert!(!origins.contains("gateway.discord.gg", peer(1)));
        for site in [Site::Cdn, Site::Mirror] {
            assert_eq!(origins.routes(&[(site, peer(1))]).unwrap(), vec![peer(1)]);
        }
        assert!(origins.routes(&[]).is_err());
    }

    #[test]
    fn updater_requires_independent_dns_without_expanding_any_route() {
        let (a, b, c, d) = (peer(1), peer(2), peer(3), peer(4));
        let base = DiscordOrigins::new(vec![a, b], vec![c]).unwrap();
        let media = [(Site::Cdn, peer(5)), (Site::Mirror, peer(6))];
        let host = DiscordOrigins::UPDATER;
        assert!(!base.contains(host, a));
        assert!(DiscordOrigins::default().with_updater(vec![a]).is_err());
        for invalid in [
            vec![],
            vec![a, SocketAddrV4::new(*a.ip(), 80)],
            (1..=9).map(peer).collect(),
        ] {
            assert!(base.clone().with_updater(invalid).is_err());
        }
        let pinned = base.clone().with_updater(vec![d, c, a, a]).unwrap();
        assert_eq!(base.routes(&media).unwrap(), pinned.routes(&media).unwrap());
        assert!(pinned.contains(host, a));
        for other in [b, c, d] {
            assert!(!pinned.contains(host, other));
        }
        assert!(!pinned.contains("discord.com", d));
        assert!(!pinned.contains("updates.discord.com.invalid", a));
        assert_ne!(pinned, base.clone().with_updater(vec![a]).unwrap());
        assert_eq!(pinned, base.with_updater(vec![a, c, d]).unwrap());
    }

    #[test]
    fn each_origin_requires_its_own_valid_answer() {
        for invalid in [
            vec![],
            vec![peer(1), SocketAddrV4::new(Ipv4Addr::LOCALHOST, 443)],
            vec![peer(1), SocketAddrV4::new(*peer(2).ip(), 80)],
            (1..=9).map(peer).collect(),
        ] {
            assert!(DiscordOrigins::new(invalid.clone(), vec![peer(1)]).is_err());
            assert!(DiscordOrigins::new(vec![peer(1)], invalid).is_err());
        }
    }

    #[test]
    fn shared_routes_preserve_exact_name_and_peer_membership() {
        let [a, b, c, d] = [1, 2, 3, 4].map(peer);
        let origins = DiscordOrigins::new(vec![b, a, b], vec![c, b]).unwrap();
        assert!(origins.enabled());
        assert_eq!(
            origins,
            DiscordOrigins::new(vec![a, b], vec![b, c]).unwrap()
        );
        let swapped = DiscordOrigins::new(vec![b, c], vec![a, b]).unwrap();
        let media = [(Site::Cdn, d), (Site::Mirror, b)];
        assert_eq!(origins.routes(&media).unwrap(), vec![a, b, c, d]);
        assert_eq!(
            origins.routes(&media).unwrap(),
            swapped.routes(&media).unwrap()
        );
        assert_ne!(origins, swapped);
        for (host, own, other) in [("discord.com", a, c), ("gateway.discord.gg", c, a)] {
            assert!(origins.contains(host, own));
            assert!(origins.contains(host, b));
            assert!(!origins.contains(host, other));
            assert!(!origins.contains(host, d));
            assert!(!origins.contains(host, SocketAddrV4::new(*b.ip(), 8443)));
        }
        for host in [
            "",
            "Discord.com",
            "discord.com.",
            "updates.discord.com",
            "gateway.discord.gg.example",
            "media.discordapp.net",
        ] {
            assert!(!origins.contains(host, b));
        }
    }

    #[test]
    fn enabled_requires_both_complete_media_answers_before_union() {
        let origins =
            DiscordOrigins::new((1..=8).map(peer).collect(), (9..=16).map(peer).collect()).unwrap();
        let media = (17..=24)
            .map(|n| (Site::Cdn, peer(n)))
            .chain((25..=32).map(|n| (Site::Mirror, peer(n))))
            .collect::<Vec<_>>();
        assert_eq!(
            origins.routes(&media).unwrap(),
            (1..=32).map(peer).collect::<Vec<_>>()
        );
        assert!(origins.routes(&media[..8]).is_err());
        assert!(origins.routes(&media[8..]).is_err());
        assert!(origins.routes(&[media[8], media[0]]).is_err());
        assert!(origins.routes(&[media[0], media[0], media[8]]).is_err());
        let private = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 443);
        assert!(origins
            .routes(&[media[0], (Site::Mirror, private)])
            .is_err());
    }
}
