//! A transfer-scoped hint for an already connected socket. A matching
//! interface name does not authorize routing or certify an adapter owner.
use slipstream_core::routing_policy::RoutePolicyResult;
#[cfg(any(windows, test))]
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use tokio::net::TcpStream;

pub(super) enum Handoff<T> {
    ExactRoute,
    Paired(T),
}

#[cfg(not(windows))]
pub(super) fn handoff(
    _: &super::Session,
    _: &TcpStream,
    _: &RoutePolicyResult,
) -> Option<Handoff<()>> {
    None
}

#[cfg(windows)]
pub(super) fn handoff(
    session: &super::Session,
    remote: &TcpStream,
    policy: &RoutePolicyResult,
) -> Option<Handoff<std::os::windows::io::OwnedHandle>> {
    use slipstream_windows_adapter::packet_egress::observe_windows_packet_route;
    use windows_sys::Win32::{
        Foundation::ERROR_SUCCESS,
        NetworkManagement::{
            IpHelper::ConvertInterfaceLuidToAlias,
            Ndis::{IF_MAX_STRING_SIZE, NET_LUID_LH},
        },
    };

    if !super::discord_asset(policy) {
        return None;
    }
    let (local, peer) = (remote.local_addr().ok()?, remote.peer_addr().ok()?);
    if !eligible(local.ip(), peer) {
        return None;
    }
    let route = observe_windows_packet_route(peer.ip()).ok()?;
    let scope = observed_route(
        local.ip(),
        peer.ip(),
        route.source_address(),
        route.destination(),
        route.route_prefix(),
        route.route_is_loopback(),
    )?;
    let luid = NET_LUID_LH {
        Value: route.egress_interface().luid,
    };
    let mut alias = [0u16; IF_MAX_STRING_SIZE as usize + 1];
    // SAFETY: the observer validated the LUID. The buffer is writable for
    // the supplied count of UTF-16 code units, including the terminator.
    let status = unsafe { ConvertInterfaceLuidToAlias(&luid, alias.as_mut_ptr(), alias.len()) };
    if status != ERROR_SUCCESS || !slipstream_alias(&alias) {
        return None;
    }

    select(session.scope, scope, || {
        #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
        {
            let (SocketAddr::V4(source), SocketAddr::V4(dest)) = (local, peer) else {
                return None;
            };
            session
                .desktop
                .as_ref()?
                .announce_media(source, dest, &policy.host)
        }
        #[cfg(not(all(feature = "media-engine", target_arch = "x86_64")))]
        None
    })
}

#[cfg(any(windows, test))]
fn eligible(local: IpAddr, peer: SocketAddr) -> bool {
    local == Ipv4Addr::new(192, 0, 2, 1)
        && peer.is_ipv4()
        && peer.port() == 443
        && slipstream_windows_adapter::packet_egress::is_safe_public_destination(peer.ip())
}

#[cfg(any(windows, test))]
#[derive(Debug, PartialEq, Eq)]
enum Route {
    Exact,
    Shared,
}

#[cfg(any(windows, test))]
fn observed_route(
    local: IpAddr,
    peer: IpAddr,
    source: IpAddr,
    destination: IpAddr,
    prefix: &str,
    loopback: bool,
) -> Option<Route> {
    if loopback || source != local || destination != peer {
        return None;
    }
    // The Windows observer already checked a canonical prefix covering
    // this peer. A default route is never part of the desktop plan.
    if prefix == format!("{peer}/32") {
        return Some(Route::Exact);
    }
    let (_, bits) = prefix.split_once('/')?;
    (1..32)
        .contains(&bits.parse::<u8>().ok()?)
        .then_some(Route::Shared)
}

#[cfg(any(windows, test))]
fn select<T>(
    scope: super::Scope,
    route: Route,
    announce: impl FnOnce() -> Option<T>,
) -> Option<Handoff<T>> {
    if scope == super::Scope::DiscordClient {
        if let Some(marker) = announce() {
            return Some(Handoff::Paired(marker));
        }
    }
    (route == Route::Exact).then_some(Handoff::ExactRoute)
}

#[cfg(any(windows, test))]
fn slipstream_alias(alias: &[u16]) -> bool {
    let Some(end) = alias.iter().position(|&unit| unit == 0) else {
        return false;
    };
    let Ok(name) = String::from_utf16(&alias[..end]) else {
        return false;
    };
    name.strip_prefix("Slipstream-").is_some_and(|suffix| {
        suffix.len() == 16
            && suffix
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_tun_source_and_public_ipv4_https_peer_are_eligible() {
        let local = IpAddr::from([192, 0, 2, 1]);
        let peer = SocketAddr::from(([1, 1, 1, 1], 443));
        assert!(eligible(local, peer));
        assert!(!eligible(IpAddr::from([192, 0, 2, 2]), peer));
        for invalid in [
            "1.1.1.1:80",
            "127.0.0.1:443",
            "10.0.0.1:443",
            "[2606:4700:4700::1111]:443",
        ] {
            assert!(!eligible(local, invalid.parse().unwrap()));
        }
    }

    #[test]
    fn changed_or_broader_routes_do_not_match_the_socket() {
        let local = IpAddr::from([192, 0, 2, 1]);
        let peer = IpAddr::from([1, 1, 1, 1]);
        let other = IpAddr::from([8, 8, 8, 8]);
        let prefix = "1.1.1.1/32";
        assert_eq!(
            observed_route(local, peer, local, peer, prefix, false),
            Some(Route::Exact)
        );
        assert_eq!(
            observed_route(local, peer, local, peer, "1.1.1.0/24", false),
            Some(Route::Shared)
        );
        for (src, dst, net, loopback) in [
            (other, peer, prefix, false),
            (local, other, prefix, false),
            (local, peer, "0.0.0.0/0", false),
            (other, peer, "1.1.1.0/24", false),
            (local, other, "1.1.1.0/24", false),
            (local, peer, "1.1.1.0/24", true),
            (local, peer, "8.8.8.8/32", false),
            (local, peer, prefix, true),
        ] {
            assert!(observed_route(local, peer, src, dst, net, loopback).is_none());
        }
    }

    #[test]
    fn shared_route_only_hands_off_while_the_paired_discord_transfer_owns_its_marker() {
        use super::super::Scope;
        use std::{rc::Rc, rc::Weak};
        for scope in [Scope::Preview, Scope::Gallery] {
            let forbidden = || -> Option<()> { panic!("ordinary browser sessions cannot publish") };
            assert!(select(scope, Route::Shared, forbidden).is_none());
            assert!(matches!(
                select(scope, Route::Exact, forbidden),
                Some(Handoff::ExactRoute)
            ));
        }
        assert!(select(Scope::DiscordClient, Route::Shared, || None::<()>).is_none());
        assert!(matches!(
            select(Scope::DiscordClient, Route::Exact, || None::<()>),
            Some(Handoff::ExactRoute)
        ));
        let marker = Rc::new(());
        let weak = Rc::downgrade(&marker);
        let transfer = select(Scope::DiscordClient, Route::Shared, || Some(marker));
        assert!(matches!(transfer, Some(Handoff::Paired(_))));
        assert_eq!(Weak::strong_count(&weak), 1);
        drop(transfer);
        assert_eq!(Weak::strong_count(&weak), 0);
    }

    #[test]
    fn alias_must_match_the_generated_wintun_name_exactly() {
        let matches = |s: &str| slipstream_alias(&s.encode_utf16().chain([0]).collect::<Vec<_>>());
        assert!(matches("Slipstream-0123456789abcdef"));
        assert!(matches("Slipstream-0000000000000000"));
        for foreign in [
            "Ethernet",
            "slipstream-0123456789abcdef",
            "Slipstream-0123456789abcde",
            "Slipstream-0123456789abcdef0",
            "Slipstream-0123456789abcdeF",
            "Slipstream-0123456789abcdeg",
            "Slipstream-0123456789abcdef 2",
        ] {
            assert!(!matches(foreign));
        }
        assert!(!slipstream_alias(&[0xd800, 0]));
        assert!(!slipstream_alias(
            &"Slipstream-0123456789abcdef"
                .encode_utf16()
                .collect::<Vec<_>>()
        ));
    }
}
