//! Read-only hint for an already connected browser socket. A matching
//! interface name does not authorize routing or certify an adapter owner.
use slipstream_core::routing_policy::RoutePolicyResult;
#[cfg(any(windows, test))]
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use tokio::net::TcpStream;

#[cfg(not(windows))]
pub(super) fn handles(_: &TcpStream, _: &RoutePolicyResult) -> bool {
    false
}

#[cfg(windows)]
pub(super) fn handles(remote: &TcpStream, policy: &RoutePolicyResult) -> bool {
    use slipstream_windows_adapter::packet_egress::observe_windows_packet_route;
    use windows_sys::Win32::{
        Foundation::ERROR_SUCCESS,
        NetworkManagement::{
            IpHelper::ConvertInterfaceLuidToAlias,
            Ndis::{IF_MAX_STRING_SIZE, NET_LUID_LH},
        },
    };

    if !super::discord_asset(policy) {
        return false;
    }
    let (Ok(local), Ok(peer)) = (remote.local_addr(), remote.peer_addr()) else {
        return false;
    };
    if !eligible(local.ip(), peer) {
        return false;
    }
    let Ok(route) = observe_windows_packet_route(peer.ip()) else {
        return false;
    };
    if !exact_route(
        local.ip(),
        peer.ip(),
        route.source_address(),
        route.destination(),
        route.route_prefix(),
        route.route_is_loopback(),
    ) {
        return false;
    }
    let luid = NET_LUID_LH {
        Value: route.egress_interface().luid,
    };
    let mut alias = [0u16; IF_MAX_STRING_SIZE as usize + 1];
    // SAFETY: the observer validated the LUID. The buffer is writable for
    // the supplied count of UTF-16 code units, including the terminator.
    let status = unsafe { ConvertInterfaceLuidToAlias(&luid, alias.as_mut_ptr(), alias.len()) };
    status == ERROR_SUCCESS && slipstream_alias(&alias)
}

#[cfg(any(windows, test))]
fn eligible(local: IpAddr, peer: SocketAddr) -> bool {
    local == Ipv4Addr::new(192, 0, 2, 1)
        && peer.is_ipv4()
        && peer.port() == 443
        && slipstream_windows_adapter::packet_egress::is_safe_public_destination(peer.ip())
}

#[cfg(any(windows, test))]
fn exact_route(
    local: IpAddr,
    peer: IpAddr,
    source: IpAddr,
    destination: IpAddr,
    prefix: &str,
    loopback: bool,
) -> bool {
    !loopback && source == local && destination == peer && prefix == format!("{peer}/32")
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
        assert!(exact_route(local, peer, local, peer, prefix, false));
        for (src, dst, net, loopback) in [
            (other, peer, prefix, false),
            (local, other, prefix, false),
            (local, peer, "1.1.1.0/24", false),
            (local, peer, "8.8.8.8/32", false),
            (local, peer, prefix, true),
        ] {
            assert!(!exact_route(local, peer, src, dst, net, loopback));
        }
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
