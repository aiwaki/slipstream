//! Internal x64 qualification. Only an owned, exclusively bound connection
//! to the public Discord fixture is eligible. No generic filter or URL input.
#[cfg(not(test))]
use crate::driver;
#[cfg(not(test))]
mod native;
#[cfg(not(test))]
mod observe;
#[cfg(not(test))]
mod owner;
#[cfg(not(test))]
mod stage;
#[cfg(not(test))]
pub(super) use native::{compare, lifecycle};
#[cfg(not(test))]
pub(super) fn guard(dir: &std::path::Path) -> std::io::Result<()> {
    owner::guard(dir)
}

use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4},
};
struct Flow {
    local: SocketAddrV4,
    peer: SocketAddrV4,
    index: u32,
}
impl Flow {
    fn new(
        index: u32,
        source: Ipv4Addr,
        local: SocketAddrV4,
        peer: SocketAddrV4,
    ) -> io::Result<Self> {
        if index == 0
            || source != *local.ip()
            || source.is_unspecified()
            || source.is_loopback()
            || source.is_multicast()
            || source.is_broadcast()
            || local.port() == 0
            || peer.port() != 443
            || !crate::public_ip(*peer.ip())
            || source == *peer.ip()
        {
            return Err(io::Error::other("Invalid reserved media endpoint"));
        }
        Ok(Self { local, peer, index })
    }
    fn filter(&self) -> String {
        format!("outbound and !loopback and !impostor and ip and tcp and ifIdx == {} and ip.SrcAddr == {} and tcp.SrcPort == {} and ip.DstAddr == {} and tcp.DstPort == 443 and tcp.PayloadLength > 0",self.index,self.local.ip(),self.local.port(),self.peer.ip())
    }
    fn matches(&self, index: u32, p: &[u8], prefix: &[u8]) -> bool {
        if index != self.index
            || p.len() < 40
            || p[0] >> 4 != 4
            || p[9] != 6
            || u16::from_be_bytes([p[2], p[3]]) as usize != p.len()
            || u16::from_be_bytes([p[6], p[7]]) & 0x3fff != 0
            || p[12..16] != self.local.ip().octets()
            || p[16..20] != self.peer.ip().octets()
        {
            return false;
        }
        let h = (p[0] as usize & 15) * 4;
        if h < 20 || h + 20 > p.len() {
            return false;
        }
        let tcp = &p[h..];
        let t = (tcp[12] as usize >> 4) * 4;
        tcp[..2] == self.local.port().to_be_bytes()
            && tcp[2..4] == 443u16.to_be_bytes()
            && tcp[13] & 7 == 0
            && t >= 20
            && !prefix.is_empty()
            && tcp.get(t..) == Some(prefix)
    }
}

// The diagnostic owns the complete rustls ClientHello. It waits for the
// observed first write before releasing the rest of the original record.
fn first_write(record: &[u8]) -> io::Result<usize> {
    let bad = || io::Error::other("Unexpected Discord fixture ClientHello");
    if !matches!(record, [22, 3, 1..=3, _, _, 1, ..])
        || record.len() != 5 + u16::from_be_bytes([record[3], record[4]]) as usize
        || crate::tls::hello(&record[5..]).as_deref() != Some(crate::media_check::HOST)
    {
        return Err(bad());
    }
    let name = crate::media_check::HOST.as_bytes();
    let mut offsets = record
        .windows(name.len())
        .enumerate()
        .filter(|(_, part)| *part == name);
    let at = offsets.next().ok_or_else(bad)?.0;
    if offsets.next().is_some() || at > 1024 {
        return Err(bad());
    }
    Ok(at + name.len() / 2)
}

#[cfg(test)]
mod tests {
    use super::*;
    const SRC: Ipv4Addr = Ipv4Addr::new(192, 168, 0, 9);
    const LOCAL: SocketAddrV4 = SocketAddrV4::new(SRC, 52102);
    const PEER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 443);
    #[test]
    fn exact_socket_interface_and_only_the_expected_payload() {
        let flow = Flow::new(9, SRC, LOCAL, PEER).unwrap();
        let filter = flow.filter();
        for field in [
            "outbound",
            "!loopback",
            "!impostor",
            "ifIdx == 9",
            "ip.SrcAddr == 192.168.0.9",
            "ip.DstAddr == 1.1.1.1",
            "tcp.SrcPort == 52102",
            "tcp.DstPort == 443",
            "tcp.PayloadLength > 0",
        ] {
            assert!(filter.contains(field));
        }
        let mut p = [0u8; 43];
        p[0] = 0x45;
        p[3] = 43;
        p[9] = 6;
        p[12..16].copy_from_slice(&SRC.octets());
        p[16..20].copy_from_slice(&PEER.ip().octets());
        p[20..22].copy_from_slice(&LOCAL.port().to_be_bytes());
        p[22..24].copy_from_slice(&443u16.to_be_bytes());
        p[32] = 0x50;
        p[40..].copy_from_slice(b"abc");
        assert!(flow.matches(9, &p, b"abc"));
        assert!(!flow.matches(7, &p, b"abc"));
        for i in [0, 3, 7, 9, 13, 16, 20, 23, 32, 33, 40] {
            let mut altered = p;
            altered[i] ^= if i == 32 { 16 } else { 1 };
            assert!(!flow.matches(9, &altered, b"abc"));
        }
        for len in 0..p.len() {
            assert!(!flow.matches(9, &p[..len], b"abc"));
        }
        assert!(Flow::new(0, SRC, LOCAL, PEER).is_err());
        assert!(Flow::new(9, SRC, LOCAL, LOCAL).is_err());
        assert!(Flow::new(9, Ipv4Addr::LOCALHOST, LOCAL, PEER).is_err());
    }
    #[test]
    fn only_a_complete_unambiguous_fixture_record() {
        use tokio_rustls::rustls::{crypto::ring, ClientConfig, ClientConnection, RootCertStore};
        let config = std::sync::Arc::new(
            ClientConfig::builder_with_provider(ring::default_provider().into())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(RootCertStore::empty())
                .with_no_client_auth(),
        );
        for name in [crate::media_check::HOST, "other.example"] {
            let mut hello = Vec::new();
            ClientConnection::new(config.clone(), name.try_into().unwrap())
                .unwrap()
                .write_tls(&mut hello)
                .unwrap();
            for len in 0..hello.len() {
                assert!(first_write(&hello[..len]).is_err());
            }
            if name == crate::media_check::HOST {
                let (a, b) = hello.split_at(first_write(&hello).unwrap());
                assert!(!a.is_empty() && !b.is_empty());
                assert_eq!([a, b].concat(), hello);
            } else {
                assert!(first_write(&hello).is_err());
            }
        }
    }
}
