//! Passive, bounded observation of one verified pair of UDP bindings.
//! Start a fresh report on every generation. Only counters are printable.
use crate::voice_protocol::{classify_handshake, Handshake};
use smoltcp::wire::{IpProtocol, Ipv4Packet, UdpPacket};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::{fmt, io};

#[derive(Default)]
pub(in crate::media_engine) struct Report {
    scope: Option<(Ipv4Addr, [u16; 2], SocketAddrV4)>,
    slots: [Slot; 2],
}

#[derive(PartialEq, Eq)]
enum Request {
    Discovery([u8; 4]),
    Binding([u8; 12]),
}

#[derive(Default)]
struct Slot {
    pending: Option<Request>,
    discovery: u64,
    discovery_matched: u64,
    nonempty_port: u64,
    zero_id: u64,
    header_only: u64,
    other_74: u64,
    binding: u64,
    success_matched: u64,
    error_matched: u64,
    mismatched: u64,
    unknown_out: u64,
    unknown_in: u64,
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Unexpected UDP observation")
}

impl Report {
    pub(in crate::media_engine) fn observe(
        &mut self,
        source: Ipv4Addr,
        ports: [u16; 2],
        outbound: bool,
        packet: &[u8],
    ) -> io::Result<()> {
        let ip = Ipv4Packet::new_checked(packet).map_err(|_| invalid())?;
        if ip.version() != 4
            || usize::from(ip.total_len()) != packet.len()
            || ip.next_header() != IpProtocol::Udp
            || ip.more_frags()
            || ip.frag_offset() != 0
            || packet[6] & 0x80 != 0
        {
            return Err(invalid());
        }
        let udp = UdpPacket::new_checked(ip.payload()).map_err(|_| invalid())?;
        let data = udp.payload();
        if usize::from(udp.len()) != ip.payload().len()
            || !(20..=1024).contains(&data.len())
            || (data.len() != 74 && data[4..8] != [0x21, 0x12, 0xa4, 0x42])
        {
            return Err(invalid());
        }
        let src = SocketAddrV4::new(ip.src_addr(), udp.src_port());
        let dst = SocketAddrV4::new(ip.dst_addr(), udp.dst_port());
        let (local, peer) = if outbound { (src, dst) } else { (dst, src) };
        if source.is_unspecified()
            || source.is_loopback()
            || source.is_multicast()
            || source.is_broadcast()
            || *local.ip() != source
            || ports.iter().any(|&port| port <= 1023)
            || ports[0] == ports[1]
            || *peer.ip() == source
            || !crate::public_ip(*peer.ip())
            || peer.port() <= 1023
        {
            return Err(invalid());
        }
        let slot = ports
            .iter()
            .position(|&p| p == local.port())
            .ok_or_else(invalid)?;
        let scope = (source, ports, peer);
        if self.scope.is_some_and(|known| known != scope) {
            return Err(invalid());
        }
        self.scope = Some(scope);
        self.slots[slot].observe(outbound, data)
    }
}

impl Slot {
    fn observe(&mut self, outbound: bool, data: &[u8]) -> io::Result<()> {
        use Handshake::*;
        // Never credit an earlier attempt after a new outbound candidate,
        // including a change of protocol or an unrecognised datagram.
        if outbound {
            self.pending = None;
        }
        let kind = classify_handshake(data);
        let id = match kind {
            DiscoveryRequest | DiscoveryReply => {
                Request::Discovery(data[4..8].try_into().map_err(|_| invalid())?)
            }
            StunBindingRequest | StunBindingSuccess | StunBindingError => {
                Request::Binding(data[8..20].try_into().map_err(|_| invalid())?)
            }
            Unknown => {
                if outbound {
                    self.unknown_out += 1;
                    if crate::voice_protocol::discovery_request(data).is_some() {
                        self.header_only += 1;
                    } else if data.len() == 74 {
                        self.other_74 += 1;
                    }
                } else {
                    self.unknown_in += 1;
                }
                return Ok(());
            }
        };
        match (outbound, kind) {
            (true, DiscoveryRequest | StunBindingRequest) => {
                if kind == DiscoveryRequest {
                    self.discovery += 1;
                    self.nonempty_port += u64::from(data[72..] != [0, 0]);
                    // A zero SSRC identifies the request shape, but
                    // cannot link an inbound reply to this attempt.
                    if id == Request::Discovery([0; 4]) {
                        self.zero_id += 1;
                        return Ok(());
                    }
                } else {
                    self.binding += 1;
                }
                self.pending = Some(id);
            }
            (false, DiscoveryReply | StunBindingSuccess | StunBindingError)
                if self.pending.take_if(|pending| *pending == id).is_some() =>
            {
                match kind {
                    DiscoveryReply => self.discovery_matched += 1,
                    StunBindingSuccess => self.success_matched += 1,
                    _ => self.error_matched += 1,
                }
            }
            _ => self.mismatched += 1,
        }
        Ok(())
    }
}

impl fmt::Display for Report {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, s) in self.slots.iter().enumerate() {
            if index != 0 {
                out.write_str(" | ")?;
            }
            write!(
                out,
                "slot {} discovery requests {} matched {} STUN requests {} matched success {} error {} mismatched {} unknown out {} in {}",
                index + 1, s.discovery, s.discovery_matched, s.binding, s.success_matched,
                s.error_matched, s.mismatched, s.unknown_out, s.unknown_in,
            )?;
            if s.nonempty_port | s.zero_id | s.header_only | s.other_74 != 0 {
                write!(
                    out,
                    " port set {} zero id {} header only {} other74 {}",
                    s.nonempty_port, s.zero_id, s.header_only, s.other_74
                )?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCAL: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 23);
    const PORTS: [u16; 2] = [50321, 50322];

    fn frame(slot: usize, outbound: bool, data: &[u8]) -> Vec<u8> {
        let local = SocketAddrV4::new(LOCAL, PORTS[slot]);
        let peer = SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 40123);
        let (src, dst) = if outbound {
            (local, peer)
        } else {
            (peer, local)
        };
        let mut p = vec![0; 28];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(28 + data.len() as u16).to_be_bytes());
        p[6] = 0x40;
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&src.ip().octets());
        p[16..20].copy_from_slice(&dst.ip().octets());
        p[20..22].copy_from_slice(&src.port().to_be_bytes());
        p[22..24].copy_from_slice(&dst.port().to_be_bytes());
        p[24..26].copy_from_slice(&(8 + data.len() as u16).to_be_bytes());
        p.extend_from_slice(data);
        p
    }

    fn discovery(reply: bool, id: u8) -> [u8; 74] {
        let mut p = [0; 74];
        p[1] = if reply { 2 } else { 1 };
        p[3] = 70;
        p[7] = id;
        if reply {
            p[8..17].copy_from_slice(b"192.0.2.3");
            p[72..].copy_from_slice(&51234u16.to_be_bytes());
        }
        p
    }

    fn binding(kind: u16, id: u8) -> Vec<u8> {
        let mut p = vec![0; 20];
        p[..2].copy_from_slice(&kind.to_be_bytes());
        p[4..8].copy_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
        p[19] = id;
        match kind {
            0x101 => p.extend_from_slice(&[0, 0x20, 0, 8, 0, 1, 0, 0, 0, 0, 0, 0]),
            0x111 => p.extend_from_slice(&[0, 9, 0, 4, 0, 0, 4, 1]),
            _ => {}
        }
        p[3] = p.len() as u8 - 20;
        p
    }

    fn see(report: &mut Report, slot: usize, outbound: bool, data: &[u8]) {
        report
            .observe(LOCAL, PORTS, outbound, &frame(slot, outbound, data))
            .unwrap();
    }

    #[test]
    fn discovery_shapes_are_counted_without_promoting_unknowns_or_zero_ids() {
        let mut r = Report::default();
        let mut p = discovery(false, 7);
        p[72..].copy_from_slice(&59000u16.to_be_bytes());
        see(&mut r, 0, true, &p);
        see(&mut r, 0, false, &discovery(true, 7));
        see(&mut r, 0, true, &p);
        see(&mut r, 0, true, &discovery(false, 0));
        see(&mut r, 0, false, &discovery(true, 7));
        see(&mut r, 0, false, &discovery(true, 0));
        p[8] = 42;
        see(&mut r, 1, true, &p);
        p[0] = 99;
        see(&mut r, 1, true, &p);
        assert_eq!(r.slots[0].discovery, 3);
        assert_eq!(r.slots[0].discovery_matched, 1);
        assert!(r.slots[0].pending.is_none() && r.slots[1].pending.is_none());
        assert_eq!(r.slots[1].discovery, 0);
        let text = r.to_string();
        assert!(text.contains("port set 2 zero id 1 header only 0 other74 0"));
        assert!(text.contains("port set 0 zero id 0 header only 1 other74 1"));
        assert!(!text.contains("59000"));
    }

    #[test]
    fn slots_do_not_share_requests_or_reuse_stale_and_duplicate_replies() {
        let mut r = Report::default();
        see(&mut r, 0, true, &discovery(false, 1));
        see(&mut r, 1, true, &discovery(false, 2));
        see(&mut r, 0, false, &discovery(true, 2));
        see(&mut r, 0, true, &discovery(false, 3));
        see(&mut r, 0, false, &discovery(true, 1));
        see(&mut r, 0, false, &discovery(true, 3));
        see(&mut r, 0, false, &discovery(true, 3));
        see(&mut r, 1, false, &discovery(true, 2));
        assert_eq!(r.to_string(), concat!(
            "slot 1 discovery requests 2 matched 1 STUN requests 0 matched success 0 error 0 mismatched 3 unknown out 0 in 0 | ",
            "slot 2 discovery requests 1 matched 1 STUN requests 0 matched success 0 error 0 mismatched 0 unknown out 0 in 0"
        ));
    }

    #[test]
    fn binding_matches_all_twelve_bytes_and_keeps_errors_separate() {
        let mut r = Report::default();
        see(&mut r, 0, true, &discovery(false, 1));
        see(&mut r, 0, true, &binding(1, 1));
        see(&mut r, 0, false, &discovery(true, 1));
        see(&mut r, 0, true, &binding(1, 2));
        see(&mut r, 0, false, &binding(0x101, 1));
        see(&mut r, 0, false, &binding(0x111, 2));
        see(&mut r, 0, false, &binding(0x101, 2));
        see(&mut r, 1, true, &binding(1, 3));
        see(&mut r, 1, false, &binding(0x101, 3));
        assert_eq!(r.slots[0].mismatched, 3);
        assert_eq!(r.slots[0].error_matched, 1);
        assert_eq!(r.slots[0].success_matched, 0);
        assert_eq!(r.slots[1].success_matched, 1);
    }

    #[test]
    fn malformed_candidates_and_reversed_directions_cannot_qualify() {
        let mut r = Report::default();
        see(&mut r, 0, true, &binding(1, 4));
        see(&mut r, 0, true, &[0; 74]);
        see(&mut r, 0, false, &binding(0x101, 4));
        see(&mut r, 0, false, &binding(0x11, 4));
        see(&mut r, 0, false, &discovery(false, 1));
        see(&mut r, 0, true, &discovery(true, 1));
        let s = &r.slots[0];
        assert_eq!((s.unknown_out, s.unknown_in, s.mismatched), (1, 1, 3));
        assert_eq!((s.discovery_matched, s.success_matched), (0, 0));
    }

    #[test]
    fn both_slots_require_the_same_public_endpoint_and_bound_pair() {
        let mut r = Report::default();
        see(&mut r, 0, true, &discovery(false, 1));
        let before = r.to_string();
        for slot in 0..2 {
            let reply = frame(slot, false, &discovery(true, 1));
            for idx in [15, 21] {
                let mut other = reply.clone();
                other[idx] ^= 3;
                assert!(r.observe(LOCAL, PORTS, false, &other).is_err());
            }
            assert!(r
                .observe(LOCAL, [PORTS[1], PORTS[0]], false, &reply)
                .is_err());
        }
        assert_eq!(r.to_string(), before);
    }

    #[test]
    fn invalid_envelopes_and_unrelated_traffic_never_pin_a_peer() {
        let mut r = Report::default();
        let original = frame(0, true, &discovery(false, 7));
        for n in 0..original.len() {
            assert!(r.observe(LOCAL, PORTS, true, &original[..n]).is_err());
        }
        for (byte, value) in [
            (0, 0x65),
            (0, 0x44),
            (3, 101),
            (6, 0x20),
            (6, 0x80),
            (7, 1),
            (9, 6),
            (15, 22),
            (16, 10),
            (21, 0),
            (22, 3),
            (25, 81),
            (25, 83),
        ] {
            let mut bad = original.clone();
            bad[byte] = value;
            assert!(r.observe(LOCAL, PORTS, true, &bad).is_err(), "byte {byte}");
        }
        for len in [8, 19, 1025] {
            let mut data = binding(1, 1);
            data.resize(len, 0);
            assert!(r
                .observe(LOCAL, PORTS, true, &frame(0, true, &data))
                .is_err());
        }
        assert!(r
            .observe(LOCAL, PORTS, true, &frame(0, true, &[0; 100]))
            .is_err());
        assert!(r.observe(LOCAL, PORTS, false, &original).is_err());
        assert!(r.observe(LOCAL, [PORTS[0]; 2], true, &original).is_err());
        assert!(r.scope.is_none());
    }
}
