//! Discord IP discovery and passive UDP handshake classification.
//! https://docs.discord.com/developers/topics/voice-connections#ip-discovery
//! A match identifies a wire format, never the application or a working call.
use std::net::IpAddr;
use std::time::{Duration, Instant};

const DISCOVERY_WINDOW: Duration = Duration::from_secs(30);

// The request's port field can be nonzero. It is an opaque part of
// the retry identity only, never a forwarding destination.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct DiscoveryKey {
    ssrc: [u8; 4],
    port_field: [u8; 2],
}

impl DiscoveryKey {
    pub(super) fn same_ssrc(self, other: Self) -> bool {
        self.ssrc == other.ssrc
    }
}

pub(super) fn discovery_request(data: &[u8]) -> Option<DiscoveryKey> {
    if data.len() != 74 || data[..4] != [0, 1, 0, 70] {
        return None;
    }
    Some(DiscoveryKey {
        ssrc: data[4..8].try_into().ok()?,
        port_field: data[72..].try_into().ok()?,
    })
}

// The address field occupies exactly 64 bytes. This is the request
// shape recognized by zapret2 v1.0.9 IsDiscordIpDiscoveryRequest.
fn empty_address_request(data: &[u8]) -> Option<DiscoveryKey> {
    discovery_request(data).filter(|_| data[8..72].iter().all(|&b| b == 0))
}

pub(super) fn initial_request(data: &[u8]) -> Option<DiscoveryKey> {
    empty_address_request(data).filter(|key| key.ssrc != [0; 4])
}

fn discovery_reply(data: &[u8]) -> Option<[u8; 4]> {
    if data.len() != 74 || data[..4] != [0, 2, 0, 70] || data[72..] == [0, 0] {
        return None;
    }
    let address = &data[8..72];
    let end = address.iter().position(|&b| b == 0)?;
    std::str::from_utf8(&address[..end])
        .ok()?
        .parse::<IpAddr>()
        .ok()?;
    let id: [u8; 4] = data[4..8].try_into().ok()?;
    (id != [0; 4]).then_some(id)
}

#[cfg(any(test, all(feature = "media-engine", target_arch = "x86_64")))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Handshake {
    DiscoveryRequest,
    DiscoveryReply,
    StunBindingRequest,
    StunBindingSuccess,
    StunBindingError,
    Unknown,
}

/// One complete datagram. No transaction matching or authentication.
/// Binding framing and required response attributes follow RFC 8489 §§5, 6, 14.
#[cfg(any(test, all(feature = "media-engine", target_arch = "x86_64")))]
pub(super) fn classify_handshake(data: &[u8]) -> Handshake {
    use Handshake::*;
    if empty_address_request(data).is_some() {
        return DiscoveryRequest;
    }
    if discovery_reply(data).is_some() {
        return DiscoveryReply;
    }
    let Some((header, mut attrs)) = data.split_at_checked(20) else {
        return Unknown;
    };
    if header[4..8] != [0x21, 0x12, 0xa4, 0x42]
        || usize::from(u16::from_be_bytes([header[2], header[3]])) != attrs.len()
        || attrs.len() % 4 != 0
    {
        return Unknown;
    }
    let kind = match u16::from_be_bytes([header[0], header[1]]) {
        0x0001 => StunBindingRequest,
        0x0101 => StunBindingSuccess,
        0x0111 => StunBindingError,
        _ => return Unknown,
    };
    let mut complete = kind == StunBindingRequest;
    while let [type_hi, type_lo, len_hi, len_lo, rest @ ..] = attrs {
        let attr = u16::from_be_bytes([*type_hi, *type_lo]);
        let len = usize::from(u16::from_be_bytes([*len_hi, *len_lo]));
        let Some((padded, next)) = rest.split_at_checked(len.next_multiple_of(4)) else {
            return Unknown;
        };
        attrs = next;
        // Check the shape without decoding any mapped address or port.
        let value = &padded[..len];
        complete = match attr {
            0x0020 => {
                // XOR-MAPPED-ADDRESS
                kind == StunBindingSuccess
                    && matches!((value.get(1), len), (Some(1), 8) | (Some(2), 20))
            }
            0x0009 => {
                // ERROR-CODE
                let [_, _, class, 0..=99, reason @ ..] = value else {
                    return Unknown;
                };
                kind == StunBindingError
                    && (3..=6).contains(&(class & 7))
                    && std::str::from_utf8(reason).is_ok_and(|s| s.chars().count() < 128)
            }
            _ => continue,
        };
        if !complete {
            return Unknown;
        }
    }
    if complete {
        kind
    } else {
        Unknown
    }
}

/// One connected socket and peer. Start fresh on replacement, even if a
/// port is reused. Retain the last request key and time, never an address.
#[derive(Default)]
pub(super) struct Exchange {
    pending: Option<(DiscoveryKey, Instant)>,
}

impl Exchange {
    pub(super) fn pending(&self) -> Option<(DiscoveryKey, Instant)> {
        self.pending
    }

    pub(super) fn sent(&mut self, key: DiscoveryKey, now: Instant) {
        self.pending = Some((key, now));
    }

    /// Check on idle ticks as well as on incoming packets.
    pub(super) fn expire(&mut self, now: Instant) -> bool {
        self.pending
            .take_if(|(_, sent)| now.saturating_duration_since(*sent) >= DISCOVERY_WINDOW)
            .is_some()
    }

    pub(super) fn matches(&self, data: &[u8], now: Instant) -> bool {
        self.pending.is_some_and(|(key, sent)| {
            now >= sent
                && now.duration_since(sent) < DISCOVERY_WINDOW
                && discovery_reply(data) == Some(key.ssrc)
        })
    }

    pub(super) fn reply(&mut self, data: &[u8], now: Instant) -> bool {
        if self.expire(now) || !self.matches(data, now) {
            return false;
        }
        self.pending = None;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(id: u8) -> [u8; 74] {
        let mut data = [0; 74];
        data[..8].copy_from_slice(&[0, 1, 0, 70, 0, 0, 0, id]);
        data
    }

    fn reply(id: u8) -> [u8; 74] {
        let mut data = request(id);
        data[1] = 2;
        data[8..19].copy_from_slice(b"2001:db8::1");
        data[72..].copy_from_slice(&50002u16.to_be_bytes());
        data
    }

    fn binding(kind: u16, attrs: &[u8]) -> Vec<u8> {
        let mut data = vec![0; 20];
        data[..2].copy_from_slice(&kind.to_be_bytes());
        data[2..4].copy_from_slice(&(attrs.len() as u16).to_be_bytes());
        data[4..8].copy_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
        data.extend_from_slice(attrs);
        data
    }

    #[test]
    fn passive_discovery_needs_more_than_a_matching_header() {
        use Handshake::*;
        assert_eq!(classify_handshake(&request(1)), DiscoveryRequest);
        assert_eq!(classify_handshake(&reply(1)), DiscoveryReply);
        let mut mixed = request(1);
        mixed[8] = 1;
        let mut missing_port = reply(1);
        missing_port[72..].fill(0);
        let mut bad_address = reply(1);
        bad_address[8] = b'x';
        assert_eq!(classify_handshake(&request(0)), DiscoveryRequest);
        assert!(initial_request(&request(0)).is_none());
        let mut with_port = request(1);
        with_port[72..].copy_from_slice(&51234u16.to_be_bytes());
        assert_eq!(classify_handshake(&with_port), DiscoveryRequest);
        assert!(initial_request(&with_port).is_some());
        for len in 0..74 {
            assert_eq!(classify_handshake(&with_port[..len]), Unknown);
        }
        let mut tail = request(1);
        tail[71] = 1;
        for data in [reply(0), mixed, tail, missing_port, bad_address] {
            assert_eq!(classify_handshake(&data), Unknown);
        }
    }

    #[test]
    fn binding_needs_a_complete_datagram_and_well_formed_padded_attributes() {
        use Handshake::*;
        let mut data = binding(1, &[0x80, 0x22, 0, 1, b'A', 32, 32, 32, 0, 0x25, 0, 0]);
        assert_eq!(classify_handshake(&binding(1, &[])), StunBindingRequest);
        assert_eq!(classify_handshake(&data), StunBindingRequest);
        for n in 0..data.len() {
            assert_eq!(classify_handshake(&data[..n]), Unknown);
        }
        data.push(0);
        assert_eq!(classify_handshake(&data), Unknown);
        data.pop();
        data[7] ^= 1;
        assert_eq!(classify_handshake(&data), Unknown);
        for kind in [0x0011, 0x0003, 0x8001, 0xc001] {
            assert_eq!(classify_handshake(&binding(kind, &[])), Unknown);
        }
        assert_eq!(classify_handshake(&binding(1, &[0; 3])), Unknown);
        assert_eq!(classify_handshake(&binding(1, &[0, 6, 255, 255])), Unknown);
    }

    #[test]
    fn binding_responses_need_the_right_address_or_error_shape() {
        use Handshake::*;
        let mut mapped = vec![0, 0x20, 0, 8, 0, 1, 0, 0, 0, 0, 0, 0];
        let mut error = [0, 9, 0, 4, 0, 0, 4, 1];
        assert_eq!(
            classify_handshake(&binding(0x101, &mapped)),
            StunBindingSuccess
        );
        assert_eq!(
            classify_handshake(&binding(0x111, &error)),
            StunBindingError
        );
        for kind in [0x101, 0x111] {
            assert_eq!(classify_handshake(&binding(kind, &[])), Unknown);
        }
        assert_eq!(classify_handshake(&binding(0x101, &error)), Unknown);
        assert_eq!(classify_handshake(&binding(0x111, &mapped)), Unknown);
        error[7] = 100;
        assert_eq!(classify_handshake(&binding(0x111, &error)), Unknown);
        mapped[5] = 2;
        assert_eq!(classify_handshake(&binding(0x101, &mapped)), Unknown);
        mapped[3] = 20;
        mapped.resize(24, 0);
        assert_eq!(
            classify_handshake(&binding(0x101, &mapped)),
            StunBindingSuccess
        );
        mapped.extend_from_slice(&[0, 6, 0, 4]);
        assert_eq!(classify_handshake(&binding(0x101, &mapped)), Unknown);
    }

    #[test]
    fn initial_requests_need_a_full_frame_nonzero_id_and_empty_address() {
        let mut data = request(1);
        assert_eq!(initial_request(&data).unwrap().ssrc, [0, 0, 0, 1]);
        for len in 0..data.len() {
            assert!(initial_request(&data[..len]).is_none());
        }
        assert!(initial_request(&[data.as_slice(), &[0]].concat()).is_none());
        assert!(initial_request(&reply(1)).is_none());
        assert!(initial_request(&request(0)).is_none());
        for i in [72, 73] {
            let original = initial_request(&data).unwrap();
            data[i] = 1;
            assert!(initial_request(&data).unwrap() != original);
            data[i] = 0;
        }
        for i in [8, 71] {
            data[i] = 1;
            assert!(initial_request(&data).is_none());
            assert!(discovery_request(&data).is_some());
            data[i] = 0;
        }
        data[3] = 69;
        assert!(discovery_request(&data).is_none());
    }

    #[test]
    fn zero_ssrc_cannot_confirm_a_discovery_even_if_the_reply_has_the_same_id() {
        let start = Instant::now();
        let mut exchange = Exchange::default();
        exchange.sent(discovery_request(&request(0)).unwrap(), start);
        assert!(!exchange.reply(&reply(0), start));
        exchange.sent(initial_request(&request(1)).unwrap(), start);
        assert!(exchange.reply(&reply(1), start));
    }

    #[test]
    fn only_a_matching_response_for_the_latest_send_counts_once() {
        let mut exchange = Exchange::default();
        let start = Instant::now();
        let next = start + Duration::from_secs(1);
        exchange.sent(initial_request(&request(1)).unwrap(), start);
        exchange.sent(initial_request(&request(2)).unwrap(), next);
        let mut malformed = reply(2);
        malformed[8] = 0xff;
        assert!(!exchange.reply(&malformed, next));
        assert!(!exchange.reply(&reply(1), next));
        assert!(!exchange.reply(&reply(2), start));
        assert!(exchange.reply(&reply(2), next));
        assert!(!exchange.reply(&reply(2), next));
        assert!(exchange.pending().is_none());
    }

    #[test]
    fn silent_and_delayed_discoveries_on_separate_sockets_expire_independently() {
        let start = Instant::now();
        let expiry = start + DISCOVERY_WINDOW;
        let mut first = Exchange::default();
        let mut second = Exchange::default();
        let id = initial_request(&request(1)).unwrap();
        first.sent(id, start);
        second.sent(id, start + Duration::from_millis(1));
        assert!(!first.reply(&reply(1), expiry));
        assert!(first.pending().is_none());
        assert!(second.reply(&reply(1), expiry));
        first.sent(id, expiry);
        assert!(first.expire(expiry + DISCOVERY_WINDOW));
        assert!(!first.expire(expiry + DISCOVERY_WINDOW));
        assert!(!first.reply(&reply(1), expiry + DISCOVERY_WINDOW));
    }
}
