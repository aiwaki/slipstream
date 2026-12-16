//! Discord IP discovery shared by the UDP relay and passive observations.
//! https://docs.discord.com/developers/topics/voice-connections#ip-discovery
//! A match identifies a wire format, never the application or a working call.
use std::net::IpAddr;
use std::time::{Duration, Instant};

const DISCOVERY_WINDOW: Duration = Duration::from_secs(30);

// The relay counts all requests with a valid header. Initial discovery has
// stricter requirements before it can qualify for a change of source port.
pub(super) fn discovery_request(data: &[u8]) -> Option<[u8; 4]> {
    if data.len() != 74 || data[..4] != [0, 1, 0, 70] {
        return None;
    }
    data[4..8].try_into().ok()
}

pub(super) fn initial_request(data: &[u8]) -> Option<[u8; 4]> {
    discovery_request(data).filter(|id| *id != [0; 4] && data[8..].iter().all(|&b| b == 0))
}

fn discovery_reply(data: &[u8], ssrc: [u8; 4]) -> bool {
    if data.len() != 74 || data[..4] != [0, 2, 0, 70] || data[4..8] != ssrc || data[72..] == [0, 0]
    {
        return false;
    }
    let address = &data[8..72];
    let Some(end) = address.iter().position(|&b| b == 0) else {
        return false;
    };
    std::str::from_utf8(&address[..end]).is_ok_and(|s| s.parse::<IpAddr>().is_ok())
}

/// One connected socket and peer. Start fresh on replacement, even if a
/// port is reused. Keep only the last sent SSRC and time, never an address.
#[derive(Default)]
pub(super) struct Exchange {
    pending: Option<([u8; 4], Instant)>,
}

impl Exchange {
    pub(super) fn pending(&self) -> Option<([u8; 4], Instant)> {
        self.pending
    }

    pub(super) fn sent(&mut self, ssrc: [u8; 4], now: Instant) {
        self.pending = Some((ssrc, now));
    }

    /// Check on idle ticks as well as on incoming packets.
    pub(super) fn expire(&mut self, now: Instant) -> bool {
        self.pending
            .take_if(|(_, sent)| now.saturating_duration_since(*sent) >= DISCOVERY_WINDOW)
            .is_some()
    }

    pub(super) fn reply(&mut self, data: &[u8], now: Instant) -> bool {
        if self.expire(now) {
            return false;
        }
        self.pending
            .take_if(|(ssrc, sent)| now >= *sent && discovery_reply(data, *ssrc))
            .is_some()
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

    #[test]
    fn initial_requests_need_a_full_frame_nonzero_id_and_empty_address_and_port() {
        let mut data = request(1);
        assert_eq!(initial_request(&data), Some([0, 0, 0, 1]));
        for len in 0..data.len() {
            assert!(initial_request(&data[..len]).is_none());
        }
        assert!(initial_request(&[data.as_slice(), &[0]].concat()).is_none());
        assert!(initial_request(&reply(1)).is_none());
        assert!(initial_request(&request(0)).is_none());
        for i in [8, 71, 72, 73] {
            data[i] = 1;
            assert!(initial_request(&data).is_none());
            assert!(discovery_request(&data).is_some());
            data[i] = 0;
        }
        data[3] = 69;
        assert!(discovery_request(&data).is_none());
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
