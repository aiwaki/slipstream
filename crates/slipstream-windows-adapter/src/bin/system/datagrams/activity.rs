//! Recent relay activity, independent of the short-lived discovery proof.
//! Only the two latest verified sockets can have a Leg. Never use these
//! timestamps as a routing decision or as proof of ownership or audio.
use super::{Datagrams, UDP_IDLE};
use crate::voice_protocol::{classify_handshake, discovery_request, Handshake};
use std::time::{Duration, Instant};

const RECENT: Duration = Duration::from_secs(10);

#[derive(Default)]
pub(super) struct Leg {
    sent: Option<Instant>,
    queued: Option<Instant>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Activity {
    Idle,
    Quiet,
    Sent,
    Queued,
    Duplex,
    Split,
}

// Exclude short keepalives and setup, including duplicates arriving
// after the outstanding discovery has already been consumed. This
// deliberately does not attempt to distinguish audio from other data.
fn eligible(data: &[u8]) -> bool {
    data.len() > 8
        && !(data.len() == 74 && matches!(data[..4], [0, 1 | 2, 0, 70]))
        && classify_handshake(data) == Handshake::Unknown
}

pub(super) fn sent(slot: &mut Option<Leg>, data: &[u8], now: Instant) {
    let Some(leg) = slot else { return };
    if discovery_request(data).is_some() {
        // Even a retry might belong to another call using this mapping.
        // Only a freshly approved pair may rearm the observation.
        *slot = None;
    } else if eligible(data) {
        leg.sent = Some(now);
    }
}

impl Leg {
    pub(super) fn queued(&mut self, data: &[u8], now: Instant) {
        if eligible(data) {
            self.queued = Some(now);
        }
    }

    fn sample(&self, now: Instant) -> Activity {
        let fresh = |stamp: Option<Instant>| {
            stamp
                .and_then(|t| now.checked_duration_since(t))
                .is_some_and(|age| age < RECENT)
        };
        match (fresh(self.sent), fresh(self.queued)) {
            (true, true) => Activity::Duplex,
            (true, false) => Activity::Sent,
            (false, true) => Activity::Queued,
            (false, false) => Activity::Quiet,
        }
    }
}

impl Datagrams {
    pub(crate) fn voice_activity(&self, now: Instant) -> Activity {
        use Activity::*;
        // Sample only on the controller tick. A flow owns its timestamps
        // and loses them with its socket, even if a tuple is later reused.
        let mut result = Idle;
        for flow in self.flows.values() {
            let Some(leg) = &flow.activity else { continue };
            if now.saturating_duration_since(flow.last) >= UDP_IDLE {
                continue;
            }
            let sample = leg.sample(now);
            result = match (result, sample) {
                (_, Duplex) => return Duplex,
                (Sent, Queued) | (Queued, Sent) => Split,
                (Idle | Quiet, other) => other,
                _ => result,
            };
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn voice_activity_excludes_setup_and_cannot_rearm_on_a_retry() {
        let start = Instant::now();
        let mut slot = Some(Leg::default());
        let mut binding = [0; 20];
        binding[..8].copy_from_slice(&[0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42]);
        binding[8..].fill(3);
        assert_eq!(classify_handshake(&binding), Handshake::StunBindingRequest);
        let mut duplicate = [0; 74];
        duplicate[..4].copy_from_slice(&[0, 2, 0, 70]);
        for bytes in [&[][..], &[1; 8], &binding, &duplicate] {
            sent(&mut slot, bytes, start);
            slot.as_mut().unwrap().queued(bytes, start);
        }
        assert_eq!(slot.as_ref().unwrap().sample(start), Activity::Quiet);
        sent(&mut slot, &[2; 128], start);
        slot.as_mut().unwrap().queued(&[3; 128], start);
        assert_eq!(slot.as_ref().unwrap().sample(start), Activity::Duplex);
        let mut retry = [0; 74];
        retry[..8].copy_from_slice(&[0, 1, 0, 70, 1, 2, 3, 4]);
        sent(&mut slot, &retry, start);
        sent(&mut slot, &[4; 128], start);
        assert!(slot.is_none());
    }
}
