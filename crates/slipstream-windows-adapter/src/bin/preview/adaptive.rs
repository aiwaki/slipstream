//! In-memory, exact-host learning for the browser preview. A change only
//! applies to the next CONNECT. No captured request can be dialled twice.
use slipstream_core::{
    routing_policy::{RouteClass, RoutePolicyResult, ServiceGroup, StrategySet},
    routing_recovery::{
        reduce_connection_outcome, ConnectionOutcome, RecoveryActionKind, RecoveryContext,
    },
};
use std::collections::HashMap;
use std::net::SocketAddr;
use tokio::time::{Duration, Instant};

const CAPACITY: usize = 256;
const MEMORY: Duration = Duration::from_secs(300);
const DIRECT_RECHECK: Duration = Duration::from_secs(60);
const MAX_PEERS: usize = 16;
const MEDIA_BURST: Duration = Duration::from_secs(2);

pub(super) const DISCORD_ORIGIN: &str = "discord.com";

pub(super) fn discord_origin(policy: &RoutePolicyResult) -> bool {
    policy.host == DISCORD_ORIGIN
        && policy.service_group == ServiceGroup::Discord
        && policy.route_class == RouteClass::LocalBypass
        && policy.strategy_set == StrategySet::FakeOnly
}

pub(super) fn discord_asset(policy: &RoutePolicyResult) -> bool {
    policy.route_class == RouteClass::LocalBypass
        && policy.service_group == ServiceGroup::Discord
        && matches!(
            policy.host.as_str(),
            "cdn.discordapp.com" | "media.discordapp.net"
        )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Mode {
    Plain,
    Split64,
    Split16,
    Split5,
}

impl Mode {
    pub(super) fn cap(self) -> Option<usize> {
        match self {
            Self::Plain => None,
            Self::Split64 => Some(64),
            Self::Split16 => Some(16),
            Self::Split5 => Some(5),
        }
    }

    fn next(self, protected_control: bool) -> Self {
        match self {
            Self::Plain => Self::Split64,
            Self::Split64 => Self::Split16,
            Self::Split16 => Self::Split5,
            Self::Split5 if protected_control => Self::Split64,
            Self::Split5 => Self::Plain,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct Attempt {
    pub mode: Mode,
    generation: u64,
    #[cfg(feature = "media-engine")]
    pub paired_gateway_retry: bool,
}

#[cfg(feature = "media-engine")]
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct GatewayChoice {
    pub peer: SocketAddr,
    original: SocketAddr,
    attempt: Attempt,
    hint: Option<u64>,
}

#[cfg(feature = "media-engine")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum GatewaySkip {
    OutOfScope,
    NoStall,
    DifferentPeer,
    NoAlternative,
}

#[cfg(feature = "media-engine")]
enum GatewayRetry {
    // Both unissued states keep the original reservation time.
    Pending(Instant),
    Protected(Instant),
    // Only delivery after first use can protect another connection.
    Issued(Instant),
}

struct Entry {
    attempt: Attempt,
    desktop_direct: bool,
    // One eligible ticket for late progress after a failed transfer or open.
    parallel_progress: Option<Attempt>,
    // Only the paired Gateway may amend a same-mode retry before first use.
    #[cfg(feature = "media-engine")]
    gateway_retry: Option<GatewayRetry>,
    // A long-lived paired connection can outlive its original peer hints.
    #[cfg(feature = "media-engine")]
    paired_mode_until: Option<Instant>,
    expires: Instant,
    direct_retry: Option<Instant>,
    short_close: bool,
    peers: Peers,
    media: MediaModes,
}

impl Entry {
    fn active(&mut self, now: Instant) -> bool {
        if now < self.expires {
            return true;
        }
        #[cfg(feature = "media-engine")]
        if let Some(until) = self.paired_mode_until.take().filter(|&t| now < t) {
            // Only the framing survives the ordinary five-minute cutoff.
            self.expires = until;
            self.peers = Peers::default();
            self.parallel_progress = None;
            self.gateway_retry = None;
            self.short_close = false;
            return true;
        }
        false
    }

    #[cfg(feature = "media-engine")]
    fn paired_delivery(&mut self, attempt: Attempt, delivered: Instant, now: Instant) {
        if delivered > now || !self.active(now) {
            return;
        }
        // A previous ticket can protect a reservation, never extend it.
        if self.accept_delivery(attempt, delivered) && self.attempt == attempt {
            let until = delivered + MEMORY;
            if until > self.paired_mode_until.unwrap_or(self.expires) {
                self.paired_mode_until = Some(until);
            }
        }
    }

    #[cfg(feature = "media-engine")]
    fn accept_delivery(&mut self, attempt: Attempt, delivered: Instant) -> bool {
        if self.parallel_progress == Some(attempt) {
            if let Some(retry) = &mut self.gateway_retry {
                let cutoff = match *retry {
                    GatewayRetry::Pending(t)
                    | GatewayRetry::Protected(t)
                    | GatewayRetry::Issued(t) => t,
                };
                if delivered <= cutoff {
                    return false;
                }
                if matches!(retry, GatewayRetry::Pending(_)) {
                    *retry = GatewayRetry::Protected(cutoff);
                }
            }
        }
        true
    }

    fn can_resume(&self, attempt: Attempt, peer: SocketAddr) -> bool {
        self.parallel_progress == Some(attempt)
            && self.peers.good.is_none()
            && !self.peers.failed.contains(&peer)
    }
}

// Only the two local Discord asset hosts can populate these lists. At most
// one observation per split mode, ordered by arrival under the learning lock.
#[derive(Default)]
struct MediaModes {
    recent: Vec<MediaProgress>,
    exhausted: Vec<Mode>,
    // A provisional address hint can clear the last failed peer without
    // restoring the one retry allowed after a truncated transfer.
    retry_used: bool,
}

struct MediaProgress {
    mode: Mode,
    hint: u64,
    expires: Instant,
}

impl MediaModes {
    fn progressing(&mut self, mode: Mode, hint: u64, now: Instant) {
        self.recent.retain(|p| p.mode != mode);
        self.recent.push(MediaProgress {
            mode,
            hint,
            expires: now + MEMORY,
        });
    }

    fn next(&mut self, failed: Mode, now: Instant) -> Mode {
        self.retry_used = false;
        // Keep the normal sweep even when one mode used to carry large
        // transfers. Only reconsider a failed mode after trying all three.
        self.exhausted.push(failed);
        if self.exhausted.len() == 3 {
            self.exhausted.clear();
        }
        let first = failed.next(true);
        let second = first.next(true);
        self.recent.retain(|p| now < p.expires);
        let next = self
            .recent
            .iter()
            .rev()
            .map(|p| p.mode)
            .find(|mode| *mode != failed && !self.exhausted.contains(mode))
            .unwrap_or(if self.exhausted.contains(&first) {
                second
            } else {
                first
            });
        // A return to a mode needs fresh evidence to earn priority again.
        self.recent.retain(|p| p.mode != next);
        next
    }
}

#[derive(Default)]
struct Peers {
    good: Option<SocketAddr>,
    // Multiple downloads can share the same peer AND strategy ticket.
    hint_id: Option<u64>,
    failed: Vec<SocketAddr>,
    #[cfg(feature = "media-engine")]
    gateway_stalls: Vec<SocketAddr>,
    // A speculative selection must not reorder the evidence in failed.
    last_retry: Option<SocketAddr>,
    burst: Option<(SocketAddr, Instant, u64)>,
    // Least recently selected first. A speculative CONNECT is not a
    // failure, but the next one needn't bet on that same unproven address.
    recent: Vec<SocketAddr>,
}

impl Peers {
    // Use one sequence for a cold sample and later progress, even on the
    // same peer. An outgoing open may still report the earlier sample.
    fn prefer(&mut self, peer: SocketAddr, counter: Option<&mut u64>) {
        self.burst = None;
        self.good = Some(peer);
        self.hint_id = counter.map(|id| {
            *id = id.wrapping_add(1);
            *id
        });
    }

    fn owns_progress(&self, transfer: &Transport) -> bool {
        transfer.hint_id.is_some() && self.hint_id == transfer.hint_id && self.good == transfer.peer
    }

    // Neither promote an address absent from the current answer nor
    // filter out a legitimate answer when all choices have failed.
    fn rank(&self, endpoints: &mut [SocketAddr]) {
        endpoints.sort_by_key(|addr| {
            if self.good == Some(*addr) {
                return (0, 0);
            }
            if let Some(i) = self.failed.iter().position(|old| old == addr) {
                return (3, i);
            }
            self.recent
                .iter()
                .position(|old| old == addr)
                .map_or((1, 0), |i| (2, i))
        });
    }

    fn spread_media_retries(&mut self, endpoints: &mut [SocketAddr]) {
        // rank() puts every fresh or preferred address before failed ones.
        // Only rotate when every address in this answer has already failed.
        if self.good.is_some() || !self.failed.contains(&endpoints[0]) {
            self.last_retry = None;
            return;
        }
        if let Some(i) = endpoints
            .iter()
            .position(|peer| Some(*peer) == self.last_retry)
        {
            endpoints.rotate_left(i + 1);
        }
        self.last_retry = Some(endpoints[0]);
    }

    // Each distinct media IPv4 address can require a separate system
    // measurement after idle. Coalesce only the first selection, never
    // the sockets or the DNS answers. A burst is not a success hint.
    fn share_burst(&mut self, now: Instant, endpoints: &mut [SocketAddr], counter: &mut u64) {
        if self.good.is_some() || !endpoints[0].is_ipv4() || self.failed.contains(&endpoints[0]) {
            self.burst = None;
            return;
        }
        if let Some((peer, until, _)) = self.burst {
            if now < until && !self.failed.contains(&peer) {
                if let Some(i) = endpoints.iter().position(|p| *p == peer) {
                    endpoints[..=i].rotate_right(1);
                    return;
                }
            }
        }
        *counter = counter.wrapping_add(1);
        self.burst = Some((endpoints[0], now + MEDIA_BURST, *counter));
    }

    fn remember(list: &mut Vec<SocketAddr>, peer: SocketAddr) {
        list.retain(|p| *p != peer);
        if list.len() >= MAX_PEERS {
            list.remove(0);
        }
        list.push(peer);
    }

    fn demote(&mut self, peer: SocketAddr) {
        if self.burst.is_some_and(|(held, ..)| held == peer) {
            self.burst = None;
        }
        self.last_retry = None;
        if self.good == Some(peer) {
            self.good = None;
            self.hint_id = None;
        }
        #[cfg(feature = "media-engine")]
        self.gateway_stalls.retain(|p| *p != peer);
        Self::remember(&mut self.failed, peer);
    }
}

#[derive(Default)]
pub(super) struct Transport {
    pub received: u64,
    pub elapsed: Duration,
    pub peer: Option<SocketAddr>,
    pub hint_id: Option<u64>,
    #[cfg(feature = "media-engine")]
    pub last_reply: Option<Instant>,
}

#[derive(Default)]
pub(super) struct Learning {
    share_media_bursts: bool,
    next_burst: u64,
    entries: HashMap<String, Entry>,
    next_hint: u64,
    generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Outcome {
    Ignore,
    Progress,
    ShortClose,
    Failure,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Change {
    None,
    Advanced,
    PreferenceReleased,
}

impl Learning {
    pub(super) fn media_only() -> Self {
        Self {
            share_media_bursts: true,
            ..Self::default()
        }
    }

    // All operations are synchronous. A stale tunnel cannot demote a newer
    // strategy or recreate an entry after eviction.
    fn ticket(&mut self, mode: Mode) -> Attempt {
        self.generation = self.generation.wrapping_add(1);
        Attempt {
            mode,
            generation: self.generation,
            #[cfg(feature = "media-engine")]
            paired_gateway_retry: false,
        }
    }

    pub(super) fn initial_mode(policy: &RoutePolicyResult) -> Option<Mode> {
        match (policy.route_class, policy.strategy_set) {
            (RouteClass::LocalBypass, StrategySet::FakeOnly)
                if policy.service_group == ServiceGroup::Discord =>
            {
                Some(Mode::Split5)
            }
            (RouteClass::LocalBypass, StrategySet::FakeOnly) => Some(Mode::Split64),
            (RouteClass::DirectFirst, StrategySet::DirectFirst)
            | (RouteClass::Unknown, StrategySet::General) => Some(Mode::Plain),
            _ => None,
        }
    }

    pub(super) fn begin(&mut self, policy: &RoutePolicyResult, now: Instant) -> Option<Attempt> {
        self.begin_scoped(policy, now, false)
    }

    pub(super) fn begin_scoped(
        &mut self,
        policy: &RoutePolicyResult,
        now: Instant,
        desktop_direct: bool,
    ) -> Option<Attempt> {
        let first = Self::initial_mode(policy)?;
        if let Some(entry) = self.entries.get_mut(&policy.host) {
            if entry.active(now) && entry.direct_retry.is_none_or(|t| now < t) {
                #[cfg(feature = "media-engine")]
                if let Some(retry @ (GatewayRetry::Pending(_) | GatewayRetry::Protected(_))) =
                    &mut entry.gateway_retry
                {
                    // A parallel stream can both save the reserved retry
                    // and install a peer hint for that same delivery. Spend
                    // them together, exactly once, even on overlapping opens.
                    entry.peers.good = None;
                    entry.peers.hint_id = None;
                    *retry = GatewayRetry::Issued(now);
                }
                return Some(entry.attempt);
            }
        }
        self.entries
            .retain(|host, entry| *host != policy.host && entry.active(now));
        if self.entries.len() >= CAPACITY {
            // A desktop can visit hundreds of unrelated sites. Recycle
            // one of those slots first, including on a new protected open.
            // Browser entries never carry this flag, so their order is unchanged.
            let oldest = self
                .entries
                .iter()
                .filter(|(_, entry)| !desktop_direct || entry.desktop_direct)
                .min_by_key(|(_, entry)| (!entry.desktop_direct, entry.expires))?
                .0
                .clone();
            self.entries.remove(&oldest);
        }
        let attempt = self.ticket(first);
        self.entries.insert(
            policy.host.clone(),
            Entry {
                attempt,
                desktop_direct,
                expires: now + MEMORY,
                direct_retry: None,
                parallel_progress: None,
                #[cfg(feature = "media-engine")]
                gateway_retry: None,
                #[cfg(feature = "media-engine")]
                paired_mode_until: None,
                short_close: false,
                peers: Peers::default(),
                media: MediaModes::default(),
            },
        );
        Some(attempt)
    }

    pub(super) fn cold_attempt(
        &mut self,
        policy: &RoutePolicyResult,
        now: Instant,
    ) -> Option<Attempt> {
        let attempt = self.begin(policy, now)?;
        let peers = &self.entries[&policy.host].peers;
        (peers.good.is_none() && peers.failed.is_empty()).then_some(attempt)
    }

    pub(super) fn seed(
        &mut self,
        policy: &RoutePolicyResult,
        ticket: Attempt,
        now: Instant,
        peer: SocketAddr,
    ) {
        if let Some(entry) = self.entries.get_mut(&policy.host) {
            if entry.attempt == ticket && now < entry.expires && entry.peers.good.is_none() {
                entry.parallel_progress = None;
                entry.peers.prefer(peer, Some(&mut self.next_hint));
            }
        }
    }

    // Called after validating DNS, before starting the TCP race. Select and
    // remember atomically. Parallel requests often finish DNS together
    // well before the first TLS tunnel has delivered a usable response.
    pub(super) fn rank(
        &mut self,
        policy: &RoutePolicyResult,
        now: Instant,
        endpoints: &mut [SocketAddr],
    ) -> Option<u64> {
        if endpoints.is_empty() || self.begin(policy, now).is_none() {
            return None;
        }
        let entry = self.entries.get_mut(&policy.host).unwrap();
        if entry
            .peers
            .good
            .is_some_and(|peer| !endpoints.contains(&peer))
        {
            entry.peers.good = None;
            entry.peers.hint_id = None;
            entry.parallel_progress = None;
        }
        entry.peers.rank(endpoints);
        if discord_asset(policy) {
            entry.peers.spread_media_retries(endpoints);
            if self.share_media_bursts {
                entry
                    .peers
                    .share_burst(now, endpoints, &mut self.next_burst);
            }
        }
        if policy.service_group == ServiceGroup::Discord
            && policy.route_class == RouteClass::LocalBypass
        {
            Peers::remember(&mut entry.peers.recent, endpoints[0]);
        }
        entry.peers.hint_id.filter(|_| {
            (discord_asset(policy) || discord_origin(policy))
                && entry.peers.good == Some(endpoints[0])
        })
    }

    pub(super) fn burst_id(&self, policy: &RoutePolicyResult) -> Option<u64> {
        self.entries
            .get(&policy.host)?
            .peers
            .burst
            .map(|(_, _, id)| id)
    }

    // TCP refusal releases this speculative order without teaching a
    // transport failure or interfering with a newer selection.
    pub(super) fn release_burst(&mut self, policy: &RoutePolicyResult, id: u64) {
        if let Some(entry) = self.entries.get_mut(&policy.host) {
            if entry
                .peers
                .burst
                .is_some_and(|(_, _, current)| current == id)
            {
                entry.peers.burst = None;
            }
        }
    }

    // A weak failure can reserve another attempt in the same mode while a
    // concurrent transfer is still reading. A confirmed early failure on
    // that same peer may replace the reservation, never a live attempt.
    #[cfg(feature = "media-engine")]
    pub(super) fn paired_gateway_failure_ticket(
        &self,
        failed: Attempt,
        peer: Option<SocketAddr>,
    ) -> Attempt {
        self.entries
            .get("gateway.discord.gg")
            .filter(|entry| {
                matches!(entry.gateway_retry, Some(GatewayRetry::Pending(_)))
                    && entry.parallel_progress == Some(failed)
                    && peer.is_some_and(|p| entry.peers.failed.contains(&p))
            })
            .map_or(failed, |entry| entry.attempt)
    }

    // Called while still holding the learning lock after Change::Advanced.
    // A replacement ticket can reuse the same mode if another connection
    // is making progress. Only mark an actual framing change on this book.
    #[cfg(feature = "media-engine")]
    pub(super) fn mark_paired_gateway_retry(&mut self, failed: Attempt, now: Instant) {
        if let Some(entry) = self.entries.get_mut("gateway.discord.gg") {
            entry.attempt.paired_gateway_retry = entry.attempt.mode != failed.mode;
            // parallel_progress excludes both mode changes and retries
            // protected by progress on a different peer.
            entry.gateway_retry =
                (entry.parallel_progress == Some(failed)).then_some(GatewayRetry::Pending(now));
            // Discord selects the peer. Progress on another peer can keep
            // this mode once, but each failure renews the entry lifetime.
            // Spend that hint now; only fresh progress may protect it again.
            entry.peers.good = None;
            entry.peers.hint_id = None;
        }
    }

    // Only a current failure on this exact gateway in the session trial
    // can affect a subsequent, independent connect. Never borrow a login
    // hint for the gateway, even if the current DNS sets overlap.
    #[cfg(feature = "media-engine")]
    pub(super) fn mark_gateway_gap(&mut self, policy: &RoutePolicyResult, peer: SocketAddr) {
        if let Some(entry) = self.entries.get_mut(&policy.host) {
            if entry.peers.failed.contains(&peer) {
                Peers::remember(&mut entry.peers.gateway_stalls, peer);
            }
        }
    }

    #[cfg(feature = "media-engine")]
    #[allow(dead_code)] // Used only in the x64 session and relay tests.
    pub(super) fn gateway_retry(
        &self,
        policy: &RoutePolicyResult,
        now: Instant,
        original: SocketAddr,
        candidates: &[SocketAddr],
    ) -> Result<GatewayChoice, GatewaySkip> {
        if policy.host != "gateway.discord.gg"
            || policy.route_class != RouteClass::LocalBypass
            || policy.service_group != ServiceGroup::Discord
            || !candidates.contains(&original)
        {
            return Err(GatewaySkip::OutOfScope);
        }
        let entry = self.entries.get(&policy.host).ok_or(GatewaySkip::NoStall)?;
        let peers = &entry.peers;
        if now >= entry.expires || peers.gateway_stalls.is_empty() {
            return Err(GatewaySkip::NoStall);
        }
        if !peers.gateway_stalls.contains(&original) || !peers.failed.contains(&original) {
            return Err(GatewaySkip::DifferentPeer);
        }
        let peer = candidates
            .iter()
            .copied()
            .filter(|addr| !peers.failed.contains(addr))
            .min_by_key(|&addr| Some(addr) != peers.good)
            .ok_or(GatewaySkip::NoAlternative)?;
        Ok(GatewayChoice {
            peer,
            original,
            attempt: entry.attempt,
            hint: peers.hint_id,
        })
    }

    // A refused TCP connect must not keep winning, or invalidate progress
    // learned by another connection while this socket was opening.
    #[cfg(feature = "media-engine")]
    #[allow(dead_code)]
    pub(super) fn gateway_open_failed(&mut self, choice: GatewayChoice, now: Instant) {
        let Some(entry) = self.entries.get_mut("gateway.discord.gg") else {
            return;
        };
        if now < entry.expires
            && entry.attempt == choice.attempt
            && entry.peers.hint_id == choice.hint
            && entry.peers.gateway_stalls.contains(&choice.original)
            && !entry.peers.failed.contains(&choice.peer)
        {
            entry.peers.demote(choice.peer);
        }
    }

    // Read without ranking again. A second DNS lookup may have yielded to
    // another transfer that revoked, moved or renewed this preference.
    pub(super) fn current_preference(
        &self,
        policy: &RoutePolicyResult,
        now: Instant,
        peer: SocketAddr,
    ) -> Option<u64> {
        let entry = self.entries.get(&policy.host)?;
        if now >= entry.expires || entry.peers.good != Some(peer) {
            return None;
        }
        entry.peers.hint_id
    }

    // The TCP open may fail before relay_tls sees the socket. Revoke only
    // the exact preference selected for that open, never a later download.
    pub(super) fn preferred_open_failed(
        &mut self,
        policy: &RoutePolicyResult,
        now: Instant,
        peer: SocketAddr,
        hint: u64,
    ) -> bool {
        if self.current_preference(policy, now, peer) != Some(hint) {
            return false;
        }
        let Some(entry) = self.entries.get_mut(&policy.host) else {
            return false;
        };
        if discord_origin(policy) {
            // rank already moved this peer to the back of recent. Don't
            // spend a TLS retry on a connection that never reached TLS.
            entry.peers.good = None;
            entry.peers.hint_id = None;
            return true;
        }
        if discord_asset(policy) {
            entry.peers.demote(peer);
            // A connect failure does not advance the strategy ticket. Let
            // another active transfer on this ticket fill the vacancy.
            entry.parallel_progress = Some(entry.attempt);
            return true;
        }
        false
    }

    // A qualifying server EOF or another complete record on a live large
    // stream can protect a retry without creating an address preference.
    #[cfg(feature = "media-engine")]
    pub(super) fn paired_gateway_delivery(
        &mut self,
        attempt: Attempt,
        delivered: Instant,
        now: Instant,
    ) {
        if let Some(entry) = self.entries.get_mut("gateway.discord.gg") {
            entry.paired_delivery(attempt, delivered, now);
        }
    }

    pub(super) fn progressing(
        &mut self,
        policy: &RoutePolicyResult,
        attempt: Attempt,
        now: Instant,
        peer: SocketAddr,
    ) -> Option<u64> {
        let entry = self.entries.get_mut(&policy.host)?;
        // Even a peer ineligible for a new preference can have delivered
        // a large response since the retry was reserved.
        #[cfg(feature = "media-engine")]
        if !entry.accept_delivery(attempt, now) {
            return None;
        }
        if now >= entry.expires || (entry.attempt != attempt && !entry.can_resume(attempt, peer)) {
            return None;
        }
        // A new current-ticket hint supersedes the older window. If a
        // previous-ticket transfer owns the hint, keep its one-ticket
        // window dormant until that specific owner fails.
        if entry.attempt == attempt || !discord_asset(policy) {
            entry.parallel_progress = None;
        }
        entry.peers.last_retry = None;
        entry.peers.failed.retain(|p| *p != peer);
        #[cfg(feature = "media-engine")]
        entry.peers.gateway_stalls.retain(|p| *p != peer);
        entry.peers.prefer(
            peer,
            (policy.service_group == ServiceGroup::Discord).then_some(&mut self.next_hint),
        );
        // Only the current ticket may teach framing. A late parallel
        // transfer can still recover its address preference above.
        if entry.attempt == attempt && discord_asset(policy) {
            if let Some(hint) = entry.peers.hint_id {
                entry.media.progressing(attempt.mode, hint, now);
            }
        }
        entry.peers.hint_id
    }

    // A media transfer can have crossed the hint threshold before a
    // competing peer won and then failed. A connect failure can admit
    // the current ticket, so check the vacancy and failed peers here too.
    pub(super) fn resume_progress(
        &mut self,
        policy: &RoutePolicyResult,
        attempt: Attempt,
        now: Instant,
        peer: SocketAddr,
    ) -> Option<u64> {
        let entry = self.entries.get(&policy.host)?;
        if !entry.can_resume(attempt, peer) {
            return None;
        }
        self.progressing(policy, attempt, now, peer)
    }

    // Existing sweep tests check ticket advancement independently of
    // notifications that only release a peer preference.
    #[cfg(test)]
    pub(super) fn finish(
        &mut self,
        policy: &RoutePolicyResult,
        attempt: Attempt,
        outcome: Outcome,
        now: Instant,
        transport: Transport,
    ) -> bool {
        self.record_outcome(policy, attempt, outcome, now, transport, false) == Change::Advanced
    }

    pub(super) fn record_outcome(
        &mut self,
        policy: &RoutePolicyResult,
        attempt: Attempt,
        outcome: Outcome,
        now: Instant,
        transport: Transport,
        keep_peer_failure: bool,
    ) -> Change {
        let Some(entry) = self.entries.get_mut(&policy.host) else {
            return Change::None;
        };
        if !entry.active(now) {
            return Change::None;
        }
        // A transfer can fail after crossing 256 KiB. Even a late failure
        // may withdraw its own observation, never a newer one.
        if outcome == Outcome::Failure && discord_asset(policy) {
            if let Some(hint) = transport.hint_id {
                entry.media.recent.retain(|p| p.hint != hint);
            }
        }
        if entry.attempt != attempt {
            // A clean server FIN can precede the client's upload FIN by
            // seconds. Only bytes delivered after this reservation can
            // protect the retry, even if the transfer is reported later.
            #[cfg(feature = "media-engine")]
            if outcome == Outcome::Progress {
                if let Some(delivered) = transport.last_reply {
                    entry.accept_delivery(attempt, delivered);
                }
            }
            // Revoke only our own provisional preference. A stale failure
            // must never demote a peer, change mode or advance the ticket.
            if outcome == Outcome::Failure && entry.peers.owns_progress(&transport) {
                entry.peers.good = None;
                entry.peers.hint_id = None;
                if discord_asset(policy) && entry.parallel_progress == Some(attempt) {
                    return Change::PreferenceReleased;
                }
                // A still older owner cannot release a window for an
                // unrelated ticket on a later update from another host.
                entry.parallel_progress = None;
            }
            return Change::None;
        }
        // Parallel downloads may share both the strategy ticket and the
        // address. A newer Discord hint on that address supersedes ours.
        // A short transfer without its own hint still reports a real failure.
        if outcome == Outcome::Failure
            && transport.peer == entry.peers.good
            && transport.hint_id.is_some()
            && entry.peers.hint_id.is_some()
            && transport.hint_id != entry.peers.hint_id
        {
            return Change::None;
        }
        match outcome {
            Outcome::Ignore => return Change::None,
            Outcome::Progress => {
                entry.short_close = false;
                #[cfg(feature = "media-engine")]
                if let Some(delivered) = transport.last_reply {
                    // Closing a long-idle upload is not a new delivery.
                    entry.paired_delivery(attempt, delivered, now);
                    return Change::None;
                }
                // Progress can mean just 32 KiB. Only the current large
                // transfer can renew a media mode and its one retry.
                if !discord_asset(policy) || entry.peers.owns_progress(&transport) {
                    entry.expires = now + MEMORY;
                    entry.media.retry_used = false;
                }
                return Change::None;
            }
            // A whole avatar can be smaller than one TLS record. A clean
            // EOF at a record boundary proves neither success nor failure.
            Outcome::ShortClose if discord_asset(policy) => return Change::None,
            Outcome::ShortClose if !entry.short_close => {
                entry.short_close = true;
                return Change::None;
            }
            Outcome::Failure | Outcome::ShortClose => {}
        }
        let outcome = ConnectionOutcome {
            host: policy.host.clone(),
            service_group: policy.service_group,
            route_class: policy.route_class,
            backend: "local_engine".into(),
            failure_phase: "relay".into(),
            bytes_received: transport.received,
            duration: transport.elapsed.as_secs_f64(),
            reason: "local_transport_failure".into(),
            ok: false,
        };
        if policy.service_group.is_protected_local_bypass() {
            let actions = reduce_connection_outcome(&outcome, &RecoveryContext::default());
            if !actions.iter().any(|action| {
                action.kind == RecoveryActionKind::ResweepExactHost && action.target == policy.host
            }) {
                return Change::None;
            }
        }
        let mut peers = std::mem::take(&mut entry.peers);
        let media_asset = discord_asset(policy);
        // Keeping this mode for one retry assumes a fresh connection
        // can go to another peer. Some gateway failures never permit it.
        let allow_retry = !keep_peer_failure
            && peers.failed.is_empty()
            && !(media_asset && entry.media.retry_used);
        if let Some(peer) = transport.peer {
            peers.demote(peer);
        }
        // A failure on one candidate must not change the framing that
        // another candidate is already using for a substantial download.
        // Otherwise retry the same framing once after a truncated response.
        let next = if policy.route_class == RouteClass::LocalBypass
            && transport.peer.is_some()
            && (peers.good.is_some()
                || (allow_retry
                    && (transport.received >= 4096
                        || (media_asset && attempt.mode == Mode::Split5))))
        {
            if media_asset && peers.good.is_none() {
                entry.media.retry_used = true;
            }
            attempt.mode
        } else if media_asset {
            entry.media.next(attempt.mode, now)
        } else {
            attempt
                .mode
                .next(policy.route_class == RouteClass::LocalBypass)
        };
        let direct_retry = if policy.route_class == RouteClass::DirectFirst && next != Mode::Plain {
            Some(entry.direct_retry.unwrap_or(now + DIRECT_RECHECK))
        } else {
            None
        };
        let parallel_progress = (policy.service_group == ServiceGroup::Discord
            && next == attempt.mode
            && (peers.good.is_none() || (media_asset && peers.hint_id.is_some())))
        .then_some(attempt);
        let media = std::mem::take(&mut entry.media);
        let desktop_direct = entry.desktop_direct;
        let attempt = self.ticket(next);
        self.entries.insert(
            policy.host.clone(),
            Entry {
                attempt,
                desktop_direct,
                expires: now + MEMORY,
                direct_retry,
                parallel_progress,
                #[cfg(feature = "media-engine")]
                gateway_retry: None,
                #[cfg(feature = "media-engine")]
                paired_mode_until: None,
                short_close: false,
                peers,
                media,
            },
        );
        Change::Advanced
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use slipstream_core::routing_policy::{bundled_policy_v1, classify_route_policy};

    fn route(host: &str) -> RoutePolicyResult {
        classify_route_policy(host, &bundled_policy_v1())
    }

    #[cfg(feature = "media-engine")]
    #[test]
    fn gateway_diagnostics_only_cold_and_expired_outer_starts_match_policy() {
        let mut outer = Learning::default();
        let mut visible = Learning::default();
        let now = Instant::now();
        for host in [
            "discord.com",
            "cdn.discordapp.com",
            "media.discordapp.net",
            "gateway.discord.gg",
        ] {
            let p = route(host);
            let normal = visible.begin(&p, now).unwrap();
            let initial = outer.begin(&p, now).unwrap();
            assert_eq!(normal.mode, Mode::Split5);
            assert_eq!(initial.mode, normal.mode, "{host}");
            let fresh = outer.begin(&p, now + MEMORY).unwrap();
            assert_ne!(initial, fresh);
            assert_eq!(fresh.mode, normal.mode);
        }
    }

    #[test]
    fn small_assets_keep_initial_pacing_and_repeated_real_failures_still_rotate() {
        let now = Instant::now();
        let mut book = Learning::default();
        for host in ["cdn.discordapp.com", "media.discordapp.net"] {
            let policy = route(host);
            let first = book.begin(&policy, now).unwrap();
            let [a, b] = [1, 2].map(|n| SocketAddr::from(([1, 1, 1, n], 443)));
            let response = |peer, received| Transport {
                peer: Some(peer),
                received,
                ..Transport::default()
            };
            for _ in 0..3 {
                assert!(!book.finish(&policy, first, Outcome::ShortClose, now, response(a, 2800)));
            }
            assert_eq!(book.begin(&policy, now), Some(first));
            book.finish(&policy, first, Outcome::Failure, now, response(a, 0));
            let mut peers = [a, b];
            book.rank(&policy, now, &mut peers);
            assert_eq!(peers, [b, a]);
            let second = book.begin(&policy, now).unwrap();
            assert_ne!(second, first);
            assert_eq!(second.mode, Mode::Split5);
            book.finish(&policy, second, Outcome::Failure, now, response(b, 127));
            assert_eq!(book.begin(&policy, now).unwrap().mode, Mode::Split64);
        }
    }

    #[test]
    fn exact_hosts_no_plain_control_and_no_stale_feedback() {
        let now = Instant::now();
        let mut book = Learning::default();
        for host in [
            "discord.com",
            "updates.discord.com",
            "gateway.discord.gg",
            "www.youtube.com",
            "i.ytimg.com",
        ] {
            let policy = route(host);
            let modes = if policy.service_group == ServiceGroup::Discord {
                [Mode::Split5, Mode::Split64, Mode::Split16, Mode::Split5]
            } else {
                [Mode::Split64, Mode::Split16, Mode::Split5, Mode::Split64]
            };
            for mode in modes {
                let attempt = book.begin(&policy, now).unwrap();
                assert_eq!(attempt.mode, mode);
                let concurrent = book.begin(&policy, now).unwrap();
                assert!(!book.finish(
                    &policy,
                    attempt,
                    Outcome::ShortClose,
                    now,
                    Transport::default()
                ));
                assert!(book.finish(
                    &policy,
                    attempt,
                    Outcome::ShortClose,
                    now,
                    Transport::default()
                ));
                assert!(!book.finish(
                    &policy,
                    concurrent,
                    Outcome::Failure,
                    now,
                    Transport::default()
                ));
            }
            assert_eq!(book.begin(&policy, now + MEMORY).unwrap().mode, modes[0]);
        }
    }

    #[test]
    fn parallel_discord_attempts_share_learning_but_spread_unproven_peers() {
        let now = Instant::now();
        let policy = route("discord.com");
        let [a, b, c] = [1, 2, 3].map(|n| SocketAddr::from(([1, 1, 1, n], 443)));
        let mut book = Learning::default();
        let rank =
            |book: &mut Learning, policy: &RoutePolicyResult, now, mut answer: [SocketAddr; 3]| {
                book.rank(policy, now, &mut answer);
                answer
            };
        // The resolver keeps returning the same list. No TLS data has
        // arrived yet, so all connections share a strategy generation.
        let dns = [a, b, c];
        assert_eq!(rank(&mut book, &policy, now, dns), dns);
        let first = book.begin(&policy, now).unwrap();
        assert_eq!(rank(&mut book, &policy, now, dns), [b, c, a]);
        assert_eq!(rank(&mut book, &policy, now, [b, a, c]), [c, a, b]);
        assert_eq!(rank(&mut book, &policy, now, dns), dns);
        assert_eq!(book.begin(&policy, now), Some(first));
        // A separate hostname sharing the same addresses starts independently.
        assert_eq!(rank(&mut book, &route("gateway.discord.gg"), now, dns), dns);
        for _ in 0..2 {
            assert_eq!(rank(&mut book, &route("www.youtube.com"), now, dns), dns);
        }
        book.progressing(&policy, first, now, c);
        for peer in [a, b] {
            let current = book.begin(&policy, now).unwrap();
            assert!(book.finish(
                &policy,
                current,
                Outcome::Failure,
                now,
                Transport {
                    peer: Some(peer),
                    ..Default::default()
                },
            ));
            assert_eq!(book.begin(&policy, now).unwrap().mode, first.mode);
            assert_eq!(rank(&mut book, &policy, now, dns)[0], c);
        }
        // A stale event can't undo success. DNS turnover cannot restore a
        // missing IP, and expiry clears all hints for the next window.
        book.progressing(&policy, first, now, a);
        assert_eq!(rank(&mut book, &policy, now, dns)[0], c);
        let mut changed = [a, b];
        book.rank(&policy, now, &mut changed);
        assert_eq!(changed, [a, b]);
        assert_eq!(rank(&mut book, &policy, now + MEMORY, dns), dns);
    }

    fn fail_peer(book: &mut Learning, policy: &RoutePolicyResult, now: Instant, peer: SocketAddr) {
        let ticket = book.begin(policy, now).unwrap();
        assert!(book.finish(
            policy,
            ticket,
            Outcome::Failure,
            now,
            Transport {
                peer: Some(peer),
                received: 23_601,
                ..Transport::default()
            },
        ));
    }

    #[cfg(feature = "media-engine")]
    fn paired_failure(
        book: &mut Learning,
        policy: &RoutePolicyResult,
        now: Instant,
        failed: SocketAddr,
        keep_peer_failure: bool,
    ) -> Attempt {
        let current = book.begin(policy, now).unwrap();
        assert_eq!(
            book.record_outcome(
                policy,
                current,
                Outcome::Failure,
                now,
                Transport {
                    peer: Some(failed),
                    received: 21_685,
                    ..Transport::default()
                },
                keep_peer_failure,
            ),
            Change::Advanced
        );
        book.mark_paired_gateway_retry(current, now);
        book.begin(policy, now).unwrap()
    }

    #[cfg(feature = "media-engine")]
    #[test]
    fn paired_gateway_live_delivery_keeps_only_the_current_mode() {
        let policy = route("gateway.discord.gg");
        let start = Instant::now();
        let [failed, healthy] = [1, 2].map(|n| SocketAddr::from(([127, 0, 0, n], 443)));
        let mut book = Learning::default();
        let current = paired_failure(&mut book, &policy, start, failed, true);
        assert_eq!(current.mode, Mode::Split64);
        let large = start + Duration::from_secs(280);
        let hint = book.progressing(&policy, current, large, healthy).unwrap();
        assert_eq!(book.current_preference(&policy, large, healthy), Some(hint));
        let last = start + Duration::from_secs(299);
        book.paired_gateway_delivery(current, last, last);
        // Opening an unrelated host sweeps expired entries.
        let reopen = start + Duration::from_secs(301);
        book.begin(&route("discord.com"), reopen).unwrap();
        assert_eq!(book.begin(&policy, reopen), Some(current));
        assert_eq!(book.current_preference(&policy, reopen, healthy), None);
        assert!(book.entries[&policy.host].peers.failed.is_empty());
        assert_eq!(
            book.begin(&policy, last + MEMORY).unwrap().mode,
            Mode::Split5
        );
    }

    #[cfg(feature = "media-engine")]
    #[test]
    fn paired_gateway_expired_and_previous_tickets_cannot_renew_a_mode() {
        let policy = route("gateway.discord.gg");
        let start = Instant::now();
        let peer = SocketAddr::from(([127, 0, 0, 1], 443));
        let last = start + Duration::from_secs(299);
        let cutoff = start + MEMORY;
        for (stale, delivered, observed) in [
            (true, last, last),
            (false, last, cutoff),
            (false, cutoff, cutoff),
            (false, cutoff, last),
        ] {
            let mut book = Learning::default();
            let old = book.begin(&policy, start).unwrap();
            let current = paired_failure(&mut book, &policy, start, peer, true);
            let active = if stale { old } else { current };
            book.paired_gateway_delivery(active, delivered, observed);
            assert_eq!(book.begin(&policy, cutoff).unwrap().mode, Mode::Split5);
        }
    }

    #[cfg(feature = "media-engine")]
    #[test]
    fn paired_gateway_delayed_fin_cannot_extend_prior_delivery() {
        let policy = route("gateway.discord.gg");
        let start = Instant::now();
        let peer = SocketAddr::from(([127, 0, 0, 1], 443));
        let mut book = Learning::default();
        let current = paired_failure(&mut book, &policy, start, peer, true);
        let last = start + Duration::from_secs(3);
        let fin = start + Duration::from_secs(290);
        let complete = Transport {
            last_reply: Some(last),
            received: 32768,
            peer: Some(peer),
            ..Transport::default()
        };
        assert!(!book.finish(&policy, current, Outcome::Progress, fin, complete));
        assert_eq!(book.begin(&policy, start + MEMORY), Some(current));
        assert_eq!(
            book.begin(&policy, last + MEMORY).unwrap().mode,
            Mode::Split5
        );
    }

    #[cfg(feature = "media-engine")]
    #[test]
    fn paired_gateway_pending_retry_requires_the_same_peer_and_no_fresh_progress() {
        let policy = route("gateway.discord.gg");
        let now = Instant::now();
        let [peer, other] = [1, 2].map(|n| SocketAddr::from(([127, 0, 0, n], 443)));
        let response = |received| Transport {
            peer: Some(peer),
            received,
            ..Transport::default()
        };
        for live in [Some(peer), Some(other), None] {
            let mut book = Learning::default();
            let old = book.begin(&policy, now).unwrap();
            assert!(book.finish(&policy, old, Outcome::Failure, now, response(5000)));
            book.mark_paired_gateway_retry(old, now);
            let reserved = book.paired_gateway_failure_ticket(old, Some(peer));
            assert_ne!(reserved, old);
            assert_eq!(reserved.mode, old.mode);
            assert_eq!(book.paired_gateway_failure_ticket(old, None), old);
            assert_eq!(book.paired_gateway_failure_ticket(old, Some(other)), old);

            let later = now + Duration::from_secs(1);
            if let Some(active) = live {
                // A live transfer passed 256 KiB. Only an independent
                // peer may also earn the address preference.
                // Delivery before the learning lock was acquired may
                // already predate the reservation.
                assert!(book.progressing(&policy, old, now, active).is_none());
                assert_eq!(
                    book.paired_gateway_failure_ticket(old, Some(peer)),
                    reserved
                );
                let hint = book.progressing(&policy, old, later, active);
                assert_eq!(hint.is_some(), active == other);
            } else {
                // A completed transfer can prove progress below 256 KiB.
                for delivered in [
                    None,
                    now.checked_sub(Duration::from_secs(1)),
                    Some(now),
                    Some(later),
                ] {
                    let complete = Transport {
                        last_reply: delivered,
                        ..response(32768)
                    };
                    assert!(!book.finish(&policy, old, Outcome::Progress, later, complete));
                    if delivered != Some(later) {
                        assert_eq!(
                            book.paired_gateway_failure_ticket(old, Some(peer)),
                            reserved
                        );
                    }
                }
            }
            assert_eq!(book.paired_gateway_failure_ticket(old, Some(peer)), old);
            assert_eq!(book.begin(&policy, later), Some(reserved));
        }
    }

    #[cfg(feature = "media-engine")]
    #[test]
    fn paired_gateway_delivery_is_spent_at_issue_even_if_the_hint_arrives_late() {
        let policy = route("gateway.discord.gg");
        let [failed, other] = [1, 2].map(|n| SocketAddr::from(([127, 0, 0, n], 443)));
        let reserved = Instant::now();
        let received = reserved + Duration::from_secs(1);
        let issued = received + Duration::from_secs(1);
        let later = issued + Duration::from_secs(1);
        for delayed in [false, true] {
            let mut book = Learning::default();
            let old = book.begin(&policy, reserved).unwrap();
            let failure = Transport {
                peer: Some(failed),
                received: 5000,
                ..Transport::default()
            };
            assert!(book.finish(&policy, old, Outcome::Failure, reserved, failure));
            book.mark_paired_gateway_retry(old, reserved);
            // The delivery and the address hint take the learning lock
            // separately. An open may interleave between the two.
            book.paired_gateway_delivery(old, received, received);
            if !delayed {
                assert!(book.progressing(&policy, old, received, other).is_some());
            }
            assert_eq!(book.paired_gateway_failure_ticket(old, Some(failed)), old);
            assert_eq!(book.begin(&policy, issued).unwrap().mode, old.mode);
            if delayed {
                assert!(book.progressing(&policy, old, received, other).is_none());
                assert!(book.progressing(&policy, old, issued, other).is_none());
            }
            let next = paired_failure(&mut book, &policy, later, failed, true);
            assert_ne!(next.mode, old.mode, "delayed hint: {delayed}");
        }
    }

    #[cfg(feature = "media-engine")]
    #[test]
    fn paired_gateway_issued_retry_still_rejects_late_reports_of_old_data() {
        let policy = route("gateway.discord.gg");
        let start = Instant::now();
        let reserved = start + Duration::from_secs(1);
        let later = reserved + Duration::from_secs(1);
        let [failed, other] = [1, 2].map(|n| SocketAddr::from(([127, 0, 0, n], 443)));
        for delivered in [start, reserved, later] {
            let mut book = Learning::default();
            let old = book.begin(&policy, start).unwrap();
            let issued = paired_failure(&mut book, &policy, reserved, failed, false);
            // The older stream delivered its 256 KiB boundary before taking
            // the lock. A new connection has already claimed the retry.
            let hint = book.progressing(&policy, old, delivered, other);
            let next = paired_failure(&mut book, &policy, later, failed, true);
            assert_eq!(next.mode == issued.mode, delivered > reserved);
            assert_eq!(hint.is_some(), delivered > reserved);
        }
    }

    #[cfg(feature = "media-engine")]
    #[test]
    fn paired_gateway_does_not_count_an_unchanged_mode_as_recovery() {
        let policy = route("gateway.discord.gg");
        let now = Instant::now();
        let mut book = Learning::default();
        let first = book.begin(&policy, now).unwrap();
        let healthy = SocketAddr::from(([1, 1, 1, 1], 443));
        let failed = SocketAddr::from(([1, 1, 1, 2], 443));
        book.progressing(&policy, first, now, healthy).unwrap();
        let next = paired_failure(&mut book, &policy, now, failed, true);
        assert_ne!(first.generation, next.generation);
        assert_eq!(first.mode, next.mode);
        assert!(!next.paired_gateway_retry);
    }

    #[cfg(feature = "media-engine")]
    #[test]
    fn paired_gateway_one_old_success_cannot_freeze_repeated_starts_on_another_peer() {
        let policy = route("gateway.discord.gg");
        let start = Instant::now();
        let healthy = SocketAddr::from(([127, 0, 0, 1], 443));
        let failed = SocketAddr::from(([127, 0, 0, 2], 443));
        let mut book = Learning::default();
        let first = book.begin(&policy, start).unwrap();
        let hint = book.progressing(&policy, first, start, healthy).unwrap();
        assert_eq!(
            book.record_outcome(
                &policy,
                first,
                Outcome::Progress,
                start,
                large_transfer(healthy, hint),
                false
            ),
            Change::None
        );
        let mut expected = first.mode;
        // Repeated failures refresh the entry lifetime beyond MEMORY.
        // Only the first one can defer to that earlier transfer.
        for i in 1..=12 {
            let now = start + Duration::from_secs(i * 30);
            let next = paired_failure(&mut book, &policy, now, failed, true);
            if i > 1 {
                expected = expected.next(true);
            }
            assert_eq!(next.mode, expected, "failure {i}");
            assert_eq!(next.paired_gateway_retry, i > 1);
        }
    }

    #[cfg(feature = "media-engine")]
    #[test]
    fn paired_gateway_fresh_progress_survives_late_feedback_and_protects_one_retry() {
        let policy = route("gateway.discord.gg");
        let now = Instant::now();
        let healthy = SocketAddr::from(([127, 0, 0, 1], 443));
        let failed = SocketAddr::from(([127, 0, 0, 2], 443));
        let mut book = Learning::default();
        let old = book.begin(&policy, now).unwrap();
        let previous = book.progressing(&policy, old, now, healthy).unwrap();
        let current = paired_failure(&mut book, &policy, now, failed, true);
        assert!(book.progressing(&policy, old, now, healthy).is_none());
        let fresh = book.progressing(&policy, current, now, healthy).unwrap();
        assert_ne!(fresh, previous);
        assert_eq!(
            book.record_outcome(
                &policy,
                old,
                Outcome::Failure,
                now,
                large_transfer(healthy, previous),
                false
            ),
            Change::None
        );
        assert_eq!(book.current_preference(&policy, now, healthy), Some(fresh));
        let ordinary = paired_failure(&mut book, &policy, now, failed, false);
        assert_eq!(ordinary.mode, old.mode);
        assert!(!ordinary.paired_gateway_retry);
        assert_eq!(book.current_preference(&policy, now, healthy), None);
        let advanced = paired_failure(&mut book, &policy, now, failed, true);
        assert_ne!(advanced.mode, old.mode);
        assert!(advanced.paired_gateway_retry);
    }

    fn large_transfer(peer: SocketAddr, hint: u64) -> Transport {
        Transport {
            peer: Some(peer),
            hint_id: Some(hint),
            received: 300 * 1024,
            ..Transport::default()
        }
    }

    #[test]
    fn repeated_large_failures_on_one_media_peer_still_sweep_all_modes() {
        let now = Instant::now();
        let peer = SocketAddr::from(([1, 1, 1, 1], 443));
        for host in ["cdn.discordapp.com", "media.discordapp.net"] {
            let policy = route(host);
            let mut book = Learning::default();
            for mode in [Mode::Split5, Mode::Split64, Mode::Split16].repeat(2) {
                for _ in 0..2 {
                    let ticket = book.begin(&policy, now).unwrap();
                    assert_eq!(ticket.mode, mode, "{host}");
                    let hint = book.progressing(&policy, ticket, now, peer).unwrap();
                    assert!(book.finish(
                        &policy,
                        ticket,
                        Outcome::Failure,
                        now,
                        large_transfer(peer, hint),
                    ));
                    assert_eq!(book.entries[host].peers.failed, [peer]);
                    assert!(book.entries[host].media.recent.is_empty());
                }
            }
            assert_eq!(book.begin(&policy, now).unwrap().mode, Mode::Split5);
        }
    }

    #[test]
    fn only_current_large_media_progress_renews_expiry_and_retry() {
        let now = Instant::now();
        let later = now + Duration::from_secs(10);
        let policy = route("cdn.discordapp.com");
        let peer = SocketAddr::from(([1, 1, 1, 1], 443));
        for current in [false, true] {
            let mut book = Learning::default();
            fail_peer(&mut book, &policy, now, peer);
            let ticket = book.begin(&policy, now).unwrap();
            let old = book.progressing(&policy, ticket, later, peer).unwrap();
            let owner = book.progressing(&policy, ticket, later, peer).unwrap();
            assert!(!book.finish(
                &policy,
                ticket,
                Outcome::Progress,
                later,
                large_transfer(peer, if current { owner } else { old }),
            ));
            let entry = &book.entries[&policy.host];
            assert_eq!(entry.expires, if current { later } else { now } + MEMORY);
            assert_eq!(entry.peers.hint_id, Some(owner));
            let failed = if current {
                book.progressing(&policy, ticket, later, peer).unwrap()
            } else {
                owner
            };
            assert!(book.finish(
                &policy,
                ticket,
                Outcome::Failure,
                later,
                large_transfer(peer, failed),
            ));
            let expected = if current { Mode::Split5 } else { Mode::Split64 };
            assert_eq!(book.begin(&policy, later).unwrap().mode, expected);
        }
    }

    #[test]
    fn spent_media_retry_still_protects_parallel_progress_without_renewing_a_stale_ticket() {
        let now = Instant::now();
        let policy = route("media.discordapp.net");
        let [a, b] = [1, 2].map(|n| SocketAddr::from(([1, 1, 1, n], 443)));
        let mut book = Learning::default();
        fail_peer(&mut book, &policy, now, a);
        let ticket = book.begin(&policy, now).unwrap();
        let first = book.progressing(&policy, ticket, now, a).unwrap();
        let other = book.progressing(&policy, ticket, now, b).unwrap();
        assert!(book.finish(
            &policy,
            ticket,
            Outcome::Failure,
            now,
            large_transfer(a, first)
        ));
        let next = book.begin(&policy, now).unwrap();
        assert_ne!(ticket, next);
        assert_eq!(next.mode, ticket.mode);
        assert_eq!(book.entries[&policy.host].peers.good, Some(b));
        assert!(!book.finish(
            &policy,
            ticket,
            Outcome::Progress,
            now + Duration::from_secs(1),
            large_transfer(b, other),
        ));
        let entry = &book.entries[&policy.host];
        assert_eq!(entry.expires, now + MEMORY);
        assert!(entry.media.retry_used);
    }

    #[test]
    fn discord_assets_prefer_recent_large_transfers_without_skipping_a_mode() {
        let now = Instant::now();
        let [a, b] = [1, 2].map(|n| SocketAddr::from(([1, 1, 1, n], 443)));
        for host in [
            "cdn.discordapp.com",
            "media.discordapp.net",
            "gateway.discord.gg",
        ] {
            let policy = route(host);
            let mut book = Learning::default();
            let first = book.begin(&policy, now).unwrap();
            book.progressing(&policy, first, now, b).unwrap();
            fail_peer(&mut book, &policy, now, a);
            fail_peer(&mut book, &policy, now, b);
            let second = book.begin(&policy, now).unwrap();
            assert_eq!(second.mode, Mode::Split64);
            book.progressing(&policy, second, now, b).unwrap();
            // These are failures of other transfers. Keep both observations.
            fail_peer(&mut book, &policy, now, b);
            assert_eq!(book.begin(&policy, now).unwrap().mode, Mode::Split16);
            assert_eq!(book.progressing(&policy, first, now, b), None);
            // Every mode still gets a turn, and old evidence is consumed.
            let expected = if discord_asset(&policy) {
                [Mode::Split64, Mode::Split5, Mode::Split16, Mode::Split5]
            } else {
                [Mode::Split5, Mode::Split64, Mode::Split16, Mode::Split5]
            };
            for mode in expected {
                fail_peer(&mut book, &policy, now, a);
                assert_eq!(book.begin(&policy, now).unwrap().mode, mode, "{host}");
            }
        }
    }

    #[test]
    fn discord_mode_progress_expires_independently_and_only_its_owner_can_revoke_it() {
        let now = Instant::now();
        let later = now + Duration::from_secs(1);
        let policy = route("cdn.discordapp.com");
        let [a, b] = [1, 2].map(|n| SocketAddr::from(([1, 1, 1, n], 443)));
        for (latest, end, expected) in [
            (false, later, Mode::Split64),
            (true, later, Mode::Split5),
            (false, now + MEMORY, Mode::Split5),
        ] {
            let mut book = Learning::default();
            fail_peer(&mut book, &policy, now, a);
            fail_peer(&mut book, &policy, now, b);
            let ticket = book.begin(&policy, now).unwrap();
            assert_eq!(ticket.mode, Mode::Split64);
            let old = book.progressing(&policy, ticket, now, b).unwrap();
            let owner = book.progressing(&policy, ticket, now, b).unwrap();
            fail_peer(&mut book, &policy, later, b);
            let current = book.begin(&policy, later).unwrap();
            assert_eq!(current.mode, Mode::Split16);
            assert!(!book.finish(
                &policy,
                ticket,
                Outcome::Failure,
                later,
                Transport {
                    peer: Some(b),
                    hint_id: Some(if latest { owner } else { old }),
                    received: 300 * 1024,
                    ..Transport::default()
                },
            ));
            assert_eq!(book.begin(&policy, end), Some(current));
            fail_peer(&mut book, &policy, end, a);
            assert_eq!(book.begin(&policy, end).unwrap().mode, expected);
        }
    }

    #[test]
    fn short_clean_replies_cannot_keep_a_discord_media_mode_alive() {
        let now = Instant::now();
        let [a, b] = [1, 2].map(|n| SocketAddr::from(([1, 1, 1, n], 443)));
        for (host, large, renew) in [
            ("cdn.discordapp.com", false, false),
            ("media.discordapp.net", false, false),
            ("cdn.discordapp.com", true, true),
            ("gateway.discord.gg", false, true),
        ] {
            let mut book = Learning::default();
            let policy = route(host);
            fail_peer(&mut book, &policy, now, a);
            fail_peer(&mut book, &policy, now, b);
            let ticket = book.begin(&policy, now).unwrap();
            assert_eq!(ticket.mode, Mode::Split64);
            let later = now + MEMORY - Duration::from_secs(1);
            let hint_id = large.then(|| book.progressing(&policy, ticket, later, b).unwrap());
            assert!(!book.finish(
                &policy,
                ticket,
                Outcome::Progress,
                later,
                Transport {
                    peer: Some(b),
                    hint_id,
                    received: if large { 256 * 1024 } else { 256 * 1024 - 1 },
                    ..Transport::default()
                },
            ));
            let fresh = book.begin(&policy, now + MEMORY).unwrap();
            if renew {
                assert_eq!(fresh, ticket);
            } else {
                assert_eq!(fresh.mode, Mode::Split5);
            }
        }
    }

    #[test]
    fn discord_media_retries_spread_when_all_peers_failed() {
        let now = Instant::now();
        let [a, b, c] = [1, 2, 3].map(|n| SocketAddr::from(([1, 1, 1, n], 443)));
        for host in [
            "cdn.discordapp.com",
            "media.discordapp.net",
            "gateway.discord.gg",
        ] {
            let policy = route(host);
            let mut book = Learning::default();
            for peer in [a, b, c] {
                fail_peer(&mut book, &policy, now, peer);
            }
            let ticket = book.begin(&policy, now).unwrap();
            // All six connections select a peer before any of them delivers feedback.
            let selected = std::array::from_fn(|_| {
                let mut answer = [c, b, a];
                book.rank(&policy, now, &mut answer);
                answer[0]
            });
            let expected = if host == "gateway.discord.gg" {
                [a; 6]
            } else {
                [a, b, c, a, b, c]
            };
            assert_eq!(selected, expected, "{host}");
            assert_eq!(book.begin(&policy, now), Some(ticket));
            assert_eq!(book.entries[host].peers.failed, [a, b, c]);
        }
    }

    #[test]
    fn late_open_failure_cannot_undo_a_new_burst_on_the_same_address() {
        let now = Instant::now();
        let policy = route("media.discordapp.net");
        let a = SocketAddr::from(([1, 1, 1, 1], 443));
        let mut book = Learning::media_only();
        book.rank(&policy, now, &mut [a]);
        let old = book.burst_id(&policy).unwrap();
        book.rank(&policy, now + MEDIA_BURST, &mut [a]);
        let new = book.burst_id(&policy).unwrap();
        assert_ne!(old, new);
        book.release_burst(&policy, old);
        assert_eq!(book.burst_id(&policy), Some(new));
    }

    #[test]
    fn scoped_burst_yields_to_feedback_and_preserves_retry_rotation() {
        let now = Instant::now();
        let policy = route("cdn.discordapp.com");
        let [a, b, c] = [1, 2, 3].map(|n| SocketAddr::from(([1, 1, 1, n], 443)));
        let mut book = Learning::media_only();
        let first = |book: &mut Learning| {
            let mut answer = [a, b, c];
            let hint = book.rank(&policy, now, &mut answer);
            (answer[0], hint)
        };
        assert_eq!(first(&mut book), (a, None));
        fail_peer(&mut book, &policy, now, a);
        assert_eq!(first(&mut book), (b, None));
        assert_eq!(first(&mut book), (b, None));
        let ticket = book.begin(&policy, now).unwrap();
        let hint = book.progressing(&policy, ticket, now, c).unwrap();
        assert_eq!(first(&mut book), (c, Some(hint)));
        assert!(book.preferred_open_failed(&policy, now, c, hint));
        assert_eq!(first(&mut book), (b, None));
        fail_peer(&mut book, &policy, now, b);
        assert_eq!(first(&mut book), (a, None));
        assert_eq!(first(&mut book), (c, None));
        assert_eq!(first(&mut book), (b, None));
    }

    #[test]
    fn discord_media_retries_preserve_peer_evidence_and_dns_priority() {
        let now = Instant::now();
        let policy = route("cdn.discordapp.com");
        let [a, b, c, d] = [1, 2, 3, 4].map(|n| SocketAddr::from(([1, 1, 1, n], 443)));
        let mut book = Learning::default();
        let stale = book.begin(&policy, now).unwrap();
        for peer in [a, b, c] {
            fail_peer(&mut book, &policy, now, peer);
        }
        let rank = |book: &mut Learning, mut answer: [SocketAddr; 3]| {
            book.rank(&policy, now, &mut answer);
            answer
        };
        assert_eq!(rank(&mut book, [a, b, c])[0], a);
        assert_eq!(book.progressing(&policy, stale, now, a), None);
        assert_eq!(rank(&mut book, [a, b, c])[0], b);
        assert_eq!(book.entries[&policy.host].peers.failed, [a, b, c]);
        assert_eq!(rank(&mut book, [c, b, d]), [d, b, c]);
        assert_eq!(rank(&mut book, [c, b, a])[0], a);
        // A new failure takes precedence over any speculative selections.
        fail_peer(&mut book, &policy, now, c);
        assert_eq!(rank(&mut book, [c, b, a])[0], a);
        let ticket = book.begin(&policy, now).unwrap();
        assert!(book.progressing(&policy, ticket, now, c).is_some());
        for _ in 0..2 {
            assert_eq!(rank(&mut book, [a, d, c]), [c, d, a]);
        }
        assert_eq!(book.entries[&policy.host].peers.failed, [a, b]);
        assert_eq!(rank(&mut book, [d, a, b]), [d, a, b]);
    }

    #[test]
    fn discord_media_open_failure_respects_parallel_progress_and_expiry() {
        let now = Instant::now();
        let [a, b, c] = [1, 2, 3].map(|n| SocketAddr::from(([1, 1, 1, n], 443)));
        for host in ["cdn.discordapp.com", "media.discordapp.net"] {
            let policy = route(host);
            let mut book = Learning::default();
            fail_peer(&mut book, &policy, now, b);
            let attempt = book.begin(&policy, now).unwrap();
            let rank = |book: &mut Learning| {
                let mut peers = [b, a, c];
                let id = book.rank(&policy, now, &mut peers);
                (peers[0], id)
            };
            let old = book.progressing(&policy, attempt, now, a).unwrap();
            assert_eq!(rank(&mut book), (a, Some(old)));
            let new = book.progressing(&policy, attempt, now, a).unwrap();
            assert!(!book.preferred_open_failed(&policy, now, a, old));
            assert!(!book.preferred_open_failed(&policy, now, b, new));
            assert!(!book.preferred_open_failed(&policy, now + MEMORY, a, new));
            assert_eq!(rank(&mut book), (a, Some(new)));
            let expiry = book.entries[host].expires;
            assert!(book.preferred_open_failed(&policy, now, a, new));
            assert!(!book.preferred_open_failed(&policy, now, a, new));
            assert_eq!(rank(&mut book), (c, None));
            assert_eq!(book.begin(&policy, now), Some(attempt));
            assert_eq!(book.resume_progress(&policy, attempt, now, a), None);
            assert_eq!(book.resume_progress(&policy, attempt, now, b), None);
            assert_eq!(book.resume_progress(&policy, attempt, expiry, c), None);
            let recovered = book.resume_progress(&policy, attempt, now, c).unwrap();
            assert_ne!(recovered, new);
            assert_eq!(rank(&mut book), (c, Some(recovered)));
            assert_eq!(book.entries[host].expires, expiry);
            assert_eq!(book.resume_progress(&policy, attempt, now, c), None);
        }
    }

    #[cfg(feature = "media-engine")]
    #[test]
    fn gateway_open_failure_skips_a_refused_alternative_but_respects_new_progress() {
        let now = Instant::now();
        let p = route("gateway.discord.gg");
        let peers = [1, 2, 3].map(|i| SocketAddr::from(([1, 1, 1, i], 443)));
        let [a, b, c] = peers;
        let mut book = Learning::default();
        let first = book.begin(&p, now).unwrap();
        let failure = Transport {
            peer: Some(a),
            received: 23651,
            ..Default::default()
        };
        assert!(book.finish(&p, first, Outcome::Failure, now, failure));
        let retry = |book: &Learning| book.gateway_retry(&p, now, a, &peers);
        assert_eq!(retry(&book), Err(GatewaySkip::NoStall));
        book.mark_gateway_gap(&p, a);
        let preferred = retry(&book).unwrap();
        assert_eq!(preferred.peer, b);
        // Desktop reconnects roughly one minute after CLOSED 1006. A
        // different client choice must not be counted as a cold start.
        let later = now + Duration::from_secs(60);
        assert_eq!(book.gateway_retry(&p, later, a, &peers), Ok(preferred));
        assert_eq!(
            book.gateway_retry(&p, later, b, &peers),
            Err(GatewaySkip::DifferentPeer)
        );
        assert_eq!(
            book.gateway_retry(&p, now + MEMORY, a, &peers),
            Err(GatewaySkip::NoStall)
        );
        assert_eq!(
            book.gateway_retry(&p, now, a, &[b, c]),
            Err(GatewaySkip::OutOfScope)
        );
        book.gateway_open_failed(preferred, now);
        let next = retry(&book).unwrap();
        assert_eq!(next.peer, c);
        assert_eq!(
            book.gateway_retry(&p, now, a, &[a, b]),
            Err(GatewaySkip::NoAlternative)
        );
        let ticket = book.begin(&p, now).unwrap();
        book.progressing(&p, ticket, now, c).unwrap();
        book.gateway_open_failed(next, now);
        assert_eq!(retry(&book).unwrap().peer, c);
        book.progressing(&p, ticket, now, a).unwrap();
        assert_eq!(retry(&book), Err(GatewaySkip::NoStall));
    }

    #[test]
    fn a_second_dns_lookup_must_not_resurrect_a_superseded_login_hint() {
        let now = Instant::now();
        let policy = route("discord.com");
        let [a, b] = [1, 2].map(|n| SocketAddr::from(([1, 1, 1, n], 443)));
        let mut book = Learning::default();
        let ticket = book.cold_attempt(&policy, now).unwrap();
        book.seed(&policy, ticket, now, b);
        let ranked = book.rank(&policy, now, &mut [a, b]).unwrap();
        let renewed = book.progressing(&policy, ticket, now, b).unwrap();
        assert_ne!(renewed, ranked);
        assert_eq!(book.current_preference(&policy, now, b), Some(renewed));
        let changed = book.progressing(&policy, ticket, now, a).unwrap();
        assert_eq!(book.current_preference(&policy, now, b), None);
        assert_eq!(book.current_preference(&policy, now + MEMORY, a), None);
        assert!(book.preferred_open_failed(&policy, now, a, changed));
        assert_eq!(book.current_preference(&policy, now, a), None);
    }

    #[test]
    fn login_preference_expires_without_spending_a_tls_retry() {
        let now = Instant::now();
        let policy = route("discord.com");
        let [a, b] = [1, 2].map(|n| SocketAddr::from(([1, 1, 1, n], 443)));
        let mut book = Learning::default();
        let ticket = book.cold_attempt(&policy, now).unwrap();
        book.seed(&policy, ticket, now, a);
        let mut peers = [b, a];
        let seed = book
            .rank(&policy, now, &mut peers)
            .expect("cold preference");
        assert_eq!(peers[0], a);
        let latest = book.progressing(&policy, ticket, now, a).unwrap();
        assert_ne!(latest, seed);
        assert!(!book.preferred_open_failed(&policy, now, a, seed));
        assert!(!book.preferred_open_failed(&policy, now, b, latest));
        assert!(!book.preferred_open_failed(&policy, now + MEMORY, a, latest));
        assert_eq!(book.rank(&policy, now, &mut peers), Some(latest));
        assert!(book.preferred_open_failed(&policy, now, a, latest));
        assert!(!book.preferred_open_failed(&policy, now, a, latest));
        assert_eq!(book.rank(&policy, now, &mut peers), None);
        assert_eq!(peers[0], b);
        assert_eq!(book.begin(&policy, now), Some(ticket));
        assert_eq!(book.entries[&policy.host].expires, now + MEMORY);
        assert!(book.finish(
            &policy,
            ticket,
            Outcome::Failure,
            now,
            Transport {
                peer: Some(b),
                received: 4096,
                ..Transport::default()
            }
        ));
        assert_eq!(book.begin(&policy, now).unwrap().mode, ticket.mode);
    }

    #[test]
    fn public_hint_cannot_override_new_progress_failures_or_new_dns() {
        let mut book = Learning::default();
        let now = Instant::now();
        let policy = route("discord.com");
        let [a, b, c] = [1, 2, 3].map(|n| SocketAddr::from(([1, 1, 1, n], 443)));
        let first = book.cold_attempt(&policy, now).unwrap();
        book.seed(&policy, first, now, c);
        let mut peers = [a, b, c];
        book.rank(&policy, now, &mut peers);
        assert_eq!(peers[0], c);
        assert_eq!(book.cold_attempt(&policy, now), None);
        book.progressing(&policy, first, now, b);
        book.seed(&policy, first, now, c);
        let selected = book.rank(&policy, now, &mut peers).unwrap();
        assert_eq!(peers[0], b);
        let mut changed = [a, c];
        book.rank(&policy, now, &mut changed);
        assert_eq!(book.entries[&policy.host].peers.good, None);
        assert!(!book.preferred_open_failed(&policy, now, b, selected));
        assert!(book.finish(
            &policy,
            first,
            Outcome::Failure,
            now,
            Transport {
                peer: Some(c),
                ..Default::default()
            }
        ));
        book.seed(&policy, first, now, c);
        assert_eq!(book.entries[&policy.host].peers.good, None);
        assert_eq!(book.cold_attempt(&policy, now), None);
    }

    #[test]
    fn discord_parallel_download_can_finish_after_another_peer_failed() {
        let policy = route("discord.com");
        let now = Instant::now();
        let [a, b, c] = [1, 2, 3].map(|n| SocketAddr::from(([1, 1, 1, n], 443)));
        let mut book = Learning::default();
        let first = book.begin(&policy, now).unwrap();
        let fail = |book: &mut Learning, attempt, peer| {
            book.finish(
                &policy,
                attempt,
                Outcome::Failure,
                now,
                Transport {
                    peer: Some(peer),
                    received: 21_257,
                    ..Default::default()
                },
            )
        };
        assert!(fail(&mut book, first, a));
        let second = book.begin(&policy, now).unwrap();
        assert_ne!(first, second);
        assert_eq!(first.mode, second.mode);
        // A stale failure cannot start a second recovery. A delayed transfer
        // from the failed peer itself must not cancel the demotion either.
        assert!(!fail(&mut book, first, b));
        book.progressing(&policy, first, now, a);
        assert_eq!(book.entries[&policy.host].peers.good, None);
        book.progressing(&policy, first, now, c);
        let mut answer = [a, b, c];
        book.rank(&policy, now, &mut answer);
        assert_eq!(answer, [c, b, a]);
        book.progressing(&policy, second, now, b);
        book.progressing(&policy, first, now, c);
        assert_eq!(book.entries[&policy.host].peers.good, Some(b));
        assert!(fail(&mut book, second, b));
        assert_ne!(book.begin(&policy, now).unwrap().mode, first.mode);
        book.progressing(&policy, second, now, c);
        assert_eq!(book.entries[&policy.host].peers.good, None);
    }

    #[test]
    fn same_ticket_late_failure_preserves_newer_discord_progress_on_the_same_peer() {
        let now = Instant::now();
        let [a, b] = [1, 2].map(|n| SocketAddr::from(([1, 1, 1, n], 443)));
        for host in ["cdn.discordapp.com", "media.discordapp.net"] {
            let policy = route(host);
            let mut book = Learning::default();
            let ticket = book.begin(&policy, now).unwrap();
            let old = book.progressing(&policy, ticket, now, a).unwrap();
            let owner = book.progressing(&policy, ticket, now, a).unwrap();
            assert_ne!(old, owner);
            let failed = |id| Transport {
                peer: Some(a),
                hint_id: Some(id),
                received: 300 * 1024,
                ..Transport::default()
            };
            assert!(!book.finish(&policy, ticket, Outcome::Failure, now, failed(old)));
            let entry = &book.entries[&policy.host];
            assert_eq!(entry.attempt, ticket);
            assert_eq!(entry.peers.hint_id, Some(owner));
            assert_eq!(entry.media.recent.last().unwrap().hint, owner);
            let mut answer = [b, a];
            book.rank(&policy, now, &mut answer);
            assert_eq!(answer, [a, b]);
            assert!(book.finish(&policy, ticket, Outcome::Failure, now, failed(owner)));
            assert_eq!(book.entries[&policy.host].peers.failed, [a]);
            assert!(book.entries[&policy.host].media.recent.is_empty());
            book.rank(&policy, now, &mut answer);
            assert_eq!(answer, [b, a]);
        }
    }

    #[test]
    fn current_discord_failure_still_demotes_a_distinct_peer_or_a_short_transfer() {
        let now = Instant::now();
        let policy = route("cdn.discordapp.com");
        let [a, b] = [1, 2].map(|n| SocketAddr::from(([1, 1, 1, n], 443)));
        let mut book = Learning::default();
        let ticket = book.begin(&policy, now).unwrap();
        let first = book.progressing(&policy, ticket, now, a).unwrap();
        let owner = book.progressing(&policy, ticket, now, b).unwrap();
        let failure = |peer, hint_id, received| Transport {
            peer: Some(peer),
            hint_id,
            received,
            ..Transport::default()
        };
        assert!(book.finish(
            &policy,
            ticket,
            Outcome::Failure,
            now,
            failure(a, Some(first), 300 * 1024),
        ));
        let entry = &book.entries[&policy.host];
        assert_eq!(entry.peers.hint_id, Some(owner));
        assert_eq!(entry.peers.good, Some(b));
        assert_eq!(entry.peers.failed, [a]);
        let next = book.begin(&policy, now).unwrap();
        assert!(book.finish(
            &policy,
            next,
            Outcome::Failure,
            now,
            failure(b, None, 23_601)
        ));
        let peers = &book.entries[&policy.host].peers;
        assert_eq!(peers.good, None);
        assert_eq!(peers.failed, [a, b]);
    }

    #[test]
    fn late_owner_release_is_scoped_to_the_previous_media_ticket() {
        let now = Instant::now();
        let later = now + Duration::from_secs(2);
        let [a, b, c] = [1, 2, 3].map(|n| SocketAddr::from(([1, 1, 1, n], 443)));
        for host in ["cdn.discordapp.com", "media.discordapp.net"] {
            for early in [true, false] {
                let policy = route(host);
                let mut book = Learning::default();
                let first = book.begin(&policy, now).unwrap();
                book.progressing(&policy, first, now, a).unwrap();
                let owner = if early {
                    let owner = book.progressing(&policy, first, now, b).unwrap();
                    fail_peer(&mut book, &policy, now, c);
                    owner
                } else {
                    let hint = book.progressing(&policy, first, now, c).unwrap();
                    assert!(book.finish(
                        &policy,
                        first,
                        Outcome::Failure,
                        now,
                        large_transfer(c, hint)
                    ));
                    book.progressing(&policy, first, now, b).unwrap()
                };
                let (failed, healthy) = (c, a);
                let second = book.begin(&policy, now).unwrap();
                let expires = book.entries[host].expires;
                assert_eq!(book.resume_progress(&policy, first, later, healthy), None);
                assert_eq!(
                    book.record_outcome(
                        &policy,
                        first,
                        Outcome::Failure,
                        later,
                        large_transfer(b, owner),
                        false,
                    ),
                    Change::PreferenceReleased
                );
                assert_eq!(book.resume_progress(&policy, first, later, failed), None);
                assert_eq!(book.resume_progress(&policy, first, expires, healthy), None);
                let restored = book
                    .resume_progress(&policy, first, later, healthy)
                    .unwrap();
                assert_ne!(restored, owner);
                let entry = &book.entries[host];
                assert_eq!(entry.attempt, second);
                assert_eq!(entry.expires, expires);
                assert_eq!(entry.peers.failed, [failed]);
                assert!(entry.media.recent.is_empty());
            }
        }
    }

    #[test]
    fn only_a_failed_download_can_withdraw_its_own_stale_discord_hint() {
        let policy = route("cdn.discordapp.com");
        let now = Instant::now();
        let [a, b, c] = [1, 2, 3].map(|n| SocketAddr::from(([1, 1, 1, n], 443)));
        let fail = |book: &mut Learning, attempt, peer, hint_id| {
            book.finish(
                &policy,
                attempt,
                Outcome::Failure,
                now,
                Transport {
                    peer: Some(peer),
                    hint_id,
                    ..Transport::default()
                },
            )
        };
        for early in [true, false] {
            for confirmed in [true, false] {
                let mut book = Learning::default();
                let first = book.begin(&policy, now).unwrap();
                // Another download to the same address may have reported
                // progress first or may not have supplied a hint at all.
                let (owner, other) = if early {
                    let other = book.progressing(&policy, first, now, b);
                    let owner = book.progressing(&policy, first, now, b);
                    assert!(fail(&mut book, first, a, None));
                    (owner, other)
                } else {
                    assert!(fail(&mut book, first, a, None));
                    let owner = book.progressing(&policy, first, now, b);
                    let other = book.progressing(&policy, first, now, b);
                    assert!(other.is_none());
                    assert!(book.entries[&policy.host].media.recent.is_empty());
                    (owner, other)
                };
                assert!(owner.is_some());
                let second = book.begin(&policy, now).unwrap();
                assert_ne!(second, first);
                assert!(!fail(&mut book, first, b, other));
                assert_eq!(book.entries[&policy.host].peers.good, Some(b));
                // The hint must survive a second, unrelated ticket change.
                assert!(fail(&mut book, second, c, None));
                let current = book.begin(&policy, now).unwrap();
                assert_ne!(current, second);
                assert_eq!(current.mode, first.mode);
                if confirmed {
                    book.progressing(&policy, current, now, b);
                }
                assert!(!fail(&mut book, first, b, owner));
                let entry = &book.entries[&policy.host];
                assert_eq!(entry.peers.good, confirmed.then_some(b));
                assert!(entry.parallel_progress.is_none());
                assert_eq!(entry.peers.failed, [a, c]);
                assert_eq!(entry.attempt, current);
            }
        }
    }

    #[test]
    fn failed_peer_only_affects_the_same_host_during_the_cooldown() {
        let now = Instant::now();
        let mut book = Learning::default();
        let policy = route("r1.googlevideo.com");
        let a = "1.1.1.1:443".parse().unwrap();
        let peer = Some(a);
        let attempt = book.begin(&policy, now).unwrap();
        assert!(book.finish(
            &policy,
            attempt,
            Outcome::Failure,
            now,
            Transport {
                peer,
                ..Default::default()
            }
        ));
        let b = "1.1.1.2:443".parse().unwrap();
        let c = "1.1.1.3:443".parse().unwrap();
        let ranked = |book: &mut Learning, host: &RoutePolicyResult, time: Instant| {
            let mut list = [a, b, c];
            book.rank(host, time, &mut list);
            list
        };
        assert_eq!(ranked(&mut book, &policy, now), [b, c, a]);
        assert_eq!(
            ranked(&mut book, &route("r2.googlevideo.com"), now),
            [a, b, c]
        );
        book.progressing(&policy, attempt, now, a);
        assert_eq!(ranked(&mut book, &policy, now), [b, c, a]);
        let current = book.begin(&policy, now).unwrap();
        book.progressing(&policy, current, now, c);
        assert_eq!(ranked(&mut book, &policy, now), [c, b, a]);
        let mut changed = [b];
        book.rank(&policy, now, &mut changed);
        assert_eq!(changed, [b]);
        assert!(book.finish(
            &policy,
            current,
            Outcome::Failure,
            now,
            Transport {
                peer: Some(c),
                ..Default::default()
            }
        ));
        assert_eq!(ranked(&mut book, &policy, now), [b, a, c]);
        assert_eq!(ranked(&mut book, &policy, now + DIRECT_RECHECK), [a, b, c]);
    }

    #[test]
    fn media_is_direct_first_and_rechecks_after_cooldown() {
        let now = Instant::now();
        let mut book = Learning::default();
        let policy = route("r1.googlevideo.com");
        let attempt = book.begin(&policy, now).unwrap();
        assert_eq!(attempt.mode, Mode::Plain);
        assert!(book.finish(
            &policy,
            attempt,
            Outcome::Failure,
            now,
            Transport::default()
        ));
        let local = book.begin(&policy, now).unwrap();
        assert_eq!(local.mode, Mode::Split64);
        assert!(!book.finish(&policy, local, Outcome::Progress, now, Transport::default()));
        assert_eq!(
            book.begin(&route("r2.googlevideo.com"), now).unwrap().mode,
            Mode::Plain
        );
        assert_eq!(
            book.begin(&policy, now + DIRECT_RECHECK).unwrap().mode,
            Mode::Plain
        );
        assert!(book.begin(&route("github.com"), now).is_none());
        assert!(book.begin(&route("chatgpt.com"), now).is_none());
    }

    #[test]
    fn desktop_direct_churn_cannot_replace_live_discord_or_youtube_history() {
        let mut book = Learning::default();
        let now = Instant::now();
        let discord = route("gateway.discord.gg");
        let youtube = route("www.youtube.com");
        let a = book.begin(&discord, now).unwrap();
        let b = book.begin(&youtube, now).unwrap();
        let later = now + Duration::from_secs(1);
        for i in 0..CAPACITY {
            book.begin_scoped(&route(&format!("host{i}.example")), later, true)
                .unwrap();
        }
        assert_eq!(book.entries.len(), CAPACITY);
        book.begin(&route("cdn.discordapp.com"), later).unwrap();
        assert_eq!(book.begin(&discord, later), Some(a));
        assert_eq!(book.begin(&youtube, later), Some(b));

        let mut full = Learning::default();
        for i in 0..CAPACITY {
            full.begin(&route(&format!("r{i}.googlevideo.com")), now)
                .unwrap();
        }
        let one = route("one.example");
        assert!(full.begin_scoped(&one, later, true).is_none());
        assert_eq!(full.entries.len(), CAPACITY);
        assert!(full.begin_scoped(&one, now + MEMORY, true).is_some());
        assert_eq!(full.entries.len(), 1);
    }

    #[test]
    fn bounded_and_evicted_connections_cannot_repopulate() {
        let mut book = Learning::default();
        let now = Instant::now();
        let host = route("one.example");
        let first = book.begin(&host, now).unwrap();
        for n in 0..CAPACITY {
            book.begin(
                &route(&format!("host{n}.example")),
                now + Duration::from_secs(1),
            );
        }
        assert_eq!(book.entries.len(), CAPACITY);
        assert!(!book.finish(
            &host,
            first,
            Outcome::Failure,
            now + Duration::from_secs(2),
            Transport::default()
        ));
        assert_ne!(
            book.begin(&host, now + Duration::from_secs(3)).unwrap(),
            first
        );
    }
}
