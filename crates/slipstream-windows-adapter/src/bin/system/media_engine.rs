//! Internal x64 qualification. Only an owned, exclusively bound connection
//! to a verified Discord peer is eligible. Media selection and the single
//! gateway diagnostic are separate. No generic filter or URL input.
#[cfg(not(test))]
use crate::driver;
mod continuity;
mod flight;
pub(super) mod foreground;
pub(crate) mod media_owners;
mod origins;
pub(crate) use origins::DiscordOrigins;
mod schedule;
mod voice;
pub(crate) mod voice_start;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Trial {
    Original,
    Flight,
}
#[cfg(not(test))]
mod native;
#[cfg(not(test))]
mod observe;
#[cfg(not(test))]
mod owner;
#[cfg(all(windows, target_arch = "x86_64"))]
mod paired;
#[cfg(not(test))]
mod stage;
#[cfg(not(test))]
pub(super) use native::{begin_desktop_media, compare, lifecycle, select, SessionLink, Verified};
#[cfg(not(test))]
pub(super) fn guard(dir: &std::path::Path) -> std::io::Result<()> {
    owner::guard(dir)
}

use crate::{media_check::Site, media_series::Sample};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4},
};
// Use only the DNS answer of one fixed site, never a subnet or a
// configured list. Reject unusable or oversized sets without truncation.
const MAX_MEDIA_PEERS: usize = 8;

pub(crate) fn peers(mut addresses: Vec<SocketAddrV4>) -> io::Result<Vec<SocketAddrV4>> {
    addresses.sort_unstable();
    addresses.dedup();
    if !(1..=MAX_MEDIA_PEERS).contains(&addresses.len())
        || addresses
            .iter()
            .any(|a| a.port() != 443 || !crate::public_ip(*a.ip()))
    {
        return Err(io::Error::other("Unexpected Discord media DNS scope"));
    }
    Ok(addresses)
}

#[test]
fn desktop_dns_requires_the_whole_valid_set_independent_of_order() {
    let a = SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 443);
    let b = SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 443);
    assert_eq!(peers(vec![b, a, b]).unwrap(), vec![a, b]);
    for invalid in [
        vec![],
        vec![a, SocketAddrV4::new(*b.ip(), 8443)],
        vec![a, SocketAddrV4::new(Ipv4Addr::LOCALHOST, 443)],
        (1..=9)
            .map(|i| SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, i), 443))
            .collect(),
    ] {
        assert!(peers(invalid).is_err());
    }
}

pub(crate) type Endpoint = (Site, SocketAddrV4);

// Only the route table can collapse two sites on the same address.
// Keep each site's DNS validation and transfer evidence independent.
pub(crate) fn routes_for(endpoints: &[Endpoint]) -> io::Result<Vec<SocketAddrV4>> {
    if !(1..=16).contains(&endpoints.len()) || endpoints.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(io::Error::other("Unexpected Discord media endpoint set"));
    }
    let mut routes = Vec::with_capacity(endpoints.len());
    for site in endpoints.chunk_by(|a, b| a.0 == b.0) {
        routes.extend(peers(site.iter().map(|&(_, peer)| peer).collect())?);
    }
    routes.sort_unstable();
    routes.dedup();
    Ok(routes)
}

// Creating Wintun and installing its routes can still trigger a Windows
// network change in a newly opened browser after the IP is preferred.
// Delay only the external readiness marker, never traffic or teardown.
pub(super) struct DesktopReady {
    start: std::time::Instant,
    address: Ipv4Addr,
    sent: bool,
}

impl DesktopReady {
    pub(super) fn new(start: std::time::Instant, address: Ipv4Addr) -> Self {
        Self {
            start,
            address,
            sent: false,
        }
    }

    pub(super) fn tick(
        &mut self,
        now: std::time::Instant,
        recheck: impl FnOnce() -> io::Result<()>,
        mut output: impl io::Write,
    ) -> io::Result<bool> {
        if self.sent || now.saturating_duration_since(self.start) < Duration::from_millis(3200) {
            return Ok(false);
        }
        recheck()?;
        writeln!(output, "Adaptive desktop ready {}", self.address)?;
        output.flush()?;
        self.sent = true;
        Ok(true)
    }
}

// Each pair is ordered [login, gateway]. Connections include ordinary
// sockets, but only handoffs contribute to the reply byte counters.
pub(super) struct OriginEvidence {
    pub(super) trial: crate::OriginTrial,
    pub(super) connections: [u64; 2],
    pub(super) handoffs: [u64; 2],
    pub(super) delivered: [u64; 2],
}

impl OriginEvidence {
    // Report the first missing observation for each origin independently.
    fn failures(self) -> [Option<&'static str>; 2] {
        use crate::OriginTrial;
        let [login, gateway] = self.connections;
        let [login_handoffs, gateway_handoffs] = self.handoffs;
        let [login_bytes, gateway_bytes] = self.delivered;
        let login_failure = match self.trial {
            _ if login == 0 => Some("Missing login connection."),
            OriginTrial::Desktop | OriginTrial::Foreground if login_handoffs == 0 => {
                Some("Missing login handoff.")
            }
            OriginTrial::Desktop | OriginTrial::Foreground if login_bytes == 0 => {
                Some("No login handoff reply bytes.")
            }
            _ => None,
        };
        let gateway_failure = match self.trial {
            _ if gateway == 0 => Some("Missing gateway connection."),
            OriginTrial::Ordinary => None,
            _ if gateway_handoffs == 0 => Some("Missing gateway handoff."),
            _ if gateway_handoffs > 1 => Some("Multiple gateway handoffs."),
            _ if gateway_bytes == 0 => Some("No gateway handoff reply bytes."),
            _ => None,
        };
        [login_failure, gateway_failure]
    }
}

// This verdict is produced only after the pump and any session worker
// have stopped. A transport failure must still fail the trial, but it
// cannot undo an independently verified shutdown.
pub(super) struct DesktopVerdict(io::Result<String>);

impl DesktopVerdict {
    pub(super) fn from_counts(
        (delivery, enough): (String, bool),
        (tcp, local, discord, geo): (u64, u64, u64, u64),
        origins: Option<OriginEvidence>,
        errors: u64,
    ) -> Self {
        let report = format!("{delivery}Adaptive desktop TCP {tcp} local {local} Discord {discord} Geph {geo} relay errors {errors}");
        let failures = origins.map_or([None; 2], OriginEvidence::failures);
        if failures != [None; 2]
            || discord == 0
            || local < discord
            || tcp < local
            || geo != 0
            || !enough
            || errors != 0
        {
            let mut reasons = String::new();
            for failure in failures.into_iter().flatten() {
                reasons.push_str(failure);
                reasons.push(' ');
            }
            if !enough {
                reasons.push_str("Insufficient media traffic to verify both sites. ");
            }
            return Self(Err(io::Error::other(format!("{reasons}{report}"))));
        }
        Self(Ok(report))
    }

    pub(super) fn check(self) -> io::Result<String> {
        self.0
    }

    // Only the original owner can compare the routes to the saved baseline.
    // A later process can inspect a link but cannot reconstruct these results.
    pub(super) fn session_summary(
        verdict: Option<&Self>,
        cleanup: Option<&io::Result<()>>,
        routes: &io::Result<()>,
        mut out: impl io::Write,
    ) -> io::Result<()> {
        let relay = match verdict {
            Some(Self(Ok(_))) => "passed",
            Some(Self(Err(_))) => "failed",
            None => "incomplete",
        };
        let link = match cleanup {
            Some(Ok(())) => "verified",
            Some(Err(_)) => "unconfirmed",
            None => "not checked",
        };
        let baseline = if routes.is_ok() {
            "verified"
        } else {
            "unconfirmed"
        };
        writeln!(
            out,
            "Discord relay checks {relay}. Wintun cleanup {link}. Original IPv4 routes {baseline}."
        )?;
        // A successful delivery report normally goes to stdout only after
        // all checks pass. Preserve it as a diagnostic on cleanup failure.
        if !matches!(cleanup, Some(Ok(()))) || routes.is_err() {
            if let Some(Self(Ok(report))) = verdict {
                writeln!(out, "{report}")?;
            }
        }
        Ok(())
    }
}

// Publish the original verified public destinations only. In particular
// the sum for a site cannot prove delivery on its preferred address.
pub(super) fn delivery_report(
    sites: &[Site],
    peers: impl Iterator<Item = (Endpoint, u64)>,
) -> io::Result<(String, bool)> {
    use std::fmt::Write as _;
    let mut totals = std::collections::BTreeMap::new();
    let mut report = String::new();
    for ((site, peer), bytes) in peers {
        let total = totals.entry(site).or_insert(0_u64);
        *total = total.checked_add(bytes).ok_or(io::ErrorKind::InvalidData)?;
        if sites.len() > 1 {
            writeln!(
                report,
                "Adaptive desktop peer {} {} {bytes}",
                label(site),
                peer.ip()
            )
            .map_err(io::Error::other)?;
        }
    }
    if sites.is_empty() || !totals.keys().eq(sites) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut enough = true;
    for (site, bytes) in totals {
        enough &= bytes >= crate::media_check::SIZE as u64;
        writeln!(report, "Adaptive desktop delivery {} {bytes}", label(site))
            .map_err(io::Error::other)?;
    }
    Ok((report, enough))
}

fn label(site: Site) -> &'static str {
    match site {
        Site::Cdn => "CDN",
        Site::Mirror => "Mirror",
    }
}

// A failed qualification still requires every owner's post-check.
// Preserve a concrete error from either leg, including cleanup failures.
fn finish_batch<T>(results: Vec<io::Result<T>>, checked: io::Result<()>) -> io::Result<Vec<T>> {
    let mut values = Vec::new();
    let mut failures = Vec::new();
    for result in results {
        match result {
            Ok(value) => values.push(value),
            Err(error) => failures.push(error),
        }
    }
    if let Err(error) = checked {
        failures.push(error);
    }
    match failures.len() {
        0 => Ok(values),
        // A shared stop can interrupt both lanes and the final check.
        // Preserve the bare signal for finish_request. Never suppress
        // a wrapped interruption, an OS error or a cleanup failure.
        1 => Err(failures.remove(0)),
        _ if failures.iter().all(continuity::is_stop) => Err(failures.remove(0)),
        _ => Err(io::Error::new(
            failures[0].kind(),
            failures
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", "),
        )),
    }
}

#[test]
fn qualification_retains_sibling_and_cleanup_errors() {
    let error = finish_batch::<()>(
        vec![Err(io::Error::other("A")), Err(io::Error::other("B"))],
        Err(io::Error::other("cleanup")),
    )
    .unwrap_err();
    assert_eq!(error.to_string(), "A, B, cleanup");
    assert!(finish_batch(vec![Ok(1)], Err(io::Error::other("cleanup"))).is_err());
    assert_eq!(
        finish_batch(vec![Ok(1), Ok(2)], Ok(())).unwrap(),
        vec![1, 2]
    );
}

// A successful ordinary transfer is a decision, not a missing entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Decision {
    Relay,
    Engine(Trial),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ProbePlan {
    head_start: Duration,
    trials: [Trial; 2],
}

impl Default for ProbePlan {
    fn default() -> Self {
        Self {
            head_start: Duration::from_millis(650),
            trials: [Trial::Flight, Trial::Original],
        }
    }
}

// A stream may outlive the measurement that admitted it. Share only this
// one-way signal, never an address-based invalidation of a newer result.
#[derive(Clone, Debug, Default)]
pub(crate) struct ProofHealth(std::sync::Arc<AtomicBool>);

impl ProofHealth {
    pub(crate) fn retire(&self) {
        self.0.store(true, Ordering::Release);
    }

    fn retired(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

struct Proof {
    endpoint: Endpoint,
    decision: Decision,
    elapsed: Duration,
    completed_at: Instant,
    health: ProofHealth,
}

#[derive(Default)]
struct Strategies {
    // At most eight peers per site. Keep one result per endpoint in
    // response order, even when parallel checks finish cleanup out of order.
    verified: Vec<Proof>,
}

impl Strategies {
    #[cfg(test)]
    fn record(&mut self, endpoint: Endpoint, selected: Option<Trial>, elapsed: Duration) {
        self.record_at(endpoint, selected, elapsed, Instant::now());
    }

    fn record_at(
        &mut self,
        endpoint: Endpoint,
        selected: Option<Trial>,
        elapsed: Duration,
        completed_at: Instant,
    ) {
        if let Some(i) = self.verified.iter().position(|p| p.endpoint == endpoint) {
            if self.verified[i].completed_at > completed_at {
                return;
            }
            self.verified.remove(i);
        }
        let index = self
            .verified
            .partition_point(|p| p.completed_at <= completed_at);
        self.verified.insert(
            index,
            Proof {
                endpoint,
                decision: selected.map_or(Decision::Relay, Decision::Engine),
                elapsed,
                completed_at,
                health: ProofHealth::default(),
            },
        );
    }

    // Only durations of successful transfers participate. Ties prefer
    // ordinary delivery, then a stable peer regardless of resolver order.
    fn preferred(&self, site: Site) -> Option<SocketAddrV4> {
        self.verified
            .iter()
            .filter(|p| p.endpoint.0 == site && !p.health.retired())
            .map(|p| (p.elapsed, p.decision != Decision::Relay, p.endpoint.1))
            .min()
            .map(|(_, _, peer)| peer)
    }

    // An earlier peer can shorten the search, never certify a sibling.
    // Count one vote per verified address within this exact name and
    // uplink. The table is discarded when this trial ends or fails.
    fn plan(&self, site: Site) -> ProbePlan {
        let mut plan = ProbePlan::default();
        let mut votes = [0usize; 2];
        let mut ordinary = false;
        let mut fastest = [Duration::MAX; 2];
        let mut recent = [Decision::Relay; 2];
        for &Proof {
            endpoint: (s, _),
            decision,
            elapsed,
            ..
        } in self.verified.iter().filter(|p| !p.health.retired())
        {
            if s != site {
                continue;
            }
            recent = [recent[1], decision];
            let slot = match decision {
                Decision::Relay => {
                    ordinary = true;
                    continue;
                }
                Decision::Engine(Trial::Flight) => 0,
                Decision::Engine(Trial::Original) => 1,
            };
            votes[slot] += 1;
            fastest[slot] = fastest[slot].min(elapsed);
        }
        let score = |i: usize| (votes[i], std::cmp::Reverse(fastest[i]));
        // Two fresh complete transfers on distinct peers outweigh even
        // a faster historical majority. A relay win breaks the streak.
        let original_first = match recent {
            [Decision::Engine(a), Decision::Engine(b)] if a == b => a == Trial::Original,
            _ => score(1) > score(0),
        };
        if original_first {
            plan.trials.reverse();
        }
        // Only accelerate when two different addresses agree and no
        // ordinary transfer has won. The ordinary socket stays in the race.
        if !ordinary && votes[0].min(votes[1]) == 0 && votes[0].max(votes[1]) >= 2 {
            plan.head_start = fastest[0]
                .min(fastest[1])
                .clamp(Duration::from_millis(125), plan.head_start);
        }
        plan
    }

    fn proof(&self, endpoint: Endpoint) -> Option<&Proof> {
        self.verified
            .iter()
            .find(|proof| proof.endpoint == endpoint)
    }

    fn decision(&self, endpoint: Endpoint) -> Option<Decision> {
        self.proof(endpoint)
            .filter(|p| !p.health.retired())
            .map(|proof| proof.decision)
    }

    // Check ordinary and driver-backed choices at the same boundary.
    // No implicit fallthrough from a missing or expired proof to Relay.
    fn admit(
        &self,
        endpoint: Endpoint,
        selected_index: u32,
        current_index: u32,
        oldest: Instant,
        now: Instant,
    ) -> io::Result<Decision> {
        if current_index != selected_index
            || elapsed_since(oldest, now).is_none_or(|age| age >= SELECTION_LIFETIME)
        {
            return Err(io::Error::other("Expired or mismatched media result"));
        }
        self.decision(endpoint)
            .ok_or_else(|| io::Error::other("Unverified Discord peer"))
    }

    fn all_relay(&self, endpoints: &[Endpoint]) -> io::Result<bool> {
        let mut peers: Vec<_> = self.verified.iter().map(|p| p.endpoint).collect();
        peers.sort_unstable();
        if peers.is_empty() || peers != endpoints {
            return Err(io::Error::other("Incomplete public media selection"));
        }
        Ok(self.verified.iter().all(|p| p.decision == Decision::Relay))
    }
}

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
    fn tcp<'a>(&self, index: u32, p: &'a [u8], inbound: bool) -> Option<(&'a [u8], &'a [u8])> {
        let (src, dst) = if inbound {
            (self.peer, self.local)
        } else {
            (self.local, self.peer)
        };
        if index != self.index
            || p.len() < 40
            || p[0] >> 4 != 4
            || p[9] != 6
            || u16::from_be_bytes([p[2], p[3]]) as usize != p.len()
            || u16::from_be_bytes([p[6], p[7]]) & 0x3fff != 0
            || p[12..16] != src.ip().octets()
            || p[16..20] != dst.ip().octets()
        {
            return None;
        }
        let h = (p[0] as usize & 15) * 4;
        if h < 20 || h + 20 > p.len() {
            return None;
        }
        let tcp = &p[h..];
        let t = (tcp[12] as usize >> 4) * 4;
        if tcp[..2] != src.port().to_be_bytes()
            || tcp[2..4] != dst.port().to_be_bytes()
            || t < 20
            || t > tcp.len()
        {
            return None;
        }
        Some(tcp.split_at(t))
    }
    fn matches(&self, index: u32, p: &[u8], prefix: &[u8]) -> bool {
        self.tcp(index, p, false).is_some_and(|(tcp, payload)| {
            tcp[13] & 7 == 0 && !prefix.is_empty() && payload == prefix
        })
    }
    fn inbound_filter(&self) -> String {
        format!("inbound and !loopback and !impostor and ip and tcp and ifIdx == {} and ip.SrcAddr == {} and tcp.SrcPort == 443 and ip.DstAddr == {} and tcp.DstPort == {}",self.index,self.peer.ip(),self.local.ip(),self.local.port())
    }
}

#[derive(Clone, Copy)]
struct Tail {
    missing: u32,
    left: u32,
    right: u32,
}

// RFC 2018 section 3. Only the exact out-of-order range in the first
// SACK block counts. A plain duplicate ACK alone proves no delivery.
fn confirms_tail(tcp: &[u8], missing: u32, left: u32, right: u32) -> bool {
    if tcp.len() < 20
        || usize::from(tcp[12] >> 4) * 4 != tcp.len()
        || tcp[13] & 0x17 != 0x10
        || tcp[8..12] != missing.to_be_bytes()
    {
        return false;
    }
    let mut options = &tcp[20..];
    while let Some(&kind) = options.first() {
        match kind {
            0 => return false,
            1 => {
                options = &options[1..];
                continue;
            }
            _ => {}
        }
        let Some(&len) = options.get(1) else {
            return false;
        };
        let len = usize::from(len);
        if len < 2 || len > options.len() {
            return false;
        }
        if kind == 5 {
            return len >= 10
                && (len - 2) % 8 == 0
                && options[2..6] == left.to_be_bytes()
                && options[6..10] == right.to_be_bytes();
        }
        options = &options[len..];
    }
    false
}

// Store sequence intervals only, never packet contents. Arrival order can
// differ from TCP order and the sequence number can wrap during a transfer.
#[derive(Default)]
struct Ingress {
    expected: Option<Tail>,
    tail_sack: bool,
    controls: usize,
    rst: bool,
    fin: bool,
    data: Vec<(u32, u32)>,
}
impl Ingress {
    fn observe(&mut self, flow: &Flow, index: u32, packet: &[u8]) -> io::Result<()> {
        let (tcp, payload) = flow
            .tcp(index, packet, true)
            .ok_or(io::ErrorKind::InvalidData)?;
        self.rst |= tcp[13] & 4 != 0;
        self.fin |= tcp[13] & 1 != 0;
        if payload.is_empty() {
            self.controls += 1;
            if let Some(tail) = self.expected {
                self.tail_sack |= confirms_tail(tcp, tail.missing, tail.left, tail.right);
            }
        } else {
            let seq = u32::from_be_bytes(tcp[4..8].try_into().unwrap());
            self.data.push((seq, payload.len() as u32));
        }
        Ok(())
    }

    fn summary(&self) -> String {
        let start = self.data.first().map_or(0, |p| p.0);
        let mut spans: Vec<_> = self
            .data
            .iter()
            .map(|&(seq, len)| {
                let lo = i64::from(seq.wrapping_sub(start) as i32);
                (lo, lo + i64::from(len))
            })
            .collect();
        spans.sort_unstable();
        let mut end = spans.first().map_or(0, |p| p.0);
        let (mut unique, mut overlap, mut gaps) = (0, 0, 0);
        for (lo, hi) in spans {
            gaps += (lo - end).max(0);
            overlap += (hi.min(end) - lo).max(0);
            unique += (hi - end.max(lo)).max(0);
            end = end.max(hi);
        }
        format!("Inbound data={} control={} unique_bytes={unique} overlap_bytes={overlap} gap_bytes={gaps} fin={} rst={} tail_sack={}",self.data.len(),self.controls,self.fin,self.rst,self.tail_sack)
    }
}

fn adjacent(first: u32, len: usize, next: u32) -> bool {
    (1..=1460).contains(&len) && first.wrapping_add(len as u32) == next
}

#[derive(Clone, Copy, Debug)]
pub(super) enum HelloOrigin {
    Media(Site),
    OuterGateway,
    OuterLogin,
}

impl From<Site> for HelloOrigin {
    fn from(site: Site) -> Self {
        Self::Media(site)
    }
}

// Check the fixed upper bound before spending the gateway trial. Delivery
// still verifies the negotiated segment size on the original connection.
pub(crate) fn validate_gateway_hello(record: &[u8]) -> io::Result<()> {
    first_write(record, 1460, HelloOrigin::OuterGateway).map(|_| ())
}

pub(crate) fn validate_login_hello(record: &[u8]) -> io::Result<()> {
    first_write(record, 1460, HelloOrigin::OuterLogin).map(|_| ())
}

// The diagnostic owns the whole record, including the TLS handshake.
fn first_write(record: &[u8], mss: usize, origin: impl Into<HelloOrigin>) -> io::Result<usize> {
    let bad = || io::Error::other("Unexpected Discord fixture ClientHello");
    if !matches!(record, [22, 3, 1..=3, _, _, 1, ..])
        || record.len() != 5 + u16::from_be_bytes([record[3], record[4]]) as usize
    {
        return Err(bad());
    }
    let name = match origin.into() {
        HelloOrigin::Media(site)
            if crate::tls::hello(&record[5..]).as_deref() == Some(site.host()) =>
        {
            site.host()
        }
        HelloOrigin::OuterGateway if crate::tls::outer_gateway_hello(record) => {
            "gateway.discord.gg"
        }
        HelloOrigin::OuterLogin if crate::tls::outer_login_hello(record) => "discord.com",
        _ => return Err(bad()),
    }
    .as_bytes();
    let mut offsets = record
        .windows(name.len())
        .enumerate()
        .filter(|(_, part)| *part == name);
    let at = offsets.next().ok_or_else(bad)?.0;
    if offsets.next().is_some() {
        return Err(bad());
    }
    // A TLS record can span multiple TCP segments. Bound each of the
    // two writes, and still verify the actual emitted TCP payloads.
    let limit = mss.min(1460);
    if record.len() > limit * 2 {
        return Err(io::Error::other(
            "ClientHello needs more than two TCP segments",
        ));
    }
    let lower = record.len().saturating_sub(limit).max(1);
    let upper = limit.min(record.len() - 1);
    Ok((at + name.len() / 2).clamp(lower, upper))
}

// Keep a handle only for this disposable probe. On cancellation or a
// truncated response, close our pending public GET promptly instead of
// routing while its socket is still waiting for a peer FIN. A successful
// response keeps normal TCP shutdown semantics.
struct PendingProbe(Option<socket2::Socket>);

impl PendingProbe {
    fn finish(mut self, result: io::Result<Sample>) -> io::Result<Sample> {
        if matches!(&result, Ok(sample) if sample.response.is_ok()) {
            self.0 = None;
        }
        result
    }
}

impl Drop for PendingProbe {
    fn drop(&mut self) {
        if let Some(socket) = &self.0 {
            let _ = socket.set_linger(Some(Duration::ZERO));
        }
    }
}

enum ProbePurpose {
    Comparison,
    Selection,
}

impl ProbePurpose {
    // Only the selector can move on from a transient TCP open failure.
    // A fixed comparison still requires the engine connection to open.
    async fn sample<T>(
        self,
        connect: impl std::future::Future<Output = io::Result<T>>,
        limit: std::time::Duration,
        connected: impl AsyncFnOnce(T) -> io::Result<super::media_series::Sample>,
    ) -> io::Result<super::media_series::Sample> {
        match self {
            Self::Selection => {
                super::media_series::ordinary_sample(connect, limit, connected).await
            }
            Self::Comparison => connected(tokio::time::timeout(limit, connect).await??).await,
        }
    }
}

type Selection = (Option<Trial>, Duration, Instant);

// Only this outcome means all measurements and cleanup completed normally
// without a verified body. Never classify OS or cleanup errors by their text.
#[derive(Debug)]
struct NoVerifiedSelection;

impl std::fmt::Display for NoVerifiedSelection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("No strategy verified the full public sticker")
    }
}

impl std::error::Error for NoVerifiedSelection {}

const SELECTION_LIFETIME: Duration = Duration::from_secs(36);

const TRIAL_WINDOW: Duration = Duration::from_secs(26);
const SETUP_WINDOW: Duration = SELECTION_LIFETIME.saturating_sub(TRIAL_WINDOW);

// Windows can round a sub-tick clock reversal to zero elapsed time.
// Check ordering before using a duration to admit a new transfer.
fn elapsed_since(start: Instant, now: Instant) -> Option<Duration> {
    (now >= start).then(|| now.duration_since(start))
}

// A verified ordinary transfer and one using an alternative have the
// same validity. Allow the full window only while every proof covers it.
fn remaining_setup(first: Instant, now: Instant) -> io::Result<Duration> {
    elapsed_since(first, now)
        .and_then(|age| SETUP_WINDOW.checked_sub(age))
        .filter(|remaining| !remaining.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "Expired public media selection"))
}

fn window_deadline(first: Instant, now: Instant) -> io::Result<Instant> {
    remaining_setup(first, now)?;
    Ok(now + TRIAL_WINDOW)
}

// The ordinary relay gets a head start. Only app-owned, independent
// public GETs may overlap. Once started, a driver probe must finish
// cleanup, even when the ordinary socket subsequently wins.
async fn choose_with_gate(
    relay: impl std::future::Future<Output = io::Result<Sample>>,
    mut measure: impl AsyncFnMut(Trial) -> io::Result<Sample>,
    plan: ProbePlan,
    active: &tokio::sync::Mutex<bool>,
) -> io::Result<Selection> {
    let mut relay = std::pin::pin!(relay);
    let mut pending = true;
    if let Ok(result) = tokio::time::timeout(plan.head_start, &mut relay).await {
        pending = false;
        let sample = result?;
        if sample.response.is_ok() {
            return Ok((None, sample.elapsed, sample.completed_at));
        }
    }
    for trial in plan.trials {
        // Waiting for another address to release its driver owns no
        // resources. A late ordinary winner can still leave the queue.
        let mut healthy = tokio::select! {
            biased;
            ordinary = &mut relay, if pending => {
                pending = false;
                let sample = ordinary?;
                if sample.response.is_ok() { return Ok((None, sample.elapsed, sample.completed_at)); }
                active.lock().await
            }
            guard = active.lock() => guard,
        };
        if !*healthy {
            // The owner reports the original error. A waiting sibling
            // was interrupted before it could start any driver work.
            return Err(io::ErrorKind::Interrupted.into());
        }
        *healthy = false;
        // From this point on always join the candidate, including its
        // cleanup, before accepting a late ordinary result or error.
        let mut candidate = std::pin::pin!(measure(trial));
        let result = tokio::select! {
            biased;
            ordinary = &mut relay, if pending => {
                pending = false;
                let measured = candidate.await?;
                *healthy = true;
                let sample = ordinary?;
                if sample.response.is_ok() { return Ok((None, sample.elapsed, sample.completed_at)); }
                measured
            }
            result = &mut candidate => {
                let measured = result?;
                *healthy = true;
                measured
            }
        };
        if result.response.is_ok() {
            return Ok((Some(trial), result.elapsed, result.completed_at));
        }
    }
    if pending {
        let sample = relay.await?;
        if sample.response.is_ok() {
            return Ok((None, sample.elapsed, sample.completed_at));
        }
    }
    Err(io::Error::other(NoVerifiedSelection))
}

// Even after dropping the probe, Windows can still report an active FIN.
// Wait only on a confirmed busy peer. An invalid table or changed route
// must abort without activating the adapter.
async fn wait_idle(
    check: impl FnMut() -> io::Result<()>,
    first: Instant,
    now: impl Fn() -> Instant,
) -> io::Result<()> {
    poll_idle(
        check,
        || remaining_setup(first, now()),
        Duration::from_millis(125),
    )
    .await
}

// Only the session checks all four sets again after opening the link.
// A busy probe socket may drain during setup, before any capture route.
// Return true only when that final check must also cover the busy peer.
async fn prepare_adapter(
    session: bool,
    mut check: impl FnMut() -> io::Result<()>,
    first: Instant,
    now: impl Fn() -> Instant,
) -> io::Result<bool> {
    if !session {
        wait_idle(check, first, now).await?;
        return Ok(false);
    }
    remaining_setup(first, now())?;
    let deferred = match check() {
        Ok(()) => false,
        Err(e) if e.kind() == io::ErrorKind::AddrInUse => true,
        Err(e) => return Err(e),
    };
    remaining_setup(first, now())?;
    Ok(deferred)
}

// The application can reconnect during the media-only measurements.
// Check the full activation scope while there are still zero trial routes.
// A route validation error, even AddrInUse, is never evidence of a busy TCP peer.
async fn session_idle(
    first: Instant,
    mut check_routes: impl FnMut() -> io::Result<()>,
    mut check_peers: impl FnMut() -> io::Result<()>,
    now: impl Fn() -> Instant,
) -> io::Result<u32> {
    let mut checks = 0;
    let mut last_busy = false;
    let result = wait_idle(
        || {
            // A subsequent route or TCP table error supersedes a busy sample.
            last_busy = false;
            check_routes().map_err(io::Error::other)?;
            checks += 1;
            let snapshot = check_peers();
            last_busy = matches!(&snapshot, Err(e) if e.kind() == io::ErrorKind::AddrInUse);
            snapshot
        },
        first,
        now,
    )
    .await;
    if last_busy && matches!(&result, Err(e) if e.kind() == io::ErrorKind::TimedOut) {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "Discord destination busy at the last check before selection expired. \
             No trial routes added. Quit Discord before the next check and wait for the start prompt.",
        ));
    }
    result?;
    Ok(checks)
}

fn cancelled(cancel: &AtomicBool) -> io::Result<()> {
    if cancel.load(Ordering::Relaxed) {
        return Err(io::ErrorKind::Interrupted.into());
    }
    Ok(())
}

async fn interruptible<T>(
    cancel: &AtomicBool,
    task: impl std::future::Future<Output = io::Result<T>>,
) -> io::Result<T> {
    cancelled(cancel)?;
    tokio::select! {
        result = task => result,
        _ = async {
            while !cancel.load(Ordering::Relaxed) {
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
        } => Err(io::ErrorKind::Interrupted.into()),
    }
}

// Windows can request console close while the unrouted adapter is live.
// Never spend the cleanup interval waiting for DNS. The earlier route
// snapshot may have changed during the lookup, even on a matching answer.
pub(super) async fn confirm_session_routes(
    cancel: &AtomicBool,
    answers: impl std::future::Future<Output = io::Result<()>>,
    before_routes: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    interruptible(cancel, answers).await?;
    cancelled(cancel)?;
    before_routes()?;
    cancelled(cancel)
}

// After the idle snapshot, avoid two sequential DNS waits while a client
// could reconnect. Both checks share the original selection cutoff.
pub(super) async fn recheck_session(
    first: Instant,
    expected_media: &[Endpoint],
    expected_origins: &DiscordOrigins,
    media: impl std::future::Future<Output = io::Result<Vec<Endpoint>>>,
    origins: impl std::future::Future<Output = io::Result<DiscordOrigins>>,
) -> io::Result<()> {
    remaining_setup(first, Instant::now())?;
    let (fresh_media, fresh_origins) =
        tokio::time::timeout_at((first + SETUP_WINDOW).into(), async {
            tokio::try_join!(media, origins)
        })
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "Discord address checks exceeded the media selection deadline",
            )
        })??;
    remaining_setup(first, Instant::now())?;
    if fresh_media != expected_media || &fresh_origins != expected_origins {
        return Err(io::Error::other(
            "Desktop media endpoints changed or expired",
        ));
    }
    Ok(())
}

// During a desktop reconnect the original gateway can stay busy until
// its connection attempt times out. Wait before any driver or probe exists.
// This budget cannot refresh a selection or extend the actual trial.
pub(super) const APPLICATION_PREFLIGHT: Duration = Duration::from_secs(32);

pub(super) async fn application_idle<T>(
    check: impl FnMut() -> io::Result<T>,
    start: Instant,
    now: impl Fn() -> Instant,
) -> io::Result<T> {
    poll_idle(
        check,
        || {
            elapsed_since(start, now())
                .and_then(|elapsed| APPLICATION_PREFLIGHT.checked_sub(elapsed))
                .filter(|remaining| !remaining.is_zero())
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::TimedOut,
                        "Discord destinations did not become idle before preflight expired",
                    )
                })
        },
        Duration::from_millis(250),
    )
    .await
}

async fn poll_idle<T>(
    mut check: impl FnMut() -> io::Result<T>,
    remaining: impl Fn() -> io::Result<Duration>,
    interval: Duration,
) -> io::Result<T> {
    loop {
        remaining()?;
        match check() {
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => {
                tokio::time::sleep(remaining()?.min(interval)).await;
            }
            Err(e) => return Err(e),
            Ok(result) => {
                remaining()?;
                return Ok(result);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(last: u8) -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, last), 443)
    }

    #[tokio::test(flavor = "current_thread")]
    async fn session_idle_drains_a_late_origin_without_renewing_the_selection() {
        let first = Instant::now();
        let mut routes = 0;
        let mut peers = 0;
        let busy = || io::Error::from(io::ErrorKind::AddrInUse);
        let checks = session_idle(
            first,
            || {
                routes += 1;
                Ok(())
            },
            || {
                peers += 1;
                if peers == 1 {
                    Err(busy())
                } else {
                    Ok(())
                }
            },
            || first + Duration::from_secs(6),
        )
        .await
        .unwrap();
        assert_eq!((checks, routes, peers), (2, 2, 2));

        // A bad route does not enter the busy retry loop. A successful
        // read at the proof boundary must not authorize a new window.
        assert!(session_idle(first, || Err(busy()), || panic!(), || first)
            .await
            .is_err());
        let clock = std::cell::Cell::new(first);
        let err = session_idle(
            first,
            || Ok(()),
            || {
                clock.set(first + SELECTION_LIFETIME - TRIAL_WINDOW);
                Ok(())
            },
            || clock.get(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn session_idle_distinguishes_a_busy_peer_from_other_timeouts() {
        let first = Instant::now();
        let end = first + SELECTION_LIFETIME - TRIAL_WINDOW;
        let now = std::cell::Cell::new(end - Duration::from_millis(1));
        let busy = session_idle(
            first,
            || Ok(()),
            || {
                now.set(end);
                Err(io::ErrorKind::AddrInUse.into())
            },
            || now.get(),
        )
        .await
        .unwrap_err();
        assert_eq!(busy.kind(), io::ErrorKind::TimedOut);
        assert!(busy.to_string().contains("busy at the last check"));

        let expired = session_idle(first, || panic!(), || panic!(), || end)
            .await
            .unwrap_err();
        assert_eq!(expired.to_string(), "Expired public media selection");
        for step in ["route", "table", "idle"] {
            let mut reads = 0;
            now.set(end - Duration::from_millis(1));
            let error = session_idle(
                first,
                || {
                    reads += 1;
                    if step == "route" && reads > 1 {
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "route"));
                    }
                    Ok(())
                },
                || {
                    if now.get() < end - Duration::from_micros(500) {
                        now.set(end - Duration::from_micros(500));
                        return Err(io::ErrorKind::AddrInUse.into());
                    }
                    if step == "table" {
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "table"));
                    }
                    now.set(end);
                    Ok(())
                },
                || now.get(),
            )
            .await
            .unwrap_err();
            assert_eq!(
                error.to_string(),
                if step == "idle" {
                    "Expired public media selection"
                } else {
                    step
                }
            );
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn session_close_interrupts_pending_dns_before_routes() {
        let cancel = AtomicBool::new(false);
        let wait = confirm_session_routes(
            &cancel,
            async {
                cancel.store(true, Ordering::Relaxed);
                std::future::pending().await
            },
            || panic!("routing check after cancellation"),
        );
        let error = tokio::time::timeout(Duration::from_secs(1), wait)
            .await
            .expect("pending DNS blocked teardown")
            .unwrap_err();
        assert!(continuity::is_stop(&error));

        let stopped = confirm_session_routes(
            &cancel,
            async { panic!("started DNS after stop") },
            || panic!(),
        )
        .await
        .unwrap_err();
        assert!(continuity::is_stop(&stopped));
        cancel.store(false, Ordering::Relaxed);
        let race = confirm_session_routes(
            &cancel,
            async {
                cancel.store(true, Ordering::Relaxed);
                Ok(())
            },
            || panic!("cancelled during DNS"),
        )
        .await
        .unwrap_err();
        assert!(continuity::is_stop(&race));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn session_rechecks_the_route_table_after_matching_dns() {
        let cancel = AtomicBool::new(false);
        let changed = std::cell::Cell::new(false);
        let result = confirm_session_routes(
            &cancel,
            async {
                changed.set(true);
                Ok(())
            },
            || {
                assert!(changed.get());
                Err(io::Error::other("routes changed during startup"))
            },
        )
        .await;
        assert_eq!(
            result.unwrap_err().to_string(),
            "routes changed during startup"
        );
        let bad_dns = confirm_session_routes(
            &cancel,
            async { Err(io::Error::other("changed DNS")) },
            || panic!(),
        )
        .await;
        assert_eq!(bad_dns.unwrap_err().to_string(), "changed DNS");
        confirm_session_routes(&cancel, async { Ok(()) }, || Ok(()))
            .await
            .unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn session_recheck_requires_both_fresh_answers_under_one_deadline() {
        use std::future::{pending, ready};
        let media = vec![(Site::Cdn, address(1))];
        let origins = DiscordOrigins::new(vec![address(2)], vec![address(3)]).unwrap();
        let first = Instant::now();
        let barrier = tokio::sync::Barrier::new(2);
        recheck_session(
            first,
            &media,
            &origins,
            async {
                barrier.wait().await;
                Ok(media.clone())
            },
            async {
                barrier.wait().await;
                Ok(origins.clone())
            },
        )
        .await
        .unwrap();
        for (changed, other) in [
            (vec![(Site::Cdn, address(4))], origins.clone()),
            (
                media.clone(),
                origins.clone().with_updater(vec![address(2)]).unwrap(),
            ),
            (
                media.clone(),
                DiscordOrigins::new(vec![address(3)], vec![address(2)]).unwrap(),
            ),
        ] {
            assert!(recheck_session(
                first,
                &media,
                &origins,
                ready(Ok(changed)),
                ready(Ok(other))
            )
            .await
            .is_err());
        }

        let almost = Instant::now() - SETUP_WINDOW + Duration::from_millis(15);
        let err = recheck_session(
            almost,
            &media,
            &origins,
            pending(),
            ready(Ok(origins.clone())),
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        let expired = Instant::now() - SETUP_WINDOW;
        let err = recheck_session(expired, &media, &origins, async { panic!() }, async {
            panic!()
        })
        .await
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn session_adapter_setup_overlaps_only_a_confirmed_busy_peer() {
        let first = Instant::now();
        let before = first + Duration::from_millis(7500);
        let after = before + Duration::from_millis(1450);
        let busy = || Err(io::ErrorKind::AddrInUse.into());
        let mut calls = 0;
        let deferred = prepare_adapter(
            true,
            || {
                calls += 1;
                if calls == 1 {
                    busy()
                } else {
                    Ok(())
                }
            },
            first,
            || before,
        )
        .await
        .unwrap();
        assert_eq!((deferred, calls), (true, 1));
        // A 1.1 s FIN drain finishes during the 1.45 s adapter setup.
        // Doing them serially cannot leave a full window under this proof.
        assert!(window_deadline(first, after + Duration::from_millis(1100)).is_err());
        let checks = session_idle(first, || Ok(()), || Ok(()), || after)
            .await
            .unwrap();
        assert_eq!(checks, 1);
        assert_eq!(window_deadline(first, after).unwrap(), after + TRIAL_WINDOW);
        assert!(!prepare_adapter(true, || Ok(()), first, || before)
            .await
            .unwrap());
        let error = prepare_adapter(
            true,
            || Err(io::ErrorKind::InvalidData.into()),
            first,
            || before,
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        let clock = std::cell::Cell::new(before);
        let expired = prepare_adapter(
            true,
            || {
                clock.set(first + SELECTION_LIFETIME - TRIAL_WINDOW);
                busy()
            },
            first,
            || clock.get(),
        )
        .await
        .unwrap_err();
        assert_eq!(expired.kind(), io::ErrorKind::TimedOut);
        let mut attempts = 0;
        assert!(!prepare_adapter(
            false,
            || {
                attempts += 1;
                if attempts == 1 {
                    busy()
                } else {
                    Ok(())
                }
            },
            first,
            || before
        )
        .await
        .unwrap());
        assert_eq!(attempts, 2);
    }

    #[test]
    fn desktop_session_outcomes_preserve_independent_results() {
        let pass = DesktopVerdict(Ok("transfer details".into()));
        let fail = DesktopVerdict(Err(io::Error::other("transfer error")));
        let ok = Ok(());
        let timeout = Err(io::Error::from(io::ErrorKind::TimedOut));
        let summarize = |verdict, cleanup, routes| {
            let mut out = Vec::new();
            DesktopVerdict::session_summary(verdict, cleanup, routes, &mut out).unwrap();
            String::from_utf8(out).unwrap()
        };
        assert_eq!(
            summarize(Some(&pass), Some(&timeout), &ok),
            "Discord relay checks passed. Wintun cleanup unconfirmed. Original IPv4 routes verified.
transfer details
"
        );
        assert_eq!(
            summarize(Some(&pass), Some(&ok), &timeout),
            "Discord relay checks passed. Wintun cleanup verified. Original IPv4 routes unconfirmed.
transfer details
"
        );
        assert_eq!(
            summarize(Some(&fail), Some(&timeout), &ok),
            "Discord relay checks failed. Wintun cleanup unconfirmed. Original IPv4 routes verified.
"
        );
        assert_eq!(
            summarize(None, None, &ok),
            "Discord relay checks incomplete. Wintun cleanup not checked. Original IPv4 routes verified.
"
        );
        assert!(!summarize(Some(&pass), Some(&ok), &ok).contains("transfer details"));
        assert_eq!(fail.check().unwrap_err().to_string(), "transfer error");
        assert_eq!(pass.check().unwrap(), "transfer details");
    }

    #[test]
    fn desktop_diagnostics_distinguish_connections_handoffs_and_reply_bytes() {
        let failure = |connections, handoffs, delivered| {
            let origins = OriginEvidence {
                trial: crate::OriginTrial::Desktop,
                connections,
                handoffs,
                delivered,
            };
            DesktopVerdict::from_counts((String::new(), true), (6, 6, 6, 0), Some(origins), 0)
                .check()
                .unwrap_err()
                .to_string()
        };
        let totals = "Adaptive desktop TCP 6 local 6 Discord 6 Geph 0 relay errors 0";
        assert_eq!(
            failure([0, 1], [0, 0], [0, 0]),
            format!("Missing login connection. Missing gateway handoff. {totals}")
        );
        assert_eq!(
            failure([1, 0], [0, 0], [0, 0]),
            format!("Missing login handoff. Missing gateway connection. {totals}")
        );
        assert_eq!(
            failure([2, 1], [1, 1], [0, 1]),
            format!("No login handoff reply bytes. {totals}")
        );
        assert_eq!(
            failure([1, 2], [1, 1], [1, 0]),
            format!("No gateway handoff reply bytes. {totals}")
        );
        assert_eq!(
            failure([1, 2], [1, 2], [1, 1]),
            format!("Multiple gateway handoffs. {totals}")
        );
    }

    #[test]
    fn desktop_origin_requirements_match_each_trial() {
        use crate::OriginTrial::{Desktop, Gateway, Ordinary};
        let passes = |trial, connections, handoffs, delivered| {
            let origins = OriginEvidence {
                trial,
                connections,
                handoffs,
                delivered,
            };
            DesktopVerdict::from_counts((String::new(), true), (6, 6, 6, 0), Some(origins), 0)
                .check()
                .is_ok()
        };
        assert!(passes(Ordinary, [1, 1], [0, 0], [0, 0]));
        assert!(!passes(Ordinary, [1, 0], [0, 0], [0, 0]));
        assert!(passes(Gateway, [1, 1], [0, 1], [0, 1]));
        assert!(!passes(Gateway, [0, 1], [0, 1], [0, 1]));
        assert!(!passes(Gateway, [1, 1], [0, 0], [0, 0]));
        assert!(!passes(Gateway, [1, 1], [0, 1], [0, 0]));
        assert!(!passes(Gateway, [1, 2], [0, 2], [0, 1]));
        assert!(passes(Desktop, [2, 1], [2, 1], [1, 1]));
        assert!(passes(
            crate::OriginTrial::Foreground,
            [2, 1],
            [2, 1],
            [1, 1]
        ));
        assert!(!passes(
            crate::OriginTrial::Foreground,
            [2, 1],
            [0, 1],
            [0, 1]
        ));
        assert!(
            DesktopVerdict::from_counts((String::new(), true), (6, 6, 6, 0), None, 0)
                .check()
                .is_ok()
        );
    }

    #[test]
    fn completed_desktop_keeps_relay_and_delivery_failures_after_shutdown() {
        let complete = (68, 68, 68, 0);
        let verdict = |counts, connected, enough, errors| {
            let origins = OriginEvidence {
                trial: crate::OriginTrial::Ordinary,
                connections: [u64::from(connected), 1],
                handoffs: [0; 2],
                delivered: [0; 2],
            };
            DesktopVerdict::from_counts(
                (String::from("test\n"), enough),
                counts,
                Some(origins),
                errors,
            )
            .check()
        };
        assert!(verdict(complete, true, true, 0).is_ok());
        assert_eq!(
            verdict(complete, true, true, 1).unwrap_err().to_string(),
            "test\nAdaptive desktop TCP 68 local 68 Discord 68 Geph 0 relay errors 1"
        );
        for (origins, enough, errors) in [(false, true, 0), (true, false, 0), (false, false, 2)] {
            let message = verdict(complete, origins, enough, errors)
                .unwrap_err()
                .to_string();
            assert_eq!(message.contains("Missing login connection"), !origins);
            assert_eq!(message.contains("Insufficient media traffic"), !enough);
            assert!(message.ends_with(&format!("relay errors {errors}")));
        }
        for invalid in [(1, 1, 0, 0), (1, 1, 2, 0), (1, 2, 1, 0), (2, 1, 1, 1)] {
            assert!(verdict(invalid, true, true, 0).is_err());
        }
    }

    #[test]
    fn desktop_ready_waits_for_stable_routes_and_announces_once() {
        let start = std::time::Instant::now();
        let mut ready = DesktopReady::new(start, *address(1).ip());
        let mut output = Vec::new();
        let due = start + Duration::from_millis(3200);
        assert!(!ready
            .tick(
                due - Duration::from_millis(1),
                || panic!("too soon"),
                &mut output,
            )
            .unwrap());
        assert!(output.is_empty());
        assert!(ready.tick(due, || Ok(()), &mut output).unwrap());
        assert!(!ready
            .tick(
                due + Duration::from_secs(2),
                || panic!("duplicate"),
                &mut output,
            )
            .unwrap());
        assert_eq!(output, b"Adaptive desktop ready 1.1.1.1\n");
    }

    #[test]
    fn desktop_ready_never_signals_a_cancelled_or_changed_trial() {
        for kind in [io::ErrorKind::Interrupted, io::ErrorKind::InvalidData] {
            let start = std::time::Instant::now();
            let mut ready = DesktopReady::new(start, *address(1).ip());
            let mut output = Vec::new();
            let result = ready.tick(
                start + Duration::from_secs(4),
                || Err(kind.into()),
                &mut output,
            );
            assert_eq!(result.unwrap_err().kind(), kind);
            assert!(output.is_empty());
        }
    }

    #[test]
    fn report_separates_shared_ips_and_short_mirror_delivery() {
        let a = address(1);
        let b = address(2);
        let sites = [Site::Cdn, Site::Mirror];
        let counts = [
            ((Site::Cdn, a), 0),
            ((Site::Cdn, b), 942_094),
            ((Site::Mirror, a), 471_046),
        ];
        let (report, enough) = delivery_report(&sites, counts.into_iter()).unwrap();
        assert!(!enough);
        assert_eq!(
            report.lines().collect::<Vec<_>>(),
            [
                "Adaptive desktop peer CDN 1.1.1.1 0",
                "Adaptive desktop peer CDN 1.1.1.2 942094",
                "Adaptive desktop peer Mirror 1.1.1.1 471046",
                "Adaptive desktop delivery CDN 942094",
                "Adaptive desktop delivery Mirror 471046",
            ]
        );
        assert!(delivery_report(&sites, counts[..2].iter().copied()).is_err());
        let (single, enough) = delivery_report(&sites[..1], counts[..2].iter().copied()).unwrap();
        assert!(enough);
        assert_eq!(single, "Adaptive desktop delivery CDN 942094\n");
    }

    #[test]
    fn media_routes_require_ordered_unique_public_endpoints() {
        let a = (Site::Cdn, address(2));
        let b = (Site::Mirror, address(1));
        let shared = (Site::Mirror, a.1);
        assert_eq!(routes_for(&[a]).unwrap(), vec![a.1]);
        assert_eq!(routes_for(&[b]).unwrap(), vec![b.1]);
        assert_eq!(routes_for(&[a, b, shared]).unwrap(), vec![b.1, a.1]);
        for invalid in [
            vec![],
            vec![a, a],
            vec![b, a],
            vec![a, shared, b],
            vec![a, b, b],
            vec![(Site::Cdn, SocketAddrV4::new(Ipv4Addr::LOCALHOST, 443)), b],
            vec![a, (Site::Mirror, SocketAddrV4::new(*b.1.ip(), 8443))],
        ] {
            assert!(routes_for(&invalid).is_err());
        }
    }

    #[test]
    fn media_route_limit_applies_per_site_before_union() {
        let set = |cdn: u8, mirror: u8| {
            (1..=cdn)
                .map(|n| (Site::Cdn, address(n)))
                .chain((1..=mirror).map(|n| (Site::Mirror, address(n + 8))))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            routes_for(&set(8, 8)).unwrap(),
            (1..=16).map(address).collect::<Vec<_>>()
        );
        for invalid in [set(9, 1), set(1, 9), set(8, 9)] {
            assert!(routes_for(&invalid).is_err());
        }
    }

    #[test]
    fn media_selection_is_per_peer_and_requires_positive_relay_evidence() {
        let [a, b, c, other] = [1, 2, 3, 4].map(|n| (Site::Cdn, address(n)));
        let mut choices = Strategies::default();
        assert!(choices.all_relay(&[]).is_err());
        assert!(choices.all_relay(&[a]).is_err());
        choices.record(b, None, Duration::ZERO);
        assert!(choices.all_relay(&[b]).unwrap());
        assert!(choices.all_relay(&[a, b]).is_err());
        choices.record(a, Some(Trial::Flight), Duration::ZERO);
        choices.record(c, Some(Trial::Original), Duration::ZERO);
        assert!(!choices.all_relay(&[a, b, c]).unwrap());
        assert!(choices.all_relay(&[a, b, other]).is_err());
        assert_eq!(choices.decision(a), Some(Decision::Engine(Trial::Flight)));
        assert_eq!(choices.decision(b), Some(Decision::Relay));
        assert_eq!(choices.decision(c), Some(Decision::Engine(Trial::Original)));
        assert_eq!(choices.decision(other), None);
        assert_eq!(
            choices.decision((a.0, SocketAddrV4::new(*a.1.ip(), 8443))),
            None
        );
    }

    #[test]
    fn exact_relay_is_bound_to_the_same_scope_and_lifetime_as_alternatives() {
        let start = Instant::now();
        let mut choices = Strategies::default();
        let cdn = (Site::Cdn, address(1));
        let mirror = (Site::Mirror, address(1));
        choices.record_at(cdn, None, Duration::ZERO, start);
        choices.record_at(mirror, Some(Trial::Original), Duration::ZERO, start);
        let last = start + SELECTION_LIFETIME - Duration::from_nanos(1);
        assert_eq!(
            choices.admit(cdn, 3, 3, start, last).unwrap(),
            Decision::Relay
        );
        assert_eq!(
            choices.admit(mirror, 3, 3, start, last).unwrap(),
            Decision::Engine(Trial::Original)
        );
        for site in [Site::Cdn, Site::Mirror] {
            let peer = (site, address(1));
            assert!(choices
                .admit((site, address(2)), 3, 3, start, start)
                .is_err());
            assert!(choices.admit(peer, 3, 4, start, start).is_err());
            assert!(choices.admit(peer, 3, 3, last, start).is_err());
            assert!(choices
                .admit(peer, 3, 3, start + Duration::from_nanos(1), start)
                .is_err());
            assert!(choices
                .admit(peer, 3, 3, start, start + SELECTION_LIFETIME)
                .is_err());
        }
    }

    #[test]
    fn shared_ip_never_reuses_another_sites_decision() {
        let cdn = (Site::Cdn, address(1));
        let mirror = (Site::Mirror, address(1));
        let mut choices = Strategies::default();
        choices.record(cdn, Some(Trial::Flight), Duration::ZERO);
        assert_eq!(choices.decision(mirror), None);
        assert!(choices.all_relay(&[cdn, mirror]).is_err());
        choices.record(mirror, Some(Trial::Original), Duration::ZERO);
        assert_eq!(choices.decision(cdn), Some(Decision::Engine(Trial::Flight)));
        assert_eq!(
            choices.decision(mirror),
            Some(Decision::Engine(Trial::Original))
        );
        assert!(!choices.all_relay(&[cdn, mirror]).unwrap());
        choices.record(mirror, None, Duration::ZERO);
        assert_eq!(choices.decision(mirror), Some(Decision::Relay));
        assert_eq!(choices.decision(cdn), Some(Decision::Engine(Trial::Flight)));
        choices.record(cdn, None, Duration::ZERO);
        assert!(choices.all_relay(&[cdn, mirror]).unwrap());
    }

    #[tokio::test]
    async fn application_idle_requires_a_fresh_success_within_its_own_budget() {
        let start = Instant::now();
        let mut calls = 0;
        let result = application_idle(
            || {
                calls += 1;
                if calls == 1 {
                    Err(io::ErrorKind::AddrInUse.into())
                } else {
                    Ok(calls)
                }
            },
            start,
            Instant::now,
        )
        .await;
        assert_eq!(result.unwrap(), 2);

        for kind in [
            io::ErrorKind::Interrupted,
            io::ErrorKind::InvalidData,
            io::ErrorKind::Other,
        ] {
            let mut calls = 0;
            let result = application_idle(
                || {
                    calls += 1;
                    Err::<(), _>(kind.into())
                },
                start,
                Instant::now,
            )
            .await;
            assert_eq!(result.unwrap_err().kind(), kind);
            assert_eq!(calls, 1);
        }

        // Even a successful final read cannot move the deadline.
        for busy in [true, false] {
            let clock = std::cell::Cell::new(start);
            let result = application_idle(
                || {
                    clock.set(start + APPLICATION_PREFLIGHT);
                    if busy {
                        Err(io::ErrorKind::AddrInUse.into())
                    } else {
                        Ok(())
                    }
                },
                start,
                || clock.get(),
            )
            .await;
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        }
    }

    #[tokio::test]
    async fn idle_wait_requires_positive_evidence() {
        let start = Instant::now();
        let mut calls = 0;
        wait_idle(
            || {
                calls += 1;
                if calls == 1 {
                    Err(io::ErrorKind::AddrInUse.into())
                } else {
                    Ok(())
                }
            },
            start,
            Instant::now,
        )
        .await
        .unwrap();
        assert_eq!(calls, 2);
        let invalid = wait_idle(
            || Err(io::ErrorKind::InvalidData.into()),
            start,
            Instant::now,
        )
        .await
        .unwrap_err();
        assert_eq!(invalid.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn busy_peer_cannot_renew_or_outwait_the_oldest_proof() {
        let first = Instant::now();
        let limit = first + Duration::from_secs(10);
        let nearly = limit - Duration::from_millis(1);
        assert_eq!(
            remaining_setup(first, nearly).unwrap(),
            Duration::from_millis(1)
        );
        assert!(remaining_setup(first, limit).is_err());
        assert!(remaining_setup(limit, first).is_err());
        assert!(remaining_setup(first + Duration::from_nanos(1), first).is_err());
        let tick = std::cell::Cell::new(0);
        let mut calls = 0;
        let error = wait_idle(
            || {
                calls += 1;
                Err(io::ErrorKind::AddrInUse.into())
            },
            first,
            || {
                tick.set(tick.get() + 1);
                if tick.get() < 3 {
                    nearly
                } else {
                    limit
                }
            },
        )
        .await
        .unwrap_err();
        assert_eq!(calls, 1);
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(error.to_string(), "Expired public media selection");

        // A successful TCP table read can itself cross the deadline.
        for finish in [nearly, limit] {
            let time = std::cell::Cell::new(first);
            let result = wait_idle(
                || {
                    time.set(finish);
                    Ok(())
                },
                first,
                || time.get(),
            )
            .await;
            assert_eq!(result.is_ok(), finish < limit);
        }
    }

    #[test]
    fn late_result_for_an_already_verified_peer_cannot_replace_newer_evidence() {
        let mut history = Strategies::default();
        let endpoint = (Site::Cdn, address(1));
        let start = Instant::now();
        history.record_at(
            endpoint,
            None,
            Duration::from_millis(190),
            start + Duration::from_secs(1),
        );
        history.record_at(
            endpoint,
            Some(Trial::Flight),
            Duration::from_millis(120),
            start,
        );
        assert!(history.all_relay(&[endpoint]).unwrap());
        assert_eq!(history.plan(Site::Cdn), ProbePlan::default());
    }

    async fn choose(
        relay: impl std::future::Future<Output = io::Result<Sample>>,
        measure: impl AsyncFnMut(Trial) -> io::Result<Sample>,
        head_start: Duration,
    ) -> io::Result<Option<Trial>> {
        choose_with_gate(
            relay,
            measure,
            ProbePlan {
                head_start,
                ..Default::default()
            },
            &tokio::sync::Mutex::new(true),
        )
        .await
        .map(|(trial, _, _)| trial)
    }

    #[test]
    fn prefer_verified_time_within_the_exact_site_only() {
        let mut choices = Strategies::default();
        let a = address(1);
        let b = address(2);
        let cdn = Site::Cdn;
        let mirror = Site::Mirror;
        choices.record((cdn, a), Some(Trial::Flight), Duration::from_millis(380));
        choices.record((cdn, b), Some(Trial::Original), Duration::from_millis(220));
        assert_eq!(choices.preferred(mirror), None);
        choices.record((mirror, a), None, Duration::from_millis(80));
        assert_eq!(choices.preferred(cdn), Some(b));
        assert_eq!(choices.preferred(mirror), Some(a));
        choices.record((cdn, a), None, Duration::from_millis(220));
        assert_eq!(choices.preferred(cdn), Some(a));
    }

    #[tokio::test]
    async fn learned_order_changes_on_a_full_success_but_never_skips_verification() {
        let mut history = Strategies::default();
        let site = Site::Cdn;
        let mut observed = Vec::new();
        let gate = tokio::sync::Mutex::new(true);
        // First peer only works with Original. Next peer tries that first.
        // On the third it fails, so Flight must still be tried.
        for (ip, winner) in [
            (1, Trial::Original),
            (2, Trial::Original),
            (3, Trial::Flight),
        ] {
            let plan = history.plan(site);
            assert_eq!(history.decision((site, address(ip))), None);
            assert_eq!(history.plan(Site::Mirror), ProbePlan::default());
            assert_eq!(
                plan.head_start,
                Duration::from_millis(if ip == 3 { 330 } else { 650 })
            );
            let (selected, time, _) = choose_with_gate(
                async { sample(false) },
                async |trial| {
                    observed.push((ip, trial));
                    let mut transfer = sample(trial == winner)?;
                    transfer.elapsed = Duration::from_millis(330);
                    Ok(transfer)
                },
                plan,
                &gate,
            )
            .await
            .unwrap();
            assert_eq!(selected, Some(winner));
            history.record((site, address(ip)), selected, time);
        }
        assert_eq!(
            observed,
            [
                (1, Trial::Flight),
                (1, Trial::Original),
                (2, Trial::Original),
                (3, Trial::Original),
                (3, Trial::Flight)
            ]
        );
        assert_eq!(
            history.plan(site).head_start,
            ProbePlan::default().head_start
        );
        assert!(choose_with_gate(
            async { sample(false) },
            async |_| sample(false),
            history.plan(site),
            &gate
        )
        .await
        .is_err());
        assert_eq!(Strategies::default().plan(site), ProbePlan::default());
    }

    #[tokio::test]
    async fn two_current_verified_peers_displace_an_older_faster_method() {
        for [early, late] in [
            [Trial::Flight, Trial::Original],
            [Trial::Original, Trial::Flight],
        ] {
            let site = Site::Cdn;
            let mut history = Strategies::default();
            let gate = tokio::sync::Mutex::new(true);
            let mut attempts = Vec::new();
            // The first two peers are quick but their method fails for
            // both peers in the next batch. Never inherit a peer's verdict.
            for (batch, winner) in [([5, 4], early), ([2, 1], late)] {
                let plan = history.plan(site);
                let mut results = Vec::new();
                for n in batch {
                    results.push(
                        choose_with_gate(
                            async { sample(false) },
                            async |trial| {
                                attempts.push((n, trial));
                                let mut v = sample(trial == winner)?;
                                v.elapsed =
                                    Duration::from_millis(if winner == early { 100 } else { 300 });
                                Ok(v)
                            },
                            plan,
                            &gate,
                        )
                        .await,
                    );
                }
                for (n, (pick, time, _)) in batch
                    .into_iter()
                    .zip(finish_batch(results, Ok(())).unwrap())
                {
                    history.record((site, address(n)), pick, time);
                }
                history.record(
                    (Site::Mirror, address(batch[0])),
                    Some(early),
                    Duration::from_millis(10),
                );
            }
            assert!(attempts.ends_with(&[(2, early), (2, late), (1, early), (1, late)]));
            let plan = history.plan(site);
            assert_eq!(plan.trials, [late, early]);
            assert_eq!(plan.head_start, ProbePlan::default().head_start);
            assert_eq!(history.plan(Site::Mirror).trials[0], early);
            assert_eq!(
                history.decision((site, address(4))),
                Some(Decision::Engine(early))
            );
            assert_eq!(history.decision((site, address(3))), None);
            let mut tried = Vec::new();
            let (selected, _, _) = choose_with_gate(
                async { sample(false) },
                async |trial| {
                    tried.push(trial);
                    sample(trial == late)
                },
                plan,
                &gate,
            )
            .await
            .unwrap();
            assert_eq!(tried, [late]);
            assert_eq!(selected, Some(late));
        }
    }

    #[test]
    fn one_peer_cannot_build_a_streak_and_ordinary_interrupts_one() {
        let mut history = Strategies::default();
        let site = Site::Mirror;
        for n in [1, 2, 3] {
            history.record(
                (site, address(n)),
                Some(Trial::Flight),
                Duration::from_millis(50),
            );
        }
        for _ in 0..2 {
            history.record(
                (site, address(4)),
                Some(Trial::Original),
                Duration::from_millis(90),
            );
        }
        assert_eq!(history.plan(site).trials[0], Trial::Flight);
        history.record(
            (site, address(5)),
            Some(Trial::Original),
            Duration::from_millis(90),
        );
        assert_eq!(history.plan(site).trials[0], Trial::Original);
        history.record((site, address(6)), None, Duration::from_millis(100));
        assert_eq!(history.plan(site), ProbePlan::default());
    }

    #[tokio::test]
    async fn ordinary_can_recover_after_a_run_of_alternative_wins() {
        let mut history = Strategies::default();
        for n in 1..=2 {
            history.record(
                (Site::Mirror, address(n)),
                Some(Trial::Original),
                Duration::from_millis(10),
            );
        }
        let plan = history.plan(Site::Mirror);
        assert_eq!(plan.head_start, Duration::from_millis(125));
        let (choice, elapsed, _) = choose_with_gate(
            async { sample(true) },
            async |_| panic!("unnecessary fallback"),
            plan,
            &tokio::sync::Mutex::new(true),
        )
        .await
        .unwrap();
        assert_eq!(choice, None);
        history.record((Site::Mirror, address(3)), choice, elapsed);
        assert_eq!(
            history.plan(Site::Mirror).head_start,
            ProbePlan::default().head_start
        );
    }

    #[tokio::test]
    async fn late_ordinary_success_exits_a_busy_queue_without_a_second_get() {
        use tokio::sync::{Mutex, Notify};
        let gate = Mutex::new(true);
        let guard = gate.lock().await;
        let ready = Notify::new();
        let mut run = std::pin::pin!(choose_with_gate(
            async {
                ready.notified().await;
                let mut result = sample(true)?;
                result.elapsed = Duration::from_millis(74);
                Ok(result)
            },
            async |_| panic!("no second GET required"),
            ProbePlan {
                head_start: Duration::ZERO,
                ..Default::default()
            },
            &gate
        ));
        assert!(tokio::time::timeout(Duration::from_millis(20), &mut run)
            .await
            .is_err());
        ready.notify_one();
        let choice = tokio::time::timeout(Duration::from_secs(1), run)
            .await
            .unwrap()
            .unwrap();
        assert_eq!((choice.0, choice.1), (None, Duration::from_millis(74)));
        assert!(*guard);
    }

    #[tokio::test]
    async fn interrupted_renewal_stops_the_waiting_driver_without_losing_the_owner_error() {
        for clean in [true, false] {
            let gate = tokio::sync::Mutex::new(true);
            let owners = std::cell::Cell::new(0);
            let probe = async || {
                choose_with_gate(
                    async { sample(false) },
                    async |_| {
                        owners.set(owners.get() + 1);
                        tokio::task::yield_now().await;
                        if clean {
                            Err(io::ErrorKind::Interrupted.into())
                        } else {
                            Err(io::Error::other("owner close failed"))
                        }
                    },
                    ProbePlan::default(),
                    &gate,
                )
                .await
            };
            let (first, second) = tokio::join!(probe(), probe());
            assert_eq!(owners.get(), 1);
            let result = finish_batch(vec![first, second], Ok(())).map(drop);
            let shutdown = continuity::finish_request(result, true);
            if clean {
                shutdown.unwrap();
            } else {
                assert!(shutdown
                    .unwrap_err()
                    .to_string()
                    .contains("owner close failed"));
            }
        }
    }

    #[tokio::test]
    async fn failed_cleanup_prevents_a_waiting_candidate_from_starting() {
        let gate = tokio::sync::Mutex::new(true);
        let error = choose_with_gate(
            async { sample(false) },
            async |_| Err(io::Error::other("cleanup failed")),
            ProbePlan {
                head_start: Duration::ZERO,
                ..Default::default()
            },
            &gate,
        )
        .await
        .unwrap_err();
        assert_eq!(error.to_string(), "cleanup failed");
        assert!(choose_with_gate(
            async { sample(false) },
            async |_| panic!("another attempt after fatal cleanup failure"),
            ProbePlan {
                head_start: Duration::ZERO,
                ..Default::default()
            },
            &gate
        )
        .await
        .is_err());
    }

    fn sample(ok: bool) -> io::Result<crate::media_series::Sample> {
        Ok(Sample::new(
            Duration::ZERO,
            if ok {
                Ok(())
            } else {
                Err(io::Error::other("short"))
            },
        ))
    }

    #[test]
    fn disposable_probe_only_resets_incomplete_transfers() {
        use std::io::Read;
        use std::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        for verified in [Some(true), Some(false), None] {
            let reservation =
                socket2::Socket::from(TcpStream::connect(listener.local_addr().unwrap()).unwrap());
            let (mut peer, _) = listener.accept().unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            // The observation owner retains the exclusive reservation
            // after the copy doing I/O is gone. None models cancellation.
            let engine = reservation.try_clone().unwrap();
            drop(engine);
            let pending = PendingProbe(Some(reservation));
            if let Some(ok) = verified {
                let outcome = pending.finish(sample(ok)).unwrap();
                assert_eq!(outcome.response.is_ok(), ok);
            } else {
                drop(pending);
            }
            let result = peer.read(&mut [0u8; 1]);
            if verified == Some(true) {
                assert_eq!(result.unwrap(), 0);
            } else {
                assert!(
                    matches!(result, Err(ref e) if e.kind() == io::ErrorKind::ConnectionReset),
                    "incomplete sample {verified:?} closed as {result:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn late_ordinary_win_keeps_its_timestamp_through_driver_cleanup() {
        let signal = tokio::sync::Notify::new();
        let finished = Instant::now();
        let closed = std::cell::Cell::new(false);
        let selection = choose_with_gate(
            async {
                signal.notified().await;
                let mut win = sample(true)?;
                win.completed_at = finished;
                Ok(win)
            },
            async |_| {
                signal.notify_one();
                tokio::task::yield_now().await;
                closed.set(true);
                sample(true)
            },
            ProbePlan {
                head_start: Duration::ZERO,
                ..Default::default()
            },
            &tokio::sync::Mutex::new(true),
        )
        .await
        .unwrap();
        assert!(closed.get());
        assert_eq!(selection, (None, Duration::ZERO, finished));
        let mut history = Strategies::default();
        let peer = (Site::Cdn, address(1));
        history.record(peer, selection.0, selection.1);
        assert!(history.all_relay(&[peer]).unwrap());
        let ready = finished + Duration::from_millis(9999);
        assert_eq!(
            window_deadline(selection.2, ready).unwrap(),
            ready + Duration::from_secs(26)
        );
        assert!(window_deadline(selection.2, finished + Duration::from_secs(10)).is_err());
    }

    #[tokio::test]
    async fn alternative_proof_age_includes_observer_shutdown() {
        let finished = Instant::now();
        let (choice, _, at) = choose_with_gate(
            async { sample(false) },
            async |_| {
                let mut win = sample(true)?;
                win.completed_at = finished;
                Ok(win)
            },
            ProbePlan::default(),
            &tokio::sync::Mutex::new(true),
        )
        .await
        .unwrap();
        assert_eq!(choice, Some(Trial::Flight));
        assert_eq!(at, finished);
        assert!(window_deadline(at, finished + Duration::from_secs(11)).is_err());
    }

    #[tokio::test]
    async fn selection_uses_full_results_and_stops_on_setup_or_cleanup_errors() {
        use std::time::Duration;
        use Trial::*;
        for (relay, flight, original, expected, count) in [
            (true, true, true, Some(None), 0),
            (false, true, true, Some(Some(Flight)), 1),
            (false, false, true, Some(Some(Original)), 2),
            (false, false, false, None, 2),
        ] {
            let mut tried = Vec::new();
            let result = choose(
                async { sample(relay) },
                async |trial| {
                    tried.push(trial);
                    sample(match trial {
                        Flight => flight,
                        Original => original,
                    })
                },
                Duration::from_secs(1),
            )
            .await;
            assert_eq!(result.ok(), expected);
            assert_eq!(tried, [Flight, Original][..count]);
        }
        let mut count = 0;
        assert!(choose(
            async { Err(io::Error::other("route changed")) },
            async |_| {
                count += 1;
                sample(true)
            },
            Duration::ZERO
        )
        .await
        .is_err());
        assert_eq!(count, 0);
        assert!(choose(
            async { sample(false) },
            async |_| {
                count += 1;
                Err(io::Error::other("cleanup"))
            },
            Duration::ZERO
        )
        .await
        .is_err());
        assert_eq!(count, 1);
    }

    #[tokio::test]
    async fn only_selection_can_continue_after_a_transient_engine_open_failure() {
        use std::{future::ready, io::ErrorKind, time::Duration};
        let limit = Duration::from_secs(1);
        for kind in [
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionRefused,
            ErrorKind::TimedOut,
        ] {
            let mut tried = Vec::new();
            let selected = choose(
                async { sample(false) },
                async |trial| {
                    tried.push(trial);
                    let open = match trial {
                        Trial::Flight => Err(kind.into()),
                        Trial::Original => Ok(()),
                    };
                    ProbePurpose::Selection
                        .sample(ready(open), limit, async |()| sample(true))
                        .await
                },
                limit,
            )
            .await
            .unwrap();
            assert_eq!(selected, Some(Trial::Original));
            assert_eq!(tried, [Trial::Flight, Trial::Original]);

            let fixed = ProbePurpose::Comparison
                .sample(ready(Err(kind.into())), limit, async |()| sample(true))
                .await;
            assert!(matches!(fixed, Err(e) if e.kind() == kind));
        }
    }

    #[tokio::test]
    async fn late_relay_survives_candidate_connect_timeout_only_after_cleanup() {
        use std::time::Duration;
        for cleanup_ok in [true, false] {
            let ready = tokio::sync::Notify::new();
            let mut cleaned = false;
            let selected = choose(
                async {
                    ready.notified().await;
                    sample(true)
                },
                async |trial| {
                    assert_eq!(trial, Trial::Flight);
                    ready.notify_one();
                    tokio::task::yield_now().await;
                    let failed = ProbePurpose::Selection
                        .sample(std::future::pending(), Duration::ZERO, async |()| {
                            sample(true)
                        })
                        .await?;
                    assert!(
                        matches!(failed.response, Err(ref e) if e.kind() == io::ErrorKind::TimedOut)
                    );
                    cleaned = true;
                    if !cleanup_ok {
                        return Err(io::Error::other("cleanup failed"));
                    }
                    Ok(failed)
                },
                Duration::ZERO,
            )
            .await;
            assert!(cleaned);
            if cleanup_ok {
                assert_eq!(selected.unwrap(), None);
            } else {
                assert_eq!(selected.unwrap_err().to_string(), "cleanup failed");
            }
        }
    }

    #[tokio::test]
    async fn selector_keeps_cancellation_and_post_connect_timeouts_fatal() {
        use std::{future::ready, io::ErrorKind, time::Duration};
        let limit = Duration::from_secs(1);
        for kind in [ErrorKind::Interrupted, ErrorKind::PermissionDenied] {
            let result = ProbePurpose::Selection
                .sample(ready(Err(kind.into())), limit, async |()| sample(true))
                .await;
            assert!(matches!(result, Err(e) if e.kind() == kind));
        }
        let setup = ProbePurpose::Selection
            .sample(ready(Ok(())), limit, async |()| {
                Err(ErrorKind::TimedOut.into())
            })
            .await;
        assert!(matches!(setup, Err(e) if e.kind() == ErrorKind::TimedOut));
    }

    #[tokio::test]
    async fn ordinary_ready_between_checks_does_not_start_another_probe() {
        let ready = tokio::sync::Notify::new();
        let mut tried = Vec::new();
        let choice = choose(
            async {
                ready.notified().await;
                sample(true)
            },
            async |trial| {
                tried.push(trial);
                ready.notify_one();
                sample(false)
            },
            std::time::Duration::ZERO,
        )
        .await
        .unwrap();
        assert_eq!(choice, None);
        assert_eq!(tried, [Trial::Flight]);
    }

    #[tokio::test]
    async fn verified_alternative_does_not_wait_for_a_stalled_relay() {
        use std::time::Duration;
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            choose(
                std::future::pending(),
                async |_| sample(true),
                Duration::from_millis(5),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(result, Some(Trial::Flight));
    }

    #[tokio::test]
    async fn late_relay_success_still_requires_driver_cleanup() {
        use std::time::Duration;
        for cleanup_ok in [true, false] {
            let ready = tokio::sync::Notify::new();
            let mut cleaned = false;
            let result = choose(
                async {
                    ready.notified().await;
                    sample(true)
                },
                async |_| {
                    ready.notify_one();
                    tokio::task::yield_now().await;
                    cleaned = true;
                    if !cleanup_ok {
                        return Err(io::Error::other("cleanup failed"));
                    }
                    sample(true)
                },
                Duration::ZERO,
            )
            .await;
            assert!(cleaned);
            if cleanup_ok {
                assert_eq!(result.unwrap(), None);
            } else {
                assert!(result.is_err());
            }
        }
    }

    const SRC: Ipv4Addr = Ipv4Addr::new(192, 168, 0, 9);
    const LOCAL: SocketAddrV4 = SocketAddrV4::new(SRC, 52102);
    const PEER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 443);
    #[test]
    fn exact_tail_receipt_checks_ack_and_sack_edges() {
        let mut h = [0u8; 32];
        h[12] = 0x80;
        h[13] = 0x10;
        h[8..12].copy_from_slice(&17u32.to_be_bytes());
        h[20..24].copy_from_slice(&[1, 1, 5, 10]);
        h[24..28].copy_from_slice(&80u32.to_be_bytes());
        h[28..].copy_from_slice(&275u32.to_be_bytes());
        assert!(confirms_tail(&h, 17, 80, 275));
        let flow = Flow::new(9, SRC, LOCAL, PEER).unwrap();
        let mut rx = Ingress {
            expected: Some(Tail {
                missing: 17,
                left: 80,
                right: 275,
            }),
            ..Default::default()
        };
        let mut p = [0u8; 52];
        p[0] = 0x45;
        p[3] = 52;
        p[9] = 6;
        p[12..16].copy_from_slice(&PEER.ip().octets());
        p[16..20].copy_from_slice(&SRC.octets());
        p[20..].copy_from_slice(&h);
        p[20..22].copy_from_slice(&443u16.to_be_bytes());
        p[22..24].copy_from_slice(&LOCAL.port().to_be_bytes());
        rx.observe(&flow, 9, &p).unwrap();
        p[31] = 18;
        rx.observe(&flow, 9, &p).unwrap();
        assert!(rx.tail_sack);
        assert!(rx.summary().ends_with("tail_sack=true"));
        for n in 0..32 {
            assert!(!confirms_tail(&h[..n], 17, 80, 275));
        }
        for (i, v) in [
            (13, 0x14),
            (13, 0x12),
            (11, 19),
            (20, 0),
            (22, 4),
            (23, 1),
            (23, 9),
            (23, 11),
            (27, 81),
            (31, 20),
        ] {
            let mut bad = h;
            bad[i] = v;
            assert!(!confirms_tail(&bad, 17, 80, 275));
        }
    }

    #[test]
    fn only_observe_inbound_from_the_reserved_peer() {
        let flow = Flow::new(9, SRC, LOCAL, PEER).unwrap();
        assert_eq!(flow.inbound_filter(),"inbound and !loopback and !impostor and ip and tcp and ifIdx == 9 and ip.SrcAddr == 1.1.1.1 and tcp.SrcPort == 443 and ip.DstAddr == 192.168.0.9 and tcp.DstPort == 52102");
        let mut p = [0u8; 43];
        p[0] = 0x45;
        p[3] = 43;
        p[9] = 6;
        p[12..16].copy_from_slice(&PEER.ip().octets());
        p[16..20].copy_from_slice(&SRC.octets());
        p[20..22].copy_from_slice(&443u16.to_be_bytes());
        p[22..24].copy_from_slice(&LOCAL.port().to_be_bytes());
        p[32] = 0x50;
        let mut rx = Ingress::default();
        for n in [2, u32::MAX, 2, 4, 10] {
            p[24..28].copy_from_slice(&n.to_be_bytes());
            rx.observe(&flow, 9, &p).unwrap();
        }
        assert!(rx.observe(&flow, 10, &p).is_err());
        for i in [3, 9, 13, 16, 20, 23, 32] {
            let mut bad = p;
            bad[i] ^= if i == 32 { 16 } else { 1 };
            assert!(rx.observe(&flow, 9, &bad).is_err());
        }
        p[3] = 40;
        p[33] = 4;
        rx.observe(&flow, 9, &p[..40]).unwrap();
        assert_eq!(rx.summary(),"Inbound data=5 control=1 unique_bytes=11 overlap_bytes=4 gap_bytes=3 fin=false rst=true tail_sack=false");
    }

    #[test]
    fn contiguous_only_even_at_tcp_wrap() {
        assert!(adjacent(12, 5, 17));
        assert!(adjacent(u32::MAX, 2, 1));
        assert!(!adjacent(12, 5, 12));
        assert!(!adjacent(12, 5, 16));
        assert!(!adjacent(12, 5, 18));
        assert!(!adjacent(12, 0, 12));
    }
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
    fn hello_extension(kind: u16, body: &[u8]) -> Vec<u8> {
        [
            kind.to_be_bytes().as_slice(),
            &(body.len() as u16).to_be_bytes(),
            body,
        ]
        .concat()
    }

    fn origin_record(name: &[u8], extra: &[u8]) -> Vec<u8> {
        let named = [&[0][..], &(name.len() as u16).to_be_bytes(), name].concat();
        let sni = [&(named.len() as u16).to_be_bytes(), named.as_slice()].concat();
        let extensions = [hello_extension(0, &sni).as_slice(), extra].concat();
        let mut body = vec![3, 3];
        body.extend([0; 32]);
        body.extend([0, 0, 2, 0x13, 1, 1, 0]);
        body.extend((extensions.len() as u16).to_be_bytes());
        body.extend(extensions);
        let mut handshake = vec![1, 0];
        handshake.extend((body.len() as u16).to_be_bytes());
        handshake.extend(body);
        let mut record = vec![22, 3, 1];
        record.extend((handshake.len() as u16).to_be_bytes());
        record.extend(handshake);
        record
    }

    fn outer_extension() -> Vec<u8> {
        // Framing only: outer type, cipher suite, config ID, enc and payload.
        // No cryptographic or remote-server claim is made by this fixture.
        hello_extension(0xfe0d, &[0, 0, 1, 0, 1, 42, 0, 1, 7, 0, 1, 9])
    }

    #[test]
    fn gateway_first_write_requires_exact_outer_record() {
        let wire = origin_record(b"gateway.discord.gg", &outer_extension());
        let origin = HelloOrigin::OuterGateway;
        for mss in [wire.len().div_ceil(2), 1400, 9000] {
            let split = first_write(&wire, mss, origin).unwrap();
            let (a, b) = wire.split_at(split);
            assert!((1..=mss.min(1460)).contains(&a.len()));
            assert!((1..=mss.min(1460)).contains(&b.len()));
            assert_eq!([a, b].concat(), wire);
        }
        assert!(first_write(&wire, 0, origin).is_err());
        assert!(first_write(&wire, wire.len().div_ceil(2) - 1, origin).is_err());
        for extra in [
            vec![],
            hello_extension(0xfe0d, &[0]),
            hello_extension(0xfe0d, &[1, 0, 1, 0, 1, 42, 0, 1, 7, 0, 1, 9]),
            hello_extension(0xfe0d, &[0, 0, 1, 0, 1, 42, 0, 1, 7, 0, 0]),
        ] {
            assert!(
                first_write(&origin_record(b"gateway.discord.gg", &extra), 1400, origin).is_err()
            );
        }
        for name in [
            b"discord.com".as_slice(),
            b"gateway.discord.gg.invalid",
            b"cdn.discordapp.com",
        ] {
            assert!(first_write(&origin_record(name, &outer_extension()), 1400, origin).is_err());
        }
        // Passing the closed gateway variant cannot borrow media admission.
        assert!(first_write(&wire, 1400, Site::Cdn).is_err());
        assert!(first_write(&wire, 1400, Site::Mirror).is_err());
        for site in [Site::Cdn, Site::Mirror] {
            for extra in [vec![], outer_extension()] {
                let media = origin_record(site.host().as_bytes(), &extra);
                assert!(first_write(&media, 1400, site).is_ok());
                assert!(first_write(&media, 1400, origin).is_err());
            }
        }
    }

    #[test]
    fn gateway_first_write_rejects_incomplete_multiple_or_ambiguous_records() {
        let name = b"gateway.discord.gg";
        let outer = outer_extension();
        let wire = origin_record(name, &outer);
        let origin = HelloOrigin::OuterGateway;
        for end in 0..wire.len() {
            assert!(first_write(&wire[..end], 1400, origin).is_err());
        }
        let duplicate_extension =
            origin_record(name, &[outer.as_slice(), outer.as_slice()].concat());
        let mut ambiguous = wire.clone();
        // A second literal occurrence in the random is not an SNI split point.
        ambiguous[11..11 + name.len()].copy_from_slice(name);
        let mut fragmented = vec![22, 3, 1, 0, 1, wire[5], 22, 3, 1];
        fragmented.extend(((wire.len() - 6) as u16).to_be_bytes());
        fragmented.extend_from_slice(&wire[6..]);
        for bad in [
            duplicate_extension,
            ambiguous,
            fragmented,
            [wire.as_slice(), wire.as_slice()].concat(),
            [wire.as_slice(), &[0]].concat(),
        ] {
            assert!(first_write(&bad, 1400, origin).is_err());
        }
    }

    #[test]
    fn login_first_write_requires_its_own_exact_outer_record() {
        let origin = HelloOrigin::OuterLogin;
        let wire = origin_record(b"discord.com", &outer_extension());
        validate_login_hello(&wire).unwrap();
        assert!(validate_gateway_hello(&wire).is_err());
        for mss in [wire.len().div_ceil(2), 1400, 9000] {
            let split = first_write(&wire, mss, origin).unwrap();
            let (a, b) = wire.split_at(split);
            assert!((1..=mss.min(1460)).contains(&a.len()));
            assert!((1..=mss.min(1460)).contains(&b.len()));
            assert_eq!([a, b].concat(), wire);
        }
        assert!(first_write(&wire, 0, origin).is_err());
        assert!(first_write(&wire, wire.len().div_ceil(2) - 1, origin).is_err());
        for name in [
            b"gateway.discord.gg".as_slice(),
            b"updates.discord.com",
            b"discord.com.invalid",
            b"cdn.discordapp.com",
            b"media.discordapp.net",
        ] {
            assert!(validate_login_hello(&origin_record(name, &outer_extension())).is_err());
        }
        let gateway = origin_record(b"gateway.discord.gg", &outer_extension());
        validate_gateway_hello(&gateway).unwrap();
        for site in [Site::Cdn, Site::Mirror] {
            assert!(first_write(&wire, 1400, site).is_err());
            assert!(first_write(&origin_record(site.host().as_bytes(), &[]), 1400, site).is_ok());
        }
    }

    #[test]
    fn login_first_write_rejects_plain_malformed_ambiguous_and_oversized_records() {
        let name = b"discord.com";
        let outer = outer_extension();
        let wire = origin_record(name, &outer);
        for extra in [
            vec![],
            hello_extension(0xfe0d, &[0]),
            hello_extension(0xfe0d, &[1, 0, 1, 0, 1, 42, 0, 1, 7, 0, 1, 9]),
            hello_extension(0xfe0d, &[0, 0, 1, 0, 1, 42, 0, 1, 7, 0, 0]),
            [outer.as_slice(), outer.as_slice()].concat(),
        ] {
            assert!(validate_login_hello(&origin_record(name, &extra)).is_err());
        }
        for end in 0..wire.len() {
            assert!(validate_login_hello(&wire[..end]).is_err());
        }
        let mut ambiguous = wire.clone();
        ambiguous[11..11 + name.len()].copy_from_slice(name);
        let mut fragmented = vec![22, 3, 1, 0, 1, wire[5], 22, 3, 1];
        fragmented.extend(((wire.len() - 6) as u16).to_be_bytes());
        fragmented.extend_from_slice(&wire[6..]);
        for bad in [
            ambiguous,
            fragmented,
            [wire.as_slice(), wire.as_slice()].concat(),
            [wire.as_slice(), &[0]].concat(),
        ] {
            assert!(validate_login_hello(&bad).is_err());
        }
        let padding = 2920 - wire.len() - 4;
        for (extra_byte, valid) in [(0, true), (1, false)] {
            let padded = origin_record(
                name,
                &[
                    outer.as_slice(),
                    hello_extension(21, &vec![0; padding + extra_byte]).as_slice(),
                ]
                .concat(),
            );
            assert_eq!(padded.len(), 2920 + extra_byte);
            assert_eq!(validate_login_hello(&padded).is_ok(), valid);
        }
    }

    #[test]
    fn large_original_client_hello_fits_two_full_tcp_payloads() {
        use tokio_rustls::rustls::{crypto::ring, ClientConfig, ClientConnection, RootCertStore};
        let mut config = ClientConfig::builder_with_provider(ring::default_provider().into())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
        // No network access. The long ALPN list is only an offline fixture.
        config.alpn_protocols = (0..8).map(|id| vec![b'a' + id; 192]).collect();
        let mut hello = Vec::new();
        ClientConnection::new(
            std::sync::Arc::new(config),
            crate::media_check::HOST.try_into().unwrap(),
        )
        .unwrap()
        .write_tls(&mut hello)
        .unwrap();
        assert!(hello.len() > 1460);
        let min = hello.len().div_ceil(2);
        for mss in [0, min - 1, min, 1200, 1400, 1460, 9000] {
            if mss < min {
                assert!(first_write(&hello, mss, Site::Cdn).is_err());
                assert!(flight::split(&hello, mss, Site::Cdn).is_err());
                continue;
            }
            let split = first_write(&hello, mss, Site::Cdn).unwrap();
            let (a, b) = hello.split_at(split);
            assert!((1..=mss.min(1460)).contains(&a.len()));
            assert!((1..=mss.min(1460)).contains(&b.len()));
            assert_eq!([a, b].concat(), hello);
            let (a, b, rest) = flight::split(&hello, mss, Site::Cdn).unwrap();
            assert_eq!(a, [22]);
            assert_eq!(b.len(), mss.min(1460));
            assert!(!rest.is_empty() && rest.len() <= mss.min(1460));
            assert_eq!([a, b, rest].concat(), hello);
        }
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
        for name in [Site::Cdn.host(), Site::Mirror.host(), "other.example"] {
            let mut hello = Vec::new();
            ClientConnection::new(config.clone(), name.try_into().unwrap())
                .unwrap()
                .write_tls(&mut hello)
                .unwrap();
            for len in 0..hello.len() {
                assert!(first_write(&hello[..len], 1400, Site::Cdn).is_err());
            }
            assert_eq!(
                flight::split(&hello, 1400, Site::Mirror).is_ok(),
                name == Site::Mirror.host()
            );
            if name == crate::media_check::HOST {
                let (a, b, rest) = flight::split(&hello, 1400, Site::Cdn).unwrap();
                assert_eq!(a, [22]);
                assert!(rest.is_empty());
                assert_eq!([a, b].concat(), hello);
                assert!(flight::split(&hello, 664, Site::Cdn).is_err());
                let (a, b) = hello.split_at(first_write(&hello, 1400, Site::Cdn).unwrap());
                assert!(!a.is_empty() && !b.is_empty());
                assert_eq!([a, b].concat(), hello);
            } else {
                assert!(first_write(&hello, 1400, Site::Cdn).is_err());
                assert!(flight::split(&hello, 1400, Site::Cdn).is_err());
            }
        }
    }
}
