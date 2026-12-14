//! Internal x64 qualification. Only an owned, exclusively bound connection
//! to the public Discord fixture is eligible. No generic filter or URL input.
#[cfg(not(test))]
use crate::driver;
mod flight;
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
#[cfg(not(test))]
mod stage;
#[cfg(not(test))]
pub(super) use native::{compare, lifecycle, select, Verified};
#[cfg(not(test))]
pub(super) fn guard(dir: &std::path::Path) -> std::io::Result<()> {
    owner::guard(dir)
}

use crate::{media_check::Site, media_series::Sample};
use std::time::Duration;
use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4},
};
// Use only the DNS answer of one fixed site, never a subnet or a
// configured list. Reject unusable or oversized sets without truncation.
pub(crate) fn peers(mut addresses: Vec<SocketAddrV4>) -> io::Result<Vec<SocketAddrV4>> {
    addresses.sort_unstable();
    addresses.dedup();
    if !(1..=8).contains(&addresses.len())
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
        1 => Err(failures.remove(0)),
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
enum Decision {
    Relay,
    Engine(Trial),
}

#[derive(Default)]
struct Strategies(std::collections::BTreeMap<Endpoint, (Decision, Duration)>);

impl Strategies {
    fn record(&mut self, endpoint: Endpoint, selected: Option<Trial>, elapsed: Duration) {
        self.0.insert(
            endpoint,
            (selected.map_or(Decision::Relay, Decision::Engine), elapsed),
        );
    }

    // Only durations of successful transfers participate. Ties prefer
    // ordinary delivery, then a stable peer regardless of resolver order.
    fn preferred(&self, site: Site) -> Option<SocketAddrV4> {
        self.0
            .iter()
            .filter(|((s, _), _)| *s == site)
            .map(|((_, addr), (decision, elapsed))| (*elapsed, *decision != Decision::Relay, *addr))
            .min()
            .map(|(_, _, peer)| peer)
    }

    fn trial(&self, endpoint: Endpoint) -> Option<Trial> {
        match self.0.get(&endpoint) {
            Some((Decision::Engine(trial), _)) => Some(*trial),
            Some((Decision::Relay, _)) | None => None,
        }
    }

    fn all_relay(&self, endpoints: &[Endpoint]) -> io::Result<bool> {
        if endpoints.is_empty() || !self.0.keys().eq(endpoints) {
            return Err(io::Error::other("Incomplete public media selection"));
        }
        Ok(self.0.values().all(|(d, _)| *d == Decision::Relay))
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

// The diagnostic owns the whole record, including the TLS handshake.
fn first_write(record: &[u8], mss: usize, site: Site) -> io::Result<usize> {
    let bad = || io::Error::other("Unexpected Discord fixture ClientHello");
    if !matches!(record, [22, 3, 1..=3, _, _, 1, ..])
        || record.len() != 5 + u16::from_be_bytes([record[3], record[4]]) as usize
        || crate::tls::hello(&record[5..]).as_deref() != Some(site.host())
    {
        return Err(bad());
    }
    let name = site.host().as_bytes();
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

// The ordinary relay gets a head start. Only app-owned, independent
// public GETs may overlap. Once started, a driver probe must finish
// cleanup, even when the ordinary socket subsequently wins.
async fn choose_with_gate(
    relay: impl std::future::Future<Output = io::Result<Sample>>,
    mut measure: impl AsyncFnMut(Trial) -> io::Result<Sample>,
    head_start: Duration,
    active: &tokio::sync::Mutex<bool>,
) -> io::Result<(Option<Trial>, Duration)> {
    let mut relay = std::pin::pin!(relay);
    let mut pending = true;
    if let Ok(result) = tokio::time::timeout(head_start, &mut relay).await {
        pending = false;
        let sample = result?;
        if sample.response.is_ok() {
            return Ok((None, sample.elapsed));
        }
    }
    for trial in [Trial::Flight, Trial::Original] {
        // Waiting for another address to release its driver owns no
        // resources. A late ordinary winner can still leave the queue.
        let mut healthy = tokio::select! {
            biased;
            ordinary = &mut relay, if pending => {
                pending = false;
                let sample = ordinary?;
                if sample.response.is_ok() { return Ok((None, sample.elapsed)); }
                active.lock().await
            }
            guard = active.lock() => guard,
        };
        if !*healthy {
            return Err(io::Error::other("Earlier media check failed"));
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
                if sample.response.is_ok() { return Ok((None, sample.elapsed)); }
                measured
            }
            result = &mut candidate => {
                let measured = result?;
                *healthy = true;
                measured
            }
        };
        if result.response.is_ok() {
            return Ok((Some(trial), result.elapsed));
        }
    }
    if pending {
        let sample = relay.await?;
        if sample.response.is_ok() {
            return Ok((None, sample.elapsed));
        }
    }
    Err(io::Error::other(
        "No strategy verified the full public sticker",
    ))
}

// Even after dropping the probe, Windows can still report an active FIN.
// Wait only on a confirmed busy peer. An invalid table or changed route
// must abort without activating the adapter.
async fn wait_idle(
    mut check: impl FnMut() -> io::Result<()>,
    limit: std::time::Duration,
) -> io::Result<()> {
    use tokio::time::{sleep, timeout};
    timeout(limit, async {
        loop {
            match check() {
                Err(e) if e.kind() == io::ErrorKind::AddrInUse => {
                    sleep(std::time::Duration::from_millis(125)).await
                }
                result => return result,
            }
        }
    })
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "Sticker destination still busy after probes",
        )
    })?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(last: u8) -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, last), 443)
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
        assert_eq!(choices.trial(a), Some(Trial::Flight));
        assert_eq!(choices.trial(b), None);
        assert_eq!(choices.trial(c), Some(Trial::Original));
        assert_eq!(choices.trial(other), None);
        assert_eq!(
            choices.trial((a.0, SocketAddrV4::new(*a.1.ip(), 8443))),
            None
        );
    }

    #[test]
    fn shared_ip_never_reuses_another_sites_decision() {
        let cdn = (Site::Cdn, address(1));
        let mirror = (Site::Mirror, address(1));
        let mut choices = Strategies::default();
        choices.record(cdn, Some(Trial::Flight), Duration::ZERO);
        assert_eq!(choices.trial(mirror), None);
        assert!(choices.all_relay(&[cdn, mirror]).is_err());
        choices.record(mirror, Some(Trial::Original), Duration::ZERO);
        assert_eq!(choices.trial(cdn), Some(Trial::Flight));
        assert_eq!(choices.trial(mirror), Some(Trial::Original));
        assert!(!choices.all_relay(&[cdn, mirror]).unwrap());
        choices.record(mirror, None, Duration::ZERO);
        assert_eq!(choices.trial(mirror), None);
        assert_eq!(choices.trial(cdn), Some(Trial::Flight));
        choices.record(cdn, None, Duration::ZERO);
        assert!(choices.all_relay(&[cdn, mirror]).unwrap());
    }

    #[tokio::test]
    async fn idle_wait_requires_positive_evidence() {
        use std::time::Duration;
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
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(calls, 2);
        let invalid = wait_idle(
            || Err(io::ErrorKind::InvalidData.into()),
            Duration::from_secs(1),
        )
        .await
        .unwrap_err();
        assert_eq!(invalid.kind(), io::ErrorKind::InvalidData);
        let busy = wait_idle(
            || Err(io::ErrorKind::AddrInUse.into()),
            Duration::from_millis(10),
        )
        .await
        .unwrap_err();
        assert_eq!(busy.kind(), io::ErrorKind::TimedOut);
    }

    async fn choose(
        relay: impl std::future::Future<Output = io::Result<Sample>>,
        measure: impl AsyncFnMut(Trial) -> io::Result<Sample>,
        head_start: Duration,
    ) -> io::Result<Option<Trial>> {
        choose_with_gate(relay, measure, head_start, &tokio::sync::Mutex::new(true))
            .await
            .map(|(trial, _)| trial)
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
            Duration::ZERO,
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
        assert_eq!(choice, (None, Duration::from_millis(74)));
        assert!(*guard);
    }

    #[tokio::test]
    async fn failed_cleanup_prevents_a_waiting_candidate_from_starting() {
        let gate = tokio::sync::Mutex::new(true);
        let error = choose_with_gate(
            async { sample(false) },
            async |_| Err(io::Error::other("cleanup failed")),
            Duration::ZERO,
            &gate,
        )
        .await
        .unwrap_err();
        assert_eq!(error.to_string(), "cleanup failed");
        assert!(choose_with_gate(
            async { sample(false) },
            async |_| panic!("another attempt after fatal cleanup failure"),
            Duration::ZERO,
            &gate
        )
        .await
        .is_err());
    }

    fn sample(ok: bool) -> io::Result<crate::media_series::Sample> {
        Ok(crate::media_series::Sample {
            elapsed: std::time::Duration::ZERO,
            response: if ok {
                Ok(())
            } else {
                Err(io::Error::other("short"))
            },
        })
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
