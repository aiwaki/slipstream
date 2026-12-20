//! HTTP/1.1 control plane on a browser-owned socket. CONNECT transfers opaque
//! bytes. There is no certificate store, interception or replay after a 200.
use super::{
    adaptive::{discord_asset, Change, Learning, Outcome, Transport},
    geph::Geph,
    records,
};
use slipstream_core::routing_policy::{
    bundled_policy_v1, classify_route_policy, RouteClass, RoutePolicyResult, RoutingPolicyTables,
    ServiceGroup, StrategySet,
};
use slipstream_windows_adapter::packet_adapter::is_canonical_policy_host;
#[path = "relay/cold.rs"]
mod cold;
#[cfg(all(windows, feature = "system-preview"))]
#[path = "relay/socket_observer.rs"]
pub(crate) mod socket_observer;
#[path = "relay/system_media.rs"]
mod system_media;
use std::{
    io,
    net::SocketAddr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    time::{timeout, Instant},
};

const MAX_HEADER: usize = 16 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(30);
const RECORD_GAP: Duration = Duration::from_secs(12);
const DISCORD_START_RECORD_GAP: Duration = Duration::from_secs(3);
const DISCORD_PROGRESS_GAP: Duration = Duration::from_secs(5);
const GATEWAY_START_LIMIT: Duration = Duration::from_secs(60);
const LOCAL_HELLO_TIMEOUT: Duration = Duration::from_secs(5);

// The two public controls and the desktop client can use the gateway at
// the same time. Keep the reset and its timing in one observation.
#[cfg(feature = "media-engine")]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct GatewayReset {
    pub bytes: u64,
    pub complete: u64,
    pub since_reply: Duration,
    pub since_progress: Duration,
    pub partial_upload: usize,
    #[cfg(windows)]
    pub quiet: Option<String>,
    pub client_done: bool,
}

// The bounded trial can expire while a healthy gateway is still open.
// Keep relative timing from the same relay as the byte counts. A quiet
// connection is not evidence of failure or permission to change a route.
#[cfg(feature = "media-engine")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct GatewayCancellation {
    pub count: u64,
    pub largest: u64,
    pub complete: u64,
    pub since_reply: Duration,
    pub since_progress: Duration,
    pub client_done: bool,
    pub delivering: bool,
    pub partial_upload: usize,
}

#[cfg(feature = "media-engine")]
impl GatewayCancellation {
    fn observe(&mut self, p: &Progress) {
        self.count += 1;
        if p.downstream.bytes <= self.largest {
            return;
        }
        let now = Instant::now();
        *self = Self {
            count: self.count,
            largest: p.downstream.bytes,
            complete: p.downstream.progress_bytes(),
            since_reply: now.saturating_duration_since(p.last_reply),
            since_progress: now.saturating_duration_since(p.last_transfer()),
            client_done: p.client_done,
            delivering: p.delivering,
            partial_upload: p.partial_upload.map_or(0, |(n, _)| n),
        };
    }
}

#[derive(Default, serde::Serialize)]
struct Stats {
    opened: u64,
    active: u64,
    received: u64,
    failed: u64,
    unsupported: u64,
    local: u64,
    #[cfg(all(windows, test))]
    #[serde(skip)]
    voice_opens: u64,
    #[serde(skip)]
    system_media: u64,
    #[serde(skip)]
    media_hosts: [bool; 2],
    #[serde(skip)]
    media_requests: u64,
    #[serde(skip)]
    media_candidates: u64,
    switches: u64,
    #[serde(skip)]
    media_revocations: u64,
    geph: u64,
    geph_enabled: bool,
    last_error: Option<&'static str>,
    #[serde(skip)]
    ends: RelayEnds,
    // Internal aggregate only. Keep all application data out of diagnostics.
    #[cfg(feature = "media-engine")]
    #[serde(skip)]
    voice_gateway: (u64, RelayEnds),
    #[cfg(feature = "media-engine")]
    #[serde(skip)]
    paired_gateway_progress: (bool, bool),
    #[cfg(feature = "media-engine")]
    #[serde(skip)]
    gateway_gaps: (u64, u64, u64),
    #[cfg(all(windows, feature = "media-engine"))]
    #[serde(skip)]
    gateway_socket: Option<(u64, String)>,
    #[cfg(all(windows, feature = "media-engine"))]
    #[serde(skip)]
    gateway_ack_stalls: (u64, u32, u32),
    #[cfg(feature = "media-engine")]
    #[serde(skip)]
    fixed_gateway: (u64, u64),
    #[cfg(feature = "media-engine")]
    #[serde(skip)]
    gateway_reset: Option<GatewayReset>,
    #[cfg(feature = "media-engine")]
    #[serde(skip)]
    gateway_cancelled: GatewayCancellation,
    #[cfg(feature = "media-engine")]
    #[serde(skip)]
    discord_read_errors: [(u64, u64, u64); 3],
    #[cfg(feature = "media-engine")]
    #[serde(skip)]
    login_paths: std::collections::BTreeMap<LoginPath, LoginStats>,
}

impl Stats {
    fn observe_end(
        &mut self,
        policy: &RoutePolicyResult,
        p: &Progress,
        error: Option<io::ErrorKind>,
        _path: Option<TrialPath>,
    ) {
        #[cfg(feature = "media-engine")]
        let previous = self.ends;
        self.ends.observe(p, error);
        #[cfg(feature = "media-engine")]
        if _path.is_some_and(TrialPath::voice_gateway) && local_gateway(policy) {
            self.voice_gateway.1.observe(p, error);
        }
        #[cfg(feature = "media-engine")]
        if self.ends.record_timeout != previous.record_timeout && local_gateway(policy) {
            let (count, largest, complete) = &mut self.gateway_gaps;
            *count += 1;
            if p.downstream.bytes > *largest {
                *largest = p.downstream.bytes;
                *complete = p.downstream.progress_bytes();
            }
        }
        #[cfg(feature = "media-engine")]
        if let Some(TrialPath::Login(path)) = _path {
            if crate::adaptive::discord_origin(policy) {
                // Attribute only the winning terminal event. A late upload
                // error during drain must not also count as a read failure.
                let row = self.login_paths.entry(path).or_default();
                row.input_errors += self.ends.input_errors - previous.input_errors;
                row.write_errors += self.ends.write_errors - previous.write_errors;
                row.shutdown_errors += self.ends.shutdown_errors - previous.shutdown_errors;
                if self.ends.upstream_read != previous.upstream_read
                    && error == Some(io::ErrorKind::ConnectionReset)
                {
                    row.resets += 1;
                    row.partial += u64::from(p.downstream.truncated());
                    if p.downstream.bytes > row.largest {
                        row.largest = p.downstream.bytes;
                        row.complete = p.downstream.progress_bytes();
                    }
                }
            }
        }
        #[cfg(feature = "media-engine")]
        if self.ends.upstream_read != previous.upstream_read
            && policy.route_class == RouteClass::LocalBypass
            && policy.service_group == ServiceGroup::Discord
        {
            let index = match policy.host.as_str() {
                crate::adaptive::DISCORD_ORIGIN => 0,
                "gateway.discord.gg" => 1,
                _ if discord_asset(policy) => 2,
                _ => return,
            };
            if index == 1
                && error == Some(io::ErrorKind::ConnectionReset)
                && p.replied
                && p.downstream.bytes > self.gateway_reset.as_ref().map_or(0, |reset| reset.bytes)
            {
                let now = Instant::now();
                self.gateway_reset = Some(GatewayReset {
                    bytes: p.downstream.bytes,
                    complete: p.downstream.progress_bytes(),
                    since_reply: now.saturating_duration_since(p.last_reply),
                    since_progress: now.saturating_duration_since(p.last_transfer()),
                    partial_upload: p.partial_upload.map_or(0, |(count, _)| count),
                    #[cfg(windows)]
                    quiet: p.quiet.clone(),
                    client_done: p.client_done,
                });
            }
            let (no_reply, after_reply, resets) = &mut self.discord_read_errors[index];
            if p.replied {
                *after_reply += 1;
            } else {
                *no_reply += 1;
            }
            *resets += u64::from(error == Some(io::ErrorKind::ConnectionReset));
        }
        #[cfg(not(feature = "media-engine"))]
        let _ = policy;
    }
}

// Mutually exclusive observations per finished relay. A clean record
// boundary says nothing about whether an HTTP response was complete.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct RelayEnds {
    pub record_timeout: u64,
    pub socket_record_timeout: u64,
    pub other_timeout: u64,
    pub partial_eof: u64,
    pub empty_eof: u64,
    pub upstream_read: u64,
    pub delivery_timeout: u64,
    pub delivery_error: u64,
    pub upload_error: u64,
    // Break down upload_error without changing the terminal event totals.
    pub(crate) input_errors: u64,
    pub(crate) write_errors: u64,
    pub(crate) shutdown_errors: u64,
    pub unused: u64,
    pub cancelled: u64,
}

impl RelayEnds {
    // A later failure or cancellation of the other half cannot undo a
    // confirmed upstream EOF. A complete record boundary is inconclusive.
    fn observe(&mut self, p: &Progress, error: Option<io::ErrorKind>) {
        if p.failed_eof() {
            if p.downstream.truncated() {
                self.partial_eof += 1;
            } else {
                self.empty_eof += 1;
            }
            return;
        }
        // A failed download pump can be a socket read or a write to the
        // client. Only the former invokes input_closed(true).
        match error {
            Some(io::ErrorKind::TimedOut) if p.server_failed && p.downstream.truncated() => {
                if p.read_gap_expired {
                    self.record_timeout += 1;
                } else {
                    self.socket_record_timeout += 1;
                }
            }
            Some(io::ErrorKind::TimedOut) if p.download_failed && !p.server_failed => {
                self.delivery_timeout += 1
            }
            Some(io::ErrorKind::TimedOut) => self.other_timeout += 1,
            Some(_) if p.server_failed => self.upstream_read += 1,
            Some(_) if p.download_failed => self.delivery_error += 1,
            Some(_) => {
                self.upload_error += 1;
                // A clean client FIN leads to shutdown of the remote writer.
                // A failed ClientHello read can return before pump starts,
                // with neither client_done nor upload_failed set.
                if p.client_done && !p.client_read_failed {
                    self.shutdown_errors += 1;
                } else if p.upload_failed {
                    self.write_errors += 1;
                } else {
                    self.input_errors += 1;
                }
            }
            None if !p.replied && p.client_done && p.waiting.is_none() => self.unused += 1,
            _ => {}
        }
    }
}

// Dropping the relay future (e.g. at trial shutdown) is not a network error.
struct ActiveRelay<'a> {
    #[cfg(feature = "media-engine")]
    session_gateway: bool,
    stats: &'a Mutex<Stats>,
    progress: Mutex<Progress>,
}
impl Drop for ActiveRelay<'_> {
    fn drop(&mut self) {
        let mut stats = self.stats.lock().unwrap_or_else(|e| e.into_inner());
        stats.active -= 1;
        let p = self.progress.get_mut().unwrap_or_else(|e| e.into_inner());
        if !p.reported {
            stats.ends.cancelled += 1;
            // A live connection can end with the session without ever
            // publishing a terminal outcome. Preserve progress, never
            // infer a transport failure or update learning on cancellation.
            #[cfg(feature = "media-engine")]
            if self.session_gateway {
                stats.gateway_cancelled.observe(p);
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Scope {
    Preview,
    Gallery,
    DiscordClient,
}

fn local_discord_control(policy: &RoutePolicyResult) -> bool {
    policy.service_group == ServiceGroup::Discord
        && policy.route_class == RouteClass::LocalBypass
        && policy.strategy_set == StrategySet::FakeOnly
}

// A CONNECT request has no URL scheme. The process-local PAC selects WSS,
// then the listener independently checks the owner, authority and policy.
fn voice_control(policy: &RoutePolicyResult) -> bool {
    local_discord_control(policy)
        && policy
            .host
            .strip_suffix(".discord.media")
            .is_some_and(|label| !label.is_empty() && !label.contains('.'))
}

pub(super) struct Session {
    origin: String,
    prefix: String,
    tables: RoutingPolicyTables,
    scope: Scope,
    #[cfg(all(windows, feature = "media-engine", target_arch = "x86_64"))]
    pub(super) desktop: Option<crate::lease::Monitor>,
    stats: Mutex<Stats>,
    // Only the single public sticker check owns this slot.
    #[cfg(all(windows, feature = "system-preview"))]
    pub(crate) media_trace: Option<std::sync::OnceLock<socket_observer::Report>>,
    learning: Mutex<Learning>,
    // An ECH extension may be GREASE or hide another origin. Its
    // transfers cannot affect visible login or gateway history.
    #[cfg(feature = "media-engine")]
    outer_origins: Mutex<Learning>,
    // Missing ownership or DNS proof must not spend a verified
    // connection's retry, even when both sockets use the same address.
    #[cfg(feature = "media-engine")]
    unverified_gateway: Mutex<Learning>,
    discord_checked: tokio::sync::Mutex<bool>,
    geph: Option<Geph>,
    // Test output can correlate separate cold attempts without printing
    // an address, URL, or any of the browser's TLS bytes.
    #[cfg(test)]
    discord_test_peers: Mutex<Vec<SocketAddr>>,
}

#[derive(Debug, PartialEq)]
enum Request {
    Page,
    Status,
    Icon,
    Connect(RoutePolicyResult),
    Reject(&'static str),
    NotFound,
}

#[derive(Clone, Copy, PartialEq)]
#[allow(dead_code)] // Only the x64 session knows when the origin peer is fixed.
pub(crate) enum TrialPath {
    Ordinary,
    DesktopDirect,
    FixedGateway,
    VoiceGateway,
    UnverifiedGateway,
    PairedGateway,
    PairedOuterGateway,
    OuterGateway,
    EligibleGateway,
    #[cfg(feature = "media-engine")]
    Login(LoginPath),
}

impl TrialPath {
    fn paired_gateway(self) -> bool {
        matches!(self, Self::PairedGateway | Self::PairedOuterGateway)
    }

    fn voice_gateway(self) -> bool {
        self.paired_gateway() || matches!(self, Self::VoiceGateway | Self::UnverifiedGateway)
    }
}

pub(crate) fn local_gateway(policy: &RoutePolicyResult) -> bool {
    policy.host == "gateway.discord.gg"
        && policy.service_group == ServiceGroup::Discord
        && policy.route_class == RouteClass::LocalBypass
}

// These labels describe only how the socket was opened. They do not
// identify the process or any HTTP request inside the connection.
#[cfg(feature = "media-engine")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[allow(dead_code)] // Constructed in the x64 trial.
pub(crate) enum LoginPath {
    Preconnected,
    OuterEch,
    OuterHandoff,
    Unranked,
    Preferred,
    Changed,
    Fallback,
}

#[cfg(feature = "media-engine")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct LoginStats {
    pub opens: u64,
    pub resets: u64,
    pub partial: u64,
    pub largest: u64,
    pub complete: u64,
    pub input_errors: u64,
    pub write_errors: u64,
    pub shutdown_errors: u64,
}

enum Framing<'a> {
    Adaptive,
    PairedControl,
    SystemHandoff,
    PairedMedia,
    #[cfg(feature = "media-engine")]
    PairedAsset(Option<Instant>, &'a (dyn Fn() + Sync)),
    #[cfg(feature = "media-engine")]
    GatewayHandoff(Instant),
    #[cfg_attr(not(feature = "media-engine"), allow(dead_code))]
    LoginHandoff(Instant, &'a (dyn Fn() + Sync)),
    #[cfg(any(test, feature = "system-preview"))]
    #[cfg_attr(not(test), allow(dead_code))] // Selected only by the system binary.
    MeasuredMedia,
}

impl Framing<'_> {
    fn first_response_limit(&self, class: RouteClass) -> Duration {
        match self {
            // A cold paired transfer may wait for two eight-second trials
            // and DNS validation. Do not extend an in-progress record.
            Self::PairedMedia => IO_TIMEOUT,
            Self::SystemHandoff => RECORD_GAP,
            _ if class == RouteClass::LocalBypass => LOCAL_HELLO_TIMEOUT,
            _ => RECORD_GAP,
        }
    }
}

impl Session {
    // A race can schedule more than one TCP open for a single CONNECT.
    // Count decisions without attributing an empty flow to a particular peer.
    pub(super) fn media_candidate(&self, first: bool) {
        if self.scope == Scope::Gallery {
            let mut stats = self.stats.lock().unwrap();
            stats.media_requests += u64::from(first);
            stats.media_candidates += 1;
        }
    }

    pub(super) fn report_gallery(
        &self,
        decoded: bool,
        exited: bool,
        mut output: impl std::io::Write,
        mut diagnostics: impl std::io::Write,
    ) -> std::io::Result<()> {
        let stats = self
            .stats
            .lock()
            .map_err(|_| std::io::Error::other("No gallery counters"))?;
        let (system, local, geph) = (stats.system_media, stats.local, stats.geph);
        let [cdn, mirror] = stats.media_hosts;
        let paired = decoded && (self.scope != Scope::Gallery || (cdn && mirror));
        let (requests, candidates) = (stats.media_requests, stats.media_candidates);
        drop(stats);
        writeln!(output, "paired_gallery={paired} system_media={system} local={local} geph={geph} exit_ok={exited}")?;
        if paired && exited && system >= 2 && system == local && geph == 0 {
            if self.scope == Scope::Gallery {
                let _ = writeln!(
                    diagnostics,
                    "gallery_dials requests={requests} candidates={candidates}"
                );
            }
            Ok(())
        } else {
            // A complete render can lack the /32 handoff on one or both hosts.
            // Keep the paired verdict strict. Failed renders already report gallery_state.
            if decoded && !paired {
                let _ = writeln!(
                    diagnostics,
                    "gallery_render verified=true cdn_handoff={cdn} mirror_handoff={mirror}"
                );
            }
            Err(std::io::Error::other("Incomplete system media gallery"))
        }
    }

    #[cfg(feature = "media-engine")]
    #[allow(dead_code)] // The private system owner reports this independently of voice UDP.
    pub(crate) fn voice_gateway_stats(&self) -> (u64, RelayEnds) {
        self.stats.lock().unwrap().voice_gateway
    }

    // Sticky, process-local observations. The second bit requires a successful
    // first write on the replacement ticket, never just a new TCP connection.
    #[cfg(feature = "media-engine")]
    #[allow(dead_code)] // Only read by the paired system owner.
    pub(crate) fn paired_gateway_progress(&self) -> (bool, bool) {
        self.stats.lock().unwrap().paired_gateway_progress
    }

    #[cfg(feature = "media-engine")]
    #[allow(dead_code)] // Only read after the internal combined trial.
    pub(crate) fn gateway_gaps(&self) -> (u64, u64, u64) {
        self.stats.lock().unwrap().gateway_gaps
    }

    #[cfg(all(windows, feature = "media-engine"))]
    #[allow(dead_code)] // Read only by the Windows trial controller.
    pub(crate) fn gateway_socket(&self) -> Option<String> {
        self.stats
            .lock()
            .unwrap()
            .gateway_socket
            .as_ref()
            .map(|(_, line)| line.clone())
    }

    #[cfg(all(windows, feature = "media-engine"))]
    #[allow(dead_code)]
    pub(crate) fn gateway_ack_stalls(&self) -> (u64, u32, u32) {
        self.stats.lock().unwrap().gateway_ack_stalls
    }

    #[cfg(feature = "media-engine")]
    #[allow(dead_code)]
    pub(crate) fn gateway_reset(&self) -> Option<GatewayReset> {
        self.stats.lock().unwrap().gateway_reset.clone()
    }

    #[cfg(feature = "media-engine")]
    #[allow(dead_code)]
    pub(crate) fn gateway_cancelled(&self) -> GatewayCancellation {
        self.stats.lock().unwrap().gateway_cancelled
    }

    #[cfg(feature = "media-engine")]
    #[allow(dead_code)]
    pub(crate) fn fixed_gateway(&self) -> (u64, u64) {
        self.stats.lock().unwrap().fixed_gateway
    }

    #[cfg(feature = "media-engine")]
    #[allow(dead_code)] // Used only in the x64 session and relay tests.
    pub(crate) fn gateway_retry(
        &self,
        policy: &RoutePolicyResult,
        original: SocketAddr,
        peers: &[SocketAddr],
    ) -> Result<crate::adaptive::GatewayChoice, crate::adaptive::GatewaySkip> {
        self.learning
            .lock()
            .unwrap()
            .gateway_retry(policy, Instant::now(), original, peers)
    }

    #[cfg(all(windows, feature = "media-engine", target_arch = "x86_64"))]
    #[allow(dead_code)]
    pub(crate) fn gateway_open_failed(&self, choice: crate::adaptive::GatewayChoice) {
        self.learning
            .lock()
            .unwrap()
            .gateway_open_failed(choice, Instant::now());
    }

    /// Login, gateway and media. Resets are a subset of the first two
    /// counters (before and after the first upstream byte) in each row.
    #[cfg(feature = "media-engine")]
    #[allow(dead_code)] // Only read after the internal combined trial.
    pub(crate) fn discord_read_errors(&self) -> [(u64, u64, u64); 3] {
        self.stats.lock().unwrap().discord_read_errors
    }

    #[cfg(feature = "media-engine")]
    #[allow(dead_code)] // Only read after the internal combined trial.
    pub(crate) fn login_paths(&self) -> std::collections::BTreeMap<LoginPath, LoginStats> {
        self.stats.lock().unwrap().login_paths.clone()
    }

    #[allow(dead_code)] // Only the system preview reports this snapshot.
    pub(crate) fn relay_ends(&self) -> RelayEnds {
        self.stats.lock().unwrap().ends
    }

    #[cfg(all(windows, feature = "system-preview"))]
    #[allow(dead_code)] // Only reported by the system preview.
    pub(crate) fn media_observation(&self) -> Option<(&str, u64)> {
        let report = self.media_trace.as_ref()?.get()?;
        Some((&report.counters, self.stats.lock().unwrap().received))
    }

    #[cfg(all(windows, feature = "system-preview"))]
    #[allow(dead_code)] // Only reported by the single system media check.
    pub(crate) fn media_socket_error(&self) -> Option<io::ErrorKind> {
        self.media_trace.as_ref()?.get()?.read_error
    }

    #[cfg(any(test, all(feature = "media-engine", target_arch = "x86_64")))]
    pub(super) fn discord_client(local: SocketAddr, token: &str) -> Self {
        Self {
            scope: Scope::DiscordClient,
            // Preserve the short per-host burst preference for images.
            ..Self::media_only(local, token)
        }
    }

    pub(super) fn media_only(local: SocketAddr, token: &str) -> Self {
        Self {
            scope: Scope::Gallery,
            learning: Mutex::new(Learning::media_only()),
            ..Self::new(local, token, None)
        }
    }

    pub(super) fn new(local: SocketAddr, token: &str, geph: Option<Geph>) -> Self {
        Self {
            origin: local.to_string(),
            prefix: format!("/{token}/"),
            tables: bundled_policy_v1(),
            scope: Scope::Preview,
            #[cfg(all(windows, feature = "media-engine", target_arch = "x86_64"))]
            desktop: None,
            stats: Mutex::new(Stats {
                geph_enabled: geph.is_some(),
                ..Stats::default()
            }),
            learning: Mutex::default(),
            #[cfg(feature = "media-engine")]
            // Same starting policy, independent feedback and expiry.
            outer_origins: Mutex::new(Learning::default()),
            #[cfg(feature = "media-engine")]
            unverified_gateway: Mutex::default(),
            #[cfg(all(windows, feature = "system-preview"))]
            media_trace: None,
            discord_checked: tokio::sync::Mutex::new(false),
            geph,
            #[cfg(test)]
            discord_test_peers: Mutex::default(),
        }
    }

    #[cfg(test)]
    fn discord_test_peer(&self, host: &str, peer: Option<SocketAddr>) -> Option<usize> {
        let peer = peer.filter(|_| matches!(host, "discord.com" | "cdn.discordapp.com"))?;
        let mut labels = self.discord_test_peers.lock().unwrap();
        if let Some(index) = labels.iter().position(|old| *old == peer) {
            return Some(index);
        }
        if labels.len() >= 16 {
            return None;
        }
        labels.push(peer);
        Some(labels.len() - 1)
    }

    pub(super) fn error(&self, reason: &'static str) {
        let mut stats = self.stats.lock().unwrap();
        stats.last_error = Some(reason);
        if matches!(reason, "target" | "policy" | "geph_off") {
            stats.unsupported += 1;
        } else {
            stats.failed += 1;
        }
    }

    fn parse(&self, bytes: &[u8]) -> Option<Request> {
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut req = httparse::Request::new(&mut headers);
        if req.parse(bytes).ok()? != httparse::Status::Complete(bytes.len())
            || req.version != Some(1)
        {
            return None;
        }
        let path = req.path?;
        let mut hosts = req
            .headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case("host"));
        let host = std::str::from_utf8(hosts.next()?.value).ok()?;
        if hosts.next().is_some()
            || req.headers.iter().any(|h| {
                h.name.eq_ignore_ascii_case("transfer-encoding")
                    || h.name.eq_ignore_ascii_case("content-length")
            })
        {
            return None;
        }
        match req.method? {
            "GET" if host == self.origin => Some(match path.strip_prefix(&self.prefix) {
                Some("") => Request::Page,
                Some("status.json") => Request::Status,
                Some("mark.png") => Request::Icon,
                _ => Request::NotFound,
            }),
            "CONNECT" if path.eq_ignore_ascii_case(host) => Some(self.route(path)),
            "CONNECT" => None,
            _ => Some(Request::NotFound),
        }
    }

    fn route(&self, authority: &str) -> Request {
        let Some(policy) = authority
            .strip_suffix(":443")
            .and_then(|host| self.classify(host))
        else {
            return Request::Reject("target");
        };
        match self.rejection(&policy) {
            None => Request::Connect(policy),
            Some(why) => Request::Reject(why),
        }
    }

    /// Validate an exact DNS hostname without port, credentials or path.
    /// Classification alone never authorizes a connection.
    pub(crate) fn classify(&self, host: &str) -> Option<RoutePolicyResult> {
        let host = host.to_ascii_lowercase();
        if !is_canonical_policy_host(&host)
            || host.ends_with(".localhost")
            || host.ends_with(".local")
            || host.ends_with(".home.arpa")
            || host
                .rsplit('.')
                .next()
                .is_none_or(|tld| !tld.bytes().any(|b| b.is_ascii_alphabetic()))
        {
            return None;
        }
        Some(classify_route_policy(&host, &self.tables))
    }

    // The system adapter can inspect a fragmented Gateway hello only
    // for paired launches. The owner and original peer still need proof.
    #[cfg(any(test, feature = "system-preview"))]
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn allow_fragmented(&self, host: &str, paired_gateway: bool) -> bool {
        self.classify(host).is_some_and(|policy| {
            discord_asset(&policy) || (paired_gateway && local_gateway(&policy))
        })
    }

    fn rejection(&self, policy: &RoutePolicyResult) -> Option<&'static str> {
        if self.scope != Scope::Preview
            && !discord_asset(policy)
            && !(self.scope == Scope::DiscordClient && voice_control(policy))
        {
            return Some("policy");
        }
        let protected = policy.service_group.is_protected_local_bypass();
        match (policy.route_class, policy.strategy_set) {
            (RouteClass::GeoExit, StrategySet::Geph) if !protected => {
                self.geph.is_none().then_some("geph_off")
            }
            (RouteClass::LocalBypass, StrategySet::FakeOnly) if protected => None,
            (RouteClass::DirectFirst, StrategySet::DirectFirst) => None,
            (RouteClass::DirectPassthrough, StrategySet::Direct)
            | (RouteClass::Unknown, StrategySet::General)
                if !protected =>
            {
                None
            }
            _ => Some("policy"),
        }
    }

    // Take the speculative batch ID under the ranking lock. Only the
    // two media hosts use this path. Neither requires login selection.
    pub(super) fn scoped_order(
        &self,
        policy: &RoutePolicyResult,
        peers: &mut [SocketAddr],
    ) -> Option<(Option<u64>, Option<u64>)> {
        if self.scope == Scope::Preview || !discord_asset(policy) {
            return None;
        }
        let mut learning = self.learning.lock().unwrap();
        let hint = learning.rank(policy, Instant::now(), peers);
        Some((hint, learning.burst_id(policy)))
    }

    pub(super) fn release_burst(&self, policy: &RoutePolicyResult, id: u64) {
        self.learning.lock().unwrap().release_burst(policy, id);
    }

    /// Only call with a fully validated, fresh DNS answer. In system mode
    /// the original IP must also be present and the dialer uplink-bound.
    pub(crate) async fn peer_order<F>(
        &self,
        policy: &RoutePolicyResult,
        peers: &mut [SocketAddr],
        dial: impl Fn(SocketAddr) -> F,
    ) -> Option<u64>
    where
        F: std::future::Future<Output = io::Result<TcpStream>> + Send + 'static,
    {
        if cold::eligible(policy, peers) {
            // Share the first check across concurrent connections. Charge it
            // before awaiting the network, even if the caller is cancelled.
            let mut checked = self.discord_checked.lock().await;
            if !*checked {
                *checked = true;
                let ticket = self
                    .learning
                    .lock()
                    .unwrap()
                    .cold_attempt(policy, Instant::now());
                if let Some(ticket) = ticket {
                    let hint = cold::select(peers, dial).await;
                    #[cfg(test)]
                    eprintln!("discord cold hint={}", hint.is_some());
                    if let Some(peer) = hint {
                        self.learning
                            .lock()
                            .unwrap()
                            .seed(policy, ticket, Instant::now(), peer);
                    }
                }
            }
        }
        self.learning
            .lock()
            .unwrap()
            .rank(policy, Instant::now(), peers)
    }

    #[cfg(all(windows, feature = "media-engine", target_arch = "x86_64"))]
    #[allow(dead_code)] // Only the session trial performs a second DNS lookup.
    pub(crate) fn current_preference(
        &self,
        policy: &RoutePolicyResult,
        peer: SocketAddr,
    ) -> Option<u64> {
        self.learning
            .lock()
            .unwrap()
            .current_preference(policy, Instant::now(), peer)
    }

    pub(crate) fn preferred_open_failed(
        &self,
        policy: &RoutePolicyResult,
        peer: SocketAddr,
        hint: u64,
    ) {
        let revoked =
            self.learning
                .lock()
                .unwrap()
                .preferred_open_failed(policy, Instant::now(), peer, hint);
        if revoked && discord_asset(policy) {
            self.stats.lock().unwrap().media_revocations += 1;
        }
    }

    #[cfg(all(windows, feature = "media-engine", target_arch = "x86_64"))]
    #[allow(dead_code)]
    pub(crate) fn geph_transport(&self, pid: u32) -> Option<bool> {
        self.geph.as_ref()?.transport(pid)
    }

    /// Only the selected Geph client can open a reviewed geo-exit route.
    /// Geph::connect verifies the exact route policy and socket ownership.
    pub(crate) async fn geo_stream(&self, host: &str) -> Result<TcpStream, &'static str> {
        self.geph
            .as_ref()
            .ok_or("geph_off")?
            .connect(host, &self.tables)
            .await
    }

    pub(super) async fn handle(&self, mut socket: TcpStream) {
        let request = match timeout(Duration::from_secs(8), read_header(&mut socket)).await {
            Ok(Ok(bytes)) => self.parse(&bytes),
            _ => return,
        };
        match request {
            Some(Request::Page) => {
                respond(
                    &mut socket,
                    "200 OK",
                    "text/html; charset=utf-8",
                    include_bytes!("index.html"),
                )
                .await
            }
            Some(Request::Icon) => {
                respond(
                    &mut socket,
                    "200 OK",
                    "image/png",
                    include_bytes!("../../../../../app-tauri/src-tauri/icons/64x64.png"),
                )
                .await
            }
            Some(Request::Status) => {
                let bytes = serde_json::to_vec(&*self.stats.lock().unwrap()).unwrap();
                respond(&mut socket, "200 OK", "application/json", &bytes).await;
            }
            Some(Request::Connect(policy)) => {
                let result = if policy.route_class == RouteClass::GeoExit {
                    self.geo_stream(&policy.host).await
                } else {
                    super::connect::connect(&policy, self).await
                };
                match result {
                    Ok(remote) => self.tunnel(socket, remote, &policy).await,
                    Err(why) => {
                        #[cfg(test)]
                        eprintln!("reject {:?} {why}", policy.service_group);
                        self.reject(&mut socket, why).await
                    }
                }
            }
            Some(Request::Reject(reason)) => self.reject(&mut socket, reason).await,
            Some(Request::NotFound) => {
                respond(&mut socket, "404 Not Found", "text/plain", b"").await
            }
            None => respond(&mut socket, "400 Bad Request", "text/plain", b"").await,
        }
    }

    async fn reject(&self, socket: &mut TcpStream, reason: &'static str) {
        self.error(reason);
        let status = match reason {
            "policy" | "target" | "geph_off" => "403 Forbidden",
            "timeout" => "504 Gateway Timeout",
            _ => "502 Bad Gateway",
        };
        respond(socket, status, "text/plain", reason.as_bytes()).await;
    }

    async fn tunnel(&self, mut client: TcpStream, remote: TcpStream, policy: &RoutePolicyResult) {
        if let Some(reason) = self.rejection(policy) {
            return self.reject(&mut client, reason).await;
        }
        if !matches!(
            timeout(
                IO_TIMEOUT,
                client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            )
            .await,
            Ok(Ok(()))
        ) {
            return;
        }
        self.relay_tls(client, remote, policy).await;
    }

    /// Only the tray-owned system helper calls this after handling all
    /// protected services. No DNS, dial, CONNECT or peer selection here.
    #[cfg(feature = "media-engine")]
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) async fn relay_desktop_default<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        mut client: S,
        mut remote: TcpStream,
        visible: Option<&RoutePolicyResult>,
        failures: &AtomicU64,
    ) -> io::Result<()> {
        if let Some(policy) = visible.filter(|p| {
            !p.service_group.is_protected_local_bypass()
                && matches!(
                    (p.route_class, p.strategy_set),
                    (RouteClass::DirectFirst, StrategySet::DirectFirst)
                        | (RouteClass::Unknown, StrategySet::General)
                )
        }) {
            self.transfer(
                client,
                remote,
                policy,
                Framing::Adaptive,
                Some((failures, TrialPath::DesktopDirect)),
            )
            .await;
        } else {
            tokio::io::copy_bidirectional(&mut client, &mut remote).await?;
        }
        Ok(())
    }

    /// Relay one already-admitted stream from its first TLS record.
    /// The caller owns destination validation and the connection to it.
    /// A transparent client never receives an HTTP proxy response here.
    pub(crate) async fn relay_tls<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        client: S,
        remote: TcpStream,
        policy: &RoutePolicyResult,
    ) {
        self.relay_routed_tls(client, remote, policy, false).await
    }

    pub(crate) async fn relay_routed_tls<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        client: S,
        remote: TcpStream,
        policy: &RoutePolicyResult,
        visible_paired: bool,
    ) {
        // Publish before the first TLS byte. Keep the handle in this
        // future until completion or cancellation of this exact transfer.
        let handoff = system_media::handoff(self, &remote, policy);
        let framing = match &handoff {
            Some(system_media::Handoff::Paired(_)) => Framing::PairedMedia,
            Some(system_media::Handoff::ExactRoute) => Framing::SystemHandoff,
            // Same adaptive framing and learning as a regular stream.
            // Only a failed response closes the remaining upload early.
            None if visible_paired
                && (voice_control(policy)
                    || (local_discord_control(policy)
                        && matches!(
                            policy.host.as_str(),
                            "discord.com" | "updates.discord.com"
                        ))) =>
            {
                Framing::PairedControl
            }
            None => Framing::Adaptive,
        };
        self.transfer(client, remote, policy, framing, None).await
    }

    /// The caller verifies the exact site, peer and live selection. Reproduce
    /// the ordinary probe's fresh framing without sharing its host's history.
    #[cfg(any(test, feature = "system-preview"))]
    #[cfg_attr(not(test), allow(dead_code))] // Both binaries compile this module.
    pub(crate) async fn relay_measured_media<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        client: S,
        remote: TcpStream,
        policy: &RoutePolicyResult,
    ) {
        self.transfer(client, remote, policy, Framing::MeasuredMedia, None)
            .await
    }

    /// Only for already admitted application origins and media peers whose
    /// measured decision was Relay. The two scopes keep separate framing.
    #[cfg(any(test, feature = "media-engine"))]
    #[allow(dead_code)] // Only the system trial owns the adapter counter.
    pub(crate) async fn relay_trial<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        client: S,
        remote: TcpStream,
        policy: &RoutePolicyResult,
        failures: &AtomicU64,
        path: TrialPath,
    ) {
        let framing = if policy.route_class == RouteClass::LocalBypass
            && policy.service_group == ServiceGroup::Discord
            && (matches!(policy.host.as_str(), "discord.com" | "gateway.discord.gg")
                || (path == TrialPath::Ordinary && policy.host == "updates.discord.com"))
        {
            Framing::Adaptive
        } else {
            // transfer rejects every other policy outside the two media sites.
            Framing::MeasuredMedia
        };
        self.transfer(client, remote, policy, framing, Some((failures, path)))
            .await
    }

    /// Only the paired system worker owns this proof. A started transfer
    /// already sent its first record. Otherwise use the measured relay.
    #[cfg(feature = "media-engine")]
    #[allow(dead_code)] // Only the system binary owns this handoff.
    pub(crate) async fn relay_paired_asset<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        client: S,
        remote: TcpStream,
        policy: &RoutePolicyResult,
        failures: &AtomicU64,
        started: Option<Instant>,
        on_failure: &(dyn Fn() + Sync),
    ) {
        self.transfer(
            client,
            remote,
            policy,
            Framing::PairedAsset(started, on_failure),
            Some((failures, TrialPath::Ordinary)),
        )
        .await
    }

    /// The trial caller has pinned the original outer gateway socket and
    /// sent exactly the first TLS record. Continue with the unread client
    /// bytes and the original first-byte deadline. Never reopen or replay.
    #[cfg(feature = "media-engine")]
    #[allow(dead_code)] // Only the system trial owns this handoff.
    pub(crate) async fn relay_gateway_handoff<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        client: S,
        remote: TcpStream,
        policy: &RoutePolicyResult,
        failures: &AtomicU64,
        started: Instant,
    ) {
        self.transfer(
            client,
            remote,
            policy,
            Framing::GatewayHandoff(started),
            Some((failures, TrialPath::OuterGateway)),
        )
        .await
    }

    /// Continue after the original login peer received the first record.
    /// Publish this flow's confirmed failure before the final client drain,
    /// which can be cancelled or outlast the next independent connection.
    #[cfg(feature = "media-engine")]
    #[allow(dead_code)] // Only the system trial owns this handoff.
    pub(crate) async fn relay_login_handoff<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        client: S,
        remote: TcpStream,
        policy: &RoutePolicyResult,
        failures: &AtomicU64,
        started: Instant,
        on_failure: &(dyn Fn() + Sync),
    ) {
        self.transfer(
            client,
            remote,
            policy,
            Framing::LoginHandoff(started, on_failure),
            Some((failures, TrialPath::Login(LoginPath::OuterHandoff))),
        )
        .await
    }

    async fn transfer<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        client: S,
        mut remote: TcpStream,
        policy: &RoutePolicyResult,
        framing: Framing<'_>,
        trial: Option<(&AtomicU64, TrialPath)>,
    ) {
        // Publish the same failure to the trial at the point it is known.
        // The adapter can drop this future during a final drain after EOF.
        let fail = |reason| {
            self.error(reason);
            if let Some((counter, _)) = trial {
                counter.fetch_add(1, Ordering::Relaxed);
            }
        };
        if let Some(reason) = self.rejection(policy) {
            return fail(reason);
        }
        // Only a learned choice can earn or revoke a hint. Both isolated
        // paths still validate TLS records and report transfer outcomes.
        let system = matches!(framing, Framing::SystemHandoff | Framing::PairedMedia);
        let desktop_direct = matches!(trial, Some((_, TrialPath::DesktopDirect)));
        let learning = match trial {
            #[cfg(feature = "media-engine")]
            Some((_, TrialPath::Login(LoginPath::OuterEch)))
                if crate::adaptive::discord_origin(policy) =>
            {
                &self.outer_origins
            }
            #[cfg(feature = "media-engine")]
            Some((_, TrialPath::OuterGateway | TrialPath::PairedOuterGateway))
                if local_gateway(policy) =>
            {
                &self.outer_origins
            }
            #[cfg(feature = "media-engine")]
            Some((_, TrialPath::UnverifiedGateway)) if local_gateway(policy) => {
                &self.unverified_gateway
            }
            _ => &self.learning,
        };
        let gateway = matches!(
            trial,
            Some((
                _,
                TrialPath::FixedGateway | TrialPath::OuterGateway | TrialPath::EligibleGateway
            ))
        ) && local_gateway(policy);
        // The paired tray and the bounded voice trial share counters and
        // reply handling. Only the paired launch checks for stalled uploads.
        let paired_gateway =
            trial.is_some_and(|(_, path)| path.paired_gateway()) && local_gateway(policy);
        let voice_gateway =
            trial.is_some_and(|(_, path)| path.voice_gateway()) && local_gateway(policy);
        let gateway_reply = gateway || voice_gateway;
        let (attempt, cap, handoff): (_, _, Option<Instant>) = match framing {
            Framing::Adaptive | Framing::PairedControl => {
                let ticket =
                    learning
                        .lock()
                        .unwrap()
                        .begin_scoped(policy, Instant::now(), desktop_direct);
                (ticket, ticket.and_then(|a| a.mode.cap()), None)
            }
            Framing::SystemHandoff | Framing::PairedMedia if discord_asset(policy) => {
                (None, None, None)
            }
            #[cfg(feature = "media-engine")]
            Framing::PairedAsset(started, _)
                if discord_asset(policy) && started.is_none_or(|t| t <= Instant::now()) =>
            {
                let cap = match started {
                    Some(_) => None,
                    None => Learning::initial_mode(policy).and_then(|m| m.cap()),
                };
                (None, cap, started)
            }
            #[cfg(feature = "media-engine")]
            Framing::GatewayHandoff(started)
                if gateway
                    && matches!(trial, Some((_, TrialPath::OuterGateway)))
                    && started <= Instant::now() =>
            {
                (None, None, Some(started))
            }
            #[cfg(feature = "media-engine")]
            Framing::LoginHandoff(started, _)
                if crate::adaptive::discord_origin(policy)
                    && matches!(trial, Some((_, TrialPath::Login(LoginPath::OuterHandoff))))
                    && started <= Instant::now() =>
            {
                (None, None, Some(started))
            }
            #[cfg(any(test, feature = "system-preview"))]
            Framing::MeasuredMedia if discord_asset(policy) => (
                None,
                Learning::initial_mode(policy).and_then(|m| m.cap()),
                None,
            ),
            _ => return fail("policy"),
        };
        // The paired proxy owns the first response and record deadlines
        // until its FIN. Then the system relay must bound a missing reply
        // or a partial tail, even if the server never closes.
        let engine_asset = handoff.is_some() && discord_asset(policy);
        let proxy_fin = engine_asset.then(tokio::sync::Notify::new);
        let local = cap.is_some() || system || handoff.is_some();
        if policy.route_class == RouteClass::LocalBypass && !local {
            return fail("policy");
        }
        {
            let mut stats = self.stats.lock().unwrap();
            stats.opened += 1;
            stats.active += 1;
            #[cfg(feature = "media-engine")]
            if voice_gateway {
                stats.voice_gateway.0 += 1;
            }
            #[cfg(feature = "media-engine")]
            if let Some((_, TrialPath::Login(path))) = trial {
                if crate::adaptive::discord_origin(policy) {
                    stats.login_paths.entry(path).or_default().opens += 1;
                }
            }
            if policy.route_class == RouteClass::GeoExit {
                stats.geph += 1;
            } else if local {
                stats.local += 1;
                #[cfg(all(windows, test))]
                if voice_control(policy) {
                    stats.voice_opens += 1;
                }
                stats.system_media += u64::from(system);
                if system && self.scope == Scope::Gallery {
                    match policy.host.as_str() {
                        "cdn.discordapp.com" => stats.media_hosts[0] = true,
                        "media.discordapp.net" => stats.media_hosts[1] = true,
                        _ => {}
                    }
                }
            }
        }
        let started = handoff.unwrap_or_else(Instant::now);
        let active = ActiveRelay {
            #[cfg(feature = "media-engine")]
            session_gateway: gateway,
            stats: &self.stats,
            progress: Mutex::new(Progress {
                first_byte: framing.first_response_limit(policy.route_class),
                waiting: handoff,
                last: started,
                #[cfg(feature = "media-engine")]
                last_reply: started,
                ..Progress::default()
            }),
        };
        if cap.is_some() {
            let _ = remote.set_nodelay(true);
            #[cfg(windows)]
            configure_media_retransmission(&remote, policy);
        }
        // Keep the client writer alive until report() publishes the result.
        // After upload FIN this is the last handle: dropping it in pump()
        // on a read timeout could expose EOF before updating peer order.
        let (mut cr, mut cw) = tokio::io::split(client);
        let peer = remote.peer_addr().ok();
        #[cfg(test)]
        let label = self.discord_test_peer(&policy.host, peer);
        #[cfg(test)]
        if let Some(id) = label {
            eprintln!("discord peer={id} start cap={cap:?}");
        }
        let (sr, mut sw) = remote.split();
        #[cfg(all(windows, feature = "system-preview"))]
        let sr = socket_observer::Observed::new(sr, self.media_trace.as_ref());
        #[cfg(all(windows, feature = "media-engine"))]
        let sr = match trial {
            Some((_, path)) if gateway || paired_gateway => {
                sr.watch_gateway(&active.progress, path, started)
            }
            _ => sr,
        };
        let progress = &active.progress;
        let upload = async {
            if cap.is_some() || system {
                // Browsers can drop an unused preconnection without sending TLS.
                let Some(flight) = timeout(
                    IO_TIMEOUT,
                    records::browser_record(&mut cr, cap.map(|n| (policy.host.as_str(), n))),
                )
                .await??
                else {
                    progress.lock().unwrap().client_done = true;
                    return sw.shutdown().await;
                };
                progress.lock().unwrap().record(false);
                let result = timeout(IO_TIMEOUT, async {
                    match cap {
                        Some(n) => {
                            records::write_flight(
                                &mut sw,
                                &flight,
                                n,
                                pace_header(policy, n, flight.len()),
                            )
                            .await
                        }
                        None => sw.write_all(&flight).await,
                    }
                })
                .await
                .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
                if result.is_err() {
                    progress.lock().unwrap().upload_failed = true;
                    return result;
                }
                #[cfg(feature = "media-engine")]
                if paired_gateway && attempt.is_some_and(|a| a.paired_gateway_retry) {
                    self.stats.lock().unwrap().paired_gateway_progress.1 = true;
                }
                #[cfg(feature = "media-engine")]
                if matches!(
                    trial,
                    Some((_, TrialPath::FixedGateway | TrialPath::OuterGateway))
                ) && attempt.map(|a| a.mode) != Learning::initial_mode(policy)
                {
                    self.stats.lock().unwrap().fixed_gateway.1 += 1;
                }
            }
            let start = PumpStart::upload(discord_asset(policy) && !engine_asset);
            #[cfg(feature = "media-engine")]
            let start = if gateway || paired_gateway {
                PumpStart::GatewayUpload(progress)
            } else {
                start
            };
            let result = pump(
                cr,
                sw,
                start,
                |_| {
                    progress.lock().unwrap().record(false);
                    None
                },
                |failed| {
                    let mut p = progress.lock().unwrap();
                    p.client_done = true;
                    p.client_read_failed = failed;
                    if let Some(fin) = proxy_fin.as_ref().filter(|_| !failed) {
                        fin.notify_one();
                    }
                },
            )
            .await;
            if result.is_err() {
                // A clean client FIN leaves the client able to read.
                // Failure to shut down the upstream writer still needs a drain.
                let mut p = progress.lock().unwrap();
                p.upload_failed = !p.client_read_failed;
            }
            result
        };
        let report = |p: &mut Progress, error: Option<io::ErrorKind>| {
            if p.reported {
                return;
            }
            p.reported = true;
            let mut stats = self.stats.lock().unwrap();
            #[cfg(feature = "media-engine")]
            let previous = stats.gateway_gaps.0;
            stats.observe_end(policy, p, error, trial.map(|(_, path)| path));
            #[cfg(feature = "media-engine")]
            let gateway_gap = matches!(trial, Some((_, TrialPath::EligibleGateway)))
                && stats.gateway_gaps.0 != previous;
            let timed_out = error == Some(io::ErrorKind::TimedOut);
            #[cfg(all(windows, feature = "media-engine"))]
            let ack_timeout = if let Some((bytes, extra)) =
                p.ack_stall.filter(|_| timed_out && p.server_failed)
            {
                stats.gateway_ack_stalls = (stats.gateway_ack_stalls.0 + 1, bytes, extra);
                true
            } else {
                false
            };
            #[cfg(not(all(windows, feature = "media-engine")))]
            let ack_timeout = false;
            drop(stats);
            let outcome = p.outcome(timed_out);
            #[cfg(feature = "media-engine")]
            if let Framing::LoginHandoff(_, on_failure) = framing {
                if p.login_upstream_failed(outcome, error) {
                    on_failure();
                }
            }
            #[cfg(feature = "media-engine")]
            if let Framing::PairedAsset(_, on_failure) = framing {
                // A short whole reply, a cancelled client and a stalled
                // write cannot establish an interrupted upstream record.
                if !p.client_read_failed
                    && !p.upload_failed
                    && p.downstream.truncated()
                    && (p.server_eof
                        || (p.server_failed && error == Some(io::ErrorKind::ConnectionReset)))
                {
                    on_failure();
                }
            }
            // A complete short response may be a normal HTTP reply. Two
            // such EOFs must not retire a concurrent gateway's ticket.
            let feedback = if desktop_direct {
                p.desktop_feedback(outcome)
            } else if (gateway || paired_gateway) && outcome == Outcome::ShortClose {
                Outcome::Ignore
            } else {
                outcome
            };
            // Only a partial-record deadline on an eligible socket can
            // authorize another address. A reset or truncated EOF cannot,
            // even with several DNS answers. Skip the same-mode retry on
            // the original peer in both cases.
            let fixed = matches!(
                trial,
                Some((_, TrialPath::FixedGateway | TrialPath::OuterGateway))
            );
            // A read reset can arrive between complete records before
            // READY. Don't spend Discord's next open repeating the failed
            // framing solely because the prefix exceeded 4 KiB. No replay.
            let keep_peer_failure = outcome == Outcome::Failure
                && ((gateway && p.skip_same_gateway_mode(fixed, error, ack_timeout))
                    || (paired_gateway
                        && p.paired_start_failed(started.elapsed(), error, ack_timeout)));
            #[cfg(feature = "media-engine")]
            if fixed && keep_peer_failure {
                self.stats.lock().unwrap().fixed_gateway.0 += 1;
            }
            #[cfg(feature = "media-engine")]
            if paired_gateway && keep_peer_failure {
                self.stats.lock().unwrap().paired_gateway_progress.0 = true;
            }
            #[cfg(test)]
            if let Some(id) = label {
                eprintln!(
                    "discord peer={id} end bytes={} partial_record={} elapsed_ms={} feedback={feedback:?}",
                    p.downstream.bytes,
                    p.downstream.truncated(),
                    started.elapsed().as_millis()
                );
            }
            if let Some(attempt) = attempt {
                let mut book = learning.lock().unwrap();
                #[cfg(feature = "media-engine")]
                let attempt = if paired_gateway && keep_peer_failure {
                    book.paired_gateway_failure_ticket(attempt, peer)
                } else {
                    attempt
                };
                let now = Instant::now();
                let change = book.record_outcome(
                    policy,
                    attempt,
                    feedback,
                    now,
                    Transport {
                        received: p.downstream.bytes,
                        elapsed: started.elapsed(),
                        peer,
                        hint_id: p.hint_id,
                        #[cfg(feature = "media-engine")]
                        last_reply: paired_gateway.then_some(p.last_reply),
                    },
                    keep_peer_failure,
                );
                #[cfg(feature = "media-engine")]
                // Ordinary failures (e.g. empty EOF) can also advance the
                // selector. Report the change only on the next first write.
                if paired_gateway && change == Change::Advanced {
                    book.mark_paired_gateway_retry(attempt, now);
                }
                #[cfg(feature = "media-engine")]
                if gateway_gap && matches!(change, Change::Advanced) {
                    if let Some(peer) = peer {
                        book.mark_gateway_gap(policy, peer);
                    }
                }
                drop(book);
                match change {
                    Change::Advanced => self.stats.lock().unwrap().switches += 1,
                    Change::PreferenceReleased => self.stats.lock().unwrap().media_revocations += 1,
                    Change::None => {}
                }
            }
            // Keep a client cancellation separate from an upstream failure. In
            // particular a failed write to the browser must not train a bad route.
            if timed_out {
                fail("timeout");
            } else if (desktop_direct && (error.is_some() || p.failed_eof()))
                || (!desktop_direct && outcome == Outcome::Failure)
                || (error.is_some() && !p.client_done && p.server_first)
            {
                fail("transfer");
            }
            #[cfg(test)]
            if let Some(kind) = error {
                eprintln!(
                    "tunnel ended: {:?}, server_first={} client_done={} feedback={outcome:?}",
                    kind, p.server_first, p.client_done
                );
            }
        };
        // A failed open or a late owner failure can release a preference
        // without advancing the ticket. Avoid a host lookup on every record.
        let mut seen_changes = (0, 0);
        let current_changes = || {
            let stats = self.stats.lock().unwrap();
            (stats.switches, stats.media_revocations)
        };
        let download = pump(
            sr,
            &mut cw,
            PumpStart::Reply {
                progress,
                stats: &self.stats,
                live: attempt.is_some() && (paired_gateway || discord_asset(policy)),
                startup: paired_gateway.then(|| GatewayRecordWait::new(started)),
                proxy: proxy_fin.as_ref().map(ProxyWait::new),
            },
            |bytes| {
                let mut p = progress.lock().unwrap();
                p.record(true);
                if desktop_direct || !matches!(framing, Framing::Adaptive | Framing::PairedControl)
                {
                    // This stream always keeps its original address. Track
                    // partial records even when all learning slots are taken,
                    // without installing a live address preference.
                    p.downstream.record(bytes);
                } else if let Some(attempt) = attempt {
                    let before = p.downstream.progress_bytes();
                    p.downstream.record(bytes);
                    let after = p.downstream.progress_bytes();
                    // Remember a live large transfer before an HTTP/2 session
                    // closes. No HTTP or application result is inferred.
                    const PROGRESS: u64 = 256 * 1024;
                    #[cfg(feature = "media-engine")]
                    if paired_gateway && !p.upload_failed && after >= PROGRESS && after > before {
                        learning.lock().unwrap().paired_gateway_delivery(
                            attempt,
                            p.last,
                            Instant::now(),
                        );
                    }
                    // A final drain after an upload error cannot replace
                    // a healthy parallel transfer's address preference.
                    if !p.upload_failed && before < PROGRESS && after >= PROGRESS {
                        seen_changes = current_changes();
                        #[cfg(test)]
                        if let Some(id) = label {
                            eprintln!("discord peer={id} received >=256 KiB");
                        }
                        if let Some(peer) = peer {
                            // A parallel failure may reserve a retry between
                            // this delivery and acquiring the learning lock.
                            let mut book = learning.lock().unwrap();
                            let observed = if paired_gateway {
                                p.last
                            } else {
                                Instant::now()
                            };
                            p.hint_id = book.progressing(policy, attempt, observed, peer);
                        }
                    } else if !p.upload_failed
                        && after > before
                        && before >= PROGRESS
                        && discord_asset(policy)
                    {
                        // This stream may have crossed the threshold while
                        // another owner still held the preference. It needs
                        // fresh progress, but no prior hint of its own.
                        let changes = current_changes();
                        if let Some(peer) = peer.filter(|_| changes != seen_changes) {
                            seen_changes = changes;
                            let restored = learning.lock().unwrap().resume_progress(
                                policy,
                                attempt,
                                Instant::now(),
                                peer,
                            );
                            p.hint_id = restored.or(p.hint_id);
                        }
                    }
                }
                let gap = record_gap(policy, &p.downstream);
                // Desktop gateway responses can span the 16 KiB threshold
                // inside a second record. Keep the cold timer for a first
                // partial record or a short handshake. Only timing changes:
                // a partial record still contributes no learned progress.
                if gateway_reply
                    && gap == Some(DISCORD_START_RECORD_GAP)
                    && p.downstream.bytes >= 16 * 1024
                    && p.downstream.progress_bytes() >= 8 * 1024
                {
                    Some(DISCORD_PROGRESS_GAP)
                } else {
                    gap
                }
            },
            |failed| {
                let mut p = progress.lock().unwrap();
                p.server_first = !p.client_done;
                p.server_eof = !failed;
                p.server_failed = failed;
                // The client can retry or reset the flow the instant it
                // sees EOF, even while the upload is still open.
                if p.failed_eof() {
                    report(&mut p, None);
                }
                // A complete reply can protect a parallel retry as soon as
                // the server finishes. Keep the final upload outcome pending.
                #[cfg(feature = "media-engine")]
                if paired_gateway && p.server_eof && p.outcome(false) == Outcome::Progress {
                    if let Some(attempt) = attempt {
                        learning.lock().unwrap().paired_gateway_delivery(
                            attempt,
                            p.last_reply,
                            Instant::now(),
                        );
                    }
                }
            },
        );
        let download = async {
            let result = download.await;
            if result.is_err() {
                let mut p = progress.lock().unwrap();
                // A failed final drain must not hide the upstream write
                // error that triggered it.
                p.download_failed = !p.upload_failed;
            } else if (discord_asset(policy)
                || (self.scope == Scope::DiscordClient && voice_control(policy))
                || matches!(framing, Framing::PairedControl)
                || gateway_reply
                || handoff.is_some()
                || desktop_direct)
                && progress.lock().unwrap().failed_eof()
            {
                // pump has flushed every reply byte and shut down the client
                // writer. A missing reply or an incomplete TLS record can no
                // longer recover. Release the other half even if the client
                // keeps writing. The EOF callback already reported this once.
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            result
        };
        {
            tokio::pin!(download);
            let result = tokio::select! {
                result = async { tokio::try_join!(upload, &mut download) } => result.map(|_| ()),
                // Ordinary system connections keep the stack's idle budget.
                // pump still bounds silence inside a record after delivery.
                _ = watch(progress), if !desktop_direct && !engine_asset => Err(io::ErrorKind::TimedOut.into()),
            };
            // Record a confirmed upstream failure before waiting on a slow client.
            // Cancellation during the final write cannot erase that evidence.
            let drain = {
                let mut p = progress.lock().unwrap();
                report(&mut p, result.as_ref().err().map(io::Error::kind));
                p.upload_failed && p.delivering
            };
            if drain {
                // Resume only the in-flight write with its original timeout and cursor.
                let _ = download.await;
            }
        }

        // Both pumps are gone, but the upstream TCP socket is still open.
        // Sample only a confirmed gap on a private session gateway. Do not
        // peek, log a peer or feed diagnostics back into route selection.
        #[cfg(all(windows, feature = "media-engine"))]
        if gateway {
            let bytes = {
                let p = progress.lock().unwrap();
                (p.read_gap_expired && p.server_failed && p.downstream.truncated())
                    .then_some((p.downstream.bytes, p.read_bytes))
            };
            if let Some((bytes, read)) = bytes {
                let sample =
                    socket_observer::Snapshot::sample(started.into_std(), &remote.split().0);
                let mut stats = self.stats.lock().unwrap();
                if stats
                    .gateway_socket
                    .as_ref()
                    .is_none_or(|(n, _)| bytes > *n)
                {
                    stats.gateway_socket = Some((
                        bytes,
                        format!(
                            "Discord gateway delivered {bytes} {} cap={} read={read}",
                            sample.report("at_gap"),
                            cap.unwrap_or_default()
                        ),
                    ));
                }
            }
        }
    }
}

// Limit time waiting for the first downstream byte, then expire only when
// both directions go idle. A large download need not keep uploading bytes.
struct Progress {
    reported: bool,
    first_byte: Duration,
    last: Instant,
    #[cfg(feature = "media-engine")]
    last_reply: Instant,
    #[cfg(feature = "media-engine")]
    partial_upload: Option<(usize, Instant)>,
    #[cfg(all(windows, feature = "media-engine"))]
    quiet: Option<String>,
    #[cfg(all(windows, feature = "media-engine"))]
    ack_stall: Option<(u32, u32)>,
    waiting: Option<Instant>,
    replied: bool,
    client_done: bool,
    client_read_failed: bool,
    upload_failed: bool,
    server_first: bool,
    server_eof: bool,
    server_failed: bool,
    read_gap_expired: bool,
    delivering: bool,
    hint_id: Option<u64>,
    download_failed: bool,
    downstream: records::Downstream,
    #[cfg(all(feature = "media-engine", any(windows, test)))]
    read_bytes: u64,
}
impl Default for Progress {
    fn default() -> Self {
        Self {
            reported: false,
            first_byte: RECORD_GAP,
            last: Instant::now(),
            #[cfg(feature = "media-engine")]
            last_reply: Instant::now(),
            #[cfg(feature = "media-engine")]
            partial_upload: None,
            #[cfg(all(windows, feature = "media-engine"))]
            quiet: None,
            #[cfg(all(windows, feature = "media-engine"))]
            ack_stall: None,
            waiting: None,
            replied: false,
            client_done: false,
            client_read_failed: false,
            upload_failed: false,
            server_first: false,
            server_eof: false,
            server_failed: false,
            read_gap_expired: false,
            delivering: false,
            hint_id: None,
            download_failed: false,
            downstream: records::Downstream::default(),
            #[cfg(all(feature = "media-engine", any(windows, test)))]
            read_bytes: 0,
        }
    }
}
impl Progress {
    fn paired_start_failed(
        &self,
        age: Duration,
        error: Option<io::ErrorKind>,
        ack_timeout: bool,
    ) -> bool {
        if !self.replied
            || self.client_done
            || age >= GATEWAY_START_LIMIT
            || self.downstream.bytes >= 32 * 1024
        {
            return false;
        }
        // A peer FIN inside a record is conclusive even before the gap
        // deadline. The paired client chooses its own next connection.
        // A clean record boundary or a cancelled upload proves nothing.
        if self.server_eof {
            return self.server_first && !self.upload_failed && self.downstream.truncated();
        }
        // The socket may report an abort to the writer while the reader
        // is delivering an earlier block to Discord. Count the buffered
        // bytes against the startup limit, but require actual delivery.
        // Never learn from shutting down the writer after a client FIN.
        #[cfg(all(feature = "media-engine", any(windows, test)))]
        if self.upload_failed {
            return self.downstream.bytes > 0
                && self.read_bytes < 32 * 1024
                && matches!(
                    error,
                    Some(io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe)
                );
        }
        self.server_failed
            && (error == Some(io::ErrorKind::ConnectionReset)
                || ack_timeout
                || (error == Some(io::ErrorKind::TimedOut)
                    && self.read_gap_expired
                    && self.downstream.truncated()))
    }

    #[cfg(feature = "media-engine")]
    fn login_upstream_failed(&self, outcome: Outcome, error: Option<io::ErrorKind>) -> bool {
        if outcome != Outcome::Failure || self.client_read_failed {
            return false;
        }
        // A clean upload FIN leaves the peer's reply deadline in force.
        // An error shutting down the writer after that FIN is inconclusive.
        if self.server_eof {
            return self.failed_eof();
        }
        if self.server_failed || (self.upload_failed && !self.client_done) {
            return matches!(
                error,
                Some(io::ErrorKind::ConnectionReset | io::ErrorKind::TimedOut)
            );
        }
        error == Some(io::ErrorKind::TimedOut)
            && self.waiting.is_some()
            && !self.upload_failed
            && !self.download_failed
    }

    fn skip_same_gateway_mode(
        &self,
        fixed: bool,
        error: Option<io::ErrorKind>,
        ack_timeout: bool,
    ) -> bool {
        if !self.replied {
            return false;
        }
        // Windows can report the upstream reset on a subsequent write.
        // Do not count a client read error, shutdown after FIN, or a reply
        // still queued for delivery as a failed established exchange.
        if error == Some(io::ErrorKind::ConnectionReset)
            && self.upload_failed
            && !self.client_done
            && self.downstream.bytes > 0
        {
            return true;
        }
        self.failed_eof()
            || (self.server_failed
                && (ack_timeout
                    || error == Some(io::ErrorKind::ConnectionReset)
                    || (fixed
                        && error == Some(io::ErrorKind::TimedOut)
                        && self.read_gap_expired
                        && self.downstream.truncated())))
    }

    fn failed_eof(&self) -> bool {
        self.server_eof
            && (self.downstream.truncated() || (!self.replied && self.waiting.is_some()))
    }

    fn desktop_feedback(&self, outcome: Outcome) -> Outcome {
        // A server can reset an idle connection after a successful exchange.
        // Neither that nor a complete TLS alert warrants changing framing.
        match outcome {
            Outcome::Failure if self.downstream.bytes == 0 || self.downstream.truncated() => {
                outcome
            }
            Outcome::Progress => outcome,
            _ => Outcome::Ignore,
        }
    }

    fn outcome(&self, timed_out: bool) -> Outcome {
        if !self.replied && self.waiting.is_none() {
            return Outcome::Ignore;
        }
        // A client FIN only ends the upload. A subsequent upstream read
        // error still fails the transfer, even between complete records.
        if self.server_failed || self.failed_eof() {
            return Outcome::Failure;
        }
        // The last *delivered* chunk can end mid-record while the next
        // write is blocked on the client.
        if self.download_failed && !self.server_first {
            return Outcome::Ignore;
        }
        // A clean upload FIN leaves the first-reply deadline in force.
        // A TimedOut from the client's read side isn't evidence against the peer.
        if self.upload_failed
            || (timed_out && self.waiting.is_some() && !self.client_read_failed)
            || (self.server_first && (self.downstream.truncated() || !self.replied))
            || self.downstream.alert_first
        {
            return Outcome::Failure;
        }
        // A client reset can land exactly between complete records. Keep
        // the live hint, but don't renew it on cancellation alone. A clean
        // upstream EOF observed before the reset still counts as progress.
        if self.downstream.truncated() || (self.client_read_failed && !self.server_eof) {
            return Outcome::Ignore;
        }
        if self.downstream.bytes >= 32768 {
            return if self.downstream.progress_bytes() >= 32768 {
                Outcome::Progress
            } else {
                Outcome::Ignore
            };
        }
        if self.server_first {
            Outcome::ShortClose
        } else {
            Outcome::Ignore
        }
    }
    // Keep the watchdog on complete writes. The diagnostic can also
    // account for the accepted prefix of an interrupted upload.
    #[cfg(feature = "media-engine")]
    fn last_transfer(&self) -> Instant {
        self.partial_upload
            .map_or(self.last, |(_, at)| at.max(self.last))
    }

    fn record(&mut self, downstream: bool) {
        self.last = Instant::now();
        // Never attach a snapshot from an earlier pause to a later reset.
        #[cfg(all(windows, feature = "media-engine"))]
        {
            self.quiet = None;
        }
        if downstream {
            #[cfg(feature = "media-engine")]
            {
                self.last_reply = self.last;
            }
            self.replied = true;
            self.waiting = None;
        } else if !self.replied {
            self.waiting.get_or_insert(self.last);
        }
    }
    fn deadline(&self) -> Instant {
        self.waiting
            .map_or(self.last + Duration::from_secs(300), |t| {
                t + self.first_byte
            })
    }
}

async fn watch(progress: &Mutex<Progress>) {
    loop {
        let deadline = progress.lock().unwrap().deadline();
        if deadline <= Instant::now() {
            return;
        }
        tokio::time::sleep_until(deadline.min(Instant::now() + LOCAL_HELLO_TIMEOUT)).await;
    }
}

// The internal Windows system binary imports this module by path.
#[cfg(all(windows, feature = "media-engine"))]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn configure_engine_delivery(
    remote: &TcpStream,
    policy: &RoutePolicyResult,
    expected: &str,
) -> io::Result<()> {
    if policy.host != expected || !discord_asset(policy) {
        return Err(io::Error::other("Discord media policy mismatch"));
    }
    // Apply the same socket options before the first write in the
    // measurement, single transfer and longer-lived media session.
    remote.set_nodelay(true)?;
    configure_media_retransmission(remote, policy);
    Ok(())
}

// A reused CDN connection can stop acknowledging the next upload at a
// complete TLS record boundary. Let Winsock report that loss to the client,
// which alone knows whether it can retry. An idle socket with no outstanding
// bytes has no retransmission timer. Never impose a four-second read timeout.
#[cfg(windows)]
pub(crate) fn configure_media_retransmission(socket: &TcpStream, policy: &RoutePolicyResult) {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{setsockopt, IPPROTO_TCP, TCP_MAXRT};

    if !discord_asset(policy) {
        return;
    }
    let seconds = 4u32;
    // SAFETY: the connected socket and DWORD live for the synchronous call.
    // If the provider doesn't support TCP_MAXRT, retain its existing policy.
    unsafe {
        let _ = setsockopt(
            socket.as_raw_socket() as _,
            IPPROTO_TCP,
            TCP_MAXRT,
            std::ptr::from_ref(&seconds).cast(),
            std::mem::size_of_val(&seconds) as i32,
        );
    }
}

// The public discovery request timed out with a 468-byte framed first
// flight. Bound the change to small flights in the initial origin mode.
// Size selects timing only. It never identifies a client or a destination.
fn pace_header(policy: &RoutePolicyResult, cap: usize, framed_len: usize) -> bool {
    discord_asset(policy)
        || (cap == 5 && framed_len <= 512 && crate::adaptive::discord_origin(policy))
        || (cap == 5
            && policy.route_class == RouteClass::LocalBypass
            && policy.service_group == ServiceGroup::Discord
            && matches!(
                policy.host.as_str(),
                "updates.discord.com" | "gateway.discord.gg"
            ))
}

// Cold Discord connections should fail fast. After a full record's worth
// of delivered data, give media and compressed gateway replies extra time.
// A partial record alone never earns this allowance. There is no gap
// timer between records, including on an idle WebSocket.
fn record_gap(policy: &RoutePolicyResult, data: &records::Downstream) -> Option<Duration> {
    if !data.truncated() {
        return None;
    }
    if policy.route_class == RouteClass::LocalBypass
        && policy.service_group == ServiceGroup::Discord
        && data.bytes <= 32 * 1024
    {
        if (discord_asset(policy) || policy.host == "gateway.discord.gg")
            && data.progress_bytes() >= 16 * 1024
        {
            return Some(DISCORD_PROGRESS_GAP);
        }
        return Some(DISCORD_START_RECORD_GAP);
    }
    Some(RECORD_GAP)
}

// Edge often writes several small chunks together after its ClientHello.
// The public Wave transfer stalled when they went out as separate writes.
// Gather only the first burst on a media upload, with one absolute deadline.
// Never inspect the bytes. A trailing FIN or read error follows buffered data.
async fn gather_first_burst(
    reader: &mut (impl AsyncRead + Unpin),
    buffer: &mut [u8],
    len: &mut usize,
) -> Option<io::Result<()>> {
    let end = Instant::now() + Duration::from_millis(6);
    let limit = buffer.len().min(4096);
    while *len < limit && Instant::now() < end {
        match tokio::time::timeout_at(end, reader.read(&mut buffer[*len..limit])).await {
            Ok(Ok(0)) => return Some(Ok(())),
            Ok(Ok(n)) => *len += n,
            Ok(Err(err)) => return Some(Err(err)),
            Err(_) => break,
        }
    }
    None
}

// A byte at a time can keep renewing the short gap until the paired
// startup window has already closed. Within one unfinished reply record,
// allow a full I/O budget per KiB. This measures upstream waits only.
struct GatewayRecordWait {
    started: Instant,
    checkpoint: u64,
    remaining: Duration,
}

impl GatewayRecordWait {
    fn new(started: Instant) -> Self {
        Self {
            started,
            checkpoint: 0,
            remaining: IO_TIMEOUT,
        }
    }

    fn limit(&mut self, p: &Progress, gap: Duration, waited: Option<Duration>) -> Duration {
        let data = &p.downstream;
        if p.client_done || data.bytes >= 32 * 1024 || data.alert_first {
            return gap;
        }
        // The first piece after a boundary starts a fresh interval. A
        // single read can also finish a record and start the next one.
        if waited.is_none()
            || data.progress_bytes() > self.checkpoint
            || data.bytes - self.checkpoint >= 1024
        {
            self.checkpoint = data.bytes;
            self.remaining = IO_TIMEOUT;
        } else if let Some(wait) = waited {
            self.remaining = self.remaining.saturating_sub(wait);
        }
        if self.started.elapsed() + self.remaining < GATEWAY_START_LIMIT {
            gap.min(self.remaining)
        } else {
            gap
        }
    }
}

// Once the proxy ends its upload, give the first byte and each unfinished
// record at most one I/O budget. Count only waits on the server. A slow
// trickle inside a record must not keep this handoff alive indefinitely.
struct ProxyWait<'a> {
    fin: &'a tokio::sync::Notify,
    record: Option<u64>,
    remaining: Duration,
}

impl<'a> ProxyWait<'a> {
    fn new(fin: &'a tokio::sync::Notify) -> Self {
        Self {
            fin,
            record: None,
            remaining: IO_TIMEOUT,
        }
    }

    fn limit(&mut self, data: &records::Downstream, gap: Duration) -> Duration {
        let record = (data.bytes != 0).then(|| data.progress_bytes());
        if self.record != record {
            self.record = record;
            self.remaining = IO_TIMEOUT;
        }
        gap.min(self.remaining)
    }
}

enum PumpStart<'a> {
    Immediate,
    Gather,
    Reply {
        progress: &'a Mutex<Progress>,
        stats: &'a Mutex<Stats>,
        live: bool,
        startup: Option<GatewayRecordWait>,
        proxy: Option<ProxyWait<'a>>,
    },
    #[cfg(feature = "media-engine")]
    GatewayUpload(&'a Mutex<Progress>),
}

impl PumpStart<'_> {
    async fn read_with_gap(
        &mut self,
        read: impl std::future::Future<Output = io::Result<usize>>,
        gap: Duration,
        limit: Option<Duration>,
    ) -> Option<io::Result<usize>> {
        tokio::pin!(read);
        if let Self::Reply {
            proxy: Some(proxy),
            progress,
            ..
        } = self
        {
            let (done, limit) = {
                let p = progress.lock().unwrap();
                (p.client_done, proxy.limit(&p.downstream, gap))
            };
            // While the outer proxy still owns the deadline, keep the
            // pending read untimed. FIN does not cancel or restart it.
            if !done {
                tokio::select! {
                    result = &mut read => return Some(result),
                    _ = proxy.fin.notified() => {}
                }
            }
            if limit.is_zero() {
                return None;
            }
            let started = Instant::now();
            let result = timeout(limit, read).await.ok();
            proxy.remaining = proxy.remaining.saturating_sub(started.elapsed());
            return result;
        }
        let Some(shorter) = limit.filter(|&t| t < gap) else {
            return timeout(gap, read).await.ok();
        };
        let end = Instant::now() + gap;
        if let Ok(result) = timeout(shorter, &mut read).await {
            return Some(result);
        }
        // A client FIN during the wait restores the ordinary gap. Keep
        // the original read and its deadline, not another full interval.
        if let Self::Reply { progress, .. } = self {
            if progress.lock().unwrap().client_done {
                return tokio::time::timeout_at(end, read).await.ok();
            }
        }
        None
    }

    // Keep a single deadline for the entire block. A failed or cancelled
    // write_all would lose the count of bytes already accepted.
    async fn write_block(
        &self,
        writer: &mut (impl AsyncWrite + Unpin),
        block: &[u8],
        mut sent: impl FnMut(&[u8]) -> Option<Duration>,
    ) -> io::Result<Option<Duration>> {
        if matches!(self, Self::Immediate | Self::Gather) {
            writer.write_all(block).await?;
            return Ok(sent(block));
        }
        let mut remaining = block;
        let mut gap = None;
        while !remaining.is_empty() {
            let written = writer.write(remaining).await?;
            if written == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            if let Self::Reply { stats, live, .. } = self {
                // A prefix can finish a TLS record before another connection
                // reserves a retry. Account for it before waiting on a blocked
                // tail, which may contain just one byte of the next header.
                if *live {
                    gap = sent(&remaining[..written]);
                }
                stats.lock().unwrap().received += written as u64;
            }
            remaining = &remaining[written..];
            #[cfg(feature = "media-engine")]
            if let Self::GatewayUpload(progress) = self {
                let mut p = progress.lock().unwrap();
                p.partial_upload = (!remaining.is_empty())
                    .then(|| (block.len() - remaining.len(), Instant::now()));
                #[cfg(windows)]
                {
                    p.quiet = None;
                }
            }
        }
        if !matches!(self, Self::Reply { live: true, .. }) {
            gap = sent(block);
        }
        Ok(gap)
    }

    fn upload(batch: bool) -> Self {
        if batch {
            Self::Gather
        } else {
            Self::Immediate
        }
    }
}

async fn pump(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    mut start: PumpStart<'_>,
    mut sent: impl FnMut(&[u8]) -> Option<Duration>,
    input_closed: impl FnOnce(bool),
) -> io::Result<()> {
    let mut buffer = vec![0; 16384];
    // Only the engine handoff needs to wake a first read on proxy FIN.
    // A delivered record boundary clears this timer as usual.
    let mut gap = matches!(&start, PumpStart::Reply { proxy: Some(_), .. }).then_some(IO_TIMEOUT);
    let mut startup_gap = None;
    loop {
        // Bound silence *inside* a record only. Backpressure from a slow
        // browser is governed by the separate writer deadline. At a record
        // boundary, idle WebSockets retain their normal idle allowance.
        let waiting = startup_gap.map(|_| Instant::now());
        let read = reader.read(&mut buffer);
        let result = if let Some(duration) = gap {
            start
                .read_with_gap(read, duration, startup_gap.take())
                .await
                .unwrap_or_else(|| {
                    // A socket can itself return TimedOut before this timer fires.
                    if let PumpStart::Reply { progress, .. } = start {
                        progress.lock().unwrap().read_gap_expired = true;
                    }
                    Err(io::ErrorKind::TimedOut.into())
                })
        } else {
            read.await
        };
        let waited = waiting.map(|at| at.elapsed());
        let mut n = match result {
            Err(error) => {
                input_closed(true);
                return Err(error);
            }
            Ok(n) => n,
        };
        if n == 0 {
            input_closed(false);
            return writer.shutdown().await;
        }
        let trailing = match start {
            PumpStart::Gather => {
                start = PumpStart::Immediate;
                gather_first_burst(&mut reader, &mut buffer, &mut n).await
            }
            PumpStart::Reply { progress, .. } => {
                // Stop the hello deadline on read. Only bytes accepted
                // by the client contribute to TLS progress below.
                let mut p = progress.lock().unwrap();
                #[cfg(all(feature = "media-engine", any(windows, test)))]
                {
                    // Independent of TCP_INFO and the downstream writer. A
                    // blocked write need not accept the entire input block.
                    p.read_bytes = p.read_bytes.saturating_add(n as u64);
                }
                if !p.replied {
                    p.record(true);
                }
                p.delivering = true;
                None
            }
            PumpStart::Immediate => None,
            #[cfg(feature = "media-engine")]
            PumpStart::GatewayUpload(_) => None,
        };
        gap = timeout(
            IO_TIMEOUT,
            start.write_block(&mut writer, &buffer[..n], &mut sent),
        )
        .await??;
        if let PumpStart::Reply {
            progress, startup, ..
        } = &mut start
        {
            let mut p = progress.lock().unwrap();
            p.delivering = false;
            if p.upload_failed {
                return Ok(());
            }
            if let (Some(timer), Some(limit)) = (startup, gap) {
                startup_gap = Some(timer.limit(&p, limit, waited));
            }
        }
        if let Some(result) = trailing {
            input_closed(result.is_err());
            result?;
            return writer.shutdown().await;
        }
    }
}

async fn read_header(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(1024);
    let mut buffer = [0; 1024];
    while bytes.len() < MAX_HEADER {
        let offset = bytes.len().saturating_sub(3);
        let cap = buffer.len().min(MAX_HEADER - bytes.len());
        let n = stream.read(&mut buffer[..cap]).await?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        bytes.extend_from_slice(&buffer[..n]);
        if bytes[offset..].windows(4).any(|s| s == b"\r\n\r\n") {
            break;
        }
    }
    Ok(bytes)
}

async fn respond(stream: &mut TcpStream, status: &str, mime: &str, body: &[u8]) {
    let header=format!("HTTP/1.1 {status}\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'\r\n\r\n",body.len());
    let _ = timeout(IO_TIMEOUT, async {
        stream.write_all(header.as_bytes()).await?;
        stream.write_all(body).await?;
        stream.shutdown().await
    })
    .await;
}

#[cfg(test)]
#[path = "relay/tests.rs"]
mod tests;
