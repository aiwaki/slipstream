//! Single owner runs the packet loop. Tasks own only the in-memory TCP half
//! and explicitly bound upstream socket. No adapter handle escapes the loop.
#[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
mod tray_media;
pub(super) mod wintun_media;
use crate::{
    connect,
    datagrams::Datagrams,
    geph::Geph,
    media_check::{media_exchange, Site},
    media_series::{self, Probe, Sample},
    relay::Session,
    stack::{flush_to_adapter, stop_flows, Stack},
    tls,
    uplink::{Baseline, Uplink},
    wintun::Tun,
    Mode, Options, ADDRESS,
};
use slipstream_core::routing_policy::{RouteClass, RoutePolicyResult, ServiceGroup};
use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    Arc,
};
use std::time::{Duration, Instant};
use tokio::{
    io::{copy_bidirectional, DuplexStream},
    task::JoinSet,
    time::timeout,
};
use windows_sys::Win32::System::Console::{
    SetConsoleCtrlHandler, CTRL_BREAK_EVENT, CTRL_CLOSE_EVENT, CTRL_C_EVENT,
};

static CANCEL: AtomicBool = AtomicBool::new(false);
static CLOSED: AtomicBool = AtomicBool::new(false);
unsafe extern "system" fn cancel(kind: u32) -> i32 {
    if !matches!(kind, CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT) {
        return 0;
    }
    CANCEL.store(true, Relaxed);
    // A close can arrive during interface setup. Allow both five-second
    // interface waits and the final route check. Windows may end us sooner.
    if kind == CTRL_CLOSE_EVENT {
        let deadline = Instant::now() + Duration::from_secs(11);
        while !CLOSED.load(Relaxed) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    1
}

#[derive(Default)]
struct Count {
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    paired_gateway: crate::tray_gateway::Admission,
    connected: AtomicU64,
    failed: AtomicU64,
    local: AtomicU64,
    discord: AtomicU64,
    geo: AtomicU64,
}

#[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
struct Desktop {
    link: Option<crate::media_engine::SessionLink>,
    ready_ip: Ipv4Addr,
    routes: Vec<SocketAddrV4>,
    origins: crate::media_engine::DiscordOrigins,
    origin_connections: [AtomicU64; 2],
    updater_opens: AtomicU64,
    updater_bytes: Arc<AtomicU64>,
    login_checked: AtomicU64,
    login_preferred: AtomicU64,
    login_changed: AtomicU64,
    login_fallback: AtomicU64,
    gateway_kept: GatewayKept,
    gateway_handoffs: AtomicU64,
    origin_delivery: [Arc<AtomicU64>; 2],
    login_handoffs: AtomicU64,
    login_failures: AtomicU64,
    gateway_changed: AtomicU64,
    gateway_fallback: AtomicU64,
    peers: Vec<(crate::media_engine::Endpoint, Arc<AtomicU64>)>,
    hellos: [AtomicU64; 4],
    forwarded: [tls::Forwarded; 4],
}

// Aggregate decisions for the private session only. Neither the client
// address nor the name or bytes of a request belong in this report.
#[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
#[derive(Default)]
struct GatewayKept {
    preconnected: AtomicU64,
    hidden: AtomicU64,
    no_stall: AtomicU64,
    different_peer: AtomicU64,
    no_alternative: AtomicU64,
    scope: AtomicU64,
    dns: AtomicU64,
    superseded: AtomicU64,
}

#[derive(Clone, Copy)]
enum Preference {
    Ranked(u64),
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    Gateway(crate::adaptive::GatewayChoice),
}

struct Gateway {
    session: Session,
    uplink: Uplink,
    geph: bool,
    count: Count,
    media_scope: Option<crate::stack::MediaScope>,
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    verified: Option<crate::media_engine::Verified>,
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    desktop: Option<Desktop>,
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    voice_start: bool,
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    controller: Option<Arc<crate::lease::Monitor>>,
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    media: Option<tray_media::PairedMedia>,
}
// One budget from slot acquisition through the last DNS response.
const PEER_LOOKUP: Duration = Duration::from_millis(500);

impl Gateway {
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    fn controller_active(&self) -> io::Result<bool> {
        self.controller
            .as_deref()
            .map_or(Ok(true), crate::lease::Monitor::active)
    }

    async fn order_uplink(&self, p: &RoutePolicyResult, peers: &mut [SocketAddr]) -> Option<u64> {
        let uplink = self.uplink;
        self.session
            .peer_order(p, peers, move |peer| async move {
                match peer {
                    SocketAddr::V4(addr) => uplink.tcp(addr).await,
                    SocketAddr::V6(_) => Err(io::ErrorKind::InvalidInput.into()),
                }
            })
            .await
    }

    async fn open_uplink(
        &self,
        original: SocketAddrV4,
        dest: SocketAddrV4,
        backup: Option<SocketAddrV4>,
        policy: Option<&RoutePolicyResult>,
        preferred: Option<Preference>,
        preconnected: Option<tokio::net::TcpStream>,
    ) -> io::Result<tokio::net::TcpStream> {
        // May retry a failed TCP open. Never resend a single client byte.
        let prepare = |addr: SocketAddrV4| {
            let socket = self.uplink.tcp_socket(addr)?;
            Ok::<_, io::Error>(async move {
                socket.connect(addr.into()).await.inspect_err(|error| {
                    if addr == dest && crate::tcp_open::transient(error) {
                        match preferred {
                            Some(Preference::Ranked(hint)) => {
                                if let Some(p) = policy {
                                    self.session.preferred_open_failed(p, addr.into(), hint);
                                }
                            }
                            #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
                            Some(Preference::Gateway(choice)) => {
                                self.session.gateway_open_failed(choice)
                            }
                            None => {}
                        }
                    }
                })
            })
        };
        let remote = if let Some(socket) = preconnected {
            socket
        } else if dest != original && policy.is_some_and(crate::adaptive::discord_asset) {
            crate::tcp_open::ranked_media(dest, original, prepare).await?
        } else if dest != original {
            crate::tcp_open::ranked_origin(dest, original, prepare).await?
        } else {
            crate::tcp_open::original(original, backup, prepare).await?
        };
        Ok(remote)
    }

    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    async fn login_preference(
        &self,
        desktop: &Desktop,
        original: SocketAddrV4,
        policy: &RoutePolicyResult,
    ) -> Option<(SocketAddrV4, u64)> {
        // The common ranker can reorder without a positive hint. In this
        // narrow trial only a live preference can change the original.
        let current = || async {
            let fresh = wintun_media::addresses_for(crate::adaptive::DISCORD_ORIGIN, PEER_LOOKUP)
                .await
                .ok()?;
            desktop.origins.login_candidates(original, &fresh)
        };
        let mut peers = current().await?;
        desktop.login_checked.fetch_add(1, Relaxed);
        self.order_uplink(policy, &mut peers).await?;
        let SocketAddr::V4(peer) = *peers.first()? else {
            return None;
        };
        if peer != original && !current().await?.contains(&SocketAddr::V4(peer)) {
            return None;
        }
        let hint = self.session.current_preference(policy, peer.into())?;
        desktop.login_preferred.fetch_add(1, Relaxed);
        Some((peer, hint))
    }

    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    async fn gateway_retry(
        &self,
        desktop: &Desktop,
        original: SocketAddrV4,
        p: &RoutePolicyResult,
    ) -> Option<(SocketAddrV4, Preference)> {
        // Check for an exact, live failure before DNS, then re-evaluate
        // after the await in case a parallel connection has made progress.
        use crate::adaptive::GatewaySkip;
        let kept = &desktop.gateway_kept;
        if let Err(reason) =
            self.session
                .gateway_retry(p, original.into(), &desktop.origins.pinned_gateway())
        {
            let counter = match reason {
                GatewaySkip::NoStall => &kept.no_stall,
                GatewaySkip::DifferentPeer => &kept.different_peer,
                GatewaySkip::NoAlternative => &kept.no_alternative,
                GatewaySkip::OutOfScope => &kept.scope,
            };
            counter.fetch_add(1, Relaxed);
            return None;
        }
        let Ok(fresh) = wintun_media::addresses_for("gateway.discord.gg", PEER_LOOKUP).await else {
            kept.dns.fetch_add(1, Relaxed);
            return None;
        };
        let Some(peers) = desktop.origins.gateway_candidates(original, &fresh) else {
            kept.scope.fetch_add(1, Relaxed);
            return None;
        };
        let Ok(choice) = self.session.gateway_retry(p, original.into(), &peers) else {
            kept.superseded.fetch_add(1, Relaxed);
            return None;
        };
        let SocketAddr::V4(peer) = choice.peer else {
            return None;
        };
        Some((peer, Preference::Gateway(choice)))
    }

    async fn relay(
        &self,
        mut client: DuplexStream,
        original: SocketAddrV4,
        source: Option<SocketAddrV4>,
    ) -> io::Result<()> {
        #[cfg(not(all(feature = "media-engine", target_arch = "x86_64")))]
        let _ = source;
        if self
            .media_scope
            .as_ref()
            .is_some_and(|scope| scope.peer != original)
        {
            return Err(io::Error::other("Unexpected trial destination"));
        }
        #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
        if let Some(desktop) = &self.desktop {
            if self.geph
                || self.media_scope.is_some()
                || !desktop.routes.iter().any(|p| p.ip() == original.ip())
            {
                return Err(io::Error::other("Unexpected desktop trial scope"));
            }
        }
        if original.port() != 443 {
            let mut remote = timeout(Duration::from_secs(8), self.uplink.tcp(original)).await??;
            self.count.connected.fetch_add(1, Relaxed);
            copy_bidirectional(&mut client, &mut remote).await?;
            return Ok(());
        }
        #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
        let paired_gateway = self.voice_start && self.controller.is_some() && self.media.is_some();
        #[cfg(not(all(feature = "media-engine", target_arch = "x86_64")))]
        let paired_gateway = false;
        let (name, mut client, preconnected) =
            tls::inspect(client, self.uplink.tcp(original), |host| {
                self.session.allow_fragmented(host, paired_gateway)
            })
            .await?;
        let policy = name.as_deref().and_then(|host| self.session.classify(host));
        #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
        if let (Some(media), Some(owner), Some(p), Some(source)) =
            (&self.media, &self.controller, &policy, source)
        {
            if crate::adaptive::discord_asset(p) && owner.media_handoff(source, original, &p.host) {
                if let Some(site) = client.tray_media_site(&p.host) {
                    // This launch explicitly deferred media framing. Wait
                    // only on this flow, never on the UDP or packet pump.
                    drop(preconnected);
                    return Box::pin(media.relay(self, client, (site, original), p, source, owner))
                        .await;
                }
            }
        }
        #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
        let site = if let Some(desktop) = &self.desktop {
            // Application traffic never enters media selection. Only the
            // private session pins the updater on existing login routes.
            if let Some(p) = policy.as_ref().filter(|p| {
                p.route_class == RouteClass::LocalBypass
                    && p.service_group == ServiceGroup::Discord
                    && client.discord_origin(&desktop.origins, original, &p.host)
            }) {
                let already_open = preconnected.is_some();
                let visible = client.visible_origin(&p.host);
                let updater = p.host == crate::media_engine::DiscordOrigins::UPDATER;
                let eligible = !updater && desktop.link.is_some() && !already_open && visible;
                let gateway = p.host == "gateway.discord.gg";
                // A permit exists only for a new, untouched outer connection
                // in an explicit diagnostic. Preserve all preconnected sockets.
                if let Some(link) = desktop.link.as_ref().filter(|_| !visible && !already_open) {
                    let permit = if gateway && client.supports_gateway() {
                        link.claim_gateway(&desktop.origins, original)
                    } else if crate::adaptive::discord_origin(p) && client.supports_login() {
                        link.claim_login(&desktop.origins, original)
                    } else {
                        None
                    };
                    if let Some(permit) = permit {
                        let (remote, started) = link
                            .open_origin(permit, &self.uplink, original, &mut client)
                            .await?;
                        self.count.connected.fetch_add(1, Relaxed);
                        self.count.local.fetch_add(1, Relaxed);
                        self.count.discord.fetch_add(1, Relaxed);
                        desktop.origin_connections[usize::from(gateway)].fetch_add(1, Relaxed);
                        client
                            .count_delivery(desktop.origin_delivery[usize::from(gateway)].clone());
                        if gateway {
                            desktop.gateway_handoffs.fetch_add(1, Relaxed);
                            self.session
                                .relay_gateway_handoff(
                                    client,
                                    remote,
                                    p,
                                    &self.count.failed,
                                    started,
                                )
                                .await;
                        } else {
                            desktop.login_handoffs.fetch_add(1, Relaxed);
                            self.session
                                .relay_login_handoff(
                                    client,
                                    remote,
                                    p,
                                    &self.count.failed,
                                    started,
                                    &|| {
                                        link.retire_login(original);
                                        desktop.login_failures.fetch_add(1, Relaxed);
                                    },
                                )
                                .await;
                        }
                        return Ok(());
                    }
                }
                let movable_gateway =
                    gateway && eligible && desktop.origins.gateway_has_alternative(original);
                let selected = if eligible && crate::adaptive::discord_origin(p) {
                    self.login_preference(desktop, original, p)
                        .await
                        .map(|(peer, id)| (peer, Preference::Ranked(id)))
                } else if movable_gateway {
                    self.gateway_retry(desktop, original, p).await
                } else {
                    if gateway && desktop.link.is_some() {
                        let kept = &desktop.gateway_kept;
                        let reason = if preconnected.is_some() {
                            &kept.preconnected
                        } else if eligible {
                            &kept.no_alternative
                        } else {
                            &kept.hidden
                        };
                        reason.fetch_add(1, Relaxed);
                    }
                    None
                };
                let (dest, hint) =
                    selected.map_or((original, None), |(peer, pref)| (peer, Some(pref)));
                let remote = self
                    .open_uplink(original, dest, None, Some(p), hint, preconnected)
                    .await?;
                let connected = remote.peer_addr()?;
                if connected != SocketAddr::V4(original) && connected != SocketAddr::V4(dest) {
                    return Err(io::Error::other("Discord application peer changed"));
                }
                if dest != original {
                    let counter = match (gateway, connected == SocketAddr::V4(dest)) {
                        (true, true) => &desktop.gateway_changed,
                        (true, false) => &desktop.gateway_fallback,
                        (false, true) => &desktop.login_changed,
                        (false, false) => &desktop.login_fallback,
                    };
                    counter.fetch_add(1, Relaxed);
                }
                self.count.connected.fetch_add(1, Relaxed);
                self.count.local.fetch_add(1, Relaxed);
                self.count.discord.fetch_add(1, Relaxed);
                if updater {
                    desktop.updater_opens.fetch_add(1, Relaxed);
                    client.count_delivery(desktop.updater_bytes.clone());
                } else {
                    desktop.origin_connections[usize::from(gateway)].fetch_add(1, Relaxed);
                }
                use crate::relay::{LoginPath, TrialPath};
                let feedback = if updater || desktop.link.is_none() {
                    TrialPath::Ordinary
                } else if !gateway {
                    // A preconnected socket can also carry an outer name.
                    // Classify that before choosing which history to update.
                    TrialPath::Login(if !visible {
                        LoginPath::OuterEch
                    } else if already_open {
                        LoginPath::Preconnected
                    } else if hint.is_none() {
                        LoginPath::Unranked
                    } else if dest == original {
                        LoginPath::Preferred
                    } else if connected == SocketAddr::V4(dest) {
                        LoginPath::Changed
                    } else {
                        LoginPath::Fallback
                    })
                } else if !visible {
                    TrialPath::OuterGateway
                } else if movable_gateway {
                    TrialPath::EligibleGateway
                } else {
                    TrialPath::FixedGateway
                };
                self.session
                    .relay_trial(client, remote, p, &self.count.failed, feedback)
                    .await;
                return Ok(());
            }
            let approved_host = policy
                .as_ref()
                .filter(|p| crate::adaptive::discord_asset(p))
                .map(|p| p.host.as_str());
            let (admission, matching) =
                client.desktop_admit(original, &desktop.peers, approved_host);
            desktop.hellos[admission as usize].fetch_add(1, Relaxed);
            let Some(site) = matching else {
                return client
                    .forward_original(
                        preconnected,
                        self.uplink.tcp(original),
                        || {
                            self.count.connected.fetch_add(1, Relaxed);
                        },
                        &desktop.forwarded[admission as usize],
                    )
                    .await;
            };
            if let Some(link) = &desktop.link {
                // Session owners never inherit a socket opened speculatively.
                // Only the two exact, already admitted media names get here.
                drop(preconnected);
                let p = policy.as_ref().ok_or(io::ErrorKind::InvalidInput)?;
                return self
                    .relay_media(link, client, (site, original), p, || true)
                    .await;
            }
            site
        } else {
            Site::Cdn
        };
        if self.media_scope.is_some()
            && (self.geph
                || name.as_deref() != Some(crate::media_check::HOST)
                || !policy.as_ref().is_some_and(crate::adaptive::discord_asset))
        {
            return Err(io::Error::other("Expected local Discord CDN policy"));
        }
        #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
        if let Some(verified) = &self.verified {
            if self.media_scope.is_none() && self.desktop.is_none() {
                return Err(io::Error::other("Expected scoped Wintun media test"));
            }
            if matches!(
                verified.decision((site, original), &self.uplink)?,
                crate::media_engine::Decision::Engine(_)
            ) {
                drop(preconnected);
                // Count the connected stream before pumping. The local client
                // can finish and cancel the relay before the upstream FIN.
                let p = policy.as_ref().ok_or(io::ErrorKind::InvalidInput)?;
                verified
                    .relay(&self.uplink, (site, original), p, client, || {
                        self.count.connected.fetch_add(1, Relaxed);
                        self.count.local.fetch_add(1, Relaxed);
                        self.count.discord.fetch_add(1, Relaxed);
                    })
                    .await?;
                return Ok(());
            }
        }
        #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
        let fixed_peer = self.media_scope.is_some() || self.desktop.is_some();
        #[cfg(not(all(feature = "media-engine", target_arch = "x86_64")))]
        let fixed_peer = self.media_scope.is_some();
        // A paired Gateway must retain its original peer even when the
        // public name is visible. Its only adaptive choice is local framing.
        #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
        let candidate = (self.voice_start
            && self.controller.is_some()
            && policy.as_ref().is_some_and(crate::relay::local_gateway))
        .then(|| self.count.paired_gateway.begin());
        #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
        let fixed_peer = fixed_peer || candidate.is_some();
        let mut dest = original;
        let mut backup = None;
        let mut preferred = None;
        if let Some(p) = policy.as_ref() {
            let protected = p.service_group.is_protected_local_bypass();
            let geo = self.geph && !protected && p.route_class == RouteClass::GeoExit;
            // The original client tuple belongs to the captured Windows
            // socket. Never send Geph's own transport back into its SOCKS
            // listener. Only a verified self-match uses the unchanged
            // destination and interface-bound uplink below.
            #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
            let geo = if geo && self.controller.is_some() {
                !crate::owner::desktop_tcp_owner(source, original, |pid| {
                    self.session.geph_transport(pid)
                })
                .await?
            } else {
                geo
            };
            if geo
                || (p.service_group == ServiceGroup::Discord
                    && preconnected.is_none()
                    && !fixed_peer)
            {
                // Outer SNI alone is never permission to redirect a socket.
                // All endpoints must be public, with the original IP included.
                let host = format!("{}.", p.host);
                let peers = if paired_gateway {
                    connect::resolve_background(host, protected, PEER_LOOKUP).await
                } else {
                    connect::resolve_for(host, protected, PEER_LOOKUP).await
                }
                .ok()
                .filter(|a| a.contains(&SocketAddr::V4(original)));
                if geo {
                    drop(preconnected);
                    if peers.is_none() {
                        return Err(io::Error::other("geo address mismatch"));
                    }
                    let remote = self
                        .session
                        .geo_stream(&p.host)
                        .await
                        .map_err(io::Error::other)?;
                    self.count.geo.fetch_add(1, Relaxed);
                    self.count.connected.fetch_add(1, Relaxed);
                    self.session.relay_tls(client, remote, p).await;
                    return Ok(());
                }
                if let Some(mut peers) = peers {
                    peers.retain(SocketAddr::is_ipv4);
                    let hint = self.order_uplink(p, &mut peers).await;
                    if let Some(SocketAddr::V4(peer)) = peers.first() {
                        dest = *peer;
                        preferred = hint.map(Preference::Ranked);
                        if crate::adaptive::discord_asset(p) {
                            backup = crate::tcp_open::media_backup(original, &peers);
                        }
                    }
                }
            }
        }
        let opened = self
            .open_uplink(
                original,
                dest,
                backup,
                policy.as_ref(),
                preferred,
                preconnected,
            )
            .await
            .and_then(|remote| {
                if fixed_peer && remote.peer_addr()? != SocketAddr::V4(original) {
                    return Err(io::Error::other("Discord trial upstream changed"));
                }
                Ok(remote)
            });
        let mut remote = match opened {
            Ok(remote) => remote,
            Err(error) => {
                #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
                if let Some(first) = candidate {
                    first.open_failed();
                }
                return Err(error);
            }
        };
        self.count.connected.fetch_add(1, Relaxed);
        if let Some(p) = policy
            .as_ref()
            .filter(|p| p.service_group.is_protected_local_bypass())
        {
            self.count.local.fetch_add(1, Relaxed);
            if p.service_group == ServiceGroup::Discord {
                self.count.discord.fetch_add(1, Relaxed);
            }
            #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
            if let Some(verified) = &self.verified {
                // A TCP open can outlive a selection. Check again before
                // forwarding, then use the exact framing that was probed.
                if verified.decision((site, original), &self.uplink)?
                    != crate::media_engine::Decision::Relay
                {
                    return Err(io::Error::other("Expected ordinary media relay"));
                }
                self.session
                    .relay_trial(
                        client,
                        remote,
                        p,
                        &self.count.failed,
                        crate::relay::TrialPath::Ordinary,
                    )
                    .await;
                return Ok(());
            }
            #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
            if self.voice_start && crate::relay::local_gateway(p) {
                let path = if let Some(candidate) = candidate {
                    let admission = candidate
                        .select(
                            client.gateway_hello(),
                            async {
                                let (Some(media), Some(source)) = (&self.media, source) else {
                                    return false;
                                };
                                *source.ip() == ADDRESS
                                    && media.owns_gateway(source, original).await
                            },
                            async {
                                wintun_media::addresses_for("gateway.discord.gg", PEER_LOOKUP)
                                    .await
                                    .is_ok_and(|peers| peers.contains(&original))
                            },
                            || self.controller_active(),
                            || {
                                self.media
                                    .as_ref()
                                    .is_some_and(tray_media::PairedMedia::launcher_active)
                            },
                        )
                        .await?;
                    match admission {
                        Some(tls::GatewayHello::Clear) => crate::relay::TrialPath::PairedGateway,
                        Some(tls::GatewayHello::Outer) => {
                            crate::relay::TrialPath::PairedOuterGateway
                        }
                        None => crate::relay::TrialPath::UnverifiedGateway,
                    }
                } else {
                    crate::relay::TrialPath::VoiceGateway
                };
                self.session
                    .relay_trial(client, remote, p, &self.count.failed, path)
                    .await;
                return Ok(());
            }
            #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
            let visible_paired = paired_gateway && client.visible_host(&p.host);
            #[cfg(not(all(feature = "media-engine", target_arch = "x86_64")))]
            let visible_paired = false;
            self.session
                .relay_routed_tls(client, remote, p, visible_paired)
                .await;
        } else {
            #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
            if self.controller.is_some() {
                let visible = policy.as_ref().filter(|p| client.visible_host(&p.host));
                return self
                    .session
                    .relay_desktop_default(client, remote, visible, &self.count.failed)
                    .await;
            }
            copy_bidirectional(&mut client, &mut remote).await?;
        }
        Ok(())
    }
}

fn done(stop: Option<Instant>) -> bool {
    CANCEL.load(Relaxed) || stop.is_some_and(|s| Instant::now() >= s)
}

async fn pump(
    tun: &mut Tun,
    base: &Baseline,
    gateway: Arc<Gateway>,
    stop: Option<Instant>,
) -> io::Result<()> {
    let mut flows = JoinSet::new();
    let mut last_ends = Default::default();
    let mut report_tls = || {
        let e = gateway.session.relay_ends();
        if e != last_ends {
            let _ = writeln!(
                io::stdout(),
                "TLS relay | timeout record {} socket {} delivery {} other {} | EOF partial {} empty {} \
                 | errors read {} delivery {} upload {} | unused {} cancelled tasks {}",
                e.record_timeout,
                e.socket_record_timeout,
                e.delivery_timeout,
                e.other_timeout,
                e.partial_eof,
                e.empty_eof,
                e.upstream_read,
                e.delivery_error,
                e.upload_error,
                e.unused,
                e.cancelled,
            );
            last_ends = e;
        }
    };
    // Keep ownership outside the fallible loop. Even a route mismatch or
    // a failed receive must drop every upstream socket before tun.close().
    let result = pump_packets(tun, base, &gateway, stop, &mut flows, &mut report_tls).await;
    let cleanup = stop_flows(&mut flows).await;
    if gateway.media_scope.is_none() {
        report_tls();
    }
    with_cleanup(result, cleanup, "TCP flow shutdown")
}

async fn pump_packets(
    tun: &mut Tun,
    base: &Baseline,
    gateway: &Arc<Gateway>,
    stop: Option<Instant>,
    flows: &mut JoinSet<()>,
    report_tls: &mut impl FnMut(),
) -> io::Result<()> {
    let mut stack = Stack::new(ADDRESS);
    let mut udp = Datagrams::default();
    let mut reported = udp.discovery;
    let mut reported_skips = udp.retry_skips;
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    let mut previous_start = crate::media_engine::voice_start::Counts::default();
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    let mut voice_progress = crate::wintun::VoiceProgress::new();
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    let mut gateway_progress = crate::wintun::VoiceProgress::new();
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    let mut gateway_first = crate::wintun::VoiceProgress::new();
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    let mut gateway_diagnostics = crate::wintun::VoiceProgress::new();
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    let mut media_progress = crate::wintun::VoiceProgress::new();
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    let mut media_diagnostics = crate::wintun::VoiceProgress::new();
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    let mut recent_voice = crate::wintun::RecentVoice::new();
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    let mut recent_activity = crate::wintun::RecentVoice::new();
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    let mut gateway_reports = crate::tray_gateway::Reports::default();
    let mut report_discovery = |udp: &Datagrams, console_due: bool| {
        // Gateway login can fail before Discord creates any voice sockets.
        #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
        if gateway.voice_start {
            let current = (
                gateway.session.voice_gateway_stats(),
                gateway.session.paired_gateway_progress(),
                gateway.count.paired_gateway.first(),
                gateway.count.paired_gateway.flags(),
            );
            let (publish, print) = gateway_reports.observe(current, console_due);
            if publish {
                let (
                    (opens, end),
                    (fast_failure, changed),
                    first,
                    [paired, outer, invalid, unbound, miss, open_error],
                ) = current;
                let resets = gateway.session.discord_read_errors()[1].2;
                let published = gateway_progress.publish([
                    ("GatewayOpen", opens > 0),
                    paired,
                    outer,
                    invalid,
                    unbound,
                    miss,
                    open_error,
                    ("GatewayFastFailure", fast_failure),
                    ("GatewayChanged", changed),
                    ("GatewayGap", end.record_timeout > 0),
                    ("GatewayPartialEof", end.partial_eof > 0),
                    ("GatewayEmptyEof", end.empty_eof > 0),
                    ("GatewayRead", end.upstream_read > 0),
                    ("GatewayReset", resets > 0),
                    (
                        "GatewayAckStall",
                        gateway.session.gateway_ack_stalls().0 > 0,
                    ),
                    ("GatewayUpload", end.upload_error > 0),
                    ("GatewayInputError", end.input_errors > 0),
                    ("GatewayWriteError", end.write_errors > 0),
                    ("GatewayShutdownError", end.shutdown_errors > 0),
                    (
                        "GatewayTimeout",
                        end.socket_record_timeout > 0 || end.other_timeout > 0,
                    ),
                    (
                        "GatewayDelivery",
                        end.delivery_timeout > 0 || end.delivery_error > 0,
                    ),
                ]);
                let first_ok = first.is_none_or(|name| gateway_first.publish([(name, true)]));
                gateway_diagnostics.publish([("GatewayMarkerError", !published || !first_ok)]);
            }
            if print {
                let (opens, end) = current.0;
                let (_, largest, complete) = gateway.session.gateway_gaps();
                let (before, after, resets) = gateway.session.discord_read_errors()[1];
                let _ = writeln!(
                    io::stdout(),
                    "Discord Gateway | opens {opens} record gaps {} largest {largest} complete {complete} | EOF partial {} empty {} | read before {before} after {after} resets {resets} | upload {} delivery {} | socket timeout {} delivery timeout {} other timeout {}",
                    end.record_timeout, end.partial_eof, end.empty_eof, end.upload_error,
                    end.delivery_error, end.socket_record_timeout, end.delivery_timeout, end.other_timeout,
                );
            }
        }
        if !console_due {
            return;
        }
        #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
        if let Some(start) = &udp.voice_start {
            let counts = start.counts;
            if counts != previous_start {
                voice_progress.observe(counts);
                let _ =
                    writeln!(
                    io::stdout(),
                    "Discord voice start | checked {} sockets {} expired {} warmup {} errors {}",
                    counts.checked, counts.admitted, counts.expired, counts.sent, counts.failed
                );
                let _ = writeln!(
                    io::stdout(),
                    "Discord voice pairs | last {:?} | prepared {} limited sockets {} expired singles {}",
                    counts.decisions,
                    counts.prepared,
                    counts.limited_sockets,
                    counts.expired_single
                );
                previous_start = counts;
            }
        }
        let d = udp.discovery;
        if d != reported {
            let _ = writeln!(
                io::stdout(),
                "Discord IP discovery | requests {} sent {} replies {} queued {} rebound {} unmatched {} restored {}",
                d.requests,
                d.sent,
                d.replies,
                d.queued,
                d.rebound,
                d.unmatched,
                d.restored
            );
            reported = d;
        }
        let skips = udp.retry_skips;
        if skips != reported_skips {
            let _ = writeln!(
                io::stdout(),
                "Discord Discovery retry skips | early {} invalid {} changed_id {} changed_port {} mixed {} queue_check {} open_failed {}",
                skips.early,
                skips.invalid,
                skips.changed_id,
                skips.changed_port,
                skips.mixed,
                skips.queue_check,
                skips.open_failed
            );
            reported_skips = skips;
        }
    };
    let mut check = Instant::now();
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    let mut ready = gateway
        .desktop
        .as_ref()
        .map(|desktop| crate::media_engine::DesktopReady::new(check, desktop.ready_ip));
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    use crate::media_engine::foreground::Monitor;
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    let mut paired: Option<Monitor> = None;
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    let mut routing_ready = None;
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    let mut next_controller_check = check;
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    let mut discord_attached = None;
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    if gateway.voice_start {
        // The trial always has its fixed deadline. The desktop lifetime
        // requires both a live controller and the same verified pair.
        if stop.is_some() == gateway.controller.is_some()
            || gateway.geph
            || gateway.desktop.is_some()
            || gateway.media.is_some() != gateway.controller.is_some()
        {
            return Err(io::Error::other("Unexpected voice session scope"));
        }
        if gateway.controller.is_none() {
            paired = Some(Monitor::waiting(Instant::now()));
        }
    }
    let mut print = check;
    let (mut packets, mut flow_drops) = (0u64, 0u64);
    let (mut ring_waits, mut ring_drops) = (0u64, 0u64);
    while !done(stop) {
        let now = Instant::now();
        // Stop either tray session promptly without doing a full route
        // table read on every controller poll.
        #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
        if gateway.controller.is_some() && now >= next_controller_check {
            if !gateway.controller_active()? {
                break;
            }
            if gateway.voice_start {
                recent_voice.observe(udp.voice_observation(now));
                recent_activity.observe_activity(udp.voice_activity(now));
                // A retry can complete between console reports. Publish its
                // markers without increasing the log or process scan rate.
                if now < print {
                    report_discovery(&udp, false);
                }
                // A verified result may be ready between route checks.
                // Advance the full check once, never the process scan rate.
                if now < check && discord_attached.is_none() {
                    if let Some(client) = paired.as_mut() {
                        if client.launch_ready()? {
                            check = now;
                        }
                    }
                }
            }
            next_controller_check = now + Duration::from_millis(100);
        }
        if now >= check {
            base.unchanged(Some(tun.index()))?;
            #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
            if gateway.voice_start {
                if done(stop) || !gateway.controller_active()? {
                    break;
                }
                // The tray cannot launch Discord until the first route
                // check passes. Do not spend the attachment window on it.
                if let (Some(controller), None) = (&gateway.controller, &routing_ready) {
                    paired = Some(Monitor::at_first_poll(
                        Instant::now(),
                        Some(controller.controller_pid()),
                    ));
                }
                if !paired
                    .as_mut()
                    .ok_or_else(|| io::Error::other("Missing voice owner"))?
                    .voice_launch(Instant::now(), &mut udp.voice_start)?
                {
                    break;
                }
                if let Some(media) = &gateway.media {
                    media.observe(paired.as_ref().ok_or(io::ErrorKind::InvalidData)?)?;
                    let published = media_progress.publish(media.progress());
                    media_diagnostics.publish([("MediaMarkerError", !published)]);
                }
                // Don't release the waiting launcher before the first
                // route and monitor checks or while shutting down.
                if routing_ready.is_none() {
                    if gateway.controller.is_none() {
                        writeln!(io::stdout(), "Voice routing ready. Waiting up to 90 s for Discord. Voice trial ends after 300 s or on exit.")?;
                    }
                    if done(stop) || !gateway.controller_active()? {
                        break;
                    }
                    routing_ready = Some(crate::wintun::voice_ready()?);
                }
                if gateway.controller.is_some()
                    && udp.voice_start.is_some()
                    && discord_attached.is_none()
                {
                    discord_attached = Some(crate::wintun::discord_attached()?);
                }
            } else if gateway.controller.is_some() {
                // The ordinary system route has no client to wait for.
                // Keep readiness local to this pump, after all prefixes
                // have been verified and only until teardown begins.
                if done(stop) || !gateway.controller_active()? {
                    break;
                }
                if routing_ready.is_none() {
                    routing_ready = Some(crate::wintun::system_ready()?);
                }
            } else if let Some(link) = gateway.desktop.as_ref().and_then(|d| d.link.as_ref()) {
                link.check()?;
                if let Some(client) = &mut paired {
                    if !client.running(now, base.uplink.source(), link)? {
                        let _ = writeln!(
                            io::stdout(),
                            "Discord or its launcher exited. Stopping system mode."
                        );
                        break;
                    }
                }
            }
            check = now + Duration::from_secs(1);
        }
        #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
        if let Some(marker) = &mut ready {
            let announced = marker.tick(
                now,
                || {
                    base.unchanged(Some(tun.index()))?;
                    if done(stop) {
                        return Err(io::ErrorKind::Interrupted.into());
                    }
                    Ok(())
                },
                io::stdout(),
            )?;
            if announced && gateway.desktop.as_ref().is_some_and(|d| d.link.is_some()) {
                if let Some(stop) = stop {
                    let seconds = stop.saturating_duration_since(Instant::now()).as_secs();
                    let _ = writeln!(io::stdout(), "Open Discord now. Check images and stickers, then reopen the channel. {seconds} s left.");
                } else {
                    writeln!(io::stdout(), "Open Discord now. Waiting for Discord via Open-Discord.cmd for 90 s. Keep both windows open.")?;
                    paired = Some(Monitor::waiting(Instant::now()));
                }
            }
        }
        while let Some(joined) = flows.try_join_next() {
            joined.map_err(io::Error::other)?;
        }
        let mut busy = false;
        for i in 0..128 {
            let Some(data) = tun.recv()? else { break };
            #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
            if gateway.desktop.as_ref().is_some_and(|desktop| {
                !desktop
                    .routes
                    .iter()
                    .any(|peer| data.get(16..20) == Some(peer.ip().octets().as_slice()))
            }) {
                continue;
            }
            if let Some(scope) = &gateway.media_scope {
                if !scope.accepts(&data) {
                    if data.get(16..20) == Some(scope.peer.ip().octets().as_slice()) {
                        return Err(io::Error::other(
                            "Unexpected traffic to trial IP, ending trial",
                        ));
                    }
                    continue;
                }
            }
            stack.ingest(&data);
            packets += 1;
            busy = i == 127;
        }
        let now = Instant::now();
        let batch = stack.tick_io(now).await;
        // A busy tick may have yielded to other tasks. Do not start a
        // new adapter write, UDP send or relay after cancellation.
        if done(stop) {
            break;
        }
        let waited = flush_to_adapter(
            batch,
            |packet| tun.send(packet),
            &mut ring_drops,
            || done(stop),
        )
        .await?;
        if waited {
            ring_waits += 1;
            if done(stop) {
                break;
            }
        }
        // A congested adapter can suspend the flush above. Use the
        // actual pump time for pending UDP deadlines after that wait.
        let now = Instant::now();
        udp.pump(&mut stack, now, |dst| base.uplink.udp(dst))?;
        for flow in stack.take_open() {
            if !connect::relay_slot_available(flows)? {
                flow_drops += 1;
                continue;
            }
            let gw = gateway.clone();
            let task = async move {
                let source = flow.source;
                if flow
                    .run(async |client, dest| gw.relay(client, dest, Some(source)).await)
                    .await
                    .is_err()
                {
                    gw.count.failed.fetch_add(1, Relaxed);
                }
            };
            // In the internal build the scoped observer owns thread-local
            // Windows handles. Join all flow tasks before adapter teardown.
            #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
            flows.spawn_local(task);
            #[cfg(not(all(feature = "media-engine", target_arch = "x86_64")))]
            flows.spawn(task);
        }
        if now >= print && gateway.media_scope.is_none() {
            let c = &gateway.count;
            let drops = flow_drops + ring_drops;
            let _ = writeln!(
                io::stdout(),
                "IPv4 active | packets {packets} drops {drops} | TCP {} errors {} local {} Discord {} Geph {} \
                 | UDP sent {} received {} drops {} | Wintun waits {ring_waits} drops {ring_drops}",
                c.connected.load(Relaxed),
                c.failed.load(Relaxed),
                c.local.load(Relaxed),
                c.discord.load(Relaxed),
                c.geo.load(Relaxed),
                udp.sent,
                udp.received,
                udp.dropped
            );
            report_discovery(&udp, true);
            report_tls();
            print = now + Duration::from_secs(5);
        }
        if busy || waited {
            tokio::task::yield_now().await
        } else {
            tokio::time::sleep(Duration::from_millis(1)).await
        }
    }
    report_discovery(&udp, true);
    Ok(())
}

async fn media_target() -> io::Result<SocketAddrV4> {
    site_target(Site::Cdn).await
}
async fn site_target(site: Site) -> io::Result<SocketAddrV4> {
    connect::resolve(format!("{}.", site.host()), true)
        .await
        .map_err(io::Error::other)?
        .into_iter()
        .find_map(|addr| match addr {
            SocketAddr::V4(v4) => Some(v4),
            _ => None,
        })
        .ok_or_else(|| io::Error::other("No public IPv4 address for Discord CDN"))
}

// A separate in-memory stream for each app-owned request. Never read or
// replay Discord traffic, start Wintun, or open a local listening port.
async fn media_request<T>(
    gateway: &Gateway,
    dest: SocketAddrV4,
    fetch: impl AsyncFnOnce(DuplexStream) -> io::Result<T>,
) -> io::Result<T> {
    media_exchange(fetch, async |stream| {
        gateway.relay(stream, dest, None).await
    })
    .await
}

// Only the local request uses the session. A closed duplex stream can look
// like EOF to Rustls even when the upstream reader timed out. Never attach
// these observations to a control or infer a timeout from a short body.
fn local_media_error(session: &Session, error: io::Error) -> io::Error {
    let ends = session.relay_ends();
    if ends.record_timeout == 1 {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!("{error} (local read deadline expired inside a TLS record)"),
        )
    } else if ends.socket_record_timeout == 1 {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!("{error} (upstream socket returned TimedOut inside a TLS record)"),
        )
    } else if ends.partial_eof == 1 {
        io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("{error} (upstream closed inside a TLS record)"),
        )
    } else if let Some(kind) = session.media_socket_error() {
        io::Error::new(kind, format!("{error} (upstream socket read: {kind:?})"))
    } else {
        error
    }
}

pub(super) const MEDIA_CONNECT: Duration = Duration::from_secs(6);

// Each leg has its own client, TLS session and relay learning. Connect time
// and (for the reference) driver startup are outside the response clock.
pub(super) async fn sample_connected(
    dest: SocketAddrV4,
    remote: tokio::net::TcpStream,
    probe: Probe,
) -> io::Result<Sample> {
    sample_site(dest, remote, probe, Site::Cdn).await
}

pub(super) async fn sample_site(
    dest: SocketAddrV4,
    mut remote: tokio::net::TcpStream,
    probe: Probe,
    site: Site,
) -> io::Result<Sample> {
    use crate::media_check::{self, CheckProgress};
    if remote.peer_addr()? != SocketAddr::V4(dest) {
        return Err(io::Error::other("Unexpected Discord CDN peer"));
    }
    let session = Session::new(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), "", None);
    let policy = session
        .classify(site.host())
        .filter(crate::adaptive::discord_asset)
        .ok_or_else(|| io::Error::other("Expected local Discord CDN policy"))?;
    remote.set_nodelay(true)?;
    if probe != Probe::Relay {
        // The relay applies this same option inside relay_tls.
        crate::relay::configure_media_retransmission(&remote, &policy);
    }
    let mut progress = CheckProgress::default();
    let start = Instant::now();
    let transfer = media_exchange(
        async |client| media_check::fetch_site(client, &mut progress, site).await,
        async |mut stream| {
            if probe == Probe::Relay {
                session.relay_measured_media(stream, remote, &policy).await;
            } else {
                copy_bidirectional(&mut stream, &mut remote).await?;
            }
            Ok(())
        },
    );
    let mut response = timeout(Duration::from_secs(18), transfer)
        .await
        .unwrap_or_else(|_| Err(progress.deadline_error()));
    if probe == Probe::Relay {
        response = response.map_err(|error| local_media_error(&session, error));
    }
    Ok(Sample::new(start.elapsed(), response))
}

async fn ordered_media(
    base: &Baseline,
    dest: SocketAddrV4,
    order: &[Probe],
    #[cfg(all(feature = "packet-check", target_arch = "x86_64"))] reference: Option<
        &std::path::Path,
    >,
) -> io::Result<()> {
    let report = media_series::compare(
        dest,
        order,
        || {
            base.unchanged(None)?;
            #[cfg(all(feature = "packet-check", target_arch = "x86_64"))]
            if reference.is_some() {
                crate::packet_check::check_conflicts()?;
                crate::packet_check::check_cancel(&CANCEL)?;
            }
            Ok(())
        },
        async |probe, peer| {
            #[cfg(all(feature = "packet-check", target_arch = "x86_64"))]
            if probe == Probe::Reference {
                let dir = reference.ok_or_else(|| io::Error::other("No reference requested"))?;
                // The driver owner must always complete its own cleanup.
                return crate::packet_check::run(dir, base, peer, &CANCEL).await;
            }
            #[cfg(all(feature = "packet-check", target_arch = "x86_64"))]
            if reference.is_some() {
                return crate::packet_check::interruptible(&CANCEL, async {
                    let remote = timeout(MEDIA_CONNECT, base.uplink.tcp(peer)).await??;
                    sample_connected(peer, remote, probe).await
                })
                .await;
            }
            let socket = base.uplink.tcp_socket(peer)?;
            media_series::ordinary_sample(
                socket.connect(peer.into()),
                MEDIA_CONNECT,
                async |remote| sample_connected(peer, remote, probe).await,
            )
            .await
        },
    )
    .await?;
    writeln!(io::stdout(), "{report} Desktop not tested.")
}

// Two independent, application-owned GETs. Pin the *same* validated answer
// before either open, deliberately skipping normal DNS reordering. The
// unmodified control has no listener and cannot accept caller-supplied data.
async fn compare_media(gateway: &Gateway) -> io::Result<()> {
    use crate::media_check::{self, CheckProgress};
    let policy = gateway
        .session
        .classify(media_check::HOST)
        .filter(crate::adaptive::discord_asset)
        .ok_or_else(|| io::Error::other("Expected local Discord CDN policy"))?;
    let dest = timeout(Duration::from_secs(6), media_target()).await??;
    let probe = async |local: bool| {
        let mut progress = CheckProgress::default();
        let transfer = media_exchange(
            async |client| media_check::fetch(client, &mut progress).await,
            async |mut stream| {
                let mut remote = gateway.uplink.tcp(dest).await?;
                if remote.peer_addr()? != SocketAddr::V4(dest) {
                    return Err(io::Error::other("Unexpected Discord CDN peer"));
                }
                if local {
                    gateway.session.relay_tls(stream, remote, &policy).await;
                } else {
                    let _ = remote.set_nodelay(true);
                    crate::relay::configure_media_retransmission(&remote, &policy);
                    copy_bidirectional(&mut stream, &mut remote).await?;
                }
                Ok(())
            },
        );
        timeout(Duration::from_secs(18), transfer)
            .await
            .unwrap_or_else(|_| Err(progress.deadline_error()))
    };
    let (control, local) = tokio::join!(probe(false), probe(true));
    let local = local.map_err(|error| local_media_error(&gateway.session, error));
    media_check::comparison_result(control, local)
}

// This gate always requires a single full HTTP 200 response.
async fn check_media(
    gateway: &Gateway,
    progress: &mut crate::media_check::CheckProgress,
) -> io::Result<()> {
    media_request(gateway, media_target().await?, async |client| {
        crate::media_check::fetch(client, progress).await
    })
    .await?;
    if gateway.count.discord.load(Relaxed) != 1 || gateway.count.geo.load(Relaxed) != 0 {
        return Err(io::Error::other("Discord local relay not confirmed"));
    }
    println!(
        "Discord CDN: complete public sticker, 471047 bytes, SHA-256 verified. Local relay only."
    );
    Ok(())
}

async fn timeout_media(gateway: &Gateway, image: &crate::media_save::Image) -> io::Result<Vec<u8>> {
    timeout(Duration::from_secs(65), async {
        let dest = media_target().await?;
        crate::media_save::download(image, async |request: String, start: usize, end: usize| {
            media_request(gateway, dest, async |client| {
                let mut tls = crate::media_check::open(client).await?;
                use tokio::io::AsyncWriteExt;
                tls.write_all(request.as_bytes()).await?;
                tls.flush().await?;
                image.read_part(tls, start, end).await
            })
            .await
        })
        .await
    })
    .await?
}

pub(super) fn run(opts: Options) -> io::Result<()> {
    let native = crate::wintun::check_architecture(&opts.mode)?;
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    let controller = opts
        .mode
        .desktop_key()
        .map(crate::lease::Monitor::open)
        .transpose()?
        .map(Arc::new);
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    if let Some(owner) = &controller {
        if !owner.active()? {
            return Ok(());
        }
        if matches!(opts.mode, Mode::DesktopGephSystem(_, _)) {
            let _ = writeln!(io::stdout(), "SLIPSTREAM_DESKTOP_SYSTEM_V3");
        } else if opts.mode.voice_start() {
            let _ = writeln!(io::stdout(), "SLIPSTREAM_DESKTOP_SYSTEM_V1");
            let _ = writeln!(io::stdout(), "SLIPSTREAM_DESKTOP_SYSTEM_V4");
        } else {
            let _ = writeln!(io::stdout(), "SLIPSTREAM_DESKTOP_SYSTEM_V2");
        }
    }
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    if (opts.mode.origin_trial() == crate::OriginTrial::Foreground || opts.mode.voice_start())
        && !crate::owner::discord_stopped()?
    {
        return Err(io::Error::other(
            "Quit Discord from the tray before starting system mode.",
        ));
    }
    // A fresh process can observe a different link table after owner exit.
    // This is a new snapshot only, never a substitute for the owner's
    // original route, address and LUID-based removal checks.
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    if opts.mode == Mode::CheckDiscordIdle {
        let _instance = Tun::exclusive_check()?;
        Tun::check_session_idle(crate::driver::absent)?;
        return writeln!(
            io::stdout(),
            "Snapshot: no preview link, trial IPv4 address or active WinDivert conflict detected."
        );
    }
    #[cfg(all(feature = "packet-check", target_arch = "x86_64"))]
    if matches!(
        opts.mode,
        Mode::CheckDriverConflicts | Mode::CheckDiscordPackets(_)
    ) {
        crate::packet_check::check_conflicts()?;
        if opts.mode == Mode::CheckDriverConflicts {
            return writeln!(
                io::stdout(),
                "No WinDivert or zapret conflict detected. No driver started or download tested."
            );
        }
    }
    let exe = std::env::current_exe()?;
    let dir = exe
        .parent()
        .ok_or_else(|| io::Error::other("missing binary directory"))?;
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    if opts.mode == Mode::EngineOwner {
        crate::wintun::require_elevation()?;
        return crate::media_engine::guard(dir);
    }
    Tun::verify(dir)?;
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    if opts.mode == Mode::EngineLifecycle {
        let _instance = Tun::exclusive_check()?;
        return crate::media_engine::lifecycle(dir);
    }
    let base = Baseline::read()?;
    let geph = opts
        .geph
        .map(|(port, exe)| Geph::verify(port, &exe))
        .transpose()?;
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    let geph = if let Mode::DesktopGephSystem(key, pid) = opts.mode {
        // The helper never starts a program or opens a user config. Only
        // accept the child of this live controller, before any route edits.
        use crate::companion;
        if geph.is_some() {
            return Err(io::Error::other("Unexpected external Geph"));
        }
        let pinned = Geph::verify(companion::PORT, &companion::executable(dir)?)?;
        pinned.check_child(pid, key.controller_pid())?;
        Some(pinned)
    } else {
        geph
    };
    let status = crate::preflight_label(native, std::env::consts::ARCH);
    let _ = writeln!(
        io::stdout(),
        "{status} {} IPv4 prefixes, Geph {}. No routes changed.",
        base.prefixes.len(),
        geph.is_some()
    );
    if opts.mode == Mode::Check {
        return Ok(());
    }
    let gateway = Gateway {
        media_scope: None,
        #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
        verified: None,
        #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
        desktop: None,
        #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
        voice_start: opts.mode.voice_start(),
        #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
        media: None,
        #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
        controller,
        geph: geph.is_some(),
        uplink: base.uplink,
        count: Count::default(),
        session: Session::new(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), "", geph),
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(connect::BLOCKING_WORKERS)
        .build()?;
    #[cfg(all(feature = "packet-check", target_arch = "x86_64"))]
    if let Mode::CheckDiscordPackets(order) = opts.mode {
        let _instance = Tun::exclusive_check()?;
        // Keep a full marker in the PE even when the argument parser inlines
        // short string comparisons. Public packaging rejects this image.
        writeln!(io::stdout(), "SLIPSTREAM_INTERNAL_PACKET_CHECK_V1")?;
        if unsafe { SetConsoleCtrlHandler(Some(cancel), 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let result = runtime.block_on(async {
            gateway
                .session
                .classify(crate::media_check::HOST)
                .filter(crate::adaptive::discord_asset)
                .ok_or_else(|| io::Error::other("Expected local Discord CDN policy"))?;
            let dest = crate::packet_check::interruptible(&CANCEL, async {
                timeout(Duration::from_secs(6), media_target()).await?
            })
            .await?;
            ordered_media(&base, dest, order, Some(dir)).await
        });
        CLOSED.store(true, Relaxed);
        runtime.shutdown_background();
        return result;
    }
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    if let Mode::CompareEngine(trial) = opts.mode {
        writeln!(
            io::stdout(),
            "SLIPSTREAM_INTERNAL_MEDIA_ENGINE_V1 {trial:?}"
        )?;
        let _instance = Tun::exclusive_check()?;
        if unsafe { SetConsoleCtrlHandler(Some(cancel), 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let result = runtime.block_on(async {
            gateway
                .session
                .classify(crate::media_check::HOST)
                .filter(crate::adaptive::discord_asset)
                .ok_or_else(|| io::Error::other("Expected local Discord CDN policy"))?;
            let dest = timeout(MEDIA_CONNECT, media_target()).await??;
            let report = crate::media_engine::compare(dir, &base, dest, &CANCEL, trial).await?;
            writeln!(io::stdout(), "{report} Desktop not tested.")
        });
        CLOSED.store(true, Relaxed);
        runtime.shutdown_background();
        return result;
    }
    if let Mode::OrderedMedia(order) = opts.mode {
        let result = runtime.block_on(async {
            let dest = timeout(MEDIA_CONNECT, media_target()).await??;
            ordered_media(
                &base,
                dest,
                order,
                #[cfg(all(feature = "packet-check", target_arch = "x86_64"))]
                None,
            )
            .await
        });
        runtime.shutdown_background();
        return result;
    }
    if let Mode::SaveDiscordMedia(image) = &opts.mode {
        let transfer = runtime.block_on(timeout_media(&gateway, image));
        runtime.shutdown_background();
        return image.save(&transfer?);
    }
    if opts.mode == Mode::CompareDiscordMedia {
        let result = runtime.block_on(compare_media(&gateway));
        runtime.shutdown_background();
        return result;
    }
    if opts.mode == Mode::CheckDiscordMedia {
        let mut gateway = gateway;
        gateway.session.media_trace = Some(Default::default());
        let mut progress = crate::media_check::CheckProgress::default();
        let result = runtime.block_on(async {
            timeout(
                Duration::from_secs(18),
                check_media(&gateway, &mut progress),
            )
            .await
        });
        runtime.shutdown_background();
        let transfer = result
            .unwrap_or_else(|_| Err(progress.deadline_error()))
            .map_err(|error| local_media_error(&gateway.session, error));
        if transfer.is_err() {
            if let Some((trace, forwarded)) = gateway.session.media_observation() {
                let _ = writeln!(io::stderr(), "{trace} forwarded={forwarded}");
            }
        }
        return transfer;
    }
    let sticker_trial = opts.mode == Mode::TrialDiscordMedia;
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    let (parallel, gallery) = match opts.mode {
        Mode::TrialAdaptiveMedia { parallel, gallery } => (parallel, gallery),
        _ => (false, false),
    };
    #[cfg(not(all(feature = "media-engine", target_arch = "x86_64")))]
    let (parallel, gallery) = (false, false);
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    let desktop_sites = opts.mode.desktop_sites();
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    let adaptive = matches!(opts.mode, Mode::TrialAdaptiveMedia { .. }) || desktop_sites.is_some();
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    let sticker_trial = sticker_trial || adaptive;
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    let preflight_start = Instant::now();
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    let desktop_endpoints = match desktop_sites {
        Some(sites) => runtime.block_on(wintun_media::endpoints(sites))?,
        None => Vec::new(),
    };
    // Keep the selection baseline strictly media-only. The optional
    // combined baseline is independently validated before any route.
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    let (origins, combined) =
        if opts.mode == Mode::TrialAdaptiveDiscord || opts.mode.discord_session() {
            // No owner, route or custom console handler yet. Cancelling
            // during preflight leaves all existing application sockets alone.
            let sites = desktop_sites.ok_or(io::ErrorKind::InvalidInput)?;
            let (origins, combined) = runtime.block_on(wintun_media::preflight(
                &base,
                &desktop_endpoints,
                sites,
                opts.mode.discord_session(),
                preflight_start,
            ))?;
            (origins, Some(combined))
        } else {
            (Default::default(), None)
        };
    let (base, trial_peer) = if sticker_trial {
        #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
        let all = if desktop_endpoints.is_empty() {
            Vec::new()
        } else {
            crate::media_engine::routes_for(&desktop_endpoints)?
        };
        #[cfg(not(all(feature = "media-engine", target_arch = "x86_64")))]
        let all: &[SocketAddrV4] = &[];
        let dest = match all.first() {
            Some(&peer) => peer,
            None => {
                runtime.block_on(async { timeout(MEDIA_CONNECT, site_target(Site::Cdn)).await? })?
            }
        };
        #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
        let base = if all.is_empty() {
            base.for_sticker(dest)?
        } else {
            base.for_stickers(&all)?
        };
        #[cfg(not(all(feature = "media-engine", target_arch = "x86_64")))]
        let base = base.for_sticker(dest)?;
        (base, Some(dest))
    } else {
        (base, None)
    };
    // A diagnostic must never fall through into normal system routing.
    let trial_seconds = opts.mode.system_trial_seconds();
    let general = opts.mode == Mode::Start || trial_seconds.is_some();
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    let general = general || (opts.mode.desktop_key().is_some() && gateway.controller.is_some());
    if trial_peer.is_none() && !general {
        return Err(io::Error::other("Unscoped system diagnostic"));
    }
    // SAFETY: static handler, installed once for this foreground process.
    if unsafe { SetConsoleCtrlHandler(Some(cancel), 1) } == 0 {
        return Err(io::Error::last_os_error());
    }
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    let (gateway, lease, reservation) = if gateway.controller.is_some() {
        let instance = Tun::exclusive_check()?;
        Tun::check_desktop_idle(opts.mode.tray_media(), crate::driver::absent)?;
        if !gateway.controller_active()? {
            return Ok(());
        }
        (gateway, None, Some(instance))
    } else if adaptive {
        let instance = Tun::exclusive_check()?;
        if opts.mode.discord_session() {
            Tun::check_session_link()?;
        }
        let peer = trial_peer.ok_or(io::ErrorKind::InvalidInput)?;
        let mut gateway = gateway;
        let single = [(Site::Cdn, peer)];
        let endpoints = if desktop_endpoints.is_empty() {
            &single[..]
        } else {
            &desktop_endpoints
        };
        for (site, _) in endpoints {
            gateway
                .session
                .classify(site.host())
                .filter(crate::adaptive::discord_asset)
                .ok_or_else(|| io::Error::other("Expected local Discord CDN policy"))?;
        }
        // A regression here can overflow the Windows entry thread
        // before any route is created. Keep the whole selector small
        // even when a new strategy adds another TLS operation.
        fn checked_selector<T: std::future::Future>(value: T) -> T {
            const {
                assert!(
                    std::mem::size_of::<T>() <= 8192,
                    "oversized media selection future"
                );
            }
            value
        }
        let (verified, lease) = runtime.block_on(checked_selector(crate::media_engine::select(
            dir,
            &base,
            endpoints,
            &CANCEL,
            opts.mode.discord_session(),
        )))?;
        // An ordinary-only win needs no driver, but still has a deadline.
        gateway.verified = Some(verified);
        (gateway, lease, Some(instance))
    } else {
        (gateway, None, None)
    };
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    let base = combined.unwrap_or(base);
    let open = if CANCEL.load(Relaxed) {
        Err(io::ErrorKind::Interrupted.into())
    } else {
        // Keep the original reservation until after driver cleanup and
        // route verification, including when opening the adapter fails.
        #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
        if let Some(instance) = reservation.as_ref() {
            instance
                .try_clone()
                .and_then(|held| Tun::open_reserved(dir, held))
        } else {
            Tun::open(dir)
        }
        #[cfg(not(all(feature = "media-engine", target_arch = "x86_64")))]
        Tun::open(dir)
    };
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    let mut desktop_verdict = None;
    let mut measurements = None;
    let (result, cleanup) = match open {
        Ok(mut tun) => {
            let stop = trial_seconds.map(|seconds| Instant::now() + Duration::from_secs(seconds));
            let run = async {
                base.before_routes(tun.index())?;
                if let Some(peer) = trial_peer {
                    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
                    if let Some(sites) = desktop_sites {
                        desktop_verdict = Some(
                            wintun_media::desktop(
                                &mut tun,
                                &base,
                                gateway,
                                desktop_endpoints,
                                sites,
                                origins,
                                opts.mode.origin_trial(),
                            )
                            .await?,
                        );
                        return Ok(());
                    }
                    measurements = Some(
                        wintun_media::trial(&mut tun, &base, gateway, peer, parallel, gallery)
                            .await?,
                    );
                    return Ok(());
                }
                for &crate::routes::Net(ip, len) in &base.prefixes {
                    if done(stop) {
                        return Ok(());
                    }
                    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
                    if !gateway.controller_active()? {
                        return Ok(());
                    }
                    tun.add_route(ip, len)?;
                }
                #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
                if opts.mode.tray_media() {
                    if done(stop) || !gateway.controller_active()? {
                        return Ok(());
                    }
                    let worker = crate::media_engine::begin_desktop_media(dir, &base, tun.index())?;
                    let mut gateway = gateway;
                    gateway.media = Some(tray_media::PairedMedia::new(worker.link()));
                    let result = pump(&mut tun, &base, Arc::new(gateway), stop).await;
                    // Stop every flow, join the media owner and verify driver
                    // removal before closing the adapter, even on failure.
                    return with_cleanup(result, worker.finish(), "Desktop media cleanup");
                }
                pump(&mut tun, &base, Arc::new(gateway), stop).await
            };
            #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
            let result = runtime.block_on(tokio::task::LocalSet::new().run_until(run));
            #[cfg(not(all(feature = "media-engine", target_arch = "x86_64")))]
            let result = runtime.block_on(run);
            // A completed session joined the renewal worker and verified
            // driver absence. Only its passive link-table check may wait.
            #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
            let observe_down = opts.mode.discord_session()
                && result.is_ok()
                && desktop_verdict.is_some()
                && lease.is_none();
            #[cfg(not(all(feature = "media-engine", target_arch = "x86_64")))]
            let observe_down = false;
            if observe_down {
                let _ = writeln!(io::stdout(), "Session stopped. Waiting for Windows to remove the test adapter. Keep this window open. If Discord is still running, quit it from the tray. Its local proxy alone cannot keep system routing active.");
            }
            let cleanup = tun.close_with_observation(|| observe_down && !CANCEL.load(Relaxed));
            (result, Some(cleanup))
        }
        // Tun::open closes a partially configured adapter itself.
        Err(error) => (Err(error), None),
    };
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    let driver_cleanup = lease.map_or(Ok(()), |owner| owner.close());
    let restored = base.unchanged(None);
    CLOSED.store(true, Relaxed);
    runtime.shutdown_timeout(Duration::from_secs(2));
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    if opts.mode.discord_session() {
        // Diagnostic output cannot replace a transfer or cleanup error.
        let _ = crate::media_engine::DesktopVerdict::session_summary(
            desktop_verdict.as_ref(),
            cleanup.as_ref(),
            &restored,
            io::stderr(),
        );
    }
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    let (result, desktop_report) = match result.and_then(|()| {
        desktop_verdict
            .map(crate::media_engine::DesktopVerdict::check)
            .transpose()
    }) {
        Ok(report) => (Ok(()), report),
        Err(error) => (Err(error), None),
    };
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    let result = with_cleanup(result, driver_cleanup, "Media driver cleanup");
    if matches!(cleanup, Some(Ok(()))) && restored.is_ok() {
        let _ = writeln!(
            io::stdout(),
            "Adapter removed. Original IPv4 routes verified."
        );
    }
    let result = with_cleanup(result, cleanup.unwrap_or(Ok(())), "Wintun cleanup");
    with_cleanup(result, restored, "IPv4 route verification")?;
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    if let Some(report) = desktop_report {
        writeln!(io::stdout(), "{report}")?;
    }
    match measurements {
        Some(report) => report.print(),
        None => Ok(()),
    }
}

// Retain the original cause and report every failed cleanup step.
pub(super) fn with_cleanup(
    result: io::Result<()>,
    cleanup: io::Result<()>,
    step: &str,
) -> io::Result<()> {
    match (result, cleanup) {
        (result, Ok(())) => result,
        (Ok(()), Err(error)) => Err(io::Error::new(error.kind(), format!("{step}: {error}"))),
        (Err(error), Err(other)) => Err(io::Error::new(
            error.kind(),
            format!("{error} ({step}: {other})"),
        )),
    }
}
