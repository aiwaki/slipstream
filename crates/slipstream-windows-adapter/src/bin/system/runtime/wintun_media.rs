//! Run the actual Windows TCP client, packet loop and uplink. Only the
//! fixed public fixtures are requested. Defer console output until cleanup.
use super::*;
#[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
use crate::media_check::gallery;
use crate::{media_check, stack::MediaScope};
use tokio::{net::TcpSocket, sync::Barrier};

type Reserved = (TcpSocket, SocketAddrV4);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Fixture {
    Sticker(&'static str),
    Avatar,
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    Gallery(usize),
}

impl Fixture {
    fn label(self) -> (&'static str, usize) {
        match self {
            Self::Sticker(name) => (name, media_check::SIZE),
            Self::Avatar => ("Avatar", media_check::AVATAR_SIZE),
            #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
            Self::Gallery(index) => gallery::label(index),
        }
    }
}

fn counts(gateway: &Gateway) -> (u64, u64, u64, u64) {
    (
        gateway.count.connected.load(Relaxed),
        gateway.count.local.load(Relaxed),
        gateway.count.discord.load(Relaxed),
        gateway.count.geo.load(Relaxed),
    )
}

pub(super) struct Report {
    samples: Vec<(Fixture, Sample)>,
    expected: u64,
    ordinary_relay: bool,
    connected: u64,
    discord: u64,
    local: u64,
    geo: u64,
    relay_errors: u64,
    record_timeouts: u64,
    socket_record_timeouts: u64,
    partial_eof: u64,
}

impl Report {
    pub(super) fn print(self) -> io::Result<()> {
        let mut out = io::stdout().lock();
        write!(
            out,
            "Wintun /32 | TCP {} local {} Discord {} Geph {}",
            self.connected, self.local, self.discord, self.geo
        )?;
        write!(out, " | Relay errors {}", self.relay_errors)?;
        if self.ordinary_relay {
            writeln!(
                out,
                " | TLS record deadline {} socket timeout {} partial EOF {}",
                self.record_timeouts, self.socket_record_timeouts, self.partial_eof
            )?;
        } else {
            writeln!(out, " | TLS relay counters N/A")?;
        }
        for (fixture, sample) in &self.samples {
            let (name, size) = fixture.label();
            write!(out, "{name} {} ms | ", sample.elapsed.as_millis())?;
            match &sample.response {
                Ok(()) => writeln!(out, "{size} bytes, SHA-256 verified")?,
                Err(error) => writeln!(out, "{error}")?,
            }
        }
        let n = self.expected;
        if self.samples.len() as u64 != n
            || (self.connected, self.local, self.discord, self.geo) != (n, n, n, 0)
        {
            return Err(io::Error::other(if n == 2 {
                "Two local Wintun Discord flows not confirmed"
            } else {
                "Local Wintun Discord gallery flows not confirmed"
            }));
        }
        self.samples
            .into_iter()
            .try_for_each(|(_, sample)| sample.response)
    }
}

fn reserve() -> io::Result<Reserved> {
    let socket = TcpSocket::new_v4()?;
    Uplink::exclusive(&socket)?;
    socket.bind(SocketAddrV4::new(ADDRESS, 0).into())?;
    match socket.local_addr()? {
        SocketAddr::V4(addr) if *addr.ip() == ADDRESS && addr.port() != 0 => Ok((socket, addr)),
        _ => Err(io::Error::other("Unexpected trial socket binding")),
    }
}

async fn measure(
    (socket, source): Reserved,
    peer: SocketAddrV4,
    fixture: Fixture,
    ready: Option<&Barrier>,
) -> (Fixture, Sample) {
    let mut progress = media_check::CheckProgress::default();
    let start = Instant::now();
    let request = async {
        let stream = timeout(MEDIA_CONNECT, socket.connect(peer.into()))
            .await
            .map_err(|_| io::Error::other("Wintun client connect timed out"))??;
        if stream.local_addr()? != SocketAddr::V4(source)
            || stream.peer_addr()? != SocketAddr::V4(peer)
        {
            return Err(io::Error::other("Unexpected Wintun client endpoint"));
        }
        if let Some(b) = ready {
            b.wait().await;
        }
        match fixture {
            Fixture::Sticker(_) => media_check::fetch(stream, &mut progress).await,
            Fixture::Avatar => media_check::fetch_avatar(stream, &mut progress).await,
            #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
            Fixture::Gallery(index) => gallery::fetch(index, stream, &mut progress).await,
        }
    };
    let response = timeout(Duration::from_secs(12), request)
        .await
        .unwrap_or_else(|_| Err(progress.deadline_error()));
    (fixture, Sample::new(start.elapsed(), response))
}

#[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
async fn gallery_wave(sockets: Vec<Reserved>, peer: SocketAddrV4) -> Vec<(Fixture, Sample)> {
    use std::{
        future::{poll_fn, Future},
        task::Poll,
    };
    const _: () = assert!(gallery::COUNT == 15);
    let ready = Barrier::new(gallery::COUNT);
    // Keep the TLS clients on the heap and in this future. Dropping the
    // requests branch cancels every pending client before the adapter closes.
    let mut pending: Vec<_> = sockets
        .into_iter()
        .enumerate()
        .map(|(i, socket)| Box::pin(measure(socket, peer, Fixture::Gallery(i), Some(&ready))))
        .collect();
    let mut samples = Vec::with_capacity(gallery::COUNT + 1);
    poll_fn(|cx| {
        pending.retain_mut(|request| match request.as_mut().poll(cx) {
            Poll::Ready(result) => {
                samples.push(result);
                false
            }
            Poll::Pending => true,
        });
        if pending.is_empty() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
    samples.sort_unstable_by_key(|(fixture, _)| *fixture);
    samples
}

#[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
pub(crate) async fn endpoints(sites: &[Site]) -> io::Result<Vec<crate::media_engine::Endpoint>> {
    let mut result = Vec::new();
    for &site in sites {
        result.extend(
            addresses(site.host())
                .await?
                .into_iter()
                .map(|peer| (site, peer)),
        );
    }
    Ok(result)
}

// The tray's media worker has its own runtime but shares the system
// relay's DNS permits. Keep the Gateway slot free on both sides of a probe.
#[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
pub(crate) async fn desktop_endpoints(
    site: Site,
) -> io::Result<Vec<crate::media_engine::Endpoint>> {
    let all = connect::resolve_background(format!("{}.", site.host()), true, MEDIA_CONNECT)
        .await
        .map_err(io::Error::other)?;
    Ok(checked_addresses(all)?
        .into_iter()
        .map(|peer| (site, peer))
        .collect())
}

#[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
pub(super) async fn preflight(
    base: &Baseline,
    media: &[crate::media_engine::Endpoint],
    sites: &[Site],
    session: bool,
    start: Instant,
) -> io::Result<(crate::media_engine::DiscordOrigins, Baseline)> {
    use crate::media_engine::{application_idle, APPLICATION_PREFLIGHT};
    let deadline = start + APPLICATION_PREFLIGHT;
    let mut checks = 0u32;
    let application = origins(session).await?;
    let combined = application_idle(
        || {
            checks += 1;
            base.for_discord(media, &application)
        },
        start,
        Instant::now,
    )
    .await?;

    if checks > 1 {
        // Existing sockets may have outlived the original DNS answers.
        let (fresh_media, fresh_origins) = tokio::time::timeout_at(deadline.into(), async {
            tokio::try_join!(endpoints(sites), origins(session))
        })
        .await??;
        if fresh_media != media || fresh_origins != application {
            return Err(io::Error::other(
                "Discord addresses changed during preflight",
            ));
        }
        combined.check_stickers_idle()?;
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
    }
    writeln!(
        io::stdout(),
        "Discord preflight checks {checks} elapsed {} ms",
        start.elapsed().as_millis()
    )?;
    Ok((application, combined))
}

#[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
pub(crate) async fn origins(session: bool) -> io::Result<crate::media_engine::DiscordOrigins> {
    use crate::media_engine::DiscordOrigins;
    let (login, gateway, updater) = tokio::try_join!(
        addresses(crate::adaptive::DISCORD_ORIGIN),
        addresses("gateway.discord.gg"),
        async {
            if session {
                addresses(DiscordOrigins::UPDATER).await.map(Some)
            } else {
                Ok(None)
            }
        }
    )?;
    let pinned = DiscordOrigins::new(login, gateway)?;
    match updater {
        Some(peers) => pinned.with_updater(peers),
        None => Ok(pinned),
    }
}

#[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
pub(super) async fn addresses(host: &'static str) -> io::Result<Vec<SocketAddrV4>> {
    addresses_for(host, MEDIA_CONNECT).await
}

#[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
pub(super) async fn addresses_for(
    host: &'static str,
    budget: Duration,
) -> io::Result<Vec<SocketAddrV4>> {
    let all = connect::resolve_for(format!("{host}."), true, budget)
        .await
        .map_err(io::Error::other)?;
    checked_addresses(all)
}

#[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
fn checked_addresses(all: Vec<SocketAddr>) -> io::Result<Vec<SocketAddrV4>> {
    // The common connector caps mixed IPv4/IPv6 lists. Never treat a
    // possibly truncated result as a complete desktop routing scope.
    if all.len() >= connect::MAX_ENDPOINTS {
        return Err(io::Error::other("Ambiguous Discord DNS answer size"));
    }
    crate::media_engine::peers(
        all.into_iter()
            .filter_map(|a| match a {
                SocketAddr::V4(peer) => Some(peer),
                _ => None,
            })
            .collect(),
    )
}

// Check the complete current set again after probes. DNS order can
// change, but a missing or new address invalidates the whole trial.
#[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
pub(super) async fn desktop(
    tun: &mut Tun,
    base: &Baseline,
    mut gateway: Gateway,
    scoped: Vec<crate::media_engine::Endpoint>,
    sites: &[Site],
    application: crate::media_engine::DiscordOrigins,
    origin_trial: crate::OriginTrial,
) -> io::Result<crate::media_engine::DesktopVerdict> {
    let peers = application.routes(&scoped)?;
    if gateway.geph
        || gateway.media_scope.is_some()
        || !base
            .prefixes
            .iter()
            .copied()
            .eq(peers.iter().map(|p| crate::routes::Net(*p.ip(), 32)))
    {
        return Err(io::Error::other("Invalid desktop media scope"));
    }
    let verified = gateway
        .verified
        .as_ref()
        .ok_or_else(|| io::Error::other("Missing desktop media selection"))?;
    let gateway_trial = origin_trial != crate::OriginTrial::Ordinary;
    if gateway_trial && !verified.is_session() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    if verified.is_session() {
        if !application.enabled() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        // Recheck the pinned DNS sets below after waiting. Once installation
        // begins even one newly occupied peer still aborts the transaction.
        let first = verified
            .wait_session_idle(base, tun.index(), &CANCEL)
            .await?;
        let answers = crate::media_engine::recheck_session(
            first,
            &scoped,
            &application,
            endpoints(sites),
            origins(true),
        );
        crate::media_engine::confirm_session_routes(&CANCEL, answers, || {
            base.before_routes(tun.index())
        })
        .await?;
    } else if endpoints(sites).await? != scoped
        || (application.enabled() && origins(false).await? != application)
    {
        return Err(io::Error::other(
            "Desktop media endpoints changed or expired",
        ));
    }
    let peer = *peers.first().ok_or(io::ErrorKind::InvalidInput)?;
    gateway.desktop = Some(Desktop {
        link: None,
        ready_ip: *peer.ip(),
        routes: peers,
        origins: application,
        origin_connections: Default::default(),
        updater_opens: Default::default(),
        updater_bytes: Default::default(),
        login_checked: Default::default(),
        login_preferred: Default::default(),
        login_changed: Default::default(),
        login_fallback: Default::default(),
        gateway_kept: Default::default(),
        gateway_handoffs: Default::default(),
        origin_delivery: Default::default(),
        login_handoffs: Default::default(),
        login_failures: Default::default(),
        gateway_changed: Default::default(),
        gateway_fallback: Default::default(),
        peers: scoped.into_iter().map(|p| (p, Arc::default())).collect(),
        hellos: Default::default(),
        forwarded: Default::default(),
    });
    let stop = Some(verified.deadline(Instant::now())?);
    for (installed, &crate::routes::Net(ip, len)) in base.prefixes.iter().enumerate() {
        base.check_remaining_idle(installed)?;
        if done(stop) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        tun.add_route(ip, len)?;
    }
    base.unchanged(Some(tun.index()))?;
    if done(stop) {
        return Err(io::ErrorKind::Interrupted.into());
    }
    writeln!(
        io::stdout(),
        "Adaptive desktop addresses {}",
        base.prefixes.len()
    )?;
    let mut session = None;
    let mut stop = stop;
    if gateway.verified.as_ref().is_some_and(|v| v.is_session()) {
        let verified = gateway.verified.take().ok_or(io::ErrorKind::InvalidData)?;
        let desktop = gateway.desktop.as_mut().ok_or(io::ErrorKind::InvalidData)?;
        let worker = verified.begin(base, tun.index(), &desktop.origins, origin_trial)?;
        stop = worker.deadline();
        desktop.link = Some(worker.link());
        session = Some(worker);
    }
    let gateway = Arc::new(gateway);
    let pumped = pump(tun, base, gateway.clone(), stop).await;
    if let Some(worker) = session {
        with_cleanup(pumped, worker.finish(), "Discord session worker")?;
    } else {
        pumped?;
    }
    if CANCEL.load(Relaxed) {
        return Err(io::ErrorKind::Interrupted.into());
    }
    let (tcp, local, discord, geo) = counts(&gateway);
    let desktop = gateway.desktop.as_ref().ok_or(io::ErrorKind::InvalidData)?;
    let handoffs = desktop.gateway_handoffs.load(Relaxed);
    let [login_bytes, gateway_bytes] = desktop.origin_delivery.each_ref().map(|n| n.load(Relaxed));
    let login_handoffs = desktop.login_handoffs.load(Relaxed);
    let login_trial = matches!(
        origin_trial,
        crate::OriginTrial::Desktop | crate::OriginTrial::Foreground
    );
    if gateway_trial {
        let _ = writeln!(
            io::stderr(),
            "Discord gateway diagnostic handoffs {handoffs}"
        );
    }
    if login_trial {
        let _ = writeln!(
            io::stderr(),
            "Discord origin handoff bytes login {login_bytes} gateway {gateway_bytes}"
        );
        let login_failures = desktop.login_failures.load(Relaxed);
        let _ = writeln!(
            io::stderr(),
            "Discord login diagnostic handoffs {login_handoffs} upstream failures {login_failures}"
        );
    }
    let origins = if desktop.origins.enabled() {
        let (gaps, largest, complete) = gateway.session.gateway_gaps();
        let _ = writeln!(
            io::stderr(),
            "Discord gateway partial record deadlines {gaps} largest {largest} complete {complete}"
        );
        if let Some(line) = gateway.session.gateway_socket() {
            let _ = writeln!(io::stderr(), "{line}");
        }
        for (label, (no_reply, replied, resets)) in ["login", "gateway", "media"]
            .into_iter()
            .zip(gateway.session.discord_read_errors())
        {
            let _ = writeln!(
                io::stderr(),
                "Discord upstream read {label} no-reply {no_reply} after-reply {replied} reset {resets}"
            );
        }
        let reset = gateway.session.gateway_reset();
        let (reset_size, reset_complete) = reset.as_ref().map_or((0, 0), |r| (r.bytes, r.complete));
        let _ = writeln!(
            io::stderr(),
            "Discord gateway upstream reset largest {reset_size} complete {reset_complete}"
        );
        let fixed_counts = gateway.session.fixed_gateway();
        if desktop.link.is_some() {
            if let Some(r) = reset {
                let _ = writeln!(
                    io::stderr(),
                    "Discord gateway reset after reply_ms={} progress_ms={} client_done={}",
                    r.since_reply.as_millis(),
                    r.since_progress.as_millis(),
                    r.client_done
                );
                if r.partial_upload != 0 {
                    let _ = writeln!(
                        io::stderr(),
                        "Discord gateway reset accepted prefix {}",
                        r.partial_upload
                    );
                }
                if let Some(line) = r.quiet {
                    let _ = writeln!(io::stderr(), "Discord gateway reset {} {}", r.bytes, line);
                }
            }
            let (stalls, pending, extra) = gateway.session.gateway_ack_stalls();
            let _ = writeln!(io::stderr(),"Discord gateway ack stalls {stalls} last outstanding {pending} additional retransmitted {extra}");
            let c = gateway.session.gateway_cancelled();
            let _ = writeln!(
                io::stderr(),
                "Discord gateway cancelled {} largest {} complete {}",
                c.count,
                c.largest,
                c.complete
            );
            if c.largest > 0 {
                let _ = writeln!(
                    io::stderr(),
                    "Discord gateway at cancellation reply_ms={} progress_ms={} client_done={} delivering={} accepted_prefix={}",
                    c.since_reply.as_millis(), c.since_progress.as_millis(),
                    c.client_done, c.delivering, c.partial_upload
                );
            }
        }
        for (path, row) in gateway.session.login_paths() {
            let _ = writeln!(
                io::stderr(),
                "Discord login path {path:?} opens {} resets {} partial {} largest {} complete {} upload {} input_errors {} write_errors {} shutdown_errors {}",
                row.opens, row.resets, row.partial, row.largest, row.complete,
                row.input_errors + row.write_errors + row.shutdown_errors,
                row.input_errors, row.write_errors, row.shutdown_errors,
            );
        }
        let [login, gateway] = desktop
            .origin_connections
            .each_ref()
            .map(|n| n.load(Relaxed));
        let ordinary_login = login.saturating_sub(login_handoffs);
        let ordinary_gateway = gateway.saturating_sub(handoffs);
        let _ = writeln!(
            io::stderr(),
            "Discord ordinary connections login {ordinary_login} gateway {ordinary_gateway}"
        );
        if desktop.link.is_some() {
            let _ = writeln!(
                io::stderr(),
                "Discord updater opens {} delivery {}",
                desktop.updater_opens.load(Relaxed),
                desktop.updater_bytes.load(Relaxed)
            );
            let (failures, alternate) = fixed_counts;
            let _ = writeln!(
                io::stderr(),
                "Discord gateway fixed failures {failures} noninitial writes {alternate}"
            );
            let kept = &desktop.gateway_kept;
            let _ = writeln!(
                io::stderr(),
                "Discord gateway kept preconnected {} hidden {} no-stall {} different-peer {} no-alternative {} scope {} dns-error {} superseded {}",
                kept.preconnected.load(Relaxed), kept.hidden.load(Relaxed),
                kept.no_stall.load(Relaxed), kept.different_peer.load(Relaxed),
                kept.no_alternative.load(Relaxed), kept.scope.load(Relaxed),
                kept.dns.load(Relaxed), kept.superseded.load(Relaxed)
            );
            let _ = writeln!(
                io::stderr(),
                "Discord gateway recovery changed {} fallback {}",
                desktop.gateway_changed.load(Relaxed),
                desktop.gateway_fallback.load(Relaxed)
            );
            let _ = writeln!(
                io::stderr(),
                "Discord login selection checked {} preferred {} changed {} fallback {}",
                desktop.login_checked.load(Relaxed),
                desktop.login_preferred.load(Relaxed),
                desktop.login_changed.load(Relaxed),
                desktop.login_fallback.load(Relaxed)
            );
        }
        Some(crate::media_engine::OriginEvidence {
            trial: origin_trial,
            connections: [login, gateway],
            handoffs: [login_handoffs, handoffs],
            delivered: [login_bytes, gateway_bytes],
        })
    } else {
        None
    };
    let [exact, other_ech, other_name, unknown] =
        desktop.hellos.each_ref().map(|n| n.load(Relaxed));
    let _ = writeln!(
        io::stderr(),
        "Desktop TLS exact {exact} different outer ECH {other_ech} other name {other_name} unknown {unknown}"
    );
    for (category, label, count) in [
        (tls::DesktopHello::Unknown, "unknown", unknown),
        (tls::DesktopHello::OtherName, "other-name", other_name),
        (tls::DesktopHello::OtherEch, "outer-ECH", other_ech),
    ] {
        if count > 0 {
            let summary = desktop.forwarded[category as usize].report(count);
            let _ = writeln!(io::stderr(), "Desktop passthrough {label} {summary}");
        }
    }
    // No browser data or hidden host guesses. The counters belong only
    // to exact named endpoints verified by this trial before activation.
    let (delivery, enough) = crate::media_engine::delivery_report(
        sites,
        desktop
            .peers
            .iter()
            .map(|(endpoint, bytes)| (*endpoint, bytes.load(Relaxed))),
    )?;
    let errors = gateway.count.failed.load(Relaxed);
    Ok(crate::media_engine::DesktopVerdict::from_counts(
        (delivery, enough),
        (tcp, local, discord, geo),
        origins,
        errors,
    ))
}

pub(super) async fn trial(
    tun: &mut Tun,
    base: &Baseline,
    mut gateway: Gateway,
    peer: SocketAddrV4,
    parallel: bool,
    gallery: bool,
) -> io::Result<Report> {
    let count = match (gallery, parallel) {
        (false, _) => 2,
        #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
        (true, true) => gallery::COUNT + 1,
        _ => return Err(io::Error::other("Invalid trial scope")),
    };
    let sockets: Vec<_> = (0..count).map(|_| reserve()).collect::<io::Result<_>>()?;
    // Keep each exclusive port reserved even if its connect fails, times out
    // or the first download finishes long before the second.
    let _ports: Vec<_> = sockets
        .iter()
        .map(|(socket, _)| socket2::SockRef::from(socket).try_clone())
        .collect::<io::Result<_>>()?;
    if gateway.geph || base.prefixes.as_slice() != [crate::routes::Net(*peer.ip(), 32)] {
        return Err(io::Error::other("Invalid trial scope"));
    }
    gateway.media_scope = Some(MediaScope::new(
        peer,
        sockets.iter().map(|(_, addr)| *addr).collect(),
    )?);
    let gateway = Arc::new(gateway);
    let index = tun.index();
    base.check_sticker_idle()?;
    if CANCEL.load(Relaxed) {
        return Err(io::ErrorKind::Interrupted.into());
    }
    let now = Instant::now();
    #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
    let stop = Some(match gateway.verified.as_ref() {
        Some(verified) => verified.deadline(now)?,
        None => now + Duration::from_secs(26),
    });
    #[cfg(not(all(feature = "media-engine", target_arch = "x86_64")))]
    let stop = Some(now + Duration::from_secs(26));
    tun.add_route(*peer.ip(), 32)?;
    base.unchanged(Some(index))?;
    // Emit only after the controlled route has been installed and verified.
    // Ctrl+C tests use this marker to distinguish setup from active teardown.
    let _ = writeln!(io::stderr(), "Wintun public media route active");
    let requests = async {
        #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
        if gallery {
            let mut sockets = sockets;
            let repeat = sockets.pop().ok_or(io::ErrorKind::InvalidInput)?;
            let mut samples = gallery_wave(sockets, peer).await;
            base.unchanged(Some(index))?;
            if done(stop) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            // Repeat the sticker used for strategy selection only after
            // the entire gallery has used the intended local relay.
            let n = gallery::COUNT as u64;
            if counts(&gateway) == (n, n, n, 0) {
                samples.push(measure(repeat, peer, Fixture::Sticker("Sticker repeat"), None).await);
            }
            return Ok(samples);
        }
        let [sticker, second]: [_; 2] = sockets
            .try_into()
            .map_err(|_| io::ErrorKind::InvalidInput)?;
        let first = Fixture::Sticker("Sticker");
        if parallel {
            // Require both reserved Wintun connections to be established
            // before starting either public download.
            let ready = Barrier::new(2);
            let (a, b) = tokio::join!(
                measure(sticker, peer, first, Some(&ready)),
                measure(second, peer, Fixture::Sticker("Sticker 2"), Some(&ready))
            );
            return Ok(vec![a, b]);
        }
        let first = measure(sticker, peer, first, None).await;
        base.unchanged(Some(index))?;
        if done(stop) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let second = measure(second, peer, Fixture::Avatar, None).await;
        io::Result::Ok(vec![first, second])
    };
    let mut driver = std::pin::pin!(pump(tun, base, gateway.clone(), stop));
    let samples = tokio::select! {
        biased;
        result = &mut driver => {
            result?;
            return Err(io::Error::other("Wintun trial interrupted or expired"));
        }
        results = requests => {
            let interrupted = done(stop);
            CANCEL.store(true, Relaxed);
            driver.await?;
            if interrupted {
                return Err(io::ErrorKind::Interrupted.into());
            }
            results?
        }
    };
    base.unchanged(Some(index))?;
    let ends = gateway.session.relay_ends();
    let (connected, local, discord, geo) = counts(&gateway);
    Ok(Report {
        samples,
        expected: count as u64,
        #[cfg(all(feature = "media-engine", target_arch = "x86_64"))]
        ordinary_relay: gateway
            .verified
            .as_ref()
            .map(|v| v.decision((Site::Cdn, peer), &gateway.uplink))
            .transpose()?
            .is_none_or(|choice| choice == crate::media_engine::Decision::Relay),
        #[cfg(not(all(feature = "media-engine", target_arch = "x86_64")))]
        ordinary_relay: true,
        connected,
        discord,
        local,
        geo,
        relay_errors: gateway.count.failed.load(Relaxed),
        record_timeouts: ends.record_timeout,
        socket_record_timeouts: ends.socket_record_timeout,
        partial_eof: ends.partial_eof,
    })
}
