//! A private Discord launch shares the existing Wintun pump with voice.
//! Only the paired launcher's two media CONNECTs may use this link.
use super::{tls, Gateway, Site};
use crate::media_engine::{
    foreground::{Launcher, Monitor},
    Decision, Endpoint, SessionLink, Trial,
};
use slipstream_core::routing_policy::RoutePolicyResult;
use std::{
    io,
    net::SocketAddrV4,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc,
    },
    time::Duration,
};
use tokio::{io::copy_bidirectional, sync::watch, time::timeout};

pub(super) struct PairedMedia {
    link: SessionLink,
    launcher: watch::Sender<Option<Launcher>>,
    // Only the paired downstream stream writes these. Probe traffic
    // cannot set them. A response here is not a decoded sticker.
    responses: [Arc<AtomicU64>; 6],
}

impl PairedMedia {
    pub(super) fn new(link: SessionLink) -> Self {
        Self {
            link,
            launcher: watch::channel(None).0,
            responses: Default::default(),
        }
    }

    fn counter(&self, site: Site, route: Decision) -> Arc<AtomicU64> {
        let index = match route {
            Decision::Relay => 0,
            Decision::Engine(Trial::Flight) => 1,
            Decision::Engine(Trial::Original) => 2,
        };
        self.responses[index + 3 * usize::from(site == Site::Mirror)].clone()
    }

    pub(super) fn progress(&self) -> [(&'static str, bool); 6] {
        let labels = [
            "CdnRelay",
            "CdnFlight",
            "CdnOriginal",
            "MirrorRelay",
            "MirrorFlight",
            "MirrorOriginal",
        ];
        std::array::from_fn(|i| (labels[i], self.responses[i].load(Relaxed) > 0))
    }

    pub(super) fn observe(&self, pair: &Monitor) -> io::Result<()> {
        self.link.check()?;
        if self.launcher.borrow().is_none() {
            if let Some(launcher) = pair.launcher() {
                self.launcher.send_replace(Some(launcher));
            }
        }
        Ok(())
    }

    pub(super) async fn relay(
        &self,
        gateway: &Gateway,
        client: tls::Replay,
        endpoint: Endpoint,
        policy: &RoutePolicyResult,
        source: SocketAddrV4,
        owner: &Arc<crate::lease::Monitor>,
    ) -> io::Result<()> {
        // The signed client can request an icon before the first process
        // snapshot completes. Never hold a watch borrow over an await.
        let mut pair = self.launcher.subscribe();
        let launcher = timeout(Duration::from_secs(4), pair.wait_for(Option::is_some))
            .await
            .map_err(|_| io::ErrorKind::TimedOut)?
            .map_err(|_| io::ErrorKind::Interrupted)?
            .clone()
            .ok_or(io::ErrorKind::PermissionDenied)?;
        if !launcher.owns_tcp(Some(source), endpoint.1).await {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let owner = owner.clone();
        gateway
            .relay_media(&self.link, client, endpoint, policy, move || {
                launcher.active() && owner.media_handoff(source, endpoint.1, endpoint.0.host())
            })
            .await
    }
}

impl Gateway {
    // Both the fixed-host trial and the tray consume the same verified
    // decision exactly once. Never replay a hello after an engine error.
    pub(super) async fn relay_media(
        &self,
        link: &SessionLink,
        mut client: tls::Replay,
        endpoint: Endpoint,
        policy: &RoutePolicyResult,
        current: impl Fn() -> bool + Send + Sync + 'static,
    ) -> io::Result<()> {
        let (mut remote, decision) = link
            .open(&self.uplink, endpoint, policy, &mut client, current)
            .await?;
        if let Some(media) = &self.media {
            client.count_delivery(media.counter(endpoint.0, decision));
        }
        self.count.connected.fetch_add(1, Relaxed);
        self.count.local.fetch_add(1, Relaxed);
        self.count.discord.fetch_add(1, Relaxed);
        match decision {
            Decision::Relay => {
                self.session
                    .relay_trial(
                        client,
                        remote,
                        policy,
                        &self.count.failed,
                        crate::relay::TrialPath::Ordinary,
                    )
                    .await
            }
            Decision::Engine(_) => {
                copy_bidirectional(&mut client, &mut remote).await?;
            }
        }
        Ok(())
    }
}
