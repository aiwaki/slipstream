//! Run the actual Windows TCP client, packet loop and uplink. Only the two
//! fixed public fixtures are requested. Defer console output until cleanup.
use super::*;
use crate::{media_check, stack::MediaScope};
use tokio::net::TcpSocket;

pub(super) struct Report {
    sticker: Sample,
    avatar: Sample,
    connected: u64,
    discord: u64,
    local: u64,
    geo: u64,
    record_timeouts: u64,
    socket_record_timeouts: u64,
    partial_eof: u64,
}

impl Report {
    pub(super) fn print(self) -> io::Result<()> {
        let mut out = io::stdout().lock();
        writeln!(out, "Wintun /32 | TCP {} local {} Discord {} Geph {} | TLS record deadline {} socket timeout {} partial EOF {}",
            self.connected, self.local, self.discord, self.geo, self.record_timeouts, self.socket_record_timeouts, self.partial_eof)?;
        for (name, size, sample) in [
            ("Sticker", media_check::SIZE, &self.sticker),
            ("Avatar", media_check::AVATAR_SIZE, &self.avatar),
        ] {
            write!(out, "{name} {} ms | ", sample.elapsed.as_millis())?;
            match &sample.response {
                Ok(()) => writeln!(out, "{size} bytes, SHA-256 verified")?,
                Err(error) => writeln!(out, "{error}")?,
            }
        }
        if (self.connected, self.local, self.discord, self.geo) != (2, 2, 2, 0) {
            return Err(io::Error::other(
                "Two local Wintun Discord flows not confirmed",
            ));
        }
        self.sticker.response?;
        self.avatar.response
    }
}

fn reserve() -> io::Result<(TcpSocket, SocketAddrV4)> {
    let socket = TcpSocket::new_v4()?;
    Uplink::exclusive(&socket)?;
    socket.bind(SocketAddrV4::new(ADDRESS, 0).into())?;
    match socket.local_addr()? {
        SocketAddr::V4(addr) if *addr.ip() == ADDRESS && addr.port() != 0 => Ok((socket, addr)),
        _ => Err(io::Error::other("Unexpected trial socket binding")),
    }
}

async fn measure(
    (socket, source): (TcpSocket, SocketAddrV4),
    peer: SocketAddrV4,
    sticker: bool,
) -> Sample {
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
        if sticker {
            media_check::fetch(stream, &mut progress).await
        } else {
            media_check::fetch_avatar(stream, &mut progress).await
        }
    };
    let response = timeout(Duration::from_secs(12), request)
        .await
        .unwrap_or_else(|_| Err(progress.deadline_error()));
    Sample {
        elapsed: start.elapsed(),
        response,
    }
}

pub(super) async fn trial(
    tun: &mut Tun,
    base: &Baseline,
    mut gateway: Gateway,
    peer: SocketAddrV4,
) -> io::Result<Report> {
    let sticker = reserve()?;
    let avatar = reserve()?;
    // Keep each exclusive port reserved even if its connect fails, times out
    // or the first download finishes long before the second.
    let _ports = [
        socket2::SockRef::from(&sticker.0).try_clone()?,
        socket2::SockRef::from(&avatar.0).try_clone()?,
    ];
    if sticker.1 == avatar.1
        || gateway.geph
        || base.prefixes.as_slice() != [crate::routes::Net(*peer.ip(), 32)]
    {
        return Err(io::Error::other("Invalid trial scope"));
    }
    gateway.media_scope = Some(MediaScope {
        peer,
        sources: [sticker.1, avatar.1],
    });
    let gateway = Arc::new(gateway);
    let index = tun.index();
    base.check_sticker_idle()?;
    if CANCEL.load(Relaxed) {
        return Err(io::ErrorKind::Interrupted.into());
    }
    let stop = Some(Instant::now() + Duration::from_secs(26));
    tun.add_route(*peer.ip(), 32)?;
    base.unchanged(Some(index))?;
    let requests = async {
        let first = measure(sticker, peer, true).await;
        base.unchanged(Some(index))?;
        if done(stop) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let second = measure(avatar, peer, false).await;
        io::Result::Ok((first, second))
    };
    let mut driver = std::pin::pin!(pump(tun, base, gateway.clone(), stop));
    let (sticker, avatar) = tokio::select! {
        biased;
        result = &mut driver => {
            result?;
            return Err(io::Error::other("Wintun trial interrupted or expired"));
        }
        pair = requests => {
            let interrupted = done(stop);
            CANCEL.store(true, Relaxed);
            driver.await?;
            if interrupted {
                return Err(io::ErrorKind::Interrupted.into());
            }
            pair?
        }
    };
    base.unchanged(Some(index))?;
    let ends = gateway.session.relay_ends();
    Ok(Report {
        sticker,
        avatar,
        connected: gateway.count.connected.load(Relaxed),
        discord: gateway.count.discord.load(Relaxed),
        local: gateway.count.local.load(Relaxed),
        geo: gateway.count.geo.load(Relaxed),
        record_timeouts: ends.record_timeout,
        socket_record_timeouts: ends.socket_record_timeout,
        partial_eof: ends.partial_eof,
    })
}
