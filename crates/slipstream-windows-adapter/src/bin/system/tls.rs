//! Peek at one cleartext ClientHello (RFC 8446 §4.1.2, RFC 6066 §3).
//! Only the outer SNI is visible. This is a routing hint, never a verified
//! identity. Multi-record hints require explicit local media or paired
//! Gateway policy.
use std::collections::HashSet;
use std::io;
use std::pin::Pin;
#[cfg(all(feature = "media-engine", any(test, target_arch = "x86_64")))]
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, DuplexStream, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::timeout;

const HEADER: usize = 5;
const MAX_PLAIN: usize = 1 << 14;
const MAX_HELLO_RECORDS: usize = 8;
const HELLO_BUDGET: Duration = Duration::from_secs(2);

// A speculative connection may sit idle before the first ClientHello. Keep
// the original server-first path available after two seconds, but don't
// spend the ClientHello assembly budget until a client byte arrives.
pub(super) async fn inspect(
    mut client: DuplexStream,
    dial_original: impl std::future::Future<Output = io::Result<TcpStream>>,
    allow_fragmented: impl FnOnce(&str) -> bool,
) -> io::Result<(Option<String>, Replay, Option<TcpStream>)> {
    let mut prefix = Vec::new();
    let mut original = None;
    // Reading the first byte must stay live while a speculative dial is
    // pending. If it wins, no bytes have been written on the abandoned dial.
    let greeting = async {
        tokio::time::sleep(HELLO_BUDGET).await;
        let socket = timeout(Duration::from_secs(8), dial_original).await??;
        let socket = original.insert(socket);
        socket.peek(&mut [0]).await
    };
    let has_byte = {
        let first = timeout(Duration::from_secs(30), fill(&mut client, &mut prefix, 1));
        tokio::pin!(first);
        tokio::select! {
            biased;
            result = greeting => match result {
                Ok(1..) => false,
                // EOF is not a greeting. No client bytes have been sent.
                // Keep the original first-byte deadline and let a real
                // request use the ordinary policy and dial path exactly once.
                failed => {
                    original = None;
                    if !first.await?? {
                        // The client abandoned the idle connection too.
                        return Err(failed.err().unwrap_or_else(|| io::ErrorKind::UnexpectedEof.into()));
                    }
                    true
                }
            },
            read = &mut first => read??,
        }
    };
    if !has_byte {
        // A client FIN is a half-close. Let the server send a final reply.
        return Ok((None, Replay::new(client, prefix), original));
    }
    let (host, stream) = inspect_for(client, prefix, HELLO_BUDGET, allow_fragmented).await?;
    // The first client byte cancels the greeting peek. The idle peer
    // can still close while we assemble a fragmented ClientHello. Sample
    // the nonblocking socket once at handoff, before sending any bytes.
    // Preserve queued data, including a reply followed by FIN.
    // A ClientHello still needs a server reply if its SNI is missing
    // or the record limit was reached. Leave opaque protocols alone.
    if matches!(stream.prefix.as_slice(), [22, 3, 1..=3, _, _, 1, ..]) {
        original = original.filter(|socket| {
            match socket2::SockRef::from(socket).peek(&mut [std::mem::MaybeUninit::uninit()]) {
                Ok(n) => n != 0,
                Err(e) => matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ),
            }
        });
    }
    Ok((host, stream, original))
}

async fn inspect_for(
    mut client: DuplexStream,
    mut prefix: Vec<u8>,
    budget: Duration,
    allow_fragmented: impl FnOnce(&str) -> bool,
) -> io::Result<(Option<String>, Replay)> {
    let deadline = tokio::time::Instant::now() + budget;
    let hint = tokio::time::timeout_at(deadline, probe(&mut client, &mut prefix, allow_fragmented))
        .await
        .unwrap_or(Ok(None))?;
    let stream = Replay::new(client, prefix);
    // A ready read can win the timer poll after the deadline.
    if tokio::time::Instant::now() >= deadline {
        return Ok((None, stream));
    }
    match hint {
        Some(Hint::Name(name)) => Ok((Some(name), stream)),
        #[cfg(all(feature = "media-engine", any(test, target_arch = "x86_64")))]
        Some(Hint::FragmentedGateway(name, kind)) => {
            let mut stream = stream;
            stream.fragmented_gateway = Some(kind);
            Ok((Some(name), stream))
        }
        _ => Ok((None, stream)),
    }
}

enum Hint {
    Name(String),
    #[cfg(all(feature = "media-engine", any(test, target_arch = "x86_64")))]
    FragmentedGateway(String, GatewayHello),
}

// Release the prefix once delivered, including on long-lived connections.
// Writes and shutdown never wait for the client to drain the read side.
pub(super) struct Replay {
    client: DuplexStream,
    prefix: Vec<u8>,
    offset: usize,
    #[cfg(all(feature = "media-engine", any(test, target_arch = "x86_64")))]
    fragmented_gateway: Option<GatewayHello>,
    #[cfg(all(feature = "media-engine", any(test, target_arch = "x86_64")))]
    delivered: Option<Arc<AtomicU64>>,
    #[cfg(all(feature = "media-engine", any(test, target_arch = "x86_64")))]
    has_reply: bool,
}

#[cfg(all(feature = "media-engine", any(test, target_arch = "x86_64")))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum DesktopHello {
    Exact,
    OtherEch,
    OtherName,
    Unknown,
}

#[cfg(all(feature = "media-engine", any(test, target_arch = "x86_64")))]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum GatewayHello {
    Clear,
    Outer,
}

// Aggregate outcomes only. Do not retain client addresses, hostnames or
// payloads. An interrupted or failed copy is never an empty connection.
#[cfg(all(feature = "media-engine", any(test, target_arch = "x86_64")))]
#[derive(Default)]
pub(super) struct Forwarded {
    empty: AtomicU64,
    request_only: AtomicU64,
    reply_only: AtomicU64,
    both: AtomicU64,
    errors: AtomicU64,
    dial_failed: AtomicU64,
    no_reply: AtomicU64,
    reset: AtomicU64,
    aborted: AtomicU64,
    timeout: AtomicU64,
}

#[cfg(all(feature = "media-engine", any(test, target_arch = "x86_64")))]
impl Forwarded {
    fn record(&self, result: &io::Result<(u64, u64)>, opened: bool, has_reply: bool) {
        let count = match result {
            Ok((0, 0)) => &self.empty,
            Ok((_, 0)) => &self.request_only,
            Ok((0, _)) => &self.reply_only,
            Ok(_) => &self.both,
            Err(error) => {
                if !opened {
                    self.dial_failed.fetch_add(1, Ordering::Relaxed);
                } else if !has_reply {
                    self.no_reply.fetch_add(1, Ordering::Relaxed);
                }
                let kind = match error.kind() {
                    io::ErrorKind::ConnectionReset => Some(&self.reset),
                    io::ErrorKind::ConnectionAborted => Some(&self.aborted),
                    io::ErrorKind::TimedOut => Some(&self.timeout),
                    _ => None,
                };
                if let Some(kind) = kind {
                    kind.fetch_add(1, Ordering::Relaxed);
                }
                &self.errors
            }
        };
        count.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn report(&self, started: u64) -> String {
        let [empty, request, reply, both, errors] = [
            &self.empty,
            &self.request_only,
            &self.reply_only,
            &self.both,
            &self.errors,
        ]
        .map(|n| n.load(Ordering::Relaxed));
        let unfinished = started.saturating_sub(empty + request + reply + both + errors);
        let summary = format!("empty {empty} request-only {request} reply-only {reply} both {both} errors {errors} unfinished {unfinished}");
        if errors == 0 {
            return summary;
        }
        let [dial, no_reply, reset, aborted, timeout] = [
            &self.dial_failed,
            &self.no_reply,
            &self.reset,
            &self.aborted,
            &self.timeout,
        ]
        .map(|n| n.load(Ordering::Relaxed));
        let replied = errors.saturating_sub(dial + no_reply);
        let other = errors.saturating_sub(reset + aborted + timeout);
        format!("{summary} | dial {dial} no-reply {no_reply} after-reply {replied} | reset {reset} aborted {aborted} timeout {timeout} other {other}")
    }
}

impl Replay {
    // Count only successfully queued encrypted response bytes. No client
    // identifiers, timestamps or request data leave the stream.
    #[cfg(all(feature = "media-engine", any(test, target_arch = "x86_64")))]
    pub(super) fn count_delivery(&mut self, counter: Arc<AtomicU64>) {
        self.delivered = Some(counter);
    }

    // A name shared with a protected service is insufficient. A desktop
    // request must have one complete, unambiguous hello on the verified
    // endpoint. RFC 9849 section 6.2 permits GREASE with a clear public
    // name. Never infer an inner name, redirect or learn from this hint.
    #[cfg(all(feature = "media-engine", any(test, target_arch = "x86_64")))]
    fn desktop_identity(&self) -> Option<(String, bool)> {
        if self.offset != 0 {
            return None;
        }
        desktop_record_identity(&self.prefix)
    }

    // The launcher also has to confirm this exact CONNECT name and TCP
    // tuple. As in desktop_admit, never infer a name from a shared IP.
    #[cfg(all(feature = "media-engine", any(test, target_arch = "x86_64")))]
    pub(super) fn tray_media_site(&self, expected: &str) -> Option<crate::media_check::Site> {
        use crate::media_check::Site;
        let (name, _) = self.desktop_identity()?;
        [Site::Cdn, Site::Mirror]
            .into_iter()
            .find(|site| site.host() == expected && name == expected)
    }

    // A transparent TCP client has no CONNECT authority. Do not share
    // history across sites hidden behind the same outer ECH name.
    #[cfg(all(feature = "media-engine", any(test, target_arch = "x86_64")))]
    pub(super) fn visible_host(&self, expected: &str) -> bool {
        self.desktop_identity()
            .is_some_and(|(name, ech)| !ech && name == expected)
    }

    // A shared address or an outer ECH name cannot change an application peer.
    #[cfg(all(feature = "media-engine", any(test, target_arch = "x86_64")))]
    pub(super) fn visible_origin(&self, expected: &str) -> bool {
        matches!(expected, "discord.com" | "gateway.discord.gg") && self.visible_host(expected)
    }

    // Only identifies the public name in a complete, unread ClientHello.
    // Never use it to infer the inner name or redirect an outer connection.
    #[cfg(all(feature = "media-engine", any(test, target_arch = "x86_64")))]
    pub(super) fn gateway_hello(&self) -> Option<GatewayHello> {
        if let Some(kind) = self.fragmented_gateway {
            return Some(kind);
        }
        let (name, outer) = self.desktop_identity()?;
        (name == "gateway.discord.gg").then_some(if outer {
            GatewayHello::Outer
        } else {
            GatewayHello::Clear
        })
    }

    #[cfg(all(feature = "media-engine", any(test, target_arch = "x86_64")))]
    pub(super) fn supports_gateway(&self) -> bool {
        self.offset == 0 && crate::media_engine::validate_gateway_hello(&self.prefix).is_ok()
    }

    #[cfg(all(feature = "media-engine", any(test, target_arch = "x86_64")))]
    pub(super) fn supports_login(&self) -> bool {
        self.offset == 0 && crate::media_engine::validate_login_hello(&self.prefix).is_ok()
    }

    // Never attach a media counter to either application origin.
    #[cfg(all(feature = "media-engine", any(test, target_arch = "x86_64")))]
    pub(super) fn discord_origin(
        &self,
        origins: &crate::media_engine::DiscordOrigins,
        original: std::net::SocketAddrV4,
        approved_host: &str,
    ) -> bool {
        origins.contains(approved_host, original)
            && self.desktop_identity().is_some_and(|(name, ech)| {
                name == approved_host
                    && (!ech || name != crate::media_engine::DiscordOrigins::UPDATER)
            })
    }

    // One /32 may serve both trial sites and other applications. An
    // approved name alone cannot borrow a different site's DNS result.
    #[cfg(all(feature = "media-engine", any(test, target_arch = "x86_64")))]
    pub(super) fn desktop_admit(
        &mut self,
        original: std::net::SocketAddrV4,
        peers: &[(crate::media_engine::Endpoint, Arc<AtomicU64>)],
        approved_host: Option<&str>,
    ) -> (DesktopHello, Option<crate::media_check::Site>) {
        let Some((name, ech)) = self.desktop_identity() else {
            return (DesktopHello::Unknown, None);
        };
        if let Some(((site, _), counter)) = peers
            .iter()
            .find(|((site, peer), _)| *peer == original && site.host() == name)
        {
            if approved_host == Some(site.host()) {
                self.count_delivery(counter.clone());
                return (DesktopHello::Exact, Some(*site));
            }
            return (DesktopHello::Unknown, None);
        }
        let other = if ech {
            DesktopHello::OtherEch
        } else {
            DesktopHello::OtherName
        };
        (other, None)
    }

    // Forward every buffered byte exactly once. Keep a server-first socket
    // when inspection already opened one, and propagate both half-closes.
    #[cfg(all(feature = "media-engine", any(test, target_arch = "x86_64")))]
    pub(super) async fn forward_original(
        &mut self,
        preconnected: Option<TcpStream>,
        dial: impl std::future::Future<Output = io::Result<TcpStream>>,
        connected: impl FnOnce(),
        stats: &Forwarded,
    ) -> io::Result<()> {
        let mut opened = false;
        let result = async {
            let mut remote = match preconnected {
                Some(socket) => socket,
                None => timeout(Duration::from_secs(8), dial).await??,
            };
            opened = true;
            connected();
            tokio::io::copy_bidirectional(self, &mut remote).await
        }
        .await;
        stats.record(&result, opened, self.has_reply);
        result.map(|_| ())
    }

    fn new(client: DuplexStream, prefix: Vec<u8>) -> Self {
        Self {
            client,
            prefix,
            offset: 0,
            #[cfg(all(feature = "media-engine", any(test, target_arch = "x86_64")))]
            fragmented_gateway: None,
            #[cfg(all(feature = "media-engine", any(test, target_arch = "x86_64")))]
            delivered: None,
            #[cfg(all(feature = "media-engine", any(test, target_arch = "x86_64")))]
            has_reply: false,
        }
    }
}

impl AsyncRead for Replay {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        if stream.prefix.is_empty() {
            return Pin::new(&mut stream.client).poll_read(cx, buf);
        }
        let remaining = &stream.prefix[stream.offset..];
        let count = buf.remaining().min(remaining.len());
        buf.put_slice(&remaining[..count]);
        #[cfg(all(feature = "media-engine", any(test, target_arch = "x86_64")))]
        if count != 0 {
            stream.fragmented_gateway = None;
        }
        stream.offset += count;
        if stream.offset == stream.prefix.len() {
            stream.prefix = Vec::new();
            stream.offset = 0;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Replay {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.client).poll_write(cx, buf);
        #[cfg(all(feature = "media-engine", any(test, target_arch = "x86_64")))]
        if let Poll::Ready(Ok(n)) = &result {
            self.has_reply |= *n != 0;
            if let Some(delivered) = &self.delivered {
                delivered.fetch_add(*n as u64, Ordering::Relaxed);
            }
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.client).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.client).poll_shutdown(cx)
    }
}

// Preserve the exact number of bytes consumed even when the absolute
// deadline expires in the middle of a read. No read_exact hidden progress.
async fn fill(client: &mut DuplexStream, prefix: &mut Vec<u8>, end: usize) -> io::Result<bool> {
    let mut buf = [0; 1024];
    while prefix.len() < end {
        let want = (end - prefix.len()).min(buf.len());
        let n = client.read(&mut buf[..want]).await?;
        if n == 0 {
            return Ok(false);
        }
        prefix.extend_from_slice(&buf[..n]);
    }
    Ok(true)
}

// Retain the wire bytes separately from the temporary handshake. A timeout
// anywhere, including inside a continuation header, must lose no TCP data.
async fn probe(
    client: &mut DuplexStream,
    prefix: &mut Vec<u8>,
    allow_fragmented: impl FnOnce(&str) -> bool,
) -> io::Result<Option<Hint>> {
    let mut message = Vec::new();
    let mut offset = 0;
    for _ in 0..MAX_HELLO_RECORDS {
        let start = offset + HEADER;
        if !fill(client, prefix, offset + 1).await?
            || prefix[offset] != 22
            || !fill(client, prefix, start).await?
            || !matches!(&prefix[offset..start], [22, 3, 1..=3, _, _])
        {
            return Ok(None);
        }
        let size = usize::from(u16::from_be_bytes([prefix[start - 2], prefix[start - 1]]));
        let end = start + size;
        if size == 0 || size > MAX_PLAIN - message.len() || !fill(client, prefix, end).await? {
            return Ok(None);
        }
        let payload = &prefix[start..end];
        if offset == 0 && payload[0] != 1 {
            return Ok(None);
        }
        // The common single-record case needs no additional copy.
        let body = if offset == 0 {
            payload
        } else {
            message.extend_from_slice(payload);
            &message[..]
        };
        if let [_, high, hi, lo, ..] = body {
            let expected = 4 + usize::from(u16::from_be_bytes([*hi, *lo]));
            if *high != 0 || expected > MAX_PLAIN || body.len() > expected {
                return Ok(None);
            }
            if body.len() == expected {
                let name = hello(body).filter(|h| offset == 0 || allow_fragmented(h));
                #[cfg(all(feature = "media-engine", any(test, target_arch = "x86_64")))]
                if offset != 0 && name.as_deref() == Some("gateway.discord.gg") {
                    // Reuse the assembled handshake with the desktop ECH
                    // rules. Never elevate the general routing hint alone.
                    return Ok(parse_hello(body, true).map(|(name, outer)| {
                        let kind = if outer {
                            GatewayHello::Outer
                        } else {
                            GatewayHello::Clear
                        };
                        Hint::FragmentedGateway(name, kind)
                    }));
                }
                return Ok(name.map(Hint::Name));
            }
        }
        if offset == 0 {
            message.extend_from_slice(payload);
        }
        offset = end;
    }
    Ok(None)
}

fn take<'a>(input: &mut &'a [u8], size: usize) -> Option<&'a [u8]> {
    let (part, rest) = input.split_at_checked(size)?;
    *input = rest;
    Some(part)
}

fn word(input: &mut &[u8]) -> Option<u16> {
    let bytes = take(input, 2)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn vector<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let size = usize::from(word(input)?);
    take(input, size)
}

fn short_vector<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let size = usize::from(take(input, 1)?[0]);
    take(input, size)
}

pub(super) fn hello(body: &[u8]) -> Option<String> {
    parse_hello(body, false).map(|(name, _)| name)
}

#[cfg(all(feature = "media-engine", any(test, target_arch = "x86_64")))]
fn desktop_record_identity(record: &[u8]) -> Option<(String, bool)> {
    if let [22, 3, 1..=3, hi, lo, body @ ..] = record {
        if usize::from(u16::from_be_bytes([*hi, *lo])) == body.len() {
            return parse_hello(body, true);
        }
    }
    None
}

// Byte identity only. The caller must independently bind the original socket
// and the corresponding DNS answer; an outer name says nothing about the hidden name.
#[cfg(all(feature = "media-engine", any(test, target_arch = "x86_64")))]
pub(super) fn outer_gateway_hello(record: &[u8]) -> bool {
    desktop_record_identity(record).is_some_and(|(name, ech)| ech && name == "gateway.discord.gg")
}

#[cfg(all(feature = "media-engine", any(test, target_arch = "x86_64")))]
pub(super) fn outer_login_hello(record: &[u8]) -> bool {
    desktop_record_identity(record).is_some_and(|(name, ech)| ech && name == "discord.com")
}

fn parse_hello(mut body: &[u8], desktop: bool) -> Option<(String, bool)> {
    // At most 16 KiB, so the high byte of the 24-bit length must be zero.
    if take(&mut body, 2)? != [1, 0]
        || usize::from(word(&mut body)?) != body.len()
        || !matches!(word(&mut body)?, 0x0301..=0x0303)
    {
        return None;
    }
    take(&mut body, 32)?; // random
    if short_vector(&mut body)?.len() > 32 {
        return None;
    }
    let suites = vector(&mut body)?;
    if suites.is_empty() || suites.len() % 2 != 0 || !short_vector(&mut body)?.contains(&0) {
        return None;
    }
    let mut extensions = vector(&mut body)?;
    if !body.is_empty() {
        return None;
    }
    let mut seen = HashSet::new();
    let mut host = None;
    while !extensions.is_empty() {
        let kind = word(&mut extensions)?;
        if !seen.insert(kind) {
            return None;
        }
        let mut data = vector(&mut extensions)?;
        if desktop && kind == 0xfe0d {
            // Validate outer framing only. The opaque extension stays intact.
            if take(&mut data, 1)? != [0] {
                return None;
            }
            take(&mut data, 5)?; // cipher suite and config ID
            vector(&mut data)?;
            if vector(&mut data)?.is_empty() || !data.is_empty() {
                return None;
            }
        }
        if kind == 0 {
            let mut list = vector(&mut data)?;
            if !data.is_empty() || take(&mut list, 1)? != [0] {
                return None;
            }
            host = Some(hostname(vector(&mut list)?)?);
            if !list.is_empty() {
                return None;
            }
        }
    }
    host.map(|name| (name, seen.contains(&0xfe0d)))
}

fn hostname(raw: &[u8]) -> Option<String> {
    if raw.len() > 253 || !raw.contains(&b'.') {
        return None;
    }
    for label in raw.split(|&b| b == b'.') {
        if !(1..=63).contains(&label.len())
            || label.starts_with(b"-")
            || label.ends_with(b"-")
            || !label
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return None;
        }
    }
    let host = std::str::from_utf8(raw).ok()?.to_ascii_lowercase();
    let suffix = host.rsplit('.').next()?;
    if suffix.bytes().all(|b| b.is_ascii_digit())
        || suffix
            .strip_prefix("0x")
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    Some(host)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{duplex, AsyncWriteExt};

    #[cfg(feature = "media-engine")]
    include!("tls/desktop_tests.rs");

    fn media(name: &str) -> bool {
        matches!(name, "cdn.discordapp.com" | "media.discordapp.net")
    }

    async fn inspect_now(client: DuplexStream) -> io::Result<(Option<String>, Replay)> {
        let (host, stream, socket) =
            inspect(client, async { panic!("unexpected early dial") }, media).await?;
        assert!(socket.is_none());
        Ok((host, stream))
    }

    async fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (left, right) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        (left.unwrap(), right.unwrap().0)
    }

    async fn delayed_media_hello(preconnect: io::Result<TcpStream>) -> Option<TcpStream> {
        let (mut client, stream) = duplex(512);
        let wire = record(&sni(b"cdn.discordapp.com"));
        // Release the client only after the preconnect idle deadline.
        let (tx, rx) = tokio::sync::oneshot::channel();
        let dial = async {
            tx.send(()).unwrap();
            preconnect
        };
        let send = async {
            rx.await.unwrap();
            client.write_all(&wire).await.unwrap();
            client.shutdown().await.unwrap();
        };
        let (result, ()) = tokio::join!(inspect(stream, dial, media), send);
        let (host, mut replay, original) = result.unwrap();
        assert_eq!(host.as_deref(), Some("cdn.discordapp.com"));
        let mut data = vec![];
        replay.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, wire);
        original
    }

    #[tokio::test]
    async fn delayed_media_hello_keeps_the_original_socket_and_all_client_bytes() {
        let (socket, _peer) = tcp_pair().await;
        let addr = socket.local_addr().unwrap();
        let original = delayed_media_hello(Ok(socket)).await.unwrap();
        assert_eq!(original.local_addr().unwrap(), addr);
    }

    #[tokio::test]
    async fn delayed_media_hello_discards_a_preconnect_that_already_sent_fin() {
        let (socket, mut peer) = tcp_pair().await;
        peer.shutdown().await.unwrap();
        // Make EOF observable before the speculative connection is handed off.
        assert_eq!(socket.peek(&mut [0]).await.unwrap(), 0);
        assert!(delayed_media_hello(Ok(socket)).await.is_none());
    }

    // The first client byte has won the race with the initial peek, but
    // there is not yet a whole ClientHello to hand to the gateway.
    async fn split_hello(
        wire: &[u8],
        expected: Option<&str>,
        greeting: &[u8],
    ) -> Option<TcpStream> {
        let (socket, mut peer) = tcp_pair().await;
        let probe = std::net::TcpStream::from(socket2::SockRef::from(&socket).try_clone().unwrap());
        let (mut client, stream) = duplex(1);
        let (tx, rx) = tokio::sync::oneshot::channel();
        let dial = async {
            tx.send(()).unwrap();
            Ok(socket)
        };
        let send = async {
            rx.await.unwrap();
            // With a one-byte buffer this cannot finish until inspect read byte one.
            client.write_all(&wire[..2]).await.unwrap();
            peer.write_all(greeting).await.unwrap();
            peer.shutdown().await.unwrap();
            // Confirm the peer event before completing the client hello.
            timeout(Duration::from_secs(1), async {
                loop {
                    match probe.peek(&mut [0]) {
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            tokio::task::yield_now().await
                        }
                        result => {
                            assert_eq!(result.unwrap(), usize::from(!greeting.is_empty()));
                            break;
                        }
                    }
                }
            })
            .await
            .unwrap();
            client.write_all(&wire[2..]).await.unwrap();
            client.shutdown().await.unwrap();
        };
        let read = async {
            let (host, mut replay, original) = inspect(stream, dial, media).await.unwrap();
            assert_eq!(host.as_deref(), expected);
            let mut data = vec![];
            replay.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, wire);
            original
        };
        tokio::join!(read, send).0
    }

    #[tokio::test]
    async fn split_media_hello_discards_a_preconnect_closed_during_assembly() {
        let wire = record(&sni(b"media.discordapp.net"));
        assert!(split_hello(&wire, Some("media.discordapp.net"), b"")
            .await
            .is_none());
    }

    #[tokio::test]
    async fn split_media_hello_does_not_consume_a_late_server_reply() {
        let wire = record(&sni(b"media.discordapp.net"));
        let mut original = split_hello(&wire, Some("media.discordapp.net"), b"reply")
            .await
            .unwrap();
        let mut bytes = vec![];
        original.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes, b"reply");
    }

    #[tokio::test]
    async fn unclassified_split_hello_discards_only_an_empty_closed_preconnect() {
        let hello = record(&sni(b"example.org"));
        let msg = &hello[HEADER..];
        let declined = fragments(&[&msg[..1], &msg[1..]]);
        let media = record(&sni(b"cdn.discordapp.com"));
        let msg = &media[HEADER..];
        let mut parts: Vec<_> = msg[..MAX_HELLO_RECORDS].chunks(1).collect();
        parts.push(&msg[MAX_HELLO_RECORDS..]);
        let over_limit = fragments(&parts);
        let (eof, over, reply) = tokio::join!(
            split_hello(&declined, None, b""),
            split_hello(&over_limit, None, b""),
            split_hello(&declined, None, b"reply"),
        );
        assert!(eof.is_none());
        assert!(over.is_none());
        let mut bytes = Vec::new();
        reply.unwrap().read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes, b"reply");
    }

    #[tokio::test]
    async fn delayed_media_hello_survives_a_failed_preconnect() {
        let refused = Err(io::Error::from(io::ErrorKind::ConnectionRefused));
        assert!(delayed_media_hello(refused).await.is_none());
    }

    #[tokio::test]
    async fn abandoned_failed_preconnect_does_not_request_a_second_socket() {
        let (mut client, stream) = duplex(64);
        let (tx, rx) = tokio::sync::oneshot::channel();
        let dial = async {
            tx.send(()).unwrap();
            Err(io::Error::from(io::ErrorKind::ConnectionRefused))
        };
        let close = async {
            rx.await.unwrap();
            client.shutdown().await.unwrap();
        };
        let (result, ()) = tokio::join!(inspect(stream, dial, media), close);
        assert_eq!(
            result.err().unwrap().kind(),
            io::ErrorKind::ConnectionRefused
        );
    }

    #[tokio::test]
    async fn pending_speculative_dial_cannot_delay_a_late_hello() {
        let (mut client, stream) = duplex(512);
        let (tx, rx) = tokio::sync::oneshot::channel();
        let dial = async {
            tx.send(()).unwrap();
            std::future::pending().await
        };
        let send = async {
            rx.await.unwrap();
            client
                .write_all(&record(&sni(b"media.discordapp.net")))
                .await
                .unwrap();
        };
        let result = timeout(Duration::from_secs(5), async {
            tokio::join!(inspect(stream, dial, media), send)
        })
        .await
        .unwrap()
        .0
        .unwrap();
        assert_eq!(result.0.as_deref(), Some("media.discordapp.net"));
        assert!(result.2.is_none());
    }

    #[tokio::test]
    async fn client_half_close_without_payload_keeps_the_reply_path() {
        let (mut client, stream) = duplex(64);
        client.shutdown().await.unwrap();
        let (host, mut replay) = inspect_now(stream).await.unwrap();
        assert!(host.is_none());
        assert_eq!(replay.read(&mut [0]).await.unwrap(), 0);
        replay.write_all(b"reply").await.unwrap();
        let mut reply = [0; 5];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"reply");
    }

    #[tokio::test]
    async fn server_first_still_forwards_the_greeting_without_consuming_it() {
        let (_client, stream) = duplex(512);
        let (socket, mut peer) = tcp_pair().await;
        peer.write_all(b"hello").await.unwrap();
        let (host, _, original) = timeout(
            Duration::from_secs(5),
            inspect(stream, async { Ok(socket) }, media),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(host.is_none());
        let mut buf = [0; 5];
        original.unwrap().read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
    }

    fn framed(data: &[u8]) -> Vec<u8> {
        let mut bytes = (data.len() as u16).to_be_bytes().to_vec();
        bytes.extend(data);
        bytes
    }

    fn sni(name: &[u8]) -> Vec<u8> {
        let mut entry = vec![0];
        entry.extend(framed(name));
        let mut ext = vec![0, 0];
        ext.extend(framed(&framed(&entry)));
        ext
    }

    fn record(ext: &[u8]) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend([42; 32]);
        body.extend([0, 0, 2, 0x13, 1, 1, 0]);
        body.extend(framed(ext));
        let mut message = vec![1, 0];
        message.extend(framed(&body));
        let mut wire = vec![22, 3, 1];
        wire.extend(framed(&message));
        wire
    }

    #[cfg(feature = "media-engine")]
    #[tokio::test]
    async fn tray_media_uses_only_the_unread_exact_asset_name() {
        use crate::media_check::Site;
        for site in [Site::Cdn, Site::Mirror] {
            let host = site.host();
            let mut ext = sni(host.as_bytes());
            let clear = record(&ext);
            ext.extend([0xfe, 0x0d]);
            ext.extend(framed(&[0, 0, 1, 0, 1, 2, 0, 0, 0, 1, 3]));
            for prefix in [clear.clone(), record(&ext)] {
                let (stream, _) = tokio::io::duplex(128);
                let mut client = Replay::new(stream, prefix);
                assert_eq!(client.tray_media_site(host), Some(site));
                let wrong = if site == Site::Cdn {
                    Site::Mirror
                } else {
                    Site::Cdn
                };
                assert_eq!(client.tray_media_site(wrong.host()), None);
                client.read_u8().await.unwrap();
                assert_eq!(client.tray_media_site(host), None);
            }
            for bad in [
                clear[..clear.len() - 1].to_vec(),
                record(&sni(b"gateway.discord.gg")),
                record(&sni(b"cdn.discordapp.com.example")),
                record(&sni(b"us-east1.discord.media")),
                record(&[sni(host.as_bytes()), sni(host.as_bytes())].concat()),
            ] {
                let (stream, _) = tokio::io::duplex(128);
                assert_eq!(Replay::new(stream, bad).tray_media_site(host), None);
            }
        }
    }

    #[cfg(feature = "media-engine")]
    #[tokio::test]
    async fn desktop_direct_requires_a_whole_visible_unread_hello() {
        let host = "one.example";
        let mut ext = sni(host.as_bytes());
        let clear = record(&ext);
        ext.extend([0xfe, 0x0d]);
        ext.extend(framed(&[0, 0, 1, 0, 1, 2, 0, 0, 0, 1, 3]));
        let outer = record(&ext);
        assert_eq!(
            desktop_record_identity(&outer),
            Some((host.to_owned(), true))
        );
        let split = fragments(&[&clear[HEADER..9], &clear[9..]]);
        for (prefix, visible) in [
            (clear.clone(), true),
            (clear[..clear.len() - 1].to_vec(), false),
            (split, false),
            (outer, false),
        ] {
            let (stream, _) = tokio::io::duplex(128);
            let mut replay = Replay::new(stream, prefix.clone());
            assert_eq!(replay.visible_host(host), visible);
            assert!(!replay.visible_host("other.example"));
            let mut bytes = vec![replay.read_u8().await.unwrap()];
            assert!(!replay.visible_host(host));
            replay.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(bytes, prefix);
        }
    }

    fn fragments(parts: &[&[u8]]) -> Vec<u8> {
        let mut wire = Vec::new();
        for part in parts {
            wire.extend([22, 3, 1]);
            wire.extend(framed(part));
        }
        wire
    }

    #[tokio::test]
    async fn media_hello_split_across_records_keeps_every_byte_and_following_ccs() {
        for name in ["cdn.discordapp.com", "media.discordapp.net"] {
            let hello = record(&sni(name.as_bytes()));
            let message = &hello[HEADER..];
            for at in 1..message.len() {
                let mut wire = fragments(&[&message[..at], &message[at..]]);
                wire.extend([20, 3, 3, 0, 1, 1]);
                let (mut sender, stream) = duplex(7);
                let write = async {
                    sender.write_all(&wire).await.unwrap();
                    sender.shutdown().await.unwrap();
                };
                let read = async {
                    let (hint, mut replay) = inspect_now(stream).await.unwrap();
                    assert_eq!(hint.as_deref(), Some(name), "cut at {at}");
                    let mut data = vec![];
                    replay.read_to_end(&mut data).await.unwrap();
                    assert_eq!(data, wire);
                };
                tokio::join!(write, read);
            }
        }
    }

    #[tokio::test]
    async fn fragmented_hints_require_complete_local_media_within_one_budget() {
        let hello = record(&sni(b"cdn.discordapp.com"));
        let msg = &hello[HEADER..];
        let other = record(&sni(b"example.com"));
        let wire = fragments(&[&msg[..1], &msg[1..2], &msg[2..3], &msg[3..]]);
        let mut interrupted = wire.clone();
        interrupted[6] = 23;
        let mut too_many = fragments(&msg[..MAX_HELLO_RECORDS].chunks(1).collect::<Vec<_>>());
        too_many.extend(fragments(&[&msg[MAX_HELLO_RECORDS..]]));
        let mut extra = msg[3..].to_vec();
        extra.push(0);
        let extra = fragments(&[&msg[..3], &extra]);
        for (input, expected) in [
            (wire, Some("cdn.discordapp.com")),
            (fragments(&[&other[HEADER..9], &other[9..]]), None),
            (interrupted, None),
            (extra, None),
            (too_many, None),
            (fragments(&[&[1], &[0, 0x40, 0]]), None),
            (fragments(&[&msg[..3], &[], &msg[3..]]), None),
        ] {
            let (mut sender, stream) = duplex(512);
            sender.write_all(&input).await.unwrap();
            sender.shutdown().await.unwrap();
            let (host, mut replay) = inspect_now(stream).await.unwrap();
            assert_eq!(host.as_deref(), expected);
            let mut data = vec![];
            replay.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, input);
        }
    }

    #[tokio::test]
    async fn segmented_hello_preserves_following_data_and_half_closes() {
        let mut extensions = vec![0x1a, 0x1a, 0, 0]; // GREASE
        extensions.extend(sni(b"Gateway.Discord.GG"));
        extensions.extend([0, 43, 0, 3, 2, 3, 4]);
        let mut wire = record(&extensions);
        wire.extend([20, 3, 3, 0, 1, 1]);
        let (mut client, stream) = duplex(7);
        let write = async {
            client.write_all(&wire).await.unwrap();
            client.shutdown().await.unwrap();
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"reply");
        };
        let read = async {
            let (host, mut stream) = inspect_now(stream).await.unwrap();
            assert_eq!(host.as_deref(), Some("gateway.discord.gg"));
            let mut data = Vec::new();
            stream.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, wire);
            stream.write_all(b"reply").await.unwrap();
            stream.shutdown().await.unwrap();
        };
        tokio::join!(write, read);
    }

    #[tokio::test]
    async fn ready_hello_needs_time_left_to_report_a_name() {
        for name in ["gateway.discord.gg", "updates.discord.com", "example.com"] {
            let mut wire = record(&sni(name.as_bytes()));
            wire.extend(b"tail");
            for (budget, expected) in [(HELLO_BUDGET, Some(name)), (Duration::ZERO, None)] {
                let (mut sender, stream) = duplex(512);
                sender.write_all(&wire[1..]).await.unwrap();
                sender.shutdown().await.unwrap();
                let (host, mut replay) = inspect_for(stream, vec![wire[0]], budget, media)
                    .await
                    .unwrap();
                let mut data = Vec::new();
                replay.read_to_end(&mut data).await.unwrap();
                assert_eq!(data, wire);
                assert_eq!(host.as_deref(), expected);
            }
        }
    }

    #[tokio::test]
    async fn delayed_poll_of_final_media_fragment_replays_without_a_name() {
        let name = "cdn.discordapp.com";
        let hello = record(&sni(name.as_bytes()));
        let wire = fragments(&[&hello[HEADER..9], &hello[9..]]);
        let split = wire.len() - 1;
        let (mut sender, stream) = duplex(512);
        sender.write_all(&wire[..split]).await.unwrap();
        let budget = Duration::from_millis(50);
        let inspect = inspect_for(stream, Vec::new(), budget, media);
        tokio::pin!(inspect);
        tokio::select! {
            biased;
            _ = &mut inspect => panic!("missing final byte"),
            _ = std::future::ready(()) => {}
        }
        // Let the timer and the pending read both become ready before polling again.
        tokio::time::sleep(budget).await;
        sender.write_all(&wire[split..]).await.unwrap();
        sender.shutdown().await.unwrap();
        let (host, mut replay) = inspect.await.unwrap();
        let mut data = Vec::new();
        replay.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, wire);
        assert_eq!(host, None);
    }

    #[tokio::test]
    async fn timeout_replays_partial_header_or_payload_before_late_bytes() {
        let hello = record(&sni(b"cdn.discordapp.com"));
        let wire = fragments(&[&hello[HEADER..9], &hello[9..]]);
        for at in [0, 3, 8, 9, 12, wire.len() - 1] {
            let (mut sender, stream) = duplex(512);
            sender.write_all(&wire[..at]).await.unwrap();
            let (host, mut stream) =
                inspect_for(stream, Vec::new(), Duration::from_millis(10), media)
                    .await
                    .unwrap();
            assert_eq!(host, None);
            sender.write_all(&wire[at..]).await.unwrap();
            sender.shutdown().await.unwrap();
            let mut data = Vec::new();
            stream.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, wire);
        }
    }

    #[tokio::test]
    async fn no_wait_for_plaintext_or_oversized_first_record() {
        for input in [&b"G"[..], &[22, 3, 3, 0x40, 1], &[22, 3, 3, 0, 0]] {
            let (mut sender, stream) = duplex(16);
            sender.write_all(input).await.unwrap();
            let (host, mut stream) = timeout(Duration::from_secs(1), inspect_now(stream))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(host, None);
            sender.shutdown().await.unwrap();
            let mut data = Vec::new();
            stream.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, input);
        }
    }

    #[tokio::test]
    async fn no_hint_on_truncation_or_invalid_hello() {
        let mut wire = record(&sni(b"example.org"));
        wire.pop();
        let mut duplicate = sni(b"example.org");
        duplicate.extend(sni(b"another.example"));
        let mut trailing = sni(b"example.org");
        trailing.extend([0, 17, 0, 1]);
        let mut opaque = sni(b"ignored.invalid");
        opaque[1] = 15; // an unrelated extension with SNI-like payload
        for input in [
            wire,
            record(&duplicate),
            record(&trailing),
            record(&opaque),
            record(&[]),
        ] {
            let (mut sender, stream) = duplex(512);
            sender.write_all(&input).await.unwrap();
            sender.shutdown().await.unwrap();
            let (host, mut stream) = inspect_now(stream).await.unwrap();
            assert_eq!(host, None);
            let mut data = Vec::new();
            stream.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, input);
        }
    }

    #[test]
    fn exact_lengths_and_dns_labels_required() {
        let valid = record(&sni(b"example.org"));
        for index in [0, 1, 3, 4, 38, 40, 43, 46, 50, 52, 53, 55] {
            let mut body = valid[HEADER..].to_vec();
            body[index] = 0xff;
            assert_eq!(hello(&body), None, "index {index}");
        }
        for name in [
            "",
            "single",
            "127.0.0.1",
            "127.1",
            "127.0x1",
            "::1",
            "xn--a-.org",
            "-example.org",
            "foo..bar",
            "foo.bar.",
            "a.org:443",
            "a\0.org",
            "😐.org",
            &format!("{}.org", "a".repeat(64)),
            &format!("{}org", "abcd.".repeat(51)),
        ] {
            assert_eq!(hello(&record(&sni(name.as_bytes()))[HEADER..]), None);
        }
    }
}
