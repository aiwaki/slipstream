//! Peek at one cleartext ClientHello (RFC 8446 §4.1.2, RFC 6066 §3).
//! Only the outer SNI is visible. This is a routing hint, never a verified
//! identity. A fragmented or unrecognised handshake just has no hint.
use std::collections::HashSet;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, DuplexStream, ReadBuf};
use tokio::time::timeout;

const HEADER: usize = 5;
const MAX_PLAIN: usize = 1 << 14;

pub(super) async fn inspect(
    client: DuplexStream,
) -> io::Result<(
    Option<String>,
    impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
)> {
    inspect_for(client, Duration::from_secs(2)).await
}

async fn inspect_for(
    mut client: DuplexStream,
    budget: Duration,
) -> io::Result<(
    Option<String>,
    impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
)> {
    let mut prefix = Vec::new();
    let host = timeout(budget, probe(&mut client, &mut prefix))
        .await
        .unwrap_or(Ok(None))?;
    Ok((
        host,
        Replay {
            client,
            prefix,
            offset: 0,
        },
    ))
}

// Release the prefix once delivered, including on long-lived connections.
// Writes and shutdown never wait for the client to drain the read side.
struct Replay {
    client: DuplexStream,
    prefix: Vec<u8>,
    offset: usize,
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
        Pin::new(&mut self.client).poll_write(cx, buf)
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

async fn probe(client: &mut DuplexStream, prefix: &mut Vec<u8>) -> io::Result<Option<String>> {
    if !fill(client, prefix, 1).await?
        || prefix[0] != 22
        || !fill(client, prefix, HEADER).await?
        || !matches!(prefix.as_slice(), [22, 3, 1..=3, _, _])
    {
        return Ok(None);
    }
    let size = usize::from(u16::from_be_bytes([prefix[3], prefix[4]]));
    if !(4..=MAX_PLAIN).contains(&size) || !fill(client, prefix, HEADER + size).await? {
        return Ok(None);
    }
    Ok(hello(&prefix[HEADER..]))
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

fn hello(mut body: &[u8]) -> Option<String> {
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
    host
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
            let (host, mut stream) = inspect(stream).await.unwrap();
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
    async fn timeout_replays_partial_header_or_payload_before_late_bytes() {
        let wire = record(&sni(b"example.org"));
        for at in [0, 3, wire.len() - 1] {
            let (mut sender, stream) = duplex(512);
            sender.write_all(&wire[..at]).await.unwrap();
            let (host, mut stream) = inspect_for(stream, Duration::from_millis(10))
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
        for input in [&b"G"[..], &[22, 3, 3, 0x40, 1], &[22, 3, 3, 0, 3]] {
            let (mut sender, stream) = duplex(16);
            sender.write_all(input).await.unwrap();
            let (host, mut stream) = timeout(Duration::from_secs(1), inspect(stream))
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
            let (host, mut stream) = inspect(stream).await.unwrap();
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
