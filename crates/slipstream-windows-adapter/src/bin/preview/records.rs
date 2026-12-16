//! Record framing only. The browser owns TLS. No keys, certificate changes,
//! synthesized handshake messages or saved request buffers (RFC 8446 §5.1).
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{sleep, Duration};

const HEADER: usize = 5;
const HANDSHAKE_HEADER: usize = 4;
const MAX_PLAIN: usize = 1 << 14;

fn handshake_len(head: &[u8; HEADER]) -> io::Result<usize> {
    let len = usize::from(u16::from_be_bytes([head[3], head[4]]));
    if !matches!(head, [22, 3, 1..=3, _, _]) || !(1..=MAX_PLAIN).contains(&len) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(len)
}

/// Read through the record containing the fourth ClientHello header byte.
/// Preserve an already fragmented header verbatim. Otherwise reframe only
/// the first record, without changing any of the handshake bytes.
pub(super) async fn first_record(
    reader: &mut (impl AsyncRead + Unpin),
    host: &str,
    cap: usize,
) -> io::Result<Option<Vec<u8>>> {
    browser_record(reader, Some((host, cap))).await
}

/// A system-owned route has one downstream strategy selector. Validate
/// the same handshake header but keep every record intact on that hop.
pub(super) async fn browser_record(
    reader: &mut (impl AsyncRead + Unpin),
    framing: Option<(&str, usize)>,
) -> io::Result<Option<Vec<u8>>> {
    let mut head = [0; HEADER];
    if reader.read(&mut head[..1]).await? == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut head[1..]).await?;
    let len = handshake_len(&head)?;
    if let Some((_, 0)) = framing {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut body = vec![0; len];
    reader.read_exact(&mut body).await?;
    if body[0] != 1 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    if len < HANDSHAKE_HEADER {
        // Every record adds at least one byte, so this needs at most three
        // continuations. The relay's original read deadline covers them all.
        let mut wire = head.to_vec();
        wire.extend_from_slice(&body);
        let mut received = len;
        while received < HANDSHAKE_HEADER {
            reader.read_exact(&mut head).await?;
            let size = handshake_len(&head)?;
            wire.extend_from_slice(&head);
            let start = wire.len();
            wire.resize(start + size, 0);
            reader.read_exact(&mut wire[start..]).await?;
            received += size;
        }
        return Ok(Some(wire));
    }
    let Some((host, cap)) = framing else {
        let mut wire = head.to_vec();
        wire.extend_from_slice(&body);
        return Ok(Some(wire));
    };
    // The host can be absent, for example with encrypted ClientHello.
    let middle = body
        .windows(host.len().max(1))
        .position(|w| w.eq_ignore_ascii_case(host.as_bytes()))
        .map_or(len / 2, |offset| offset + host.len() / 2)
        .clamp(2, len - 1);
    let first = cap.min(middle - 1);
    let mut framed = Vec::with_capacity(len + 3 * HEADER);
    for part in [&body[..first], &body[first..middle], &body[middle..]] {
        framed.extend_from_slice(&head[..3]);
        framed.extend_from_slice(&(part.len() as u16).to_be_bytes());
        framed.extend_from_slice(part);
    }
    Ok(Some(framed))
}

// Changing TLS record sizes alone may still result in a single socket
// write. Keep the paced variants distinct, without replaying any bytes.
pub(super) async fn write_flight(
    writer: &mut (impl AsyncWrite + Unpin),
    flight: &[u8],
    cap: usize,
    pace_header: bool,
) -> io::Result<()> {
    // A socket write need not correspond to a packet on the wire.
    if pace_header {
        let (header, rest) = flight
            .split_at_checked(HEADER)
            .ok_or(io::ErrorKind::InvalidData)?;
        writer.write_all(header).await?;
        sleep(Duration::from_millis(100)).await;
        return writer.write_all(rest).await;
    }
    let gap = match cap {
        64 => Duration::from_millis(12),
        16 => Duration::from_millis(35),
        _ => return writer.write_all(flight).await,
    };
    let mut remaining = flight;
    for _ in 0..2 {
        let head = remaining.get(..HEADER).ok_or(io::ErrorKind::InvalidData)?;
        let end = HEADER + usize::from(u16::from_be_bytes([head[3], head[4]]));
        let (part, rest) = remaining
            .split_at_checked(end)
            .ok_or(io::ErrorKind::InvalidData)?;
        writer.write_all(part).await?;
        remaining = rest;
        // A pre-fragmented ClientHello can end at the second record.
        if !remaining.is_empty() {
            sleep(gap).await;
        }
    }
    writer.write_all(remaining).await
}

/// Count complete TLS frames without retaining their payload. Never infer
/// HTTP success from encrypted data, even when a server sends many records.
#[derive(Default)]
pub(super) struct Downstream {
    head: [u8; HEADER],
    used: usize,
    left: usize,
    pub bytes: u64,
    pub alert_first: bool,
    invalid: bool,
}

impl Downstream {
    pub fn record(&mut self, mut data: &[u8]) {
        let mut first = self.bytes == self.used as u64;
        self.bytes += data.len() as u64;
        while !data.is_empty() && !self.invalid {
            if self.left != 0 {
                let n = data.len().min(self.left);
                self.left -= n;
                data = &data[n..];
                continue;
            }
            let n = (HEADER - self.used).min(data.len());
            self.head[self.used..self.used + n].copy_from_slice(&data[..n]);
            self.used += n;
            data = &data[n..];
            if self.used == HEADER {
                self.used = 0;
                self.left = usize::from(u16::from_be_bytes([self.head[3], self.head[4]]));
                self.invalid =
                    !matches!(self.head, [20..=24, 3, 0..=3, _, _]) || self.left > MAX_PLAIN + 2048;
                if first {
                    self.alert_first = self.head[0] == 21;
                    first = false;
                }
            }
        }
    }

    pub fn truncated(&self) -> bool {
        !self.invalid && (self.used != 0 || self.left != 0)
    }

    // Transport hints require complete records delivered to the client.
    // Keep counting raw bytes separately for diagnostics and gap deadlines.
    pub fn progress_bytes(&self) -> u64 {
        if self.invalid || self.alert_first {
            return 0;
        }
        let pending = if self.left == 0 {
            self.used
        } else {
            let size = usize::from(u16::from_be_bytes([self.head[3], self.head[4]]));
            HEADER + size - self.left
        };
        self.bytes - pending as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn handshake_reassembles_and_leaves_the_next_record_untouched() {
        for cap in [64, 16, 5] {
            for host in ["discord.com", "absent.example"] {
                let body = b"\x01\x00\x00\x13abcdefghdiscord.com";
                let mut wire = vec![22, 3, 1, 0, body.len() as u8];
                wire.extend_from_slice(body);
                wire.extend_from_slice(b"\x14\x03\x03\x00\x01\x01");
                let mut input = wire.as_slice();
                let output = first_record(&mut input, host, cap).await.unwrap().unwrap();
                let mut sent = Vec::new();
                write_flight(&mut sent, &output, cap, false).await.unwrap();
                assert_eq!(sent, output);
                assert_eq!(input, &wire[5 + body.len()..]);
                assert_eq!(output.len(), body.len() + 15);
                let mut combined = Vec::new();
                let mut records = Downstream::default();
                let mut data = output.as_slice();
                for _ in 0..3 {
                    assert_eq!(&data[..3], &[22, 3, 1]);
                    let n = usize::from(data[4]);
                    assert!(n > 0);
                    combined.extend_from_slice(&data[5..5 + n]);
                    data = &data[5 + n..];
                }
                assert!(data.is_empty());
                assert_eq!(combined, body);
                for byte in output {
                    records.record(&[byte]);
                }
                assert!(!records.truncated());
            }
        }
    }

    #[tokio::test]
    async fn client_hello_header_can_span_handshake_records() {
        let body = b"\x01\x00\x00\x13abcdefghdiscord.com";
        let next = b"\x14\x03\x03\x00\x01\x01";
        for (n, cap) in [(1, 5), (2, 16), (3, 64)] {
            let mut wire = vec![22, 3, 1, 0, n as u8];
            wire.extend_from_slice(&body[..n]);
            wire.extend_from_slice(&[22, 3, 3, 0, (body.len() - n) as u8]);
            wire.extend_from_slice(&body[n..]);
            let input = [wire.as_slice(), next].concat();
            let mut reader = input.as_slice();
            let flight = first_record(&mut reader, "discord.com", cap)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(reader, next);
            for paced in [true, false] {
                let mut sent = Vec::new();
                write_flight(&mut sent, &flight, cap, paced).await.unwrap();
                assert_eq!(sent, wire);
            }
        }
        // A complete handshake header is enough. Leave the rest in the reader.
        let header: Vec<_> = body[..4]
            .iter()
            .flat_map(|&byte| [22, 3, 1, 0, 1, byte])
            .collect();
        let tail = [&[22, 3, 1, 0, 19][..], &body[4..], next].concat();
        let wire = [header.as_slice(), &tail].concat();
        let mut reader = wire.as_slice();
        assert_eq!(
            first_record(&mut reader, "discord.com", 5).await.unwrap(),
            Some(header)
        );
        assert_eq!(reader, tail);
    }

    #[tokio::test]
    async fn two_record_hello_waits_only_between_writes() {
        let wire = [22, 3, 1, 0, 2, 1, 0, 22, 3, 3, 0, 3, 0, 1, 0];
        for cap in [16, 64] {
            let flight = first_record(&mut &wire[..], "discord.com", cap)
                .await
                .unwrap()
                .unwrap();
            let (mut writer, mut reader) = tokio::io::duplex(wire.len());
            let mut seen = Vec::new();
            // A full-flight buffer cannot block the writer. Poll it first so
            // the reader sees only what was queued before a pacing delay.
            tokio::select! {
                biased;
                result = write_flight(&mut writer, &flight, cap, false) => result.unwrap(),
                _ = async {
                    while seen.len() < wire.len() {
                        seen.push(reader.read_u8().await.unwrap());
                    }
                } => panic!("cap {cap} waited after the last record"),
            }
            assert_eq!(seen, &wire[..HEADER + 2]);
            writer.shutdown().await.unwrap();
            reader.read_to_end(&mut seen).await.unwrap();
            assert_eq!(seen, wire);
        }
    }

    #[tokio::test]
    async fn short_handshake_header_needs_complete_valid_continuations() {
        for continuation in [
            &[][..],
            &[22, 3, 1, 0],
            &[22, 3, 1, 0, 0],
            &[22, 3, 1, 0, 4, 0, 0, 1],
            &[22, 3, 1, 64, 1],
            &[22, 3, 4, 0, 3, 0, 0, 1],
            &[23, 3, 3, 0, 3, 0, 0, 1],
            &[22, 3, 3, 0, 1, 0, 20, 3, 3, 0, 2, 0, 1],
        ] {
            let wire = [&[22, 3, 1, 0, 1, 1][..], continuation].concat();
            assert!(first_record(&mut wire.as_slice(), "discord.com", 5)
                .await
                .is_err());
        }
    }

    #[tokio::test]
    async fn paced_initial_mode_separates_header_and_preserves_wire_bytes() {
        // A recorder avoids timing assertions on overloaded Windows hosts.
        #[derive(Default)]
        struct Writes(Vec<Vec<u8>>);
        use std::{
            pin::Pin,
            task::{Context, Poll},
        };
        impl AsyncWrite for Writes {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.0.push(buf.to_vec());
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        let mut bytes = &[22, 3, 1, 0, 9, 1, 0, 0, 5, 0, 1, 2, 3, 4][..];
        let wire = first_record(&mut bytes, "discord.com", 5)
            .await
            .unwrap()
            .unwrap();
        let mut writer = Writes::default();
        write_flight(&mut writer, &wire, 5, true).await.unwrap();
        assert_eq!(writer.0, [&wire[..HEADER], &wire[HEADER..]]);
        let mut other = Writes::default();
        write_flight(&mut other, &wire, 5, false).await.unwrap();
        assert_eq!(other.0, [wire]);
        for cap in [16, 64] {
            let mut other_mode = Writes::default();
            let mut paced = Writes::default();
            let bytes = writer.0.concat();
            write_flight(&mut other_mode, &bytes, cap, false)
                .await
                .unwrap();
            write_flight(&mut paced, &bytes, cap, true).await.unwrap();
            assert_eq!(other_mode.0.len(), 3);
            assert!(other_mode.0[0].len() > HEADER);
            assert_eq!(other_mode.0.concat(), bytes);
            assert_eq!(paced.0, writer.0);
        }
        assert!(write_flight(&mut writer, &[22], 5, true).await.is_err());
        assert_eq!(writer.0.len(), 2);
    }

    #[tokio::test]
    async fn bad_or_partial_input_never_leaks_a_plain_fallback() {
        for mut bytes in [
            &b"not TLS"[..],
            &[22, 3, 3, 255, 255],
            &[22, 3, 1, 0, 4, 1],
            &[22, 3, 1, 0, 4, 2, 0, 0, 0],
        ] {
            assert!(first_record(&mut bytes, "discord.com", 16).await.is_err());
        }
    }

    #[test]
    fn distinguishes_truncation_from_a_record_boundary() {
        let mut r = Downstream::default();
        r.record(&[22, 3, 3, 0, 1, 2, 23, 3]);
        assert!(r.truncated());
        assert_eq!(r.progress_bytes(), 6);
        r.record(&[3, 0, 2, 1]);
        assert!(r.truncated());
        assert_eq!(r.progress_bytes(), 6);
        r.record(&[2]);
        assert!(!r.truncated());
        assert_eq!(r.progress_bytes(), 13);
        let mut alert = Downstream::default();
        alert.record(&[21, 3, 3]);
        alert.record(&[0, 2, 2, 40]);
        assert!(alert.alert_first);
        assert!(!alert.truncated());
        assert_eq!(alert.progress_bytes(), 0);
        r.record(&[23, 3, 3, 255, 255]);
        assert_eq!(r.progress_bytes(), 0);
    }
}
