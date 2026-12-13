//! Record framing only. The browser owns TLS. No keys, certificate changes,
//! synthesized handshake messages or saved request buffers (RFC 8446 §5.1).
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{sleep, Duration};

const HEADER: usize = 5;
const MAX_PLAIN: usize = 1 << 14;

/// Only consume one record. The original handshake bytes, including extension
/// order and length, are identical after TLS reassembly. The rest of the TCP
/// stream, including any immediately following records, is pumped verbatim.
pub(super) async fn first_record(
    reader: &mut (impl AsyncRead + Unpin),
    host: &str,
    cap: usize,
) -> io::Result<Option<Vec<u8>>> {
    let mut head = [0; HEADER];
    if reader.read(&mut head[..1]).await? == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut head[1..]).await?;
    let len = usize::from(u16::from_be_bytes([head[3], head[4]]));
    if !matches!(head, [22, 3, 1..=3, _, _]) || !(4..=MAX_PLAIN).contains(&len) || cap == 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut body = vec![0; len];
    reader.read_exact(&mut body).await?;
    if body[0] != 1 {
        return Err(io::ErrorKind::InvalidData.into());
    }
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
) -> io::Result<()> {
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
        sleep(gap).await;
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
                write_flight(&mut sent, &output, cap).await.unwrap();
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
        r.record(&[3, 0, 2, 1]);
        assert!(r.truncated());
        r.record(&[2]);
        assert!(!r.truncated());
        let mut alert = Downstream::default();
        alert.record(&[21, 3, 3]);
        alert.record(&[0, 2, 2, 40]);
        assert!(alert.alert_first);
        assert!(!alert.truncated());
    }
}
