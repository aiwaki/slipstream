//! Explicit standalone check for one public animation. A status code or
//! a decodable first frame alone does not establish a complete response.
use sha2::{Digest, Sha256};
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, DuplexStream};

pub(super) const HOST: &str = "cdn.discordapp.com";
pub(super) const SIZE: usize = 471_047;

pub(super) async fn media_exchange<T>(
    fetch: impl AsyncFnOnce(DuplexStream) -> io::Result<T>,
    relay: impl AsyncFnOnce(DuplexStream) -> io::Result<()>,
) -> io::Result<T> {
    let (client, stream) = tokio::io::duplex(32768);
    let get = fetch(client);
    tokio::pin!(get);
    let transport = tokio::select! {
        status = &mut get => return status,
        result = relay(stream) => result,
    };
    // A reset can follow the last buffered record. Drain it under the
    // caller's deadline and let the response verifier decide completeness.
    match (get.await, transport) {
        (Err(response), Err(error)) => Err(io::Error::new(
            error.kind(),
            format!("{response} (transport: {error})"),
        )),
        (status, _) => status,
    }
}

// A good control must never mask a short relay response (or vice versa).
fn comparison_summary(control: io::Result<()>, local: io::Result<()>) -> io::Result<String> {
    let describe = |result: &io::Result<()>| match result {
        Ok(()) => format!("{SIZE} bytes, SHA-256 verified"),
        Err(error) => format!("failed ({error})"),
    };
    let summary = format!(
        "Rustls control: {}. Slipstream relay: {}.",
        describe(&control),
        describe(&local)
    );
    if control.is_ok() && local.is_ok() {
        Ok(summary)
    } else {
        Err(io::Error::other(summary))
    }
}

#[cfg(all(windows, not(test)))]
pub(super) fn comparison_result(control: io::Result<()>, local: io::Result<()>) -> io::Result<()> {
    println!("{}", comparison_summary(control, local)?);
    Ok(())
}

// Keep this outside the timed future. Only report body bytes after all
// framing checks, never TLS bytes or a count inferred from the relay.
#[derive(Default)]
pub(super) struct CheckProgress(Option<usize>);

impl CheckProgress {
    pub(super) fn deadline_error(&self) -> io::Error {
        let message = match self.0 {
            Some(n) => format!(
                "Incomplete Discord sticker: {n}/{SIZE} bytes (Discord media check timed out)"
            ),
            None => "Discord media check timed out before validated response headers".into(),
        };
        io::Error::new(io::ErrorKind::TimedOut, message)
    }
}

#[cfg(all(windows, not(test)))]
pub(super) async fn open(
    client: tokio::io::DuplexStream,
) -> io::Result<tokio_rustls::client::TlsStream<tokio::io::DuplexStream>> {
    use tokio_rustls::{rustls, TlsConnector};
    let mut config = rustls::ClientConfig::builder_with_provider(
        rustls::crypto::ring::default_provider().into(),
    )
    .with_safe_default_protocol_versions()
    .map_err(io::Error::other)?
    .with_root_certificates(rustls::RootCertStore::from_iter(
        webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
    ))
    .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = TlsConnector::from(std::sync::Arc::new(config));
    let name = HOST.try_into().map_err(|_| io::ErrorKind::InvalidInput)?;
    connector
        .connect(name, client)
        .await
        .map_err(|e| io::Error::other(format!("Discord CDN TLS failed ({:?})", e.kind())))
}

#[cfg(all(windows, not(test)))]
pub(super) async fn fetch(
    client: tokio::io::DuplexStream,
    progress: &mut CheckProgress,
) -> io::Result<()> {
    use tokio::io::AsyncWriteExt;
    let mut tls = open(client).await?;
    tls.write_all(b"GET /stickers/781291131828699156.png HTTP/1.1\r\nHost: cdn.discordapp.com\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n").await?;
    tls.flush().await?;
    verify_with_progress(
        tls,
        SIZE,
        "3e8aec79eb0b30189b134dda40c227b64eb18cc0663e70dd9057c11885eebf4c",
        progress,
    )
    .await
}

async fn verify_with_progress(
    mut stream: impl AsyncRead + Unpin,
    length: usize,
    sha: &str,
    progress: &mut CheckProgress,
) -> io::Result<()> {
    let mut buf = [0; 16 * 1024];
    let mut used = 0;
    let offset = loop {
        if used == buf.len() {
            return Err(io::Error::other("Discord CDN headers too large"));
        }
        let count = stream.read(&mut buf[used..]).await?;
        if count == 0 {
            return Err(io::Error::other(
                "Discord CDN closed before response headers",
            ));
        }
        used += count;
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut response = httparse::Response::new(&mut headers);
        let httparse::Status::Complete(offset) =
            response.parse(&buf[..used]).map_err(io::Error::other)?
        else {
            continue;
        };
        if response.code != Some(200) {
            return Err(io::Error::other(format!(
                "Discord CDN HTTP {}",
                response.code.unwrap_or(0)
            )));
        }
        let mut sizes = response
            .headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case("content-length"));
        if sizes.next().map(|h| h.value) != Some(length.to_string().as_bytes())
            || sizes.next().is_some()
            || response.headers.iter().any(|h| {
                h.name.eq_ignore_ascii_case("content-range")
                    || h.name.eq_ignore_ascii_case("transfer-encoding")
                    || (h.name.eq_ignore_ascii_case("content-encoding")
                        && !h.value.eq_ignore_ascii_case(b"identity"))
            })
        {
            return Err(io::Error::other(
                "Unexpected Discord CDN framing or public sticker size",
            ));
        }
        break offset;
    };
    let mut hash = Sha256::new();
    hash.update(&buf[offset..used]);
    let mut received = used - offset;
    progress.0 = Some(received);
    while received < length {
        let incomplete = |kind| {
            io::Error::new(
                kind,
                format!("Incomplete Discord sticker: {received}/{length} bytes"),
            )
        };
        let n = stream
            .read(&mut buf)
            .await
            .map_err(|error| incomplete(error.kind()))?;
        if n == 0 {
            return Err(incomplete(io::ErrorKind::UnexpectedEof));
        }
        hash.update(&buf[..n]);
        received += n;
        progress.0 = Some(received);
    }
    if received != length || format!("{:x}", hash.finalize()) != sha {
        return Err(io::Error::other("Public Discord sticker SHA-256 mismatch"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[test]
    fn comparison_never_promotes_partial_success() {
        let short = || Err(CheckProgress(Some(23_623)).deadline_error());
        for (control, local, expected) in [
            (Ok(()), Ok(()), 2),
            (Ok(()), short(), 1),
            (short(), Ok(()), 1),
            (short(), short(), 0),
        ] {
            let control_ok = control.is_ok();
            let result = comparison_summary(control, local);
            assert_eq!(result.is_ok(), expected == 2);
            let report = result.unwrap_or_else(|e| e.to_string());
            assert_eq!(report.starts_with("Rustls control: 471047"), control_ok);
            assert_eq!(report.matches("SHA-256 verified").count(), expected);
            assert_eq!(report.matches("23623/471047").count(), 2 - expected);
        }
    }

    #[tokio::test]
    async fn deadline_counts_only_body_bytes_after_validated_headers() {
        let header = b"HTTP/1.1 200 OK\r\nContent-Length: 471047\r\n\r\n";
        for expected in [None, Some(0), Some(23_601)] {
            let (mut writer, reader) = tokio::io::duplex(32768);
            if let Some(size) = expected {
                writer.write_all(header).await.unwrap();
                writer.write_all(&vec![0; size]).await.unwrap();
            } else {
                writer.write_all(&header[..header.len() - 1]).await.unwrap();
            }
            let mut progress = CheckProgress::default();
            assert!(tokio::time::timeout(
                std::time::Duration::from_millis(30),
                verify_with_progress(reader, SIZE, "", &mut progress)
            )
            .await
            .is_err());
            assert_eq!(progress.0, expected);
            let err = progress.deadline_error();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            assert_eq!(err.to_string().contains("/471047"), expected.is_some());
        }
    }

    async fn verify(stream: impl AsyncRead + Unpin, length: usize, sha: &str) -> io::Result<()> {
        verify_with_progress(stream, length, sha, &mut CheckProgress::default()).await
    }

    async fn reset_after_body(body: &[u8], sha: &str) -> io::Result<()> {
        media_exchange(
            async |client| verify(client, SIZE, sha).await,
            async |mut stream| {
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 471047\r\n\r\n")
                    .await?;
                stream.write_all(body).await?;
                Err(io::Error::new(io::ErrorKind::ConnectionReset, "test RST"))
            },
        )
        .await
    }

    #[tokio::test]
    async fn exchange_drains_and_verifies_a_complete_body_after_reset() {
        let mut body = vec![0x42; SIZE];
        let sha = format!("{:x}", Sha256::digest(&body));
        reset_after_body(&body, &sha).await.unwrap();
        body[SIZE - 1] ^= 1;
        let error = reset_after_body(&body, &sha).await.unwrap_err();
        assert!(error.to_string().contains("SHA-256 mismatch"));
        assert!(error.to_string().contains("test RST"));
    }

    #[tokio::test]
    async fn exchange_reports_both_the_short_body_and_reset() {
        let error = reset_after_body(&[0x42; 23_623], "").await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        assert!(error.to_string().contains("23623/471047"));
        assert!(error.to_string().contains("test RST"));
    }

    #[tokio::test]
    async fn media_check_requires_a_complete_single_verified_body() {
        let payload = vec![0x42; 471_047];
        let sha = format!("{:x}", Sha256::digest(&payload));
        let header = b"HTTP/1.1 200 OK\r\nContent-Length: 471047\r\n\r\n";
        let (mut writer, reader) = tokio::io::duplex(8192);
        let send = async {
            writer.write_all(&header[..9]).await.unwrap();
            writer.write_all(&header[9..]).await.unwrap();
            writer.write_all(&payload).await.unwrap();
        };
        let (_, result) = tokio::join!(send, verify(reader, payload.len(), &sha));
        result.unwrap();
        let short = [header.as_slice(), &payload[..24_959]].concat();
        let error = verify(short.as_slice(), payload.len(), &sha)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        assert!(error.to_string().contains("24959/471047"));
        let mut changed = [header.as_slice(), &payload].concat();
        *changed.last_mut().unwrap() ^= 1;
        assert!(verify(changed.as_slice(), payload.len(), &sha)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn media_check_keeps_read_errors_distinct_from_a_short_body() {
        // The relay can fail while a TLS record is only partially received.
        // The last HTTP byte count and the reason are both useful.
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 471047\r\n\r\nabc";
        struct Reset;
        impl AsyncRead for Reset {
            fn poll_read(
                self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
                _: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<io::Result<()>> {
                std::task::Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
            }
        }
        let error = verify(response.as_slice().chain(Reset), 471_047, "")
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        assert!(error.to_string().contains("3/471047"));
    }

    #[tokio::test]
    async fn media_check_rejects_redirects_ranges_and_ambiguous_lengths() {
        let sha = format!("{:x}", Sha256::digest(b"ok"));
        for fields in [
            "302 Found\r\nLocation: /",
            "206 Partial Content",
            "200 OK\r\nContent-Range: bytes 0-1/4",
            "200 OK\r\nContent-Length: 2",
            "200 OK\r\nTransfer-Encoding: chunked",
            "200 OK\r\nContent-Encoding: gzip",
        ] {
            let raw = format!("HTTP/1.1 {fields}\r\nContent-Length: 2\r\n\r\nok");
            assert!(verify(raw.as_bytes(), 2, &sha).await.is_err());
        }
    }
}
