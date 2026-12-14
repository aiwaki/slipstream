//! Single-response checks for a public animation and avatar. A status code or
//! a decodable first frame alone does not establish a complete response.
use sha2::{Digest, Sha256};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Instant,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, DuplexStream, ReadBuf};

#[cfg(all(
    feature = "media-engine",
    any(test, all(windows, target_arch = "x86_64"))
))]
pub(super) mod gallery;

pub(super) const HOST: &str = "cdn.discordapp.com";
pub(super) const SIZE: usize = 471_047;
pub(super) const AVATAR_SIZE: usize = 1_268;

// Only the public sticker has a second approved endpoint. The caller
// selects a site, never a request, certificate name or URL.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Site {
    Cdn,
    #[cfg(all(
        feature = "media-engine",
        any(test, all(windows, target_arch = "x86_64"))
    ))]
    Mirror,
}

impl Site {
    pub(crate) fn host(self) -> &'static str {
        match self {
            Self::Cdn => HOST,
            #[cfg(all(
                feature = "media-engine",
                any(test, all(windows, target_arch = "x86_64"))
            ))]
            Self::Mirror => "media.discordapp.net",
        }
    }

    fn sticker(self) -> Asset<'static> {
        match self {
            Self::Cdn => STICKER,
            #[cfg(all(feature = "media-engine", any(test, all(windows, target_arch = "x86_64"))))]
            Self::Mirror => Asset {
                request: b"GET /stickers/781291131828699156.png HTTP/1.1\r\nHost: media.discordapp.net\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
                ..STICKER
            },
        }
    }
}

#[derive(Clone, Copy)]
struct Asset<'a> {
    name: &'static str,
    request: &'static [u8],
    size: usize,
    sha: &'a str,
}

const STICKER: Asset<'static> = Asset {
    name: "sticker",
    request: b"GET /stickers/781291131828699156.png HTTP/1.1\r\nHost: cdn.discordapp.com\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
    size: SIZE,
    sha: "3e8aec79eb0b30189b134dda40c227b64eb18cc0663e70dd9057c11885eebf4c",
};

const AVATAR: Asset<'static> = Asset {
    name: "avatar",
    request: b"GET /embed/avatars/0.png HTTP/1.1\r\nHost: cdn.discordapp.com\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
    size: AVATAR_SIZE,
    sha: "2b4a9c8f3fc1e08227a34e42518a289c6b1229bec46b32bd44e32a1038447d3b",
};

impl Default for Asset<'static> {
    fn default() -> Self {
        STICKER
    }
}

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
            format!("{response} (transport: {:?})", error.kind()),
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

// Both observations survive cancellation of the timed future. Only the
// HTTP verifier can count body bytes. Record boundaries describe what
// the diagnostic TLS client read, not the state of the peer or network.
#[derive(Default)]
pub(super) struct CheckProgress {
    asset: Asset<'static>,
    body: Option<(usize, Instant)>,
    records: crate::records::Downstream,
}

impl CheckProgress {
    pub(super) fn deadline_error(&self) -> io::Error {
        let message = match self.body {
            Some((n, _)) => format!(
                "Incomplete Discord {}: {n}/{} bytes (Discord media check timed out)",
                self.asset.name, self.asset.size
            ),
            None => "Discord media check timed out before validated response headers".to_owned(),
        };
        self.describe(io::Error::new(io::ErrorKind::TimedOut, message))
    }

    fn describe(&self, error: io::Error) -> io::Error {
        let Some((_, last)) = self.body else {
            return error;
        };
        let frame = if self.records.truncated() {
            "partial TLS record"
        } else if self.records.bytes != 0 && self.records.progress_bytes() == self.records.bytes {
            "TLS record boundary"
        } else {
            "TLS framing unknown"
        };
        io::Error::new(
            error.kind(),
            format!(
                "{error} (client: {frame}, no HTTP progress for {} ms)",
                last.elapsed().as_millis()
            ),
        )
    }
}

// Only wraps the public single-response diagnostic. Forward writes and
// account for newly read bytes once, including a split five-byte header.
struct MeasuredClient<'a, S> {
    client: S,
    records: &'a mut crate::records::Downstream,
}

impl<S: AsyncRead + Unpin> AsyncRead for MeasuredClient<'_, S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let result = Pin::new(&mut this.client).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = result {
            this.records.record(&buf.filled()[before..]);
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for MeasuredClient<'_, S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.client).poll_write(cx, buf)
    }
    fn is_write_vectored(&self) -> bool {
        self.client.is_write_vectored()
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.client).poll_write_vectored(cx, bufs)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.client).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.client).poll_shutdown(cx)
    }
}

#[cfg(all(windows, not(test)))]
pub(super) async fn open<S: AsyncRead + AsyncWrite + Unpin>(
    client: S,
) -> io::Result<tokio_rustls::client::TlsStream<S>> {
    open_site(client, Site::Cdn).await
}

async fn open_site<S: AsyncRead + AsyncWrite + Unpin>(
    client: S,
    site: Site,
) -> io::Result<tokio_rustls::client::TlsStream<S>> {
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
    let name = site
        .host()
        .try_into()
        .map_err(|_| io::ErrorKind::InvalidInput)?;
    connector
        .connect(name, client)
        .await
        .map_err(|e| io::Error::other(format!("Discord CDN TLS failed ({:?})", e.kind())))
}

#[cfg(all(windows, not(test)))]
pub(super) async fn fetch(
    client: impl AsyncRead + AsyncWrite + Unpin,
    progress: &mut CheckProgress,
) -> io::Result<()> {
    fetch_site(client, progress, Site::Cdn).await
}

pub(crate) async fn fetch_site(
    client: impl AsyncRead + AsyncWrite + Unpin,
    progress: &mut CheckProgress,
    site: Site,
) -> io::Result<()> {
    fetch_at(client, progress, site, site.sticker()).await
}

#[cfg(all(windows, not(test)))]
pub(super) async fn fetch_avatar(
    client: impl AsyncRead + AsyncWrite + Unpin,
    progress: &mut CheckProgress,
) -> io::Result<()> {
    fetch_asset(client, progress, AVATAR).await
}

#[cfg(all(windows, not(test)))]
async fn fetch_asset(
    client: impl AsyncRead + AsyncWrite + Unpin,
    progress: &mut CheckProgress,
    asset: Asset<'static>,
) -> io::Result<()> {
    fetch_at(client, progress, Site::Cdn, asset).await
}

async fn fetch_at(
    client: impl AsyncRead + AsyncWrite + Unpin,
    progress: &mut CheckProgress,
    site: Site,
    asset: Asset<'static>,
) -> io::Result<()> {
    use tokio::io::AsyncWriteExt;

    *progress = CheckProgress {
        asset,
        ..Default::default()
    };
    let mut tls = open_site(
        MeasuredClient {
            client,
            records: &mut progress.records,
        },
        site,
    )
    .await?;
    tls.write_all(asset.request).await?;
    tls.flush().await?;
    verify_with_progress(tls, asset, &mut progress.body)
        .await
        .map_err(|error| progress.describe(error))
}

async fn verify_with_progress(
    mut stream: impl AsyncRead + Unpin,
    asset: Asset<'_>,
    progress: &mut Option<(usize, Instant)>,
) -> io::Result<()> {
    let length = asset.size;
    let name = asset.name;
    let mut buf = [0; 16 * 1024];
    let mut used = 0;
    let offset = loop {
        if used == buf.len() {
            return Err(io::Error::other("Discord CDN headers too large"));
        }
        let count = stream.read(&mut buf[used..]).await.map_err(|error| {
            let kind = error.kind();
            io::Error::new(kind, format!("Discord CDN header read: {kind:?}"))
        })?;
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
            return Err(io::Error::other(format!(
                "Unexpected Discord CDN framing or public {name} size"
            )));
        }
        break offset;
    };
    let mut hash = Sha256::new();
    hash.update(&buf[offset..used]);
    let mut received = used - offset;
    *progress = Some((received, Instant::now()));
    while received < length {
        // Reports display only the message. Distinguish a zero-length read
        // from a TLS read error without copying arbitrary transport text.
        let n = stream.read(&mut buf).await.map_err(|error| {
            let kind = error.kind();
            io::Error::new(
                kind,
                format!("Incomplete Discord {name}: {received}/{length} bytes (HTTP body read: {kind:?})"),
            )
        })?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("Incomplete Discord {name}: {received}/{length} bytes (HTTP body EOF)"),
            ));
        }
        hash.update(&buf[..n]);
        received += n;
        *progress = Some((received, Instant::now()));
    }
    if received != length || format!("{:x}", hash.finalize()) != asset.sha {
        return Err(io::Error::other(format!(
            "Public Discord {name} SHA-256 mismatch"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn sticker_sites_pin_http_host_tls_name_and_content() {
        async fn check(site: Site, host: &'static str) {
            let (client, server) = tokio::io::duplex(8192);
            let mut progress = CheckProgress::default();
            let inspect = async move {
                let (sni, replay, _) =
                    crate::tls::inspect(server, std::future::pending(), |_| true)
                        .await
                        .unwrap();
                assert_eq!(sni.as_deref(), Some(host));
                drop(replay); // No certificate, so this must not become a successful fetch.
            };
            let (response, ()) = tokio::time::timeout(std::time::Duration::from_secs(3), async {
                tokio::join!(fetch_site(client, &mut progress, site), inspect)
            })
            .await
            .unwrap();
            assert!(response.is_err());
            assert!(progress.body.is_none());
            assert_eq!(site.host(), host);
            assert_eq!(progress.asset.request, format!(
                "GET /stickers/781291131828699156.png HTTP/1.1\r\nHost: {host}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
            ).as_bytes());
            assert_eq!(progress.asset.size, 471_047);
            assert_eq!(
                progress.asset.sha,
                "3e8aec79eb0b30189b134dda40c227b64eb18cc0663e70dd9057c11885eebf4c"
            );
        }

        check(Site::Cdn, "cdn.discordapp.com").await;
        #[cfg(feature = "media-engine")]
        check(Site::Mirror, "media.discordapp.net").await;
    }

    #[tokio::test]
    async fn meter_preserves_request_writes_and_half_close() {
        let (client, mut peer) = tokio::io::duplex(128);
        let vectored = client.is_write_vectored();
        let mut records = crate::records::Downstream::default();
        let mut meter = MeasuredClient {
            client,
            records: &mut records,
        };
        assert_eq!(meter.is_write_vectored(), vectored);
        let bufs = [io::IoSlice::new(b"first"), io::IoSlice::new(b"second")];
        assert_eq!(meter.write_vectored(&bufs).await.unwrap(), 11);
        meter.write_all(b"third").await.unwrap();
        meter.flush().await.unwrap();
        meter.shutdown().await.unwrap();
        let mut request = Vec::new();
        peer.read_to_end(&mut request).await.unwrap();
        assert_eq!(request, b"firstsecondthird");
        assert_eq!(records.bytes, 0);
    }

    #[tokio::test]
    async fn diagnostic_read_preserves_bytes_and_classifies_only_the_consumed_frames() {
        let (mut client, mut peer) = tokio::io::duplex(128);
        let mut progress = CheckProgress {
            body: Some((23_589, Instant::now())),
            ..Default::default()
        };
        assert!(progress
            .deadline_error()
            .to_string()
            .contains("TLS framing unknown"));
        let record = [23, 3, 3, 0, 3, 1, 2, 3];
        for (part, expected) in [
            (&record[..2], "partial TLS record"),
            (&record[2..6], "partial TLS record"),
            (&record[6..], "TLS record boundary"),
            (&record[..5], "partial TLS record"),
        ] {
            peer.write_all(part).await.unwrap();
            let mut meter = MeasuredClient {
                client,
                records: &mut progress.records,
            };
            let mut input = [0; 32];
            let mut read = ReadBuf::new(&mut input);
            read.put_slice(b"old");
            std::future::poll_fn(|cx| Pin::new(&mut meter).poll_read(cx, &mut read))
                .await
                .unwrap();
            assert_eq!(&read.filled()[3..], part);
            client = meter.client;
            let status = progress.deadline_error().to_string();
            assert!(status.contains(expected), "{status}");
            assert!(status.contains("23589/471047"));
            assert!(status.contains("no HTTP progress for"));
        }
        assert_eq!(progress.records.bytes, 13);
    }

    #[test]
    fn comparison_never_promotes_partial_success() {
        let short = || {
            let progress = CheckProgress {
                body: Some((23_623, Instant::now())),
                ..Default::default()
            };
            Err(progress.deadline_error())
        };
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
                verify_with_progress(reader, STICKER, &mut progress.body)
            )
            .await
            .is_err());
            assert_eq!(progress.body.map(|p| p.0), expected);
            let err = progress.deadline_error();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            assert_eq!(err.to_string().contains("/471047"), expected.is_some());
        }
    }

    async fn verify(stream: impl AsyncRead + Unpin, length: usize, sha: &str) -> io::Result<()> {
        verify_with_progress(
            stream,
            Asset {
                size: length,
                sha,
                ..STICKER
            },
            &mut None,
        )
        .await
    }

    #[tokio::test]
    async fn avatar_requires_its_own_length_and_digest() {
        assert!(AVATAR
            .request
            .starts_with(b"GET /embed/avatars/0.png HTTP/1.1\r\n"));
        let mut response =
            b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: 1268\r\n\r\n".to_vec();
        let mut progress = CheckProgress {
            asset: AVATAR,
            ..Default::default()
        };
        response.extend_from_slice(b"png");
        let error = verify_with_progress(response.as_slice(), AVATAR, &mut progress.body)
            .await
            .unwrap_err();
        for error in [error, progress.deadline_error()] {
            assert!(error.to_string().contains("avatar: 3/1268"));
        }
        response.resize(response.len() + AVATAR_SIZE - 3, 0);
        let error = verify_with_progress(response.as_slice(), AVATAR, &mut None)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("avatar SHA-256 mismatch"));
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
        assert!(error.to_string().contains("transport: ConnectionReset"));
        assert!(!error.to_string().contains("test RST"));
    }

    #[tokio::test]
    async fn exchange_reports_both_the_short_body_and_reset() {
        let error = reset_after_body(&[0x42; 23_623], "").await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        assert!(error.to_string().contains("23623/471047"));
        assert!(error.to_string().contains("transport: ConnectionReset"));
        assert!(!error.to_string().contains("test RST"));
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
        use crate::media_series::{compare, Probe, Sample};
        use io::ErrorKind::{ConnectionReset, TimedOut, UnexpectedEof};
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 471047\r\n\r\nabc";
        struct FailedRead(io::ErrorKind);
        impl AsyncRead for FailedRead {
            fn poll_read(
                self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
                _: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<io::Result<()>> {
                Poll::Ready(Err(io::Error::new(self.0, "private read details")))
            }
        }

        for (read_error, expected, label) in [
            (None, UnexpectedEof, "HTTP body EOF"),
            (
                Some(UnexpectedEof),
                UnexpectedEof,
                "HTTP body read: UnexpectedEof",
            ),
            (
                Some(ConnectionReset),
                ConnectionReset,
                "HTTP body read: ConnectionReset",
            ),
            (Some(TimedOut), TimedOut, "HTTP body read: TimedOut"),
        ] {
            let read = async || match read_error {
                None => verify(response.as_slice(), SIZE, "").await,
                Some(kind) => verify(response.as_slice().chain(FailedRead(kind)), SIZE, "").await,
            };
            let failure = read().await.unwrap_err();
            assert_eq!(failure.kind(), expected);
            let pair = comparison_summary(Ok(()), Err(failure)).unwrap_err();
            let series = compare(
                std::net::SocketAddrV4::new([1, 1, 1, 1].into(), 443),
                &[Probe::Control, Probe::Relay],
                || Ok(()),
                async |_, _| {
                    Ok(Sample {
                        elapsed: std::time::Duration::ZERO,
                        response: read().await,
                    })
                },
            )
            .await
            .unwrap_err();
            for report in [pair, series] {
                let report = report.to_string();
                assert!(report.contains("3/471047"));
                assert!(report.contains(label));
                assert!(!report.contains("private read details"));
            }
        }
        let error = verify(FailedRead(TimedOut), SIZE, "").await.unwrap_err();
        assert_eq!(error.to_string(), "Discord CDN header read: TimedOut");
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
