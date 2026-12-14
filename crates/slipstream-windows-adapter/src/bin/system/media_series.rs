//! One DNS answer and one route snapshot for a sequential media comparison.
//! Keep sample failures (a short body) distinct from invalid experiments
//! (a changed endpoint, interrupted run, or incomplete cleanup).
use std::io;
use std::net::SocketAddrV4;
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Probe {
    Control,
    Relay,
    #[cfg(all(
        feature = "media-engine",
        any(test, all(windows, target_arch = "x86_64"))
    ))]
    Engine,
    #[cfg(all(
        feature = "packet-check",
        any(test, all(windows, target_arch = "x86_64"))
    ))]
    Reference,
}

#[cfg(all(
    feature = "media-engine",
    any(test, all(windows, target_arch = "x86_64"))
))]
pub(super) const ENGINE_ORDER: [Probe; 4] =
    [Probe::Relay, Probe::Engine, Probe::Engine, Probe::Relay];

pub(super) struct Sample {
    pub elapsed: Duration,
    pub response: io::Result<()>,
    #[cfg(all(
        feature = "media-engine",
        any(test, all(windows, target_arch = "x86_64"))
    ))]
    pub completed_at: std::time::Instant,
}

impl Sample {
    // Capture completion at the response verifier, before any driver
    // shutdown or wait for another connection. Only full successes vote.
    pub(super) fn new(elapsed: Duration, response: io::Result<()>) -> Self {
        Self {
            elapsed,
            response,
            #[cfg(all(
                feature = "media-engine",
                any(test, all(windows, target_arch = "x86_64"))
            ))]
            completed_at: std::time::Instant::now(),
        }
    }
}

// Ordinary probes and automatic selection. Bind and route checks precede
// this call. Peer validation follows a successful connect. Failures of
// either still invalidate the series.
pub(super) async fn ordinary_sample<T>(
    connect: impl std::future::Future<Output = io::Result<T>>,
    limit: Duration,
    connected: impl AsyncFnOnce(T) -> io::Result<Sample>,
) -> io::Result<Sample> {
    let start = std::time::Instant::now();
    let error = match tokio::time::timeout(limit, connect).await {
        Ok(Ok(remote)) => return connected(remote).await,
        Ok(Err(error)) => error,
        Err(_) => io::Error::from(io::ErrorKind::TimedOut),
    };
    if !super::tcp_open::transient(&error) {
        return Err(error);
    }
    Ok(Sample::new(
        start.elapsed(),
        Err(io::Error::new(
            error.kind(),
            format!("TCP connect failed before TLS ({:?})", error.kind()),
        )),
    ))
}

pub(super) async fn compare(
    dest: SocketAddrV4,
    order: &[Probe],
    mut validate: impl FnMut() -> io::Result<()>,
    mut measure: impl AsyncFnMut(Probe, SocketAddrV4) -> io::Result<Sample>,
) -> io::Result<String> {
    if order.is_empty() || dest.port() != 443 || !crate::public_ip(*dest.ip()) {
        return Err(io::Error::other("Invalid media comparison"));
    }
    #[cfg(all(
        feature = "media-engine",
        any(test, all(windows, target_arch = "x86_64"))
    ))]
    if order.contains(&Probe::Engine) && order != ENGINE_ORDER {
        return Err(io::Error::other("Expected B-D-D-B engine comparison"));
    }
    let mut summary = Vec::new();
    let mut verified = Vec::new();
    for &probe in order {
        validate()?;
        let Sample {
            elapsed, response, ..
        } = match (measure(probe, dest).await, validate()) {
            (Err(error), Err(after)) => {
                return Err(io::Error::new(
                    error.kind(),
                    format!("{error} (post-check: {after})"),
                ))
            }
            (Err(error), _) | (_, Err(error)) => return Err(error),
            (Ok(sample), Ok(())) => sample,
        };
        let outcome = match response {
            Ok(()) => {
                verified.push(probe);
                format!("{} bytes, SHA-256 verified", super::media_check::SIZE)
            }
            Err(error) => format!("failed ({error})"),
        };
        summary.push(format!("{probe:?} {} ms: {outcome}", elapsed.as_millis()));
    }
    let mut report = summary.join(". ");
    if order.len() > 1 {
        report.insert_str(0, "Same selected CDN address, sequential. ");
    }
    report.push('.');
    #[cfg(all(
        feature = "media-engine",
        any(test, all(windows, target_arch = "x86_64"))
    ))]
    if order == ENGINE_ORDER {
        // A failed baseline transfer is valid evidence. A failed setup or
        // post-check invalidates the run before we can reach this verdict.
        let engine = verified.iter().filter(|&&p| p == Probe::Engine).count();
        let relay = verified.len() - engine;
        report.push_str(&format!(" Engine (D) {engine}/2, Relay (B) {relay}/2."));
        if engine != 2 {
            report.push_str(" Engine must verify both transfers.");
            return Err(io::Error::other(report));
        }
        report.push_str(match relay {
            0 => " Only Engine completed the transfers in this run.",
            1 => " Relay also completed one transfer. Engine advantage unconfirmed.",
            _ => " All four transfers completed. No Engine advantage established.",
        });
        return Ok(report);
    }
    #[cfg(all(
        feature = "packet-check",
        any(test, all(windows, target_arch = "x86_64"))
    ))]
    if order.contains(&Probe::Reference) {
        report.push_str(" Driver removed.");
    }
    if verified.len() == order.len() {
        Ok(report)
    } else {
        Err(io::Error::other(report))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const DEST: SocketAddrV4 = SocketAddrV4::new(std::net::Ipv4Addr::new(1, 1, 1, 1), 443);
    fn ok() -> Sample {
        Sample::new(Duration::from_millis(17), Ok(()))
    }

    #[tokio::test]
    async fn pin_once_and_continue_after_a_short_response_without_claiming_success() {
        for order in [
            [Probe::Control, Probe::Relay],
            [Probe::Relay, Probe::Control],
        ] {
            let mut observed = Vec::new();
            let report = compare(
                DEST,
                &order,
                || Ok(()),
                async |probe, dest| {
                    assert_eq!(dest, DEST);
                    observed.push(probe);
                    let mut sample = ok();
                    if probe == Probe::Relay {
                        sample.response = Err(io::Error::other("24473/471047"));
                    }
                    Ok(sample)
                },
            )
            .await
            .unwrap_err()
            .to_string();
            assert_eq!(observed, order);
            assert_eq!(report.matches("SHA-256 verified").count(), 1);
            assert!(report.contains("Relay 17 ms: failed (24473/471047)"));
        }
    }

    #[tokio::test]
    async fn both_orders_share_one_peer_and_preserve_every_result() {
        let expected = [Probe::Control, Probe::Relay, Probe::Relay, Probe::Control];
        for fail in 0..=expected.len() {
            let mut observed = Vec::new();
            let mut checks = 0;
            let result = compare(
                DEST,
                &expected,
                || {
                    checks += 1;
                    Ok(())
                },
                async |probe, dest| {
                    assert_eq!(dest, DEST);
                    let mut sample = ok();
                    if observed.len() == fail {
                        sample.response = Err(io::Error::other("short body"));
                    }
                    observed.push(probe);
                    Ok(sample)
                },
            )
            .await;
            assert_eq!(checks, 8);
            assert_eq!(observed, expected);
            if fail == expected.len() {
                assert_eq!(result.unwrap().matches("SHA-256 verified").count(), 4);
            } else {
                let report = result.unwrap_err().to_string();
                assert_eq!(report.matches("SHA-256 verified").count(), 3);
                assert_eq!(report.matches("short body").count(), 1);
            }
        }
    }

    #[cfg(feature = "media-engine")]
    #[tokio::test]
    async fn engine_requires_two_verified_transfers_independently_of_relay() {
        use Probe::{Engine, Relay};
        for successes in 0u8..16 {
            let mut observed = Vec::new();
            let mut checks = 0;
            let result = compare(
                DEST,
                &ENGINE_ORDER,
                || {
                    checks += 1;
                    Ok(())
                },
                async |probe, dest| {
                    assert_eq!(dest, DEST);
                    let mut sample = ok();
                    if successes & (1 << observed.len()) == 0 {
                        sample.response = Err(io::Error::other("short body"));
                    }
                    observed.push(probe);
                    Ok(sample)
                },
            )
            .await;
            assert_eq!(observed, [Relay, Engine, Engine, Relay]);
            assert_eq!(checks, 8);
            let d = (successes & 0b0110).count_ones();
            let b = (successes & 0b1001).count_ones();
            assert_eq!(result.is_ok(), d == 2);
            let report = result.unwrap_or_else(|e| e.to_string());
            assert!(report.contains(&format!("Engine (D) {d}/2, Relay (B) {b}/2.")));
            assert_eq!(report.matches("SHA-256 verified").count(), (d + b) as usize);
            assert_eq!(report.matches("short body").count(), (4 - d - b) as usize);
            assert!(report.contains(match (d, b) {
                (2, 0) => "Only Engine",
                (2, 1) => "Engine advantage unconfirmed",
                (2, 2) => "No Engine advantage established",
                _ => "Engine must verify both transfers",
            }));
        }
    }

    #[cfg(feature = "media-engine")]
    #[tokio::test]
    async fn malformed_engine_orders_never_start_a_comparison() {
        use Probe::{Control, Engine, Relay};
        for order in [
            &[Engine][..],
            &[Relay, Engine],
            &[Engine, Relay, Relay, Engine],
            &[Control, Engine, Engine, Control],
            &[Relay, Engine, Engine, Relay, Relay],
        ] {
            let err = compare(
                DEST,
                order,
                || panic!("unexpected validation"),
                async |_, _| panic!("unexpected request"),
            )
            .await
            .unwrap_err();
            assert!(err.to_string().contains("B-D-D-B"));
        }
    }

    #[cfg(feature = "media-engine")]
    #[tokio::test]
    async fn invalid_last_relay_setup_discards_two_engine_successes() {
        let mut attempts = 0;
        let err = compare(
            DEST,
            &ENGINE_ORDER,
            || Ok(()),
            async |_, _| {
                attempts += 1;
                if attempts == 4 {
                    return Err(io::Error::other("invalid endpoint"));
                }
                Ok(ok())
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err.to_string(), "invalid endpoint");
    }

    #[tokio::test]
    async fn failed_connect_does_not_skip_or_erase_the_other_sample() {
        for order in [
            [Probe::Control, Probe::Relay],
            [Probe::Relay, Probe::Control],
        ] {
            for failed in order {
                for kind in [
                    io::ErrorKind::ConnectionRefused,
                    io::ErrorKind::ConnectionReset,
                    io::ErrorKind::TimedOut,
                ] {
                    let mut observed = Vec::new();
                    let report = compare(
                        DEST,
                        &order,
                        || Ok(()),
                        async |probe, dest| {
                            assert_eq!(dest, DEST);
                            observed.push(probe);
                            let result = if probe == failed {
                                Err(io::Error::new(kind, "private connect details"))
                            } else {
                                Ok(())
                            };
                            ordinary_sample(
                                std::future::ready(result),
                                Duration::from_secs(1),
                                async |()| Ok(ok()),
                            )
                            .await
                        },
                    )
                    .await
                    .unwrap_err()
                    .to_string();
                    assert_eq!(observed, order);
                    assert_eq!(report.matches("SHA-256 verified").count(), 1);
                    assert!(report.contains(&format!("TCP connect failed before TLS ({kind:?})")));
                    assert!(!report.contains("private connect details"));
                    assert!(!report.contains("Incomplete Discord sticker"));
                }
            }
        }
    }

    #[tokio::test]
    async fn connect_deadline_is_a_sample_but_setup_errors_are_fatal() {
        let stalled = ordinary_sample(std::future::pending(), Duration::ZERO, async |()| Ok(ok()))
            .await
            .unwrap();
        let error = stalled.response.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(error.to_string().contains("TCP connect failed before TLS"));

        let denied = ordinary_sample(
            std::future::ready(Err(io::ErrorKind::PermissionDenied.into())),
            Duration::from_secs(1),
            async |()| Ok(ok()),
        )
        .await;
        assert!(matches!(denied, Err(e) if e.kind() == io::ErrorKind::PermissionDenied));

        // A timeout after connect, before the response check, is still a setup error.
        let setup = ordinary_sample(
            std::future::ready(Ok(())),
            Duration::from_secs(1),
            async |()| Err(io::ErrorKind::TimedOut.into()),
        )
        .await;
        assert!(matches!(setup, Err(e) if e.kind() == io::ErrorKind::TimedOut));
    }

    #[tokio::test]
    async fn discard_results_on_route_change_or_setup_failure() {
        for fault in 0..4 {
            let mut checks = 0;
            let mut attempts = 0;
            let err = compare(
                DEST,
                &[Probe::Relay, Probe::Control],
                || {
                    let i = checks;
                    checks += 1;
                    if i == fault {
                        Err(io::Error::other("changed route"))
                    } else {
                        Ok(())
                    }
                },
                async |_, _| {
                    attempts += 1;
                    Ok(ok())
                },
            )
            .await
            .unwrap_err();
            assert_eq!(attempts, (fault + 1) / 2);
            assert_eq!(err.to_string(), "changed route");
        }
        let mut attempts = 0;
        let err = compare(
            DEST,
            &[Probe::Control, Probe::Relay],
            || Ok(()),
            async |_, _| {
                attempts += 1;
                Err(io::Error::other("invalid socket pair"))
            },
        )
        .await
        .unwrap_err();
        assert_eq!(attempts, 1);
        assert_eq!(err.to_string(), "invalid socket pair");
    }

    #[cfg(feature = "packet-check")]
    #[tokio::test]
    async fn cleanup_error_survives_a_failed_post_check() {
        let mut initial = true;
        let err = compare(
            DEST,
            &[Probe::Reference],
            || {
                if std::mem::take(&mut initial) {
                    Ok(())
                } else {
                    Err(io::Error::other("conflict"))
                }
            },
            async |_, _| Err(io::Error::other("cleanup incomplete")),
        )
        .await
        .unwrap_err();
        assert_eq!(err.to_string(), "cleanup incomplete (post-check: conflict)");
        let single = compare(DEST, &[Probe::Reference], || Ok(()), async |_, _| Ok(ok()))
            .await
            .unwrap();
        assert!(!single.contains("Same selected CDN address"));
        assert!(single.contains("Driver removed"));
    }

    #[cfg(feature = "packet-check")]
    #[tokio::test]
    async fn one_reference_and_no_reuse_across_runs() {
        for order in [
            [Probe::Control, Probe::Relay, Probe::Reference],
            [Probe::Reference, Probe::Relay, Probe::Control],
        ] {
            let mut observed = Vec::new();
            let report = compare(
                DEST,
                &order,
                || Ok(()),
                async |probe, dest| {
                    assert_eq!(dest, DEST);
                    observed.push(probe);
                    Ok(ok())
                },
            )
            .await
            .unwrap();
            assert_eq!(observed, order);
            assert_eq!(report.matches("SHA-256 verified").count(), 3);
            assert_eq!(report.matches("Reference").count(), 1);
        }
    }
}
