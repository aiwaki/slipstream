//! Passive TCP counters. Only the app-owned media check enables per-read
//! tracing. Private gateway sessions can also sample during silence at
//! complete record boundaries, or at a partial read deadline.
//! No payloads, addresses or socket option changes.
#[cfg(feature = "media-engine")]
use super::{TrialPath, GATEWAY_START_LIMIT};
use std::{
    io,
    mem::size_of,
    os::windows::io::AsRawSocket,
    pin::Pin,
    ptr::{addr_of, addr_of_mut, null_mut},
    sync::OnceLock,
    task::{Context, Poll},
    time::Instant,
};
use tokio::{
    io::{AsyncRead, ReadBuf},
    net::tcp::ReadHalf,
};
use windows_sys::Win32::Networking::WinSock::{
    ioctlsocket, TCP_INFO_v0, WSAGetLastError, WSAIoctl, FIONREAD, SIO_TCP_INFO, SOCKET,
};

pub(crate) struct Snapshot {
    at_ms: u128,
    queued: Result<u32, i32>,
    info: TCP_INFO_v0,
    error: i32,
    returned: u32,
}
impl Snapshot {
    pub(crate) fn sample(start: Instant, reader: &ReadHalf<'_>) -> Self {
        let at_ms = start.elapsed().as_millis();
        let sock = reader.as_ref().as_raw_socket() as SOCKET;
        let mut amount = 0u32;
        // SAFETY: reader retains the socket. Both synchronous calls use stack
        // buffers of the SDK's exact win32 widths, and no completion callback.
        let queued = unsafe {
            if ioctlsocket(sock, FIONREAD, &mut amount) == 0 {
                Ok(amount)
            } else {
                Err(WSAGetLastError())
            }
        };
        let version = 0u32;
        let mut info = TCP_INFO_v0::default();
        let mut returned = 0u32;
        let error = unsafe {
            if WSAIoctl(
                sock,
                SIO_TCP_INFO,
                addr_of!(version).cast(),
                size_of::<u32>() as u32,
                addr_of_mut!(info).cast(),
                size_of::<TCP_INFO_v0>() as u32,
                &mut returned,
                null_mut(),
                None,
            ) == 0
            {
                0
            } else {
                WSAGetLastError()
            }
        };
        Self {
            at_ms,
            queued,
            info,
            error,
            returned,
        }
    }

    pub(crate) fn validated_info(&self) -> Option<&TCP_INFO_v0> {
        (self.error == 0 && self.returned as usize == size_of::<TCP_INFO_v0>())
            .then_some(&self.info)
    }

    pub(crate) fn report(&self, point: &str) -> String {
        let queued = match self.queued {
            Ok(q) => q.to_string(),
            Err(e) => format!("wsa_{e}"),
        };
        let prefix = format!("TCP {point} ms={} queued={queued}", self.at_ms);
        let Some(i) = self.validated_info() else {
            return format!(
                "{prefix} info_error={} info_size={}/{}",
                self.error,
                self.returned,
                size_of::<TCP_INFO_v0>()
            );
        };
        // A stalled reply and an unacknowledged client write can both
        // leave the receive queue empty. Keep the two directions separate.
        format!(
            "{prefix} bytes_in={} rcv_wnd={} rcv_buf={} reordered={} state={} \
             bytes_out={} unacked={} retrans_bytes={} tcp_timeouts={}",
            i.BytesIn,
            i.RcvWnd,
            i.RcvBuf,
            i.BytesReordered,
            i.State,
            i.BytesOut,
            i.BytesInFlight,
            i.BytesRetrans,
            i.TimeoutEpisodes
        )
    }
}

pub(crate) struct Report {
    pub(super) counters: String,
    pub(super) read_error: Option<io::ErrorKind>,
}

// Dropping the reader on a relay deadline is neither a socket timeout nor
// an EOF. Never print the error message, which could contain peer details.
#[derive(Clone, Copy)]
enum ReadEnd {
    Unobserved,
    Eof,
    Error(io::ErrorKind, Option<i32>),
}

impl ReadEnd {
    fn describe(self) -> (String, Option<io::ErrorKind>) {
        match self {
            Self::Unobserved => ("unobserved".into(), None),
            Self::Eof => ("eof".into(), None),
            Self::Error(kind, Some(code)) => (format!("{kind:?} os_code={code}"), Some(kind)),
            Self::Error(kind, None) => (format!("{kind:?}"), Some(kind)),
        }
    }
}

struct Trace<'a> {
    start: Instant,
    read: u64,
    last: Option<Snapshot>,
    terminal: ReadEnd,
    output: &'a OnceLock<Report>,
}

// The first part of a desktop gateway response can end on a perfectly
// valid TLS boundary while an outstanding write is repeatedly retransmitted.
// These are connection counters, never packet or application contents.
#[cfg(feature = "media-engine")]
#[derive(Clone, Copy, Debug)]
struct Outstanding {
    sent: u64,
    reordered: u32,
    bytes: u32,
    retransmitted: u32,
    at: tokio::time::Instant,
}

#[cfg(feature = "media-engine")]
impl Outstanding {
    fn completed_upload(p: &super::Progress) -> bool {
        p.partial_upload.is_none() && p.last > p.last_reply
    }

    fn in_flight<'a>(p: &super::Progress, sample: &'a Snapshot) -> Option<&'a TCP_INFO_v0> {
        let info = sample.validated_info()?;
        if sample.queued != Ok(0)
            || info.State != windows_sys::Win32::Networking::WinSock::TCPSTATE_ESTABLISHED
            || info.SndWnd == 0
            || info.RcvWnd == 0
            || info.BytesInFlight == 0
            || info.BytesIn != p.read_bytes
            || p.read_bytes != p.downstream.bytes
            || !(16384..32768).contains(&p.read_bytes)
            || !Self::completed_upload(p)
        {
            return None;
        }
        Some(info)
    }

    fn from_snapshot(
        p: &super::Progress,
        sample: &Snapshot,
        at: tokio::time::Instant,
    ) -> Option<Self> {
        let info = Self::in_flight(p, sample)?;
        if info.TimeoutEpisodes == 0 || info.BytesRetrans < info.BytesInFlight {
            return None;
        }
        Some(Self {
            sent: info.BytesOut,
            reordered: info.BytesReordered,
            bytes: info.BytesInFlight,
            retransmitted: info.BytesRetrans,
            at,
        })
    }
    fn confirms(self, next: Self) -> bool {
        // On Windows the total sent includes repeated transmissions.
        // A new byte in either direction makes the comparison inconclusive.
        let extra = next.retransmitted.saturating_sub(self.retransmitted);
        next.at >= self.at + super::DISCORD_PROGRESS_GAP
            && extra >= self.bytes
            && next.sent.checked_sub(self.sent) == Some(u64::from(extra))
            && next.reordered == self.reordered
            && next.bytes == self.bytes
    }
}

#[cfg(feature = "media-engine")]
enum FollowUp {
    Recheck,
    Confirm(Outstanding),
}

#[cfg(feature = "media-engine")]
struct GatewayWatch<'a> {
    progress: &'a std::sync::Mutex<super::Progress>,
    remaining: u8,
    path: TrialPath,
    opened: tokio::time::Instant,
    pending: Option<FollowUp>,
    timer: Option<Pin<Box<tokio::time::Sleep>>>,
}

#[cfg(feature = "media-engine")]
impl GatewayWatch<'_> {
    fn sample(
        &mut self,
        p: &mut super::Progress,
        sample: &Snapshot,
        now: tokio::time::Instant,
    ) -> bool {
        // Use the same clock for both samples. An upload at 25 s
        // can put the first check before 30 s and the second after.
        // Only an initial reply can qualify beyond 30 s. Outstanding
        // also requires a completed upload since that reply.
        let age = now.saturating_duration_since(self.opened);
        let check = (self.path == TrialPath::OuterGateway || self.path.paired_gateway())
            && (age < super::IO_TIMEOUT
                || (age < GATEWAY_START_LIMIT
                    && p.last_reply >= self.opened
                    && p.last_reply - self.opened <= super::DISCORD_PROGRESS_GAP));
        let next = check
            .then(|| Outstanding::from_snapshot(p, sample, now))
            .flatten();
        if p.quiet.is_none() {
            self.remaining -= 1;
            // A paired upload can still be waiting for its first TCP timeout.
            // An early observation never counts as evidence of a stall.
            self.pending = match next {
                Some(first) => Some(FollowUp::Confirm(first)),
                None if self.remaining > 0
                    && self.path.paired_gateway()
                    && check
                    && Outstanding::in_flight(p, sample).is_some() =>
                {
                    Some(FollowUp::Recheck)
                }
                None => None,
            };
            p.quiet = Some(sample.report("quiet"));
        } else {
            match (self.pending.take(), next) {
                (Some(FollowUp::Recheck), Some(first)) => {
                    // Charge the extra confirmation only if we need it.
                    // A recovered upload leaves a check for the next pause.
                    self.remaining -= 1;
                    self.pending = Some(FollowUp::Confirm(first));
                }
                (Some(FollowUp::Confirm(first)), Some(last)) if first.confirms(last) => {
                    p.ack_stall = Some((first.bytes, last.retransmitted - first.retransmitted));
                    return true;
                }
                _ => {}
            }
        }
        false
    }

    fn poll(&mut self, cx: &mut Context<'_>, snapshot: impl FnOnce(Instant) -> Snapshot) -> bool {
        use std::future::Future;
        let mut p = self.progress.lock().unwrap();
        // The paired client can stay connected for hours. Retire the
        // sampler at the startup limit, including on an idle WebSocket.
        if self.path.paired_gateway()
            && (self.opened.elapsed() >= GATEWAY_START_LIMIT || p.downstream.bytes >= 32768)
        {
            self.remaining = 0;
            self.pending = None;
            self.timer = None;
            return false;
        }
        if p.client_done
            || p.upload_failed
            || p.delivering
            || p.downstream.bytes < 16 * 1024
            || p.downstream.progress_bytes() != p.downstream.bytes
        {
            self.pending = None;
            self.timer = None;
            return false;
        }
        // New inbound bytes or an accepted upload invalidate the comparison.
        if p.quiet.is_none() {
            self.pending = None;
        }
        if self.remaining == 0 && self.pending.is_none() {
            self.timer = None;
            return false;
        }
        let interval = std::time::Duration::from_secs(3);
        let last = p.last_transfer();
        let due = last + interval;
        // A quiet reply or an unfinished write cannot prove a stalled upload.
        // Keep waking to notice the next write, but save the paired client's
        // two checks for uploads we can actually compare. Passive trial
        // diagnostics still record silence in either direction.
        let eligible = !self.path.paired_gateway() || Outstanding::completed_upload(&p);
        let timer = self
            .timer
            .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(due)));
        if eligible && p.quiet.is_none() && timer.deadline() != due {
            timer.as_mut().reset(due);
        }
        if timer.as_mut().poll(cx).is_pending() {
            return false;
        }
        if eligible && (p.quiet.is_none() || self.pending.is_some()) {
            let sample = snapshot(last.into_std());
            #[cfg(test)]
            let sample = ACK_SAMPLES
                .try_with(|n| {
                    let mut next = tests::stalled_upload();
                    if let Some(index) = n.get() {
                        let extra = index * 139;
                        next.info.BytesRetrans += extra;
                        next.info.BytesOut += u64::from(extra);
                        n.set(Some(index + 1));
                    } else {
                        // Outstanding data before the first retransmission.
                        next.info.BytesOut -= u64::from(next.info.BytesRetrans);
                        next.info.BytesRetrans = 0;
                        next.info.TimeoutEpisodes = 0;
                        n.set(Some(0));
                    }
                    next
                })
                .unwrap_or(sample);
            if self.sample(&mut p, &sample, tokio::time::Instant::now()) {
                return true;
            }
        }
        // Wake to notice a later upload even if the read is still pending.
        // At most one extra sample per outstanding candidate. Never sample
        // again on an unchanged idle connection.
        if self.remaining != 0 || self.pending.is_some() {
            let wake = match self.pending {
                Some(FollowUp::Confirm(first)) => first.at + super::DISCORD_PROGRESS_GAP,
                _ => tokio::time::Instant::now() + interval,
            };
            let timer = self.timer.as_mut().unwrap();
            timer.as_mut().reset(wake);
            let _ = timer.as_mut().poll(cx);
        } else {
            self.timer = None;
        }
        false
    }
}

pub(super) struct Observed<'a> {
    reader: ReadHalf<'a>,
    trace: Option<Box<Trace<'a>>>,
    #[cfg(feature = "media-engine")]
    gateway: Option<Box<GatewayWatch<'a>>>,
}

impl<'a> Observed<'a> {
    pub(super) fn new(reader: ReadHalf<'a>, output: Option<&'a OnceLock<Report>>) -> Self {
        Self {
            reader,
            #[cfg(feature = "media-engine")]
            gateway: None,
            trace: output.map(|output| {
                Box::new(Trace {
                    start: Instant::now(),
                    read: 0,
                    last: None,
                    terminal: ReadEnd::Unobserved,
                    output,
                })
            }),
        }
    }

    #[cfg(feature = "media-engine")]
    pub(super) fn watch_gateway(
        mut self,
        progress: &'a std::sync::Mutex<super::Progress>,
        path: TrialPath,
        opened: tokio::time::Instant,
    ) -> Self {
        self.gateway = Some(Box::new(GatewayWatch {
            progress,
            remaining: 2,
            path,
            opened,
            pending: None,
            timer: None,
        }));
        self
    }
}

impl AsyncRead for Observed<'_> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let Self { reader, trace, .. } = this;
        let before = buf.filled().len();
        let result = Pin::new(&mut *reader).poll_read(cx, buf);
        if let Some(trace) = trace {
            match &result {
                Poll::Ready(Ok(())) if buf.filled().len() > before => {
                    trace.read += (buf.filled().len() - before) as u64;
                    trace.last = Some(Snapshot::sample(trace.start, reader));
                }
                Poll::Ready(Ok(())) if buf.remaining() > 0 => trace.terminal = ReadEnd::Eof,
                Poll::Ready(Err(error)) => {
                    trace.terminal = ReadEnd::Error(error.kind(), error.raw_os_error());
                }
                _ => {}
            }
        }
        #[cfg(feature = "media-engine")]
        if result.is_pending()
            && this
                .gateway
                .as_mut()
                .is_some_and(|watch| watch.poll(cx, |last| Snapshot::sample(last, reader)))
        {
            // A real byte, EOF or socket error always wins. No second read.
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        result
    }
}

impl Drop for Observed<'_> {
    fn drop(&mut self) {
        // The socket is still alive even when the outer deadline cancels
        // the pump. The owner prints only after the check has failed.
        let Some(trace) = &self.trace else { return };
        let end = Snapshot::sample(trace.start, &self.reader);
        let last = trace
            .last
            .as_ref()
            .map(|s| s.report("last_data"))
            .unwrap_or_else(|| "TCP no_data".into());
        let (terminal, read_error) = trace.terminal.describe();
        // A rise in TCP_INFO.BytesIn doesn't establish that another read
        // would succeed. Check the nonblocking socket independently of the
        // runtime's readiness cache only after the diagnostic stops reading.
        // Keep this separate from the relay's actual terminal read result.
        let peek = match trace.terminal {
            ReadEnd::Unobserved => {
                let socket = socket2::SockRef::from(self.reader.as_ref());
                match socket.peek(&mut [std::mem::MaybeUninit::uninit()]) {
                    Ok(0) => "eof".to_owned(),
                    Ok(_) => "readable".to_owned(),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => "would_block".to_owned(),
                    Err(e) => format!("error_{:?}", e.kind()),
                }
            }
            ReadEnd::Eof | ReadEnd::Error(..) => "skipped".to_owned(),
        };
        let _ = trace.output.set(Report {
            counters: format!(
                "{last}\n{} end_peek={peek} socket_end={terminal} read={}",
                end.report("reader_end"),
                trace.read
            ),
            read_error,
        });
    }
}

// Only override TCP counters inside the scoped loopback relay. Reads,
// timers, progress, failure accounting and subsequent opens remain real.
#[cfg(all(test, feature = "media-engine"))]
tokio::task_local! {
    pub(super) static ACK_SAMPLES: std::cell::Cell<Option<u32>>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn winsock_timeout_is_distinct_from_relay_cancellation() {
        let kind = io::ErrorKind::TimedOut;
        assert_eq!(
            ReadEnd::Error(kind, Some(10060)).describe(),
            ("TimedOut os_code=10060".into(), Some(kind))
        );
        assert_eq!(
            ReadEnd::Error(kind, None).describe(),
            ("TimedOut".into(), Some(kind))
        );
        assert_eq!(ReadEnd::Unobserved.describe(), ("unobserved".into(), None));
    }

    #[cfg(feature = "media-engine")]
    pub(super) fn stalled_upload() -> Snapshot {
        Snapshot {
            at_ms: 3012,
            queued: Ok(0),
            info: TCP_INFO_v0 {
                State: windows_sys::Win32::Networking::WinSock::TCPSTATE_ESTABLISHED,
                SndWnd: 65535,
                RcvWnd: 65535,
                BytesReordered: 1497,
                BytesIn: 21711,
                BytesOut: 4828,
                BytesInFlight: 139,
                BytesRetrans: 556,
                TimeoutEpisodes: 1,
                ..Default::default()
            },
            error: 0,
            returned: size_of::<TCP_INFO_v0>() as u32,
        }
    }

    #[cfg(feature = "media-engine")]
    #[tokio::test]
    async fn paired_gateway_saves_ack_checks_until_a_completed_upload() {
        use super::super::{Progress, DISCORD_PROGRESS_GAP};
        use std::{future::poll_fn, time::Duration};
        use tokio::time::{sleep_until, Instant};

        // Drive an elapsed quiet timer without sleeping or querying Winsock.
        // Even a skipped check must rearm it to notice later uploads.
        async fn quiet(watch: &mut GatewayWatch<'_>, expect_sample: bool) {
            let due = watch.progress.lock().unwrap().last_transfer() + Duration::from_secs(3);
            assert!(due <= Instant::now());
            watch.timer = Some(Box::pin(sleep_until(due)));
            poll_fn(|cx| {
                assert!(!watch.poll(cx, |_| {
                    assert!(expect_sample, "sampled before a complete upload");
                    stalled_upload()
                }));
                if watch.timer.as_ref().unwrap().deadline() > due {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
        }

        for path in [TrialPath::PairedGateway, TrialPath::PairedOuterGateway] {
            let opened = Instant::now() - Duration::from_secs(18);
            let progress = std::sync::Mutex::new(Progress::default());
            let mut watch = GatewayWatch {
                progress: &progress,
                remaining: 2,
                path,
                opened,
                pending: None,
                timer: None,
            };
            for (seconds, size) in [(0, 16384u16), (4, 5317)] {
                {
                    let mut p = progress.lock().unwrap();
                    let [hi, lo] = size.to_be_bytes();
                    p.downstream.record(&[23, 3, 3, hi, lo]);
                    p.downstream.record(&vec![1; usize::from(size)]);
                    p.read_bytes = p.downstream.bytes;
                    p.record(true);
                    p.last = opened + Duration::from_secs(seconds);
                    p.last_reply = p.last;
                }
                quiet(&mut watch, false).await;
            }
            {
                let mut p = progress.lock().unwrap();
                p.record(false);
                p.last = opened + Duration::from_secs(8);
                p.partial_upload = Some((1, p.last));
            }
            quiet(&mut watch, false).await;
            assert_eq!(watch.remaining, 2);
            {
                let mut p = progress.lock().unwrap();
                p.partial_upload = None;
                p.record(false);
                p.last = opened + Duration::from_secs(12);
            }
            quiet(&mut watch, true).await;
            assert_eq!(watch.remaining, 1);
            let Some(FollowUp::Confirm(first)) = watch.pending else {
                panic!("expected a qualifying sample");
            };
            let mut retry = stalled_upload();
            retry.info.BytesOut += 139;
            retry.info.BytesRetrans += 139;
            let mut p = progress.lock().unwrap();
            assert!(p.ack_stall.is_none());
            assert!(watch.sample(&mut p, &retry, first.at + DISCORD_PROGRESS_GAP));
            assert_eq!(p.ack_stall, Some((139, 139)));
        }
    }

    #[cfg(feature = "media-engine")]
    #[test]
    fn gateway_diagnostics_only_check_a_late_upload_after_an_initial_reply() {
        use super::super::{Progress, DISCORD_PROGRESS_GAP};
        use std::time::Duration;
        let check = |outer: bool, reply_ms, delay_ms, retry: bool| {
            // Synthetic complete records with the byte total and timing
            // of session 154. No packet contents or real clock sleeps.
            let mut p = Progress {
                read_bytes: 21679,
                ..Default::default()
            };
            p.downstream.record(&[23, 3, 3, 64, 0]);
            p.downstream.record(&[1; 16384]);
            p.downstream.record(&[23, 3, 3, 20, 165]);
            p.downstream.record(&[1; 5285]);
            assert_eq!(p.downstream.progress_bytes(), p.read_bytes);
            p.record(true);
            let start = p.last_reply - Duration::from_millis(reply_ms);
            p.last = p.last_reply + Duration::from_millis(delay_ms);
            let first = p.last + Duration::from_millis(3014);
            let progress = std::sync::Mutex::new(p);
            let mut watch = GatewayWatch {
                progress: &progress,
                remaining: 1,
                path: if outer {
                    TrialPath::OuterGateway
                } else {
                    TrialPath::EligibleGateway
                },
                opened: start,
                pending: None,
                timer: None,
            };
            let mut p = progress.lock().unwrap();
            let mut s = stalled_upload();
            s.info.BytesIn = 21679;
            s.info.BytesOut = 4611;
            assert!(!watch.sample(&mut p, &s, first));
            assert!(p.ack_stall.is_none());
            if watch.pending.is_none() {
                return false;
            }
            if retry {
                s.info.BytesRetrans += 139;
                s.info.BytesOut += 139;
            }
            watch.sample(&mut p, &s, first + DISCORD_PROGRESS_GAP)
        };
        assert!(check(true, 900, 35991, true));
        assert!(!check(false, 900, 35991, true)); // passive non-outer
        assert!(!check(true, 900, 35991, false)); // no retransmission
        assert!(!check(true, 5001, 35991, true)); // later reply

        // Session 163 sent more bytes 25.233 s after its initial reply.
        // One quiet sample can precede 30 s while confirmation follows it.
        assert!(check(true, 900, 25233, true));
        assert!(!check(true, 900, 25233, false));
        assert!(!check(false, 900, 25233, true));
        assert!(!check(true, 5001, 25233, true));
        assert!(check(true, 4000, 29999, true));
        // An established connection with a later reply retains the
        // original 30 s cutoff, even with a qualifying first sample.
        assert!(check(true, 6000, 15985, true));
        assert!(!check(true, 6000, 15986, true));
        // A quiet sample just before, at and just after the old boundary.
        for delay in [26085, 26086, 26087] {
            assert!(check(true, 900, delay, true));
        }
        assert!(check(true, 5000, 30000, true));
        assert!(!check(true, 900, 51086, true)); // second sample at 60 s
        assert!(!check(true, 900, 57000, true)); // first sample too late
    }

    #[cfg(feature = "media-engine")]
    fn complete_gateway_reply() -> super::super::Progress {
        use super::super::Progress;
        let mut p = Progress {
            read_bytes: 21711,
            ..Default::default()
        };
        p.downstream.record(&[23, 3, 3, 64, 0]);
        p.downstream.record(&[1; 16384]);
        p.downstream.record(&[23, 3, 3, 20, 197]);
        p.downstream.record(&[1; 5317]);
        assert_eq!(p.downstream.progress_bytes(), 21711);
        p.record(true);
        p
    }

    #[cfg(feature = "media-engine")]
    #[test]
    fn paired_gateway_late_ack_needs_two_fresh_samples_within_the_original_budget() {
        use super::super::DISCORD_PROGRESS_GAP;
        use std::time::Duration;
        for path in [TrialPath::PairedGateway, TrialPath::PairedOuterGateway] {
            for retry in [false, true] {
                let mut p = complete_gateway_reply();
                let opened = p.last_reply;
                p.last += Duration::from_secs(1);
                let now = p.last + Duration::from_secs(3);
                let progress = std::sync::Mutex::new(p);
                let mut watch = GatewayWatch {
                    progress: &progress,
                    remaining: 2,
                    path,
                    opened,
                    pending: None,
                    timer: None,
                };
                let mut p = progress.lock().unwrap();
                let mut early = stalled_upload();
                early.info.BytesRetrans = if retry { 138 } else { 0 };
                early.info.TimeoutEpisodes = u32::from(retry);
                assert!(!watch.sample(&mut p, &early, now));
                assert!(matches!(watch.pending, Some(FollowUp::Recheck)));
                assert_eq!(watch.remaining, 1);
                let later = now + Duration::from_secs(3);
                let mut next = stalled_upload();
                if !retry {
                    next.info.BytesInFlight = 0;
                }
                assert!(!watch.sample(&mut p, &next, later));
                assert!(p.ack_stall.is_none());
                let mut candidate = later;
                if !retry {
                    // ACK arrived without application data. No more samples
                    // until another upload, which still gets its own check.
                    assert!(watch.pending.is_none());
                    assert!(p.quiet.is_some());
                    assert_eq!(watch.remaining, 1);
                    p.record(false);
                    p.last = later + Duration::from_secs(1);
                    candidate = p.last + Duration::from_secs(3);
                    assert!(!watch.sample(&mut p, &stalled_upload(), candidate));
                }
                assert_eq!(watch.remaining, 0);
                assert!(matches!(watch.pending, Some(FollowUp::Confirm(_))));
                let mut last = stalled_upload();
                last.info.BytesOut += 139;
                last.info.BytesRetrans += 139;
                assert!(watch.sample(&mut p, &last, candidate + DISCORD_PROGRESS_GAP));
                assert_eq!(p.ack_stall, Some((139, 139)));
            }
        }
    }

    #[cfg(feature = "media-engine")]
    #[test]
    fn paired_gateway_late_ack_skips_idle_or_inconclusive_counters_and_passive_paths() {
        let mut p = complete_gateway_reply();
        let opened = p.last_reply;
        p.last += std::time::Duration::from_secs(1);
        let now = p.last + std::time::Duration::from_secs(3);
        let progress = std::sync::Mutex::new(p);
        let mut watch = GatewayWatch {
            progress: &progress,
            remaining: 2,
            path: TrialPath::PairedGateway,
            opened,
            pending: None,
            timer: None,
        };
        let mut p = progress.lock().unwrap();
        for change in [
            |s: &mut Snapshot| s.info.BytesInFlight = 0,
            |s: &mut Snapshot| s.info.BytesIn += 1,
            |s: &mut Snapshot| s.info.SndWnd = 0,
            |s: &mut Snapshot| s.queued = Ok(1),
            |s: &mut Snapshot| s.queued = Err(10045),
            |s: &mut Snapshot| s.returned = 0,
        ] {
            let mut s = stalled_upload();
            s.info.TimeoutEpisodes = 0;
            change(&mut s);
            p.quiet = None;
            watch.remaining = 2;
            assert!(!watch.sample(&mut p, &s, now));
            assert!(watch.pending.is_none());
        }
        for path in [TrialPath::OuterGateway, TrialPath::EligibleGateway] {
            let mut s = stalled_upload();
            s.info.TimeoutEpisodes = 0;
            p.quiet = None;
            watch.path = path;
            watch.remaining = 2;
            assert!(!watch.sample(&mut p, &s, now));
            assert!(watch.pending.is_none());
        }
    }

    #[cfg(feature = "media-engine")]
    #[test]
    fn gateway_diagnostics_only_expire_repeated_stalled_uploads() {
        use super::super::DISCORD_PROGRESS_GAP;
        let snapshot = stalled_upload;
        let now = tokio::time::Instant::now();
        let mut p = complete_gateway_reply();
        assert!(Outstanding::from_snapshot(&p, &snapshot(), now).is_none());
        p.last_reply -= DISCORD_PROGRESS_GAP;
        for reject in [
            |s: &mut Snapshot| s.queued = Err(10045),
            |s: &mut Snapshot| s.queued = Ok(1),
            |s: &mut Snapshot| s.returned = 0,
            |s: &mut Snapshot| s.error = 10045,
            |s: &mut Snapshot| s.info.State = 0,
            |s: &mut Snapshot| s.info.SndWnd = 0,
            |s: &mut Snapshot| s.info.RcvWnd = 0,
            |s: &mut Snapshot| s.info.TimeoutEpisodes = 0,
            |s: &mut Snapshot| s.info.BytesInFlight = 0,
            |s: &mut Snapshot| s.info.BytesRetrans = 138,
            |s: &mut Snapshot| s.info.BytesIn += 1,
        ] {
            let mut s = snapshot();
            reject(&mut s);
            assert!(Outstanding::from_snapshot(&p, &s, now).is_none());
        }
        let first = Outstanding::from_snapshot(&p, &snapshot(), now).unwrap();
        let repeated = Outstanding {
            at: first.at + DISCORD_PROGRESS_GAP,
            retransmitted: 695,
            sent: 4967,
            ..first
        };
        assert!(first.confirms(repeated));
        assert!(!first.confirms(Outstanding {
            sent: first.sent,
            ..repeated
        }));
        assert!(!first.confirms(Outstanding {
            sent: first.sent - 1,
            ..repeated
        }));
        assert!(!first.confirms(Outstanding {
            reordered: 2994,
            ..repeated
        }));
        assert!(!first.confirms(Outstanding {
            at: first.at,
            ..repeated
        }));
        assert!(!first.confirms(Outstanding {
            sent: repeated.sent + 1,
            ..repeated
        }));
        assert!(!first.confirms(Outstanding {
            bytes: first.bytes - 1,
            ..repeated
        }));
        assert!(!first.confirms(Outstanding {
            retransmitted: 694,
            ..repeated
        }));
        assert!(!first.confirms(Outstanding {
            retransmitted: 0,
            ..repeated
        }));
        let progress = std::sync::Mutex::new(p);
        let mut watch = GatewayWatch {
            progress: &progress,
            remaining: 3,
            path: TrialPath::EligibleGateway,
            opened: now,
            pending: None,
            timer: None,
        };
        let mut p = progress.lock().unwrap();
        assert!(!watch.sample(&mut p, &snapshot(), now));
        assert!(watch.pending.is_none());
        p.record(false);
        watch.path = TrialPath::OuterGateway;
        watch.opened = now - super::super::IO_TIMEOUT;
        assert!(!watch.sample(&mut p, &snapshot(), now));
        assert!(watch.pending.is_none());
        p.record(false);
        watch.opened = now;
        assert!(!watch.sample(&mut p, &snapshot(), now));
        let mut retry = snapshot();
        retry.info.BytesRetrans += 139;
        retry.info.BytesOut += 139;
        assert!(watch.sample(&mut p, &retry, now + DISCORD_PROGRESS_GAP));
        assert_eq!(p.ack_stall, Some((139, 139)));
    }

    #[test]
    fn snapshot_separates_unacked_writes_from_missing_tcp_info() {
        let mut sample = Snapshot {
            at_ms: 10,
            queued: Ok(0),
            info: TCP_INFO_v0 {
                BytesIn: 24_572,
                BytesOut: 601,
                BytesInFlight: 134,
                BytesRetrans: 804,
                TimeoutEpisodes: 2,
                ..Default::default()
            },
            error: 0,
            returned: size_of::<TCP_INFO_v0>() as u32,
        };
        let report = sample.report("reader_end");
        assert!(report.contains("queued=0 bytes_in=24572 "));
        assert!(report.ends_with("bytes_out=601 unacked=134 retrans_bytes=804 tcp_timeouts=2"));

        sample.returned = 0;
        assert!(!sample.report("reader_end").contains("unacked="));
        sample.returned = size_of::<TCP_INFO_v0>() as u32;
        sample.error = 10045;
        let unavailable = sample.report("reader_end");
        assert!(unavailable.contains("info_error=10045 "));
        assert!(!unavailable.contains("bytes_out="));
    }
}
