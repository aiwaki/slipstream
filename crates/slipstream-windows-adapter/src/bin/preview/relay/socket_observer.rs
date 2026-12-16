//! Passive TCP counters. Only the app-owned media check enables per-read
//! tracing. A private gateway trial can also sample during silence at
//! complete record boundaries, or at a partial read deadline.
//! No payloads, addresses or socket option changes.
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

pub(super) struct Observed<'a> {
    reader: ReadHalf<'a>,
    trace: Option<Box<Trace<'a>>>,
    #[cfg(feature = "media-engine")]
    gateway: Option<(&'a std::sync::Mutex<super::Progress>, u8)>,
    #[cfg(feature = "media-engine")]
    timer: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<'a> Observed<'a> {
    pub(super) fn new(reader: ReadHalf<'a>, output: Option<&'a OnceLock<Report>>) -> Self {
        Self {
            reader,
            #[cfg(feature = "media-engine")]
            gateway: None,
            #[cfg(feature = "media-engine")]
            timer: None,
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
    pub(super) fn watch_gateway(mut self, progress: &'a std::sync::Mutex<super::Progress>) -> Self {
        self.gateway = Some((progress, 2));
        self
    }

    // Poll the real read first, even when both wakers fire together. This
    // observation never completes a read or starts a second socket read.
    #[cfg(feature = "media-engine")]
    fn pending_gateway(&mut self, cx: &mut Context<'_>) {
        use std::future::Future;
        let Some((progress, remaining)) = self.gateway else {
            return;
        };
        let mut p = progress.lock().unwrap();
        if p.client_done
            || p.upload_failed
            || p.delivering
            || p.downstream.bytes < 16 * 1024
            || p.downstream.progress_bytes() != p.downstream.bytes
        {
            self.timer = None;
            return;
        }
        // An accepted upload prefix can move this observation back. No
        // changes to the relay's own idle or partial record deadlines.
        let last = p.last_transfer();
        let interval = std::time::Duration::from_secs(3);
        let due = last + interval;
        let timer = self
            .timer
            .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(due)));
        if p.quiet.is_none() && timer.deadline() != due {
            timer.as_mut().reset(due);
        }
        if timer.as_mut().poll(cx).is_pending() {
            return;
        }
        if p.quiet.is_none() {
            let sample = Snapshot::sample(last.into_std(), &self.reader);
            p.quiet = Some(sample.report("quiet"));
            if remaining == 1 {
                self.gateway = None;
                self.timer = None;
                return;
            }
            self.gateway = Some((progress, remaining - 1));
        }
        // A later upload can invalidate the first sample without causing
        // the pending read to wake. Recheck the clock, never the socket,
        // while the sample still describes this pause.
        timer.as_mut().reset(tokio::time::Instant::now() + interval);
        let _ = timer.as_mut().poll(cx);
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
        if result.is_pending() {
            this.pending_gateway(cx);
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
