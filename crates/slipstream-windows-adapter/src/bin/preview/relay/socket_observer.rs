//! Passive TCP counters for one app-owned media check. No payloads,
//! addresses or socket option changes. Never enabled in a routing session.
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

struct Snapshot {
    at_ms: u128,
    queued: Result<u32, i32>,
    info: TCP_INFO_v0,
    error: i32,
    returned: u32,
}
impl Snapshot {
    fn sample(start: Instant, reader: &ReadHalf<'_>) -> Self {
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

    fn report(&self, point: &str) -> String {
        let queued = match self.queued {
            Ok(q) => q.to_string(),
            Err(e) => format!("wsa_{e}"),
        };
        let prefix = format!("TCP {point} ms={} queued={queued}", self.at_ms);
        if self.error != 0 || self.returned as usize != size_of::<TCP_INFO_v0>() {
            return format!(
                "{prefix} info_error={} info_size={}/{}",
                self.error,
                self.returned,
                size_of::<TCP_INFO_v0>()
            );
        }
        let i = &self.info;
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

struct Trace<'a> {
    start: Instant,
    read: u64,
    last: Option<Snapshot>,
    output: &'a OnceLock<String>,
}

pub(super) struct Observed<'a> {
    reader: ReadHalf<'a>,
    trace: Option<Box<Trace<'a>>>,
}

impl<'a> Observed<'a> {
    pub(super) fn new(reader: ReadHalf<'a>, output: Option<&'a OnceLock<String>>) -> Self {
        Self {
            reader,
            trace: output.map(|output| {
                Box::new(Trace {
                    start: Instant::now(),
                    read: 0,
                    last: None,
                    output,
                })
            }),
        }
    }
}

impl AsyncRead for Observed<'_> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let Self { reader, trace } = self.get_mut();
        let before = buf.filled().len();
        let result = Pin::new(&mut *reader).poll_read(cx, buf);
        if let Some(trace) = trace {
            if matches!(result, Poll::Ready(Ok(()))) && buf.filled().len() > before {
                trace.read += (buf.filled().len() - before) as u64;
                trace.last = Some(Snapshot::sample(trace.start, reader));
            }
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
        let _ = trace.output.set(format!(
            "{last}\n{} read={}",
            end.report("reader_end"),
            trace.read
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
