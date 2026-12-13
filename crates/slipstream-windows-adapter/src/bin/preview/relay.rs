//! HTTP/1.1 control plane on a browser-owned socket. CONNECT transfers opaque
//! bytes. There is no certificate store, interception or replay after a 200.
use slipstream_core::routing_policy::{
    bundled_policy_v1, classify_route_policy, RouteClass, RoutingPolicyTables,
};
use slipstream_windows_adapter::packet_adapter::is_canonical_policy_host;
use std::{io, net::SocketAddr, sync::Mutex, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    time::{timeout, Instant},
};

const MAX_HEADER: usize = 16 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Default, serde::Serialize)]
struct Stats {
    opened: u64,
    active: u64,
    received: u64,
    failed: u64,
    unsupported: u64,
    last_error: Option<&'static str>,
}

pub(super) struct Session {
    origin: String,
    prefix: String,
    tables: RoutingPolicyTables,
    stats: Mutex<Stats>,
}

#[derive(Debug, PartialEq)]
enum Request {
    Page,
    Status,
    Icon,
    Connect(String),
    Reject(&'static str),
    NotFound,
}

impl Session {
    pub(super) fn new(local: SocketAddr, token: &str) -> Self {
        Self {
            origin: local.to_string(),
            prefix: format!("/{token}/"),
            tables: bundled_policy_v1(),
            stats: Mutex::default(),
        }
    }

    pub(super) fn error(&self, reason: &'static str) {
        let mut stats = self.stats.lock().unwrap();
        stats.last_error = Some(reason);
        if matches!(reason, "target" | "policy") {
            stats.unsupported += 1;
        } else {
            stats.failed += 1;
        }
    }

    fn parse(&self, bytes: &[u8]) -> Option<Request> {
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut req = httparse::Request::new(&mut headers);
        if req.parse(bytes).ok()? != httparse::Status::Complete(bytes.len())
            || req.version != Some(1)
        {
            return None;
        }
        let path = req.path?;
        let mut hosts = req
            .headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case("host"));
        let host = std::str::from_utf8(hosts.next()?.value).ok()?;
        if hosts.next().is_some()
            || req.headers.iter().any(|h| {
                h.name.eq_ignore_ascii_case("transfer-encoding")
                    || h.name.eq_ignore_ascii_case("content-length")
            })
        {
            return None;
        }
        match req.method? {
            "GET" if host == self.origin => Some(match path.strip_prefix(&self.prefix) {
                Some("") => Request::Page,
                Some("status.json") => Request::Status,
                Some("mark.png") => Request::Icon,
                _ => Request::NotFound,
            }),
            "CONNECT" if path.eq_ignore_ascii_case(host) => Some(self.route(path)),
            "CONNECT" => None,
            _ => Some(Request::NotFound),
        }
    }

    fn route(&self, authority: &str) -> Request {
        let Some(host) = authority.strip_suffix(":443") else {
            return Request::Reject("target");
        };
        let host = host.to_ascii_lowercase();
        if !is_canonical_policy_host(&host)
            || host.ends_with(".localhost")
            || host.ends_with(".local")
            || host.ends_with(".home.arpa")
            || host
                .rsplit('.')
                .next()
                .is_none_or(|tld| !tld.bytes().any(|b| b.is_ascii_alphabetic()))
        {
            return Request::Reject("target");
        }
        let policy = classify_route_policy(&host, &self.tables);
        if policy.service_group.is_protected_local_bypass() {
            return Request::Reject("policy");
        }
        match policy.route_class {
            RouteClass::GeoExit | RouteClass::LocalBypass => Request::Reject("policy"),
            RouteClass::DirectPassthrough | RouteClass::DirectFirst | RouteClass::Unknown => {
                Request::Connect(host)
            }
        }
    }

    pub(super) async fn handle(&self, mut socket: TcpStream) {
        let request = match timeout(Duration::from_secs(8), read_header(&mut socket)).await {
            Ok(Ok(bytes)) => self.parse(&bytes),
            _ => return,
        };
        match request {
            Some(Request::Page) => {
                respond(
                    &mut socket,
                    "200 OK",
                    "text/html; charset=utf-8",
                    include_bytes!("index.html"),
                )
                .await
            }
            Some(Request::Icon) => {
                respond(
                    &mut socket,
                    "200 OK",
                    "image/png",
                    include_bytes!("../../../../../app-tauri/src-tauri/icons/64x64.png"),
                )
                .await
            }
            Some(Request::Status) => {
                let bytes = serde_json::to_vec(&*self.stats.lock().unwrap()).unwrap();
                respond(&mut socket, "200 OK", "application/json", &bytes).await;
            }
            Some(Request::Connect(host)) => match super::connect::connect(&host).await {
                Ok(remote) => self.tunnel(socket, remote).await,
                Err(why) => self.reject(&mut socket, why).await,
            },
            Some(Request::Reject(reason)) => self.reject(&mut socket, reason).await,
            Some(Request::NotFound) => {
                respond(&mut socket, "404 Not Found", "text/plain", b"").await
            }
            None => respond(&mut socket, "400 Bad Request", "text/plain", b"").await,
        }
    }

    async fn reject(&self, socket: &mut TcpStream, reason: &'static str) {
        self.error(reason);
        let status = match reason {
            "policy" | "target" => "403 Forbidden",
            "timeout" => "504 Gateway Timeout",
            _ => "502 Bad Gateway",
        };
        respond(socket, status, "text/plain", reason.as_bytes()).await;
    }

    async fn tunnel(&self, mut client: TcpStream, mut remote: TcpStream) {
        if !matches!(
            timeout(
                IO_TIMEOUT,
                client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            )
            .await,
            Ok(Ok(()))
        ) {
            return;
        }
        {
            let mut stats = self.stats.lock().unwrap();
            stats.opened += 1;
            stats.active += 1;
        }
        let (cr, cw) = client.split();
        let (sr, sw) = remote.split();
        let progress = Mutex::new(Progress::default());
        let upload = pump(cr, sw, |_| progress.lock().unwrap().record(false));
        let download = pump(sr, cw, |n| {
            self.stats.lock().unwrap().received += n as u64;
            progress.lock().unwrap().record(true);
        });
        let result = tokio::select! {
            result=async{tokio::try_join!(upload,download)}=>result.map(|_|()),
            _=watch(&progress)=>Err(io::ErrorKind::TimedOut.into()),
        };
        self.stats.lock().unwrap().active -= 1;
        if let Err(e) = result {
            self.error(if e.kind() == io::ErrorKind::TimedOut {
                "timeout"
            } else {
                "transfer"
            });
        }
    }
}

// Limit time waiting for the first downstream byte, then expire only when
// both directions go idle. A large download need not keep uploading bytes.
struct Progress {
    last: Instant,
    waiting: Option<Instant>,
    replied: bool,
}
impl Default for Progress {
    fn default() -> Self {
        Self {
            last: Instant::now(),
            waiting: None,
            replied: false,
        }
    }
}
impl Progress {
    fn record(&mut self, downstream: bool) {
        self.last = Instant::now();
        if downstream {
            self.replied = true;
            self.waiting = None;
        } else if !self.replied {
            self.waiting.get_or_insert(self.last);
        }
    }
    fn deadline(&self) -> Instant {
        self.waiting
            .map_or(self.last + Duration::from_secs(300), |t| t + IO_TIMEOUT)
    }
}

async fn watch(progress: &Mutex<Progress>) {
    loop {
        let deadline = progress.lock().unwrap().deadline();
        if deadline <= Instant::now() {
            return;
        }
        tokio::time::sleep_until(deadline.min(Instant::now() + IO_TIMEOUT)).await;
    }
}

async fn pump(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    mut sent: impl FnMut(usize),
) -> io::Result<()> {
    let mut buffer = vec![0; 16384];
    loop {
        let n = reader.read(&mut buffer).await?;
        if n == 0 {
            return writer.shutdown().await;
        }
        timeout(IO_TIMEOUT, writer.write_all(&buffer[..n])).await??;
        sent(n);
    }
}

async fn read_header(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(1024);
    let mut buffer = [0; 1024];
    while bytes.len() < MAX_HEADER {
        let offset = bytes.len().saturating_sub(3);
        let cap = buffer.len().min(MAX_HEADER - bytes.len());
        let n = stream.read(&mut buffer[..cap]).await?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        bytes.extend_from_slice(&buffer[..n]);
        if bytes[offset..].windows(4).any(|s| s == b"\r\n\r\n") {
            break;
        }
    }
    Ok(bytes)
}

async fn respond(stream: &mut TcpStream, status: &str, mime: &str, body: &[u8]) {
    let header=format!("HTTP/1.1 {status}\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'\r\n\r\n",body.len());
    let _ = timeout(IO_TIMEOUT, async {
        stream.write_all(header.as_bytes()).await?;
        stream.write_all(body).await?;
        stream.shutdown().await
    })
    .await;
}

#[cfg(test)]
mod tests;
