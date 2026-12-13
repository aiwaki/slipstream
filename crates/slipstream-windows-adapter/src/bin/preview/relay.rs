//! HTTP/1.1 control plane on a browser-owned socket. CONNECT transfers opaque
//! bytes. There is no certificate store, interception or replay after a 200.
use super::{
    adaptive::{Learning, Outcome, Transport},
    geph::Geph,
    records,
};
use slipstream_core::routing_policy::{
    bundled_policy_v1, classify_route_policy, RouteClass, RoutePolicyResult, RoutingPolicyTables,
    StrategySet,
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
const RECORD_GAP: Duration = Duration::from_secs(12);
const LOCAL_HELLO_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Default, serde::Serialize)]
struct Stats {
    opened: u64,
    active: u64,
    received: u64,
    failed: u64,
    unsupported: u64,
    local: u64,
    switches: u64,
    geph: u64,
    geph_enabled: bool,
    last_error: Option<&'static str>,
}

pub(super) struct Session {
    origin: String,
    prefix: String,
    tables: RoutingPolicyTables,
    stats: Mutex<Stats>,
    learning: Mutex<Learning>,
    geph: Option<Geph>,
}

#[derive(Debug, PartialEq)]
enum Request {
    Page,
    Status,
    Icon,
    Connect(RoutePolicyResult),
    Reject(&'static str),
    NotFound,
}

impl Session {
    pub(super) fn new(local: SocketAddr, token: &str, geph: Option<Geph>) -> Self {
        Self {
            origin: local.to_string(),
            prefix: format!("/{token}/"),
            tables: bundled_policy_v1(),
            stats: Mutex::new(Stats {
                geph_enabled: geph.is_some(),
                ..Stats::default()
            }),
            learning: Mutex::default(),
            geph,
        }
    }

    pub(super) fn error(&self, reason: &'static str) {
        let mut stats = self.stats.lock().unwrap();
        stats.last_error = Some(reason);
        if matches!(reason, "target" | "policy" | "geph_off") {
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
        let protected = policy.service_group.is_protected_local_bypass();
        match (policy.route_class, policy.strategy_set) {
            (RouteClass::GeoExit, StrategySet::Geph) if !protected => {
                if self.geph.is_some() {
                    Request::Connect(policy)
                } else {
                    Request::Reject("geph_off")
                }
            }
            (RouteClass::LocalBypass, StrategySet::FakeOnly) if protected => {
                Request::Connect(policy)
            }
            (RouteClass::DirectFirst, StrategySet::DirectFirst) => Request::Connect(policy),
            (RouteClass::DirectPassthrough, StrategySet::Direct)
            | (RouteClass::Unknown, StrategySet::General)
                if !protected =>
            {
                Request::Connect(policy)
            }
            _ => Request::Reject("policy"),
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
            Some(Request::Connect(policy)) => {
                let result = if policy.route_class == RouteClass::GeoExit {
                    match &self.geph {
                        Some(geph) => geph.connect(&policy.host, &self.tables).await,
                        None => Err("geph_off"),
                    }
                } else {
                    let peers = self.learning.lock().unwrap().peers(&policy, Instant::now());
                    super::connect::connect(&policy, peers).await
                };
                match result {
                    Ok(remote) => self.tunnel(socket, remote, &policy).await,
                    Err(why) => {
                        #[cfg(test)]
                        eprintln!("reject {:?} {why}", policy.service_group);
                        self.reject(&mut socket, why).await
                    }
                }
            }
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
            "policy" | "target" | "geph_off" => "403 Forbidden",
            "timeout" => "504 Gateway Timeout",
            _ => "502 Bad Gateway",
        };
        respond(socket, status, "text/plain", reason.as_bytes()).await;
    }

    async fn tunnel(
        &self,
        mut client: TcpStream,
        mut remote: TcpStream,
        policy: &RoutePolicyResult,
    ) {
        let attempt = self.learning.lock().unwrap().begin(policy, Instant::now());
        let cap = attempt.and_then(|a| a.mode.cap());
        if policy.route_class == RouteClass::LocalBypass && cap.is_none() {
            return self.reject(&mut client, "policy").await;
        }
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
            if policy.route_class == RouteClass::GeoExit {
                stats.geph += 1;
            } else if cap.is_some() {
                stats.local += 1;
            }
        }
        if cap.is_some() {
            let _ = remote.set_nodelay(true);
        }
        let (mut cr, cw) = client.split();
        let peer = remote.peer_addr().ok();
        let (sr, mut sw) = remote.split();
        let started = Instant::now();
        let progress = Mutex::new(Progress {
            first_byte: if policy.route_class == RouteClass::LocalBypass {
                LOCAL_HELLO_TIMEOUT
            } else {
                RECORD_GAP
            },
            ..Progress::default()
        });
        let upload = async {
            if let Some(cap) = cap {
                // Browsers can drop an unused preconnection without sending TLS.
                let Some(flight) = timeout(
                    IO_TIMEOUT,
                    records::first_record(&mut cr, &policy.host, cap),
                )
                .await??
                else {
                    progress.lock().unwrap().client_done = true;
                    return sw.shutdown().await;
                };
                progress.lock().unwrap().record(false);
                let result =
                    timeout(IO_TIMEOUT, records::write_flight(&mut sw, &flight, cap)).await?;
                if result.is_err() {
                    progress.lock().unwrap().upload_failed = true;
                    return result;
                }
            }
            pump(
                cr,
                sw,
                |_| {
                    progress.lock().unwrap().record(false);
                    false
                },
                |_| progress.lock().unwrap().client_done = true,
            )
            .await
        };
        let download = pump(
            sr,
            cw,
            |bytes| {
                self.stats.lock().unwrap().received += bytes.len() as u64;
                let mut p = progress.lock().unwrap();
                p.record(true);
                if let Some(attempt) = attempt {
                    let before = p.downstream.bytes;
                    p.downstream.record(bytes);
                    // Remember a live large transfer before an HTTP/2 session
                    // closes. No HTTP or application result is inferred.
                    const PROGRESS: u64 = 256 * 1024;
                    if before < PROGRESS && p.downstream.bytes >= PROGRESS {
                        if let Some(peer) = peer {
                            self.learning.lock().unwrap().progressing(
                                policy,
                                attempt,
                                Instant::now(),
                                peer,
                            );
                        }
                    }
                }
                p.downstream.truncated()
            },
            |failed| {
                let mut p = progress.lock().unwrap();
                p.server_first = !p.client_done;
                p.server_failed = failed;
            },
        );
        let result = tokio::select! {
            result=async{tokio::try_join!(upload,download)}=>result.map(|_|()),
            _=watch(&progress)=>Err(io::ErrorKind::TimedOut.into()),
        };
        self.stats.lock().unwrap().active -= 1;
        let p = progress.lock().unwrap();
        let timed_out = result
            .as_ref()
            .is_err_and(|e| e.kind() == io::ErrorKind::TimedOut);
        let outcome = p.outcome(timed_out);
        if let Some(attempt) = attempt {
            if self.learning.lock().unwrap().finish(
                policy,
                attempt,
                outcome,
                Instant::now(),
                Transport {
                    received: p.downstream.bytes,
                    elapsed: started.elapsed(),
                    peer,
                },
            ) {
                self.stats.lock().unwrap().switches += 1;
            }
        }
        // Keep a client cancellation separate from an upstream failure. In
        // particular a failed write to the browser must not train a bad route.
        if timed_out {
            self.error("timeout");
        } else if outcome == Outcome::Failure
            || (result.is_err() && !p.client_done && p.server_first)
        {
            self.error("transfer");
        }
        #[cfg(test)]
        if let Err(e) = result {
            eprintln!(
                "tunnel ended: {:?}, server_first={} client_done={} feedback={outcome:?}",
                e.kind(),
                p.server_first,
                p.client_done
            );
        }
    }
}

// Limit time waiting for the first downstream byte, then expire only when
// both directions go idle. A large download need not keep uploading bytes.
struct Progress {
    first_byte: Duration,
    last: Instant,
    waiting: Option<Instant>,
    replied: bool,
    client_done: bool,
    upload_failed: bool,
    server_first: bool,
    server_failed: bool,
    downstream: records::Downstream,
}
impl Default for Progress {
    fn default() -> Self {
        Self {
            first_byte: RECORD_GAP,
            last: Instant::now(),
            waiting: None,
            replied: false,
            client_done: false,
            upload_failed: false,
            server_first: false,
            server_failed: false,
            downstream: records::Downstream::default(),
        }
    }
}
impl Progress {
    fn outcome(&self, timed_out: bool) -> Outcome {
        if !self.replied && self.waiting.is_none() {
            return Outcome::Ignore;
        }
        if self.upload_failed
            || (timed_out
                && (self.waiting.is_some() || self.downstream.truncated())
                && !self.client_done)
            || (self.server_first
                && (self.server_failed || self.downstream.truncated() || !self.replied))
            || self.downstream.alert_first
        {
            return Outcome::Failure;
        }
        if self.downstream.bytes >= 32768 {
            return Outcome::Progress;
        }
        if self.server_first {
            Outcome::ShortClose
        } else {
            Outcome::Ignore
        }
    }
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
            .map_or(self.last + Duration::from_secs(300), |t| {
                t + self.first_byte
            })
    }
}

async fn watch(progress: &Mutex<Progress>) {
    loop {
        let deadline = progress.lock().unwrap().deadline();
        if deadline <= Instant::now() {
            return;
        }
        tokio::time::sleep_until(deadline.min(Instant::now() + LOCAL_HELLO_TIMEOUT)).await;
    }
}

async fn pump(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    mut sent: impl FnMut(&[u8]) -> bool,
    input_closed: impl FnOnce(bool),
) -> io::Result<()> {
    let mut buffer = vec![0; 16384];
    let mut incomplete = false;
    loop {
        // Bound silence *inside* a record only. Backpressure from a slow
        // browser is governed by the separate writer deadline. At a record
        // boundary, idle WebSockets retain their normal idle allowance.
        let read = reader.read(&mut buffer);
        let result = if incomplete {
            timeout(RECORD_GAP, read)
                .await
                .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
        } else {
            read.await
        };
        let n = match result {
            Err(error) => {
                input_closed(true);
                return Err(error);
            }
            Ok(n) => n,
        };
        if n == 0 {
            input_closed(false);
            return writer.shutdown().await;
        }
        timeout(IO_TIMEOUT, writer.write_all(&buffer[..n])).await??;
        incomplete = sent(&buffer[..n]);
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
