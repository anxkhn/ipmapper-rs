//! Small, strict HTTP/1.1 JSON service for internal IP lookups.
//!
//! One request per connection, a fixed pool of worker threads fed through a
//! bounded queue, 5 second socket timeouts, a 64 KiB body cap and a 1000-IP
//! batch cap. Submitted addresses are never logged.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::lookup::IpLookup;
use crate::util::to_compact_json;

pub const MAX_BODY_BYTES: usize = 64 * 1024;
pub const MAX_BATCH_SIZE: usize = 1000;
pub const MAX_TARGET_LEN: usize = 256;
pub const MAX_HEADER_BYTES: usize = 16 * 1024;
pub const SOCKET_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_WORKERS: usize = 16;

/// Validate a literal IPv4/IPv6 address: no zone IDs, CIDR suffixes,
/// whitespace or control characters.
pub fn validate_literal_ip(raw: &str) -> Option<IpAddr> {
    if raw.is_empty()
        || raw.len() > 64
        || raw.chars().any(|c| c.is_whitespace() || c.is_control() || c == '%' || c == '/')
    {
        return None;
    }
    raw.parse().ok()
}

#[derive(Default)]
struct Stats {
    requests: AtomicU64,
    lookups: AtomicU64,
    errors: AtomicU64,
}

impl Stats {
    fn record(&self, lookups: u64, error: bool) {
        self.requests.fetch_add(1, Ordering::Relaxed);
        self.lookups.fetch_add(lookups, Ordering::Relaxed);
        if error {
            self.errors.fetch_add(1, Ordering::Relaxed);
        }
    }
}

struct Shared {
    engine: IpLookup,
    started: Instant,
    stats: Stats,
}

struct Response {
    status: u16,
    body: String,
}

fn reply(status: u16, body: Value) -> Response {
    Response { status, body: to_compact_json(&body) }
}

fn error(status: u16, msg: &str) -> Response {
    reply(status, json!({ "error": msg }))
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        411 => "Length Required",
        413 => "Payload Too Large",
        414 => "URI Too Long",
        415 => "Unsupported Media Type",
        431 => "Request Header Fields Too Large",
        _ => "Internal Server Error",
    }
}

fn percent_decode(s: &str, plus_as_space: bool) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                let hex = std::str::from_utf8(&b[i + 1..i + 3])
                    .ok()
                    .filter(|h| h.bytes().all(|c| c.is_ascii_hexdigit()))
                    .and_then(|h| u8::from_str_radix(h, 16).ok());
                match hex {
                    Some(v) => {
                        out.push(v);
                        i += 3;
                    }
                    None => {
                        out.push(b'%');
                        i += 1;
                    }
                }
            }
            b'+' if plus_as_space => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parsed request head.
struct Request {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
}

impl Request {
    fn header_values(&self, name: &str) -> Vec<&str> {
        self.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str()).collect()
    }
}

enum HeadError {
    Io,
    TooLarge,
    Malformed,
}

fn read_line_capped<R: BufRead>(r: &mut R, budget: &mut usize) -> Result<String, HeadError> {
    let mut line = Vec::new();
    let n = r.by_ref().take(*budget as u64 + 1).read_until(b'\n', &mut line).map_err(|_| HeadError::Io)?;
    if n == 0 {
        return Err(HeadError::Io);
    }
    if n > *budget {
        return Err(HeadError::TooLarge);
    }
    *budget -= n;
    if !line.ends_with(b"\n") {
        return Err(HeadError::Malformed);
    }
    while matches!(line.last(), Some(b'\n' | b'\r')) {
        line.pop();
    }
    String::from_utf8(line).map_err(|_| HeadError::Malformed)
}

fn read_head<R: BufRead>(r: &mut R) -> Result<Request, HeadError> {
    let mut budget = MAX_HEADER_BYTES;
    let line = read_line_capped(r, &mut budget)?;
    let mut parts = line.split(' ');
    let (Some(method), Some(target), Some(version), None) = (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(HeadError::Malformed);
    };
    if !version.starts_with("HTTP/1.") || method.is_empty() || target.is_empty() {
        return Err(HeadError::Malformed);
    }
    let mut headers = Vec::new();
    loop {
        let h = read_line_capped(r, &mut budget)?;
        if h.is_empty() {
            break;
        }
        let (k, v) = h.split_once(':').ok_or(HeadError::Malformed)?;
        if k.is_empty() || k.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(HeadError::Malformed);
        }
        headers.push((k.to_string(), v.trim().to_string()));
        if headers.len() > 100 {
            return Err(HeadError::TooLarge);
        }
    }
    Ok(Request { method: method.to_string(), target: target.to_string(), headers })
}

fn single_lookup(shared: &Shared, raw: &str) -> Response {
    match validate_literal_ip(raw) {
        Some(_) => {
            shared.stats.record(1, false);
            reply(200, serde_json::to_value(shared.engine.lookup(raw)).expect("serializable"))
        }
        None => {
            shared.stats.record(0, true);
            error(400, "Invalid IP address")
        }
    }
}

fn split_target(target: &str) -> (&str, &str) {
    let target = target.split_once('#').map_or(target, |(a, _)| a);
    target.split_once('?').unwrap_or((target, ""))
}

fn normalize_path(path: &str) -> &str {
    let p = path.trim_end_matches('/');
    if p.is_empty() {
        "/"
    } else {
        p
    }
}

fn handle_get(shared: &Shared, req: &Request) -> Response {
    if req.target.len() > MAX_TARGET_LEN {
        shared.stats.record(0, true);
        return error(414, "Request URI too long");
    }
    let (path, query) = split_target(&req.target);
    let path = normalize_path(path);
    match path {
        "/health" => {
            shared.stats.record(0, false);
            reply(
                200,
                json!({
                    "status": "ok",
                    "version": env!("CARGO_PKG_VERSION"),
                    "loaded": true,
                    "source": shared.engine.source().as_str(),
                }),
            )
        }
        "/stats" => {
            shared.stats.record(0, false);
            let idx = shared.engine.index();
            let uptime = (shared.started.elapsed().as_secs_f64() * 10.0).round() / 10.0;
            reply(
                200,
                json!({
                    "uptime_seconds": uptime,
                    "source": shared.engine.source().as_str(),
                    "ipv4_runs": idx.ipv4_runs(),
                    "ipv6_runs": idx.ipv6_runs(),
                    "requests": shared.stats.requests.load(Ordering::Relaxed),
                    "lookups": shared.stats.lookups.load(Ordering::Relaxed),
                    "errors": shared.stats.errors.load(Ordering::Relaxed),
                }),
            )
        }
        "/lookup" => {
            let params: Vec<(String, String)> = query
                .split('&')
                .filter(|s| !s.is_empty())
                .map(|kv| {
                    let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
                    (percent_decode(k, true), percent_decode(v, true))
                })
                .collect();
            match params.as_slice() {
                [(k, v)] if k == "ip" => single_lookup(shared, v),
                _ => {
                    shared.stats.record(0, true);
                    error(400, "Expected single 'ip' query parameter")
                }
            }
        }
        p if p.starts_with("/lookup/") => single_lookup(shared, &percent_decode(&p["/lookup/".len()..], false)),
        _ => {
            shared.stats.record(0, true);
            error(404, "Not found")
        }
    }
}

fn handle_post<R: Read>(shared: &Shared, req: &Request, body: &mut R) -> Response {
    let fail = |status, msg| {
        shared.stats.record(0, true);
        error(status, msg)
    };
    let (path, _) = split_target(&req.target);
    if normalize_path(path) != "/batch" {
        return fail(404, "Not found");
    }
    if !req.header_values("transfer-encoding").is_empty() {
        return fail(400, "Transfer-Encoding not supported");
    }
    let cl = req.header_values("content-length");
    if cl.len() != 1 {
        return fail(411, "Single Content-Length header required");
    }
    if cl[0].is_empty() || !cl[0].bytes().all(|b| b.is_ascii_digit()) {
        return fail(400, "Invalid Content-Length");
    }
    let Ok(length) = cl[0].parse::<usize>() else {
        return fail(400, "Invalid Content-Length");
    };
    if length > MAX_BODY_BYTES {
        return fail(413, "Request body too large");
    }
    let ctype = req
        .header_values("content-type")
        .first()
        .map(|v| v.split(';').next().unwrap_or("").trim().to_ascii_lowercase());
    if ctype.as_deref() != Some("application/json") {
        return fail(415, "Content-Type must be application/json");
    }
    let mut raw = vec![0u8; length];
    if body.read_exact(&mut raw).is_err() {
        return fail(400, "Invalid JSON body");
    }
    let Ok(payload) = serde_json::from_slice::<Value>(&raw) else {
        return fail(400, "Invalid JSON body");
    };
    let ips = match payload.get("ips") {
        Some(Value::Array(a)) if a.len() <= MAX_BATCH_SIZE => a,
        _ => return fail(400, "Expected JSON object with 'ips' list (max 1000)"),
    };
    let mut validated = Vec::with_capacity(ips.len());
    for item in ips {
        match item.as_str().filter(|s| validate_literal_ip(s).is_some()) {
            Some(s) => validated.push(s),
            None => return fail(400, "Batch contains an invalid IP address"),
        }
    }
    let results = shared.engine.lookup_batch(&validated, None);
    shared.stats.record(validated.len() as u64, false);
    reply(200, json!({ "results": results }))
}

fn write_response(stream: &mut TcpStream, resp: &Response) -> io::Result<()> {
    let head = format!(
        "HTTP/1.1 {} {}\r\nServer: ipmapper-rs/{}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        resp.status,
        reason(resp.status),
        env!("CARGO_PKG_VERSION"),
        resp.body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(resp.body.as_bytes())?;
    stream.flush()
}

/// Reader that enforces one deadline across all reads, so a client trickling
/// bytes cannot hold a worker longer than [`SOCKET_TIMEOUT`] in total.
struct DeadlineReader {
    stream: TcpStream,
    deadline: Instant,
}

impl Read for DeadlineReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.stream.set_read_timeout(Some(left))?;
        self.stream.read(buf)
    }
}

fn handle_connection(shared: &Shared, mut stream: TcpStream) {
    let _ = stream.set_write_timeout(Some(SOCKET_TIMEOUT));
    let _ = stream.set_nodelay(true);
    let Ok(read_half) = stream.try_clone() else { return };
    let mut reader = BufReader::new(DeadlineReader { stream: read_half, deadline: Instant::now() + SOCKET_TIMEOUT });
    let resp = match read_head(&mut reader) {
        Ok(req) => match req.method.as_str() {
            "GET" => handle_get(shared, &req),
            "POST" => handle_post(shared, &req, &mut reader),
            _ => {
                shared.stats.record(0, true);
                error(405, "Method not allowed")
            }
        },
        Err(HeadError::Io) => return,
        Err(HeadError::TooLarge) => {
            shared.stats.record(0, true);
            error(431, "Request headers too large")
        }
        Err(HeadError::Malformed) => {
            shared.stats.record(0, true);
            error(400, "Malformed request")
        }
    };
    let _ = write_response(&mut stream, &resp);
    let _ = stream.shutdown(std::net::Shutdown::Write);
}

/// A bound, preloaded server. Call [`Server::run`] to serve until
/// [`ServerHandle::shutdown`] or process exit.
pub struct Server {
    listener: TcpListener,
    shared: Arc<Shared>,
    workers: usize,
    stop: Arc<AtomicBool>,
}

/// Stops a running server from another thread.
#[derive(Clone)]
pub struct ServerHandle {
    stop: Arc<AtomicBool>,
    addr: SocketAddr,
}

impl ServerHandle {
    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::SeqCst);
        let wake = match self.addr {
            SocketAddr::V4(v4) if v4.ip().is_unspecified() => {
                SocketAddr::from(([127, 0, 0, 1], v4.port()))
            }
            SocketAddr::V6(v6) if v6.ip().is_unspecified() => {
                SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], v6.port()))
            }
            other => other,
        };
        let _ = TcpStream::connect_timeout(&wake, Duration::from_secs(1));
    }
}

impl Server {
    /// Bind `addr` with a ready lookup engine and `workers` threads.
    pub fn bind(addr: impl ToSocketAddrs, engine: IpLookup, workers: usize) -> io::Result<Self> {
        let listener = TcpListener::bind(addr)?;
        Ok(Self {
            listener,
            shared: Arc::new(Shared { engine, started: Instant::now(), stats: Stats::default() }),
            workers: workers.max(1),
            stop: Arc::new(AtomicBool::new(false)),
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub fn handle(&self) -> io::Result<ServerHandle> {
        Ok(ServerHandle { stop: self.stop.clone(), addr: self.local_addr()? })
    }

    pub fn engine(&self) -> &IpLookup {
        &self.shared.engine
    }

    /// Accept connections until shut down. Blocks the calling thread.
    pub fn run(self) -> io::Result<()> {
        let (tx, rx): (SyncSender<TcpStream>, Receiver<TcpStream>) = sync_channel(self.workers * 4);
        let rx = Arc::new(Mutex::new(rx));
        let pool: Vec<JoinHandle<()>> = (0..self.workers)
            .map(|_| {
                let rx = rx.clone();
                let shared = self.shared.clone();
                thread::spawn(move || loop {
                    let next = rx.lock().map(|r| r.recv());
                    match next {
                        Ok(Ok(stream)) => handle_connection(&shared, stream),
                        _ => break,
                    }
                })
            })
            .collect();

        for conn in self.listener.incoming() {
            if self.stop.load(Ordering::SeqCst) {
                break;
            }
            match conn {
                Ok(stream) => match tx.try_send(stream) {
                    Ok(()) => {}
                    Err(std::sync::mpsc::TrySendError::Full(_)) => {}
                    Err(std::sync::mpsc::TrySendError::Disconnected(_)) => break,
                },
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => thread::sleep(Duration::from_millis(10)),
            }
        }
        drop(tx);
        for h in pool {
            let _ = h.join();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn start() -> (ServerHandle, SocketAddr, JoinHandle<()>) {
        let server = Server::bind("127.0.0.1:0", IpLookup::bundled().unwrap(), 4).unwrap();
        let addr = server.local_addr().unwrap();
        let handle = server.handle().unwrap();
        let t = thread::spawn(move || server.run().unwrap());
        (handle, addr, t)
    }

    fn send(addr: SocketAddr, raw: &str) -> (u16, String, Value) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(raw.as_bytes()).unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        let status = out[9..12].parse().unwrap();
        let (head, body) = out.split_once("\r\n\r\n").unwrap();
        (status, head.to_string(), serde_json::from_str(body).unwrap())
    }

    fn get(addr: SocketAddr, path: &str) -> (u16, String, Value) {
        send(addr, &format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n"))
    }

    fn post(addr: SocketAddr, body: &str) -> (u16, Value) {
        let (s, _, v) = send(
            addr,
            &format!(
                "POST /batch HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        );
        (s, v)
    }

    #[test]
    fn literal_validation() {
        assert!(validate_literal_ip("8.8.8.8").is_some());
        assert!(validate_literal_ip("::ffff:8.8.8.8").is_some());
        for bad in ["", " 8.8.8.8", "8.8.8.8/32", "fe80::1%en0", "08.8.8.8", "1.2.3", "x"] {
            assert!(validate_literal_ip(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn decode() {
        assert_eq!(percent_decode("2001%3Adb8%3A%3A1", false), "2001:db8::1");
        assert_eq!(percent_decode("a+b%", true), "a b%");
        assert_eq!(percent_decode("%zz%4", false), "%zz%4");
    }

    #[test]
    fn endpoints() {
        let (h, addr, t) = start();

        let (s, head, v) = get(addr, "/lookup/8.8.8.8");
        assert_eq!(s, 200);
        assert!(head.contains("X-Content-Type-Options: nosniff"));
        assert_eq!(v["country_code"], "US");

        let (s, _, v) = get(addr, "/lookup?ip=2001%3A4860%3A4860%3A%3A8888");
        assert_eq!((s, v["country_code"].as_str()), (200, Some("US")));

        assert_eq!(get(addr, "/lookup/not-an-ip").0, 400);
        assert_eq!(get(addr, "/lookup/8.8.8.8%2F32").0, 400);
        assert_eq!(get(addr, "/lookup?ip=1.1.1.1&ip=8.8.8.8").0, 400);
        assert_eq!(get(addr, "/nope").0, 404);
        assert_eq!(get(addr, &format!("/lookup/{}", "1".repeat(300))).0, 414);
        assert_eq!(get(addr, "/health").2["source"], "bundled");

        let (s, v) = post(addr, r#"{"ips":["1.1.1.1","::ffff:8.8.8.8"]}"#);
        assert_eq!(s, 200);
        assert_eq!(v["results"][0]["country_code"], "AU");
        assert_eq!(v["results"][1]["country_code"], "US");
        assert_eq!(post(addr, r#"{"ips":["1.1.1.1", 5]}"#).0, 400);
        assert_eq!(post(addr, r#"{"ips":"1.1.1.1"}"#).0, 400);
        assert_eq!(post(addr, "{").0, 400);
        let many: Vec<String> = (0..1001).map(|_| "\"1.1.1.1\"".to_string()).collect();
        assert_eq!(post(addr, &format!("{{\"ips\":[{}]}}", many.join(","))).0, 400);

        let big = send(addr, "POST /batch HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 70000\r\n\r\n");
        assert_eq!(big.0, 413);
        let te = send(addr, "POST /batch HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n");
        assert_eq!(te.0, 400);
        let ct = send(addr, "POST /batch HTTP/1.1\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\n{}");
        assert_eq!(ct.0, 415);
        assert_eq!(send(addr, "POST /batch HTTP/1.1\r\nContent-Type: application/json\r\n\r\n").0, 411);

        let stats = get(addr, "/stats").2;
        assert!(stats["lookups"].as_u64().unwrap() >= 4);
        assert!(stats["errors"].as_u64().unwrap() >= 8);

        h.shutdown();
        t.join().unwrap();
    }
}
