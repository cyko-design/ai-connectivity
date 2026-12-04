//! One-shot, synthetic-only IPv4 loopback callback transport. Never opens a browser.
use super::*;
use std::{
    collections::{HashMap, HashSet},
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, TryLockError, Weak,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
const MAX_HEADERS: usize = 8192;
const MAX_TARGET: usize = 2048;
const READ_LIMIT: Duration = Duration::from_secs(2);
const POLL: Duration = Duration::from_millis(10);
type Owner = Weak<Mutex<Option<FixtureEngine>>>;

pub(super) struct Bound(TcpListener);
pub(super) struct Service {
    pub addr: SocketAddr,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}
impl Drop for Service {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            // Terminal transitions can originate in the callback worker itself.
            if worker.thread().id() != thread::current().id() {
                let _ = worker.join();
            }
        }
    }
}
impl Bound {
    pub fn bind() -> Result<Self, Failure> {
        let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
            .map_err(|_| Failure::Unavailable)?;
        listener
            .set_nonblocking(true)
            .map_err(|_| Failure::Unavailable)?;
        Ok(Self(listener))
    }
    pub fn redirect(&self) -> Result<String, Failure> {
        let addr = self.0.local_addr().map_err(|_| Failure::Unavailable)?;
        Ok(format!("http://{addr}/auth/callback"))
    }
    pub fn start(self, owner: Owner, id: String, deadline: Instant) -> Result<Service, Failure> {
        let addr = self.0.local_addr().map_err(|_| Failure::Unavailable)?;
        let stop = Arc::new(AtomicBool::new(false));
        let signal = Arc::clone(&stop);
        let worker = thread::Builder::new()
            .name("siwc-fixture-callback".into())
            .spawn(move || serve(self.0, owner, id, addr, deadline, signal))
            .map_err(|_| Failure::Unavailable)?;
        Ok(Service {
            addr,
            stop,
            worker: Some(worker),
        })
    }
}

fn allowed_origin(origin: &str, addr: SocketAddr) -> bool {
    origin == format!("http://{addr}") || origin == "https://auth.openai.com"
}
fn decode(input: &str) -> Result<String, Failure> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err(Failure::InvalidCallback);
                }
                let digit = |b| match b {
                    b'0'..=b'9' => Some(b - b'0'),
                    b'a'..=b'f' => Some(b - b'a' + 10),
                    b'A'..=b'F' => Some(b - b'A' + 10),
                    _ => None,
                };
                let hi = digit(bytes[i + 1]).ok_or(Failure::InvalidCallback)?;
                let lo = digit(bytes[i + 2]).ok_or(Failure::InvalidCallback)?;
                i += 2;
                hi * 16 + lo
            }
            b'+' => b' ',
            b => b,
        };
        if b < 32 || b == 127 {
            return Err(Failure::InvalidCallback);
        }
        out.push(b);
        i += 1;
    }
    String::from_utf8(out).map_err(|_| Failure::InvalidCallback)
}
// Origin/Host validation constrains the request target; it does not attest a remote provider.
fn parse(bytes: &[u8], addr: SocketAddr, peer: SocketAddr) -> Result<Callback, Failure> {
    parse_mode(bytes, addr, peer, false)
}
fn parse_mode(
    bytes: &[u8],
    addr: SocketAddr,
    peer: SocketAddr,
    live: bool,
) -> Result<Callback, Failure> {
    if addr.ip() != Ipv4Addr::LOCALHOST
        || peer.ip() != Ipv4Addr::LOCALHOST
        || bytes.len() > MAX_HEADERS
        || !bytes.ends_with(b"\r\n\r\n")
    {
        return Err(Failure::InvalidCallback);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| Failure::InvalidCallback)?;
    let mut lines = text[..text.len() - 4].split("\r\n");
    let request = lines.next().ok_or(Failure::InvalidCallback)?;
    let words: Vec<_> = request.split(' ').collect();
    if words.len() != 3
        || words[0] != "GET"
        || words[2] != "HTTP/1.1"
        || words[1].len() > MAX_TARGET
    {
        return Err(Failure::InvalidCallback);
    }
    let target = words[1];
    let (path, query) = target.split_once('?').ok_or(Failure::InvalidCallback)?;
    if path != "/auth/callback" || target.contains(['#', '\\']) || !target.is_ascii() {
        return Err(Failure::InvalidCallback);
    }
    let mut headers = HashMap::new();
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(Failure::InvalidCallback)?;
        if name.is_empty()
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || value.bytes().any(|b| !(32..=126).contains(&b))
        {
            return Err(Failure::InvalidCallback);
        }
        if headers
            .insert(name.to_ascii_lowercase(), value.trim())
            .is_some()
        {
            return Err(Failure::InvalidCallback);
        }
    }
    if headers.get("host") != Some(&addr.to_string().as_str()) {
        return Err(Failure::InvalidCallback);
    }
    if headers.keys().any(|h| {
        matches!(
            h.as_str(),
            "content-length" | "transfer-encoding" | "authorization" | "cookie" | "forwarded"
        ) || h.starts_with("x-forwarded-")
    }) {
        return Err(Failure::InvalidCallback);
    }
    if headers
        .get("origin")
        .is_some_and(|value| !allowed_origin(value, addr))
    {
        return Err(Failure::InvalidCallback);
    }
    let mut fields = HashMap::new();
    let mut names = HashSet::new();
    for pair in query.split('&') {
        if names.len() >= 6 {
            return Err(Failure::InvalidCallback);
        }
        let (name, value) = pair.split_once('=').ok_or(Failure::InvalidCallback)?;
        let name = decode(name)?;
        let value = decode(value)?;
        if !matches!(
            name.as_str(),
            "state" | "code" | "client_id" | "scope" | "error" | "error_description"
        ) || !names.insert(name.clone())
            || value.len() > 4096
        {
            return Err(Failure::InvalidCallback);
        }
        fields.insert(name, value);
    }
    let state = fields
        .remove("state")
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .ok_or(Failure::InvalidCallback)?;
    let error = fields.remove("error");
    let code = fields.remove("code");
    let denied = match (error.as_deref(), code.as_deref()) {
        (Some("access_denied"), None) => true,
        (None, Some(code))
            if (live || code == synthetic::CODE)
                && !code.is_empty()
                && !fields.contains_key("error_description") =>
        {
            false
        }
        _ => return Err(Failure::InvalidCallback),
    };
    let client_id = fields.remove("client_id");
    if client_id.as_ref().is_some_and(|id| {
        if live {
            !super::live::issued_client(id)
        } else {
            !id.starts_with("oaiapp_fixture_") || id.len() > 128
        }
    }) {
        return Err(Failure::InvalidCallback);
    }
    // Scope is deliberately discarded. A callback never establishes identity or plan permission.
    Ok(Callback {
        uri: format!("http://{addr}/auth/callback"),
        state,
        client_id,
        code: code.map(Zeroizing::new),
        denied,
    })
}
fn read_request(
    stream: &mut TcpStream,
    addr: SocketAddr,
    peer: SocketAddr,
    deadline: Instant,
    stop: &AtomicBool,
) -> Result<Callback, Failure> {
    read_request_mode(stream, addr, peer, deadline, stop, false)
}
fn read_request_mode(
    stream: &mut TcpStream,
    addr: SocketAddr,
    peer: SocketAddr,
    deadline: Instant,
    stop: &AtomicBool,
    live: bool,
) -> Result<Callback, Failure> {
    stream
        .set_read_timeout(Some(Duration::from_millis(20)))
        .map_err(|_| Failure::Unavailable)?;
    let read_deadline = Instant::now()
        .checked_add(READ_LIMIT)
        .ok_or(Failure::Unavailable)?
        .min(deadline);
    let mut bytes = Zeroizing::new(Vec::new());
    let mut chunk = [0_u8; 512];
    loop {
        if stop.load(Ordering::Acquire) {
            return Err(Failure::StaleAttempt);
        }
        if Instant::now() >= deadline {
            return Err(Failure::AttemptExpired);
        }
        if Instant::now() >= read_deadline {
            return Err(Failure::InvalidCallback);
        }
        match stream.read(&mut chunk) {
            Ok(0) => return Err(Failure::InvalidCallback),
            Ok(n) => {
                if bytes.len() + n > MAX_HEADERS {
                    return Err(Failure::InvalidCallback);
                }
                bytes.extend_from_slice(&chunk[..n]);
                if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                    if end + 4 != bytes.len() {
                        return Err(Failure::InvalidCallback);
                    }
                    return if live {
                        parse_mode(&bytes, addr, peer, true)
                    } else {
                        parse(&bytes, addr, peer)
                    };
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) => {}
            Err(_) => return Err(Failure::InvalidCallback),
        }
    }
}
fn apply(
    owner: &Owner,
    id: &str,
    outcome: Result<Callback, Failure>,
    stop: &AtomicBool,
    deadline: Instant,
) -> bool {
    // Never wait on the engine mutex while cancellation holds it and joins this worker.
    loop {
        if stop.load(Ordering::Acquire) {
            return false;
        }
        let Some(owner) = owner.upgrade() else {
            return false;
        };
        match owner.try_lock() {
            Ok(mut guard) => {
                if stop.load(Ordering::Acquire) {
                    return false;
                }
                let Some(engine) = guard.as_mut() else {
                    return false;
                };
                if engine.ensure_attempt(id).is_err() {
                    return false;
                }
                let outcome = if Instant::now() >= deadline {
                    Err(Failure::AttemptExpired)
                } else {
                    outcome
                };
                let result = match outcome {
                    Ok(callback) => now().and_then(|n| engine.callback(id, callback, n)),
                    Err(reason) => Ok(engine.fail(reason)),
                };
                return result.is_ok_and(|s| {
                    matches!(
                        s.connection_state,
                        ConnectionState::Exchanging | ConnectionState::Declined
                    )
                });
            }
            Err(TryLockError::WouldBlock) => thread::sleep(POLL),
            Err(TryLockError::Poisoned(_)) => return false,
        };
    }
}
fn respond(stream: &mut TcpStream, accepted: bool) {
    let (status, body) = if accepted {
        (
            "200 OK",
            "Synthetic callback received. No real sign-in occurred.",
        )
    } else {
        (
            "400 Bad Request",
            "Synthetic callback rejected. No sign-in occurred.",
        )
    };
    let response=format!("HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nPragma: no-cache\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n{body}",body.len());
    let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
    let _ = stream.write_all(response.as_bytes());
}
fn serve(
    listener: TcpListener,
    owner: Owner,
    id: String,
    addr: SocketAddr,
    deadline: Instant,
    stop: Arc<AtomicBool>,
) {
    let accepted = loop {
        if stop.load(Ordering::Acquire) {
            return;
        }
        if Instant::now() >= deadline {
            break None;
        }
        match listener.accept() {
            Ok(client) => break Some(client),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => thread::sleep(POLL),
            Err(_) => {
                drop(listener);
                apply(&owner, &id, Err(Failure::Unavailable), &stop, deadline);
                return;
            }
        }
    };
    // Exactly one accepted TCP connection; close the listening socket before any state transition.
    drop(listener);
    if let Some((mut stream, peer)) = accepted {
        let parsed = read_request(&mut stream, addr, peer, deadline, &stop);
        let accepted = apply(&owner, &id, parsed, &stop, deadline);
        respond(&mut stream, accepted);
        drop(stream);
        if !accepted {
            return;
        }
    } else {
        apply(&owner, &id, Err(Failure::AttemptExpired), &stop, deadline);
        return;
    }
    // The port is closed; continue only as a deadline watchdog until completion/cancel/reset.
    while !stop.load(Ordering::Acquire) && Instant::now() < deadline {
        thread::sleep(POLL);
    }
    if !stop.load(Ordering::Acquire) {
        apply(&owner, &id, Err(Failure::AttemptExpired), &stop, deadline);
    }
}

pub(super) fn fixture_request(p: &Pending, addr: SocketAddr) -> Zeroizing<String> {
    let callback = synthetic::callback(p);
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query.append_pair("state", &callback.state);
    if callback.denied {
        query.append_pair("error", "access_denied");
    } else {
        query.append_pair("code", synthetic::CODE);
        if let Some(client) = callback.client_id {
            query.append_pair("client_id", &client);
        }
        query.append_pair("scope", SCOPES);
    }
    Zeroizing::new(format!(
        "GET /auth/callback?{} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n",
        query.finish()
    ))
}
pub(super) fn send_fixture(addr: SocketAddr, request: &str) -> Result<(), Failure> {
    // No address or request comes from IPC. Refuse any non-literal-loopback destination.
    if addr.ip() != Ipv4Addr::LOCALHOST {
        return Err(Failure::Unavailable);
    }
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(300))
        .map_err(|_| Failure::Unavailable)?;
    stream
        .set_write_timeout(Some(Duration::from_secs(1)))
        .map_err(|_| Failure::Unavailable)?;
    stream
        .set_read_timeout(Some(Duration::from_secs(1)))
        .map_err(|_| Failure::Unavailable)?;
    stream
        .write_all(request.as_bytes())
        .map_err(|_| Failure::Unavailable)?;
    let mut response = Vec::new();
    stream
        .take(2048)
        .read_to_end(&mut response)
        .map_err(|_| Failure::Unavailable)?;
    if !response.starts_with(b"HTTP/1.1 200") && !response.starts_with(b"HTTP/1.1 400") {
        return Err(Failure::Unavailable);
    }
    Ok(())
}

#[cfg(test)]
mod tests;

impl Bound {
    pub fn receive_live(self, deadline: Instant, stop: &AtomicBool) -> Result<Callback, Failure> {
        let addr = self.0.local_addr().map_err(|_| Failure::Unavailable)?;
        loop {
            if stop.load(Ordering::Acquire) {
                return Err(Failure::StaleAttempt);
            }
            if Instant::now() >= deadline {
                return Err(Failure::AttemptExpired);
            }
            match self.0.accept() {
                Ok((mut stream, peer)) => {
                    drop(self.0);
                    let result = read_request_mode(&mut stream, addr, peer, deadline, stop, true);
                    let body="Callback received. Return to the application; authentication is not yet confirmed.";
                    let status = if result.is_ok() {
                        "200 OK"
                    } else {
                        "400 Bad Request"
                    };
                    let response=format!("HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\nConnection: close\r\n\r\n{body}",body.len());
                    let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
                    let _ = stream.write_all(response.as_bytes());
                    return result;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => thread::sleep(POLL),
                Err(_) => return Err(Failure::Unavailable),
            }
        }
    }
}
