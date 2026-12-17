//! HTTP/1 from a program, as exchanges with the provider. This decides
//! nothing about a request. It only makes sure that it knows where each one
//! ends, and that a response cut short looks cut short.
use crate::limits::gateway::{ATTENTION_MS, COPY_BYTES, IDLE_SECONDS};
use crate::limits::http::{HEAD_BYTES, HEADERS};
use crate::service::{Exchange, Service};
use crate::window::Fields;
use std::io::{self, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::os::fd::AsRawFd;
use std::time::Duration;

const ATTENTION: Duration = Duration::from_millis(ATTENTION_MS);

/// Serves one connection until either side ends it. `socket` is under `stream`.
pub fn serve(service: &'static Service, scheme: &str, stream: impl Read + Write, socket: &TcpStream) {
    let _ = socket.set_read_timeout(Some(Duration::from_secs(IDLE_SECONDS)));
    let _ = socket.set_nodelay(true);
    let mut connection = Connection { stream, buffer: vec![0; HEAD_BYTES.max(COPY_BYTES)], start: 0, end: 0 };
    loop {
        match connection.exchange(service, scheme, socket) {
            Ok(true) => {}
            Ok(false) => return,
            Err(error) => {
                // Whoever reads a response that ends with the connection must
                // not take this for its end.
                if error.kind() != ErrorKind::UnexpectedEof { reset(socket); }
                return
            }
        }
    }
}

fn reset(socket: &TcpStream) {
    let linger = libc::linger { l_onoff: 1, l_linger: 0 };
    unsafe { libc::setsockopt(socket.as_raw_fd(), libc::SOL_SOCKET, libc::SO_LINGER, (&raw const linger).cast(), size_of_val(&linger) as u32); }
}

// Whether the client has ended its side. A program that only meant to say
// that it has no more requests loses the response, as it does with nginx.
fn hung_up(socket: &TcpStream) -> io::Result<()> {
    let mut poll = libc::pollfd { fd: socket.as_raw_fd(), events: libc::POLLRDHUP, revents: 0 };
    if unsafe { libc::poll(&mut poll, 1, 0) } > 0 { return Err(io::Error::new(ErrorKind::ConnectionAborted, "the client hung up")) }
    Ok(())
}

#[derive(Debug, PartialEq, Clone, Copy)]
enum Length { None, Bytes(u64), Chunked }

#[derive(Debug)]
struct Head { method: String, url: String, headers: Vec<(String, Vec<u8>)>, body: Length, expects: bool, modern: bool, keep: bool }

struct Refusal(u16, &'static str);

// Between one connection and the next, or its framing, which is decided anew
// on the other side.
fn ours(name: &str) -> bool {
    matches!(name, "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "te" | "trailer" | "expect" | "host")
}

fn parse(bytes: &[u8], scheme: &str) -> Result<Option<(usize, Head)>, Refusal> {
    let mut headers = [httparse::EMPTY_HEADER; HEADERS];
    let mut request = httparse::Request::new(&mut headers);
    let size = match request.parse(bytes) {
        Ok(httparse::Status::Complete(size)) => size,
        Ok(httparse::Status::Partial) => return Ok(None),
        Err(httparse::Error::TooManyHeaders) => return Err(Refusal(431, "too many headers")),
        Err(_) => return Err(Refusal(400, "not HTTP/1")),
    };
    let modern = request.version == Some(1);
    let (method, target) = (request.method.unwrap(), request.path.unwrap());
    let (mut host, mut body, mut expects, mut keep, mut upgrades) = (None, Length::None, false, modern, false);
    let mut kept = Vec::new();
    for header in request.headers.iter() {
        let name = header.name.to_ascii_lowercase();
        let has = |word: &str| header.value.split(|&b| b == b',').any(|part| part.trim_ascii().eq_ignore_ascii_case(word.as_bytes()));
        match &name[..] {
            "host" => if host.replace(header.value).is_some() { return Err(Refusal(400, "two Host headers")) },
            "content-length" => {
                let length = std::str::from_utf8(header.value).ok().filter(|text| text.bytes().all(|b| b.is_ascii_digit()))
                    .and_then(|text| text.parse().ok()).ok_or(Refusal(400, "bad Content-Length"))?;
                if body != Length::None { return Err(Refusal(400, "more than one length")) }
                body = Length::Bytes(length);
            }
            "transfer-encoding" => {
                if body != Length::None { return Err(Refusal(400, "more than one length")) }
                if !header.value.trim_ascii().eq_ignore_ascii_case(b"chunked") { return Err(Refusal(501, "unknown Transfer-Encoding")) }
                body = Length::Chunked;
            }
            "expect" => expects = has("100-continue"),
            "connection" => {
                if has("close") { keep = false } else if has("keep-alive") { keep = true }
                upgrades = has("upgrade");
            }
            _ => {}
        }
        if !ours(&name) { kept.push((name, header.value.to_vec())); }
    }
    // An offer to go on in another protocol, which a server may ignore. The
    // ones for HTTP/2 come with every request of some programs.
    if upgrades { kept.retain(|(name, value)| name != "http2-settings" && !(name == "upgrade" && value.starts_with(b"h2c"))); }
    let url = if target.starts_with("http://") || target.starts_with("https://") { target.to_owned() } else {
        if !target.starts_with('/') { return Err(Refusal(400, "bad target")) }
        let host = host.and_then(|host| std::str::from_utf8(host).ok()).filter(|host| !host.is_empty() && !host.contains(['/', '?', '#', '@', '\\']))
            .ok_or(Refusal(400, "no Host header"))?;
        format!("{scheme}://{host}{target}")
    };
    Ok(Some((size, Head { method: method.to_owned(), url, headers: kept, body, expects, modern, keep })))
}

struct Connection<S> { stream: S, buffer: Vec<u8>, start: usize, end: usize }

// Why a request's body did not go through: the client's fault, or the
// provider has heard enough.
enum Stop { Client(io::Error), Enough }

impl<S: Read + Write> Connection<S> {
    // Reads more into the buffer, behind what is there. Zero at the end.
    fn fill(&mut self) -> io::Result<usize> {
        if self.start == self.end { (self.start, self.end) = (0, 0); }
        if self.end == self.buffer.len() { self.buffer.copy_within(self.start..self.end, 0); self.end -= self.start; self.start = 0; }
        loop {
            match self.stream.read(&mut self.buffer[self.end..]) {
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Ok(n) => { self.end += n; return Ok(n) }
                Err(error) => return Err(error),
            }
        }
    }

    fn more(&mut self) -> io::Result<()> {
        if self.fill()? == 0 { Err(io::Error::new(ErrorKind::ConnectionAborted, "the request stops halfway")) } else { Ok(()) }
    }

    // One request and its response. Whether another may follow.
    fn exchange(&mut self, service: &'static Service, scheme: &str, socket: &TcpStream) -> io::Result<bool> {
        let head = loop {
            match parse(&self.buffer[self.start..self.end], scheme) {
                Ok(Some((size, head))) => { self.start += size; break head }
                Ok(None) if self.end - self.start >= HEAD_BYTES => return self.refuse(Refusal(431, "the head is too large")),
                Ok(None) => {}
                Err(refusal) => return self.refuse(refusal),
            }
            // Between requests, the end and a long silence are both fine.
            if self.start == self.end { match self.fill() { Ok(1..) => {} _ => return Ok(false) } } else { self.more()?; }
        };
        let mut fields = vec![head.method.as_bytes(), head.url.as_bytes()];
        for (name, value) in &head.headers { fields.extend([name.as_bytes(), value]); }
        let exchange = match service.begin(&fields) {
            Ok(exchange) => exchange,
            Err(error) if error.kind() == ErrorKind::InvalidInput => return self.refuse(Refusal(431, "the head is too large")),
            Err(_) => return self.refuse(Refusal(502, "nothing provides HTTP")),
        };
        let whole = match self.upload(&exchange, &head) {
            Ok(()) => { exchange.end(); true }
            Err(Stop::Client(error)) => return Err(error),
            Err(Stop::Enough) => false,
        };
        self.respond(&exchange, &head, whole, socket)
    }

    fn upload(&mut self, exchange: &Exchange, head: &Head) -> Result<(), Stop> {
        if head.body == Length::None || head.body == Length::Bytes(0) { return Ok(()) }
        if head.expects && head.modern && self.start == self.end {
            self.stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").and_then(|()| self.stream.flush()).map_err(Stop::Client)?;
        }
        match head.body {
            Length::None => Ok(()),
            Length::Bytes(n) => self.pass(exchange, n),
            Length::Chunked => loop {
                let size = self.line().map_err(Stop::Client)?;
                let digits = size.split(|&b| b == b';').next().unwrap().trim_ascii();
                let size = std::str::from_utf8(digits).ok().filter(|text| text.bytes().all(|b| b.is_ascii_hexdigit()))
                    .and_then(|text| u64::from_str_radix(text, 16).ok())
                    .ok_or_else(|| Stop::Client(io::Error::new(ErrorKind::InvalidData, "bad chunk")))?;
                if size == 0 {
                    while !self.line().map_err(Stop::Client)?.is_empty() {} // Trailers.
                    return Ok(())
                }
                self.pass(exchange, size)?;
                if !self.line().map_err(Stop::Client)?.is_empty() { return Err(Stop::Client(io::Error::new(ErrorKind::InvalidData, "bad chunk"))) }
            },
        }
    }

    fn pass(&mut self, exchange: &Exchange, mut left: u64) -> Result<(), Stop> {
        while left > 0 {
            if self.start == self.end { self.more().map_err(Stop::Client)?; }
            let n = left.min((self.end - self.start) as u64) as usize;
            exchange.send(&self.buffer[self.start..self.start + n]).map_err(|_| Stop::Enough)?;
            self.start += n;
            left -= n as u64;
        }
        Ok(())
    }

    // A line without its end.
    fn line(&mut self) -> io::Result<Vec<u8>> {
        loop {
            let bytes = &self.buffer[self.start..self.end];
            if let Some(n) = bytes.iter().position(|&b| b == b'\n') {
                let line = bytes[..n].strip_suffix(b"\r").unwrap_or(&bytes[..n]).to_vec();
                self.start += n + 1;
                return Ok(line)
            }
            if bytes.len() >= HEAD_BYTES { return Err(io::Error::new(ErrorKind::InvalidData, "bad chunk")) }
            self.more()?;
        }
    }

    fn respond(&mut self, exchange: &Exchange, head: &Head, whole: bool, socket: &TcpStream) -> io::Result<bool> {
        let idle = || hung_up(socket);
        let fields = match exchange.head(ATTENTION, idle) {
            Ok(fields) => fields,
            Err(error) if error.kind() == ErrorKind::ConnectionAborted => return Err(error),
            Err(_) => return self.refuse(Refusal(502, "the provider gave no answer")),
        };
        let fields = Fields(&fields).collect::<Result<Vec<_>, _>>().unwrap_or_default();
        let [status, headers @ ..] = &fields[..] else { return self.refuse(Refusal(502, "the provider's answer makes no sense")) };
        let status = std::str::from_utf8(status).ok().and_then(|text| text.parse::<u16>().ok()).filter(|status| (200..1000).contains(status));
        let Some(status) = status else { return self.refuse(Refusal(502, "the provider's answer makes no sense")) };
        let mut length = None;
        let mut reply = format!("HTTP/1.1 {status} {}\r\n", reason(status)).into_bytes();
        for pair in headers.as_chunks::<2>().0 {
            let name = String::from_utf8_lossy(pair[0]).to_ascii_lowercase();
            if name == "content-length" { length = std::str::from_utf8(pair[1]).ok().and_then(|text| text.parse::<u64>().ok()); continue }
            if ours(&name) { continue }
            for part in [pair[0], b": ", pair[1], b"\r\n"] { reply.extend(part); }
        }
        // HEAD may say how long the body would be.
        let bare = head.method == "HEAD" || matches!(status, 204 | 304);
        let chunked = !bare && length.is_none() && head.modern;
        // What the client still sends of a body nobody wants is not a request.
        let keep = head.keep && whole && (bare || length.is_some() || chunked);
        if let Some(length) = length && status != 204 { reply.extend(format!("content-length: {length}\r\n").bytes()); }
        if chunked { reply.extend(b"transfer-encoding: chunked\r\n"); }
        if !keep { reply.extend(b"connection: close\r\n"); } else if !head.modern { reply.extend(b"connection: keep-alive\r\n"); }
        reply.extend(b"\r\n");

        // Small responses go out in one piece, with their heads.
        let mut left = if bare { Some(0) } else { length };
        loop {
            const ROOM: usize = 10; // For a chunk's size.
            let at = reply.len() + if chunked { ROOM } else { 0 };
            reply.resize(at + COPY_BYTES, 0);
            // The head does not wait for a body that is slow to come.
            let n = if left == Some(0) { 0 } else {
                let mut waited = false;
                match exchange.receive(&mut reply[at..], Duration::ZERO, || { waited = true; Err(io::Error::from(ErrorKind::WouldBlock)) }) {
                    Err(_) if waited => {
                        if at > ROOM * chunked as usize {
                            self.stream.write_all(&reply[..at - ROOM * chunked as usize])?;
                            self.stream.flush()?;
                            reply.clear();
                            continue
                        }
                        exchange.receive(&mut reply[at..], ATTENTION, idle)?
                    }
                    other => other?,
                }
            };
            reply.truncate(at + n);
            if let Some(left) = &mut left {
                if n as u64 > *left || (n == 0 && *left > 0) { return Err(io::Error::new(ErrorKind::InvalidData, "the response has another length")) }
                *left -= n as u64;
            }
            if chunked {
                let size = format!("{n:08x}\r\n");
                reply[at - ROOM..at].copy_from_slice(size.as_bytes());
                reply.extend(b"\r\n");
            }
            self.stream.write_all(&reply)?;
            reply.clear();
            if n == 0 || left == Some(0) { break }
        }
        self.stream.flush()?;
        Ok(keep)
    }

    fn refuse(&mut self, Refusal(status, text): Refusal) -> io::Result<bool> {
        let body = format!("nano gateway: {text}\n");
        write!(self.stream, "HTTP/1.1 {status} {}\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", reason(status), body.len())?;
        self.stream.flush()?;
        Ok(false)
    }
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK", 201 => "Created", 204 => "No Content", 206 => "Partial Content", 301 => "Moved Permanently", 302 => "Found",
        304 => "Not Modified", 400 => "Bad Request", 401 => "Unauthorized", 403 => "Forbidden", 404 => "Not Found",
        429 => "Too Many Requests", 431 => "Request Header Fields Too Large", 471..=489 => "Denied", 500 => "Internal Server Error",
        501 => "Not Implemented", 502 => "Bad Gateway", 503 => "Service Unavailable", _ => "Status",
    }
}
