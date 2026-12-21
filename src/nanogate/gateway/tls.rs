//! The host owns the server end of TLS. The guest moves records to and from
//! the socket and presents a plaintext stream to the HTTP parser. Release
//! the exchange slot between calls, including while waiting on the client.
use crate::limits::{gateway::TLS_BYTES, http::RESPONSE_BYTES};
use crate::service::Service;
use crate::window::{Fields, TLS};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::Mutex;
use std::time::Duration;

static CERT_US: Mutex<Vec<u64>> = Mutex::new(Vec::new());

pub fn cert_samples() -> Vec<u64> {
    CERT_US.lock().unwrap_or_else(|p| p.into_inner()).clone()
}

fn bad() -> io::Error { io::Error::new(io::ErrorKind::InvalidData, "bad host TLS reply") }

struct Reply { state: u8, wire: Vec<u8>, plain: Vec<u8> }

fn call(service: &'static Service, id: u32, op: &[u8], data: &[u8]) -> io::Result<Reply> {
    let exchange = service.begin(&[TLS, op, &id.to_le_bytes(), data])?;
    exchange.end();
    let timeout = Duration::from_secs(crate::limits::gateway::IDLE_SECONDS);
    let idle = || Err(io::Error::from(io::ErrorKind::TimedOut));
    let head = exchange.head(timeout, idle)?;
    let fields = Fields(&head).collect::<Result<Vec<_>, _>>().map_err(|_| bad())?;
    let [b"200", b"state", [state], b"generation", elapsed, b"wire", wire, b"plain", plain] = fields.as_slice()
        else { return Err(bad()) };
    let elapsed = u64::from_le_bytes((*elapsed).try_into().map_err(|_| bad())?);
    if elapsed != 0 { CERT_US.lock().unwrap_or_else(|p| p.into_inner()).push(elapsed); }
    let read = |size: &[u8]| -> io::Result<Vec<u8>> {
        let n = u32::from_le_bytes(size.try_into().map_err(|_| bad())?) as usize;
        if n > RESPONSE_BYTES { return Err(bad()) }
        let mut bytes = vec![0; n];
        let mut rest = &mut bytes[..];
        while !rest.is_empty() {
            let got = exchange.receive(rest, timeout, idle)?;
            if got == 0 { return Err(bad()) }
            rest = &mut rest[got..];
        }
        Ok(bytes)
    };
    Ok(Reply { state: *state, wire: read(wire)?, plain: read(plain)? })
}

pub fn certificate(service: &'static Service) -> io::Result<String> {
    let pem = String::from_utf8(call(service, 0, b"ca", &[])?.plain).map_err(|_| bad())?;
    if !pem.starts_with("-----BEGIN CERTIFICATE-----") { return Err(bad()) }
    Ok(pem)
}

pub struct Stream<'a> {
    service: &'static Service,
    socket: &'a TcpStream,
    id: u32,
    pending: io::Cursor<Vec<u8>>,
    closed: bool,
}

impl<'a> Stream<'a> {
    pub fn new(service: &'static Service, socket: &'a TcpStream, id: u32, prefix: &[u8]) -> io::Result<Self> {
        call(service, id, b"open", &[])?;
        let mut stream = Self { service, socket, id, pending: io::Cursor::default(), closed: false };
        let mut input = prefix.chain(socket);
        while stream.receive(&mut input)? {}
        Ok(stream)
    }

    // True while the host needs more handshake records.
    fn receive(&mut self, mut source: impl Read) -> io::Result<bool> {
        let mut buf = [0; TLS_BYTES];
        let n = source.read(&mut buf)?;
        if n == 0 { return Err(io::ErrorKind::UnexpectedEof.into()) }
        let reply = call(self.service, self.id, b"read", &buf[..n])?;
        self.socket.write_all(&reply.wire)?;
        self.pending = io::Cursor::new(reply.plain);
        self.closed = reply.state == 2;
        Ok(reply.state == 1)
    }
}

impl Read for Stream<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        loop {
            let n = self.pending.read(bytes)?;
            if n != 0 || self.closed || bytes.is_empty() { return Ok(n) }
            self.receive(self.socket)?;
        }
    }
}

impl Write for Stream<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let n = bytes.len().min(TLS_BYTES);
        let reply = call(self.service, self.id, b"write", &bytes[..n])?;
        self.socket.write_all(&reply.wire)?;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> { self.socket.flush() }
}

impl Drop for Stream<'_> {
    fn drop(&mut self) { let _ = call(self.service, self.id, b"close", &[]); }
}
