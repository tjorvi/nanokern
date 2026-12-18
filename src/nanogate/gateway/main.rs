//! Connects Linux programs to the VM's HTTP service.
//!   gateway [NAME=VALUE...] program [argument...]
//!
//! Runs as the VM's first process and starts the program as its child. Every
//! name resolves to GATEWAY, where this accepts connections and makes each
//! request an exchange with the provider. For HTTPS it has a certificate
//! authority of its own, made anew for each VM, which the program is told to
//! trust. It has no more rights than the
//! programs it serves: a provider judges what it gets, not who sent it.
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::process::{Command, exit};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

static HANDSHAKE_US: Mutex<Vec<u64>> = Mutex::new(Vec::new());
static PASSTHROUGH_US: Mutex<Vec<u64>> = Mutex::new(Vec::new());

fn print_hist(label: &str, mut samples: Vec<u64>) {
    if samples.is_empty() {
        eprintln!("gateway.{label}: count=0");
        return;
    }
    samples.sort_unstable();
    let n = samples.len();
    let total: u64 = samples.iter().sum();
    let q = |p: f64| samples[((n as f64 * p).ceil() as usize).saturating_sub(1).min(n - 1)];
    eprintln!(
        "gateway.{label}: count={n} total={:.1}ms mean={:.1}us p50={}us p95={}us p99={}us max={}us",
        total as f64 / 1000.0,
        total as f64 / n as f64,
        q(0.50), q(0.95), q(0.99), samples[n - 1]
    );
}

#[derive(Clone)]
enum Passthrough {
    Never,
    All,
    Match(Vec<String>),
}

impl Passthrough {
    fn parse(spec: Option<&str>) -> Self {
        let Some(spec) = spec.map(str::trim).filter(|s| !s.is_empty() && *s != "0") else {
            return Self::Never;
        };
        if spec == "1" || spec == "*" {
            return Self::All;
        }
        let rules: Vec<String> = spec
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        if rules.iter().any(|r| r == "*") {
            Self::All
        } else if rules.is_empty() {
            Self::Never
        } else {
            Self::Match(rules)
        }
    }

    fn is_all(&self) -> bool { matches!(self, Self::All) }
    fn is_active(&self) -> bool { !matches!(self, Self::Never) }

    fn matches(&self, host: &str) -> bool {
        match self {
            Self::Never => false,
            Self::All => true,
            Self::Match(rules) => {
                let h = host.to_ascii_lowercase();
                rules.iter().any(|r| {
                    if let Some(suf) = r.strip_prefix("*.") {
                        h.ends_with(&format!(".{suf}"))
                    } else if let Some(suf) = r.strip_prefix('.') {
                        h == suf || h.ends_with(r.as_str())
                    } else {
                        h == *r
                    }
                })
            }
        }
    }
}

struct PrefixedStream<'a> {
    prefix: &'a [u8],
    pos: usize,
    socket: &'a TcpStream,
}

impl Read for PrefixedStream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos < self.prefix.len() {
            let n = (self.prefix.len() - self.pos).min(buf.len());
            buf[..n].copy_from_slice(&self.prefix[self.pos..self.pos + n]);
            self.pos += n;
            return Ok(n);
        }
        (&*self.socket).read(buf)
    }
}

impl Write for PrefixedStream<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> { (&*self.socket).write(buf) }
    fn flush(&mut self) -> io::Result<()> { (&*self.socket).flush() }
}

// Extract the SNI hostname from a TLS ClientHello record.
fn parse_sni(buf: &[u8]) -> Option<String> {
    if buf.len() < 5 || buf[0] != 0x16 { return None }
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let body = buf.get(5..5 + rec_len.min(buf.len() - 5))?;
    if body.len() < 42 || body[0] != 0x01 { return None }
    let mut i = 4 + 2 + 32; // handshake hdr + version + random
    let sid_len = *body.get(i)? as usize;
    i += 1 + sid_len;
    let cs_len = u16::from_be_bytes([*body.get(i)?, *body.get(i + 1)?]) as usize;
    i += 2 + cs_len;
    let comp_len = *body.get(i)? as usize;
    i += 1 + comp_len;
    let ext_len = u16::from_be_bytes([*body.get(i)?, *body.get(i + 1)?]) as usize;
    i += 2;
    let ext_end = (i + ext_len).min(body.len());
    while i + 4 <= ext_end {
        let etype = u16::from_be_bytes([body[i], body[i + 1]]);
        let elen = u16::from_be_bytes([body[i + 2], body[i + 3]]) as usize;
        i += 4;
        if i + elen > ext_end { break }
        if etype == 0x0000 && elen >= 5 {
            let ntype = body[i + 2];
            let nlen = u16::from_be_bytes([body[i + 3], body[i + 4]]) as usize;
            if ntype == 0 && i + 5 + nlen <= ext_end {
                return std::str::from_utf8(&body[i + 5..i + 5 + nlen]).ok().map(|s| s.to_owned());
            }
        }
        i += elen;
    }
    None
}

fn read_client_hello(socket: &mut TcpStream) -> Option<Vec<u8>> {
    let mut hello = vec![0u8; 16384];
    let mut got = 0;
    while got < 5 {
        let n = socket.read(&mut hello[got..]).ok()?;
        if n == 0 { return None }
        got += n;
    }
    let need = if hello[0] == 0x16 {
        (5 + u16::from_be_bytes([hello[3], hello[4]]) as usize).min(hello.len())
    } else {
        got
    };
    while got < need {
        let n = socket.read(&mut hello[got..]).ok()?;
        if n == 0 { break }
        got += n;
    }
    hello.truncate(got);
    Some(hello)
}

fn passthrough_stream(service: &'static Service, mut socket: TcpStream, hello: &[u8], host: &str, t0: Instant) {
    let _ = socket.set_nodelay(true);
    let url = format!("https://{host}:443");
    let Ok(exchange) = service.begin(&[b"CONNECT", url.as_bytes()]) else { return };
    if exchange.head(Duration::from_secs(30), || Ok(())).is_err() { return }
    if exchange.send(hello).is_err() { return }
    PASSTHROUGH_US.lock().unwrap_or_else(|p| p.into_inner()).push(t0.elapsed().as_micros() as u64);
    let Ok(mut sock_w) = socket.try_clone() else { return };
    std::thread::scope(|s| {
        s.spawn(|| {
            let mut buf = vec![0u8; COPY_BYTES];
            while let Ok(n) = socket.read(&mut buf) {
                if n == 0 { break }
                if exchange.send(&buf[..n]).is_err() { break }
            }
            exchange.end();
        });
        let mut buf = vec![0u8; COPY_BYTES];
        while let Ok(n) = exchange.receive(&mut buf, Duration::from_secs(60), || Ok(())) {
            if n == 0 { break }
            if sock_w.write_all(&buf[..n]).is_err() { break }
        }
        let _ = sock_w.shutdown(Shutdown::Both);
    });
}

#[path = "../../nanokern/limits.rs"]
mod limits;
mod names;
mod proxy;
mod service;
mod tls;
mod trust;
#[allow(dead_code)]
#[path = "../window.rs"]
mod window;

use limits::gateway::{CONNECTIONS, COPY_BYTES, STACK_BYTES};
use service::Service;

/// Where every name leads. Not 127.0.0.1, whose ports are the programs' own.
const GATEWAY: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 80);

fn fail(what: &str, error: impl std::fmt::Display) -> ! {
    eprintln!("gateway: {what}: {error}");
    exit(125)
}

// Counts connections, so that there are never more threads than fit.
#[derive(Default)]
struct Count { used: Mutex<usize>, freed: Condvar }
struct Place(Arc<Count>);

impl Count {
    fn take(self: &Arc<Self>) -> Place {
        let mut used = self.used.lock().unwrap();
        while *used >= CONNECTIONS { used = self.freed.wait(used).unwrap(); }
        *used += 1;
        Place(self.clone())
    }
}

impl Drop for Place {
    fn drop(&mut self) { *self.0.used.lock().unwrap() -= 1; self.0.freed.notify_one(); }
}

fn serve_tls(service: &'static Service, socket: TcpStream, tls: Arc<rustls::ServerConfig>, prefix: Option<&[u8]>, t0: Instant) {
    let Ok(mut connection) = rustls::ServerConnection::new(tls) else { return };
    let mut ok = true;
    if let Some(prefix) = prefix {
        let mut io = PrefixedStream { prefix, pos: 0, socket: &socket };
        while connection.is_handshaking() {
            if connection.complete_io(&mut io).is_err() { ok = false; break }
        }
    } else {
        while connection.is_handshaking() {
            if connection.complete_io(&mut &socket).is_err() { ok = false; break }
        }
    }
    if ok {
        HANDSHAKE_US.lock().unwrap_or_else(|p| p.into_inner()).push(t0.elapsed().as_micros() as u64);
        proxy::serve(service, "https", tls::Stream::new(connection, &socket), &socket);
    }
}

fn listen(service: &'static Service, count: Arc<Count>, port: u16, tls: Option<Arc<rustls::ServerConfig>>, passthrough: Passthrough) -> io::Result<()> {
    let listener = TcpListener::bind((GATEWAY, port))?;
    std::thread::Builder::new().name(format!("port {port}")).spawn(move || loop {
        let place = count.take();
        let Ok((mut socket, _)) = listener.accept() else { std::thread::sleep(std::time::Duration::from_millis(10)); continue };
        let tls = tls.clone();
        let passthrough = passthrough.clone();
        let _ = std::thread::Builder::new().stack_size(STACK_BYTES).spawn(move || {
            let _place = place;
            if passthrough.is_active() {
                let t0 = Instant::now();
                let Some(hello) = read_client_hello(&mut socket) else { return };
                if let Some(host) = parse_sni(&hello) && passthrough.matches(&host) {
                    passthrough_stream(service, socket, &hello, &host, t0);
                    return;
                }
                if let Some(tls) = tls {
                    serve_tls(service, socket, tls, Some(&hello), t0);
                }
                return;
            }
            match tls {
                None => proxy::serve(service, "http", &socket, &socket),
                Some(tls) => serve_tls(service, socket, tls, None, Instant::now()),
            }
        });
    })?;
    Ok(())
}

fn main() {
    let mut words = std::env::args_os().skip(1).peekable();
    let mut environment = Vec::new();
    while let Some(word) = words.next_if(|word| word.to_string_lossy().contains('=')) {
        let word = word.to_string_lossy().into_owned();
        let (name, value) = word.split_once('=').unwrap();
        environment.push((name.to_owned(), value.to_owned()));
    }
    let Some(program) = words.next() else { fail("usage", "gateway [NAME=VALUE...] program [argument...]") };
    let Some(service) = Service::new() else { fail("no HTTP service", "start nano with --http and this program as the owner") };
    let passthrough = Passthrough::parse(
        environment.iter().rev().find(|(k, _)| k == "NANO_PASSTHROUGH").map(|(_, v)| v.as_str())
    );
    let show_stats = environment.iter().any(|(k, v)| k == "NANO_GATEWAY_STATS" && v == "1");
    names::serve(GATEWAY).unwrap_or_else(|error| fail("serving names", error));
    let count = Arc::default();
    listen(service, Arc::clone(&count), 80, None, Passthrough::Never).unwrap_or_else(|error| fail("listening", error));
    let mut cmd = Command::new(program);
    cmd.args(words);
    if passthrough.is_all() {
        trust::publish_resolver(GATEWAY).unwrap_or_else(|error| fail("publishing /etc/resolv.conf", error));
        listen(service, count, 443, None, passthrough).unwrap_or_else(|error| fail("listening", error));
    } else {
        let authority = tls::Authority::new().unwrap_or_else(|error| fail("making a certificate authority", error));
        let keep_system = passthrough.is_active();
        trust::publish(authority.pem(), GATEWAY, keep_system).unwrap_or_else(|error| fail("publishing in /certs", error));
        listen(service, count, 443, Some(authority.serve()), passthrough).unwrap_or_else(|error| fail("listening", error));
        cmd.envs(trust::VARIABLES.map(|name| (name, trust::CERTIFICATE)));
    }
    let code = run(cmd.envs(environment).env_remove("NANO_HTTP"));
    if show_stats {
        print_hist("tls_handshake", HANDSHAKE_US.lock().unwrap_or_else(|p| p.into_inner()).clone());
        print_hist("tls_cert_gen", tls::cert_samples());
        print_hist("tls_passthrough", PASSTHROUGH_US.lock().unwrap_or_else(|p| p.into_inner()).clone());
    }
    exit(code);
}

// The child, and as the first process, whatever is orphaned meanwhile.
fn run(command: &mut Command) -> i32 {
    // The terminal's signals are for the child. Handlers, unlike SIG_IGN, do
    // not outlive an exec.
    extern "C" fn nothing(_: i32) {}
    for signal in [libc::SIGINT, libc::SIGQUIT, libc::SIGTSTP, libc::SIGTTOU] {
        unsafe { libc::signal(signal, nothing as *const () as usize); }
    }
    let child = match command.spawn() {
        Ok(child) => child.id() as i32,
        Err(error) => { eprintln!("gateway: {}: {error}", command.get_program().to_string_lossy()); return 127 }
    };
    loop {
        let mut status = 0;
        let ended = unsafe { libc::waitpid(-1, &mut status, 0) };
        if ended < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted { return 1 }
        if ended == child { return if libc::WIFEXITED(status) { libc::WEXITSTATUS(status) } else { 128 + libc::WTERMSIG(status) } }
    }
}
