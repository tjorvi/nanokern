//! The host's side of nano's HTTP service. A provider makes a `Service`,
//! starts `nano --http` with the descriptors it gives, and answers each
//! `Exchange` on a thread of its own.
//!
//! Everything in the window comes from a guest that may be hostile. Heads
//! are copied out and checked here before anyone sees them, and bodies are
//! copied as they are read.
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};

#[path = "../nanokern/limits.rs"]
pub mod limits;
#[path = "window.rs"]
pub mod window;
mod tls;

use limits::http::{HEAD_BYTES, HEADERS, SLOTS};
use window::{Error, Fields, Half, Read, SIZE, Side, Window};

unsafe extern "C" {
    fn shm_open(name: *const std::ffi::c_char, flags: i32, ...) -> i32;
    fn shm_unlink(name: *const std::ffi::c_char) -> i32;
    fn mmap(at: *mut u8, size: usize, access: i32, flags: i32, fd: i32, offset: i64) -> *mut u8;
    fn munmap(at: *mut u8, size: usize) -> i32;
    fn fcntl(fd: i32, command: i32, ...) -> i32;
    fn send(fd: i32, bytes: *const u8, size: usize, flags: i32) -> isize;
}

struct Slot { half: Mutex<Half>, changed: Condvar }

struct Shared {
    tls: std::sync::OnceLock<io::Result<tls::Endpoint>>,
    memory: *mut u8,
    window: Window,
    slots: [Slot; SLOTS],
    bell: File,
    gone: std::sync::atomic::AtomicBool,
}

unsafe impl Send for Shared {}
unsafe impl Sync for Shared {}

impl Drop for Shared {
    fn drop(&mut self) { unsafe { munmap(self.memory, SIZE); } }
}

impl Shared {
    fn lock(&self, slot: usize) -> MutexGuard<'_, Half> {
        self.slots[slot].half.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn announce(&self, slot: usize) {
        // MSG_DONTWAIT and MSG_NOSIGNAL. A full socket holds a wake-up
        // already, and `serve` finds out about a closed one.
        if self.window.announce(slot) { unsafe { send(self.bell.as_raw_fd(), &0, 1, 0x80 | 0x80000); } }
    }

    fn gone(&self) -> bool { self.gone.load(std::sync::atomic::Ordering::Acquire) }

    // Repeats `attempt` whenever the guest has changed the slot, until it
    // gives something.
    fn wait<T>(&self, slot: usize, mut attempt: impl FnMut(&Window, &mut Half) -> Result<Option<T>, Error>) -> io::Result<T> {
        let mut half = self.lock(slot);
        loop {
            if self.gone() { return Err(failure(Error::Gone)) }
            if let Some(result) = attempt(&self.window, &mut half).map_err(failure)? { return Ok(result) }
            half = self.slots[slot].changed.wait(half).unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }
}

fn failure(error: Error) -> io::Error {
    match error {
        Error::Reset => io::Error::new(io::ErrorKind::ConnectionReset, "the guest gave up"),
        Error::Broken => io::Error::new(io::ErrorKind::InvalidData, "the guest broke the protocol"),
        Error::Gone => io::Error::new(io::ErrorKind::ConnectionAborted, "the VM is gone"),
    }
}

/// The memory, and one end of the socket pair that carries events.
pub struct Service { shared: Arc<Shared>, bell: File }

/// What `nano --http <window>,<events>` needs to inherit.
pub struct Guest { pub window: OwnedFd, pub events: OwnedFd }

impl Guest {
    /// Lets a child inherit the descriptors, and gives the option's value.
    pub fn inherit(&self) -> io::Result<String> {
        for fd in [&self.window, &self.events] {
            if unsafe { fcntl(fd.as_raw_fd(), 2, 0) } < 0 { return Err(io::Error::last_os_error()) } // F_SETFD
        }
        Ok(format!("{},{}", self.window.as_raw_fd(), self.events.as_raw_fd()))
    }
}

/// Maps a window, for a provider or for a test that plays the guest.
pub fn map(fd: RawFd) -> io::Result<*mut u8> {
    let memory = unsafe { mmap(std::ptr::null_mut(), SIZE, 3, 1, fd, 0) };
    if memory as isize == -1 { Err(io::Error::last_os_error()) } else { Ok(memory) }
}

impl Service {
    pub fn new() -> io::Result<(Service, Guest)> {
        static COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let name = std::ffi::CString::new(format!("/nano-http.{}.{n}", std::process::id())).unwrap();
        // O_RDWR, O_CREAT and O_EXCL. The name goes at once: the
        // descriptor is the only handle.
        let fd = unsafe { shm_open(name.as_ptr(), 0x0002 | 0x0200 | 0x0800, 0o600) };
        if fd < 0 { return Err(io::Error::last_os_error()) }
        unsafe { shm_unlink(name.as_ptr()); }
        let file = unsafe { File::from_raw_fd(fd) };
        if unsafe { fcntl(fd, 2, 1) } < 0 { return Err(io::Error::last_os_error()) } // FD_CLOEXEC
        file.set_len(SIZE as u64)?;
        let memory = map(fd)?;
        let window = unsafe { Window::new(memory, Side::Provider) };
        window.initialize();
        let (ours, theirs) = std::os::unix::net::UnixStream::pair()?;
        let bell = File::from(OwnedFd::from(ours));
        let shared = Arc::new(Shared {
            tls: std::sync::OnceLock::new(),
            memory, window, bell: bell.try_clone()?, gone: false.into(),
            slots: std::array::from_fn(|_| Slot { half: Mutex::new(Half::NEW), changed: Condvar::new() }),
        });
        Ok((Service { shared, bell }, Guest { window: file.into(), events: theirs.into() }))
    }

    /// Answers exchanges until the VM is gone, each with `handler` on its
    /// own thread. A handler that returns without `finish` resets its
    /// exchange, so the guest never takes a short body for a whole one.
    pub fn serve(mut self, handler: impl Fn(Exchange) + Send + Sync + 'static) -> io::Result<()> {
        let handler = Arc::new(handler);
        let window = self.shared.window;
        let result = loop {
            if window.sleep() {
                match self.bell.read(&mut [0; 256]) {
                    Ok(0) => break Ok(()),
                    Ok(_) => {}
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) => break Err(error),
                }
                window.wake();
            }
            let mut changed = window.changed();
            while changed != 0 {
                let slot = changed.trailing_zeros() as usize;
                changed &= changed - 1;
                if slot < SLOTS { self.changed(slot, &handler); }
            }
        };
        self.shared.gone.store(true, std::sync::atomic::Ordering::Release);
        for slot in 0..SLOTS {
            drop(self.shared.lock(slot)); // Whoever was about to wait now does.
            self.shared.slots[slot].changed.notify_all();
        }
        result
    }

    fn changed<H: Fn(Exchange) + Send + Sync + 'static>(&self, slot: usize, handler: &Arc<H>) {
        let shared = &self.shared;
        let mut half = shared.lock(slot);
        if half.idle() && shared.window.close(slot, &mut half) { shared.announce(slot); }
        if !shared.window.accept(slot, &mut half) {
            shared.slots[slot].changed.notify_all();
            return
        }
        drop(half);
        let exchange = Exchange { shared: shared.clone(), slot, ended: false };
        let handler = handler.clone();
        // Without a thread the exchange is dropped, which resets it.
        let _ = std::thread::Builder::new().name(format!("exchange {slot}")).spawn(move || handler(exchange));
    }
}

pub type Headers = Vec<(String, Vec<u8>)>;

#[derive(Debug)]
pub struct Request { pub method: String, pub url: String, pub headers: Headers }

/// A request being answered. Reading gives the request's body, and writing
/// sends the response's after `respond`.
pub struct Exchange { shared: Arc<Shared>, slot: usize, ended: bool }

impl Exchange {
    /// The request's head. Call this once, before reading the body.
    pub fn request(&mut self) -> io::Result<Request> {
        parse(&self.read_head()?)
    }

    /// Opt into the VM-local TLS endpoint. Control frames cannot be HTTP
    /// methods and never reach an upstream. All HTTP still goes to the caller.
    pub fn gateway_request(mut self) -> io::Result<Option<(Self, Request)>> {
        let head = self.read_head()?;
        let mut fields = Fields(&head);
        if fields.next() == Some(Ok(window::TLS)) {
            let shared = self.shared.clone();
            let endpoint = shared.tls.get_or_init(tls::Endpoint::new).as_ref().map_err(|e| io::Error::other(e.to_string()))?;
            endpoint.answer(self, fields)?;
            return Ok(None)
        }
        Ok(Some((self, parse(&head)?)))
    }

    fn read_head(&mut self) -> io::Result<Vec<u8>> {
        let mut size = [0; 4];
        self.read_exact(&mut size)?;
        let size = u32::from_le_bytes(size) as usize;
        if size > HEAD_BYTES { return Err(invalid("the head is too large")) }
        let mut head = vec![0; size];
        self.read_exact(&mut head)?;
        Ok(head)
    }

    /// Sends the response's head.
    pub fn respond(&self, status: u16, headers: &[(&str, &[u8])]) -> io::Result<()> {
        let mut head = vec![0; 4];
        let status = status.to_string();
        let pairs = headers.iter().flat_map(|(name, value)| [name.as_bytes(), value]);
        for field in std::iter::once(status.as_bytes()).chain(pairs) {
            head.extend((field.len() as u32).to_le_bytes());
            head.extend(field);
        }
        let size = head.len() - 4;
        if size > HEAD_BYTES || headers.len() > HEADERS { return Err(invalid("the head is too large")) }
        head[..4].copy_from_slice(&(size as u32).to_le_bytes());
        (&*self).write_all(&head)
    }

    /// Whether the guest has given up, for a handler that waits for something
    /// else. Reading and writing find out on their own.
    pub fn abandoned(&self) -> bool {
        self.shared.gone() || self.shared.window.abandoned(self.slot, &self.shared.lock(self.slot))
    }

    /// The whole body is sent.
    pub fn finish(mut self) {
        self.shared.window.end(self.slot, &mut self.shared.lock(self.slot));
        self.ended = true;
    }
}

impl Drop for Exchange {
    fn drop(&mut self) {
        let mut half = self.shared.lock(self.slot);
        if !self.ended { self.shared.window.reset(self.slot, &mut half); }
        self.shared.window.done(self.slot, &mut half);
        // Or when the guest is done with the response, in `changed`.
        self.shared.window.close(self.slot, &mut half);
        drop(half);
        self.shared.announce(self.slot);
    }
}

// As with a TcpStream, one thread may read while another writes.
impl io::Read for &Exchange {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if bytes.is_empty() { return Ok(0) }
        let n = self.shared.wait(self.slot, |window, half| Ok(match window.read(self.slot, half, bytes)? {
            Read::Bytes(n) => Some(n),
            Read::End => Some(0),
            Read::Wait => None,
        }))?;
        if n > 0 { self.shared.announce(self.slot); }
        Ok(n)
    }
}

impl io::Write for &Exchange {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() { return Ok(0) }
        let n = self.shared.wait(self.slot, |window, half| Ok(Some(window.write(self.slot, half, bytes)?).filter(|&n| n > 0)))?;
        self.shared.announce(self.slot);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}

impl io::Read for Exchange {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> { (&*self).read(bytes) }
}

impl io::Write for Exchange {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> { (&*self).write(bytes) }
    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}

fn invalid(message: &str) -> io::Error { io::Error::new(io::ErrorKind::InvalidData, message) }

fn token(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b))
}

// What could be read in two ways further on is refused: names and methods
// that are not tokens, URLs with spaces or anything but ASCII, and values
// with line ends or NULs.
fn parse(head: &[u8]) -> io::Result<Request> {
    let fields = Fields(head).take(2 * HEADERS + 3).collect::<Result<Vec<_>, _>>().map_err(failure)?;
    let [method, url, headers @ ..] = &fields[..] else { return Err(invalid("the head is too short")) };
    if headers.len() % 2 != 0 || headers.len() > 2 * HEADERS { return Err(invalid("the headers are uneven or too many")) }
    if !token(method) { return Err(invalid("bad method")) }
    let scheme = url.starts_with(b"http://") || url.starts_with(b"https://");
    if !scheme || !url.iter().all(u8::is_ascii_graphic) { return Err(invalid("bad URL")) }
    let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).unwrap(); // ASCII by now.
    let headers = headers.chunks(2).map(|pair| {
        if !token(pair[0]) { return Err(invalid("bad header name")) }
        if pair[1].iter().any(|b| matches!(b, b'\r' | b'\n' | 0)) { return Err(invalid("bad header value")) }
        Ok((text(pair[0]), pair[1].to_vec()))
    }).collect::<io::Result<_>>()?;
    Ok(Request { method: text(method), url: text(url), headers })
}
