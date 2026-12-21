// The HTTP window without a VM: the test plays the guest, first an honest
// one and then one that writes anything anywhere.
use nano_http::limits::http::{HEAD_BYTES, REQUEST_BYTES, SLOTS};
use nano_http::window::{Error, Half, Read, SIZE, Side, Window};
use nano_http::{Exchange, Guest, Service, map};
use std::io::{Read as _, Write as _};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

const LIMIT: Duration = Duration::from_secs(60);

struct Client { window: Window, memory: *mut u8, bell: UnixStream, done: mpsc::Receiver<()> }

// A panic in a handler is a bug, whatever the guest did.
static PANICS: AtomicUsize = AtomicUsize::new(0);

fn start(handler: impl Fn(Exchange) + Send + Sync + 'static) -> Client {
    static HOOK: std::sync::Once = std::sync::Once::new();
    HOOK.call_once(|| {
        let old = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| { PANICS.fetch_add(1, SeqCst); old(info) }));
    });
    let (service, Guest { window, events }) = Service::new().unwrap();
    let memory = map(window.as_raw_fd()).unwrap();
    let (finished, done) = mpsc::channel();
    std::thread::spawn(move || { service.serve(handler).unwrap(); finished.send(()).unwrap(); });
    let window = unsafe { Window::new(memory, Side::Guest) };
    assert!(window.current());
    Client { window, memory, bell: events.into(), done }
}

impl Client {
    fn announce(&self, slot: usize) { if self.window.announce(slot) { (&self.bell).write_all(&[0]).unwrap(); } }

    // The slots that changed. Fails if the provider leaves it hanging.
    fn wait(&self) -> u64 {
        if self.window.sleep() {
            self.bell.set_read_timeout(Some(LIMIT)).unwrap();
            assert!((&self.bell).read(&mut [0; 64]).expect("a wake-up went missing") > 0);
            self.window.wake();
        }
        self.window.changed()
    }

    fn retry<T>(&self, mut attempt: impl FnMut() -> Option<T>) -> T {
        let start = Instant::now();
        loop {
            if let Some(value) = attempt() { return value }
            assert!(start.elapsed() < LIMIT, "stuck");
            self.wait();
        }
    }

    fn open(&self, slot: usize, half: &mut Half, url: &str) {
        self.retry(|| self.window.open(slot, half).then_some(()));
        let head = head(&[b"POST", url.as_bytes()]);
        assert_eq!(self.window.write(slot, half, &head), Ok(head.len()));
        self.announce(slot);
    }

    fn finish(self) {
        drop(self.bell);
        self.done.recv_timeout(LIMIT).expect("the service outlived the VM");
        assert_eq!(PANICS.load(SeqCst), 0);
    }
}

fn head(fields: &[&[u8]]) -> Vec<u8> {
    let body: Vec<u8> = fields.iter().flat_map(|f| [&(f.len() as u32).to_le_bytes(), *f].concat()).collect();
    [&(body.len() as u32).to_le_bytes()[..], &body].concat()
}

struct Random(u64);
impl Random {
    fn next(&mut self) -> u64 { self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17; self.0 }
    fn below(&mut self, n: usize) -> usize { (self.next() % n as u64) as usize }
}

fn echo(mut exchange: Exchange) {
    let mut run = || -> std::io::Result<()> {
        exchange.request()?;
        let mut buffer = vec![0; 50_000];
        loop {
            let n = exchange.read(&mut buffer)?;
            if n == 0 { return Ok(()) }
            exchange.write_all(&buffer[..n])?;
        }
    };
    if run().is_ok() { exchange.finish() }
}

// Every slot in use at once, many times over, with bodies that wrap the rings.
#[test]
fn echoes() {
    let client = start(echo);
    let mut random = Random(0x1234_5678_9abc_def1);
    let mut halves = [Half::NEW; SLOTS];
    let mut work = [(0usize, 0usize, 0usize, false); SLOTS]; // size, sent, received, open
    let (mut begun, mut finished) = (0, 0);
    let mut buffer = vec![0; 40_000];
    let start = Instant::now();
    while finished < 5000 {
        assert!(start.elapsed() < LIMIT, "stuck after {finished}");
        let mut moved = false;
        for slot in 0..SLOTS {
            let (half, (size, sent, received, open)) = (&mut halves[slot], &mut work[slot]);
            if !*open {
                if begun == 5000 || !client.window.open(slot, half) { continue }
                begun += 1;
                let head = head(&[b"POST", b"http://x/"]);
                assert_eq!(client.window.write(slot, half, &head), Ok(head.len()));
                (*size, *sent, *received, *open) = (random.below(300_000) / (1 + random.below(100)), 0, 0, true);
                if *size == 0 { client.window.end(slot, half); }
                client.announce(slot);
                moved = true;
            }
            if *sent < *size {
                let n = (*size - *sent).min(1 + random.below(40_000));
                for (i, byte) in buffer[..n].iter_mut().enumerate() { *byte = ((*sent + i) % 251 + slot) as u8; }
                let n = client.window.write(slot, half, &buffer[..n]).unwrap();
                *sent += n;
                if *sent == *size { client.window.end(slot, half); }
                if n > 0 { client.announce(slot); moved = true; }
            }
            match client.window.read(slot, half, &mut buffer).unwrap() {
                Read::Bytes(n) => {
                    assert!(buffer[..n].iter().enumerate().all(|(i, b)| *b == ((*received + i) % 251 + slot) as u8));
                    *received += n;
                    client.announce(slot);
                    moved = true;
                }
                Read::End => {
                    assert_eq!(received, size);
                    client.window.done(slot, half);
                    client.announce(slot);
                    *open = false;
                    finished += 1;
                    moved = true;
                }
                Read::Wait => {}
            }
        }
        if !moved { client.wait(); }
    }
    client.finish();
}

#[test]
fn endings() {
    let client = start(|mut exchange| {
        let Ok(request) = exchange.request() else { return };
        match request.url.as_str() {
            "http://x/cut" => { exchange.write_all(b"half").unwrap(); } // and no finish
            "http://x/panic" => std::panic::resume_unwind(Box::new(())), // past the hook
            "http://x/early" => { exchange.write_all(b"no").unwrap(); exchange.finish() }
            _ => while exchange.write(&[1; 9000]).is_ok() {}
        }
    });
    let window = client.window;
    let mut buffer = [0; 9000];
    for round in 0..200 {
        let slot = round % 3;
        static mut HALVES: [Half; 3] = [Half::NEW; 3];
        let half = unsafe { &mut (*&raw mut HALVES)[slot] };
        // Neither a body cut short nor a handler that died looks complete.
        for url in ["http://x/cut", "http://x/panic"] {
            client.open(slot, half, url);
            window.end(slot, half);
            let error = client.retry(|| match window.read(slot, half, &mut buffer) {
                Ok(Read::End) => panic!("a short body looks complete"),
                Ok(_) => None,
                Err(error) => Some(error),
            });
            assert_eq!(error, Error::Reset);
            window.done(slot, half);
            client.announce(slot);
        }
        // An answer before the request's body is all sent: writing fails,
        // and the answer is still there.
        client.open(slot, half, "http://x/early");
        client.retry(|| window.write(slot, half, &[0; 9000]).err());
        assert_eq!(client.retry(|| match window.read(slot, half, &mut buffer).unwrap() {
            Read::Bytes(n) => Some(n), Read::End => panic!(), Read::Wait => None }), 2);
        window.done(slot, half);
        client.announce(slot);
        // Giving up halfway frees the slot, which the next round needs.
        client.open(slot, half, "http://x/endless");
        client.retry(|| matches!(window.read(slot, half, &mut buffer).unwrap(), Read::Bytes(_)).then_some(()));
        window.reset(slot, half);
        client.announce(slot);
    }
    client.finish();
}

// The VM's death ends handlers that wait in either direction.
#[test]
fn death() {
    static ACTIVE: AtomicUsize = AtomicUsize::new(0);
    let client = start(|mut exchange| {
        ACTIVE.fetch_add(1, SeqCst);
        let url = exchange.request().unwrap().url;
        if url.ends_with("r") { assert!(exchange.read(&mut [0; 10]).is_err()); }
        else { while exchange.write(&[0; 9000]).is_ok() {} }
        ACTIVE.fetch_sub(1, SeqCst);
    });
    let mut halves = [Half::NEW; SLOTS];
    for (slot, half) in halves.iter_mut().enumerate() {
        client.open(slot, half, if slot % 2 == 0 { "http://x/r" } else { "http://x/w" });
    }
    while ACTIVE.load(SeqCst) < SLOTS { std::thread::sleep(Duration::from_millis(1)); }
    client.finish();
    let start = Instant::now();
    while ACTIVE.load(SeqCst) > 0 { assert!(start.elapsed() < LIMIT); std::thread::sleep(Duration::from_millis(1)); }
}

#[test]
fn heads() {
    let (results, answers) = mpsc::channel();
    let client = start(move |mut exchange| results.send(exchange.request().map(|r| (r.url, r.headers.len())).ok()).unwrap());
    let long = vec![b'a'; HEAD_BYTES];
    let many: Vec<&[u8]> = [&b"GET"[..], b"http://x/"].into_iter().chain((0..600).map(|_| &b"a"[..])).collect();
    let mut cases: Vec<(Vec<u8>, bool)> = vec![
        (head(&[b"GET", b"https://x/"]), true),
        (head(&[b"GET", b"https://x/", b"a", b"b", b"c", b""]), true),
        (head(&[b"GET"]), false), (head(&[]), false),
        (head(&[b"GET", b"https://x/", b"a"]), false),
        (head(&[b"GET ", b"https://x/"]), false), (head(&[b"", b"https://x/"]), false),
        (head(&[b"GET", b"https://x/ HTTP/1.1\r\n"]), false),
        (head(&[b"GET", b"file:///etc/passwd"]), false),
        (head(&[b"GET", "https://\u{e9}/".as_bytes()]), false),
        (head(&[b"GET", b"https://x/", b"a:", b"b"]), false),
        (head(&[b"GET", b"https://x/", b"a", b"b\r\nHost: y"]), false),
        (head(&many), false), (head(&[b"GET", &long]), false),
    ];
    cases.push((u32::MAX.to_le_bytes().to_vec(), false));
    cases.push(([12u32.to_le_bytes(), u32::MAX.to_le_bytes(), [1; 4], [1; 4]].concat(), false));
    let mut half = Half::NEW;
    for (head, good) in cases {
        client.retry(|| client.window.open(0, &mut half).then_some(()));
        assert_eq!(client.window.write(0, &mut half, &head), Ok(head.len()));
        client.window.end(0, &mut half);
        client.announce(0);
        assert_eq!(answers.recv_timeout(LIMIT).unwrap().is_some(), good, "{:?}", &head[..head.len().min(60)]);
        client.window.done(0, &mut half);
        client.announce(0);
    }
    client.finish();
}

// Random words over the records and heads while the provider works. It must
// neither panic nor touch anything outside the window, nor start more
// handlers than there are slots, and it must still see the VM's end.
#[test]
fn hostile() {
    let active = Arc::new(AtomicUsize::new(0));
    let (counter, handled) = (active.clone(), Arc::new(AtomicUsize::new(0)));
    let total = handled.clone();
    let client = start(move |exchange| {
        assert!(counter.fetch_add(1, SeqCst) < SLOTS);
        total.fetch_add(1, SeqCst);
        // Before the exchange ends, since its slot may be taken right after.
        struct Leave<'a>(&'a AtomicUsize);
        impl Drop for Leave<'_> { fn drop(&mut self) { self.0.fetch_sub(1, SeqCst); } }
        let mut exchange = exchange;
        let leave = Leave(&counter);
        let _ = exchange.request();
        let _ = exchange.read(&mut [0; 100_000]);
        let _ = exchange.write(&[0; 100_000]);
        drop(leave);
    });
    let mut random = Random(0xfeed_face_cafe_beef);
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(5) {
        for _ in 0..1000 {
            let at = match random.below(4) {
                0 => random.below(1024),
                1 | 2 => 16384 + 128 * random.below(2 * SLOTS) + 4 * random.below(3),
                _ => 32768 + random.below(SIZE - 32768),
            } & !3;
            // Often a plausible state, with a small number and the open bit.
            let value = match random.below(3) {
                0 => random.next() as u32,
                1 => (random.below(8) << 8 | random.below(64)) as u32,
                _ => random.below(200_000) as u32,
            };
            unsafe { (*(client.memory.add(at) as *const std::sync::atomic::AtomicU32)).store(value, SeqCst); }
            if random.below(8) == 0 { let _ = client.window.announce(random.below(SLOTS)); }
        }
        client.bell.set_nonblocking(true).unwrap();
        let _ = (&client.bell).write(&[0]);
        let _ = (&client.bell).read(&mut [0; 4096]);
    }
    assert!(handled.load(SeqCst) > 100, "only {} handlers ran", handled.load(SeqCst));
    client.finish();
}

// Both sides by hand, for what the others only hit by chance.
#[test]
fn refusals() {
    let layout = std::alloc::Layout::from_size_align(SIZE, 16384).unwrap();
    let memory = unsafe { std::alloc::alloc_zeroed(layout) };
    let (guest, provider) = unsafe { (Window::new(memory, Side::Guest), Window::new(memory, Side::Provider)) };
    provider.initialize();
    // A record's words, the guest's first: state, sent, received.
    let word = |side: usize, i: usize| unsafe { &*(memory.add(16384 + 128 * side + 4 * i) as *const std::sync::atomic::AtomicU32) };
    let (mut g, mut p) = (Half::NEW, Half::NEW);
    let mut buffer = [0; 100];
    assert!(!provider.accept(0, &mut p));
    assert!(guest.open(0, &mut g) && !guest.open(0, &mut g));
    assert!(provider.accept(0, &mut p) && !provider.accept(0, &mut p));

    // Counts that no honest peer has: more than the ring holds, or less
    // than was taken already.
    assert_eq!(guest.write(0, &mut g, b"abc"), Ok(3));
    assert_eq!(provider.read(0, &mut p, &mut buffer[..2]), Ok(Read::Bytes(2)));
    for sent in [REQUEST_BYTES as u32 + 3, u32::MAX, 1] {
        word(0, 1).store(sent, SeqCst);
        assert_eq!(provider.read(0, &mut p, &mut buffer), Err(Error::Broken));
    }
    word(0, 1).store(3, SeqCst);
    assert_eq!(provider.read(0, &mut p, &mut buffer), Ok(Read::Bytes(1)));
    word(0, 2).store(1, SeqCst); // Received a byte that was never sent.
    assert_eq!(provider.write(0, &mut p, b"x"), Err(Error::Broken));
    word(0, 2).store(0, SeqCst);
    assert_eq!(provider.write(0, &mut p, b"x"), Ok(1));
    // Another exchange's number, before this one is over.
    let state = word(0, 0).swap(9 << 8 | 1, SeqCst);
    assert_eq!(provider.read(0, &mut p, &mut buffer), Err(Error::Broken));
    word(0, 0).store(state, SeqCst);

    // The guest quits with its body unfinished, so the provider must not
    // take what came for all of it, nor wait for the rest.
    assert_eq!(provider.read(0, &mut p, &mut buffer), Ok(Read::Wait));
    assert!(!provider.close(0, &mut p));
    assert!(!provider.abandoned(0, &p));
    guest.done(0, &mut g);
    assert!(provider.abandoned(0, &p));
    assert_eq!(provider.read(0, &mut p, &mut buffer), Err(Error::Reset));
    assert_eq!(provider.write(0, &mut p, b"x"), Err(Error::Reset));
    assert!(!guest.open(0, &mut g), "taken while the provider still works on it");
    provider.reset(0, &mut p);
    assert!(provider.close(0, &mut p) && guest.open(0, &mut g));
    // The unread byte of the last response is not in the next.
    assert_eq!(guest.read(0, &mut g, &mut buffer), Ok(Read::Wait));
    unsafe { std::alloc::dealloc(memory, layout); }
}

// Control frames can only drive the local TLS endpoint. No operation may
// fall through as an outbound request or return a private key.
#[test]
fn gateway_tls() {
    use nano_http::window::TLS;
    let ca = || {
        let client = start(|exchange| { assert!(!matches!(exchange.gateway_request(), Ok(Some(_)))); });
        let mut half = Half::NEW;
        let mut call = |op: &[u8], id: u32, data: &[u8]| {
            let request = head(&[TLS, op, &id.to_le_bytes(), data]);
            client.retry(|| client.window.open(0, &mut half).then_some(()));
            assert_eq!(client.window.write(0, &mut half, &request), Ok(request.len()));
            client.window.end(0, &mut half);
            client.announce(0);
            let mut response = Vec::new();
            let mut buf = [0; HEAD_BYTES];
            let result = loop {
                match client.window.read(0, &mut half, &mut buf) {
                    Ok(Read::Bytes(n)) => { response.extend_from_slice(&buf[..n]); client.announce(0); }
                    Ok(Read::Wait) => { client.wait(); }
                    Ok(Read::End) => break Some(response),
                    Err(_) => break None,
                }
            };
            client.window.done(0, &mut half);
            client.announce(0);
            result
        };
        let cert = call(b"ca", 0, &[]).unwrap();
        assert_eq!(call(b"ca", 0, &[]).unwrap(), cert);
        let text = String::from_utf8_lossy(&cert);
        assert!(text.contains("BEGIN CERTIFICATE") && !text.contains("PRIVATE KEY"));
        assert!(call(b"key", 0, &[]).is_none());
        assert!(call(b"open", u32::MAX, &[]).is_none());
        assert!(call(b"open", 0, &[]).is_some());
        assert!(call(b"open", 0, &[]).is_none());
        assert!(call(b"write", 0, b"before handshake").is_none());
        assert!(call(b"close", 0, &[]).is_some());
        assert!(call(b"read", 0, b"after close").is_none());
        client.finish();
        cert
    };
    assert_ne!(ca(), ca());
}
