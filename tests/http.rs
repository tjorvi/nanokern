// The HTTP service under load, against http/fake.rs. One thread drives every
// exchange, as a translator would.
#![no_std]
#![no_main]
#[allow(dead_code)]
#[path = "../src/nanokern/guest/user.rs"]
mod user;
#[path = "../src/nanokern/limits.rs"]
mod limits;
#[allow(dead_code)]
#[path = "../src/nanogate/window.rs"]
mod window;
#[path = "../src/nanokern/guest/http.rs"]
mod http;
use core::arch::asm;
use core::fmt::Write;
use http::Http;
use limits::http::SLOTS;
use window::{Error, Fields, Half, Read};

const CHUNK: usize = 65536;
static mut BUFFER: [u8; CHUNK] = [0; CHUNK];
static mut PATTERN: [u8; CHUNK + 251] = [0; CHUNK + 251];
static mut JOBS: [Job; SLOTS] = [const { Job::NEW }; SLOTS];

#[derive(Clone, Copy, PartialEq)]
enum Kind { Free, Bytes, Slow, Echo, Cut, Early, Hang, Cancel }

#[derive(Clone, Copy)]
struct Job { half: Half, kind: Kind, size: u64, sent: u64, received: u64, head: bool, turns: u32 }

impl Job {
    const NEW: Job = Job { half: Half::NEW, kind: Kind::Free, size: 0, sent: 0, received: 0, head: false, turns: 0 };
}

struct Text { bytes: [u8; 120], length: usize }
impl Write for Text {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        let end = self.length + text.len();
        self.bytes.get_mut(self.length..end).ok_or(core::fmt::Error)?.copy_from_slice(text.as_bytes());
        self.length = end;
        Ok(())
    }
}

macro_rules! text { ($($part:tt)*) => {{
    let mut text = Text { bytes: [0; 120], length: 0 };
    write!(text, $($part)*).unwrap();
    text
}} }
macro_rules! say { ($($part:tt)*) => {{ let t = text!($($part)*); user::user_log(&t.bytes[..t.length]); }} }

fn milliseconds() -> u64 {
    let (t, hz): (u64, u64);
    unsafe { asm!("isb", "mrs {}, cntvct_el0", "mrs {}, cntfrq_el0", out(reg) t, out(reg) hz, options(nostack)) }
    t * 1000 / hz
}

// Moves one exchange as far as it goes for now. True when it has ended, the
// way its kind should. Otherwise `again` says whether there may be more at
// once, which the provider will not announce.
fn step(http: &Http, slot: usize, job: &mut Job, again: &mut bool) -> Result<bool, Error> {
    let (window, half) = (&http.window, &mut job.half);
    let (buffer, pattern) = unsafe { (&mut *&raw mut BUFFER, &*&raw const PATTERN) };
    let mut moved = false;
    // A few chunks at a time, so that one fast exchange leaves room for others.
    for round in 0..5 {
        if round == 4 { *again = true; break }
        let mut progress = false;
        if matches!(job.kind, Kind::Echo | Kind::Early) && job.sent < job.size {
            let n = (job.size - job.sent).min(CHUNK as u64) as usize;
            let from = (job.sent % 251) as usize;
            match window.write(slot, half, &pattern[from..from + n]) {
                Ok(n) => {
                    job.sent += n as u64;
                    if job.sent == job.size { window.end(slot, half); }
                    progress |= n > 0;
                }
                // The answer came before the whole request was read.
                Err(Error::Reset) if job.kind == Kind::Early => job.sent = job.size,
                Err(error) => return Err(error),
            }
        }
        if !job.head {
            match http.response(slot, half, buffer) {
                Ok(None) => {}
                Ok(Some(head)) => {
                    let mut fields = Fields(head);
                    let expected: &[u8] = if job.kind == Kind::Early { b"413" } else { b"200" };
                    assert!(fields.next() == Some(Ok(expected)));
                    job.head = true;
                    progress = true;
                }
                // Cut short so quickly that the head went too.
                Err(Error::Reset) if job.kind == Kind::Cut => return Ok(true),
                Err(error) => return Err(error),
            }
        }
        if job.head {
            match window.read(slot, half, buffer) {
                Ok(Read::Bytes(n)) => {
                    let from = (job.received % 251) as usize;
                    assert!(job.kind == Kind::Hang || buffer[..n] == pattern[from..from + n]);
                    job.received += n as u64;
                    progress = true;
                }
                Ok(Read::Wait) => {}
                Ok(Read::End) => {
                    let whole = match job.kind { Kind::Early => 0, Kind::Cut | Kind::Hang => u64::MAX, _ => job.size };
                    assert!(job.received == whole);
                    return Ok(true)
                }
                Err(Error::Reset) if job.kind == Kind::Cut => { assert!(job.received < job.size); return Ok(true) }
                Err(error) => return Err(error),
            }
        }
        if !progress { break }
        moved = true;
    }
    if moved { http.announce(slot); job.turns += 1; }
    Ok(job.kind == Kind::Cancel && job.turns > (slot % 7) as u32)
}

// Runs `count` exchanges, as many at once as `slots`. `next` says what the
// nth is.
fn run(http: &Http, slots: usize, count: usize, next: impl Fn(usize) -> (Kind, u64)) -> Result<(), Error> {
    let jobs = unsafe { &mut *&raw mut JOBS };
    let (mut begun, mut ended) = (0, 0);
    let mut ready = u64::MAX;
    while ended < count {
        let mut more = 0;
        for slot in 0..slots {
            if ready >> slot & 1 == 0 { continue }
            let job = &mut jobs[slot];
            if job.kind == Kind::Free {
                if begun == count { continue }
                let (kind, size) = next(begun);
                let url = match kind {
                    Kind::Echo => text!("https://fake/echo"),
                    Kind::Cut => text!("https://fake/cut/{size}"),
                    Kind::Early => text!("https://fake/early"),
                    Kind::Hang => text!("https://fake/hang"),
                    Kind::Slow => text!("https://fake/slow/{size}"),
                    _ => text!("https://fake/bytes/{size}"),
                };
                if !http.begin(slot, &mut job.half, &[b"POST", &url.bytes[..url.length], b"accept", b"*/*"])? { continue }
                begun += 1;
                *job = Job { half: job.half, kind, size, ..Job::NEW };
                if size == 0 || !matches!(kind, Kind::Echo | Kind::Early) { http.window.end(slot, &mut job.half); }
                http.announce(slot);
            }
            let mut again = false;
            let over = step(http, slot, job, &mut again)?;
            if again { more |= 1 << slot; }
            if over {
                if job.kind == Kind::Cancel { http.window.reset(slot, &mut job.half); }
                http.window.done(slot, &mut job.half);
                http.announce(slot);
                job.kind = Kind::Free;
                ended += 1;
            }
        }
        ready = if more != 0 { more | http.window.changed() } else if ended < count { http.wait()? } else { 0 };
    }
    Ok(())
}

#[unsafe(no_mangle)]
extern "C" fn user_main() -> usize {
    for (i, byte) in unsafe { (*&raw mut PATTERN).iter_mut().enumerate() } { *byte = (i % 251) as u8; }
    let http = unsafe { Http::new() }.unwrap();
    let mut start = milliseconds();
    let mut lap = || { let now = milliseconds(); let took = now - start; start = now; took };

    run(&http, 1, 1000, |_| (Kind::Bytes, 100)).unwrap();
    say!("1000 small, one at a time: {} ms\n", lap());
    run(&http, SLOTS, 10_000, |_| (Kind::Bytes, 2000)).unwrap();
    say!("10000 small, 64 at a time: {} ms\n", lap());
    run(&http, 1, 1, |_| (Kind::Bytes, 4 << 30)).unwrap();
    say!("4 GiB down: {} ms\n", lap());
    run(&http, SLOTS, 64, |_| (Kind::Bytes, 32 << 20)).unwrap();
    say!("64 x 32 MiB down: {} ms\n", lap());
    run(&http, SLOTS, 500, |n| (Kind::Echo, (n * 7919 % 1_000_000) as u64)).unwrap();
    say!("500 echoes: {} ms\n", lap());
    run(&http, SLOTS, 5000, |n| match n % 5 {
        0 => (Kind::Cancel, 50_000_000),
        1 => (Kind::Cut, 300_000),
        2 => (Kind::Early, 5_000_000),
        3 => (Kind::Echo, 70_000),
        _ => (Kind::Bytes, 200_000),
    }).unwrap();
    say!("5000 mixed with failures: {} ms\n", lap());

    // Responses no one reads hold up nothing else, and neither does a slow
    // provider.
    let jobs = unsafe { &mut *&raw mut JOBS };
    for slot in 32..SLOTS {
        while !http.begin(slot, &mut jobs[slot].half, &[b"GET", b"https://fake/hang"]).unwrap() { http.wait().unwrap(); }
        http.announce(slot);
    }
    run(&http, 32, 1000, |n| if n < 8 { (Kind::Slow, 100_000) } else { (Kind::Bytes, 1_000_000) }).unwrap();
    say!("1000 beside 32 stalled: {} ms\n", lap());
    for slot in 32..SLOTS {
        http.window.reset(slot, &mut jobs[slot].half);
        http.announce(slot);
    }

    // Others cannot reach the window, nor the kernel through a system call.
    const FAULT: usize = 256;
    assert!(user::launch(b"reader") == FAULT);
    assert!(user::launch(b"ringer") == FAULT);
    assert!(user::user_log(unsafe { core::slice::from_raw_parts(0x6000_4000 as *const u8, 8) }) != 0);

    // The provider's death, with every slot but one busy, ends the VM. Should
    // it not, a guest that saw it go says so.
    for slot in 1..SLOTS {
        while !http.begin(slot, &mut jobs[slot].half, &[b"GET", b"https://fake/hang"]).unwrap() { http.wait().unwrap(); }
        http.announce(slot);
    }
    user::user_log(b"http passed\n");
    while !http.begin(0, &mut jobs[0].half, &[b"GET", b"https://fake/die"]).unwrap() { http.wait().unwrap(); }
    http.announce(0);
    while http.wait().is_ok() {}
    for slot in 0..SLOTS {
        assert!(http.window.read(slot, &mut jobs[slot].half, &mut [0; 8]) == Err(Error::Gone));
        assert!(http.begin(slot, &mut jobs[slot].half, &[b"GET", b"https://fake/echo"]) == Err(Error::Gone));
    }
    user::sleep_ms(5000);
    user::user_log(b"the VM outlived its provider\n")
}
