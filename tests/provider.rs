// Downloads through Borderguard, from tests/borderguard-upstream.py or, with
// --cfg live, from npm's registry itself.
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
use core::fmt::Write;
use http::Http;
use limits::http::{HEAD_BYTES, SLOTS};
use window::{Error, Fields, Half, Read};

static mut BUFFER: [u8; 65536] = [0; 65536];

struct Text { bytes: [u8; 200], length: usize }
impl Write for Text {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        let end = self.length + text.len();
        self.bytes.get_mut(self.length..end).ok_or(core::fmt::Error)?.copy_from_slice(text.as_bytes());
        self.length = end;
        Ok(())
    }
}
fn text(parts: core::fmt::Arguments) -> Text {
    let mut text = Text { bytes: [0; 200], length: 0 };
    text.write_fmt(parts).unwrap();
    text
}
macro_rules! say { ($($part:tt)*) => {{ let t = text(format_args!($($part)*)); user::user_log(&t.bytes[..t.length]); }} }

// What a transfer came to.
#[derive(Clone, Copy, PartialEq, Debug)]
struct Outcome { status: u32, size: u64, whole: bool }

#[derive(Clone, Copy)]
struct Job { half: Half, busy: bool, index: usize, status: u32, size: u64 }

// Asks for `count` URLs, as many at a time as there are slots, and gives
// `done` each one's end. `first` sees the beginning of each piece.
fn run(http: &Http, count: usize, url: impl Fn(usize) -> Text, piece: impl Fn(usize, u64, &[u8]), mut done: impl FnMut(usize, Outcome)) {
    static mut JOBS: [Job; SLOTS] = [const { Job { half: Half::NEW, busy: false, index: 0, status: 0, size: 0 } }; SLOTS];
    let (jobs, buffer) = unsafe { (&mut *&raw mut JOBS, &mut *&raw mut BUFFER) };
    let (mut begun, mut ended) = (0, 0);
    while ended < count {
        let mut moved = false;
        for (slot, job) in jobs.iter_mut().enumerate() {
            if !job.busy {
                if begun == count { continue }
                let url = url(begun);
                if !http.begin(slot, &mut job.half, &[b"GET", &url.bytes[..url.length], b"accept", b"*/*"]).unwrap() { continue }
                http.window.end(slot, &mut job.half);
                *job = Job { half: job.half, busy: true, index: begun, status: 0, size: 0 };
                begun += 1;
                http.announce(slot);
            }
            let end = if job.status == 0 {
                match http.response(slot, &mut job.half, &mut buffer[..HEAD_BYTES]) {
                    Ok(None) => continue,
                    Ok(Some(head)) => {
                        let status = Fields(head).next().unwrap().unwrap();
                        job.status = status.iter().fold(0, |n, digit| 10 * n + (digit - b'0') as u32);
                        None
                    }
                    Err(Error::Reset) => Some(false),
                    Err(error) => panic!("{error:?}"),
                }
            } else {
                match http.window.read(slot, &mut job.half, buffer) {
                    Ok(Read::Wait) => continue,
                    Ok(Read::Bytes(n)) => { piece(job.index, job.size, &buffer[..n]); job.size += n as u64; None }
                    Ok(Read::End) => Some(true),
                    Err(Error::Reset) => Some(false),
                    Err(error) => panic!("{error:?}"),
                }
            };
            if let Some(whole) = end {
                http.window.done(slot, &mut job.half);
                job.busy = false;
                ended += 1;
                done(job.index, Outcome { status: job.status, size: job.size, whole });
            }
            http.announce(slot);
            moved = true;
        }
        if !moved { http.wait().unwrap(); }
    }
}

#[cfg(live)]
fn check(http: &Http) {
    const URLS: [&str; 4] = ["https://registry.npmjs.org/react", "https://registry.npmjs.org/typescript/-/typescript-5.9.3.tgz",
        "https://example.com/", "https://127.0.0.1/"];
    run(http, URLS.len(), |i| text(format_args!("{}", URLS[i])), |_, _, _| {},
        |i, end| say!("{}: {} {} {}\n", URLS[i], end.status, end.size, if end.whole { "whole" } else { "cut" }));
}

#[cfg(all(not(live), not(bench_http)))]
fn check(http: &Http) {
    // Byte i of a file is i % 251, and its size is in its name.
    static mut PATTERN: [u8; 65536 + 251] = [0; 65536 + 251];
    let pattern = unsafe { for (i, byte) in (*&raw mut PATTERN).iter_mut().enumerate() { *byte = (i % 251) as u8; } &*&raw const PATTERN };
    let same = |_: usize, at: u64, bytes: &[u8]| { let from = (at % 251) as usize; assert!(*bytes == pattern[from..from + bytes.len()]); };
    let size = |i: usize| (i * 7919 % 400_000) as u64;
    let url = |name: &str, size: u64| text(format_args!("https://registry.npmjs.org/{name}/-/{size}.tgz"));

    run(http, 2000, |i| url("file", size(i)), same, |i, end| assert!(end == Outcome { status: 200, size: size(i), whole: true }));
    say!("2000 files\n");
    run(http, 1, |_| url("file", 1 << 30), same, |_, end| assert!(end == Outcome { status: 200, size: 1 << 30, whole: true }));
    say!("1 GiB\n");
    // Whatever the guest has not read by then goes with it, even the head.
    run(http, 100, |_| url("cut", 100_000), same, |_, end| assert!(matches!(end.status, 0 | 200) && end.size < 100_000 && !end.whole));
    say!("100 cut short\n");
    // A version's metadata is mapped but not allowed; the rest is unknown.
    run(http, 300, |i| match i % 3 {
        0 => text(format_args!("https://registry.npmjs.org/file/latest")),
        1 => text(format_args!("https://example.com/")),
        _ => text(format_args!("https://registry.npmjs.org/a/../file")),
    }, |_, _, _| {}, |i, end| assert!(end.status == [471, 475, 480][i % 3] && end.whole));
    say!("300 denied\n");
}

#[cfg(bench_http)]
include!("../bench/mac/http.rs");

#[unsafe(no_mangle)]
extern "C" fn user_main() -> usize {
    let http = unsafe { Http::new() }.unwrap();
    check(&http);
    user::user_log(b"provider passed\n")
}
