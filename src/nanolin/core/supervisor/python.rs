// How much of a run went through Python, for nanostat: every message the
// dispatcher (ext/guest.py) gets is a turn, from its delivery to when the
// dispatcher asks for the next. It takes one at a time, so the turns add up to
// its busy time. No Python, no entries.
use crate::abi::metrics::{now, Histogram, TICKS};

const CALLS: usize = 512; // Linux call numbers
// A call Python answers, and one Rust has answered that Python only passes on.
const CALL: usize = 0;
const PASS: usize = CALLS;
const NAMED: usize = 2 * CALLS;
pub const FORK: usize = NAMED;
pub const EXIT: usize = NAMED + 1;
pub const THREAD: usize = NAMED + 2;
pub const THREAD_EXIT: usize = NAMED + 3;
pub const EXEC: usize = NAMED + 4;
pub const JOB: usize = NAMED + 5;
pub const INTERRUPT: usize = NAMED + 6; // Or a call's end.
pub const TIMER: usize = NAMED + 7;
const ALL: usize = NAMED + 8;
const QUEUE: usize = NAMED + 9;
const START: usize = NAMED + 10;
const NAMES: [&[u8]; 11] = [b"python.fork", b"python.exit", b"python.thread", b"python.thread-exit", b"python.exec",
    b"python.job", b"python.interrupt", b"python.timer", b"python.all", b"python.queue", b"python.start"];
const ABSENT: usize = 1; // The region is full; python.all still has it.

static mut ENTRIES: [usize; NAMED + NAMES.len()] = [0; NAMED + NAMES.len()];
static mut LAUNCHED: u64 = 0;

pub fn call(number: usize) -> usize { CALL + number.min(CALLS - 1) }
pub fn pass(number: usize) -> usize { PASS + number.min(CALLS - 1) }

fn register(slot: usize) -> usize {
    let mut text = [0u8; 16];
    let name: &[u8] = if slot < NAMED {
        text[..12].copy_from_slice(if slot < PASS { b"python.call." } else { b"python.pass." });
        let n = slot % CALLS;
        let digits = if n > 99 { 3 } else if n > 9 { 2 } else { 1 };
        let mut rest = n;
        for i in (0..digits).rev() { text[12 + i] = b'0' + (rest % 10) as u8; rest /= 10; }
        &text[..12 + digits]
    } else {
        NAMES[slot - NAMED]
    };
    Histogram::new(name, TICKS).map_or(ABSENT, |h| h.0 as usize)
}

fn entry(slot: usize) -> Option<Histogram> {
    let entry = unsafe { &mut (*(&raw mut ENTRIES))[slot] };
    if *entry == 0 { *entry = register(slot); }
    (*entry != ABSENT).then(|| Histogram(*entry as *mut u64))
}

fn record(slot: usize, ticks: u64) { if let Some(h) = entry(slot) { h.record(ticks); } }

// The guest's first process starts.
pub fn launched() { unsafe { if LAUNCHED == 0 { LAUNCHED = now(); } } }

// A dispatcher takes over a tree. The first process's own got here from its
// launch: the interpreter's start and its imports.
pub fn bound(first: bool) {
    entry(ALL); // First of all, so that there is room for it.
    if first { record(START, now().wrapping_sub(unsafe { LAUNCHED })); }
}

// A turn's start and kind, plus one so that zero means none.
#[derive(Clone, Copy)]
pub struct Turn(u64, usize);
impl Turn {
    pub const NONE: Turn = Turn(0, 0);

    // queued is when the call got here.
    pub fn start(slot: usize, queued: Option<u64>) -> Turn {
        let at = now();
        if let Some(queued) = queued { record(QUEUE, at.wrapping_sub(queued)); }
        Turn(at, slot + 1)
    }

    pub fn end(&mut self) {
        let Turn(at, slot) = core::mem::replace(self, Turn::NONE);
        if slot == 0 { return }
        let ticks = now().wrapping_sub(at);
        record(ALL, ticks);
        record(slot - 1, ticks);
    }
}
