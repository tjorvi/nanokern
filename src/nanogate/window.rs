// The memory the HTTP service's owner in the VM and a provider on the host
// share. Both sides use this file: the guest without std, the host through
// http/lib.rs.
//
// Every exchange, a request with its response, has a slot: a ring of bytes
// each way and two records, one written only by the guest and one only by
// the provider. Nothing is shared between slots. A position counts all bytes
// that ever went through a ring and wraps.
//
// The other side can write anything anywhere at any time. So a side never
// reads back what it wrote, keeps its own positions in `Half`, and checks
// each position it is given against them. Bytes are copied through raw
// pointers, never borrowed.
use crate::limits::http::{HEAD_BYTES, REQUEST_BYTES, RESPONSE_BYTES, SLOTS};
use core::ptr::copy_nonoverlapping;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering::*, fence};

pub const PAGE: usize = 16384;
const RECORDS: usize = PAGE;
const RECORD: usize = 128; // Keeps the two sides' words on separate cache lines.
const DATA: usize = 2 * PAGE;
const SLOT: usize = REQUEST_BYTES + RESPONSE_BYTES;
pub const SIZE: usize = DATA + SLOTS * SLOT;

const _: () = assert!(SLOTS <= 64 && SLOTS * 2 * RECORD <= PAGE && SIZE % PAGE == 0);
const _: () = assert!(HEAD_BYTES + 4 <= REQUEST_BYTES && HEAD_BYTES + 4 <= RESPONSE_BYTES);
const _: () = assert!(REQUEST_BYTES.is_power_of_two() && RESPONSE_BYTES.is_power_of_two());

// The first page. Each direction has a set of the slots that changed and
// whether its receiver sleeps.
const VERSION: usize = 0;
const CHANGED: usize = 128; // By receiver: the provider's, then the guest's.
const ASLEEP: usize = 384;
const GONE: usize = 640;
const CURRENT: u32 = 0x6e48_0001;

// A record: the state, then how much its writer has sent and received.
const STATE: usize = 0;
const SENT: usize = 4;
const RECEIVED: usize = 8;

// A state has the exchange's number above these bits.
const NUMBER: u32 = 8;
const OPEN: u32 = 1; // Guest: the exchange has begun.
const END: u32 = 2; // All of the body is sent.
const RESET: u32 = 4; // The writer gave up, and its body may be short.
const DONE: u32 = 8; // The writer of this reads no more.
const CLOSED: u32 = 16; // Provider: the slot is free.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Reset,  // The other side gave up.
    Broken, // The other side's record makes no sense.
    Gone,   // The other side is no longer there.
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Read { Bytes(usize), Wait, End }

// What one side knows for certain about a slot.
#[derive(Clone, Copy)]
pub struct Half { number: u32, bits: u32, sent: u32, received: u32 }

impl Half {
    pub const NEW: Half = Half { number: 0, bits: CLOSED, sent: 0, received: 0 };

    // Guest: the whole request is sent.
    pub fn ended(&self) -> bool { self.bits & END != 0 }

    // Provider: its handler has returned, but the guest may still be reading.
    pub fn idle(&self) -> bool { self.bits & DONE != 0 }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Side { Guest = 0, Provider = 1 }

#[derive(Clone, Copy)]
pub struct Window { base: *mut u8, side: Side }

// The memory is shared with another machine anyway; atomics order it.
unsafe impl Send for Window {}
unsafe impl Sync for Window {}

impl Window {
    /// # Safety
    /// `base` is the start of SIZE bytes, page aligned, mapped for as long as
    /// the window is used.
    pub unsafe fn new(base: *mut u8, side: Side) -> Window { Window { base, side } }

    // The provider does this once, before the guest starts.
    pub fn initialize(&self) {
        for slot in 0..SLOTS { self.word(slot, Side::Provider, STATE).store(CLOSED, Relaxed); }
        self.u32(VERSION).store(CURRENT, Release);
    }

    pub fn current(&self) -> bool { self.u32(VERSION).load(Acquire) == CURRENT }

    fn u32(&self, at: usize) -> &AtomicU32 { unsafe { &*(self.base.add(at) as *const AtomicU32) } }
    fn u64(&self, at: usize) -> &AtomicU64 { unsafe { &*(self.base.add(at) as *const AtomicU64) } }

    fn word(&self, slot: usize, side: Side, at: usize) -> &AtomicU32 {
        assert!(slot < SLOTS);
        self.u32(RECORDS + (2 * slot + side as usize) * RECORD + at)
    }

    fn mine(&self, slot: usize, at: usize) -> &AtomicU32 { self.word(slot, self.side, at) }
    fn theirs(&self, slot: usize, at: usize) -> &AtomicU32 { self.word(slot, self.other(), at) }
    fn other(&self) -> Side { if self.side == Side::Guest { Side::Provider } else { Side::Guest } }

    // The ring `from` fills.
    fn ring(&self, slot: usize, from: Side) -> (*mut u8, usize) {
        let base = DATA + slot * SLOT;
        match from {
            Side::Guest => (unsafe { self.base.add(base) }, REQUEST_BYTES),
            Side::Provider => (unsafe { self.base.add(base + REQUEST_BYTES) }, RESPONSE_BYTES),
        }
    }

    // --- Events ---

    // Says that a slot changed. The caller rings the other side's bell if
    // this returns true. Both sides put a full barrier between their write
    // and their read, so either the sleeper sees the change or we see it
    // sleep.
    #[must_use]
    pub fn announce(&self, slot: usize) -> bool {
        let other = self.other() as usize;
        self.u64(CHANGED + 128 * other).fetch_or(1 << slot, SeqCst);
        fence(SeqCst);
        let asleep = self.u32(ASLEEP + 128 * other);
        asleep.load(SeqCst) != 0 && asleep.swap(0, SeqCst) != 0
    }

    // The slots that changed since the last call.
    pub fn changed(&self) -> u64 { self.u64(CHANGED + 128 * self.side as usize).swap(0, SeqCst) }

    // Whether to wait for the bell. If not, there is something to look at.
    pub fn sleep(&self) -> bool {
        self.u32(ASLEEP + 128 * self.side as usize).store(1, SeqCst);
        fence(SeqCst);
        let quiet = self.u64(CHANGED + 128 * self.side as usize).load(SeqCst) == 0 && !self.gone();
        if !quiet { self.wake(); }
        quiet
    }

    pub fn wake(&self) { self.u32(ASLEEP + 128 * self.side as usize).store(0, SeqCst); }

    // Whether the provider has died. The runner says so to the guest.
    pub fn gone(&self) -> bool { self.side == Side::Guest && self.u32(GONE).load(Acquire) != 0 }

    // --- Exchanges ---

    fn publish(&self, slot: usize, half: &Half) {
        self.mine(slot, STATE).store(half.number << NUMBER | half.bits, Release);
    }

    // The other side's state, if it is about this exchange. The guest's
    // number runs ahead of the provider's until that takes the exchange.
    fn state(&self, slot: usize, half: &Half) -> Result<u32, Error> {
        if self.gone() { return Err(Error::Gone) }
        let state = self.theirs(slot, STATE).load(Acquire);
        let (number, bits) = (state >> NUMBER, state & ((1 << NUMBER) - 1));
        if number == half.number { return Ok(bits) }
        let before = half.number.wrapping_sub(1) & (u32::MAX >> NUMBER);
        if self.side == Side::Guest && number == before && bits & CLOSED != 0 { return Ok(0) }
        Err(Error::Broken)
    }

    // Guest: begins an exchange if the slot is free. What was left unread of
    // the one before goes.
    pub fn open(&self, slot: usize, half: &mut Half) -> bool {
        if self.gone() || half.bits & (CLOSED | DONE) == 0 { return false }
        let state = self.theirs(slot, STATE).load(Acquire);
        if state >> NUMBER != half.number || state & CLOSED == 0 { return false }
        half.number = (half.number + 1) & (u32::MAX >> NUMBER);
        half.bits = OPEN;
        half.received = self.theirs(slot, SENT).load(Acquire);
        self.mine(slot, RECEIVED).store(half.received, Relaxed);
        self.publish(slot, half);
        true
    }

    // Provider: takes a new exchange, if the guest has begun one.
    pub fn accept(&self, slot: usize, half: &mut Half) -> bool {
        if half.bits & CLOSED == 0 { return false }
        let state = self.theirs(slot, STATE).load(Acquire);
        if state >> NUMBER == half.number || state & OPEN == 0 { return false }
        half.number = state >> NUMBER;
        half.bits = OPEN;
        self.publish(slot, half);
        true
    }

    // Provider: frees the slot once the guest is done with it. The caller
    // has ended or reset its own half.
    pub fn close(&self, slot: usize, half: &mut Half) -> bool {
        if half.bits & CLOSED != 0 { return true }
        if half.bits & (END | RESET) == 0 { return false }
        if matches!(self.state(slot, half), Ok(bits) if bits & (DONE | RESET) == 0) { return false }
        half.received = self.theirs(slot, SENT).load(Acquire);
        self.mine(slot, RECEIVED).store(half.received, Relaxed);
        half.bits = CLOSED;
        self.publish(slot, half);
        true
    }

    // Copies in what fits, which can be nothing.
    pub fn write(&self, slot: usize, half: &mut Half, bytes: &[u8]) -> Result<usize, Error> {
        if half.bits & (END | RESET | DONE | CLOSED) != 0 { return Err(Error::Reset) }
        let state = self.state(slot, half)?;
        if state & (RESET | DONE) != 0 { return Err(Error::Reset) }
        let (ring, size) = self.ring(slot, self.side);
        let used = half.sent.wrapping_sub(self.theirs(slot, RECEIVED).load(Acquire)) as usize;
        if used > size { return Err(Error::Broken) }
        let n = bytes.len().min(size - used);
        let at = half.sent as usize % size;
        let first = n.min(size - at);
        unsafe {
            copy_nonoverlapping(bytes.as_ptr(), ring.add(at), first);
            copy_nonoverlapping(bytes.as_ptr().add(first), ring, n - first);
        }
        half.sent = half.sent.wrapping_add(n as u32);
        self.mine(slot, SENT).store(half.sent, Release);
        Ok(n)
    }

    pub fn read(&self, slot: usize, half: &mut Half, bytes: &mut [u8]) -> Result<Read, Error> {
        if half.bits & (DONE | CLOSED) != 0 { return Err(Error::Reset) }
        // The state first: once it says that all is sent, all of it shows.
        let state = self.state(slot, half)?;
        let (ring, size) = self.ring(slot, self.other());
        let ready = self.theirs(slot, SENT).load(Acquire).wrapping_sub(half.received) as usize;
        if ready > size { return Err(Error::Broken) }
        if state & RESET != 0 || state & (DONE | END) == DONE { return Err(Error::Reset) }
        if ready == 0 { return Ok(if state & END != 0 { Read::End } else { Read::Wait }) }
        let n = bytes.len().min(ready);
        let at = half.received as usize % size;
        let first = n.min(size - at);
        unsafe {
            copy_nonoverlapping(ring.add(at), bytes.as_mut_ptr(), first);
            copy_nonoverlapping(ring, bytes.as_mut_ptr().add(first), n - first);
        }
        half.received = half.received.wrapping_add(n as u32);
        self.mine(slot, RECEIVED).store(half.received, Release);
        Ok(Read::Bytes(n))
    }

    // Whether the other side will take no more.
    pub fn abandoned(&self, slot: usize, half: &Half) -> bool {
        !matches!(self.state(slot, half), Ok(state) if state & (RESET | DONE) == 0)
    }

    // All of the body is written.
    pub fn end(&self, slot: usize, half: &mut Half) {
        if half.bits & (RESET | DONE | CLOSED) == 0 { half.bits |= END; self.publish(slot, half); }
    }

    // Gives up. Whatever the other side has not read yet is lost.
    pub fn reset(&self, slot: usize, half: &mut Half) {
        if half.bits & (DONE | CLOSED) != 0 { return }
        half.bits |= RESET | if self.side == Side::Guest { DONE } else { 0 };
        self.publish(slot, half);
    }

    // This side has read all it wants. The other's writes fail from now on.
    pub fn done(&self, slot: usize, half: &mut Half) {
        if half.bits & (DONE | CLOSED) == 0 { half.bits |= DONE; self.publish(slot, half); }
    }
}

// A head, of a request or a response, comes first in its ring: a u32 with the
// size of the rest, then fields, each a u32 length and its bytes. A request's
// are the method, the URL and each header's name and value. A response has
// its status in digits for the first two. All numbers are little-endian. A
// head fits in an empty ring and is written before anything wakes the reader.
pub struct Fields<'a>(pub &'a [u8]);

impl<'a> Iterator for Fields<'a> {
    type Item = Result<&'a [u8], Error>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.0.is_empty() { return None }
        let field = self.0.split_first_chunk::<4>()
            .and_then(|(length, rest)| rest.split_at_checked(u32::from_le_bytes(*length) as usize));
        Some(match field {
            Some((field, rest)) => { self.0 = rest; Ok(field) }
            None => { self.0 = &[]; Err(Error::Broken) }
        })
    }
}

// A separate operation on the same ring. NUL cannot start an HTTP method.
pub const TLS: &[u8] = b"\0tls1";
