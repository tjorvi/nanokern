// Private futex waits, wakes and requeues for groups bound to this server.
// Python keeps everything else: shared futexes, CLOCK_REALTIME and absolute
// deadlines. Without the service this server keeps those too: a word in
// shared memory goes by its object and offset there, and every clock reads
// the counter. See ARCHITECTURE.md, "Threads and
// futex", for how wakes reach waiters held on the other side.
use crate::abi::{Message, Request, Token, events::{CHECK, TIMER}};
use core::arch::asm;

const WAIT: usize = 0;
const WAKE: usize = 1;
const REQUEUE: usize = 3;
const CMP_REQUEUE: usize = 4;
const WAIT_BITSET: usize = 9;
const WAKE_BITSET: usize = 10;
const PRIVATE: usize = 128;
const CLOCK_REALTIME: usize = 256;

const SECOND: usize = 1_000_000_000;
const EAGAIN: usize = (-11isize) as usize;
const EINVAL: usize = (-22isize) as usize;
const EFAULT: usize = (-14isize) as usize;
const ENOSYS: usize = (-38isize) as usize;
const ETIMEDOUT: usize = (-110isize) as usize;

use crate::limits::processes::{FUTEXES_FORWARDED as FORWARDED, FUTEX_WAITERS as WAITERS};

#[derive(Clone, Copy)]
struct Waiter {
    token: Token,
    group: usize,
    address: usize,
    bitset: u32,
}

pub struct Futexes {
    // In arrival order, so a wake takes the oldest matching waiters.
    waiters: [Waiter; WAITERS],
    len: usize,
    // (group, address) pairs where Python may hold a waiter because this
    // server sent it a wait. Conservative: never cleared.
    forwarded: [(usize, usize); FORWARDED],
    forwarded_len: usize,
    forwarded_all: bool, // The record overflowed: Python may hold any key.
}

// Zero-initialized, so it lives in the server's state region.
pub static mut FUTEXES: Futexes = Futexes {
    waiters: [Waiter { token: Token::NONE, group: 0, address: 0, bitset: 0 }; WAITERS],
    len: 0,
    forwarded: [(0, 0); FORWARDED],
    forwarded_len: 0,
    forwarded_all: false,
};

// The counter value an absolute timespec names, as every clock reads the
// counter without the service: Ok(Some(0)) without one, Ok(None) when it
// cannot be read or the counter cannot reach it, Err for a bad one.
// A CLOCK_REALTIME deadline first loses the wall clock's offset.
fn absolute(req: &Request, timeout: usize, realtime: bool) -> Result<Option<usize>, ()> {
    if timeout == 0 { return Ok(Some(0)) }
    let mut bytes = [0; 16];
    if !req.token.read(timeout, &mut bytes) { return Ok(None) }
    let seconds = i64::from_le_bytes(bytes[..8].try_into().unwrap());
    let nanos = i64::from_le_bytes(bytes[8..].try_into().unwrap());
    if seconds < 0 || !(0..SECOND as i64).contains(&nanos) { return Err(()) }
    let offset = if realtime { crate::standalone::wall_offset() as i128 } else { 0 };
    let ns = (seconds as i128 * SECOND as i128 + nanos as i128 - offset).max(0) as u128;
    let hz: usize;
    unsafe { asm!("mrs {}, cntfrq_el0", out(reg) hz, options(nostack)); }
    let ticks = (ns * hz as u128).div_ceil(SECOND as u128);
    Ok(usize::try_from(ticks.max(1)).ok())
}

fn now() -> usize {
    let ticks;
    unsafe { asm!("isb", "mrs {}, cntvct_el0", out(reg) ticks, options(nostack)); }
    ticks
}

impl Futexes {
    pub fn handle(&mut self, req: Request) -> Message {
        let token = req.token;
        let keyed = |address| if crate::standalone::alone() { crate::standalone::futex_key(req.group, address) } else { (req.group, address) };
        match req.event {
            TIMER => {
                self.remove(token);
                return token.reply_and_receive(ETIMEDOUT, &[])
            }
            CHECK => {
                // A signal for the thread. Python owns signals with the
                // service: continuation 1 asks it to answer the restart code
                // for a deliverable signal and zero otherwise. Without it a
                // wait with no timeout restarts under SA_RESTART.
                self.remove(token);
                if crate::standalone::alone() {
                    let timed = req.args[3] != 0;
                    return crate::signal::interrupted(req, !timed)
                }
                return token.forward_with(1)
            }
            _ => {}
        }
        let [address, op, value, timeout, target, value3] = req.args;
        let op = op as u32 as usize;
        let command = op & !(PRIVATE | CLOCK_REALTIME);
        let alone = crate::standalone::alone();
        if !alone && (op & PRIVATE == 0 || op & CLOCK_REALTIME != 0) {
            if matches!(command, WAIT | WAIT_BITSET) { self.record(req.group, address); }
            return token.forward_and_receive()
        }
        match command {
            WAIT => self.wait(req, value as u32, timeout, u32::MAX),
            // Absolute deadlines need the host's clock offset.
            WAIT_BITSET if timeout == 0 || alone => {
                let Ok(deadline) = absolute(&req, timeout, op & CLOCK_REALTIME != 0) else { return token.reply_and_receive(EINVAL, &[]) };
                self.wait_until(req, value as u32, deadline, value3 as u32)
            }
            WAKE | WAKE_BITSET => {
                let bitset = if command == WAKE { u32::MAX } else { value3 as u32 };
                if address % 4 != 0 || bitset == 0 { return token.reply_and_receive(EINVAL, &[]) }
                let count = value as u32 as usize; // As Python reads it.
                let (group, key) = keyed(address);
                let woken = self.wake(group, key, count, bitset);
                if woken < count && self.recorded(req.group, address) {
                    // Python wakes the rest of the count and adds ours.
                    return token.forward_with(woken + 1)
                }
                token.reply_and_receive(woken, &[])
            }
            REQUEUE | CMP_REQUEUE => {
                let (wake, limit) = (value as u32 as i32, timeout as u32 as i32);
                if address % 4 != 0 || target % 4 != 0 || wake < 0 || limit < 0 {
                    return token.reply_and_receive(EINVAL, &[])
                }
                // Python may hold waiters on the source, and so on the target
                // once it moves them.
                let shared = self.recorded(req.group, address);
                if shared { self.record(req.group, target); }
                if command == CMP_REQUEUE {
                    let mut word = [0; 4];
                    // Python reads it, or returns EFAULT, and moves its own
                    // waiters. It wakes ours by notice.
                    if !token.read(address, &mut word) { return self.forward(req) }
                    if u32::from_le_bytes(word) != value3 as u32 { return token.reply_and_receive(EAGAIN, &[]) }
                }
                let (woken, moved) = self.requeue(keyed(address), keyed(target), wake as usize, limit as usize);
                if shared && (woken < wake as usize || moved < limit as usize) {
                    // Python wakes and moves the rest of both counts, without
                    // comparing again, and adds ours.
                    return token.forward_with(1 + woken + (moved << 32))
                }
                token.reply_and_receive(woken + moved, &[])
            }
            _ if alone => token.reply_and_receive(ENOSYS, &[]), // PI futexes, WAKE_OP
            _ => {
                if command == WAIT_BITSET { self.record(req.group, address); }
                token.forward_and_receive()
            }
        }
    }

    fn wait(&mut self, req: Request, expected: u32, timeout: usize, bitset: u32) -> Message {
        let (token, address) = (req.token, req.args[0]);
        if address % 4 != 0 || bitset == 0 { return token.reply_and_receive(EINVAL, &[]) }
        let hz: usize;
        unsafe { asm!("mrs {}, cntfrq_el0", out(reg) hz, options(nostack)); }
        let mut ticks = None;
        if timeout != 0 {
            let mut bytes = [0; 16];
            if !token.read(timeout, &mut bytes) { return self.forward(req) }
            let seconds = i64::from_le_bytes(bytes[..8].try_into().unwrap());
            let nanos = i64::from_le_bytes(bytes[8..].try_into().unwrap());
            if seconds < 0 || !(0..SECOND as i64).contains(&nanos) {
                return token.reply_and_receive(EINVAL, &[])
            }
            let total = seconds as u128 * hz as u128 + (nanos as usize * hz).div_ceil(SECOND) as u128;
            ticks = Some(total);
        }
        let deadline = match ticks {
            None => 0,
            Some(0) => return self.wait_until(req, expected, Some(1), bitset),
            Some(t) => match usize::try_from(t).ok().and_then(|t| now().checked_add(t)) {
                Some(deadline) => deadline,
                None => return self.forward(req),
            },
        };
        self.wait_until(req, expected, Some(deadline), bitset)
    }

    // Waits while the word holds `expected`, until the counter reaches
    // `deadline` (0 for none; a past one times out once the word matches).
    fn wait_until(&mut self, req: Request, expected: u32, deadline: Option<usize>, bitset: u32) -> Message {
        let (token, group, address) = (req.token, req.group, req.args[0]);
        if address % 4 != 0 || bitset == 0 { return token.reply_and_receive(EINVAL, &[]) }
        let Some(deadline) = deadline else { return self.forward(req) };
        let mut word = [0; 4];
        // The mapping owner can populate a missing page or return EFAULT.
        if !token.read(address, &mut word) { return self.forward(req) }
        if u32::from_le_bytes(word) != expected { return token.reply_and_receive(EAGAIN, &[]) }
        if deadline != 0 && deadline <= now() { return token.reply_and_receive(ETIMEDOUT, &[]) }
        if self.len == WAITERS { return self.forward(req) }
        let (group, address) = if crate::standalone::alone() { crate::standalone::futex_key(group, address) } else { (group, address) };
        self.waiters[self.len] = Waiter { token, group, address, bitset };
        self.len += 1;
        // Nothing else runs in the server between the read and here, so
        // any wake for this word that reaches it later finds this waiter.
        let mask = if deadline == 0 { CHECK } else { TIMER | CHECK };
        token.wait_and_receive(mask, deadline)
    }

    fn forward(&mut self, req: Request) -> Message {
        // Nothing follows this server without the service: the word was
        // unreadable, or the queue or the deadline overflowed.
        if crate::standalone::alone() { return crate::standalone::faulted(req, EFAULT) }
        self.record(req.group, req.args[0]);
        req.token.forward_and_receive()
    }

    // Wakes up to count waiters on the word, oldest first. A waiter whose
    // caller has gone is dropped without counting.
    pub fn wake(&mut self, group: usize, address: usize, count: usize, bitset: u32) -> usize {
        let mut woken = 0;
        let mut kept = 0;
        for i in 0..self.len {
            let w = self.waiters[i];
            if woken < count && w.group == group && w.address == address && w.bitset & bitset != 0 {
                if w.token.reply(0, &[]) { woken += 1; }
                continue;
            }
            self.waiters[kept] = w;
            kept += 1;
        }
        self.len = kept;
        woken
    }

    // Wakes up to wake waiters on from, oldest first, then moves up to
    // limit more to the end of the queue as waiters on to, as Linux appends
    // them to the target's queue. Requeue ignores bitsets, as on Linux.
    fn requeue(&mut self, (group, from): (usize, usize), to: (usize, usize), wake: usize, limit: usize) -> (usize, usize) {
        let (mut woken, mut moved) = (0, 0);
        let mut i = 0;
        let mut end = self.len; // Waiters from end onwards have just moved.
        while i < end && (woken < wake || moved < limit) {
            let w = self.waiters[i];
            if w.group != group || w.address != from {
                i += 1;
                continue;
            }
            end -= 1;
            if woken < wake {
                self.waiters.copy_within(i + 1..self.len, i);
                self.len -= 1;
                if w.token.reply(0, &[]) { woken += 1; }
            } else {
                self.waiters[i..self.len].rotate_left(1);
                (self.waiters[self.len - 1].group, self.waiters[self.len - 1].address) = to;
                moved += 1;
            }
        }
        (woken, moved)
    }

    // A notice from Python: wake up to count waiters with these bits.
    pub fn notice(&mut self, [group, address, count, bitset]: [usize; 4]) {
        self.wake(group, address, count, bitset as u32);
    }

    // Lost notices: every waiter might have been meant, and futex callers
    // must tolerate spurious wakes.
    pub fn wake_all(&mut self) {
        for w in &self.waiters[..self.len] { w.token.reply(0, &[]); }
        self.len = 0;
    }

    pub fn revoke(&mut self) {
        let mut kept = 0;
        for i in 0..self.len {
            if self.waiters[i].token.live() {
                self.waiters[kept] = self.waiters[i];
                kept += 1;
            }
        }
        self.len = kept;
    }

    fn remove(&mut self, token: Token) {
        if let Some(i) = self.waiters[..self.len].iter().position(|w| w.token == token) {
            self.waiters.copy_within(i + 1..self.len, i);
            self.len -= 1;
        }
    }

    fn record(&mut self, group: usize, address: usize) {
        if self.recorded(group, address) { return }
        if self.forwarded_len == FORWARDED {
            self.forwarded_all = true;
            return;
        }
        self.forwarded[self.forwarded_len] = (group, address);
        self.forwarded_len += 1;
    }

    fn recorded(&self, group: usize, address: usize) -> bool {
        self.forwarded_all || self.forwarded[..self.forwarded_len].contains(&(group, address))
    }
}
