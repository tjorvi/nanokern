use crate::abi::{Message, Request, events::{CHECK, TIMER}};
use core::arch::asm;

const SECOND: usize = 1_000_000_000;
const EINVAL: usize = (-22isize) as usize;
const EFAULT: usize = (-14isize) as usize;
pub const CLOCK_NANOSLEEP: usize = 115;
const TIMER_ABSTIME: usize = 1;

fn now() -> usize {
    let ticks;
    unsafe { asm!("isb", "mrs {}, cntvct_el0", out(reg) ticks, options(nostack)); }
    ticks
}

pub fn handle(req: Request) -> Message {
    // A bare asynchronous binding (tests/python-delegate.py) sees the sleeps
    // whose remainder it need not write. The Linux service leaves them here.
    let eligible = if req.number == CLOCK_NANOSLEEP {
        matches!(req.args[0], 0 | 1 | 7)
            && (req.args[1] == TIMER_ABSTIME || (req.args[1] == 0 && req.args[3] == 0))
    } else { req.args[1] == 0 };
    if eligible && crate::standalone::alone() && crate::delegate::asynchronous(req.group) && !crate::delegate::service(req.group) {
        return crate::delegate::forward(req)
    }
    let token = req.token;
    if req.event == TIMER { return token.reply_and_receive(0, &[]) }

    let hz: usize;
    unsafe { asm!("mrs {}, cntfrq_el0", out(reg) hz, options(nostack)); }
    let alone = crate::standalone::alone();
    if req.event == CHECK && alone {
        // A signal for the thread: a relative sleep reports the time left,
        // and a handler ends it with -EINTR.
        let remainder = if req.number == CLOCK_NANOSLEEP {
            if req.args[1] & TIMER_ABSTIME != 0 { 0 } else { req.args[3] }
        } else { req.args[1] };
        if remainder != 0 && req.deadline != usize::MAX {
            let left = req.deadline.saturating_sub(now());
            let ns = ((left as u128 * SECOND as u128).div_ceil(hz as u128)).min(i64::MAX as u128) as usize;
            let out = [ns / SECOND, ns % SECOND];
            let bytes = unsafe { core::slice::from_raw_parts(out.as_ptr().cast::<u8>(), 16) };
            if !token.write(remainder, bytes) { return crate::signal::interrupted_result(req, false, EFAULT) }
        }
        return crate::signal::interrupted(req, false)
    }
    if req.event == CHECK {
        // Python decides whether a pending signal actually interrupts the
        // wait. Preserve the original remainder pointer and never reread
        // the caller's (possibly changed) requested duration.
        let left = req.deadline.saturating_sub(now());
        if left == 0 { return token.reply_and_receive(0, &[]) }
        let ns = (left as u128 * SECOND as u128).div_ceil(hz as u128);
        return token.forward_with(ns.min(usize::MAX as u128) as usize)
    }

    // clock_nanosleep reaches this server only when it runs alone. Every
    // clock it accepts reads the same counter, as clock_gettime does.
    let (address, absolute) = if req.number == CLOCK_NANOSLEEP {
        let [clock, flags, address, ..] = req.args;
        if ![0, 1, 7].contains(&clock) || flags & !TIMER_ABSTIME != 0 {
            return token.reply_and_receive(EINVAL, &[])
        }
        (address, flags & TIMER_ABSTIME != 0)
    } else {
        (req.args[0], false)
    };
    // An absolute CLOCK_REALTIME deadline, in the counter's nanoseconds.
    let wall = if absolute && req.args[0] == 0 && req.number == CLOCK_NANOSLEEP {
        crate::standalone::wall_offset() as i64
    } else { 0 };
    let mut bytes = [0; 16];
    if !token.read(address, &mut bytes) {
        if alone { return token.reply_and_receive(EFAULT, &[]) }
        // The mapping owner can populate missing pages or return EFAULT.
        return token.forward_and_receive()
    }
    let mut seconds = i64::from_le_bytes(bytes[..8].try_into().unwrap());
    let mut nanos = i64::from_le_bytes(bytes[8..].try_into().unwrap());
    if seconds < 0 || !(0..SECOND as i64).contains(&nanos) {
        return token.reply_and_receive(EINVAL, &[])
    }
    if wall != 0 {
        // Already past if it lies before the counter started.
        let total = (seconds as i128 * SECOND as i128 + nanos as i128) - wall as i128;
        if total <= 0 { return token.reply_and_receive(0, &[]) }
        seconds = (total / SECOND as i128).min(i64::MAX as i128) as i64;
        nanos = (total % SECOND as i128) as i64;
    }
    let ticks = seconds as u128 * hz as u128
        + (nanos as usize * hz).div_ceil(SECOND) as u128;
    if ticks == 0 { return token.reply_and_receive(0, &[]) }
    let start = if absolute { 0 } else { now() };
    let deadline = match usize::try_from(ticks).ok().and_then(|t| start.checked_add(t)) {
        Some(deadline) => deadline,
        // Past the counter's range: wait for good.
        None if alone => usize::MAX,
        None => return token.forward_and_receive(),
    };
    if absolute && deadline <= now() { return token.reply_and_receive(0, &[]) }
    token.wait_and_receive(TIMER | CHECK, deadline)
}
