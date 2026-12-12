use crate::abi::{Message, Request, events::{CHECK, TIMER}};
use core::arch::asm;

const SECOND: usize = 1_000_000_000;
const EINVAL: usize = (-22isize) as usize;

fn now() -> usize {
    let ticks;
    unsafe { asm!("isb", "mrs {}, cntvct_el0", out(reg) ticks, options(nostack)); }
    ticks
}

pub fn handle(req: Request) -> Message {
    let token = req.token;
    if req.event == TIMER { return token.reply_and_receive(0, &[]) }

    let hz: usize;
    unsafe { asm!("mrs {}, cntfrq_el0", out(reg) hz, options(nostack)); }
    if req.event == CHECK {
        // Python decides whether a pending signal actually interrupts the
        // wait. Preserve the original remainder pointer and never reread
        // the caller's (possibly changed) requested duration.
        let left = req.deadline.saturating_sub(now());
        if left == 0 { return token.reply_and_receive(0, &[]) }
        let ns = (left as u128 * SECOND as u128).div_ceil(hz as u128);
        return token.forward_with(ns.min(usize::MAX as u128) as usize)
    }

    let mut bytes = [0; 16];
    if !token.read(req.args[0], &mut bytes) {
        // The mapping owner can populate missing pages or return EFAULT.
        return token.forward_and_receive()
    }
    let seconds = i64::from_le_bytes(bytes[..8].try_into().unwrap());
    let nanos = i64::from_le_bytes(bytes[8..].try_into().unwrap());
    if seconds < 0 || !(0..SECOND as i64).contains(&nanos) {
        return token.reply_and_receive(EINVAL, &[])
    }
    let ticks = seconds as u128 * hz as u128
        + (nanos as usize * hz).div_ceil(SECOND) as u128;
    if ticks == 0 { return token.reply_and_receive(0, &[]) }
    let Some(deadline) = usize::try_from(ticks).ok().and_then(|t| now().checked_add(t)) else {
        return token.forward_and_receive()
    };
    token.wait_and_receive(TIMER | CHECK, deadline)
}
