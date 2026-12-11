// The Linux personality: how a Linux process's traps become calls, and the
// handler chain they pass through. Linux itself lives in the supervisor
// (today the Python service on the host). The endpoints here answer a few
// calls at EL1 because measurements showed the need; see ARCHITECTURE.md.
use super::*;
use calls::{Call, Handler, Lifecycle, Personality, Verdict};

pub static LINUX: Personality = Personality {
    decode,
    handlers: &[&profile::Profile, &Clock, &TimeOfDay, &Yield, &calls::CopyOnWrite, &supervisor::Supervisor],
    supervised: Some(Lifecycle { clone: 220, exit: 93, exit_group: 94 }),
};

// Linux calls are SVC #0 with the number in x8. Any other SVC is a fault.
fn decode(syndrome: usize, frame: &Frame) -> Option<(usize, [usize; 2])> {
    (syndrome & 0xffff == 0).then(|| (frame.regs[8] as u32 as usize, [frame.regs[0], frame.regs[1]]))
}

fn put_time(address: usize, seconds: i64, fraction: i64, frame: &mut Frame) -> Verdict {
    let mut buf = [0u8; 16];
    buf[..8].copy_from_slice(&seconds.to_le_bytes());
    buf[8..].copy_from_slice(&fraction.to_le_bytes());
    if !copy_to_user(address, &buf) { return Verdict::Next }
    frame.regs[0] = 0;
    Verdict::Done
}

// clock_gettime for the standard clocks, as the Linux vDSO would. Stays
// until a vDSO answers it in the caller's EL0.
struct Clock;
impl Handler for Clock {
    fn enter(&self, _: &mut Scheduler, frame: &mut Frame, call: &mut Call) -> Verdict {
        let (clock, tp) = (frame.regs[0] as u32, frame.regs[1]);
        if call.number != 113 || !matches!(clock, 0 | 1 | 4 | 5 | 6 | 7) || tp == 0 { return Verdict::Next }
        let ns = clock_ns(clock == 0 || clock == 5);
        put_time(tp, ns.div_euclid(1_000_000_000), ns.rem_euclid(1_000_000_000), frame)
    }
}

// gettimeofday(tv, NULL), likewise until a vDSO.
struct TimeOfDay;
impl Handler for TimeOfDay {
    fn enter(&self, _: &mut Scheduler, frame: &mut Frame, call: &mut Call) -> Verdict {
        if call.number != 169 || frame.regs[1] != 0 || frame.regs[0] == 0 { return Verdict::Next }
        let ns = clock_ns(true);
        put_time(frame.regs[0], ns.div_euclid(1_000_000_000), ns.rem_euclid(1_000_000_000) / 1_000, frame)
    }
}

// sched_yield: the kernel's run queue is all it touches.
struct Yield;
impl Handler for Yield {
    fn enter(&self, scheduler: &mut Scheduler, frame: &mut Frame, call: &mut Call) -> Verdict {
        if call.number != 124 { return Verdict::Next }
        frame.regs[0] = 0;
        if scheduler.head != 0 {
            unsafe { (*process(call.caller)).frame = *frame; }
            scheduler.enqueue(call.caller);
            scheduler.resume_next(frame);
        }
        Verdict::Done
    }
}
