// The Linux personality: how a Linux process's traps become calls, and the
// handler chain they pass through. Linux itself lives in the EL0 and host supervisors. See ARCHITECTURE.md.
#[path = "../supervisor/routes.rs"]
mod routes;

use super::*;
use calls::{Call, Handler, Lifecycle, Personality, Verdict};

pub static LINUX: Personality = Personality {
    decode,
    handlers: &[&profile::Profile, &supervisor::Filter, &Yield, &calls::CopyOnWrite,
                &server::Forward(0, routes::ROUTES), &server::Forward(1, routes::FILES), &supervisor::Supervisor],
    supervised: Some(Lifecycle { clone: 220, exit: 93, exit_group: 94 }),
};

// Linux calls are SVC #0 with the number in x8. Any other SVC is a fault.
fn decode(syndrome: usize, frame: &Frame) -> Option<(usize, [usize; 2])> {
    (syndrome & 0xffff == 0).then(|| (frame.regs[8] as u32 as usize, [frame.regs[0], frame.regs[1]]))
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
