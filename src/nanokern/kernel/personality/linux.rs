// The Linux personality: how a Linux process's traps become calls, and the
// handler chain they pass through. Linux itself lives in the EL0 and host supervisors. See ARCHITECTURE.md.
#[path = "../../abi/routes.rs"]
mod routes;

use super::*;
use calls::{Call, Handler, Lifecycle, Personality, Verdict};
use server::Routes::{All, Listed};

pub static LINUX: Personality = Personality {
    decode,
    handlers: &[&profile::Profile, &supervisor::Filter, &Yield, &calls::CopyOnWrite,
                &server::Forward(0, Listed(routes::ROUTES)), &server::Forward(1, Listed(routes::FILES)), &supervisor::Supervisor],
    supervised: Some(Lifecycle { clone: 220, exit: 93, exit_group: 94, server_exits: false, sets: &[] }),
};

// Linux with no host service: the guest VFS, when the runner started one,
// takes its descriptors and mounts. The EL0 server ends the chain and
// answers every other call, including the check that starts an app and its
// faults. It knows what a faulting address maps and the VFS holds the pages
// of shared mappings, so it can pass a call on to the VFS once more, and the
// VFS back to it when there is no such page. SVC #16 is nano's own, for a
// program that the catalog grants a device.
pub static LINUX_EL0: Personality = Personality {
    decode: |syndrome, frame| if syndrome & 0xffff == 16 { Some((calls::DEVICE_WAIT, [0; 2])) } else { decode(syndrome, frame) },
    handlers: &[&profile::Profile, &server::Filter(0), &Yield, &calls::DeviceWait, &calls::FirstTouch, &calls::CopyOnWrite,
                &server::Forward(2, server::Routes::Member {
                    numbers: routes::INPUT, set: routes::INTERNET,
                    arg: 0, mask: u32::MAX as usize, tag: routes::MEMBER_TAG,
                }),
                &server::Forward(2, server::Routes::Member {
                    numbers: routes::OUTPUT, set: routes::INTERNET,
                    arg: 0, mask: u32::MAX as usize, tag: routes::MEMBER_TAG,
                }),
                &server::Forward(2, server::Routes::Member {
                    numbers: routes::CONTROL, set: routes::INTERNET,
                    arg: 0, mask: u32::MAX as usize, tag: routes::MEMBER_TAG,
                }),
                &server::Forward(1, Listed(routes::FILES)),
                &server::Forward(2, server::Routes::Launch {
                    mask: routes::TAG_MASK, tag: routes::TO_NET,
                    kind: limits::native::NETWORK_PERSONALITY, failure: (-12isize) as usize,
                }),
                &server::Forward(1, server::Routes::Tagged(routes::TAG_MASK, routes::INSTALL)),
                &server::Forward(0, All), &server::Forward(1, All), &server::Forward(0, All)],
    supervised: Some(Lifecycle { clone: 220, exit: 93, exit_group: 94, server_exits: true,
        sets: &[sets::Inherit::Rebuild] }),
};

// Linux calls are SVC #0 with the number in x8. Any other SVC is a fault.
fn decode(syndrome: usize, frame: &Frame) -> Option<(usize, [usize; 2])> {
    (syndrome & 0xffff == 0).then(|| (frame.regs[8] as u32 as usize, [frame.regs[0], frame.regs[1]]))
}

pub const YIELD: usize = 124;

// The only handlers before Yield are profiling and the optional filter.
// Local execution records its own sample and is disabled for filtered calls.
pub fn can_yield(p: &Process) -> bool {
    let kind = calls::personality(p);
    (core::ptr::eq(kind, &LINUX) || core::ptr::eq(kind, &LINUX_EL0))
        && p.hooks[calls::FILTER] == 0 && p.hooks[calls::FILTER_STATE] == 0
}

#[inline]
pub fn local(syndrome: usize, frame: &mut Frame) -> bool {
    if syndrome >> 26 != 0x15 || syndrome & 0xffff != 0 || frame.regs[8] as u32 as usize != YIELD {
        return false
    }
    let start = now();
    if !ready::local_yield(frame, start) { return false }
    profile::record(YIELD, start);
    true
}

// sched_yield: the kernel's run queue is all it touches.
struct Yield;
impl Handler for Yield {
    fn enter(&self, scheduler: &mut Scheduler, frame: &mut Frame, call: &mut Call) -> Verdict {
        if call.number != YIELD { return Verdict::Next }
        frame.regs[0] = 0;
        if !scheduler.idle() { scheduler.rotate(frame, ready::Turn::Yield); }
        Verdict::Done
    }
}
