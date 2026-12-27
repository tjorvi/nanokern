// A trap from a process, whether a call, a fault, or a supervisor's check,
// passes through the handler chain of the process's personality, like a
// request through an HTTP server's middleware. Middleware looks at the call
// and passes it on. An endpoint answers it at EL1, or, for a supervisor,
// sends it off and answers later. When a call completes, every handler's
// exit hook runs in reverse order: at once for an EL1 answer, or when the
// supervisor's completion is applied. Children inherit their parent's
// personality, and handlers keep per-call state in the caller's hook words.
// The kernel core knows no personality's call numbers.
use super::*;

pub enum Verdict {
    Next,    // Middleware, or an endpoint declining this call.
    Done,    // Answered at EL1; x0 holds the result.
    Pending, // Sent to the supervisor.
}

pub struct Call {
    pub number: usize,
    pub args: [usize; 2], // Replace x0 and x1 when the call is forwarded.
    pub caller: usize,    // Bookkeeping page of the calling thread.
}

pub trait Handler: Sync {
    fn enter(&self, scheduler: &mut Scheduler, frame: &mut Frame, call: &mut Call) -> Verdict;
    // Release outstanding work before the caller's page can be reused.
    fn cancel(&self, _scheduler: &mut Scheduler, _caller: usize) {}
    // number is the call as answered, which an endpoint may have refined.
    fn exit(&self, _caller: usize, _number: usize) {}
}

// Pseudo calls, numbered above any personality's own. The supervisor
// protocol uses CHECK and FAULTED too.
pub const CHECK: usize = 0x1000; // The supervisor asked to see a thread before it returns to EL0.
pub const FAULTED: usize = 0x1001; // A synchronous exception, with ESR and FAR as the arguments.
pub const WRITE_FAULT: usize = 0x1002; // A fault resolved at EL1 by copying a page.
pub const FIRST_TOUCH: usize = 0x1003; // A fault resolved at EL1 by backing a reserved page.

pub const DEVICE_WAIT: usize = 0x1004; // A wait for a device the process was granted.

// The call numbers a supervisor's completions act on: clone learns the
// new thread's ID before it exists, and exit and exit_group end the caller
// or its whole thread group once applied.
pub struct Lifecycle {
    pub sets: &'static [sets::Inherit],
    pub clone: usize,
    pub exit: usize,
    pub exit_group: usize,
    // Whether the private EL0 server supervises alone, and so hears of
    // exits with their status, as the runner does for the host's service.
    pub server_exits: bool,
}

pub struct Personality {
    // The call number and arguments of a trap that is not a fault: the ESR
    // of an SVC, and the caller's registers.
    pub decode: fn(syndrome: usize, frame: &Frame) -> Option<(usize, [usize; 2])>,
    pub handlers: &'static [&'static dyn Handler],
    // Some for a supervised personality: its images start with an empty
    // address space and a CHECK, and its supervisor hears of exits.
    pub supervised: Option<Lifecycle>,
}

pub static PERSONALITIES: [&Personality; 6] = [&native::NATIVE, &linux::LINUX, &server::SERVER, &server::SERVER, &linux::LINUX_EL0, &server::SERVER];

// Words of per-process data handlers may keep, assigned here.
pub const PAYLOAD: usize = crate::limits::native::ROUTE_PAYLOAD;
pub const HOOK_WORDS: usize = PAYLOAD + 1;
pub const FILTER: usize = 11;
pub const FILTER_STATE: usize = 12;
pub const ANSWERS: usize = 13;
pub const ENDPOINT: usize = 10;
pub const PROFILE_STARTED: usize = 0;
pub(super) const CONTINUATION: usize = 1;
pub const CONTEXT: usize = 2;
pub const TICKET: usize = 3;
pub const ARG0: usize = 4;
pub const ARG1: usize = 5;
pub const DELIVERED: usize = 6;
pub const EVENT: usize = 7;
pub const DEADLINE: usize = 8;
// A word an endpoint passes on when it forwards a call down the chain.
pub const HANDOFF: usize = 9;

pub fn personality(p: &Process) -> &'static Personality { PERSONALITIES[p.personality as usize] }

pub fn lifecycle(p: &Process) -> Option<&'static Lifecycle> { personality(p).supervised.as_ref() }

// Decodes a trap from the current process and runs it through its chain.
pub fn trap(scheduler: &mut Scheduler, frame: &mut Frame, syndrome: usize) {
    let caller = scheduler.current();
    let personality = personality(unsafe { &*process(caller) });
    let call = match (syndrome >> 26 == 0x15).then(|| (personality.decode)(syndrome, frame)).flatten() {
        Some((number, args)) => Call { number, args, caller },
        None => {
            let address: usize;
            unsafe { asm!("mrs {}, far_el1", out(reg) address, options(nostack)); }
            Call { number: FAULTED, args: [syndrome, address], caller }
        }
    };
    handle(scheduler, frame, call);
}

pub fn handle(scheduler: &mut Scheduler, frame: &mut Frame, call: Call) {
    unsafe { (*process(call.caller)).hooks[CONTINUATION] = 0; }
    resume(scheduler, frame, call);
}

pub fn resume(scheduler: &mut Scheduler, frame: &mut Frame, mut call: Call) {
    let p = unsafe { &*process(call.caller) };
    let handlers = personality(p).handlers;
    let start = p.hooks[CONTINUATION];
    for (i, handler) in handlers.iter().enumerate().skip(start) {
        unsafe { (*process(call.caller)).hooks[CONTINUATION] = i + 1; }
        match handler.enter(scheduler, frame, &mut call) {
            Verdict::Next => {}
            Verdict::Done => {
                handlers.iter().take(i + 1).rev().for_each(|h| h.exit(call.caller, call.number));
                return;
            }
            Verdict::Pending => return,
        }
    }
    // A chain that answers nothing ends the caller.
    scheduler.finish(frame, FAULT);
}

pub fn cancel(scheduler: &mut Scheduler, caller: usize) {
    let p = unsafe { &*process(caller) };
    for handler in personality(p).handlers {
        handler.cancel(scheduler, caller);
    }
}

// The supervisor answered a forwarded call.
pub fn complete(caller: usize, number: usize) {
    let handlers = personality(unsafe { &*process(caller) }).handlers;
    let end = unsafe { (*process(caller)).hooks[CONTINUATION] };
    handlers[..end].iter().rev().for_each(|h| h.exit(caller, number));
}

// SVC #16 in a supervised process with a device of its own.
pub struct DeviceWait;
impl Handler for DeviceWait {
    fn enter(&self, scheduler: &mut Scheduler, frame: &mut Frame, call: &mut Call) -> Verdict {
        if call.number != DEVICE_WAIT { return Verdict::Next }
        scheduler.wait_device(frame);
        Verdict::Done
    }
}

// The first access to a reserved page: a translation fault from EL0 for data
// or an instruction. Give it a zeroed page and retry. With none left the
// thread group ends as if killed.
pub struct FirstTouch;
impl Handler for FirstTouch {
    fn enter(&self, scheduler: &mut Scheduler, frame: &mut Frame, call: &mut Call) -> Verdict {
        let [syndrome, address] = call.args;
        if call.number != FAULTED || !matches!(syndrome >> 26, 0x20 | 0x24) || syndrome & 0x3c != 4 {
            return Verdict::Next;
        }
        let p = unsafe { &mut *process(call.caller) };
        if p.budget == 0 { return Verdict::Next }
        match memory::touch(p.root, address) {
            memory::Touch::Present => Verdict::Next,
            memory::Touch::Backed => {
                if p.budget != usize::MAX { p.budget -= 1; }
                call.number = FIRST_TOUCH;
                Verdict::Done
            }
            memory::Touch::Full => {
                scheduler.finish(frame, FAULT + 9);
                Verdict::Pending
            }
        }
    }
}

// A store to a page shared copy-on-write since fork: a lower-EL data abort
// for a write with an L3 permission fault. Copy the page and retry it.
pub struct CopyOnWrite;
impl Handler for CopyOnWrite {
    fn enter(&self, _: &mut Scheduler, _: &mut Frame, call: &mut Call) -> Verdict {
        let [syndrome, address] = call.args;
        if call.number != FAULTED || syndrome >> 26 != 0x24 || syndrome & 0x7f != 0x4f {
            return Verdict::Next;
        }
        let p = unsafe { &*process(call.caller) };
        if !memory::make_writable(p.root, address) { return Verdict::Next }
        call.number = WRITE_FAULT;
        Verdict::Done
    }
}
