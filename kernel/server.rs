// Private EL0 request endpoint. Each blocked caller owns its message until
// the server replies, forwards it or loses the caller. Only the server
// personality can exercise a reply token.
use super::*;
#[path = "../supervisor/ipc.rs"]
mod ipc;
use calls::{Call, Handler, Personality, Verdict, ARG0, ARG1, CONTEXT, DEADLINE, DELIVERED, EVENT, HANDOFF, TICKET};

pub static SERVER: Personality = Personality {
    decode: |syndrome, frame| Some((syndrome & 0xffff, [frame.regs[0], frame.regs[1]])),
    handlers: &[&Mailbox],
    supervised: None,
};

// One-way notices from a supervisor wait here until the server receives.
// They carry no token. A full ring drops the rest and reports the loss.
const NOTICES: usize = 32;

pub struct Endpoint {
    base: usize,
    serial: usize,
    receiving: bool,
    queued: usize,
    revoked: bool,
    notices: [[usize; 4]; NOTICES],
    first_notice: usize,
    pending_notices: usize,
    lost: bool,
    // Immediate replies need no process search. Both completion and
    // cancellation invalidate this hint before the page can be recycled.
    recent: Option<(usize, usize)>,
}

impl Endpoint {
    pub const fn new() -> Self {
        Self { base: 0, serial: 0, receiving: false, queued: 0, revoked: false,
               notices: [[0; 4]; NOTICES], first_notice: 0, pending_notices: 0, lost: false, recent: None }
    }

    // Token zero with a kind in x1: a revocation, a notice or a loss.
    fn deliver_tokenless(&mut self, kind: usize, words: [usize; 4]) {
        let regs = unsafe { &mut (*process(self.base)).frame.regs };
        regs[0] = 0;
        regs[1] = kind;
        regs[5..9].copy_from_slice(&words);
        self.receiving = false;
    }

    fn deliver_notice(&mut self) -> bool {
        if core::mem::take(&mut self.lost) {
            self.deliver_tokenless(ipc::LOST, [0; 4]);
        } else if self.pending_notices != 0 {
            let words = self.notices[self.first_notice];
            self.first_notice = (self.first_notice + 1) % NOTICES;
            self.pending_notices -= 1;
            self.deliver_tokenless(ipc::NOTICE, words);
        } else {
            return false;
        }
        true
    }

    fn deliver(&mut self, caller: usize) {
        let p = unsafe { &mut *process(caller) };
        let regs = unsafe { &mut (*process(self.base)).frame.regs };
        regs[..7].copy_from_slice(&[p.hooks[TICKET], p.call, p.hooks[CONTEXT], p.id, p.group,
                                    p.hooks[ARG0], p.hooks[ARG1]]);
        regs[7..11].copy_from_slice(&p.frame.regs[2..6]);
        regs[11] = p.reserved;
        regs[12] = core::mem::take(&mut p.hooks[EVENT]);
        regs[13] = core::mem::take(&mut p.hooks[DEADLINE]);
        p.hooks[DELIVERED] = 1;
        self.recent = Some((p.hooks[TICKET], caller));
        self.receiving = false;
    }

    fn client(&self, token: usize, mut processes: Processes) -> Option<usize> {
        if token == 0 { return None }
        if let Some((ticket, base)) = self.recent {
            if ticket == token { return Some(base) }
        }
        processes.find(|&base| {
            let p = unsafe { &*process(base) };
            p.hooks[TICKET] == token && p.hooks[DELIVERED] != 0
        })
    }

    fn forget(&mut self, caller: usize) {
        let p = unsafe { &mut *process(caller) };
        if self.recent == Some((p.hooks[TICKET], caller)) { self.recent = None; }
        // A queued wake still has a live token. A standalone reply or
        // cancellation can consume it before the next receive.
        if p.hooks[DELIVERED] == 0 || p.hooks[EVENT] != 0 { self.queued -= 1; }
        p.hooks[EVENT] = 0;
        p.hooks[DEADLINE] = 0;
        p.hooks[TICKET] = 0;
        p.hooks[DELIVERED] = 0;
    }

    // Park at the instruction after receive. Revocations come first, then
    // notices. Only a contended mailbox needs to find the oldest
    // undelivered request.
    fn receive(&mut self, frame: &Frame, processes: Processes) {
        unsafe { (*process(self.base)).frame = *frame; }
        if core::mem::take(&mut self.revoked) {
            return self.deliver_tokenless(ipc::REVOKED, [0; 4]);
        }
        if self.deliver_notice() { return }
        if self.queued != 0 {
            let caller = processes.filter(|&base| {
                let p = unsafe { &*process(base) };
                p.hooks[TICKET] != 0 && (p.hooks[DELIVERED] == 0 || p.hooks[EVENT] != 0)
            }).min_by_key(|&base| unsafe { (*process(base)).hooks[TICKET] }).unwrap();
            self.queued -= 1;
            self.deliver(caller);
        } else {
            self.receiving = true;
        }
    }
}

// Deliver the selected message with the same token and original arguments.
// A busy server picks it up through the ordinary pending request queue.
fn wake(scheduler: &mut Scheduler, caller: usize, event: usize, deadline: usize) {
    let server = &mut scheduler.server;
    let p = unsafe { &mut *process(caller) };
    p.hooks[EVENT] = event;
    p.hooks[DEADLINE] = deadline;
    if server.receiving {
        server.deliver(caller);
        let dest = server.base;
        scheduler.enqueue(dest);
    } else {
        server.queued += 1;
    }
}

impl Scheduler {
    // A notice for a server that has not started yet concerns nothing it
    // holds, so it is dropped.
    pub fn post_notice(&mut self, words: [usize; 4]) {
        let server = &mut self.server;
        if server.base == 0 { return }
        if server.pending_notices == NOTICES {
            server.lost = true;
        } else {
            server.notices[(server.first_notice + server.pending_notices) % NOTICES] = words;
            server.pending_notices += 1;
        }
        if server.receiving {
            server.deliver_notice();
            let dest = server.base;
            self.enqueue(dest);
        }
    }
}

pub struct Forward(pub &'static [usize]);
impl Handler for Forward {
    fn enter(&self, scheduler: &mut Scheduler, frame: &mut Frame, call: &mut Call) -> Verdict {
        if !self.0.contains(&call.number) { return Verdict::Next }
        scheduler.reserve_child(call.number);
        let server = &mut scheduler.server;
        let launch = server.base == 0;
        if launch {
            let image = find_image(|kind, name| kind == 2 && name.is_empty()).unwrap();
            server.base = Scheduler::allocate_process(image, usize::MAX, 0, 0).unwrap();
        }
        let p = unsafe { &mut *process(call.caller) };
        server.serial = server.serial.checked_add(1).unwrap();
        p.hooks[TICKET] = server.serial;
        [p.hooks[ARG0], p.hooks[ARG1]] = call.args;
        p.frame = *frame;
        p.call = call.number;
        let dest = server.base;
        if server.receiving {
            server.deliver(call.caller);
            scheduler.switch_to(dest, frame);
        } else {
            server.queued += 1;
            if launch { scheduler.enqueue(dest); }
            scheduler.resume_next(frame);
        }
        Verdict::Pending
    }

    fn cancel(&self, scheduler: &mut Scheduler, caller: usize) {
        let p = unsafe { &*process(caller) };
        if p.hooks[TICKET] == 0 { return }
        let delivered = p.hooks[DELIVERED] != 0;
        scheduler.cancel_wait(caller);
        let server = &mut scheduler.server;
        server.forget(caller);
        if !delivered { return }
        if server.receiving {
            // Token zero asks the server to discard revoked work. Multiple
            // cancellations can share a single notification.
            server.deliver_tokenless(ipc::REVOKED, [0; 4]);
            let dest = server.base;
            scheduler.enqueue(dest);
        } else {
            server.revoked = true;
        }
    }
}

// Copy through a bounded buffer, checking each side with its own EL0
// permissions. A missing page is left to the mapping owner. Writes to
// inherited pages use the same private split as client stores.
fn transfer(client: usize, server: usize, frame: &Frame, write: bool) -> bool {
    let [_, address, buffer, len, ..] = frame.regs;
    let mut bytes = [0; 1024];
    let Some(data) = bytes.get_mut(..len) else { return false };
    if write && !copy_from_user(data, buffer) { return false }
    let p = unsafe { &*process(client) };
    memory::activate(p.root);
    let ok = if write {
        let writable = len == 0 || address.checked_add(len - 1).is_some_and(|end| {
            memory::make_writable(p.root, p.group, address) &&
            (address / PAGE == end / PAGE || memory::make_writable(p.root, p.group, end))
        });
        writable && copy_to_user(address, data)
    } else {
        copy_from_user(data, address)
    };
    memory::activate(unsafe { (*process(server)).root });
    ok && (write || copy_to_user(buffer, data))
}

fn completion(address: usize) -> *const usize {
    if address == 0 { return core::ptr::null() }
    if address % PAGE != 0 { stop_guest(1) }
    memory::user_chunks(address, PAGE, false).unwrap().next().unwrap().as_ptr().cast()
}

struct Mailbox;
impl Handler for Mailbox {
    fn enter(&self, scheduler: &mut Scheduler, frame: &mut Frame, call: &mut Call) -> Verdict {
        let [token, result, address, ..] = frame.regs;
        let client = scheduler.server.client(token, scheduler.processes());
        match call.number {
            ipc::READ | ipc::WRITE => {
                let ok = client.is_some_and(|b| transfer(b, call.caller, frame, call.number == ipc::WRITE));
                frame.regs[0] = if ok { 0 } else { usize::MAX };
                return Verdict::Done;
            }
            ipc::LIVE => {
                frame.regs[0] = client.is_some() as usize;
                return Verdict::Done;
            }
            ipc::WAIT_RECEIVE | ipc::REPLY_RECEIVE | ipc::FORWARD_RECEIVE | ipc::REPLY => {}
            _ => stop_guest(1),
        }

        let forward = call.number == ipc::FORWARD_RECEIVE;
        let ready = client.and_then(|base| {
            scheduler.cancel_wait(base);
            if call.number == ipc::WAIT_RECEIVE {
                if unsafe { (*process(base)).hooks[EVENT] == 0 } {
                    scheduler.wait_for(base, result, address, wake);
                }
                return None
            }
            scheduler.server.forget(base);
            if forward {
                // The next endpoint receives the server's continuation word.
                unsafe { (*process(base)).hooks[HANDOFF] = result; }
                return Some(base)
            }
            unsafe { scheduler.complete_request(base, result, completion(address)) }
        });
        if call.number == ipc::REPLY {
            // Standalone reply leaves the server running.
            if let Some(base) = ready { scheduler.enqueue(base); }
            frame.regs[0] = client.is_some() as usize;
            return Verdict::Done;
        }

        scheduler.server.receive(frame, scheduler.processes());
        if !scheduler.server.receiving { scheduler.enqueue(call.caller); }
        if let Some(base) = ready {
            scheduler.switch_to(base, frame);
            if forward {
                let p = unsafe { &*process(base) };
                let args = [p.hooks[ARG0], p.hooks[ARG1]];
                calls::resume(scheduler, frame, Call { caller: base, number: p.call, args });
            }
        } else {
            scheduler.resume_next(frame);
        }
        Verdict::Pending
    }
}
