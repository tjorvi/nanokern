// A private EL0 endpoint. The server has its own tables, stack, FP state
// and scheduler slot, outside the public PID space. Each request enters
// at its entry point. A timer may preempt it like any other process.
use super::*;
use calls::{Call, Handler, Personality, Verdict, ARG0, ARG1, CONTEXT, TICKET};

pub static SERVER: Personality = Personality {
    decode: |syndrome, frame| Some((syndrome & 0xffff, [frame.regs[0], frame.regs[1]])),
    handlers: &[&Reply],
    supervised: None,
};

// One server on the single vCPU. Waiting calls live on their callers'
// bookkeeping pages. Never retain a client pointer across an EL0 return:
// another thread can exec or exit the group while the server is preempted.
static mut SERVER_BASE: usize = 0;
static mut LAST_TICKET: usize = 0;

fn start(scheduler: &mut Scheduler, server: usize, caller: usize) {
    unsafe {
        let p = &*process(caller);
        let s = &mut *process(server);
        s.hooks[TICKET] = p.hooks[TICKET];
        s.frame = Frame::initial();
        s.frame.regs[..6].copy_from_slice(&[p.call, p.hooks[CONTEXT], p.id, p.group,
                                            p.hooks[ARG0], p.hooks[ARG1]]);
        s.frame.regs[6..10].copy_from_slice(&p.frame.regs[2..6]);
        s.frame.regs[10] = p.reserved;
    }
    scheduler.enqueue(server);
}

pub struct Forward(pub &'static [usize]);
impl Handler for Forward {
    fn enter(&self, scheduler: &mut Scheduler, frame: &mut Frame, call: &mut Call) -> Verdict {
        if !self.0.contains(&call.number) { return Verdict::Next }
        scheduler.reserve_child(call.number);
        unsafe {
            if SERVER_BASE == 0 {
                let image = find_image(|kind, name| kind == 2 && name.is_empty()).unwrap();
                SERVER_BASE = Scheduler::allocate_process(image, usize::MAX, 0, 0).unwrap();
            }
            let p = &mut *process(call.caller);
            LAST_TICKET = LAST_TICKET.checked_add(1).unwrap();
            p.hooks[TICKET] = LAST_TICKET;
            [p.hooks[ARG0], p.hooks[ARG1]] = call.args;
            p.frame = *frame;
            p.call = call.number;
            if (*process(SERVER_BASE)).hooks[TICKET] == 0 {
                start(scheduler, SERVER_BASE, call.caller);
            }
        }
        scheduler.resume_next(frame);
        Verdict::Pending
    }
}

fn waiting(scheduler: &Scheduler) -> impl Iterator<Item = usize> + use<> {
    scheduler.processes().filter(|&base| unsafe {
        let p = &*process(base);
        p.root != 0 && !p.zombie && p.hooks[TICKET] != 0
    })
}

// Copy through a bounded buffer, checking each side with its own EL0
// permissions. A missing page is left to the mapping owner. Writes to
// inherited pages use the same private split as client stores.
fn transfer(client: usize, server: usize, frame: &Frame, write: bool) -> bool {
    let [address, buffer, len, ..] = frame.regs;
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

struct Reply;
impl Handler for Reply {
    fn enter(&self, scheduler: &mut Scheduler, frame: &mut Frame, call: &mut Call) -> Verdict {
        let server = call.caller;
        let ticket = unsafe { (*process(server)).hooks[TICKET] };
        let client = waiting(scheduler).find(|&b| unsafe { (*process(b)).hooks[TICKET] == ticket });
        if matches!(call.number, 2 | 3) {
            let ok = client.is_some_and(|b| transfer(b, server, frame, call.number == 3));
            frame.regs[0] = if ok { 0 } else { usize::MAX };
            return Verdict::Done;
        }
        // A fault in the trusted supervisor cannot safely be retried.
        if call.number > 1 { stop_guest(1) }
        unsafe {
            (*process(server)).hooks[TICKET] = 0;
            if let Some(b) = client { (*process(b)).hooks[TICKET] = 0; }
            if let Some(next) = waiting(scheduler).min_by_key(|&b| (*process(b)).hooks[TICKET]) {
                start(scheduler, server, next);
            }
            if let Some(base) = client {
                let p = &*process(base);
                if call.number == 0 {
                    // Continue after Forward with the original frame, including
                    // the FP registers the host will snapshot on submission.
                    save_fp(&raw mut (*process(server)).fp);
                    restore_fp(&raw const p.fp);
                    scheduler.current = base;
                    memory::activate(p.root);
                    *frame = p.frame;
                    let args = [p.hooks[ARG0], p.hooks[ARG1]];
                    calls::resume(scheduler, frame, Call { caller: base, number: p.call, args });
                    return Verdict::Pending;
                }
                // x1 optionally points at one aligned completion page. Use
                // its physical alias so address-space changes cannot move it.
                let [result, address] = call.args;
                let page = if address == 0 { core::ptr::null() } else {
                    if address % PAGE != 0 { stop_guest(1) }
                    memory::user_chunks(address, PAGE, false).unwrap().next().unwrap().as_ptr().cast()
                };
                scheduler.complete_request(base, result, page);
            }
        }
        scheduler.resume_next(frame);
        Verdict::Pending
    }
}
