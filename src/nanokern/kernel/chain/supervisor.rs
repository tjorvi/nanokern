// The supervisor protocol: a supervised process's calls go to a server
// (today the Linux service on the host, reached through the runner), which
// answers each with a result and operations on the caller's address space
// and threads. The kernel knows nothing of what the calls mean.
use super::*;
use calls::lifecycle;

const SUBMIT: *mut u32 = 0x7000_0014 as *mut u32;
const POLL: *mut u32 = 0x7000_0018 as *mut u32;
const RELEASED: *mut u32 = 0x7000_001c as *mut u32;
const ACK: *mut u32 = 0x7000_0028 as *mut u32;
// Asks the runner for a piece of a FILL operation's bytes in the staging
// area: the operation's index in the completion, then the piece's index.
const STAGE: *mut u32 = 0x7000_0030 as *mut u32;
const STAGE_BYTES: usize = frames::STAGING_PAGES * PAGE;
const COPYOUT: usize = usize::MAX - 1;
const OPS: usize = 3; // Completion word index of the operation count.

// Address-space operations a supervisor attaches to a completion.
const UNMAP: usize = 1;
// Backs pages with fresh zeroed memory that EL1 owns and counts.
const MAP: usize = 2;
const PROTECT: usize = 3;
// Starts a thread on the caller's tables: stack in the VA word, thread
// pointer in the pages word, SET_TLS in flags.
const SPAWN: usize = 4;
pub const SET_TLS: u32 = 1;
pub const VFORK_WAIT: u32 = 2;
// Starts a forked child on a copy of the caller's address space, with the
// same stack and thread pointer words as SPAWN.
const FORK: usize = 5;
// Replaces the caller's address space with an empty one and restarts it at
// the entry in the VA word with SP from the pages word. MAP, FILL and SHARE
// after it fill the new space.
const EXEC: usize = 6;
// Copies bytes into the caller's own pages whatever their permissions, as a
// loader does: the VA, a byte count in the pages word, and the source in the
// physical word. An EL0 server names an address it can read; the runner,
// the operation's index, and stages the bytes when asked.
const FILL: usize = 7;
// Ends the caller's thread group, as killed by a signal: FAULT plus the
// signal number in the VA word.
const KILL: usize = 8;
// Maps the supervisor's own pages from the physical word on, which must lie
// in its part of the host window.
const SHARE: usize = 9;
// Opaque context supplied by the host to a group's EL0 handler.
const CONTEXT: usize = 10;
// Posts a one-way notice to the private EL0 server: the caller's group, then
// the VA word, the pages word and the flags.
const NOTIFY: usize = 11;
const NOTIFY_SECOND: usize = 12;
// Subscribe a group to pre-dispatch requests with an opaque handoff word.
const FILTER: usize = 13;
// The filter passed this call on. No result or other operations apply yet.
const CONTINUE: usize = 14;
// Has the caller check in with its supervisor before it returns to EL0, as
// a nudge does. Coming after a NOTIFY, the check reaches the EL0 server
// after the notice.
const CHECK: usize = 15;
// Reserves pages that get fresh zeroed memory when first touched.
const RESERVE: usize = 16;
// Moves user page-table entries from physical (src VA) to va (dst VA).
const REMAP: usize = 17;
pub const FILTER_PENDING: usize = 1;
const FILTER_PASSED: usize = 2;
// Request ID of a reply that only asks to check the thread in its result.
const NUDGE: usize = usize::MAX;
// Release status for a forked child that never ran.
pub const NOT_STARTED: usize = usize::MAX;
const EAGAIN: usize = (-11isize) as usize;
// The result when a completion's maps would not fit in the window.
const ENOMEM: usize = (-12isize) as usize;

// Where a completion came from, which is where FILL reads its bytes.
#[derive(Clone, Copy)]
pub enum Source { Runner, Server(usize) }

// Tells the service a supervised process's address space is gone, and its
// exit status. EL1 has already reclaimed its pages.
pub fn released(id: usize, status: usize) {
    unsafe {
        let page = (&raw mut __log_buffer).cast::<usize>();
        page.write(id);
        page.add(1).write(status);
        messages::exchange(RELEASED, 0);
    }
}

// A FILL's bytes, from the server's memory or the runner's staging area.
// The staging area holds one piece of the bytes at a time.
fn fill(root: usize, va: usize, length: usize, source: Source, word: usize, index: usize) -> Option<()> {
    let _in = accounts::enter(accounts::IN_COPY);
    match source {
        Source::Server(from) => memory::read_user(from, word, length, |bytes, offset| {
            memory::write_pages(root, va + offset, bytes.len(), |piece, at| {
                piece.copy_from_slice(&bytes[at..at + piece.len()]);
                Some(())
            })
        }),
        Source::Runner => {
            if index >= 1 << 10 || length / STAGE_BYTES >= 1 << 22 { return None }
            let mut staged = usize::MAX;
            memory::write_pages(root, va, length, |piece, offset| {
                let mut done = 0;
                while done < piece.len() {
                    let at = offset + done;
                    if at / STAGE_BYTES != staged {
                        staged = at / STAGE_BYTES;
                        messages::exchange(STAGE, (index << 22 | staged) as u32);
                    }
                    let within = at % STAGE_BYTES;
                    let n = (piece.len() - done).min(STAGE_BYTES - within);
                    let from = (frames::STAGING + within) as *const u8;
                    unsafe { piece[done..done + n].as_mut_ptr().copy_from_nonoverlapping(from, n); }
                    done += n;
                }
                Some(())
            })
        }
    }
}

// Only subscribed groups consult the host before entering the rest of
// their chain. Internal checks and faults never enter the filter.
pub struct Filter;
impl calls::Handler for Filter {
    fn enter(&self, scheduler: &mut Scheduler, frame: &mut Frame, call: &mut calls::Call) -> calls::Verdict {
        let p = unsafe { &mut *process(call.caller) };
        if call.number >= calls::CHECK || p.hooks[calls::FILTER] == 0 { return calls::Verdict::Next }
        p.hooks[calls::FILTER_STATE] = FILTER_PENDING;
        p.hooks[calls::HANDOFF] = p.hooks[calls::FILTER];
        [p.hooks[calls::ARG0], p.hooks[calls::ARG1]] = call.args;
        scheduler.forward(frame, call.number, call.args);
        calls::Verdict::Pending
    }
}

// Resume on the caller's next turn, with its registers and address space
// active. The host completion may arrive while another thread is running.
pub fn resume_filtered(scheduler: &mut Scheduler, frame: &mut Frame) -> bool {
    let caller = scheduler.current();
    let p = unsafe { &mut *process(caller) };
    if p.hooks[calls::FILTER_STATE] != FILTER_PASSED { return false }
    p.hooks[calls::FILTER_STATE] = 0;
    let args = [p.hooks[calls::ARG0], p.hooks[calls::ARG1]];
    calls::resume(scheduler, frame, calls::Call { caller, number: p.call, args });
    true
}

// The endpoint that sends every call reaching it to the supervisor.
pub struct Supervisor;
impl calls::Handler for Supervisor {
    fn enter(&self, scheduler: &mut Scheduler, frame: &mut Frame, call: &mut calls::Call) -> calls::Verdict {
        scheduler.reserve_child(call.number);
        scheduler.forward(frame, call.number, call.args);
        calls::Verdict::Pending
    }
}

impl Scheduler {
    // Applies a completion's operations to the caller's address space. Each
    // is four words: kind | flags << 32, va, pages, physical. Ok(false)
    // means a requested thread or child could not be started, Err a status
    // to end the thread group with.
    unsafe fn apply(&mut self, caller: usize, page: *const usize, source: Source) -> Option<Result<bool, usize>> {
        let count = unsafe { page.add(OPS - 1).read_volatile() };
        if count > (PAGE - 8 * OPS) / 32 { return None }
        let mut spawned = true;
        for i in 0..count {
            let op = unsafe { page.add(OPS + 4 * i) };
            let [word, va, pages, physical] = unsafe { [0, 1, 2, 3].map(|j| op.add(j).read_volatile()) };
            let flags = (word >> 32) as u32;
            // EXEC replaces the root, so look it up for every operation.
            let root = unsafe { (*process(caller)).root };
            match word as u32 as usize {
                UNMAP => { memory::unmap(root, va, pages); memory::flush_asid(root); }
                MAP => { memory::map_window(root, va, pages, flags)?; memory::flush_asid(root); }
                RESERVE => { memory::reserve(root, va, pages, flags)?; memory::flush_asid(root); }
                REMAP => { memory::remap(root, physical, va, pages)?; memory::flush_asid(root); }
                FILL => { fill(root, va, pages, source, physical, i)?; memory::flush_asid(root); }
                SHARE => { memory::share(root, va, pages, flags, physical)?; memory::flush_asid(root); }
                PROTECT => { memory::protect(root, va, pages, flags); memory::flush_asid(root); }
                SPAWN => spawned &= self.spawn(caller, va, pages, flags).is_some(),
                FORK => spawned &= self.fork(caller, va, pages, flags).is_some(),
                EXEC => self.exec(caller, va, pages)?,
                CONTEXT | FILTER => {
                    let hook = if word as u32 as usize == FILTER { calls::FILTER } else { calls::CONTEXT };
                    for member in self.members(va) {
                        if hook == calls::FILTER { self.revoke(member); }
                        unsafe { (*process(member)).hooks[hook] = pages; }
                    }
                }
                NOTIFY | NOTIFY_SECOND => {
                    let group = unsafe { (*process(caller)).group };
                    let words = [group, va, pages, flags as usize];
                    if word as u32 as usize == NOTIFY { self.post_notice(words); }
                    else { self.lifecycle_notice(words); }
                }
                CHECK => unsafe { (*process(caller)).check = true },
                KILL => return Some(Err(FAULT + (va & 127))),
                _ => return None,
            }
        }
        Some(Ok(spawned))
    }

    pub fn reserve_child(&mut self, number: usize) {
        let p = unsafe { &mut *process(self.current()) };
        if p.reserved != 0 || !lifecycle(p).is_some_and(|l| l.clone == number) { return }
        // A clone learns its new thread's ID before the thread exists, so the
        // supervisor can store it in the caller's memory.
        if let Some(id) = self.last_id.checked_add(1).filter(|&id| id != LAUNCH_ERROR) {
            self.last_id = id;
            p.reserved = id;
        }
    }

    // Sends a call to the supervisor and blocks the current thread until its
    // reply. args replace the first two argument registers.
    pub fn forward(&mut self, frame: &mut Frame, number: usize, args: [usize; 2]) {
        let Some(request) = self.last_request.checked_add(1) else {
            frame.regs[0] = (-11isize) as usize;
            return;
        };
        self.last_request = request;
        unsafe {
            let cur = self.current();
            let p = &mut *process(cur);
            let reserved = p.reserved;
            let handoff = core::mem::take(&mut p.hooks[calls::HANDOFF]);
            (*saved(cur)).frame = *frame;
            p.request = request;
            p.call = number;
            // The service may read and replace the saved registers, so save
            // the FP state too and restore it whenever the thread resumes.
            self.flush_fp(cur);
            p.lane = 0;
            self.set_current(0);
            let page = (&raw mut __log_buffer).cast::<usize>();
            page.write(request);
            page.add(1).write(p.id);
            page.add(2).write(number);
            page.add(3).copy_from_nonoverlapping(args.as_ptr(), 2);
            page.add(5).copy_from_nonoverlapping(frame.regs.as_ptr().add(2), 4);
            // The service reads and writes process memory itself, walking
            // this root table in shared guest RAM.
            page.add(9).write(p.root);
            page.add(10).write(p.group);
            page.add(11).write(reserved);
            page.add(12).write(cur);
            page.add(13).write(handoff);
            messages::exchange(SUBMIT, 0);
        }
        self.resume_next(frame);
    }

    // Both transports supply the same completion format. The EL0
    // supervisor may also reply with just a result (no operations).
    // Return the runnable caller, if any. The transport can either hand
    // off to it directly or enqueue it alongside other ready processes.
    pub unsafe fn complete_request(&mut self, base: usize, mut result: usize, mut page: *const usize, source: Source) -> Option<usize> {
        unsafe {
            let p = &mut *process(base);
            p.request = 0;
            let filtering = core::mem::take(&mut p.hooks[calls::FILTER_STATE]) == FILTER_PENDING;
            if filtering && !page.is_null() && page.add(OPS - 1).read_volatile() == 1
                && page.add(OPS).read_volatile() == CONTINUE {
                p.hooks[calls::FILTER_STATE] = FILTER_PASSED;
                return Some(base);
            }
            calls::complete(base, p.call);
            // Fail the call before changing anything when its maps cannot
            // fit. An exec is past the point of no return, so it kills.
            let (needed, exec) = if page.is_null() { (0, false) } else { demand(page) };
            if needed > frames::available() {
                if exec {
                    self.exit_thread(base, FAULT + 9, true);
                    return None
                }
                result = ENOMEM;
                page = core::ptr::null();
            }
            let applied = if page.is_null() { Some(Ok(true)) } else {
                let outcome = self.apply(base, page, source);
                memory::flush();
                outcome
            };
            let p = &mut *process(base);
            p.reserved = 0;
            match applied {
                None => self.exit_thread(base, FAULT, true),
                Some(Err(status)) => self.exit_thread(base, status, true),
                Some(Ok(_)) if !filtering && lifecycle(p).is_some_and(|l| p.call == l.exit || p.call == l.exit_group) => {
                    let status = (*saved(base)).frame.regs[0] as u8 as usize;
                    let whole = lifecycle(p).is_some_and(|l| p.call == l.exit_group);
                    self.exit_thread(base, status, whole);
                }
                Some(Ok(spawned)) => {
                    if !spawned { result = EAGAIN; }
                    (*saved(base)).frame.regs[0] = result;
                    return Some(base);
                }
            }
            None
        }
    }

    pub fn poll_supervisor(&mut self) {
        // Poll even with nothing outstanding: replies to threads that an
        // exit_group ended still have to be drained, or the runner would keep
        // raising the IRQ for them.
        for _ in 0..8 {
            messages::exchange(POLL, 0);
            unsafe {
                let page = (&raw mut __log_buffer).cast::<usize>();
                let request = page.read_volatile();
                if request == 0 { return }
                let result = page.add(1).read_volatile();
                if request == COPYOUT {
                    // Root zero is a barrier after fork. Otherwise the third
                    // word is the VA, which must belong to a live supervised
                    // process's tables. A VA with bit 0 set asks to fill a demand-paged page,
                    // with its page flags in bits 1-3.
                    let va = page.add(2).read_volatile();
                    let started = now();
                    let ok = result == 0 || self.processes().find(|&base| {
                        let p = &*process(base);
                        lifecycle(p).is_some() && p.root == result
                    }).is_some_and(|_| {
                        if va & 1 != 0 {
                            memory::fill(result, va & !(PAGE - 1), ((va >> 1) & 7) as u32)
                        } else {
                            memory::make_writable(result, va)
                        }
                    });
                    profile::record(if va & 1 != 0 { profile::FILL } else { profile::COPYOUT }, started);
                    messages::exchange(ACK, ok as u32);
                    continue;
                }
                if request == NUDGE {
                    for base in self.processes() {
                        let p = &mut *process(base);
                        if lifecycle(p).is_some() && p.id == result && p.root != 0 {
                            self.revoke(base);
                            p.check = true;
                            self.notify(base, waits::events::CHECK);
                        }
                    }
                    continue;
                }
                for base in self.processes() {
                    let p = &mut *process(base);
                    if p.id == 0 || p.request != request { continue }
                    if let Some(ready) = self.complete_request(base, result, page, Source::Runner) { self.enqueue(ready); }
                    break;
                }
            }
        }
    }
}

// The pages a completion's maps take, and whether it holds an exec.
unsafe fn demand(page: *const usize) -> (usize, bool) {
    let count = unsafe { page.add(OPS - 1).read_volatile() }.min((PAGE - 8 * OPS) / 32);
    (0..count).fold((0, false), |(needed, exec), i| {
        let op = unsafe { page.add(OPS + 4 * i) };
        let [word, pages] = unsafe { [op.read_volatile(), op.add(2).read_volatile()] };
        match word as u32 as usize {
            MAP => (needed.saturating_add(pages), exec),
            // More than there could ever be, as Linux refuses it too.
            RESERVE if word >> 32 & memory::WRITE as usize != 0 && pages > frames::USABLE => (usize::MAX, exec),
            EXEC => (needed, true),
            _ => (needed, exec),
        }
    })
}
