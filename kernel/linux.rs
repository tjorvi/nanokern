use super::*;

const SUBMIT: *mut u32 = 0x1000_0014 as *mut u32;
const POLL: *mut u32 = 0x1000_0018 as *mut u32;
const RELEASED: *mut u32 = 0x1000_001c as *mut u32;
const INHERIT: *mut u32 = 0x1000_0020 as *mut u32;
const SPLIT: *mut u32 = 0x1000_0024 as *mut u32;
const ACK: *mut u32 = 0x1000_0028 as *mut u32;
const COPYOUT: usize = usize::MAX - 1;
const OPS: usize = 3; // Completion word index of the operation count.

// Address-space operations the runner attaches to a completion.
const UNMAP: usize = 1;
const INSTALL: usize = 2;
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
// the entry in the VA word with SP from the pages word. INSTALL operations
// after it fill the new space.
const EXEC: usize = 6;
// Ends the caller's thread group, as killed by a signal: FAULT plus the
// signal number in the VA word.
const KILL: usize = 8;
// Pseudo call numbers, above any Linux syscall. CHECK lets the service
// deliver signals to a thread that was not in a call; FAULTED reports a
// synchronous exception, with ESR and FAR as the first two arguments.
pub const CHECK: usize = 0x1000;
pub const FAULTED: usize = 0x1001;
// Request ID of a reply that only asks to check the thread in its result.
const NUDGE: usize = usize::MAX;
// Release status for a forked child that never ran.
pub const NOT_STARTED: usize = usize::MAX;
const CLONE: usize = 220;
const EAGAIN: usize = (-11isize) as usize;

// Tells the runner a Linux process's address space is gone, so it can
// reclaim the host memory behind it, and the service its exit status.
pub fn released(id: usize, status: usize) {
    unsafe {
        let page = (&raw mut __log_buffer).cast::<usize>();
        page.write(id);
        page.add(1).write(status);
        messages::exchange(RELEASED, 0);
    }
}

pub fn inherit(parent: usize, child: usize) {
    unsafe {
        let page = (&raw mut __log_buffer).cast::<usize>();
        page.write(parent);
        page.add(1).write(child);
        messages::exchange(INHERIT, 0);
    }
}

pub fn split(pid: usize, va: usize, source: usize) -> usize {
    unsafe {
        let page = (&raw mut __log_buffer).cast::<usize>();
        page.write(pid);
        page.add(1).write(va);
        page.add(2).write(source);
        messages::exchange(SPLIT, 0);
        page.read_volatile()
    }
}

impl Scheduler {
    // Applies a completion's operations to the caller's address space. Each
    // is four words: kind | flags << 32, va, pages, physical. Ok(false)
    // means a requested thread or child could not be started, Err a status
    // to end the thread group with.
    unsafe fn apply(&mut self, caller: usize, page: *const usize) -> Option<Result<bool, usize>> {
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
                UNMAP => memory::unmap(root, va, pages),
                INSTALL => memory::install(root, va, pages, flags, physical)?,
                PROTECT => memory::protect(root, va, pages, flags),
                SPAWN => spawned &= self.spawn(caller, va, pages, flags).is_some(),
                FORK => spawned &= self.fork(caller, va, pages, flags).is_some(),
                EXEC => self.exec(caller, va, pages)?,
                KILL => return Some(Err(FAULT + (va & 127))),
                _ => return None,
            }
        }
        Some(Ok(spawned))
    }

    // Sends a call to the service and blocks the current thread until its
    // reply. args replace the first two argument registers.
    pub fn forward_linux(&mut self, frame: &mut Frame, number: usize, args: [usize; 2]) {
        let Some(request) = self.last_request.checked_add(1) else {
            frame.regs[0] = (-11isize) as usize;
            return;
        };
        self.last_request = request;
        // A clone learns its new thread's ID before the thread exists, so the
        // service can store it in guest memory as Linux does.
        let mut reserved = 0;
        if number == CLONE {
            if let Some(id) = self.last_id.checked_add(1).filter(|&id| id != LAUNCH_ERROR) {
                self.last_id = id;
                reserved = id;
            }
        }
        unsafe {
            let p = &mut *process(self.current);
            p.reserved = reserved;
            p.frame = *frame;
            p.request = request;
            p.call = number;
            // The service may read and replace the saved registers, so save
            // the FP state too and restore it whenever the thread resumes.
            save_fp(&raw mut p.fp);
            self.current = 0;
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
            page.add(12).write(p as *mut Process as usize);
            messages::exchange(SUBMIT, 0);
        }
        self.resume_next(frame);
    }

    pub fn poll_linux(&mut self) {
        // Poll even with nothing outstanding: replies to threads that an
        // exit_group ended still have to be drained, or the runner would keep
        // raising the IRQ for them.
        for _ in 0..8 {
            messages::exchange(POLL, 0);
            unsafe {
                let page = (&raw mut __log_buffer).cast::<usize>();
                let request = page.read_volatile();
                if request == 0 { return }
                let mut result = page.add(1).read_volatile();
                if request == COPYOUT {
                    // Root zero is a barrier after fork. Otherwise the third
                    // word is the VA, saved before split reuses the scratch page.
                    let va = page.add(2).read_volatile();
                    let ok = result == 0 || self.processes().find(|&base| {
                        let p = &*process(base);
                        p.linux && p.root == result
                    }).is_some_and(|base| memory::make_writable(result, (*process(base)).group, va));
                    messages::exchange(ACK, ok as u32);
                    continue;
                }
                if request == NUDGE {
                    for base in self.processes() {
                        let p = &mut *process(base);
                        if p.linux && p.id == result && p.root != 0 { p.signal = true; }
                    }
                    continue;
                }
                for base in self.processes() {
                    let p = &mut *process(base);
                    if p.id == 0 || p.request != request { continue }
                    p.request = 0;
                    let applied = self.apply(base, page);
                    memory::flush();
                    let p = &mut *process(base);
                    p.reserved = 0;
                    match applied {
                        None => self.exit_linux(base, FAULT, true),
                        Some(Err(status)) => self.exit_linux(base, status, true),
                        Some(Ok(_)) if matches!(p.call, 93 | 94) => {
                            let status = p.frame.regs[0] as u8 as usize;
                            self.exit_linux(base, status, p.call == 94);
                        }
                        Some(Ok(spawned)) => {
                            if !spawned { result = EAGAIN; }
                            p.frame.regs[0] = result;
                            self.enqueue(base);
                        }
                    }
                    break;
                }
            }
        }
    }
}
