use super::*;

const SUBMIT: *mut u32 = 0x1000_0014 as *mut u32;
const POLL: *mut u32 = 0x1000_0018 as *mut u32;
const RELEASED: *mut u32 = 0x1000_001c as *mut u32;
const DUPLICATE: *mut u32 = 0x1000_0020 as *mut u32;
const OPS: usize = 3; // Completion word index of the operation count.

// Address-space operations the runner attaches to a completion.
const UNMAP: usize = 1;
const INSTALL: usize = 2;
const PROTECT: usize = 3;
// Starts a thread on the caller's tables: stack in the VA word, thread
// pointer in the pages word, SET_TLS in flags.
const SPAWN: usize = 4;
pub const SET_TLS: u32 = 1;
// Starts a forked child on a copy of the caller's address space, with the
// same stack and thread pointer words as SPAWN.
const FORK: usize = 5;
// Replaces the caller's address space with an empty one and restarts it at
// the entry in the VA word with SP from the pages word. INSTALL operations
// after it fill the new space.
const EXEC: usize = 6;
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

// Asks the runner to copy host window pages for a forked child: the page
// holds the child's ID, a count, then [va, physical] pairs, and the runner
// replaces each physical address with its copy's, or zero if full.
pub fn duplicate(child: usize, pairs: &mut [[usize; 2]]) -> bool {
    unsafe {
        let page = (&raw mut __log_buffer).cast::<usize>();
        page.write(child);
        page.add(1).write(pairs.len());
        page.add(2).cast::<[usize; 2]>().copy_from_nonoverlapping(pairs.as_ptr(), pairs.len());
        messages::exchange(DUPLICATE, 0);
        page.add(2).cast::<[usize; 2]>().copy_to_nonoverlapping(pairs.as_mut_ptr(), pairs.len());
    }
    pairs.iter().all(|&[_, physical]| physical != 0)
}

impl Scheduler {
    // Applies a completion's operations to the caller's address space. Each
    // is four words: kind | flags << 32, va, pages, physical. Some(false)
    // means a requested thread or child could not be started.
    unsafe fn apply(&mut self, caller: usize, page: *const usize) -> Option<bool> {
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
                _ => return None,
            }
        }
        Some(spawned)
    }

    pub fn forward_linux(&mut self, frame: &mut Frame) {
        let Some(request) = self.last_request.checked_add(1) else {
            frame.regs[0] = (-11isize) as usize;
            return;
        };
        self.last_request = request;
        let number = frame.regs[8] as u32 as usize;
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
            let page = (&raw mut __log_buffer).cast::<usize>();
            page.write(request);
            page.add(1).write(p.id);
            page.add(2).write(number);
            page.add(3).copy_from_nonoverlapping(frame.regs.as_ptr(), 6);
            // The service reads and writes process memory itself, walking
            // this root table in shared guest RAM.
            page.add(9).write(p.root);
            page.add(10).write(p.group);
            page.add(11).write(reserved);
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
                        Some(_) if matches!(p.frame.regs[8] as u32, 93 | 94) => {
                            let status = p.frame.regs[0] as u8 as usize;
                            self.exit_linux(base, status, p.frame.regs[8] as u32 == 94);
                        }
                        Some(spawned) => {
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
