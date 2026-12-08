use super::*;

const SUBMIT: *mut u32 = 0x1000_0014 as *mut u32;
const POLL: *mut u32 = 0x1000_0018 as *mut u32;
const RELEASED: *mut u32 = 0x1000_001c as *mut u32;
const OPS: usize = 3; // Completion word index of the operation count.

// Address-space operations the runner attaches to a completion.
const UNMAP: usize = 1;
const INSTALL: usize = 2;
const PROTECT: usize = 3;
// Starts a thread on the caller's tables: stack in the VA word, thread
// pointer in the pages word, SET_TLS in flags.
const SPAWN: usize = 4;
pub const SET_TLS: u32 = 1;
const CLONE: usize = 220;
const EAGAIN: usize = (-11isize) as usize;

// Tells the runner a Linux process's address space is gone, so it can
// reclaim the host memory behind it.
pub fn released(id: usize) {
    unsafe {
        (&raw mut __log_buffer).cast::<usize>().write(id);
        messages::exchange(RELEASED, 0);
    }
}

impl Scheduler {
    // Applies a completion's operations to the caller's address space. Each
    // is four words: kind | flags << 32, va, pages, physical. Some(false)
    // means a requested thread could not be started.
    unsafe fn apply(&mut self, caller: usize, page: *const usize) -> Option<bool> {
        let root = unsafe { (*process(caller)).root };
        let count = unsafe { page.add(OPS - 1).read_volatile() };
        if count > (PAGE - 8 * OPS) / 32 { return None }
        let mut spawned = true;
        for i in 0..count {
            let op = unsafe { page.add(OPS + 4 * i) };
            let [word, va, pages, physical] = unsafe { [0, 1, 2, 3].map(|j| op.add(j).read_volatile()) };
            let flags = (word >> 32) as u32;
            match word as u32 as usize {
                UNMAP => memory::unmap(root, va, pages),
                INSTALL => memory::install(root, va, pages, flags, physical)?,
                PROTECT => memory::protect(root, va, pages, flags),
                SPAWN => spawned &= self.spawn(caller, va, pages, flags).is_some(),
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
