use super::*;

const SUBMIT: *mut u32 = 0x1000_0014 as *mut u32;
const POLL: *mut u32 = 0x1000_0018 as *mut u32;
const RELEASED: *mut u32 = 0x1000_001c as *mut u32;
const OPS: usize = 3; // Completion word index of the operation count.

// Address-space operations the runner attaches to a completion.
const UNMAP: usize = 1;
const INSTALL: usize = 2;
const PROTECT: usize = 3;

// Each operation is four words: kind | flags << 32, va, pages, physical.
unsafe fn apply(root: usize, page: *const usize) -> Option<()> {
    let count = unsafe { page.add(OPS - 1).read_volatile() };
    if count > (PAGE - 8 * OPS) / 32 { return None }
    for i in 0..count {
        let op = unsafe { page.add(OPS + 4 * i) };
        let [word, va, pages, physical] = unsafe { [0, 1, 2, 3].map(|j| op.add(j).read_volatile()) };
        let flags = (word >> 32) as u32;
        match word as u32 as usize {
            UNMAP => memory::unmap(root, va, pages),
            INSTALL => memory::install(root, va, pages, flags, physical)?,
            PROTECT => memory::protect(root, va, pages, flags),
            _ => return None,
        }
    }
    Some(())
}

// Tells the runner a Linux process's address space is gone, so it can
// reclaim the host memory behind it.
pub fn released(id: usize) {
    unsafe {
        (&raw mut __log_buffer).cast::<usize>().write(id);
        messages::exchange(RELEASED, 0);
    }
}

impl Scheduler {
    pub fn forward_linux(&mut self, frame: &mut Frame) {
        let Some(request) = self.last_request.checked_add(1) else {
            frame.regs[0] = (-11isize) as usize;
            return;
        };
        self.last_request = request;
        let number = frame.regs[8] as u32 as usize;
        unsafe {
            let p = &mut *process(self.current);
            p.frame = *frame;
            p.request = request;
            self.pending_calls += 1;
            let page = (&raw mut __log_buffer).cast::<usize>();
            page.write(request);
            page.add(1).write(p.id);
            page.add(2).write(number);
            page.add(3).copy_from_nonoverlapping(frame.regs.as_ptr(), 6);
            // The service reads and writes process memory itself, walking
            // this root table in shared guest RAM.
            page.add(9).write(p.root);
            messages::exchange(SUBMIT, 0);
        }
        self.resume_next(frame);
    }

    pub fn poll_linux(&mut self) {
        for _ in 0..8 {
            if self.pending_calls == 0 { return }
            messages::exchange(POLL, 0);
            unsafe {
                let page = (&raw mut __log_buffer).cast::<usize>();
                let request = page.read_volatile();
                if request == 0 { return }
                let result = page.add(1).read_volatile();
                for base in self.processes() {
                    let p = &mut *process(base);
                    if p.id == 0 || p.request != request { continue }
                    p.request = 0;
                    self.pending_calls -= 1;
                    let applied = apply(p.root, page);
                    memory::flush();
                    if applied.is_none() {
                        self.retire(base, FAULT);
                    } else if matches!(p.frame.regs[8] as u32, 93 | 94) {
                        let status = p.frame.regs[0] as u8 as usize;
                        self.retire(base, status);
                    } else {
                        p.frame.regs[0] = result;
                        self.enqueue(base);
                    }
                    break;
                }
            }
        }
    }
}
