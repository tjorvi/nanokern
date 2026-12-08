use super::*;

const SUBMIT: *mut u32 = 0x1000_0014 as *mut u32;
const POLL: *mut u32 = 0x1000_0018 as *mut u32;
const HEADER: usize = 9 * 8;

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
            let mut payload = 0;
            if number == 64 && frame.regs[2] != 0 {
                // write may make partial progress. Validate the copied prefix.
                let size = frame.regs[2].min(LOG_CAPACITY - HEADER);
                payload = match user_bytes(self.current, frame.regs[1], size) {
                    Some(bytes) => {
                        page.add(9).cast::<u8>().copy_from_nonoverlapping(bytes.as_ptr(), size);
                        size as u32
                    }
                    None => u32::MAX,
                };
            }
            messages::exchange(SUBMIT, payload);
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
                for base in (root_slot()..=RAM_END - SLOT).step_by(SLOT) {
                    let p = &mut *process(base);
                    if p.id == 0 || p.request != request { continue }
                    p.request = 0;
                    self.pending_calls -= 1;
                    if matches!(p.frame.regs[8] as u32, 93 | 94) {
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
