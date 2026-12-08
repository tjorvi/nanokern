// The inbox slots occupy the unused tail of each kernel bookkeeping page.
// Only entries counted by Process.inbox_len are ever read.
use super::*;

pub const LIMIT: usize = 256;
const DEPTH: usize = 8;
const FULL: usize = 1;
const ERROR: usize = usize::MAX;
const HOST_SEND: *mut u32 = 0x1000_000c as *mut u32;
const HOST_POLL: *mut u32 = 0x1000_0010 as *mut u32;

#[repr(C)]
struct Message {
    sender: usize,
    length: usize,
    data: [u8; LIMIT],
}

const _: () = assert!(size_of::<Process>() + DEPTH * size_of::<Message>() <= PAGE);
const _: () = assert!(align_of::<Process>() >= align_of::<Message>());

fn slot(base: usize, index: usize) -> *mut Message {
    unsafe { process(base).add(1).cast::<Message>().add(index % DEPTH) }
}

// IRQs are masked. The console page is scratch space shared with the runner
// only for the duration of a synchronous MMIO exit.
pub(super) fn exchange(register: *mut u32, value: u32) {
    unsafe {
        asm!("dmb sy", options(nostack));
        write_volatile(register, value);
        asm!("dmb sy", options(nostack));
    }
}

impl Scheduler {
    fn deliver(&mut self, dest: usize, sender: usize, bytes: &[u8]) -> usize {
        if dest == 0 { return ERROR }
        for base in (root_slot()..=RAM_END - SLOT).step_by(SLOT) {
            unsafe {
                let p = &mut *process(base);
                if p.id != dest || p.exit_status.is_some() { continue }
                if p.inbox_len == DEPTH { return FULL }
                let msg = &mut *slot(base, p.inbox_head + p.inbox_len);
                msg.sender = sender;
                msg.length = bytes.len();
                msg.data[..bytes.len()].copy_from_slice(bytes);
                p.inbox_len += 1;
                if core::mem::take(&mut p.receiving) { self.enqueue(base); }
                return 0;
            }
        }
        ERROR
    }

    pub fn send_message(&mut self, frame: &Frame) -> usize {
        let [dest, address, length, ..] = frame.regs;
        if length > LIMIT { return ERROR }
        let bytes = if length == 0 { &[] } else {
            let Some(bytes) = user_bytes(self.current, address, length) else { return ERROR };
            bytes
        };
        let sender = unsafe { (*process(self.current)).id };
        if dest != 0 { return self.deliver(dest, sender, bytes) }
        unsafe {
            let buf = (&raw mut __log_buffer).cast::<u8>();
            buf.cast::<usize>().write(sender);
            buf.add(8).copy_from_nonoverlapping(bytes.as_ptr(), length);
            exchange(HOST_SEND, length as u32);
            buf.cast::<usize>().read_volatile()
        }
    }

    pub fn receive_message(&mut self, frame: &mut Frame) {
        // A fixed-size output range always fits the oldest message.
        let Some(dst) = user_pointer(self.current, frame.regs[0], LIMIT) else {
            frame.regs[0] = ERROR;
            return;
        };
        unsafe {
            let p = &mut *process(self.current);
            if p.inbox_len == 0 {
                p.receiving = true;
                frame.pc -= 4;
                p.frame = *frame;
                self.resume_next(frame);
                return;
            }
            let msg = &*slot(self.current, p.inbox_head);
            dst.copy_from_nonoverlapping(msg.data.as_ptr(), msg.length);
            frame.regs[0] = msg.length;
            frame.regs[1] = msg.sender;
            p.inbox_head = (p.inbox_head + 1) % DEPTH;
            p.inbox_len -= 1;
        }
    }

    pub fn poll_host(&mut self) {
        // Bound work per tick. The runner retains the last datagram for retry
        // if the destination filled up. Other processes still get CPU time.
        for _ in 0..DEPTH {
            exchange(HOST_POLL, self.retry_host as u32);
            unsafe {
                let buf = (&raw mut __log_buffer).cast::<usize>();
                let length = buf.read_volatile();
                if length > LIMIT { return }
                let dest = buf.add(1).read();
                let bytes = core::slice::from_raw_parts(buf.add(2).cast(), length);
                self.retry_host = self.deliver(dest, 0, bytes) == FULL;
                if self.retry_host { return }
            }
        }
    }
}
