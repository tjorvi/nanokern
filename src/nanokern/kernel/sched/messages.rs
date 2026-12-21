// The inbox slots occupy the tail of each bookkeeping slot.
// Only entries counted by Process.inbox_len are ever read.
use super::*;
use waits::events::{MESSAGE, TIMER};

pub use limits::native::MESSAGE_BYTES as LIMIT;
use limits::native::MESSAGES as DEPTH;
const FULL: usize = 1;
const ERROR: usize = usize::MAX;
const TIMEOUT: usize = usize::MAX - 1;
const HOST_SEND: *mut u32 = 0x7000_000c as *mut u32;
const HOST_POLL: *mut u32 = 0x7000_0010 as *mut u32;

// Keep lengths together. This avoids a machine word of padding per
// datagram and fits five complete process records on a page.
struct Inbox {
    sender: [usize; DEPTH],
    length: [u16; DEPTH],
    data: [[u8; LIMIT]; DEPTH],
}

pub const INBOX: usize = size_of::<Inbox>();
const _: () = assert!(LIMIT <= u16::MAX as usize && align_of::<Process>() >= align_of::<Inbox>());

fn inbox(base: usize) -> *mut Inbox {
    unsafe { process(base).add(1).cast() }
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
        for base in self.processes() {
            unsafe {
                let p = &mut *process(base);
                if p.id != dest || p.exit_status.is_some() { continue }
                if p.inbox_len == DEPTH { return FULL }
                let i = (p.inbox_head + p.inbox_len) % DEPTH;
                let messages = &mut *inbox(base);
                messages.sender[i] = sender;
                messages.length[i] = bytes.len() as u16;
                messages.data[i][..bytes.len()].copy_from_slice(bytes);
                p.inbox_len += 1;
                self.notify(base, MESSAGE);
                return 0;
            }
        }
        ERROR
    }

    pub fn send_message(&mut self, frame: &Frame) -> usize {
        let [dest, address, length, ..] = frame.regs;
        if length > LIMIT { return ERROR }
        let mut buffer = [0u8; LIMIT];
        let bytes = &mut buffer[..length];
        if !copy_from_user(bytes, address) { return ERROR }
        let sender = unsafe { (*process(self.current())).id };
        if dest != 0 { return self.deliver(dest, sender, bytes) }
        unsafe {
            let buf = (&raw mut __log_buffer).cast::<u8>();
            buf.cast::<usize>().write(sender);
            buf.add(8).copy_from_nonoverlapping(bytes.as_ptr(), length);
            exchange(HOST_SEND, length as u32);
            buf.cast::<usize>().read_volatile()
        }
    }

    // Without a timeout, wait for a message indefinitely. A timeout of
    // zero only polls; a deadline past the counter's range never expires.
    pub fn receive_message(&mut self, frame: &mut Frame, timeout: Option<usize>) {
        // A fixed-size output range always fits the oldest message.
        let dst = frame.regs[0];
        if memory::user_chunks(dst, LIMIT, true).is_none() {
            frame.regs[0] = ERROR;
            return;
        }
        unsafe {
            let cur = self.current();
            let p = &mut *process(cur);
            if p.inbox_len == 0 {
                let deadline = match timeout {
                    Some(0) => { frame.regs[0] = TIMEOUT; return }
                    Some(ms) => deadline_after(ms),
                    None => None,
                };
                // A message reruns the call, which then finds it queued.
                frame.pc -= 4;
                (*saved(cur)).frame = *frame;
                let mask = if deadline.is_some() { MESSAGE | TIMER } else { MESSAGE };
                self.wait_for(cur, mask, deadline.unwrap_or(0), received);
                self.resume_next(frame);
                return;
            }
            let i = p.inbox_head;
            let messages = &*inbox(cur);
            let length = messages.length[i] as usize;
            copy_to_user(dst, &messages.data[i][..length]);
            frame.regs[0] = length;
            frame.regs[1] = messages.sender[i];
            p.inbox_head = (p.inbox_head + 1) % DEPTH;
            p.inbox_len -= 1;
        }
    }

    pub fn poll_host(&mut self) {
        // Bound work per interrupt. The runner retains the last datagram for
        // retry if the destination filled up. Other processes still get CPU time.
        self.host_pending = true;
        for _ in 0..DEPTH {
            exchange(HOST_POLL, self.retry_host as u32);
            unsafe {
                let buf = (&raw mut __log_buffer).cast::<usize>();
                let length = buf.read_volatile();
                if length > LIMIT {
                    self.host_pending = false;
                    return;
                }
                let dest = buf.add(1).read();
                let bytes = core::slice::from_raw_parts(buf.add(2).cast(), length);
                self.retry_host = self.deliver(dest, 0, bytes) == FULL;
                if self.retry_host { return }
            }
        }
    }
}

fn received(scheduler: &mut Scheduler, base: usize, event: usize, _: usize) {
    if event == TIMER {
        let frame = unsafe { &mut (*saved(base)).frame };
        frame.pc += 4;
        frame.regs[0] = TIMEOUT;
    }
    scheduler.enqueue(base);
}
