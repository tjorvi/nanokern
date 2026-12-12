// One runner-provided device slot. The catalog grants a native driver
// exclusive access to a register page, shared DMA memory and an IRQ.
use super::*;

pub const GRANT: usize = 1 << 8; // catalog kind bit
pub const BASE: usize = 0x3000_0000;
pub const WINDOW: usize = BASE + 10 * PAGE;
pub const END: usize = WINDOW + 8 * PAGE;

impl Scheduler {
    pub fn wait_device(&mut self, frame: &mut Frame) {
        let base = self.current;
        if self.device_owner != base {
            frame.regs[0] = LAUNCH_ERROR;
            return;
        }
        frame.regs[0] = 0;
        unsafe { (*process(base)).frame = *frame; }
        self.wait_for(base, waits::events::DEVICE, 0, |s, b, _, _| s.enqueue(b));
        // A level asserted before registration is still visible on unmask.
        // The driver acknowledges its device before the next wait.
        gic::device_enabled(true);
        self.resume_next(frame);
    }

    pub fn device_interrupt(&mut self) {
        gic::device_enabled(false);
        if self.device_owner != 0 {
            self.notify(self.device_owner, waits::events::DEVICE);
        }
    }
}
