// A target limits dispatch. The advertised topology, FP ownership,
// shootdowns and interrupt routing still use all configured CPUs.
// The runner signals CPU 0 for changes and reads demand without an IRQ.
use super::*;

use core::sync::atomic::Ordering;

// CPU masks share their width with the SGI target list and the host ABI.
const _: () = assert!(limits::native::MAX_CPUS <= u16::BITS as usize);

fn mask(n: usize) -> u16 { ((1u32 << n) - 1) as u16 }

pub struct Capacity {
    pub width: usize,
    pub allowed: u16,
    request: u32,
    reported: u64, // Zero when booted without an external controller.
}

impl Capacity {
    // Keep the scheduler in zero-filled BSS. CPU 0 fills in the topology
    // before creating the first thread or releasing the other CPUs.
    pub const INITIAL: Self = Self { width: 0, allowed: 0, request: 0, reported: 0 };

    pub fn init(&mut self, controlled: bool) {
        self.width = smp::num_cpus();
        self.allowed = mask(self.width);
        if controlled { self.reported = u64::MAX; } // Force an initial sample.
    }

    #[inline(always)]
    pub fn admitted(&self) -> bool { smp::cpu_id() < self.width }
}

impl Scheduler {
    // Called from CPU 0 under the service lock. One register read
    // consumes the latest generation and lowers the interrupt line.
    pub fn change_capacity(&mut self) {
        let request: u32;
        unsafe { asm!("ldr {v:w}, [{p}]", v = out(reg) request, p = in(reg) CAPACITY_CONTROL, options(nostack)); }
        let width = (request & 255) as usize;
        if width == 0 || width > smp::num_cpus() { return }
        let old = self.capacity.width;
        self.capacity.width = width;
        self.capacity.allowed = mask(width);
        // Tag zero is a restore from the runner, with no waiting sender.
        self.capacity.request = if request >> 8 == 0 { 0 } else { request };
        // Stop new assignments before emptying these queues. A local rotation
        // may be in progress, so the owner must be visited even under EL1.
        for id in width..old {
            smp::visit(id, |cpu| {
                while let Some(base) = cpu.busy.pop() {
                    unsafe { (*process(base)).lane = 0; }
                    self.woken.push(base);
                    self.depth[id] -= 1; // already counted in ready
                }
                cpu.check = true;
            });
        }
        if self.timer_cpu >= width { self.timer_cpu = 0; }
        if width < old {
            // Interrupt even an unopposed user thread with no timer armed.
            // CPUs waiting in WFI have already given up their work.
            let leaving = mask(old) & !self.capacity.allowed;
            gic::send_resched(leaving & !(self.idle_cpus | self.waking_cpus));
            self.kick_retained();
        }
        self.capacity_ack();
    }

    // An unopposed survivor might have stopped its timer before a peer
    // published more work. Wake it even if no idle CPU remains available.
    fn kick_retained(&self) {
        if self.idle() { return }
        let busy = self.capacity.allowed & !(self.idle_cpus | self.waking_cpus | (1 << smp::cpu_id()));
        if busy != 0 { gic::send_resched(busy); }
    }

    // The running thread can only be detached by its own vCPU, while
    // holding the service lock. resume_next saves FP and clears the lane
    // before unlocking. Short synchronous services finish their handoff.
    pub fn withdraw(&mut self, frame: &mut Frame) {
        let cur = self.current();
        if self.borrows_turn(cur) { return }
        if cur != 0 {
            unsafe { (*saved(cur)).frame = *frame; }
            self.woken.push(cur);
            self.ready += 1;
        }
        self.resume_next(frame);
    }

    pub fn parked(&mut self) {
        // This CPU may have supplied the last runnable thread after the
        // other workers processed their original reschedule interrupt.
        if !self.idle() {
            let _ = self.wake_for_ready();
            self.kick_retained();
        }
        self.capacity_ack();
    }

    // One aligned word in guest RAM, written under the scheduler lock.
    // Changes in ownership within a local queue leave both counts intact.
    // The host can read this without interrupting a busy or sleeping guest.
    #[inline]
    pub fn publish_capacity(&mut self) {
        if self.capacity.reported == 0 { return }
        let busy = mask(smp::num_cpus()) & !(self.idle_cpus | self.waking_cpus);
        let sample = (self.capacity.width as u64) << 32
            | (self.ready.min(u16::MAX as usize) as u64) << 16 | busy as u64;
        if sample != self.capacity.reported {
            unsafe { __capacity.store(sample, Ordering::Release); }
            self.capacity.reported = sample;
        }
    }

    // Reply only after no excluded CPU can resume its previous work.
    // The upper words describe actual owners and queued work at this
    // instant. Growth permits dispatch immediately, even in a quiet VM.
    fn capacity_ack(&mut self) {
        let request = self.capacity.request;
        if request == 0 { return }
        let outside = mask(smp::num_cpus()) & !self.capacity.allowed;
        if outside & !(self.idle_cpus | self.waking_cpus) != 0 { return }
        let mut owners = 0u16;
        for id in 0..smp::num_cpus() {
            if smp::visit(id, |cpu| cpu.current != 0) { owners |= 1 << id; }
        }
        assert_eq!(owners & outside, 0);
        self.publish_capacity();
        self.capacity.request = 0;
        let value = request as u64 | ((owners as u64) << 32)
            | ((self.ready.min(u16::MAX as usize) as u64) << 48);
        unsafe { asm!("str {v}, [{p}]", v = in(reg) value, p = in(reg) CAPACITY_CONTROL, options(nostack)); }
    }
}
