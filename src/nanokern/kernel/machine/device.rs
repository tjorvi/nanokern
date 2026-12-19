// Two runner-provided device slots. The catalog grants a native driver
// exclusive access to a register page, shared memory and an IRQ. The first
// is the block device's. The second is a host service's: the catalog also
// says how much memory it shares (runner/Service.swift).
use super::*;

pub const COUNT: usize = 2;
pub const GRANTS: usize = 3 << 8; // catalog kind bits, the first slot's lowest
pub const BASE: usize = 0x3000_0000;
pub const WINDOW: usize = BASE + 258 * PAGE;
pub const END: usize = WINDOW + 8 * PAGE;
pub const SERVICE: usize = 0x6000_0000;
pub const SERVICE_END: usize = SERVICE + (1 << 25);

// Device memory has no kernel alias.
pub fn contains(page: usize) -> bool {
    (BASE..END).contains(&page) || (SERVICE..SERVICE_END).contains(&page)
}

impl Scheduler {
    // Whether a process may take these slots, a bit each.
    pub fn devices_free(&self, devices: usize) -> bool {
        (0..COUNT).all(|i| devices >> i & 1 == 0 || self.device_owners[i] == 0)
    }

    pub fn own_devices(&mut self, base: usize, devices: usize) {
        for i in 0..COUNT { if devices >> i & 1 != 0 { self.device_owners[i] = base; } }
    }

    pub fn release_devices(&mut self, base: usize) {
        for owner in &mut self.device_owners { if *owner == base { *owner = 0; } }
    }

    // Waits for any of the devices the caller's process owns. A supervised
    // thread also returns when its supervisor wants to see it.
    pub fn wait_device(&mut self, frame: &mut Frame) {
        let base = self.current();
        let Some(owner) = self.device_owners.into_iter().find(|&owner| owner != 0 && self.same_group(owner, base)) else {
            frame.regs[0] = LAUNCH_ERROR;
            return;
        };
        frame.regs[0] = 0;
        unsafe { (*process(base)).frame = *frame; }
        self.wait_for(base, waits::events::DEVICE | waits::events::CHECK, 0, |s, b, _, _| s.enqueue(b));
        // A level asserted before registration is still visible on unmask.
        // The driver acknowledges its device before the next wait.
        for i in 0..COUNT { if self.device_owners[i] == owner { gic::device_enabled(i, true); } }
        self.resume_next(frame);
    }

    pub fn device_interrupt(&mut self, index: usize) {
        gic::device_enabled(index, false);
        let owner = self.device_owners[index];
        if owner == 0 { return }
        if self.device_notice(owner, index) { return }
        // A server's or a native driver's only thread, without a search.
        let p = unsafe { &*process(owner) };
        if calls::lifecycle(p).is_none() { return self.notify(owner, waits::events::DEVICE) }
        for member in self.members(p.group) { self.notify(member, waits::events::DEVICE); }
    }

    fn same_group(&self, a: usize, b: usize) -> bool { unsafe { (*process(a)).group == (*process(b)).group } }
}
