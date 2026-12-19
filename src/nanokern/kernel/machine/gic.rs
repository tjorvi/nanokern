// The GICv3 the runner creates through Hypervisor.framework: a distributor,
// one redistributor per vCPU and the system-register CPU interface. The
// virtual timer is a private interrupt; the runner raises level-triggered
// shared interrupts while it holds Linux replies or new host datagrams.
use core::arch::asm;
use core::ptr::{read_volatile, write_volatile};

pub const DISTRIBUTOR: usize = 0x7200_0000;
pub const REDISTRIBUTOR: usize = 0x7400_0000; // First vCPU's; each takes 128 KiB of 32 MiB.
pub const REDIST_STRIDE: usize = 0x2_0000;
pub const IPI_RESCHED: usize = 0; // SGI 0: wake an idle vCPU or trigger reschedule/shootdown.
pub const TIMER: usize = 27; // EL1 virtual timer.
pub const REPLIES: usize = 32; // Linux service replies are waiting.
pub const MESSAGES: usize = 33; // Host datagrams arrived since the last host poll.
pub const SPURIOUS: usize = 1023;

fn read(address: usize) -> u32 { unsafe { read_volatile(address as *const u32) } }
fn write(address: usize, value: u32) { unsafe { write_volatile(address as *mut u32, value) } }

pub fn init_distributor() {
    // Affinity routing with both groups enabled; wait for the write to land.
    write(DISTRIBUTOR, 1 << 4 | 1 << 1 | 1);
    while read(DISTRIBUTOR) & 1 << 31 != 0 {}
    // The runner's lines: group 1, routed to vCPU 0 (affinity 0).
    for id in [REPLIES, MESSAGES, DEVICES, DEVICES + 1] {
        let (word, bit) = (id / 32 * 4, 1 << (id % 32));
        write(DISTRIBUTOR + 0x80 + word, read(DISTRIBUTOR + 0x80 + word) | bit);
        unsafe { write_volatile((DISTRIBUTOR + 0x6000 + id * 8) as *mut u64, 0); }
        if id < DEVICES { write(DISTRIBUTOR + 0x100 + word, bit); }
    }
}

pub fn init_cpu(cpu: usize) {
    let redist = REDISTRIBUTOR + cpu * REDIST_STRIDE;
    // Wake this vCPU's redistributor, then enable SGI 0 and the virtual timer in group 1.
    write(redist + 0x14, read(redist + 0x14) & !2);
    while read(redist + 0x14) & 4 != 0 {}
    let private = redist + 0x1_0000;
    let mask = (1 << TIMER) | (1 << IPI_RESCHED);
    write(private + 0x80, mask);
    write(private + 0x100, mask);
    // CPU interface: system registers, every priority, group 1 on.
    unsafe {
        asm!("msr S3_0_C12_C12_5, {sre}", "isb",
             "msr S3_0_C4_C6_0, {pmr}",
             "msr S3_0_C12_C12_7, {on}", "isb",
             sre = in(reg) 7usize, pmr = in(reg) 0xffusize, on = in(reg) 1usize, options(nostack));
    }
}

// Send a Group 1 SGI to the vCPUs whose bit is set in target_mask (Aff0 0..15).
// Also pokes the runner's idle-wake doorbell (0x7000_0034) so any target vCPU
// parked in a host WFI wait re-enters hv_vcpu_run immediately to take the SGI.
pub fn send_sgi(id: usize, target_mask: u16) {
    if target_mask == 0 { return }
    let val = ((id & 0xf) << 24) | (target_mask as usize);
    unsafe {
        asm!("dsb ishst", "msr S3_0_C12_C11_5, {}", "isb", in(reg) val, options(nostack));
        write_volatile(0x7000_0034 as *mut u32, target_mask as u32);
    }
}

// The highest-priority pending interrupt, now active, or SPURIOUS.
pub fn acknowledge() -> usize {
    let id: usize;
    unsafe { asm!("mrs {}, S3_0_C12_C12_0", out(reg) id, options(nostack)); }
    id & 0xff_ffff
}

pub fn complete(id: usize) {
    unsafe { asm!("msr S3_0_C12_C12_1, {}", in(reg) id, options(nostack)); }
}

pub const DEVICES: usize = 34; // The first device slot's; the second's follows.

pub fn device_enabled(index: usize, enabled: bool) {
    let id = DEVICES + index;
    let offset = if enabled { 0x100 } else { 0x180 };
    write(DISTRIBUTOR + offset + id / 32 * 4, 1 << (id % 32));
    if !enabled {
        while read(DISTRIBUTOR) & 1 << 31 != 0 {}
    }
}
