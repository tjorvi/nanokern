// The GICv3 the runner creates through Hypervisor.framework: a distributor,
// one redistributor per vCPU and the system-register CPU interface. The
// virtual timer is a private interrupt; the runner raises level-triggered
// shared interrupts while it holds Linux replies or new host datagrams.
use core::arch::asm;
use core::sync::atomic::{AtomicU32, Ordering};
use super::limits::native::MAX_CPUS;

pub const DISTRIBUTOR: usize = 0x7200_0000;
pub const REDISTRIBUTOR: usize = 0x7400_0000; // First frame; each takes 128 KiB of 32 MiB.
pub const REDIST_STRIDE: usize = 0x2_0000;
pub const IPI_RESCHED: usize = 0; // SGI 0: wake an idle vCPU or trigger reschedule/shootdown.
pub const TIMER: usize = 27; // EL1 virtual timer.
pub const REPLIES: usize = 32; // Linux service replies are waiting.
pub const MESSAGES: usize = 33; // Host datagrams arrived since the last host poll.
pub const CAPACITY: usize = 36; // An updated dispatch limit from the runner.
pub const SPURIOUS: usize = 1023;

// Hypervisor.framework emulates GIC registers from the fault syndrome, which
// describes only plain loads and stores. The compiler may turn a volatile
// access into one that also updates its base register (`str w, [x, #n]!`),
// which the syndrome cannot describe, so the access would reach the runner
// as an unexpected exception. Spell the instructions out.
fn read(address: usize) -> u32 {
    let value: u32;
    unsafe { asm!("ldr {:w}, [{}]", out(reg) value, in(reg) address, options(nostack, readonly, preserves_flags)); }
    value
}
fn write(address: usize, value: u32) {
    unsafe { asm!("str {:w}, [{}]", in(reg) value, in(reg) address, options(nostack, preserves_flags)); }
}
fn write64(address: usize, value: u64) {
    unsafe { asm!("str {}, [{}]", in(reg) value, in(reg) address, options(nostack, preserves_flags)); }
}

pub fn init_distributor(controlled: bool) {
    // Affinity routing with both groups enabled; wait for the write to land.
    write(DISTRIBUTOR, 1 << 4 | 1 << 1 | 1);
    while read(DISTRIBUTOR) & 1 << 31 != 0 {}
    // The runner's lines: group 1, routed to vCPU 0 (affinity 0).
    for id in [REPLIES, MESSAGES, DEVICES, DEVICES + 1, CAPACITY] {
        if id == CAPACITY && !controlled { continue }
        let (word, bit) = (id / 32 * 4, 1 << (id % 32));
        write(DISTRIBUTOR + 0x80 + word, read(DISTRIBUTOR + 0x80 + word) | bit);
        write64(DISTRIBUTOR + 0x6000 + id * 8, 0);
        if id < DEVICES || id == CAPACITY { write(DISTRIBUTOR + 0x100 + word, bit); }
    }
}

// `redist` is this vCPU's redistributor frame as the runner read it from
// Hypervisor.framework, which hands frames out in vCPU creation order rather
// than by affinity. It must lie in the window the shared tables map.
pub fn init_cpu(redist: usize) {
    if redist < REDISTRIBUTOR || redist >= REDISTRIBUTOR + MAX_CPUS * REDIST_STRIDE || redist % REDIST_STRIDE != 0 {
        super::stop_guest(1)
    }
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

// Sends IPI_RESCHED, a Group 1 SGI, to the vCPUs whose bit is set in
// target_mask (Aff0 0..15), once this vCPU gives up the EL1 lock: the
// targets wait in `RING` for ring_doorbell, which the caller runs after the
// unlock. Writing the SGI register traps to the host, about 4.5 µs, and
// doing it under the lock took a fifth of the time the lock was held with
// 8 vCPUs. A target parked in a host WFI wait also needs the runner's
// idle-wake doorbell (0x7000_0034) to re-enter hv_vcpu_run and take the SGI,
// a VM exit that also waits for the unlock.
pub fn send_resched(target_mask: u16) {
    RING[super::smp::cpu_id()].fetch_or(target_mask as u32, Ordering::Relaxed);
}

// Per sending vCPU, the targets still to interrupt.
static RING: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];

// Interrupts the targets of send_resched and rings their doorbell. The SGI
// goes first, so a target woken by the doorbell finds it pending; one that
// takes the lock for another reason before it arrives takes it afterwards,
// and finds nothing to do.
#[inline(always)]
pub fn ring_doorbell() {
    let mask = RING[super::smp::cpu_id()].swap(0, Ordering::Relaxed);
    if mask == 0 { return }
    let val = (IPI_RESCHED << 24) | mask as usize;
    unsafe { asm!("dsb ish", "msr S3_0_C12_C11_5, {}", "isb", in(reg) val, options(nostack)); }
    write(0x7000_0034, mask);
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
