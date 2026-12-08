// Single vCPU, 39-bit VA, 4 KiB translation granule. Kernel mappings are
// identical across processes. Only the six EL0 leaf entries change on switch.
use core::arch::asm;

pub const PAGE: usize = 4096;
pub const USER: usize = 0x4000_8000;
pub const IMAGE_SIZE: usize = 5 * PAGE;
pub const USER_SIZE: usize = IMAGE_SIZE + PAGE;
pub const CATALOG: usize = 0x4020_0000;
pub const RAM_END: usize = 0x4200_0000;

const ROOT: usize = 0x4010_0000;
const DEVICES: usize = ROOT + PAGE;
const RAM: usize = DEVICES + PAGE;
const LOW: usize = RAM + PAGE;
const ACCESS: usize = 1 << 10;
const SHARED: usize = 3 << 8;
const USER_RW: usize = 1 << 6;
const PXN: usize = 1 << 53;
const UXN: usize = 1 << 54;

fn entry(table: usize, index: usize, value: usize) {
    unsafe { (table as *mut usize).add(index).write_volatile(value) }
}

pub fn enable() {
    entry(ROOT, 0, DEVICES | 3);
    entry(ROOT, 1, RAM | 3);
    entry(DEVICES, 128, 0x1000_0000 | ACCESS | 4 | UXN | PXN | 1);
    entry(RAM, 0, LOW | 3);
    for i in 1..((RAM_END - 0x4000_0000) >> 21) {
        entry(RAM, i, (0x4000_0000 + (i << 21)) | ACCESS | SHARED | UXN | PXN | 1);
    }
    for i in (0..8).chain(14..16).chain(256..260) {
        entry(LOW, i, (0x4000_0000 + i * PAGE) | ACCESS | SHARED | UXN | 3);
    }
    unsafe {
        asm!("dsb sy", "msr mair_el1, {mair}", "msr tcr_el1, {tcr}",
             "msr ttbr0_el1, {root}", "isb", "tlbi vmalle1", "dsb sy", "isb",
             "mrs {tmp}, sctlr_el1", "orr {tmp}, {tmp}, #1",
             "msr sctlr_el1, {tmp}", "isb",
             mair = in(reg) 0xffusize, // normal WB at index 0, device nGnRnE at 1
             tcr = in(reg) (25usize | (0b11 << 12) | (1 << 10) | (1 << 8) | (1 << 23) | (2 << 30)),
             root = in(reg) ROOT, tmp = out(reg) _, options(nostack));
    }
}

pub fn activate(base: usize) {
    for i in 0..6 { entry(LOW, 8 + i, 0); }
    unsafe { asm!("dsb ishst", "tlbi vmalle1", "dsb ish", "isb", options(nostack)) }
    for i in 0..6 {
        let stack_xn = if i == 5 { UXN } else { 0 };
        entry(LOW, 8 + i, (base + i * PAGE) | ACCESS | SHARED | USER_RW | PXN | stack_xn | 3);
    }
    // All processes use the same virtual entry address. Discard instructions
    // from the previous image before returning to that address.
    unsafe { asm!("dsb sy", "ic iallu", "dsb sy", "isb", options(nostack)) }
}
