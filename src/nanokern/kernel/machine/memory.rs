// Single vCPU, 47-bit VA, 16 KiB translation granule (three levels: L1
// resolves VA[46:36], L2 VA[35:25], L3 VA[24:14]). Every process has its
// own root table. Kernel mappings come from the shared tables below, which a
// process copies only where it needs a private table to map its own pages.
use core::arch::asm;
use super::frames;

pub const PAGE: usize = 16 * 1024;
pub const CATALOG: usize = 0x4020_0000;
pub const RAM_BASE: usize = 0x4000_0000;
pub const RAM_END: usize = 0x5000_0000;
// Native apps live in an unmapped hole below RAM, so the kernel image can
// grow without reaching user addresses.
pub const NATIVE_ENTRY: usize = 0x2000_0000;
pub const NATIVE_STACK_TOP: usize = 0x2000_c000;
// Supervised processes' memory the runner maps into the guest physical address
// space. The kernel identity maps it for EL1 copies; EL0 sees it only
// through pages the runner asks the kernel to install.
pub const HOST_MEMORY: usize = 0x1_0000_0000;
pub const HOST_MEMORY_END: usize = 0x3_0000_0000;
// Page permissions use the ELF PF_X, PF_W, and PF_R bits. No bits means
// the page stays mapped but EL0 cannot touch it (PROT_NONE).
pub const EXECUTE: u32 = 1;
pub const WRITE: u32 = 2;
pub const READ: u32 = 4;

// Shared kernel tables: the root, the L2 table for VA 0–64 GiB (which holds
// the MMIO block), and the L3 table for RAM.
const ROOT: usize = 0x4010_0000;
const LOW: usize = ROOT + PAGE;
const RAM: usize = LOW + PAGE;
const SHARED_TABLES: core::ops::Range<usize> = ROOT..RAM + PAGE;
const VALID: usize = 1;
const TABLE: usize = 3;
const ACCESS: usize = 1 << 10;
const SHARED: usize = 3 << 8;
const USER: usize = 1 << 6;
const NG: usize = 1 << 11;
const READ_ONLY: usize = 1 << 7;
const PXN: usize = 1 << 53;
// Software-defined descriptor bit marking pages that belong to the process.
const OWNED: usize = 1 << 55;
// A private page inherited across fork, even if currently PROT_NONE.
// COW_WRITE records logical writability while the hardware sees read-only.
const COW: usize = 1 << 56;
const COW_WRITE: usize = 1 << 57;
// Pages from here up belong to the supervisor, for memory processes share;
// the private part below is EL1's (frames.rs).
pub const SHARED_MEMORY: usize = 0x2_8000_0000; // sharedMemoryBase in HostMemory.swift
pub const NANOFS_BASE: usize = 0x4_0000_0000;   // NanoFsImage.base in NanoFs.swift
pub const NANOFS_END: usize = 0xc_0000_0000;    // Packed image grants up to PROGRAMS
// The same image again, which stage 2 lets nobody write. Programs map its
// pages from here, and EL1 reads them here on their behalf.
pub const PROGRAMS: usize = 0xc_0000_0000;      // NanoFsImage.programs in NanoFs.swift
pub const PROGRAMS_END: usize = 0x10_0000_0000;
const UXN: usize = 1 << 54;
// An invalid descriptor that stands for memory reserved and not yet touched:
// a page in an L3 table, or all 32 MiB of an entry in an L2 table. Its page
// permissions are in bits 2-4. The first access swaps in a zeroed page.
const RESERVED: usize = 1 << 58;
const BLOCK: usize = 1 << 25;
fn reserved(flags: u32) -> usize { RESERVED | (flags as usize & 7) << 2 }
const ADDRESS: usize = 0x0000_ffff_ffff_c000;
const ENTRIES: usize = PAGE / 8;

// One bit per RAM page. Pages below FLOOR hold the kernel and catalog.
const PAGES: usize = (RAM_END - RAM_BASE) / PAGE;
static mut USED: [u64; PAGES / 64] = [0; PAGES / 64];
static mut FLOOR: usize = PAGES;
// The runner supplies zero-filled RAM beyond the catalog. Track the end of
// the ever-allocated range under the same kernel lock as USED. Never rewind
// it on free, even when the last page in the range is returned.
static mut FIRST_UNUSED: usize = 0;

unsafe extern "C" { static __image_end: u8; }

fn table(address: usize) -> *mut usize { address as *mut usize }

fn entry(table: usize, index: usize, value: usize) {
    unsafe { (table as *mut usize).add(index).write_volatile(value) }
}

pub fn enable(first_free: usize) {
    unsafe { FLOOR = (first_free - RAM_BASE) / PAGE; }
    unsafe {
        let mmfr0: usize;
        asm!("mrs {}, id_aa64mmfr0_el1", out(reg) mmfr0, options(nostack));
        if (mmfr0 >> 20) & 15 == 0 { super::stop_guest(1) } // No 16 KiB granule.
    }
    entry(ROOT, 0, LOW | TABLE);
    // 32 MiB device blocks cover the MMIO registers and the GIC.
    for block in [0x7000_0000, super::gic::DISTRIBUTOR, super::gic::REDISTRIBUTOR] {
        entry(LOW, block >> 25, block | ACCESS | 4 | UXN | PXN | VALID);
    }
    entry(LOW, RAM_BASE >> 25, RAM | TABLE);
    for block in (HOST_MEMORY..HOST_MEMORY_END).step_by(1 << 25) {
        entry(LOW, block >> 25, block | ACCESS | SHARED | UXN | PXN | VALID);
    }
    // Not global: the VFS maps the same addresses for itself (share_image). A
    // global translation left by another address space would match as well,
    // and two matches are a TLB conflict abort, which ends the VM.
    for block in (PROGRAMS..PROGRAMS_END).step_by(1 << 25) {
        entry(LOW, block >> 25, block | ACCESS | SHARED | READ_ONLY | NG | UXN | PXN | VALID);
    }
    // The first 32 MiB hold the image, whose pages alone EL1 may execute.
    for block in (RAM_BASE..RAM_END).step_by(1 << 25).skip(1) {
        entry(LOW, block >> 25, block | ACCESS | SHARED | UXN | PXN | VALID);
    }
    for page in (RAM_BASE..RAM_BASE + (1 << 25)).step_by(PAGE) {
        let image_end = (&raw const __image_end) as usize;
        let execute_never = if page < image_end { 0 } else { PXN };
        entry(RAM, (page - RAM_BASE) / PAGE, page | ACCESS | SHARED | UXN | execute_never | TABLE);
    }
    enable_mmu();
}

pub fn enable_secondary() {
    enable_mmu();
}

fn enable_mmu() {
    unsafe {
        asm!("dsb sy", "msr mair_el1, {mair}", "msr tcr_el1, {tcr}",
             "msr ttbr0_el1, {root}", "isb", "tlbi vmalle1", "dsb sy", "isb",
             "mrs {tmp}, sctlr_el1", "orr {tmp}, {tmp}, {sctlr}",
             "msr sctlr_el1, {tmp}", "isb",
             // Enable the MMU and data cache (M and C). With C clear even
             // write-back RAM can be treated as non-cacheable, so exclusive
             // accesses such as the scheduler lock can fault on some CPUs.
             // As on Linux, EL0 may run cache maintenance
             // (UCI), read CTR_EL0 (UCT), and zero with DC ZVA (DZE).
             // SPAN (bit 23) lets EL1 transfer() copy directly through
             // 1:1 user-mapped regions like NANOFS_BASE.
             sctlr = in(reg) (1usize | (1 << 2) | (1 << 26) | (1 << 23) | (1 << 15) | (1 << 14)),
             mair = in(reg) 0xffusize, // normal WB at index 0, device nGnRnE at 1
             // T0SZ=17 (47-bit VA), TG0=16 KiB, inner shareable write-back walks,
             // no TTBR1 walks, 40-bit PA (IPS=2), and 8-bit ASIDs (AS=0).
             tcr = in(reg) (17usize | (0b10 << 14) | (0b11 << 12) | (1 << 10) | (1 << 8) | (1 << 23) | (2 << 30) | (1 << 32)),
             root = in(reg) ROOT, tmp = out(reg) _, options(nostack));
    }
}

pub fn alloc_page() -> Option<usize> {
    unsafe {
        let used = &mut *(&raw mut USED);
        let mut index = FLOOR;
        while index < PAGES {
            let word = &mut used[index / 64];
            if *word == u64::MAX {
                index = (index / 64 + 1) * 64;
                continue;
            }
            if *word & (1 << (index % 64)) == 0 {
                *word |= 1 << (index % 64);
                let page = RAM_BASE + index * PAGE;
                if index < FIRST_UNUSED {
                    (page as *mut u8).write_bytes(0, PAGE);
                } else {
                    // Leave untouched BSS pages uncommitted on the host.
                    FIRST_UNUSED = index + 1;
                }
                return Some(page);
            }
            index += 1;
        }
    }
    None
}

pub fn free_page(page: usize) {
    let index = (page - RAM_BASE) / PAGE;
    unsafe { (*(&raw mut USED))[index / 64] &= !(1 << (index % 64)); }
}

// The address space whose tables lost or changed an entry some CPU may still
// hold a translation of, or 0. Operations leave it to settle, so that a
// completion of many costs one invalidation rather than one each.
static mut STALE: usize = 0;

fn stale(root: usize) {
    unsafe {
        if STALE != root { settle_stale(); }
        STALE = root;
    }
}

// Before an entry becomes valid: what was in its place may be cached, and
// two translations of one address are a conflict abort.
fn settle_stale() {
    unsafe { if STALE != 0 { flush_asid(STALE); } }
}

// Ends a run of operations: their edits are visible to every CPU, and the
// pages they released are free. Before anything else can depend on either.
pub fn settle() {
    settle_stale();
    // No translation of an invalid entry is cached, so new ones need no more.
    unsafe { asm!("dsb ishst", "isb", options(nostack)) }
    frames::unmapped();
}

// A frame, from those this completion released if there are no others.
fn frame() -> Option<usize> {
    frames::alloc().or_else(|| { settle(); frames::alloc() })
}

fn private(descriptor: usize) -> bool {
    descriptor & 3 == TABLE && !SHARED_TABLES.contains(&(descriptor & ADDRESS))
}

// Returns the next-level table for index, copying a shared kernel table
// or allocating an empty one. None if a kernel block already covers it.
fn descend(root: usize, parent: usize, index: usize) -> Option<usize> {
    let descriptor = unsafe { table(parent).add(index).read() };
    if private(descriptor) { return Some(descriptor & ADDRESS) }
    if descriptor & 3 == VALID { return None }
    let child = alloc_page()?;
    if descriptor & 3 == TABLE {
        stale(root);
        unsafe { table(child).copy_from_nonoverlapping(table(descriptor & ADDRESS), ENTRIES); }
    }
    if descriptor & RESERVED != 0 { (0..ENTRIES).for_each(|i| entry(child, i, descriptor)); }
    entry(parent, index, child | TABLE);
    Some(child)
}

// Calls f with the index and value of each entry that is not zero. Most of a
// table is zero, so eight at a time are passed over.
#[inline(always)]
fn each_entry(address: usize, mut f: impl FnMut(usize, usize)) {
    for start in (0..ENTRIES).step_by(8) {
        let run = unsafe { table(address).add(start).cast::<[usize; 8]>().read() };
        // Spelled out: built for size, a loop here made forks 8% slower.
        let [a, b, c, d, e, f0, g, h] = run;
        if a | b | c | d | e | f0 | g | h == 0 { continue }
        for (i, &descriptor) in run.iter().enumerate() {
            if descriptor != 0 { f(start + i, descriptor) }
        }
    }
}

pub fn new_space() -> Option<usize> {
    let _in = super::accounts::enter(super::accounts::IN_MEMORY);
    let root = alloc_page()?;
    unsafe { table(root).copy_from_nonoverlapping(table(ROOT), ENTRIES); }
    Some(root)
}

fn program(page: usize) -> bool { (PROGRAMS..PROGRAMS_END).contains(&page) }

fn leaf(page: usize, flags: u32) -> usize {
    let mut descriptor = page | ACCESS | SHARED | OWNED | NG | PXN | TABLE;
    if flags & (READ | WRITE | EXECUTE) == 0 { return descriptor | UXN }
    descriptor |= USER;
    if flags & WRITE == 0 || program(page) { descriptor |= READ_ONLY }
    if flags & EXECUTE == 0 { descriptor |= UXN }
    descriptor
}

// Returns a pool page or a private window page. The supervisor's shared
// pages are its own to count.
fn release_leaf(descriptor: usize) {
    if descriptor & OWNED == 0 { return }
    let page = descriptor & ADDRESS;
    if (RAM_BASE..RAM_END).contains(&page) { free_page(page) } else { frames::release(page) }
}

// The L3 table and index for va, creating private tables when asked.
fn slot(root: usize, va: usize, create: bool) -> Option<(usize, usize)> {
    if va >> 47 != 0 { return None }
    let lookup = |parent: usize, index: usize| -> Option<usize> {
        let descriptor = unsafe { table(parent).add(index).read() };
        if private(descriptor) { Some(descriptor & ADDRESS) }
        else if create || descriptor & RESERVED != 0 { descend(root, parent, index) }
        else { None }
    };
    let l2 = lookup(root, (va >> 36) & 2047)?;
    let l3 = lookup(l2, (va >> 25) & 2047)?;
    Some((l3, (va >> 14) & 2047))
}

// Maps a fresh zeroed pool page at va and returns its physical address.
// Fails when the page is already mapped, collides with the kernel, or RAM is full.
pub fn map(root: usize, va: usize, flags: u32) -> Option<usize> {
    let _in = super::accounts::enter(super::accounts::IN_MEMORY);
    if va % PAGE != 0 { return None }
    let (l3, index) = slot(root, va, true)?;
    if unsafe { table(l3).add(index).read() } != 0 { return None }
    let page = alloc_page()?;
    entry(l3, index, leaf(page, flags));
    Some(page)
}

// The first page is device-nGnRnE. The other pages are normal shared
// memory. Neither is part of the EL1 page pool.
pub fn map_device(root: usize, private: bool) -> Option<()> {
    let _in = super::accounts::enter(super::accounts::IN_MEMORY);
    use super::device::{BASE, END};
    let end = if private { END } else { super::device::WINDOW };
    for va in (BASE..end).step_by(PAGE) {
        let (l3, i) = slot(root, va, true)?;
        if unsafe { table(l3).add(i).read() } != 0 { return None }
        let attr = if va == BASE { 4 } else { SHARED };
        entry(l3, i, va | ACCESS | USER | NG | PXN | UXN | TABLE | attr);
    }
    Some(())
}

// The second device slot: its registers, then memory shared with a host
// service from the page after them. Mapped where it is physically.
pub fn map_service(root: usize, va: usize, pages: usize) -> Option<()> {
    let _in = super::accounts::enter(super::accounts::IN_MEMORY);
    use super::device::{SERVICE, SERVICE_END};
    if va != SERVICE + PAGE || pages > (SERVICE_END - va) / PAGE { return None }
    for i in 0..=pages {
        let at = SERVICE + i * PAGE;
        let (l3, index) = slot(root, at, true)?;
        if unsafe { table(l3).add(index).read() } != 0 { return None }
        let attr = if i == 0 { 4 } else { SHARED };
        entry(l3, index, at | ACCESS | USER | NG | PXN | UXN | TABLE | attr);
    }
    Some(())
}

// Gives a launched app's first address space what its catalog record granted.
// The slot fills one L3 table.
pub fn pass_service(from: usize, to: usize) -> Option<()> {
    let _in = super::accounts::enter(super::accounts::IN_MEMORY);
    use super::device::{SERVICE, SERVICE_END};
    for va in (SERVICE..SERVICE_END).step_by(PAGE) {
        let Some((l3, index)) = slot(from, va, false) else { return Some(()) };
        let leaf = unsafe { table(l3).add(index).read() };
        if leaf == 0 { return Some(()) }
        let (l3, index) = slot(to, va, true)?;
        entry(l3, index, leaf);
    }
    Some(())
}

// Gives a server the NanoFS image in 32 MiB blocks: writable where the VFS
// works on it, read-only where programs map it.
pub fn share_image(root: usize, va: usize, pages: usize, physical: usize) -> Option<()> {
    let _in = super::accounts::enter(super::accounts::IN_MEMORY);
    let len = pages.checked_mul(PAGE)?;
    let end = physical.checked_add(len)?;
    let read_only = physical >= PROGRAMS;
    let inside = if read_only { end <= PROGRAMS_END } else { physical >= NANOFS_BASE && end <= NANOFS_END };
    if !inside || va % BLOCK != 0 || physical % BLOCK != 0 || len % BLOCK != 0 { return None }
    let access = if read_only { READ_ONLY } else { 0 };
    for off in (0..len).step_by(BLOCK) {
        let v = va.checked_add(off)?;
        let l1 = (v >> 36) & 2047;
        let desc = unsafe { table(root).add(l1).read() };
        let l2 = if private(desc) { desc & ADDRESS } else { descend(root, root, l1)? };
        entry(l2, (v >> 25) & 2047, (physical + off) | ACCESS | SHARED | USER | NG | PXN | UXN | VALID | access);
    }
    Some(())
}

// Points pages at consecutive pages of the supervisor's part of the host
// window or of the image programs map, replacing any owned page.
pub fn share(root: usize, va: usize, pages: usize, flags: u32, physical: usize) -> Option<()> {
    let _in = super::accounts::enter(super::accounts::IN_MEMORY);
    let end = pages.checked_mul(PAGE).and_then(|n| n.checked_add(physical))?;
    let shared = physical >= SHARED_MEMORY && end <= HOST_MEMORY_END;
    if !shared && !(physical >= PROGRAMS && end <= PROGRAMS_END) { return None }
    unmap(root, va, pages); // All at once, for one invalidation.
    if flags & EXECUTE != 0 {
        let mut cleaned = false;
        for page in (physical..end).step_by(PAGE) { cleaned |= clean_code(page); }
        if cleaned { invalidate_icache(); }
    }
    for i in 0..pages { replace(root, va.checked_add(i * PAGE)?, leaf(physical + i * PAGE, flags))?; }
    Some(())
}

// The runner's memory for native programs' metrics (guest/metrics.rs), outside
// RAM. Each program gets its own pages at METRICS_VA, read and write.
pub const METRICS: usize = 0x5000_0000;
pub const METRICS_END: usize = METRICS + crate::limits::metrics::REGIONS * crate::limits::metrics::PAGES * PAGE;
pub const METRICS_VA: usize = 0x3800_0000;

pub fn share_metrics(root: usize, va: usize, pages: usize, physical: usize) -> Option<()> {
    let _in = super::accounts::enter(super::accounts::IN_MEMORY);
    if va != METRICS_VA || pages != crate::limits::metrics::PAGES || physical % PAGE != 0
        || !(METRICS..METRICS_END).contains(&physical) || physical + pages * PAGE > METRICS_END { return None }
    // Not the process's own pages: nothing frees them.
    for i in 0..pages {
        let (l3, index) = slot(root, va + i * PAGE, true)?;
        if unsafe { table(l3).add(index).read() } != 0 { return None }
        entry(l3, index, (physical + i * PAGE) | ACCESS | SHARED | USER | NG | PXN | UXN | TABLE);
    }
    Some(())
}

// Backs pages with fresh zeroed private window pages, replacing any owned page.
pub fn map_window(root: usize, va: usize, pages: usize, flags: u32) -> Option<()> {
    let _in = super::accounts::enter(super::accounts::IN_MEMORY);
    unmap(root, va, pages); // All at once, for one invalidation.
    for i in 0..pages {
        let at = va.checked_add(i * PAGE)?;
        slot(root, at, true)?;
        let page = frame()?;
        if replace(root, at, leaf(page, flags)).is_none() {
            frames::release(page);
            return None
        }
    }
    Some(())
}

// Reserves pages that get their memory when first touched, replacing any
// owned page.
pub fn reserve(root: usize, va: usize, pages: usize, flags: u32) -> Option<()> {
    let _in = super::accounts::enter(super::accounts::IN_MEMORY);
    let end = pages.checked_mul(PAGE).and_then(|n| n.checked_add(va)).filter(|&end| end <= 1 << 47)?;
    unmap(root, va, pages);
    let mut at = va;
    while at < end {
        if at % BLOCK == 0 && end - at >= BLOCK {
            let l2 = descend(root, root, at >> 36)?;
            let index = (at >> 25) & 2047;
            if unsafe { table(l2).add(index).read() } == 0 {
                entry(l2, index, reserved(flags));
                at += BLOCK;
                continue;
            }
        }
        replace(root, at, reserved(flags))?;
        at += PAGE;
    }
    Some(())
}

// Gives the reserved page at va its memory. None if none is left.
fn back(l3: usize, index: usize, descriptor: usize) -> Option<usize> {
    let new = leaf(frames::alloc()?, (descriptor >> 2) as u32 & 7);
    if new & UXN == 0 { clean_for_execution(new & ADDRESS); }
    entry(l3, index, new);
    // No translation of an invalid entry is cached, so none needs dropping.
    unsafe { asm!("dsb ishst", "isb", options(nostack)) }
    Some(new)
}

#[derive(PartialEq)]
pub enum Touch { Present, Backed, Full }

// Backs the page at va if it is reserved and EL0 may use it.
pub fn touch(root: usize, va: usize) -> Touch {
    let _in = super::accounts::enter(super::accounts::IN_MEMORY);
    let Some((l3, index)) = slot(root, va, false) else { return Touch::Present };
    let descriptor = unsafe { table(l3).add(index).read() };
    if descriptor & RESERVED == 0 || descriptor & 7 << 2 == 0 { return Touch::Present }
    if back(l3, index, descriptor).is_some() { Touch::Backed } else { Touch::Full }
}

// How many of the pages have memory.
pub fn resident(root: usize, va: usize, pages: usize) -> usize {
    let _in = super::accounts::enter(super::accounts::IN_MEMORY);
    let mut count = 0;
    each_owned(root, va, pages, |_, _, descriptor| count += (descriptor & OWNED != 0) as usize);
    count
}

fn replace(root: usize, va: usize, new: usize) -> Option<()> {
    let (l3, index) = slot(root, va, true)?;
    let old = unsafe { table(l3).add(index).read() };
    if old != 0 && old & (OWNED | RESERVED) == 0 { return None } // A kernel mapping.
    if old & VALID != 0 {
        entry(l3, index, 0);
        stale(root);
    }
    release_leaf(old);
    if new & VALID != 0 { settle_stale(); }
    entry(l3, index, new);
    Some(())
}

// Gives the leaf at va a page of its own, copying a page that fork left
// shared. Permissions and copy-on-write bits stay. None for a VA without
// one of the process's pages.
fn private_page(root: usize, va: usize) -> Option<(usize, usize, usize)> {
    settle_stale();
    let (l3, index) = slot(root, va, false)?;
    let mut old = unsafe { table(l3).add(index).read() };
    if old & RESERVED != 0 { old = back(l3, index, old)?; }
    if old & OWNED == 0 { return None }
    let page = old & ADDRESS;
    if !frames::shared(page) && !program(page) { return Some((l3, index, old)) }
    let copy = frame()?;
    unsafe { (copy as *mut u8).copy_from_nonoverlapping(page as *const u8, PAGE); }
    if old & UXN == 0 { clean_for_execution(copy); }
    frames::release(page);
    let new = (old & !ADDRESS) | copy;
    // Break before make. Keep the software bits so a concurrent
    // service walk can distinguish this interval from an unmapped VA.
    entry(l3, index, old & !VALID);
    flush();
    entry(l3, index, new);
    Some((l3, index, new))
}

// Copies length bytes into the process's own pages from va, whatever their
// permissions, as a loader does. source fills each piece, given its offset.
pub fn write_pages(root: usize, va: usize, length: usize, mut source: impl FnMut(&mut [u8], usize) -> Option<()>) -> Option<()> {
    let _in = super::accounts::enter(super::accounts::IN_COPY);
    let end = va.checked_add(length)?;
    let mut at = va;
    let mut cleaned = false;
    while at < end {
        let n = (end - at).min(PAGE - at % PAGE);
        let (_, _, descriptor) = private_page(root, at & !(PAGE - 1))?;
        let page = descriptor & ADDRESS;
        let piece = unsafe { core::slice::from_raw_parts_mut((page + at % PAGE) as *mut u8, n) };
        source(piece, at - va)?;
        if descriptor & UXN == 0 { clean_dcache(page); cleaned = true; }
        at += n;
    }
    if cleaned { invalidate_icache(); }
    Some(())
}

// The kernel alias of length bytes at va that EL0 may read in the given
// address space, one page at a time.
pub fn read_user(root: usize, va: usize, length: usize, mut sink: impl FnMut(&[u8], usize) -> Option<()>) -> Option<()> {
    let _in = super::accounts::enter(super::accounts::IN_COPY);
    let end = va.checked_add(length)?;
    let mut at = va;
    while at < end {
        let n = (end - at).min(PAGE - at % PAGE);
        let page = walk_user(root, at & !(PAGE - 1), false)?;
        sink(unsafe { core::slice::from_raw_parts((page + at % PAGE) as *const u8, n) }, at - va)?;
        at += n;
    }
    Some(())
}

// Applies f to the entry of each owned or reserved page in [va, va + pages),
// skipping absent tables. A wholly reserved block is one entry.
fn each_owned(root: usize, va: usize, pages: usize, mut f: impl FnMut(usize, usize, usize)) {
    let Some(end) = pages.checked_mul(PAGE).and_then(|n| n.checked_add(va)) else { return };
    let mut address = va;
    while address < end && address >> 47 == 0 {
        if address % BLOCK == 0 && end - address >= BLOCK {
            let l1 = unsafe { table(root).add(address >> 36).read() };
            let (l2, index) = (l1 & ADDRESS, (address >> 25) & 2047);
            let descriptor = if private(l1) { unsafe { table(l2).add(index).read() } } else { 0 };
            if descriptor & RESERVED != 0 {
                f(l2, index, descriptor);
                address += BLOCK;
                continue;
            }
        }
        let Some((l3, index)) = slot(root, address, false) else {
            address = (address | ((1 << 25) - 1)) + 1; // Next L3 table's range.
            continue;
        };
        let descriptor = unsafe { table(l3).add(index).read() };
        if descriptor & (OWNED | RESERVED) != 0 { f(l3, index, descriptor) }
        address += PAGE;
    }
}

pub fn unmap(root: usize, va: usize, pages: usize) {
    let _in = super::accounts::enter(super::accounts::IN_MEMORY);
    each_owned(root, va, pages, |l3, index, descriptor| {
        if descriptor & VALID != 0 { stale(root); }
        entry(l3, index, 0);
        release_leaf(descriptor);
    });
}

// Takes the image's pages [first, end), as programs map them, out of an
// address space. The next access faults, as on a page never mapped. The
// caller flushes.
pub fn recall(root: usize, first: usize, end: usize) {
    each_entry(root, |_, d1| if private(d1) {
        each_entry(d1 & ADDRESS, |_, d2| if private(d2) {
            each_entry(d2 & ADDRESS, |k, leaf| {
                if leaf & OWNED != 0 && (first..end).contains(&(leaf & ADDRESS)) { entry(d2 & ADDRESS, k, 0); }
            });
        });
    });
}

// Moves `pages` user mappings from `from` to `to` without copying frames,
// preserving owned, COW, and reserved descriptors.
pub fn remap(root: usize, from: usize, to: usize, pages: usize) -> Option<()> {
    let _in = super::accounts::enter(super::accounts::IN_MEMORY);
    if from % PAGE != 0 || to % PAGE != 0 { return None }
    let len = pages.checked_mul(PAGE)?;
    if from.checked_add(len)? >> 47 != 0 || to.checked_add(len)? >> 47 != 0 { return None }
    if from == to || pages == 0 { return Some(()) }
    settle_stale();
    let reverse = to > from && to < from + len;
    for step in 0..pages {
        let i = if reverse { pages - 1 - step } else { step };
        let src_va = from + i * PAGE;
        let dst_va = to + i * PAGE;
        match slot(root, src_va, false) {
            Some((sl3, sidx)) => {
                let old = unsafe { table(sl3).add(sidx).read() };
                if old != 0 {
                    if old & (OWNED | RESERVED) == 0 { return None }
                    let (dl3, didx) = slot(root, dst_va, true)?;
                    let prev = unsafe { table(dl3).add(didx).read() };
                    if prev != 0 && prev & (OWNED | RESERVED) == 0 { return None }
                    release_leaf(prev);
                    entry(dl3, didx, old);
                    entry(sl3, sidx, 0);
                    continue
                }
            }
            None => {}
        }
        if let Some((dl3, didx)) = slot(root, dst_va, false) {
            let prev = unsafe { table(dl3).add(didx).read() };
            if prev != 0 && prev & (OWNED | RESERVED) == 0 { return None }
            release_leaf(prev);
            entry(dl3, didx, 0);
        }
    }
    flush();
    Some(())
}

pub fn protect(root: usize, va: usize, pages: usize, flags: u32) {
    let _in = super::accounts::enter(super::accounts::IN_MEMORY);
    let mut cleaned = false;
    each_owned(root, va, pages, |l3, index, descriptor| {
        if descriptor & RESERVED != 0 { return entry(l3, index, reserved(flags)) }
        stale(root);
        if flags & EXECUTE != 0 { cleaned |= clean_code(descriptor & ADDRESS); }
        let new = leaf(descriptor & ADDRESS, flags);
        entry(l3, index, if descriptor & COW != 0 { inherited(new) } else { new });
    });
    if cleaned { invalidate_icache(); }
}

// Releases every pool page and private table reachable from root.
pub fn destroy(root: usize) {
    let _in = super::accounts::enter(super::accounts::IN_MEMORY);
    each_entry(root, |_, d1| if private(d1) {
        each_entry(d1 & ADDRESS, |_, d2| if private(d2) {
            each_entry(d2 & ADDRESS, |_, leaf| release_leaf(leaf));
            free_page(d2 & ADDRESS);
        });
        free_page(d1 & ADDRESS);
    });
    flush_asid(root);
    free_page(root);
}

fn inherited(descriptor: usize) -> usize {
    if descriptor & (USER | READ_ONLY) == USER {
        descriptor | COW | COW_WRITE | READ_ONLY
    } else {
        descriptor | COW
    }
}

// Both EL0 stores and service copyouts go through this path on the vCPU.
// A sibling may already have resolved the fault before a copyout is polled.
pub fn make_writable(root: usize, va: usize) -> bool {
    let _in = super::accounts::enter(super::accounts::IN_MEMORY);
    let Some((l3, index)) = slot(root, va, false) else { return false };
    let mut old = unsafe { table(l3).add(index).read() };
    if old & RESERVED != 0 && old >> 2 & WRITE as usize != 0 {
        let Some(new) = back(l3, index, old) else { return false };
        old = new;
    }
    if old & COW_WRITE == 0 { return old & (OWNED | USER | READ_ONLY) == OWNED | USER }
    let Some((_, _, private)) = private_page(root, va & !(PAGE - 1)) else { return false };
    entry(l3, index, private & !(READ_ONLY | COW | COW_WRITE));
    flush();
    true
}

// Backs one empty page of a demand-paged mapping with a zeroed window page,
// for a service copyout or a guest fault. A page already present (a sibling
// filled it first) counts as done.
pub fn fill(root: usize, va: usize, flags: u32) -> bool {
    let _in = super::accounts::enter(super::accounts::IN_MEMORY);
    if va % PAGE != 0 || flags & (READ | WRITE | EXECUTE) == 0 { return false }
    let Some((l3, index)) = slot(root, va, true) else { return false };
    let old = unsafe { table(l3).add(index).read() };
    if old != 0 { return old & OWNED != 0 }
    let Some(page) = frames::alloc() else { return false };
    entry(l3, index, leaf(page, flags));
    flush();
    true
}

// Gives a forked address space's table its entry for one of the parent's pages.
#[inline(always)]
fn copy_leaf(from: usize, to: usize, index: usize, leaf: usize) -> Option<()> {
    if leaf & (OWNED | RESERVED) == 0 { return Some(()) }
    let page = leaf & ADDRESS;
    let child = if leaf & RESERVED != 0 {
        leaf
    } else if (RAM_BASE..RAM_END).contains(&page) {
        let copy = alloc_page()?;
        unsafe { (copy as *mut u8).copy_from_nonoverlapping(page as *const u8, PAGE); }
        if leaf & UXN == 0 { clean_for_execution(copy); }
        (leaf & !ADDRESS) | copy
    } else if frames::owned(page) {
        frames::retain(page);
        entry(from, index, inherited(leaf));
        inherited(leaf)
    } else { leaf };
    entry(to, index, child);
    Some(())
}

// Supervised images, stacks and private mappings live in the host window.
// Copy the tables, count the second owner of each private window page, and
// downgrade both sides before either can resume.
// The caller flushes even on failure; leftover COW leaves upgrade in place.
pub fn copy_space(source: usize) -> Option<usize> {
    let _in = super::accounts::enter(super::accounts::IN_MEMORY);
    let root = new_space()?;
    let mut whole = true;
    each_entry(source, |i, d1| if private(d1) {
        each_entry(d1 & ADDRESS, |j, d2| {
            if !whole { return }
            if d2 & RESERVED != 0 {
                match descend(root, root, i) { Some(l2) => entry(l2, j, d2), None => whole = false }
            }
            if !private(d2) { return }
            let Some((to, _)) = slot(root, i << 36 | j << 25, true) else { whole = false; return };
            each_entry(d2 & ADDRESS, |k, leaf| whole = whole && copy_leaf(d2 & ADDRESS, to, k, leaf).is_some());
        });
    });
    if !whole {
        destroy(root);
        return None;
    }
    // No CPU has used the new tables yet.
    unsafe { if STALE == root { STALE = 0; } }
    Some(root)
}

// The exposed CPU can have only eight ASID bits. Give each root a
// repeatable tag so edits can invalidate it on all vCPUs, and remember
// which root last used each tag locally. Tag zero is the kernel's.
const TAGS: usize = u8::MAX as usize;
const _: () = assert!(PAGES.div_ceil(TAGS) <= u8::MAX as usize);
static mut LAST: [[u8; TAGS + 1]; super::limits::native::MAX_CPUS] =
    [[0; TAGS + 1]; super::limits::native::MAX_CPUS];

#[inline]
fn asid(root: usize) -> usize {
    if root == ROOT { 0 } else { 1 + ((root - RAM_BASE) / PAGE) % TAGS }
}

// Makes page-table edits visible and drops stale translations for one ASID
// across all vCPUs (inner-shareable broadcast).
pub fn flush_asid(root: usize) {
    let _in = super::accounts::enter(super::accounts::IN_MEMORY);
    let id = asid(root);
    if id != 0 {
        unsafe {
            // The frames that follow may come from the stale one as well.
            let other = if STALE == 0 { id } else { asid(STALE) };
            asm!("dsb ishst", "tlbi aside1is, {}", in(reg) id << 48, options(nostack));
            if other != id { asm!("tlbi aside1is, {}", in(reg) other << 48, options(nostack)); }
            asm!("dsb ish", "isb", options(nostack));
            STALE = 0;
        }
        frames::unmapped();
    } else {
        flush();
    }
}

// Makes page-table edits visible and drops stale translations across all vCPUs.
pub fn flush() {
    let _in = super::accounts::enter(super::accounts::IN_MEMORY);
    unsafe {
        asm!("dsb ishst", "tlbi vmalle1is", "dsb ish", "isb", options(nostack));
        STALE = 0;
    }
    frames::unmapped();
}

pub fn activate(root: usize) {
    let _in = super::accounts::enter(super::accounts::IN_MEMORY);
    install(root);
}

// Only this CPU ever reads or writes its row, with interrupts masked.
// Destruction invalidates the tag on every CPU before a root page can
// be reused. Distinct live roots with the same tag need this local TLBI.
#[inline]
pub fn install(root: usize) {
    let id = asid(root);
    let tag = id << 48;
    let key = (1 + ((root - RAM_BASE) / PAGE) / TAGS) as u8;
    unsafe {
        let owner = &mut (*(&raw mut LAST))[super::smp::cpu_id()][id];
        asm!("msr ttbr0_el1, {}", "isb", in(reg) tag | root, options(nostack));
        if *owner != key {
            if *owner != 0 {
                asm!("tlbi aside1, {}", "dsb ish", "isb", in(reg) tag, options(nostack));
            }
            *owner = key;
        }
    }
}

pub fn kernel_space() {
    let _in = super::accounts::enter(super::accounts::IN_MEMORY);
    activate(ROOT);
}

// Software walk of an arbitrary user page table (`root`), returning the
// physical alias if EL0 could perform the access. Avoids switching TTBR0_EL1.
pub fn walk_user(root: usize, va: usize, write: bool) -> Option<usize> {
    if va >> 47 != 0 { return None }
    let d1 = unsafe { table(root).add((va >> 36) & 2047).read() };
    if d1 & 3 != TABLE { return None }
    let d2 = unsafe { table(d1 & ADDRESS).add((va >> 25) & 2047).read() };
    if d2 & 3 == VALID {
        if d2 & USER == 0 { return None }
        if write && d2 & READ_ONLY != 0 { return None }
        let pa = (d2 & !(BLOCK - 1) & ADDRESS) | (va & (BLOCK - 1));
        if super::device::contains(pa & !(PAGE - 1)) { return None }
        return Some(pa);
    }
    if d2 & 3 != TABLE { return None }
    let desc = unsafe { table(d2 & ADDRESS).add((va >> 14) & 2047).read() };
    if desc & (TABLE | USER) != TABLE | USER { return None }
    if write && desc & READ_ONLY != 0 { return None }
    let pa = desc & ADDRESS;
    if super::device::contains(pa) { return None }
    Some(pa | (va & (PAGE - 1)))
}

// Translates an EL0 access in the active address space to the kernel's
// physical alias, or None if EL0 could not perform it.
pub fn translate(va: usize, write: bool) -> Option<usize> {
    let par: usize;
    unsafe {
        if write {
            asm!("at s1e0w, {va}", "isb", "mrs {par}, par_el1", va = in(reg) va, par = out(reg) par, options(nostack));
        } else {
            asm!("at s1e0r, {va}", "isb", "mrs {par}, par_el1", va = in(reg) va, par = out(reg) par, options(nostack));
        }
    }
    if par & 1 != 0 { return None }
    // Device pages have no kernel alias and cannot serve as syscall buffers.
    if super::device::contains(par & ADDRESS) { return None }
    Some((par & ADDRESS) | (va & (PAGE - 1)))
}

pub struct Chunks { address: usize, remaining: usize, write: bool }

impl Iterator for Chunks {
    type Item = &'static mut [u8];
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 { return None }
        let length = self.remaining.min(PAGE - self.address % PAGE);
        let physical = translate(self.address, self.write)?;
        self.address += length;
        self.remaining -= length;
        Some(unsafe { core::slice::from_raw_parts_mut(physical as *mut u8, length) })
    }
}

// Validates a whole EL0 range in the active address space, then yields it
// page by page through the kernel alias. Valid only during this syscall.
// An empty range is always valid, whatever its address.
pub fn user_chunks(address: usize, length: usize, write: bool) -> Option<Chunks> {
    if length == 0 { return Some(Chunks { address, remaining: 0, write }) }
    let end = address.checked_add(length)?;
    let mut page = address & !(PAGE - 1);
    while page < end {
        translate(page, write)?;
        page += PAGE;
    }
    Some(Chunks { address, remaining: length, write })
}

fn clean_dcache(page: usize) {
    unsafe {
        let ctr: usize;
        asm!("mrs {}, ctr_el0", out(reg) ctr, options(nostack));
        let line = 4 << ((ctr >> 16) & 15);
        for address in (page..page + PAGE).step_by(line) {
            asm!("dc cvau, {}", in(reg) address, options(nostack));
        }
    }
}

// For every CPU: the program may run on any of them next.
fn invalidate_icache() {
    unsafe { asm!("dsb ish", "ic ialluis", "dsb ish", "isb", options(nostack)); }
}

// Which of the image's pages, as programs map them, need no cleaning before
// they run: one bit each, in frames that each serve 2 GiB of image and are
// taken when first needed. Without a frame, pages are cleaned every time.
const CLEAN_PAGES: usize = PAGE * 8; // Per frame.
static mut CLEAN: [usize; (PROGRAMS_END - PROGRAMS) / PAGE / CLEAN_PAGES] =
    [0; (PROGRAMS_END - PROGRAMS) / PAGE / CLEAN_PAGES];

fn clean_bit(page: usize, create: bool) -> Option<(*mut usize, usize)> {
    let index = (page - PROGRAMS) / PAGE;
    let frame = unsafe { &mut (*(&raw mut CLEAN))[index / CLEAN_PAGES] };
    if *frame == 0 && create { *frame = frames::alloc()?; }
    let within = index % CLEAN_PAGES;
    (*frame != 0).then(|| (unsafe { (*frame as *mut usize).add(within / 64) }, 1 << (within % 64)))
}

// Makes a page's bytes visible to instruction fetches, unless they are.
// True if the caller has to invalidate the instruction caches, in any case
// before it gives up the kernel's lock.
fn clean_code(page: usize) -> bool {
    let bit = if program(page) { clean_bit(page, true) } else { None };
    if let Some((word, bit)) = bit {
        unsafe {
            #[cfg(check_code)] unchanged::check(page, word.read() & bit != 0);
            if word.read() & bit != 0 { return false }
            word.write(word.read() | bit);
        }
    }
    clean_dcache(page);
    true
}

// Ends the VM when a page's bytes are not those that were cleaned. Tests build
// the kernel this way (tests/nanofs-mapped): on the CPUs tried so far, code
// that changed runs as it should without cleaning, though they do not promise
// it (CTR_EL0). 8 bytes per page, and a read of every page mapped as code.
#[cfg(check_code)]
mod unchanged {
    use super::*;
    const SUMS: usize = PAGE / 8; // Per frame.
    static mut FRAMES: [usize; (PROGRAMS_END - PROGRAMS) / PAGE / SUMS] = [0; (PROGRAMS_END - PROGRAMS) / PAGE / SUMS];

    pub fn check(page: usize, clean: bool) {
        let index = (page - PROGRAMS) / PAGE;
        let words = unsafe { core::slice::from_raw_parts(page as *const usize, ENTRIES) };
        let sum = words.iter().fold(7, |sum: usize, w| (sum ^ w).wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(23));
        unsafe {
            let frame = &mut (*(&raw mut FRAMES))[index / SUMS];
            if *frame == 0 { *frame = frames::alloc().unwrap(); }
            let kept = (*frame as *mut usize).add(index % SUMS);
            if clean && *kept != sum {
                crate::log(b"code changed since it was cleaned\n");
                crate::stop_guest(1);
            }
            *kept = sum;
        }
    }
}

// Pages of the image are to change, or may have: they need cleaning again.
pub fn changed(first: usize, end: usize) {
    for page in (first..end).step_by(PAGE) {
        if let Some((word, bit)) = clean_bit(page, false) { unsafe { word.write(word.read() & !bit); } }
    }
}

pub fn clean_for_execution(page: usize) {
    clean_dcache(page);
    invalidate_icache();
}
