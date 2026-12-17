// Native virtio-mmio block driver. One outstanding chain on a split queue.
// The catalog grants this process a device page and nine pages of DMA.
use core::arch::asm;
use core::ptr::{read_volatile, write_volatile};
#[path = "metrics.rs"]
mod metrics;

// Each request's round trip as the driver sees it, by operation, and the
// bytes moved. Made on first use.
static mut NUMBERS: [usize; 5] = [0; 5]; // read, write, flush times; bytes read, written
const ABSENT: usize = 1;

#[cold]
fn numbers() -> &'static mut [usize; 5] {
    let n = unsafe { &mut *(&raw mut NUMBERS) };
    use metrics::{Counter, Histogram, BYTES, TICKS};
    let h = |name| Histogram::new(name, TICKS).map_or(ABSENT, |h| h.0 as usize);
    let c = |name| Counter::new(name, BYTES).map_or(ABSENT, |c| c.0 as usize);
    *n = [h(b"block.read"), h(b"block.write"), h(b"block.flush"), c(b"block.bytes-read"), c(b"block.bytes-written")];
    n
}

fn count(op: u32, n: usize, ticks: u64) {
    let numbers = unsafe { &mut *(&raw mut NUMBERS) };
    let numbers = if numbers[0] == 0 { self::numbers() } else { numbers };
    let (time, bytes) = match op { 0 => (0, 3), 1 => (1, 4), _ => (2, 0) };
    if numbers[time] != ABSENT { metrics::Histogram(numbers[time] as *mut u64).record(ticks); }
    if bytes != 0 && numbers[bytes] != ABSENT { metrics::Counter(numbers[bytes] as *mut u64).add(n as u64); }
}

const MMIO: usize = 0x3000_0000;
const DESC: usize = MMIO + 0x4000;
const AVAIL: usize = DESC + 0x100;
const USED: usize = DESC + 0x200;
const HEADER: usize = DESC + 0x300;
const STATUS: usize = HEADER + 16;
const DATA: usize = DESC + 0x4000;
pub const MAX: usize = 128 * 1024;
const N: usize = 8;

fn get(reg: usize) -> u32 { unsafe { read_volatile((MMIO + reg) as *const u32) } }
fn put(reg: usize, value: u32) { unsafe { write_volatile((MMIO + reg) as *mut u32, value); } }
fn barrier() { unsafe { asm!("dmb sy", options(nostack, preserves_flags)) } }

#[repr(C)]
struct Descriptor { address: u64, len: u32, flags: u16, next: u16 }

fn descriptor(i: usize, address: usize, len: usize, flags: u16, next: u16) {
    unsafe {
        write_volatile((DESC as *mut Descriptor).add(i), Descriptor {
            address: address as u64, len: len as u32, flags, next,
        });
    }
}

pub struct Disk {
    index: u16,
    pub capacity: u64,
    pub writable: bool,
}

impl Disk {
    // Caller exclusively owns this device until the driver is dropped.
    pub unsafe fn open() -> Option<Self> {
        if get(0) != 0x74726976 || get(4) != 2 || get(8) != 2 { return None }
        put(0x70, 0);
        if get(0x70) != 0 { return None }
        put(0x70, 1);
        put(0x70, 3);
        put(0x14, 1);
        if get(0x10) & 1 == 0 { return None } // VERSION_1
        put(0x24, 1);
        put(0x20, 1);
        put(0x14, 0);
        let features = get(0x10) & (2 | 4 | 32 | 512);
        if features & 512 == 0 { return None }
        put(0x24, 0);
        put(0x20, features);
        put(0x70, 11);
        if get(0x70) != 11 { return None }
        let sectors = get(0x100) as u64 | ((get(0x104) as u64) << 32);
        if features & 2 != 0 && get(0x108) < MAX as u32 { return None }
        put(0x30, 0);
        if get(0x34) < N as u32 { return None }
        unsafe { core::ptr::write_bytes(DESC as *mut u8, 0, 0x4000); }
        put(0x38, N as u32);
        for (reg, address) in [(0x80, DESC), (0x90, AVAIL), (0xa0, USED)] {
            put(reg, address as u32);
            put(reg + 4, (address >> 32) as u32);
        }
        barrier();
        put(0x44, 1);
        if get(0x44) != 1 { return None }
        put(0x70, 15);
        Some(Self { index: 0, capacity: sectors.checked_mul(512)?, writable: features & 32 == 0 })
    }

    fn submit(&mut self, op: u32, offset: u64, n: usize) -> Option<()> {
        let slot = self.index as usize % N;
        unsafe {
            write_volatile(HEADER as *mut u64, op as u64);
            write_volatile((HEADER+8) as *mut u64, offset / 512);
            write_volatile(STATUS as *mut u8, 0xff);
            descriptor(0, HEADER, 16, 1, if n == 0 { 2 } else { 1 });
            descriptor(1, DATA, n, if op == 0 { 3 } else { 1 }, 2);
            descriptor(2, STATUS, 1, 2, 0);
            write_volatile((AVAIL + 4 + 2 * slot) as *mut u16, 0);
            barrier();
            self.index = self.index.wrapping_add(1);
            write_volatile((AVAIL + 2) as *mut u16, self.index);
            barrier();
            let started = metrics::now();
            put(0x50, 0);
            loop {
                let result: usize;
                asm!("svc #16", lateout("x0") result, clobber_abi("C"));
                if result != 0 { return None }
                let irq = get(0x60);
                put(0x64, irq);
                if irq & 2 != 0 { return None }
                if read_volatile((USED + 2) as *const u16) == self.index { break }
            }
            count(op, n, metrics::now().wrapping_sub(started));
            barrier();
            let entry = (USED + 4 + 8 * slot) as *const u32;
            let expected = if op == 0 { n as u32 + 1 } else { 1 };
            if read_volatile(entry) != 0 || read_volatile(entry.add(1)) != expected ||
                read_volatile(STATUS as *const u8) != 0 { return None }
        }
        Some(())
    }

    fn range(&self, offset: u64, n: usize) -> Option<(usize, usize)> {
        let start = offset as usize % 512;
        if n == 0 || n > MAX - start || offset.checked_add(n as u64)? > self.capacity { return None }
        Some((start, (start + n).next_multiple_of(512)))
    }

    pub fn read(&mut self, offset: u64, n: usize) -> Option<&[u8]> {
        let (start, len) = self.range(offset, n)?;
        self.submit(0, offset, len)?;
        Some(unsafe { core::slice::from_raw_parts((DATA + start) as *const u8, n) })
    }

    pub fn write(&mut self, offset: u64, data: &[u8]) -> Option<()> {
        self.write_with(offset, data.len(), |buf| buf.copy_from_slice(data))
    }

    pub fn write_with(&mut self, offset: u64, n: usize, fill: impl FnOnce(&mut [u8])) -> Option<()> {
        if !self.writable { return None }
        let (start, len) = self.range(offset, n)?;
        if len != n { self.submit(0, offset, len)?; }
        fill(unsafe { core::slice::from_raw_parts_mut((DATA + start) as *mut u8, n) });
        self.submit(1, offset, len)
    }

    pub fn flush(&mut self) -> Option<()> { self.submit(4, 0, 0) }
}
