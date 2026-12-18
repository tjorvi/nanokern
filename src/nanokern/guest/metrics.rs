// A native program's metrics: named counters, gauges and histograms in a
// region of its own that the runner reads at any moment without stopping the
// guest (SPEC.md, Metrics). The runner grants every native program one at
// BASE and names its owner there; the program only adds entries and updates
// them. The kernel keeps a region of its own in the same format. It is the region's only writer and runs on one vCPU, so updates are
// plain stores. A reader may see one mid-update, which skews one event.
//
// Header (u64 words): magic, version, size in bytes, counter frequency,
// bytes of entries published, then at byte 64 the owner's name, which the
// runner writes. Entries follow from byte 256: a 32-byte name, a u32 kind, a
// u32 unit, then the value: one word for a counter or gauge, or for a
// histogram count, total, max, a reserved word and BUCKETS buckets, laid out
// as the kernel's call profile is (kernel/chain/profile.rs).
#![allow(dead_code)]
use core::arch::asm;

pub const BASE: usize = 0x3800_0000; // limits::metrics::PAGES pages.
const MAGIC: u64 = u64::from_le_bytes(*b"nanomtrc");
const VERSION: u64 = 1;
const FREQUENCY: usize = 3;
const PUBLISHED: usize = 4;
const KEPT: usize = 5; // Bytes at the region's end the writer keeps for itself.
const ENTRIES: usize = 256;
const NAME: usize = 32;
pub const BUCKETS: usize = 64;

pub const COUNTER: u32 = 1;
pub const GAUGE: u32 = 2;
pub const HISTOGRAM: u32 = 3;
pub const EVENTS: u32 = 0;
pub const TICKS: u32 = 1;
pub const BYTES: u32 = 2;

// A region by its address. OWN is a native program's own.
#[derive(Clone, Copy)]
pub struct Region(pub usize);
pub const OWN: Region = Region(BASE);

// The virtual counter, as the vDSO reads it. No barrier: a reading a few
// instructions early or late does not matter here, and one costs more than
// what it would correct.
#[inline(always)]
pub fn now() -> u64 {
    let ticks;
    unsafe { asm!("mrs {}, cntvct_el0", out(reg) ticks, options(nostack, nomem)); }
    ticks
}

impl Region {
    // Writes the header of a region nobody else prepared: the kernel's.
    pub fn init(self, size: usize, owner: &[u8]) {
        unsafe {
            let h = self.0 as *mut u64;
            core::ptr::write_bytes(h.cast::<u8>(), 0, size);
            h.write(MAGIC);
            h.add(1).write(VERSION);
            h.add(2).write(size as u64);
            (self.0 as *mut u8).add(64).copy_from_nonoverlapping(owner.as_ptr(), owner.len().min(63));
        }
    }

    // Adds an entry of `words` value words, or None if the region is full, the
    // name is not one the reader accepts, or the runner granted no region.
    fn add(self, name: &[u8], kind: u32, unit: u32, words: usize) -> Option<*mut u64> {
        if name.is_empty() || name.len() > NAME
            || !name.iter().all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(&c)) {
            return None
        }
        unsafe {
            let h = self.0 as *mut u64;
            if h.read_volatile() != MAGIC || h.add(1).read_volatile() != VERSION { return None }
            let size = h.add(2).read() as usize - h.add(KEPT).read() as usize;
            let at = ENTRIES + h.add(PUBLISHED).read() as usize;
            let end = at + NAME + 8 + 8 * words;
            if end > size { return None }
            if h.add(FREQUENCY).read() == 0 {
                let hz: u64;
                asm!("mrs {}, cntfrq_el0", out(reg) hz, options(nostack, nomem));
                h.add(FREQUENCY).write(hz);
            }
            let entry = (self.0 + at) as *mut u8;
            entry.copy_from_nonoverlapping(name.as_ptr(), name.len());
            entry.add(NAME).cast::<u32>().write(kind);
            entry.add(NAME + 4).cast::<u32>().write(unit);
            // The region starts zeroed, so the value needs no clearing. Publish
            // only once the entry is whole.
            core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
            h.add(PUBLISHED).write_volatile((end - ENTRIES) as u64);
            Some(entry.add(NAME + 8).cast())
        }
    }

    // The last `bytes` of the region, zeroed at first, for the writer's own
    // bookkeeping, which readers skip: a program without writable memory of
    // its own keeps its state here. Always the same bytes for the same count;
    // None if the region has no room or something else is kept there.
    #[inline(always)]
    pub fn kept(self, bytes: usize) -> Option<*mut u64> {
        unsafe {
            let h = self.0 as *mut u64;
            let size = h.add(2).read() as usize;
            let kept = h.add(KEPT).read() as usize;
            if kept != bytes { return self.keep(bytes) }
            Some((self.0 + size - bytes) as *mut u64)
        }
    }

    #[cold]
    fn keep(self, bytes: usize) -> Option<*mut u64> {
        unsafe {
            let h = self.0 as *mut u64;
            if h.read_volatile() != MAGIC || h.add(1).read_volatile() != VERSION || h.add(KEPT).read() != 0 { return None }
            let size = h.add(2).read() as usize;
            let bytes = bytes.next_multiple_of(8);
            if ENTRIES + h.add(PUBLISHED).read() as usize + bytes > size { return None }
            h.add(KEPT).write(bytes as u64);
            Some((self.0 + size - bytes) as *mut u64)
        }
    }

    pub fn counter(self, name: &[u8], unit: u32) -> Option<Counter> { self.add(name, COUNTER, unit, 1).map(Counter) }
    pub fn gauge(self, name: &[u8], unit: u32) -> Option<Gauge> { self.add(name, GAUGE, unit, 1).map(Gauge) }
    pub fn histogram(self, name: &[u8], unit: u32) -> Option<Histogram> {
        self.add(name, HISTOGRAM, unit, 4 + BUCKETS).map(Histogram)
    }
}

#[derive(Clone, Copy)]
pub struct Counter(pub(crate) *mut u64);
impl Counter {
    pub fn new(name: &[u8], unit: u32) -> Option<Counter> { OWN.counter(name, unit) }
    #[inline(always)]
    pub fn add(self, n: u64) { unsafe { *self.0 = (*self.0).wrapping_add(n); } }
}

#[derive(Clone, Copy)]
pub struct Gauge(*mut u64);
impl Gauge {
    pub fn new(name: &[u8], unit: u32) -> Option<Gauge> { OWN.gauge(name, unit) }
    #[inline(always)]
    pub fn set(self, value: u64) { unsafe { *self.0 = value; } }
}

// Durations in counter ticks, or sizes in bytes. Bucket 2k counts values in
// [2^k, 1.5 * 2^k) and bucket 2k + 1 those in [1.5 * 2^k, 2^(k+1)); bucket 0
// also takes zero, and the last bucket everything larger.
#[derive(Clone, Copy)]
pub struct Histogram(pub(crate) *mut u64);
impl Histogram {
    pub fn new(name: &[u8], unit: u32) -> Option<Histogram> { OWN.histogram(name, unit) }

    #[inline(always)]
    pub fn record(self, value: u64) {
        let bucket = if value < 2 {
            0
        } else {
            let octave = 63 - value.leading_zeros() as usize;
            (2 * octave + (value >> (octave - 1)) as usize % 2).min(BUCKETS - 1)
        };
        unsafe {
            let s = self.0;
            *s += 1;
            *s.add(1) = (*s.add(1)).wrapping_add(value);
            if value > *s.add(2) { *s.add(2) = value; }
            *s.add(4 + bucket) += 1;
        }
    }
}
