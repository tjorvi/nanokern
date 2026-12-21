// Latency histograms per call, kept in RAM below the catalog where
// the runner can read them at any moment without stopping the guest. The
// ordinary slots have one writer under the shared lock. Yields have
// one slot per CPU. Both kinds use plain
// stores; a reader may see a slot mid-update, which only skews one sample.
// The profiler is middleware in the Linux chain, so slots are Linux call
// numbers; other personalities would need tables of their own.
//
// Header (u64 words at __profile): magic, version, counter frequency, slot
// count, bucket count, slot size, offset of slot 0, per-CPU yield slot
// count (zero on UP), and yield stride. The yield slots follow the
// ordinary table. Aggregate all of them into YIELD. Each slot holds count,
// total ticks, max ticks, a reserved word, then the buckets. Bucket 2k
// counts durations in [2^k, 1.5 * 2^k) ticks and bucket 2k + 1 those in
// [1.5 * 2^k, 2^(k+1)); bucket 0 also takes zero. The last bucket takes
// everything longer.
use super::{frequency, now, process, Frame, Scheduler};
use super::calls::{Call, Handler, Verdict, PROFILE_STARTED};

unsafe extern "C" {
    static mut __profile: [u64; 0];
}

const MAGIC: u64 = u64::from_le_bytes(*b"nanoprof");
const VERSION: u64 = 1;
const SLOTS: usize = 512;
const BUCKETS: usize = 64;
const HEADER: usize = 32; // Words before slot 0.

// Slots past the Linux call numbers.
pub const CHECK: usize = 500; // A thread handed to the supervisor before it returns to EL0.
pub const FAULTED: usize = 501; // A fault the service turned into a signal.
pub const WRITE_FAULT: usize = 502; // A copy-on-write fault resolved at EL1.
pub const COPYOUT: usize = 503; // A page the service made writable to copy out.
pub const FILL: usize = 504; // A demand-paged page filled for the service.
pub const INTERRUPT: usize = 505; // The kernel's work for one interrupt: any polls and timer expiry.
pub const LATENESS: usize = 506; // From a timer deadline to the kernel handling it.
pub const FIRST_TOUCH: usize = 507; // A reserved page given its memory at EL1.
const OTHER: usize = SLOTS - 1;

#[repr(C)]
struct Slot {
    count: u64,
    total: u64,
    max: u64,
    reserved: u64,
    buckets: [u64; BUCKETS],
}

type YieldSlot = super::limits::native::PerCpu<Slot>;
const END: usize = HEADER * 8 + SLOTS * size_of::<Slot>();
const _: () = assert!(END + super::limits::native::MAX_CPUS * size_of::<YieldSlot>() <= 0x48000);

fn yield_slot(cpu: usize) -> *mut Slot {
    unsafe { base().byte_add(END).cast::<YieldSlot>().add(cpu).cast() }
}

fn base() -> *mut u64 { (&raw mut __profile).cast() }

fn slot(index: usize) -> *mut Slot {
    unsafe { base().add(HEADER).cast::<Slot>().add(index) }
}

pub fn init() {
    unsafe {
        // Fresh guest RAM is zero. Only touch a histogram on its first sample.
        let shards = if super::smp::num_cpus() > 1 { super::smp::num_cpus() } else { 0 };
        let header = [MAGIC, VERSION, frequency() as u64, SLOTS as u64, BUCKETS as u64,
                      size_of::<Slot>() as u64, (HEADER * 8) as u64, shards as u64, size_of::<YieldSlot>() as u64];
        base().copy_from_nonoverlapping(header.as_ptr(), header.len());
    }
}

// The slot for a call number or one of the pseudo calls above.
pub fn index(call: usize) -> usize {
    match call {
        0..CHECK => call,
        super::calls::CHECK => CHECK,
        super::calls::FAULTED => FAULTED,
        super::calls::WRITE_FAULT => WRITE_FAULT,
        super::calls::FIRST_TOUCH => FIRST_TOUCH,
        _ => OTHER,
    }
}

// Middleware timing each call from entry to completion, blocking included.
pub struct Profile;
impl Handler for Profile {
    fn enter(&self, _: &mut Scheduler, _: &mut Frame, call: &mut Call) -> Verdict {
        unsafe { (*process(call.caller)).hooks[PROFILE_STARTED] = now(); }
        Verdict::Next
    }

    fn exit(&self, caller: usize, number: usize) {
        record(index(number), unsafe { (*process(caller)).hooks[PROFILE_STARTED] });
    }
}

pub fn record(index: usize, started: usize) {
    let ticks = now().wrapping_sub(started) as u64;
    let bucket = if ticks < 2 {
        0
    } else {
        let octave = 63 - ticks.leading_zeros() as usize;
        (2 * octave + (ticks >> (octave - 1)) as usize % 2).min(BUCKETS - 1)
    };
    unsafe {
        let ptr = if index == super::linux::YIELD && super::smp::num_cpus() > 1 {
            yield_slot(super::smp::cpu_id())
        } else { slot(index.min(OTHER)) };
        let s = &mut *ptr;
        s.count += 1;
        s.total += ticks;
        if ticks > s.max { s.max = ticks; }
        if let Some(number) = s.buckets.get_mut(bucket) { *number += 1; }
    }
}
