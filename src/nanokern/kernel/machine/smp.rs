// The shared lock protects services, address spaces, blocked threads and
// queue membership. Each CPU can rotate its own runnable set independently.
// IRQs stay masked throughout a trap. Only a shared lock holder may borrow
// a foreign CPU. A local switch never waits for any lock.
use core::arch::asm;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicUsize, Ordering};
use super::limits::native::{MAX_CPUS, PerCpu};
use super::Queue;

pub struct Cpu {
    pub period: usize,
    pub current: usize,
    pub fp_owner: usize,
    pub payer: usize,
    pub charged: usize,
    pub armed: Option<usize>,
    pub busy: Queue,
    pub check: bool,
    pub running: usize,
    pub since: u64,
}

impl Cpu {
    const EMPTY: Cpu = Cpu { period: 0, current: 0, fp_owner: 0, payer: 0, charged: 0, armed: None,
        busy: Queue::EMPTY, check: false, running: 0, since: 0 };
}

static NUM_CPUS: AtomicUsize = AtomicUsize::new(1);
static READY: AtomicBool = AtomicBool::new(false);
const FREE: u8 = 0;
const HELD: u8 = 1;
const CONTENDED: u8 = 2;
static LOCK: AtomicU8 = AtomicU8::new(FREE);

const LOCAL: u8 = 1;
const REMOTE: u8 = 2;
struct Lane { access: AtomicU8, cpu: UnsafeCell<Cpu> }
// The CPU is uniquely borrowed under the shared lock or through access below.
unsafe impl Sync for Lane {}
static CPUS: [PerCpu<Lane>; MAX_CPUS] = [const {
    PerCpu(Lane { access: AtomicU8::new(0), cpu: UnsafeCell::new(Cpu::EMPTY) })
}; MAX_CPUS];

#[inline(always)]
pub fn cpu_id() -> usize {
    let mpidr: usize;
    unsafe { asm!("mrs {}, mpidr_el1", out(reg) mpidr, options(nostack, nomem)); }
    mpidr & 0xff
}

#[inline(always)]
pub fn num_cpus() -> usize { NUM_CPUS.load(Ordering::Relaxed) }

pub fn set_num_cpus(n: usize) {
    let clamped = n.clamp(1, MAX_CPUS);
    NUM_CPUS.store(clamped, Ordering::Release);
}

pub fn signal_ready() {
    READY.store(true, Ordering::Release);
    unsafe { asm!("dsb ishst", "sev", options(nostack)); }
}

pub fn wait_ready() {
    while !READY.load(Ordering::Acquire) {
        unsafe { asm!("wfe", options(nostack)); }
    }
}

// Only a contended release needs to broadcast SEV. A waiter publishes
// CONTENDED before it parks. If the owner already released, the swap
// instead acquires the lock and we preserve the wake for other waiters.
#[inline]
pub fn lock() -> u64 {
    if LOCK.compare_exchange(FREE, HELD, Ordering::Acquire, Ordering::Relaxed).is_ok() {
        return 0
    }
    let start = super::metrics::now();
    while LOCK.swap(CONTENDED, Ordering::Acquire) != FREE {
        while LOCK.load(Ordering::Relaxed) == CONTENDED {
            unsafe { asm!("wfe", options(nostack)); }
        }
    }
    super::metrics::now().wrapping_sub(start)
}

#[inline]
pub fn unlock() {
    if LOCK.swap(FREE, Ordering::Release) == CONTENDED {
        unsafe { asm!("dsb ishst", "sev", options(nostack)); }
    }
}

// The shared path on this CPU excludes foreign visitors and the IRQ mask
// excludes local switches. A remote visitor releases through the shared
// lock before this path can enter.
#[inline(always)]
pub fn this_cpu() -> &'static mut Cpu { unsafe { &mut *CPUS[cpu_id()].0.cpu.get() } }

#[inline]
pub fn local(run: impl FnOnce(&mut Cpu) -> bool) -> bool {
    let lane = &CPUS[cpu_id()].0;
    if lane.access.compare_exchange(0, LOCAL, Ordering::Acquire, Ordering::Relaxed).is_err() {
        return false
    }
    let done = run(unsafe { &mut *lane.cpu.get() });
    if lane.access.fetch_and(!LOCAL, Ordering::Release) & REMOTE != 0 {
        unsafe { asm!("dsb ishst", "sev", options(nostack)); }
    }
    done
}

// Balancing is optional. Skip a destination in the middle of a
// rotation instead of stalling the shared path behind its owner.
pub fn try_visit(id: usize, run: impl FnOnce(&mut Cpu)) -> bool {
    if id == cpu_id() { run(this_cpu()); return true }
    let lane = &CPUS[id].0;
    if lane.access.compare_exchange(0, REMOTE, Ordering::Acquire, Ordering::Relaxed).is_err() {
        return false
    }
    run(unsafe { &mut *lane.cpu.get() });
    lane.access.store(0, Ordering::Release);
    true
}

// Only one remote caller (the shared lock holder). Claim priority before
// waiting, so a succession of local switches can't starve it.
#[inline]
pub fn visit<T>(id: usize, run: impl FnOnce(&mut Cpu) -> T) -> T {
    if id == cpu_id() { return run(this_cpu()) }
    let lane = &CPUS[id].0;
    if lane.access.fetch_or(REMOTE, Ordering::Acquire) & LOCAL != 0 {
        let start = super::metrics::now();
        while lane.access.load(Ordering::Acquire) & LOCAL != 0 {
            unsafe { asm!("wfe", options(nostack)); }
        }
        super::accounts::remote_wait(super::metrics::now().wrapping_sub(start));
    }
    let value = run(unsafe { &mut *lane.cpu.get() });
    lane.access.store(0, Ordering::Release);
    value
}

// Only CPUs currently executing a sibling need to acknowledge a stop.
// The initiator drops the shared lock before waiting. A target clears
// its bit after leaving the address space, before resuming other work.
static STOPPING: AtomicU16 = AtomicU16::new(0);

pub fn stop(mask: u16) { STOPPING.fetch_or(mask, Ordering::Relaxed); }

pub fn stopping() -> bool { STOPPING.load(Ordering::Relaxed) & (1 << cpu_id()) != 0 }

pub fn detached() {
    STOPPING.fetch_and(!(1 << cpu_id()), Ordering::Release);
    unsafe { asm!("dsb ishst", "sev", options(nostack)); }
}

pub fn wait_for_stop(mask: u16) {
    while STOPPING.load(Ordering::Acquire) & mask != 0 {
        unsafe { asm!("wfe", options(nostack)); }
    }
}

const _: () = assert!(size_of::<PerCpu<Lane>>() == align_of::<PerCpu<Lane>>());
