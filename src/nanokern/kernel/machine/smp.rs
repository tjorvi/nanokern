// Multi-vCPU coordination: per-CPU state, boot synchronization, and the EL1
// ticket spinlock (BKL). Every trap enters EL1 with IRQs masked, acquires the
// lock, and releases it before returning to EL0 or entering WFI.
use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use super::limits::native::MAX_CPUS;

pub struct Cpu {
    pub current: usize,
    pub fp_owner: usize,
    pub payer: usize,
    pub charged: usize,
    pub idle: bool,
}

impl Cpu {
    const EMPTY: Cpu = Cpu { current: 0, fp_owner: 0, payer: 0, charged: 0, idle: false };
}

static NUM_CPUS: AtomicUsize = AtomicUsize::new(1);
static READY: AtomicBool = AtomicBool::new(false);
static NEXT_TICKET: AtomicU32 = AtomicU32::new(0);
static SERVING: AtomicU32 = AtomicU32::new(0);
static mut CPUS: [Cpu; MAX_CPUS] = [const { Cpu::EMPTY }; MAX_CPUS];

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

#[inline]
pub fn lock() -> u64 {
    let ticket = NEXT_TICKET.fetch_add(1, Ordering::Relaxed);
    if SERVING.load(Ordering::Acquire) == ticket { return 0 }
    let t0 = super::metrics::now();
    while SERVING.load(Ordering::Acquire) != ticket {
        core::hint::spin_loop();
    }
    super::metrics::now().wrapping_sub(t0)
}

#[inline]
pub fn unlock() {
    SERVING.fetch_add(1, Ordering::Release);
}

// Per-CPU state accessors; caller must hold the EL1 lock.
#[inline(always)]
pub fn cpu(id: usize) -> &'static mut Cpu { unsafe { &mut (*(&raw mut CPUS))[id] } }

#[inline(always)]
pub fn this_cpu() -> &'static mut Cpu { cpu(cpu_id()) }
