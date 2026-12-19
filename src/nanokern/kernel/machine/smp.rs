// Multi-vCPU coordination: per-CPU state, boot synchronization, and the EL1
// test-and-set spinlock (BKL), whose waiters park in WFE until the holder's
// SEV. Every trap enters EL1 with IRQs masked, acquires the lock, and
// releases it before returning to EL0 or entering WFI.
use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use super::limits::native::MAX_CPUS;

pub struct Cpu {
    pub current: usize,
    pub fp_owner: usize,
    pub payer: usize,
    pub charged: usize,
    pub idle: bool,
    pub waking: bool, // Woken for ready work and not yet back under the lock.
}

impl Cpu {
    const EMPTY: Cpu = Cpu { current: 0, fp_owner: 0, payer: 0, charged: 0, idle: false, waking: false };
}

static NUM_CPUS: AtomicUsize = AtomicUsize::new(1);
static READY: AtomicBool = AtomicBool::new(false);
static LOCKED: AtomicBool = AtomicBool::new(false);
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
    if LOCKED.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_ok() {
        return 0;
    }
    let t0 = super::metrics::now();
    loop {
        while LOCKED.load(Ordering::Relaxed) {
            unsafe { asm!("wfe", options(nostack, nomem)); }
        }
        if LOCKED.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_ok() {
            return super::metrics::now().wrapping_sub(t0);
        }
    }
}

#[inline]
pub fn unlock() {
    LOCKED.store(false, Ordering::Release);
    unsafe { asm!("dsb ishst", "sev", options(nostack, nomem)); }
}

// Per-CPU state accessors; caller must hold the EL1 lock.
#[inline(always)]
pub fn cpu(id: usize) -> &'static mut Cpu { unsafe { &mut (*(&raw mut CPUS))[id] } }

#[inline(always)]
pub fn this_cpu() -> &'static mut Cpu { cpu(cpu_id()) }
