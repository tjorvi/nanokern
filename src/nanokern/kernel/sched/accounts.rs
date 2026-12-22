// Where the vCPU's time goes. At each switch the time since the last one goes
// to the thread group that ran, kernel work on its behalf included; while
// nothing runs it goes to what the guest is waiting for. Every tick goes
// somewhere, so the accounts add up to the time the guest ran.
//
// The accounts are counters in the kernel's metrics region (guest/metrics.rs's
// format, at __metrics in kernel/kernel.ld), which the runner reads without
// stopping the guest. A group's counter is named cpu.<group>.<what it runs>:
// a native program's catalog name, or its kind. Its threads share it.
use super::{process, saved, smp, Image, Scheduler};
use super::metrics::now;
use super::limits::metrics::GROUPS;
use super::limits::native::MAX_CPUS;
use super::metrics::{Histogram, Region, EVENTS, TICKS};
use super::waits::events::{DEVICE, TIMER};

const REGION: Region = Region(0x400d_8000); // __metrics in kernel/kernel.ld
const SIZE: usize = 0x1_0000;
// Open addressing by group ID, which is never reused: (group, counter). In
// RAM after the region (__accounts in kernel/kernel.ld), as .bss has no room.
const TABLE: *mut [(usize, usize); 2 * GROUPS] = 0x400e_8000 as *mut _;
const _: () = assert!(size_of::<[(usize, usize); 2 * GROUPS]>() <= 0x8000);
const KINDS: [&[u8]; 5] = [b"native", b"linux", b"supervisor", b"vfs", b"linux"];

// What an idle guest waits for: the device slot's owner (kernel/machine/
// device.rs), the host service's slot, a timer, or nothing at all.
pub const IDLE_DEVICE: usize = 0;
pub const IDLE_SERVICE: usize = 1;
pub const IDLE_TIMER: usize = 2;
pub const IDLE_NOTHING: usize = 3;
const IDLE_NAMES: [&[u8]; 4] = [b"idle.device", b"idle.service", b"idle.timer", b"idle.nothing"];

// Why a vCPU takes the EL1 lock, as `lock.spin.<site>` (how long it waited)
// and `lock.hold.<site>` (how long it then kept the lock) histograms. Every
// acquisition is recorded, so a site's count is how often it takes the lock.
// A trap's site is settled once the lock is held: an SVC from a server (the
// supervisor or the VFS) is told apart from one from an application.
pub const SITE_APP: usize = 0;
pub const SITE_SERVER: usize = 1;
pub const SITE_FAULT: usize = 2;
pub const SITE_FP: usize = 3;
pub const SITE_IRQ: usize = 4;
pub const SITE_IDLE: usize = 5;
pub const SITE_SHOOTDOWN: usize = 6;
pub const SITE_START: usize = 7;
pub const SITES: usize = 8;
const SPIN_NAMES: [&[u8]; SITES] = [b"lock.spin.app", b"lock.spin.server", b"lock.spin.fault", b"lock.spin.fp",
    b"lock.spin.irq", b"lock.spin.idle", b"lock.spin.shootdown", b"lock.spin.start"];
const HOLD_NAMES: [&[u8]; SITES] = [b"lock.hold.app", b"lock.hold.server", b"lock.hold.fault", b"lock.hold.fp",
    b"lock.hold.irq", b"lock.hold.idle", b"lock.hold.shootdown", b"lock.hold.start"];

// What the lock's holder spends the time on, as `lock.in.<phase>` counters,
// which together add up to the `lock.hold.*` totals. A phase starts where a
// guard from `enter` is made and ends when it is dropped, so phases nest:
// time goes to the innermost. Anything no guard claims is `call`, the
// handling of the trap itself. Counters only change when the phase does,
// which costs a read of the virtual counter: about 30 ns on the cheapest
// round trip (2%, over the metrics budget on its own), so phases are kept
// only in a kernel built with NANO_LOCK_PHASES=1 ./boot (--cfg lock_phases).
const PHASES_ON: bool = cfg!(lock_phases);
pub const IN_CALL: usize = 0;       // Calls and faults, outside the phases below.
pub const IN_PICK: usize = 1;       // Choosing what runs next; a vCPU going idle and waking.
pub const IN_MEMORY: usize = 2;     // Translation tables: building, changing, switching.
pub const IN_COPY: usize = 3;       // Bytes between address spaces.
pub const IN_FP: usize = 4;         // Saving and loading FP registers.
pub const IN_SUPERVISOR: usize = 5; // A flagged thread handed to its supervisor.
pub const IN_IDLE: usize = 6;       // Finding what an idle vCPU waits for.
pub const IN_SWITCH: usize = 7;     // Switching this vCPU to the chosen thread.
pub const IN_WAKE: usize = 8;       // Deciding which idle vCPUs to wake.
pub const IN_TIMERS: usize = 9;     // Ending timed waits.
const PHASES: usize = 10;
const IN_NAMES: [&[u8]; PHASES] = [b"lock.in.call", b"lock.in.pick", b"lock.in.memory", b"lock.in.copy",
    b"lock.in.fp", b"lock.in.supervisor", b"lock.in.idle", b"lock.in.switch", b"lock.in.wake", b"lock.in.timers"];

struct Accounts {
    ins: [usize; PHASES], // Counters, or zero before init.
    phase: [(usize, u64); MAX_CPUS], // Per vCPU: the holder's phase, and since when, or 0 without the lock.
    idle: [usize; 4],
    spin: usize,
    spins: [usize; SITES], // Histograms, or zero before init.
    holds: [usize; SITES],
    held: [(usize, u64); MAX_CPUS], // Per vCPU: the site holding the lock, and since when.
    other: usize, // Groups past GROUPS.
    named: usize,
    remote: usize,
    answers: [usize; 2],
}

static mut ACCOUNTS: Accounts = Accounts {
    ins: [0; PHASES], phase: [(IN_CALL, 0); MAX_CPUS], idle: [0; 4], spin: 0, spins: [0; SITES], holds: [0; SITES], held: [(0, 0); MAX_CPUS], other: 0, named: 0, remote: 0, answers: [0; 2],
};

fn accounts() -> &'static mut Accounts { unsafe { &mut *(&raw mut ACCOUNTS) } }

fn counter(name: &[u8]) -> usize {
    REGION.counter(name, TICKS).map_or(0, |c| c.0 as usize)
}

pub fn init(started: u64) {
    REGION.init(SIZE, b"kernel");
    // Fresh guest RAM supplies the empty table without touching every page.
    let a = accounts();
    for (i, name) in IDLE_NAMES.iter().enumerate() { a.idle[i] = counter(name); }
    a.spin = counter(b"spin.lock");
    a.remote = counter(b"lock.remote_wait");
    for (i, name) in [b"answers.given" as &[u8], b"answers.learned"].iter().enumerate() {
        a.answers[i] = REGION.counter(name, EVENTS).map_or(0, |c| c.0 as usize);
    }
    for s in 0..SITES {
        a.spins[s] = REGION.histogram(SPIN_NAMES[s], TICKS).map_or(0, |h| h.0 as usize);
        a.holds[s] = REGION.histogram(HOLD_NAMES[s], TICKS).map_or(0, |h| h.0 as usize);
    }
    if PHASES_ON { for p in 0..PHASES { a.ins[p] = counter(IN_NAMES[p]); } }
    a.other = counter(b"cpu.other");
    let n = smp::num_cpus().min(MAX_CPUS);
    for c in 0..n {
        smp::visit(c, |cpu| { cpu.running = a.idle[IDLE_NOTHING]; cpu.since = started; });
    }
}

// Calls the kernel answered for a server, and answers it was given for that
// (kernel/chain/answers.rs). Under the EL1 lock.
pub const GIVEN: usize = 0;
pub const LEARNED: usize = 1;
pub fn answer(which: usize) {
    let counter = accounts().answers[which];
    if counter != 0 { unsafe { *(counter as *mut u64) += 1; } }
}

// Charge ticks spent spinning on the EL1 lock and advance `since` so they
// are not double-counted in the interrupted thread's or idle counter.
#[inline(always)]
pub fn account_spin(ticks: u64) {
    if ticks == 0 { return }
    let a = accounts();
    let cpu = smp::this_cpu();
    if a.spin != 0 {
        unsafe { *(a.spin as *mut u64) += ticks; }
    }
    if cpu.running != 0 {
        cpu.since = cpu.since.wrapping_add(ticks);
    }
}

// Takes the EL1 lock for `site`. Its wait is charged as account_spin does.
#[inline(always)]
pub fn lock(site: usize) {
    let spin = smp::lock();
    account_spin(spin);
    locked(site, spin);
}

// The lock is held for `site` after waiting `spin` ticks: record the wait
// and start timing the hold. Called again for a trap once its site is known.
#[inline(always)]
pub fn locked(site: usize, spin: u64) {
    let a = accounts();
    if a.spins[site] != 0 { Histogram(a.spins[site] as *mut u64).record(spin); }
    let (c, time) = (smp::cpu_id(), super::metrics::now());
    a.held[c] = (site, time);
    if PHASES_ON { a.phase[c].1 = time; }
}

// Gives the time since the phase began to it, if the lock is held, and
// starts `next`.
#[inline(always)]
fn switch(next: usize, time: u64) -> usize {
    let a = accounts();
    let c = smp::cpu_id();
    let (phase, since) = a.phase[c];
    if since == 0 { a.phase[c].0 = next; return phase }
    if a.ins[phase] != 0 { unsafe { *(a.ins[phase] as *mut u64) += time.wrapping_sub(since); } }
    a.phase[c] = (next, time);
    phase
}

// The phase the lock's holder was in before a guard, restored when the guard
// is dropped.
pub struct Phase(usize);

#[must_use]
#[inline(always)]
pub fn enter(phase: usize) -> Phase {
    if !PHASES_ON { return Phase(phase) }
    let now = accounts().phase[smp::cpu_id()].0;
    if now == phase { return Phase(phase) }
    Phase(switch(phase, super::metrics::now()))
}

impl Drop for Phase {
    #[inline(always)]
    fn drop(&mut self) {
        if !PHASES_ON { return }
        if accounts().phase[smp::cpu_id()].0 != self.0 { switch(self.0, super::metrics::now()); }
    }
}

// Gives the EL1 lock up, recording how long its site held it.
#[inline(always)]
pub fn unlock() {
    let a = accounts();
    let (site, since) = a.held[smp::cpu_id()];
    let time = super::metrics::now();
    if a.holds[site] != 0 { Histogram(a.holds[site] as *mut u64).record(time.wrapping_sub(since)); }
    if PHASES_ON {
        // The phase goes on when the lock is taken again; only held time counts.
        let phase = switch(0, time);
        a.phase[smp::cpu_id()] = (phase, 0);
    }
    smp::unlock();
    super::gic::ring_doorbell();
}

pub fn remote_wait(ticks: u64) {
    let ptr = accounts().remote;
    if ptr != 0 { unsafe { *(ptr as *mut u64) += ticks; } }
}

pub fn flush_all() {
    for c in 0..smp::num_cpus() {
        smp::visit(c, |cpu| {
            if cpu.running != 0 { credit(cpu); }
        });
    }
}

// Threads sharing a group can leave it concurrently on different CPUs.
#[inline(always)]
fn credit(cpu: &mut smp::Cpu) {
    use core::sync::atomic::{AtomicU64, Ordering};
    let time = now();
    let spent = time.wrapping_sub(cpu.since);
    unsafe { AtomicU64::from_ptr(cpu.running as *mut u64).fetch_add(spent, Ordering::Relaxed); }
    cpu.since = time;
}

#[inline(always)]
pub fn change(cpu: &mut smp::Cpu, next: usize) {
    if cpu.running == next || cpu.running == 0 { return }
    credit(cpu);
    cpu.running = next;
}

fn slot(group: usize) -> usize { group.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 32 & (2 * GROUPS - 1) }

// The group's counter, made on first sight with its name.
fn of(group: usize, name: &[u8]) -> usize {
    let a = accounts();
    let table = unsafe { &mut *TABLE };
    let mut i = slot(group);
    loop {
        match table[i] {
            (g, counter) if g == group => return counter,
            (0, _) => break,
            _ => i = (i + 1) & (2 * GROUPS - 1),
        }
    }
    if a.named == GROUPS { return a.other }
    let mut text = [0u8; 32];
    let mut len = 0;
    for &c in b"cpu.".iter() { text[len] = c; len += 1; }
    // The servers' IDs count down from the top, and say nothing.
    if group <= u32::MAX as usize {
        let mut digits = [0u8; 20];
        let (mut n, mut d) = (group, 0);
        loop { digits[d] = b'0' + (n % 10) as u8; d += 1; n /= 10; if n == 0 { break } }
        while d > 0 { d -= 1; text[len] = digits[d]; len += 1; }
        text[len] = b'.';
        len += 1;
    }
    for &c in name.iter().take(32 - len) {
        text[len] = match c.to_ascii_lowercase() {
            c @ (b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-') => c,
            _ => b'-',
        };
        len += 1;
    }
    let counter = counter(&text[..len]);
    let counter = if counter == 0 { a.other } else { counter };
    table[i] = (group, counter);
    a.named += 1;
    counter
}

#[cold]
fn first_run(group: usize, personality: u8) -> usize {
    of(group, KINDS.get(personality as usize).copied().unwrap_or(b"native"))
}

// A new process from the catalog: name its group's account after it.
pub fn created(group: usize, image: &Image) {
    let name = unsafe { core::slice::from_raw_parts(image.name as *const u8, image.name_len) };
    let kind = KINDS.get(image.personality as usize).copied().unwrap_or(b"native");
    // A Linux program's catalog name is its path; the last part says enough.
    let name = if name.is_empty() { kind } else { name.rsplit(|&c| c == b'/').next().unwrap_or(name) };
    of(group, name);
}

impl Scheduler {
    // `next` is about to run.
    #[inline(always)]
    pub fn account_run(&self, next: usize) {
        let p = unsafe { &*process(next) };
        let account = unsafe { &mut (*saved(next)).account };
        if *account == 0 { *account = first_run(p.group, p.personality); }
        change(smp::this_cpu(), *account);
    }

    // What an idle guest would be waiting on while `base` waits for `mask`,
    // settled as the wait starts: the device slot its group owns, a timer, or
    // nothing. Scheduler.waiting counts the waits of each.
    pub fn idle_reason(&self, base: usize, mask: usize) -> usize {
        if mask & DEVICE != 0 {
            let group = unsafe { (*process(base)).group };
            let slot = self.device_owners.iter().position(|&owner| owner != 0 && unsafe { (*process(owner)).group } == group);
            if slot == Some(1) { IDLE_SERVICE } else { IDLE_DEVICE }
        } else if mask & TIMER != 0 {
            IDLE_TIMER
        } else {
            IDLE_NOTHING
        }
    }

    // Nothing can run: name what the guest waits for, the first reason any
    // thread waits on. Counting as waits start and end keeps this from
    // walking every thread each time a vCPU goes idle, which took an eighth
    // of the time the kernel lock was held with 8 vCPUs.
    pub fn account_idle(&self) {
        let _in = super::accounts::enter(super::accounts::IN_IDLE);
        let reason = self.waiting.iter().position(|&n| n != 0).unwrap_or(IDLE_NOTHING);
        change(smp::this_cpu(), accounts().idle[reason]);
    }
}
