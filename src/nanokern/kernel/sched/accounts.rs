// Where the vCPU's time goes. At each switch the time since the last one goes
// to the thread group that ran, kernel work on its behalf included; while
// nothing runs it goes to what the guest is waiting for. Every tick goes
// somewhere, so the accounts add up to the time the guest ran.
//
// The accounts are counters in the kernel's metrics region (guest/metrics.rs's
// format, at __metrics in kernel/kernel.ld), which the runner reads without
// stopping the guest. A group's counter is named cpu.<group>.<what it runs>:
// a native program's catalog name, or its kind. Its threads share it.
use super::{process, smp, Image, Scheduler};
use super::metrics::now;
use super::limits::metrics::GROUPS;
use super::limits::native::MAX_CPUS;
use super::metrics::{Region, TICKS};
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

struct Accounts {
    idle: [usize; 4],
    spin: usize,
    other: usize, // Groups past GROUPS.
    named: usize,
    running: [usize; MAX_CPUS], // Per-vCPU counter time now goes to, or zero before init.
    since: [u64; MAX_CPUS],
}

static mut ACCOUNTS: Accounts = Accounts {
    idle: [0; 4], spin: 0, other: 0, named: 0, running: [0; MAX_CPUS], since: [0; MAX_CPUS],
};

fn accounts() -> &'static mut Accounts { unsafe { &mut *(&raw mut ACCOUNTS) } }

fn counter(name: &[u8]) -> usize {
    REGION.counter(name, TICKS).map_or(0, |c| c.0 as usize)
}

pub fn init() {
    REGION.init(SIZE, b"kernel");
    unsafe { TABLE.write([(0, 0); 2 * GROUPS]); }
    let a = accounts();
    for (i, name) in IDLE_NAMES.iter().enumerate() { a.idle[i] = counter(name); }
    a.spin = counter(b"spin.lock");
    a.other = counter(b"cpu.other");
    let t = now();
    let n = smp::num_cpus().min(MAX_CPUS);
    for c in 0..n {
        a.running[c] = a.idle[IDLE_NOTHING];
        a.since[c] = t;
    }
}

// Charge ticks spent spinning on the EL1 lock and advance `since` so they
// are not double-counted in the interrupted thread's or idle counter.
#[inline(always)]
pub fn account_spin(ticks: u64) {
    if ticks == 0 { return }
    let a = accounts();
    let c = smp::cpu_id();
    if a.spin != 0 {
        unsafe { *(a.spin as *mut u64) += ticks; }
    }
    if a.running[c] != 0 {
        a.since[c] = a.since[c].wrapping_add(ticks);
    }
}

pub fn flush_all() {
    let a = accounts();
    let time = now();
    let n = smp::num_cpus().min(MAX_CPUS);
    for c in 0..n {
        if a.running[c] != 0 {
            unsafe { *(a.running[c] as *mut u64) += time.wrapping_sub(a.since[c]); }
            a.since[c] = time;
        }
    }
}

// Gives the time since the last change to the account running now, and
// starts `next`'s.
#[inline(always)]
fn change(next: usize) {
    let a = accounts();
    let c = smp::cpu_id();
    if a.running[c] == next || a.running[c] == 0 { return }
    let time = now();
    unsafe { *(a.running[c] as *mut u64) += time.wrapping_sub(a.since[c]); }
    a.running[c] = next;
    a.since[c] = time;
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
        let p = unsafe { &mut *process(next) };
        if p.account == 0 { p.account = first_run(p.group, p.personality); }
        change(p.account);
    }

    // Nothing can run: name what the guest waits for.
    pub fn account_idle(&self) {
        let mut reason = IDLE_NOTHING;
        let servers = self.servers.iter().map(|s| s.base).filter(|&base| base != 0);
        for base in self.processes().chain(servers) {
            let p = unsafe { &*process(base) };
            let Some(mask) = p.wait.map(|w| w.mask()) else { continue };
            if mask & DEVICE != 0 {
                let slot = self.device_owners.iter().position(|&owner| owner != 0 && unsafe { (*process(owner)).group } == p.group);
                reason = reason.min(if slot == Some(1) { IDLE_SERVICE } else { IDLE_DEVICE });
            } else if mask & TIMER != 0 {
                reason = reason.min(IDLE_TIMER);
            }
        }
        change(accounts().idle[reason]);
    }
}
