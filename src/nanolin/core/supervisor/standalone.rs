// Linux without the host service (--no-linux-service). The personality's
// chain ends at this server, so it answers every call, the check that starts
// an app and its faults included. It loads static executables that the
// runner put in its window of host memory (runner/LinuxEL0.swift), and ones
// on the guest VFS's volumes, whose pages the VFS stages for execve, with
// their PT_INTERP loader when they are dynamically linked. The loader maps
// libraries with mmap of guest files, whose pages the VFS stages too. The
// kernel backs its clients' memory: MAP asks for fresh pages, FILL copies
// bytes from this server into them, and UNMAP gives them back. There is one
// console.
use crate::abi::{self, Message, Request};
use crate::areas::{self, Area};
use crate::random;
use crate::{delegate, handoff};
use crate::process::{self, processes};
use crate::{cgroup, pids, seccomp, signal};
use crate::load::{self, map, reserve, File, Loaded, PAGE, PROTECT, RESERVED, STACK_PAGES, STACK_TOP, UNMAP};
use core::arch::{asm, global_asm};

// The window in the server's address space (el0WindowAddress in the runner).
pub const WINDOW: usize = 0x10_0000_0000;
const MMAP_BASE: usize = 0x20_0000_0000;
use crate::limits::memory::RESERVED_BYTES as RESERVATION;
use crate::limits::processes::{RANDOM_BATCH, RANDOM_MAX, RANDOM_TURN};
// The program break grows from here, as with the host service, clear of the
// kernel's own ranges below.
const BRK_BASE: usize = 0x10_0000_0000;

// Pseudo calls (kernel/chain/calls.rs).
pub const CHECK: usize = 0x1000;
const FAULTED: usize = 0x1001;
// Completion operations (kernel/chain/supervisor.rs), besides the loader's.
const SPAWN: usize = 4;
const SET_TLS: usize = 1;
const FORK: usize = 5;
const VFORK_WAIT: usize = 2; // The parent's next check waits for the child.
pub const KILL: usize = 8;
const CONTEXT: usize = 10;
// Maps pages of the window (kernel/chain/supervisor.rs).
const SHARE: usize = 9;
const SHARED_BASE: usize = 0x2_8000_0000; // sharedMemoryBase: where the window starts.
const NOTIFY: usize = 11;
pub const NOTIFY_SECOND: usize = 12;
pub const CHECK_IN: usize = 15;
// This server's notice to itself that a mapping's pages fit, which the
// kernel posts only once it has made them: a large mapping's record counts
// from then on.
pub const NOTE_MAPPED: usize = 0x100;
const CONFIRMED: usize = 1 << 20;

// The guest VFS's staging pages and the handoff word it forwards a staged
// call with (linux/vfs/vfs.rs and linux/vfs/route.rs; Python's copy is in
// linux/service/fs/proxy.py). Its grant and this server's window are the
// same host pages.
const SLOT_OFFSET: usize = 0x1100_0000;
const SLOT_SIZE: usize = 16384;
const HEAD: usize = 256;
const RUNS: usize = 240;
// The runner's 32 random bytes, at the end of the window's first page, and
// before them the wall clock and the counter at the same moment.
const SEED: usize = PAGE - 32;
const WALL: usize = PAGE - 48;
// Nanoseconds to add to the counter's to get the wall clock.
static mut WALL_OFFSET: u64 = 0;
// The counter's nanoseconds when the machine started.
static mut STARTED: usize = 0;
pub fn wall_offset() -> u64 { unsafe { WALL_OFFSET } }
const STAGE_EXEC: i64 = 4;
const STAGE_MAP: i64 = 8;
const TAG: usize = 0x5646;
// The notice that lets the VFS drop its hold on the staged pages.
const NOTE_RELEASE: usize = 6;

const ENOEXEC: usize = (-8isize) as usize;
const EAGAIN: usize = (-11isize) as usize;
const E2BIG: usize = (-7isize) as usize;
const ENOENT: usize = (-2isize) as usize;
const ELIBBAD: usize = (-80isize) as usize;
const ENOMEM: usize = (-12isize) as usize;
const EACCES: usize = (-13isize) as usize;
const EFAULT: usize = (-14isize) as usize;
const ENODEV: usize = (-19isize) as usize;
const EINVAL: usize = (-22isize) as usize;
const ENOTTY: usize = (-25isize) as usize;
pub const ENOSYS: usize = (-38isize) as usize;
const EPERM: usize = (-1isize) as usize;
const ESRCH: usize = (-3isize) as usize;
const ENOSPC: usize = (-28isize) as usize;
const ESPIPE: usize = (-29isize) as usize;
const AT_EMPTY_PATH: usize = 0x1000;

#[derive(Clone, Copy)]
struct Group { id: usize, brk_start: usize, brk: usize, brk_mapped: usize, mmap_next: usize, areas: u16 }

// Zero-initialized, so they live in the server's state region.
static mut ACTIVE: bool = false;
static mut GROUPS: [Group; PROCESSES] = [Group { id: 0, brk_start: 0, brk: 0, brk_mapped: 0, mmap_next: 0, areas: 0 }; PROCESSES];

// Whether this server ends the chain: no host service follows it.
pub fn alone() -> bool { unsafe { ACTIVE } }

// Threads with an address to clear and wake when they exit
// (CLONE_CHILD_CLEARTID, set_tid_address), by thread and group ID.
#[derive(Clone, Copy)]
struct Thread { tid: usize, group: usize, clear: usize }
use crate::limits::processes::{PROCESSES, THREADS};
static mut CLEARS: [Thread; THREADS] = [Thread { tid: 0, group: 0, clear: 0 }; THREADS];

fn clears() -> &'static mut [Thread; THREADS] { unsafe { &mut *(&raw mut CLEARS) } }

// Records (or with address 0 forgets) the thread's address to clear.
fn set_clear(tid: usize, group: usize, address: usize) -> bool {
    let table = clears();
    if let Some(t) = table.iter_mut().find(|t| t.tid == tid) {
        *t = Thread { tid: if address == 0 { 0 } else { tid }, group, clear: address };
        return true
    }
    if address == 0 { return true }
    let Some(t) = table.iter_mut().find(|t| t.tid == 0) else { return false };
    *t = Thread { tid, group, clear: address };
    true
}

fn word(address: usize) -> usize { unsafe { (address as *const usize).read_unaligned() } }
fn page_up(n: usize) -> usize { n.next_multiple_of(PAGE) }

fn group(id: usize) -> Option<&'static mut Group> {
    let groups = unsafe { &mut *(&raw mut GROUPS) };
    if let Some(i) = groups.iter().position(|g| g.id == id) { return Some(&mut groups[i]) }
    let g = groups.iter_mut().find(|g| g.id == 0)?;
    *g = Group { id, brk_start: 0, brk: 0, brk_mapped: 0, mmap_next: MMAP_BASE, areas: 0 };
    Some(g)
}

// A process's address space is gone: forget its memory layout and its
// threads' clear addresses, and let its parent collect the status.
pub fn exited(pid: usize, status: usize) {
    let groups = unsafe { &mut *(&raw mut GROUPS) };
    for g in groups.iter_mut().filter(|g| g.id == pid) {
        areas::clear(&mut g.areas);
        g.id = 0;
    }
    clears().iter_mut().filter(|t| t.group == pid).for_each(|t| t.tid = 0);
    let heir = processes().heir(pid);
    processes().exited(pid, status);
    delegate::exited(pid, status, heir);
    signal::exited(pid);
    cgroup::exited(pid);
}

// Linux PROT_READ, PROT_WRITE and PROT_EXEC as the kernel's R, W and X bits.
fn protection(prot: usize) -> usize {
    (prot & 1) << 2 | prot & 2 | (prot & 4) >> 2
}

pub fn handle(req: Request) -> Message {
    // In the service's chain the server sees only its routed calls, never a
    // check, so a check is the first sign that it runs alone.
    if req.number == CHECK && req.context == 0 { return launch(req) }
    if !unsafe { ACTIVE } { return req.token.forward_and_receive() }
    if matches!(req.number, 79 | 80 | 291) && staged(req.handoff, handoff::STAGE_STAT).is_ok() {
        // The dispatcher may have died while the snapshot was in flight.
        if !delegate::service(req.group) { return req.token.reply_and_receive(EAGAIN, &[]) }
        return delegate::forward(req)
    }
    // A call the guest VFS ended early for a signal.
    if req.handoff & !handoff::VALUE == handoff::INTERRUPTED { return delegate::io(req, false) }
    if req.handoff & !handoff::VALUE == handoff::READY { return delegate::io(req, true) }
    if req.handoff & !handoff::VALUE == handoff::SNAPSHOT {
        if req.handoff & handoff::SIGNALFD != 0 {
            let slot = WINDOW + SLOT_OFFSET + (req.handoff & 4095) * SLOT_SIZE;
            let mask = word(slot + 16 * 8) as u64;
            return req.token.reply_and_receive(signal::read_signalfd(&req, mask), &[])
        }
        if req.handoff & handoff::PIDFD_SIGNAL != 0 {
            let target = req.handoff & 0xffff_ffff;
            return req.token.reply_and_receive(signal::pidfd_send_signal(&req, target, req.args[1], req.args[2]), &[])
        }
        if matches!(req.number, 65 | 69) && req.handoff & handoff::ENTROPY != 0 {
            return req.token.reply_and_receive(vector_io(&req, req.args[0], req.args[1], req.args[2], true), &[])
        }
        if matches!(req.number, 63 | 67) && req.handoff & handoff::ENTROPY != 0 {
            return req.token.reply_and_receive(getrandom(&req, req.args[1], req.args[2], 0), &[])
        }
        let req = if matches!(req.number, 29 | 63..=66) && req.handoff & handoff::BACKGROUND != 0 {
            let req = match signal::background(req) {
                Err(message) => return message,
                Ok(req) => req,
            };
            if req.handoff & handoff::PTY != 0 {
                // It may go on: the VFS, which keeps the terminal, retries it.
                signal::restart(req.token, &[[NOTIFY_SECOND, handoff::NOTE_PASS, req.tid, 0]]);
                return abi::receive()
            }
            let [fd, addr, count, ..] = req.args;
            if req.number == 64 { return req.token.reply_and_receive(write(&req, fd, addr, count), &[]) }
            if req.number == 66 { return req.token.reply_and_receive(writev(&req, fd, addr, count), &[]) }
            req
        } else { req };
        if delegate::service(req.group) { return delegate::forward(req) }
        let value = req.handoff & handoff::VALUE;
        let result = match (req.number, req.args[1]) {
            (25, 1) => value >> 32,
            (25, 3) => value as u32 as usize & !0o2001700,
            (166, _) => value,
            _ => EAGAIN,
        };
        return req.token.reply_and_receive(result, &[])
    }
    let [a, b, c, d, e, f] = req.args;
    let result = match req.number {
        CHECK => match processes().check(&req) {
            Some(message) => return message,
            None => return signal::check(req),
        },
        FAULTED => return shared_fault(req),
        167 if a == delegate::PR_NANO => return delegate::control(req),
        167 if delegate::thread_name(req.group, a) => return delegate::forward(req),
        29 | 62 | 80 | 95 | 154..=157 | 173..=177
            if delegate::service(req.group) => return delegate::forward(req),
        140 | 141 | 160..=162 | 165 if delegate::bound(req.group) => return delegate::forward(req),
        129..=139 | 240 => return signal::handle(req),
        95 => return processes().waitid(req),
        154 => processes().setpgid(req.group, a, b),
        155 => processes().getpgid(req.group, a),
        156 => processes().getsid(req.group, a),
        157 => processes().setsid(req.group),
        64 => write(&req, a, b, c),
        66 => writev(&req, a, b, c),
        29 => ENOTTY, // ioctl: the console is not a terminal.
        25 => fcntl(a, b),
        62 => ESPIPE, // lseek
        63 => 0, // read: no console input yet.
        80 => console_stat(&req, a, b),
        79 if d & AT_EMPTY_PATH != 0 && empty(&req, b) => console_stat(&req, a, c),
        // Path lookups the guest VFS passed on: no volume holds the path.
        // (faccessat, readlinkat, openat, newfstatat, statx, faccessat2)
        48 | 78 | 56 | 79 | 291 | 439 => ENOENT,
        // exit and exit_group: the kernel ends the thread or group once a
        // leaving thread's address is cleared.
        93 => exit(&req),
        94 => {
            cgroup::record_exit_cpu(req.group);
            clears().iter_mut().filter(|t| t.group == req.group).for_each(|t| t.tid = 0);
            0
        }
        96 => if set_clear(req.tid, req.group, a) { pids::local(pids::of(req.group), req.tid) } else { ENOMEM }, // set_tid_address
        178 => pids::local(pids::of(req.group), req.tid), // gettid
        173 => processes().parent(req.group), // getppid
        260 => return processes().wait4(req),
        278 => return random_turn(req),
        124 => 0, // sched_yield: the kernel switches at the reply anyway.
        123 => sched_getaffinity(&req, b, c),
        163 | 164 if (a as u32) < 16 && b == 0 => EFAULT,
        163 => rlimit(&req, 0, a, 0, b), // getrlimit
        164 => rlimit(&req, 0, a, b, 0), // setrlimit
        261 => rlimit(&req, a, b, c, d), // prlimit64
        // set_robust_list and rseq: glibc and musl ask at each start and go
        // on without them.
        99 | 293 => ENOSYS,
        220 => return clone(req, a, b, c, d, e),
        113 => clock_gettime(&req, a, b),
        114 => clock_getres(&req, a, b),
        169 => gettimeofday(&req, a, b),
        160 => uname(&req, a),
        179 => sysinfo(&req, a),
        221 => return execve(req, a, b, c),
        281 => return execve(req, b, c, d), // execveat: the VFS resolved dirfd and flags.
        174..=177 => 0, // getuid, geteuid, getgid, getegid
        214 => return brk(req, a),
        215 => return munmap(req, a, b),
        216 => return mremap(req, a, b, c, d, e),
        222 => return mmap(req, a, b, c, d, f),
        226 => return mprotect(req, a, b, c),
        227 => msync(&req, a, b, c),
        233 => return madvise(req, a, b, c),
        // Only the full service binding supplies a fallback. The dispatcher
        // itself and clients of the smaller delegation ABIs still bootstrap
        // on the Rust implementation alone.
        _ if delegate::service(req.group) => return delegate::forward(req),
        _ => ENOSYS,
    };
    faulted(req, result)
}

// The guest VFS hands on only calls on the console's descriptors, which
// it keeps, so any descriptor here is the console.
fn write(req: &Request, _fd: usize, address: usize, len: usize) -> usize {
    let mut buffer = [0u8; 1024];
    let mut done = 0;
    while done < len {
        let n = (len - done).min(buffer.len());
        if !req.token.read(address + done, &mut buffer[..n]) { return if done == 0 { EFAULT } else { done } }
        abi::log(&buffer[..n]);
        done += n;
    }
    len
}

fn writev(req: &Request, fd: usize, iov: usize, count: usize) -> usize {
    vector_io(req, fd, iov, count, false)
}

fn vector_io(req: &Request, fd: usize, iov: usize, count: usize, entropy: bool) -> usize {
    let mut vectors = [0u8; 64 * 16];
    if count > 64 { return EINVAL }
    if !req.token.read(iov, &mut vectors[..count * 16]) { return EFAULT }
    let mut total = 0;
    for i in 0..count {
        let v = vectors.as_ptr() as usize + 16 * i;
        let n = if entropy { getrandom(req, word(v), word(v + 8), 0) }
                else { write(req, fd, word(v), word(v + 8)) };
        if n as isize >= 0 { total += n } else { return if total == 0 { n } else { total } }
    }
    total
}

// Descriptors 0 to 2 are the console; the guest VFS keeps every other
// descriptor, so any other that arrives here is not open.
fn fcntl(_fd: usize, command: usize) -> usize {
    match command {
        1 | 2 | 4 => 0, // F_GETFD, F_SETFD, F_SETFL: no flags are kept.
        3 => 2,         // F_GETFL: O_RDWR
        _ => EINVAL,
    }
}

fn empty(req: &Request, path: usize) -> bool {
    let mut byte = [1u8];
    req.token.read(path, &mut byte) && byte[0] == 0
}

// A character device: /dev/console's numbers, mode 0620 and a 1 KiB block.
fn console_stat(req: &Request, _fd: usize, address: usize) -> usize {
    let mut stat = [0u8; 128];
    let mut put = |at: usize, bytes: &[u8]| stat[at..at + bytes.len()].copy_from_slice(bytes);
    put(16, &0o20620u32.to_le_bytes()); // st_mode
    put(20, &1u32.to_le_bytes()); // st_nlink
    put(32, &(5usize << 8 | 1).to_le_bytes()); // st_rdev
    put(56, &1024u32.to_le_bytes()); // st_blksize
    if req.token.write(address, &stat) { 0 } else { EFAULT }
}

// getrlimit, setrlimit and prlimit64 of a process, by its number in the
// caller's namespace or zero for the caller's own.
fn rlimit(req: &Request, pid: usize, resource: usize, new: usize, old: usize) -> usize {
    let pid = match pid as i32 {
        0 => req.group,
        p if p < 0 => return ESRCH,
        p => pids::global(pids::of(req.group), p as usize),
    };
    let resource = resource as u32 as usize;
    let Some(limits) = processes().limits(pid, false) else { return ESRCH };
    let Some(limit) = limits.get_mut(resource) else { return EINVAL };
    let mut bytes = [0u8; 16];
    // Both may be the same address: read the new one before writing the old.
    let next = if new != 0 {
        if !req.token.read(new, &mut bytes) { return EFAULT }
        let next = [0, 8].map(|i| u64::from_le_bytes(bytes[i..i + 8].try_into().unwrap()));
        if next[0] > next[1] { return EINVAL }
        if resource == RLIMIT_NOFILE && next[1] > process::DESCRIPTORS { return EPERM }
        next
    } else { *limit };
    if old != 0 && !req.token.write(old, limit.map(u64::to_le_bytes).as_flattened()) { return EFAULT }
    *limit = next;
    0
}
const RLIMIT_NOFILE: usize = 7;

fn cpu_count() -> usize {
    let n = unsafe { ((WINDOW + PAGE - 56) as *const u64).read_volatile() } as usize;
    n.clamp(1, 64)
}

// Report every online vCPU in the affinity mask (as many bytes as a long
// holds, which Linux returns the length of).
fn sched_getaffinity(req: &Request, len: usize, address: usize) -> usize {
    if len < 8 || len % 8 != 0 { return EINVAL }
    let n = cpu_count();
    let mask = if n >= 64 { u64::MAX } else { (1u64 << n) - 1 };
    if req.token.write(address, &mask.to_le_bytes()) { 8 } else { EFAULT }
}

fn random_turn(req: Request) -> Message {
    // Private to this endpoint. The client cannot supply a handoff word.
    const PROGRESS: usize = 0x524e << 48;
    let [address, len, flags, ..] = req.args;
    let total = len.min(RANDOM_MAX);
    let done = if req.handoff & !handoff::VALUE == PROGRESS { req.handoff & handoff::VALUE } else { 0 };
    let Some(start) = address.checked_add(done) else { return faulted(req, done) };
    let count = (total - done).min(RANDOM_TURN);
    let n = getrandom(&req, start, count, flags);
    if n > count { return faulted(req, if done == 0 { n } else { done }) }
    if n < count || done + n == total { return faulted(req, done + n) }
    req.token.requeue_and_receive(PROGRESS | (done + n))
}

// The flags are GRND_NONBLOCK, GRND_RANDOM and GRND_INSECURE: the
// generator is seeded before any app starts, so none of them changes what
// comes back. Like Linux, one call returns at most 32 MiB - 1.
fn getrandom(req: &Request, address: usize, len: usize, flags: usize) -> usize {
    const _: () = assert!(RANDOM_BATCH > 0 && RANDOM_BATCH.is_multiple_of(64)
        && RANDOM_BATCH <= crate::limits::native::TRANSFER_BYTES
        && RANDOM_TURN >= RANDOM_BATCH && RANDOM_TURN.is_multiple_of(RANDOM_BATCH));
    if flags & !7 != 0 || flags & 6 == 6 { return EINVAL }
    let len = len.min(RANDOM_MAX);
    // The supervisor has one receiver. WRITE cannot enter the mailbox,
    // and the buffer is no longer borrowed when we requeue a request.
    static mut BUFFER: [u8; RANDOM_BATCH] = [0; RANDOM_BATCH];
    let buffer = unsafe { &mut *(&raw mut BUFFER) };
    let mut done = 0;
    while done < len {
        let Some(dst) = address.checked_add(done) else { break };
        let batch = &mut buffer[..(len - done).min(RANDOM_BATCH)];
        let mut pos = 0;
        random::fill(|bytes| {
            let n = (batch.len() - pos).min(bytes.len());
            batch[pos..pos + n].copy_from_slice(&bytes[..n]);
            pos += n;
            pos < batch.len()
        });
        if !req.token.write(dst, batch) {
            // WRITE checks the whole range before copying. Retry a failed
            // batch in the original 64-byte units to preserve short reads.
            if batch.len() > 64 {
                for chunk in batch.chunks(64) {
                    let Some(dst) = address.checked_add(done) else { break };
                    if !req.token.write(dst, chunk) { break }
                    done += chunk.len();
                }
            }
            break
        }
        done += batch.len();
    }
    for b in &mut buffer[..len.min(RANDOM_BATCH)] {
        unsafe { core::ptr::write_volatile(b, 0); }
    }
    if len != 0 && done == 0 { EFAULT } else { done }
}

// Every clock reads the virtual counter; the realtime ones add the wall
// clock's offset, which nothing changes yet.
const REALTIME_CLOCKS: [usize; 4] = [0, 5, 8, 11]; // REALTIME, _COARSE, _ALARM, TAI
const CLOCKS: [usize; 9] = [0, 1, 4, 5, 6, 7, 8, 9, 11];

pub fn nanoseconds(ticks: usize) -> usize {
    let hz: usize;
    unsafe { asm!("mrs {}, cntfrq_el0", out(reg) hz, options(nostack)); }
    (ticks as u128 * 1_000_000_000 / hz as u128) as usize
}

// Nanoseconds on the counter.
fn now() -> usize {
    let ticks: usize;
    unsafe { asm!("isb", "mrs {}, cntvct_el0", out(reg) ticks, options(nostack)); }
    nanoseconds(ticks)
}

fn clock_gettime(req: &Request, clock: usize, address: usize) -> usize {
    if !CLOCKS.contains(&clock) { return EINVAL }
    let mut ns = now();
    if REALTIME_CLOCKS.contains(&clock) { ns = ns.wrapping_add(wall_offset() as usize) }
    timespec(req, address, ns)
}

fn gettimeofday(req: &Request, time: usize, zone: usize) -> usize {
    let us = (now().wrapping_add(wall_offset() as usize)) / 1000;
    let pair = |address: usize, words: [usize; 2]| address == 0 || req.token.write(address, words.map(usize::to_le_bytes).as_flattened());
    if pair(time, [us / 1_000_000, us % 1_000_000]) && (zone == 0 || req.token.write(zone, &[0; 8])) { 0 } else { EFAULT }
}

fn clock_getres(req: &Request, clock: usize, address: usize) -> usize {
    if !CLOCKS.contains(&clock) { return EINVAL }
    if address == 0 { 0 } else { timespec(req, address, 1) }
}

fn timespec(req: &Request, address: usize, ns: usize) -> usize {
    let out = [ns / 1_000_000_000, ns % 1_000_000_000];
    let bytes = unsafe { core::slice::from_raw_parts(out.as_ptr().cast::<u8>(), 16) };
    if req.token.write(address, bytes) { 0 } else { EFAULT }
}

// The window's 8 GiB as memory, as /proc/meminfo has it, less the private
// pages in use, each counted once however many processes share it.
fn sysinfo(req: &Request, address: usize) -> usize {
    const TOTAL: usize = 8 << 30;
    let (free, all) = abi::frames();
    let mut out = [0u8; 112];
    let mut put = |at: usize, value: usize| out[at..at + 8].copy_from_slice(&value.to_le_bytes());
    put(0, now().saturating_sub(unsafe { STARTED }) / 1_000_000_000);
    put(32, TOTAL);
    put(40, TOTAL.saturating_sub((all - free) * PAGE));
    put(80, signal::threads().min(0xffff));
    put(104, 1); // mem_unit
    if req.token.write(address, &out) { 0 } else { EFAULT }
}

// Each field is 65 bytes. Only the bytes up to each terminator are written.
fn uname(req: &Request, address: usize) -> usize {
    let fields: [&[u8]; 6] = [b"Linux\0", b"nano\0", b"6.1.0\0", b"#1\0", b"aarch64\0", b"\0"];
    let ok = (0..6).all(|i| req.token.write(address + 65 * i, fields[i]));
    if ok { 0 } else { EFAULT }
}

// The kernel answers -ENOMEM in place of the result if the pages run out.
fn brk(req: Request, address: usize) -> Message {
    let Some(g) = group(req.group) else { return req.token.reply_and_receive(ENOMEM, &[]) };
    if address < g.brk_start || address > MMAP_BASE { return req.token.reply_and_receive(g.brk, &[]) }
    let end = page_up(address);
    if !areas::room(2) { return req.token.reply_and_receive(g.brk, &[]) }
    let op = if end > g.brk_mapped {
        areas::insert(&mut g.areas, Area::new(g.brk_mapped, end, 3 | areas::BACKED, areas::HEAP, 0));
        reserve(g.brk_mapped, (end - g.brk_mapped) / PAGE, 6)
    } else {
        areas::remove(&mut g.areas, end, g.brk_mapped);
        [UNMAP, end, (g.brk_mapped - end) / PAGE, 0]
    };
    g.brk_mapped = end;
    g.brk = address;
    req.token.reply_and_receive(address, &[op])
}

// A guest file's mapping arrives with its pages staged, from the offset on
// and as many bytes as the file has there. Private mappings get a copy.
// Shared ones, of files and of memory alone, map the VFS's own pages: the
// first few now, the rest as faults ask for them.
fn mmap(req: Request, address: usize, len: usize, prot: usize, flags: usize, offset: usize) -> Message {
    let token = req.token;
    let shared = matches!(flags & 3, 1 | 3);
    let slot = if flags & 0x20 != 0 && !shared { None } else {
        match staged(req.handoff, STAGE_MAP) {
            Ok(slot) => Some(slot),
            Err(_) => return token.reply_and_receive(ENODEV, &[]), // A host file: the console.
        }
    };
    let release = slot.map(|slot| [NOTIFY_SECOND | 1 << 32, NOTE_RELEASE, word(slot + 48), 0]);
    let fail = |error: usize| token.reply_and_receive(error, release.as_slice());
    if len == 0 || offset % PAGE != 0 { return fail(EINVAL) }
    let Some(g) = group(req.group) else { return fail(ENOMEM) };
    let pages = len.div_ceil(PAGE);
    if !areas::room(2) || pages > STACK_TOP / PAGE { return fail(ENOMEM) }
    let named = match slot {
        Some(slot) if flags & 0x20 == 0 => mapped_file(slot, 0),
        _ => Some(areas::ANONYMOUS),
    };
    let Some(named) = named else { return fail(ENOMEM) };
    let va = if flags & 0x10 != 0 { // MAP_FIXED
        if address % PAGE != 0 { return fail(EINVAL) }
        let Some(top) = address.checked_add(pages * PAGE).filter(|&top| top <= STACK_TOP - STACK_PAGES * PAGE) else {
            return fail(ENOMEM)
        };
        if RESERVED.iter().any(|&(low, high)| address < high && low < top) { return fail(ENOMEM) }
        address
    } else {
        let va = areas::room_for(g.areas, g.mmap_next, pages * PAGE);
        g.mmap_next = va + (pages + 1) * PAGE; // Leave a guard page.
        va
    };
    // A large PROT_NONE reservation stays unbacked until mprotect opens
    // some of it. A small one, as for a thread stack's guard page and the
    // stack mprotect makes of the rest, gets pages without access.
    let object = slot.filter(|_| shared || prot & 2 == 0);
    let backed = slot.is_some() || prot & 7 != 0 || pages * PAGE < RESERVATION;
    let large = backed && object.is_none() && pages * PAGE >= CONFIRMED;
    let mut record = (prot & 7) as u16;
    if shared { record |= areas::SHARED; } // MAP_SHARED, MAP_SHARED_VALIDATE
    if shared && object.is_some_and(|slot| word(slot + 14 * 8) as i64 & handoff::MAP_WRITABLE == 0) { record |= areas::READ_ONLY; }
    if backed { record |= areas::BACKED; }
    if large { record |= areas::TENTATIVE; }
    let offset = if flags & 0x20 == 0 { offset } else { 0 };
    let mut record = Area::new(va, va + pages * PAGE, record, named, offset);
    let confirm = [NOTIFY, NOTE_MAPPED, va, 0];
    let Some(slot) = slot else {
        areas::insert(&mut g.areas, record);
        if !backed { return token.reply_and_receive(va, &[[UNMAP, va, pages, 0]]) }
        let ops = [reserve(va, pages, protection(prot)), confirm];
        return token.reply_and_receive(va, if large { &ops } else { &ops[..1] })
    };
    let (ops, data) = (ops(), file());
    ops.n = 0;
    if object.is_some() {
        record.object = word(slot + 48) as u32 as u16 + 1;
        ops.list[0] = [UNMAP, va, pages, 0];
        ops.n = 1;
        let mut at = va;
        for run in 0..word(slot + 64) {
            let [from, count] = [0, 8].map(|i| word(slot + HEAD + 16 * run + i));
            if ops.push([SHARE | protection(prot) << 32, at, count, SHARED_BASE + from]).is_err() { return fail(ENOMEM) }
            at += count * PAGE;
        }
        if ops.push(release.unwrap()).is_err() { return fail(ENOMEM) }
        areas::insert(&mut g.areas, record);
        return token.reply_and_receive(va, &ops.list[..ops.n])
    }
    staged_file(data, slot, 0, word(slot + 56), word(slot + 64));
    if !cgroup::check_map(req.group, pages * PAGE) {
        let _ = ops.push(release.unwrap());
        return signal::kill(token, signal::SIGKILL)
    }
    if ops.push(map(va, pages, protection(prot))).is_err() || data.fill(ops, va, 0, data.size).is_err()
        || ops.push(release.unwrap()).is_err() || large && ops.push(confirm).is_err() {
        return fail(ENOMEM)
    }
    areas::insert(&mut g.areas, record);
    token.reply_and_receive(va, &ops.list[..ops.n])
}

// The page-aligned range a call names, or the error Linux gives.
fn range(address: usize, len: usize) -> Result<usize, usize> {
    if address % PAGE != 0 { return Err(EINVAL) }
    address.checked_add(len).and_then(|end| end.checked_next_multiple_of(PAGE)).filter(|&end| end <= STACK_TOP)
        .ok_or(EINVAL)
}

fn munmap(req: Request, address: usize, len: usize) -> Message {
    let end = match range(address, len) {
        Ok(end) if end > address => end,
        _ => return req.token.reply_and_receive(EINVAL, &[]),
    };
    let Some(g) = group(req.group).filter(|_| areas::room(1)) else { return req.token.reply_and_receive(ENOMEM, &[]) };
    areas::remove(&mut g.areas, address, end);
    req.token.reply_and_receive(0, &[[UNMAP, address, (end - address) / PAGE, 0]])
}

fn mremap(req: Request, old_addr: usize, old_size: usize, new_size: usize, flags: usize, new_addr: usize) -> Message {
    const MAYMOVE: usize = 1;
    const FIXED: usize = 2;
    let token = req.token;
    if old_addr % PAGE != 0 || old_size == 0 || new_size == 0 || flags & !(MAYMOVE | FIXED) != 0
        || flags & FIXED != 0 && flags & MAYMOVE == 0 {
        return token.reply_and_receive(EINVAL, &[])
    }
    let limit = STACK_TOP - STACK_PAGES * PAGE;
    let Some(old_len) = old_size.checked_next_multiple_of(PAGE) else { return token.reply_and_receive(EINVAL, &[]) };
    let Some(new_len) = new_size.checked_next_multiple_of(PAGE).filter(|&n| n <= limit) else {
        return token.reply_and_receive(ENOMEM, &[])
    };
    let Some(old_end) = old_addr.checked_add(old_len) else { return token.reply_and_receive(EFAULT, &[]) };
    let Some(g) = group(req.group) else { return token.reply_and_receive(ENOMEM, &[]) };
    let Some(&area) = areas::find(g.areas, old_addr).filter(|a| a.start <= old_addr && a.end >= old_end) else {
        return token.reply_and_receive(EFAULT, &[])
    };
    if !areas::room(3) { return token.reply_and_receive(ENOMEM, &[]) }
    let placed = area.file >= 4 || area.object != 0;
    let base_off = if placed { area.offset + (old_addr - area.start) } else { 0 };
    if flags & FIXED == 0 {
        if new_len == old_len { return token.reply_and_receive(old_addr, &[]) }
        if new_len < old_len {
            let cut = old_addr + new_len;
            areas::remove(&mut g.areas, cut, old_end);
            return token.reply_and_receive(old_addr, &[[UNMAP, cut, (old_end - cut) / PAGE, 0]])
        }
        if let Some(grow_end) = old_addr.checked_add(new_len).filter(|&e| e <= limit)
            && !RESERVED.iter().any(|&(l, r)| old_end < r && l < grow_end)
            && !areas::each(g.areas).any(|a| old_end < a.end && a.start < grow_end) {
            let mut grow = Area::new(old_end, grow_end, area.flags & !areas::TENTATIVE, area.file,
                                     if placed { base_off + old_len } else { 0 });
            grow.object = area.object;
            areas::insert(&mut g.areas, grow);
            if area.object == 0 && area.flags & areas::BACKED != 0 {
                let op = reserve(old_end, (grow_end - old_end) / PAGE, protection(area.flags as usize & 7));
                return token.reply_and_receive(old_addr, &[op])
            }
            return token.reply_and_receive(old_addr, &[])
        }
    }
    if flags & MAYMOVE == 0 { return token.reply_and_receive(ENOMEM, &[]) }
    let dest = if flags & FIXED != 0 {
        let Some(end) = new_addr.checked_add(new_len).filter(|&e| new_addr % PAGE == 0 && e <= limit) else {
            return token.reply_and_receive(EINVAL, &[])
        };
        if RESERVED.iter().any(|&(l, r)| new_addr < r && l < end) || new_addr < old_end && old_addr < end {
            return token.reply_and_receive(EINVAL, &[])
        }
        new_addr
    } else {
        let va = areas::room_for(g.areas, g.mmap_next, new_len);
        let Some(next) = va.checked_add(new_len + PAGE).filter(|&e| e <= limit) else {
            return token.reply_and_receive(ENOMEM, &[])
        };
        g.mmap_next = next;
        va
    };
    let mut moved = Area::new(dest, dest + new_len, area.flags & !areas::TENTATIVE, area.file, base_off);
    moved.object = area.object;
    let ops = ops();
    ops.n = 0;
    if area.object != 0 {
        let _ = ops.push([UNMAP, old_addr, old_len / PAGE, 0]);
        if flags & FIXED != 0 { let _ = ops.push([UNMAP, dest, new_len / PAGE, 0]); }
    } else {
        let copy_len = old_len.min(new_len);
        let _ = ops.push([load::REMAP, dest, copy_len / PAGE, old_addr]);
        if old_len > copy_len {
            let _ = ops.push([UNMAP, old_addr + copy_len, (old_len - copy_len) / PAGE, 0]);
        }
        if new_len > copy_len {
            if area.flags & areas::BACKED != 0 {
                let _ = ops.push(reserve(dest + copy_len, (new_len - copy_len) / PAGE, protection(area.flags as usize & 7)));
            } else if flags & FIXED != 0 {
                let _ = ops.push([UNMAP, dest + copy_len, (new_len - copy_len) / PAGE, 0]);
            }
        }
    }
    areas::insert(&mut g.areas, moved);
    areas::remove(&mut g.areas, old_addr, old_end);
    token.reply_and_receive(dest, &ops.list[..ops.n])
}

// Unlike Linux, a range with a hole in it changes nothing before the hole.
fn mprotect(req: Request, address: usize, len: usize, prot: usize) -> Message {
    let token = req.token;
    let end = match range(address, len) {
        Ok(end) => end,
        Err(_) if address % PAGE == 0 => return token.reply_and_receive(ENOMEM, &[]),
        Err(error) => return token.reply_and_receive(error, &[]),
    };
    if prot & !7 != 0 { return token.reply_and_receive(EINVAL, &[]) }
    if end == address { return token.reply_and_receive(0, &[]) }
    let Some(g) = group(req.group).filter(|g| areas::room(2) && areas::covered(g.areas, address, end)) else {
        return token.reply_and_receive(ENOMEM, &[])
    };
    let denied = |area: &Area| area.flags & areas::READ_ONLY != 0 && area.end > address && area.start < end;
    if prot & 2 != 0 && areas::each(g.areas).any(denied) { return token.reply_and_receive(EACCES, &[]) }
    if prot & 2 != 0 {
        let private_obj = |area: &Area| area.object != 0 && area.flags & areas::SHARED == 0 && area.end > address && area.start < end;
        if let Some(area) = areas::each(g.areas).find(|a| private_obj(a)) {
            let from = area.start.max(address);
            let to = area.end.min(end).min(from + crate::limits::memory::FAULT_PAGES as usize * PAGE);
            let count = (to - from) / PAGE;
            if !cgroup::check_map(req.group, count * PAGE) {
                return signal::kill(token, signal::SIGKILL)
            }
            let e = area.object as usize - 1;
            let index = (area.offset + (from - area.start)) / PAGE;
            let old_access = protection(area.flags as usize & 7);
            areas::detach_object(g.areas, from, to);
            let word = handoff::PAGE_IN | areas::copy_private(req.tid, from, e, index, count, old_access);
            return token.forward_with(word)
        }
    }
    let pages = (end - address) / PAGE;
    let unbacked = |area: &Area| area.flags & areas::BACKED == 0 && area.end > address && area.start < end;
    if prot == 0 || !areas::each(g.areas).any(unbacked) {
        areas::protect(g.areas, address, end, prot as u16, |_| ());
        return token.reply_and_receive(0, &[[PROTECT | protection(prot) << 32, address, pages, 0]])
    }
    // Reserved ranges get their pages now.
    let ops = ops();
    if areas::each(g.areas).filter(|&a| unbacked(a)).count() >= ops.list.len() { return token.reply_and_receive(ENOMEM, &[]) }
    ops.list[0] = [PROTECT | protection(prot) << 32, address, pages, 0];
    ops.n = 1;
    areas::protect(g.areas, address, end, prot as u16, |area| if area.flags & areas::BACKED == 0 {
        ops.list[ops.n] = reserve(area.start, (area.end - area.start) / PAGE, protection(prot));
        ops.n += 1;
    });
    token.reply_and_receive(0, &ops.list[..ops.n])
}

// The VFS writes shared mappings back before it passes msync on.
fn msync(req: &Request, address: usize, len: usize, flags: usize) -> usize {
    if flags & !7 != 0 || flags & 5 == 5 { return EINVAL }
    match range(address, len) {
        Ok(end) if group(req.group).is_some_and(|g| areas::covered(g.areas, address, end)) => 0,
        Err(_) if address % PAGE != 0 => EINVAL,
        _ => ENOMEM,
    }
}

// Advice changes nothing but MADV_DONTNEED, which gives private anonymous
// memory back and leaves zeroes. Shared pages stay with their object.
// Private copies of files have nothing to be read again from.
fn madvise(req: Request, address: usize, len: usize, advice: usize) -> Message {
    let token = req.token;
    let end = match range(address, len) {
        Ok(end) => end,
        Err(error) => return token.reply_and_receive(error, &[]),
    };
    if !matches!(advice, 0..=4 | 8..=21) { return token.reply_and_receive(EINVAL, &[]) }
    let Some(g) = group(req.group) else { return token.reply_and_receive(ENOMEM, &[]) };
    if !areas::covered(g.areas, address, end) { return token.reply_and_receive(ENOMEM, &[]) }
    if advice != 4 { return token.reply_and_receive(0, &[]) }
    let ops = ops();
    ops.n = 0;
    for area in areas::each(g.areas).filter(|a| a.end > address && a.start < end) {
        if area.flags & areas::BACKED == 0 || area.object != 0 { continue }
        if area.file > areas::STACK { return token.reply_and_receive(EINVAL, &[]) }
        let (from, to) = (area.start.max(address), area.end.min(end));
        if ops.push(reserve(from, (to - from) / PAGE, protection(area.flags as usize & 7))).is_err() {
            return token.reply_and_receive(ENOMEM, &[])
        }
    }
    token.reply_and_receive(0, &ops.list[..ops.n])
}

// Has the VFS map the page of a shared mapping that a fault or a copy
// missed, if the mapping allows the access. A call starts over after that.
// Returns the handoff word and whether the fault should charge memory.max.
fn page_in(req: &Request, address: usize, write: bool, execute: bool) -> Option<(usize, bool)> {
    let groups = unsafe { &*(&raw const GROUPS) };
    let g = groups.iter().find(|g| g.id == req.group)?;
    let area = areas::find(g.areas, address).filter(|a| a.object != 0)?;
    let access = area.flags as usize & 7;
    if access == 0 || write && access & 2 == 0 || execute && access & 4 == 0 { return None }
    let charge = area.file <= areas::STACK || area.flags & areas::WRITE != 0;
    Some((handoff::PAGE_IN | areas::page_in(req.tid, area, address, protection(access)), charge))
}

fn reserved_fault(group_id: usize, address: usize, write: bool, execute: bool) -> bool {
    let groups = unsafe { &*(&raw const GROUPS) };
    let Some(g) = groups.iter().find(|g| g.id == group_id) else { return false };
    let Some(area) = areas::find(g.areas, address) else { return false };
    if area.object != 0 || area.flags & areas::BACKED == 0 { return false }
    let access = area.flags as usize & 7;
    access != 0 && (!write || access & 2 != 0) && (!execute || access & 4 != 0)
}

pub fn resident_bytes(id: usize) -> usize {
    let groups = unsafe { &*(&raw const GROUPS) };
    let Some(g) = groups.iter().find(|g| g.id == id) else { return 0 };
    let mut total = 0usize;
    for area in areas::each(g.areas) {
        // Clean read-only file mappings (such as eagerly-copied ELF text) are
        // reclaimable on Linux; charge anonymous and writable memory.
        if area.file > areas::STACK && area.flags & 2 == 0 { continue }
        total = total.saturating_add(abi::resident(id, area.start, (area.end - area.start) / PAGE) * PAGE);
    }
    total
}

fn shared_fault(req: Request) -> Message {
    let [esr, address, ..] = req.args;
    // A page that is not there (a translation fault), for data or code.
    if matches!(esr >> 26, 0x20 | 0x24) && esr & 0x3c == 4 {
        let write = esr >> 26 == 0x24 && esr & 0x40 != 0;
        let execute = esr >> 26 == 0x20;
        if let Some((word, charge)) = page_in(&req, address, write, execute) {
            if charge && !cgroup::check_map(req.group, PAGE) {
                return signal::kill(req.token, signal::SIGKILL)
            }
            return req.token.forward_with(word)
        }
        if reserved_fault(req.group, address, write, execute) {
            if cgroup::charge_fault(req.group) {
                let mut ctx = [0u8; abi::CONTEXT_BYTES];
                let x0 = if req.token.context(&mut ctx) { usize::from_le_bytes(ctx[..8].try_into().unwrap()) } else { 0 };
                return req.token.reply_and_receive(x0, &[])
            }
            return signal::kill(req.token, signal::SIGKILL)
        }
    }
    signal::fault(req)
}

// Answers a call, unless it failed for want of a shared mapping's page.
pub fn faulted(req: Request, result: usize) -> Message {
    if result == EFAULT && let Some((address, write)) = req.token.missing()
        && let Some((word, _)) = page_in(&req, address, write, false) {
        return req.token.forward_with(word)
    }
    req.token.reply_and_receive(result, &[])
}

// The same for a call the VFS could not copy for.
pub fn copy_fault(req: Request) -> Message {
    let address = req.handoff & (handoff::COPY_WRITE - 1);
    match page_in(&req, address, req.handoff & handoff::COPY_WRITE != 0, false) {
        Some((word, _)) => req.token.forward_with(word),
        None => req.token.reply_and_receive(EFAULT, &[]),
    }
}

pub fn no_page(req: Request) -> Message {
    if req.number == FAULTED { signal::fault(req) } else { req.token.reply_and_receive(EFAULT, &[]) }
}

// Tells the VFS of objects no area maps any more. The replies that took
// their pages from the last process have been applied by now.
pub fn release_objects() {
    if areas::unused() && !handoff::flag(WINDOW + handoff::RELEASED, true) { abi::post([0, handoff::NOTE_OBJECTS, 0, 0]); }
}

// What names a futex: its process and address, or in shared memory, which
// other processes may have elsewhere, the object and the offset in it. No
// thread group has an ID this high.
pub fn futex_key(id: usize, address: usize) -> (usize, usize) {
    let groups = unsafe { &*(&raw const GROUPS) };
    let area = groups.iter().find(|g| g.id == id).and_then(|g| areas::find(g.areas, address))
        .filter(|a| a.object != 0 && a.flags & areas::SHARED != 0);
    area.map_or((id, address), |a| (1 << 63 | a.object as usize, a.offset + (address - a.start)))
}

// NOTE_MAPPED.
pub fn mapped(id: usize, address: usize) {
    let groups = unsafe { &*(&raw const GROUPS) };
    if let Some(g) = groups.iter().find(|g| g.id == id) { areas::confirm(g.areas, address); }
}

// Writes a process's areas for the dispatcher: start, end, offset, flags
// (areas.rs), device, inode and name length as words, then the name padded
// to a word. Returns the bytes they take, which may be more than fit.
pub fn export(id: usize, token: abi::Token, address: usize, room: usize) -> usize {
    let groups = unsafe { &*(&raw const GROUPS) };
    let Some(g) = groups.iter().find(|g| g.id == id) else { return 0 };
    let mut at = 0;
    for area in areas::each(g.areas).filter(|a| a.flags & areas::TENTATIVE == 0) {
        let name = area.name();
        let [dev, ino] = area.identity();
        let flags = (area.flags & !areas::READ_ONLY) as usize;
        let resident = abi::resident(id, area.start, (area.end - area.start) / PAGE) * PAGE;
        let words = [area.start, area.end, area.offset, flags, dev, ino, resident, name.len()].map(usize::to_le_bytes);
        let size = words.as_flattened().len() + name.len().next_multiple_of(8);
        if at + size <= room && !(token.write(address + at, words.as_flattened())
            && (name.is_empty() || token.write(address + at + words.as_flattened().len(), name))) {
            return EFAULT
        }
        at += size;
    }
    at
}

// The record of a file the VFS staged: the first (an mmap's or a program)
// or the second (its loader). See Vfs::stage_identity.
// The path the VFS gave a staged file.
fn mapped_path(slot: usize, which: usize) -> &'static [u8] {
    let path = slot + if which == 0 { 3 * 4096 } else { 2 * 4096 };
    let path = unsafe { core::slice::from_raw_parts(path as *const u8, 4096) };
    let len = path.iter().position(|&b| b == 0).unwrap_or(path.len());
    &path[..len]
}

fn mapped_file(slot: usize, which: usize) -> Option<u16> {
    areas::file(word(slot + (16 + 2 * which) * 8), word(slot + (17 + 2 * which) * 8), mapped_path(slot, which))
}

pub fn metadata(handoff: usize) -> Result<handoff::Metadata, usize> {
    let slot = staged(handoff, handoff::STAGE_STAT)?;
    Ok(core::array::from_fn(|i| word(slot + (16 + i) * 8) as u64))
}

// The staging slot of a call the guest VFS staged as `kind`. Err(ENOENT)
// when it staged nothing, Err(EAGAIN) when the slot holds another call.
fn staged(handoff: usize, kind: i64) -> Result<usize, usize> {
    let c = handoff;
    if c >> 48 != TAG || c >> 47 & 1 == 0 { return Err(ENOENT) }
    let slot = WINDOW + SLOT_OFFSET + (c & 4095) * SLOT_SIZE;
    let head = unsafe { &*(slot as *const [i64; 32]) };
    if head[15] as u32 as usize != c >> 12 & 0xffff_ffff || head[0] & kind == 0 { return Err(EAGAIN) }
    Ok(slot)
}

// A file of `size` bytes in the slot's runs [first, first + count).
fn staged_file(file: &mut File, slot: usize, first: usize, size: usize, count: usize) -> bool {
    file.reset(size);
    (first..first + count).all(|i| {
        let run = slot + HEAD + 16 * i;
        first + count <= RUNS && file.add(WINDOW + word(run), word(run + 8) * PAGE)
    })
}

// A sparse ELF file staged with file-page indices in each run's low 32 bits
// and page counts in the high 32 bits, backed by VFS cache object `key`.
fn staged_sparse_file(file: &mut File, slot: usize, first: usize, size: usize, count: usize, key: usize) -> bool {
    file.reset(size);
    file.object = key as u32 as u16 + 1;
    (first..first + count).all(|i| {
        let run = slot + HEAD + 16 * i;
        let span = word(run + 8);
        let page_index = span & 0xffff_ffff;
        let pages = span >> 32;
        first + count <= RUNS && file.add_at(page_index * PAGE, WINDOW + word(run), pages * PAGE)
    })
}


const CLONE_VM: usize = 0x100;
const CLONE_FS: usize = 0x200;
const CLONE_FILES: usize = 0x400;
const CLONE_SIGHAND: usize = 0x800;
const CLONE_THREAD: usize = 0x10000;
const CLONE_SYSVSEM: usize = 0x40000;
const CLONE_SETTLS: usize = 0x80000;
const CLONE_PARENT_SETTID: usize = 0x100000;
const CLONE_CHILD_CLEARTID: usize = 0x200000;
const CLONE_DETACHED: usize = 0x400000;
const CLONE_CHILD_SETTID: usize = 0x1000000;
const THREAD: usize = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;
const THREAD_EXTRAS: usize = CLONE_SYSVSEM | CLONE_SETTLS | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID
    | CLONE_DETACHED | CLONE_CHILD_SETTID;

// clone(flags, stack, parent_tid, tls, child_tid) of a thread, as
// pthread_create makes one: the kernel reserved its ID, and SPAWN starts
// it on the caller's address space with the stack and thread pointer.
// Without CLONE_THREAD it forks.
fn clone(req: Request, flags: usize, stack: usize, parent_tid: usize, tls: usize, child_tid: usize) -> Message {
    let token = req.token;
    if !cgroup::check_pids(req.group) { return token.reply_and_receive(EAGAIN, &[]) }
    if flags & CLONE_THREAD == 0 { return fork(req, flags, stack, parent_tid, tls, child_tid) }
    if flags & THREAD != THREAD || flags & 0xff != 0 || flags & !(THREAD | THREAD_EXTRAS) != 0 {
        return token.reply_and_receive(ENOSYS, &[])
    }
    let tid = req.reserved;
    if tid == 0 { return token.reply_and_receive(EAGAIN, &[]) }
    let space = pids::of(req.group);
    let Some(numbers) = pids::assign(tid, space) else { return token.reply_and_receive(EAGAIN, &[]) };
    let number = pids::local(space, tid);
    let id = (number as u32).to_le_bytes();
    if flags & CLONE_PARENT_SETTID != 0 && !token.write(parent_tid, &id)
        || flags & CLONE_CHILD_SETTID != 0 && !token.write(child_tid, &id) {
        pids::forget(tid);
        return token.reply_and_receive(EFAULT, &[])
    }
    if flags & CLONE_CHILD_CLEARTID != 0 && !set_clear(tid, req.group, child_tid) {
        pids::forget(tid);
        return token.reply_and_receive(EAGAIN, &[])
    }
    if !signal::cloned(req.tid, tid, req.group) {
        set_clear(tid, req.group, 0);
        pids::forget(tid);
        return token.reply_and_receive(EAGAIN, &[])
    }
    if !delegate::cloned(req.group, req.tid, tid, numbers) {
        signal::thread_exited(tid);
        set_clear(tid, req.group, 0);
        pids::forget(tid);
        return token.reply_and_receive(EAGAIN, &[])
    }
    let tls_flag = if flags & CLONE_SETTLS != 0 { SET_TLS } else { 0 };
    token.reply_and_receive(number, &[[SPAWN | tls_flag << 32, stack, tls, 0]])
}

// The child's thread ID word, and what the parent had there, as the bytes
// of the fills that put it only in the child.
static mut CHILD_TID: [[u8; 4]; 2] = [[0; 4]; 2];

// fork, vfork and posix_spawn's clone. The kernel reserved the child's ID
// and FORK starts it on a copy of the caller's address space, with x0 zero
// and the stack and thread pointer as asked. The child gets its own PID as
// its binding. A vfork's child gets a copy too, and its parent waits at its
// next check until the child execs or exits.
fn fork(req: Request, flags: usize, stack: usize, parent_tid: usize, tls: usize, child_tid: usize) -> Message {
    let token = req.token;
    let table = processes();
    if let Some(error) = process::unsupported(flags, delegate::fork_namespaces(req.group), table.ids(req.group)[1]) { return token.reply_and_receive(error, &[]) }
    let pid = req.reserved;
    if pid == 0 { return token.reply_and_receive(EAGAIN, &[]) }
    let family = if flags & process::CLONE_PARENT != 0 { table.parent(req.group) } else { req.group };
    if family == 0 || family != req.group && pids::is_init(req.group) { return token.reply_and_receive(EINVAL, &[]) }
    let mut space = table.nested(req.group);
    if flags & process::CLONE_NEWPID != 0 {
        space = pids::create(space, |id| table.nests(id));
        if space == 0 { return token.reply_and_receive(ENOSPC, &[]) }
    }
    // None once the namespace's first process has exited.
    let Some(numbers) = pids::assign(pid, space) else { return token.reply_and_receive(ENOMEM, &[]) };
    let message = start(req, flags, stack, parent_tid, tls, child_tid, family, space, numbers);
    if !table.known(pid) { pids::forget(pid); }
    message
}

// The rest of a fork, once the child has its numbers.
fn start(req: Request, flags: usize, stack: usize, parent_tid: usize, tls: usize, child_tid: usize,
         family: usize, space: u32, numbers: [u32; pids::LEVELS]) -> Message {
    let (token, pid) = (req.token, req.reserved);
    let seen = pids::local(pids::of(req.group), pid);
    let own = pids::local(space, pid);
    if flags & CLONE_PARENT_SETTID != 0 && !token.write(parent_tid, &(seen as u32).to_le_bytes()) {
        return token.reply_and_receive(EFAULT, &[])
    }
    // The child's word is set in the parent's memory just before the copy
    // and put back just after it.
    let ids = unsafe { &mut *(&raw mut CHILD_TID) };
    if flags & CLONE_CHILD_SETTID != 0 {
        ids[0] = (own as u32).to_le_bytes();
        if !token.read(child_tid, &mut ids[1]) { return token.reply_and_receive(EFAULT, &[]) }
    }
    let Some(parent) = group(req.group).map(|g| *g) else { return token.reply_and_receive(ENOMEM, &[]) };
    let Some(child) = group(pid) else { return token.reply_and_receive(EAGAIN, &[]) };
    let Some(areas) = areas::copy(parent.areas) else {
        child.id = 0;
        return token.reply_and_receive(EAGAIN, &[])
    };
    *child = Group { id: pid, areas, ..parent };
    let (table, vfork) = (processes(), flags & process::CLONE_VFORK != 0);
    if !table.add(pid, req.group, family, space) || vfork && !table.add_vfork(pid, req.tid, req.group, seen)
        || flags & CLONE_CHILD_CLEARTID != 0 && !set_clear(pid, pid, child_tid)
        || !signal::forked(req.tid, req.group, pid) || !delegate::forked(req.group, req.tid, pid, flags, space, numbers) {
        exited(pid, usize::MAX);
        return token.reply_and_receive(EAGAIN, &[])
    }
    cgroup::forked(req.group, pid);
    let mut fork_flags = if vfork { VFORK_WAIT } else { 0 };
    if flags & CLONE_SETTLS != 0 { fork_flags |= SET_TLS; }
    let fork = [FORK | fork_flags << 32, stack, tls, 0];
    let context = [CONTEXT, pid, own, 0];
    // The VFS gives the child its copy of the mounts, or its own network,
    // right after the copy of its descriptors, before it runs. The dispatcher
    // names them alike.
    let (mounts, net) = (flags & process::CLONE_NEWNS != 0, flags & process::CLONE_NEWNET != 0);
    let id = if mounts { handoff::MOUNTS_OF + pid } else { 0 };
    let spaces = [NOTIFY_SECOND | id << 32, if net { handoff::NOTE_NET } else { handoff::NOTE_NS }, pid, 0];
    let separate = mounts || net;
    if flags & CLONE_CHILD_SETTID != 0 {
        let (set, old) = (ids[0].as_ptr() as usize, ids[1].as_ptr() as usize);
        let ops = [load::fill(child_tid, 4, set), fork, load::fill(child_tid, 4, old), context, spaces];
        token.reply_and_receive(seen, &ops[..if separate { 5 } else { 4 }])
    } else {
        token.reply_and_receive(seen, &[fork, context, spaces][..if separate { 3 } else { 2 }])
    }
}

// A leaving thread's clear address gets zero and one futex wake, which is
// how pthread_join and musl's thread list lock learn that it is gone.
fn exit(req: &Request) -> usize {
    delegate::thread_exited(req.tid);
    signal::thread_exited(req.tid);
    if req.tid != req.group { pids::forget(req.tid); }
    let Some(t) = clears().iter_mut().find(|t| t.tid == req.tid) else { return 0 };
    let address = t.clear;
    t.tid = 0;
    if req.token.write(address, &[0; 4]) {
        let (group, key) = futex_key(req.group, address);
        unsafe { (*(&raw mut crate::futex::FUTEXES)).wake(group, key, 1, u32::MAX); }
    }
    0
}

// Where an app named by a guest path starts: it calls execve(path, argv,
// envp) with the words below its stack, so the guest VFS finds and stages
// the program as for any exec. If that fails it writes the message those
// words name to stderr and exits with status 127. Its page goes away with
// the rest of the stub's address space.
global_asm!(r#"
    .section .text.exec_stub,"ax"
    .balign 4
    .global exec_stub
exec_stub:
    ldp x0, x1, [sp]
    ldr x2, [sp, #16]
    mov x8, #221
    svc #0
    mov x0, #2
    ldp x1, x2, [sp, #24]
    mov x8, #64
    svc #0
    mov x0, #127
    mov x8, #94
    svc #0
    .global exec_stub_end
exec_stub_end:
"#);
unsafe extern "C" {
    static exec_stub: u8;
    static exec_stub_end: u8;
}
const STUB: usize = 0x10_0000;
// The most areas two programs' segments, a stack and the stub take.
const EXEC_AREAS: usize = 300;

static mut FILE: File = File::new(0);
static mut INTERP: File = File::new(0);

fn ops() -> &'static mut load::Ops { unsafe { &mut *(&raw mut load::OPS) } }
fn strings() -> &'static mut load::Strings { unsafe { &mut *(&raw mut load::STRINGS) } }
fn file() -> &'static mut File { unsafe { &mut *(&raw mut FILE) } }
fn interp() -> &'static mut File { unsafe { &mut *(&raw mut INTERP) } }

// The first check of an app the kernel launched: x0 is its catalog name
// address, which the runner's table maps to its file or guest path, its
// arguments and its environment.
fn launch(req: Request) -> Message {
    let kill = |token: abi::Token| token.reply_and_receive(0, &[[KILL, 9, 0, 0]]);
    if !random::seed(WINDOW + SEED) {
        let [wall, counter] = [word(WINDOW + WALL), word(WINDOW + WALL + 8)];
        unsafe {
            STARTED = nanoseconds(counter);
            WALL_OFFSET = (wall as u64).wrapping_sub(STARTED as u64);
        }
    }
    let count = word(WINDOW);
    let Some(entry) = (0..count).map(|i| WINDOW + 16 + 80 * i).find(|&e| word(e) == req.args[0]) else {
        return kill(req.token)
    };
    let [file_at, size, args, args_size, argc, env, env_size, envc, flags] =
        [1, 2, 3, 4, 5, 6, 7, 8, 9].map(|i| word(entry + 8 * i));
    let window = |offset: usize, len: usize| unsafe { core::slice::from_raw_parts((WINDOW + offset) as *const u8, len) };
    let (ops, strings) = (ops(), strings());
    ops.n = 1; // ops[0] becomes the exec once the stack is built.
    areas::clear(areas::staged());
    if !areas::room(EXEC_AREAS) { return kill(req.token) }
    strings.clear();
    if !strings.block(window(args, args_size), argc) || !strings.block(window(env, env_size), envc) {
        return kill(req.token)
    }
    // The catalog may request automatic installation for the initial app.
    // In scoped mode it retains the uninstalled grant instead.
    if flags & 2 != 0 && !crate::pipeline::automatic(&req) {return kill(req.token)}
    let guest = flags & 1 != 0;
    let program = if guest {
        let path = window(file_at, size);
        if !strings.add(&[path]) || !strings.add(&[b"nano: cannot execute ", path, b"\n"]) { return kill(req.token) }
        Loaded { entry: STUB, phdr: 0, phnum: 0, end: STUB + PAGE, interp: false, bias: 0 }
    } else {
        let image = file();
        image.reset(size);
        image.add(WINDOW + file_at, size);
        let name = window(args, args_size).split(|&b| b == 0).next().unwrap_or(b"");
        let Some(name) = areas::file(0, 0, name) else { return kill(req.token) };
        match load::load(image, ops, load::PIE_BASE, name) {
            Ok(program) if program.interp => {
                abi::log(b"nano: dynamically linked programs run from guest volumes\n");
                return kill(req.token)
            }
            Ok(program) => program,
            Err(why) => {
                abi::log(b"nano: ");
                abi::log(why);
                abi::log(b"\n");
                return kill(req.token)
            }
        }
    };
    let below = if guest { 5 } else { 0 };
    let execfn = if guest { argc + envc } else { 0 };
    let Some((stack, pointers)) = load::stack(ops, strings, argc, envc, &program, 0, execfn, random::words(), below) else {
        return kill(req.token)
    };
    let mut sp = stack.sp;
    if guest {
        let (code, end) = (&raw const exec_stub as usize, &raw const exec_stub_end as usize);
        let message = pointers[argc + envc + 1];
        let words = [pointers[argc + envc], stack.sp + 8, stack.sp + 8 * (argc + 2), message,
                     size + 22];
        words.iter().enumerate().for_each(|(i, &w)| load::below(&stack, i, w));
        sp = stack.low;
        if ops.push(map(STUB, 1, 5)).is_err() || ops.push(load::fill(STUB, end - code, code)).is_err() {
            return kill(req.token)
        }
        areas::insert(areas::staged(), Area::new(STUB, STUB + PAGE, 5 | areas::BACKED, areas::ANONYMOUS, 0));
    }
    if ops.push([CONTEXT, req.group, req.group, 0]).is_err() || begin(req.group, program.entry, program.end, sp, None).is_err()
        || !processes().launched(req.group) || !signal::launched(req.group) {
        return kill(req.token)
    }
    unsafe { ACTIVE = true; }
    req.token.reply_and_receive(0, &ops.list[..ops.n])
}

// execve and execveat. The guest VFS resolved the path and staged the
// file's pages, and its loader's after them if it names one on a guest
// volume; a path no volume holds arrives unstaged.
fn execve(req: Request, path: usize, argv: usize, envp: usize) -> Message {
    let token = req.token;
    let slot = match staged(req.handoff, STAGE_EXEC) {
        Ok(slot) => slot,
        Err(error) => return token.reply_and_receive(error, &[]),
    };
    let [key, size, count] = [6, 7, 8].map(|i| word(slot + 8 * i));
    let [loader_key, loader_size, loader_count] = [26, 27, 28].map(|i| word(slot + 8 * i));
    // The VFS holds the pages until these notices, after the copies.
    let releases = [[NOTIFY_SECOND | 1 << 32, NOTE_RELEASE, key, 0],
                    [NOTIFY_SECOND | 1 << 32, NOTE_RELEASE, loader_key, 0]];
    let releases = &releases[..if loader_count > 0 { 2 } else { 1 }];
    let fail = |error: usize| { areas::clear(areas::staged()); token.reply_and_receive(error, releases) };
    let (image, loader) = (file(), interp());
    if !staged_sparse_file(image, slot, 0, size, count, key) { return fail(ENOEXEC) }
    // Everything the new stack needs comes from the old address space.
    let (ops, strings) = (ops(), strings());
    ops.n = 1;
    strings.clear();
    areas::clear(areas::staged());
    if !areas::room(EXEC_AREAS) { return fail(ENOMEM) }
    let too_big = |strings: &load::Strings| fail(if strings.full { E2BIG } else { EFAULT });
    // A script's interpreter comes first, with the script for its argument.
    let (block, script) = (word(slot + 29 * 8) as usize, word(slot + 30 * 8) as usize);
    let argc = if script > 0 {
        let block = unsafe { core::slice::from_raw_parts((slot + 4096) as *const u8, block) };
        if !strings.block(block, script) || !program_path(&req, strings, path) { return too_big(strings) }
        let mut first = [0u8; 8];
        if argv != 0 && !token.read(argv, &mut first) { return too_big(strings) }
        let rest = if usize::from_le_bytes(first) == 0 { 0 } else { argv + 8 };
        strings.read_vector(token, rest).map(|n| script + 1 + n)
    } else {
        strings.read_vector(token, argv)
    };
    let Some(argc) = argc else { return too_big(strings) };
    let Some(envc) = strings.read_vector(token, envp) else { return too_big(strings) };
    if !program_path(&req, strings, path) { return too_big(strings) }
    let Some(name) = mapped_file(slot, 0) else { return fail(ENOMEM) };
    let Ok(program) = load::load(image, ops, load::PIE_BASE, name) else { return fail(ENOEXEC) };
    // A dynamically linked program starts in its loader, which finds the
    // program through AT_PHDR and AT_ENTRY and itself through AT_BASE.
    let (entry, base) = if program.interp {
        if loader_count == 0 { return fail(ENOENT) }
        if !staged_sparse_file(loader, slot, count, loader_size, loader_count, loader_key) { return fail(ELIBBAD) }
        let Some(name) = mapped_file(slot, 1) else { return fail(ENOMEM) };
        match load::load(loader, ops, load::INTERP_BASE, name) {
            Ok(l) if !l.interp && l.bias != 0 && l.end <= BRK_BASE => (l.entry, l.bias),
            _ => return fail(ELIBBAD),
        }
    } else {
        (program.entry, 0)
    };
    let Some((stack, _)) = load::stack(ops, strings, argc, envc, &program, base, argc + envc, random::words(), 0) else {
        return fail(E2BIG)
    };
    if releases.iter().any(|&r| ops.push(r).is_err()) { return fail(ENOEXEC) }
    let filtered = signal::policy(req.tid) != 0;
    if filtered && ops.push([0; 4]).is_err() { return fail(ENOEXEC) }
    // The kernel brings the thread back here before the program runs.
    let held = word(slot) as i64 & handoff::STAGE_RIGHTS != 0 && delegate::follows(req.group);
    if held && ops.push([CHECK_IN, 0, 0, 0]).is_err() { return fail(ENOEXEC) }
    if let Err(error) = begin(req.group, entry, program.end, stack.sp, Some((req.tid, strings, argc, mapped_path(slot, 0)))) {
        return fail(error)
    }
    clears().iter_mut().filter(|t| t.group == req.group).for_each(|t| t.tid = 0);
    processes().released(req.group);
    signal::executed(req.tid, req.group);
    // Alone now, whatever policies other threads had.
    if held { signal::hold(req.group); }
    if filtered { ops.list[ops.n - 1 - held as usize] = seccomp::subscribe(req.group, req.group); }
    if !delegate::follows(req.group) { return token.reply_and_receive(0, &ops.list[..ops.n]) }
    token.reply(0, &ops.list[..ops.n]);
    delegate::announce(req.group);
    abi::receive()
}

// Adds the path a program was started by. One from a descriptor goes by
// the descriptor's name, so that a script's interpreter can open it.
fn program_path(req: &Request, strings: &mut load::Strings, path: usize) -> bool {
    let mut first = [0u8; 1];
    let fd = req.args[0] as i32;
    if req.number != 281 || fd < 0 || !req.token.read(path, &mut first) || first[0] == b'/' { return strings.read(req.token, path) }
    let mut digits = [0u8; 10];
    let (mut at, mut left) = (digits.len(), fd);
    while at == digits.len() || left > 0 {
        at -= 1;
        digits[at] = b'0' + (left % 10) as u8;
        left /= 10;
    }
    if first[0] == 0 { return strings.add(&[b"/dev/fd/", &digits[at..]]) }
    strings.prefix(&[b"/dev/fd/", &digits[at..], b"/"]) && strings.read(req.token, path)
}

// Starts the group's new program: the exec goes first, and the break
// starts over above it.
fn begin(id: usize, entry: usize, end: usize, sp: usize, exec: Option<(usize, &load::Strings, usize, &[u8])>) -> Result<(), usize> {
    let g = group(id).ok_or(ENOEXEC)?;
    if end > BRK_BASE { return Err(ENOEXEC) }
    if let Some((tid, strings, argc, exe)) = exec {
        if !delegate::executed(id, tid, strings, argc, exe) { return Err(EAGAIN) }
    }
    areas::clear(&mut g.areas);
    let areas = core::mem::take(areas::staged());
    *g = Group { id, brk_start: BRK_BASE, brk: BRK_BASE, brk_mapped: BRK_BASE, mmap_next: MMAP_BASE, areas };
    cgroup::started(id);
    ops().list[0] = [load::EXEC, entry, sp, 0];
    Ok(())
}
