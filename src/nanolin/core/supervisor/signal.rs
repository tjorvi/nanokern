// Signals when the server runs alone. Each process has its actions and a
// process-directed pending set, and each thread its mask, its own pending
// set and its alternate stack. Sending a signal records it and asks the
// kernel to hand a thread that can take it back to this server (a nudge):
// one running or ready makes a check call before it next enters EL0, and
// one waiting in a call has its wait end, here or in the guest VFS, which
// passes the call on as interrupted. Either way the reply acts on the
// signal: it ends the process for a default action that terminates, or
// builds a Linux arm64 signal frame on the thread's stack and points the
// thread's saved registers at the handler. rt_sigreturn undoes the frame.
use crate::abi::{self, Message, Request, Token, CONTEXT_BYTES};
use crate::process::processes;
use crate::pids;
use crate::abi::events::{CHECK, TIMER};
use core::arch::asm;
use core::sync::atomic::{fence, Ordering::{Acquire, Release, SeqCst}};

const EPERM: usize = (-1isize) as usize;
const ESRCH: usize = (-3isize) as usize;
const EINTR: usize = (-4isize) as usize;
const EAGAIN: usize = (-11isize) as usize;
const ENOMEM: usize = (-12isize) as usize;
const EFAULT: usize = (-14isize) as usize;
const EINVAL: usize = (-22isize) as usize;

pub const SIGKILL: usize = 9;
const SIGILL: usize = 4;
const SIGTRAP: usize = 5;
const SIGBUS: usize = 7;
const SIGFPE: usize = 8;
const SIGSEGV: usize = 11;
pub const SIGPIPE: usize = 13;
pub const SIGCHLD: usize = 17;
pub const SIGCONT: usize = 18;
const SIGSTOP: usize = 19;
pub const CLD_STOPPED: i32 = 5;
pub const CLD_CONTINUED: i32 = 6;
const SA_NOCLDSTOP: usize = 1;
const SIGNALS: usize = 64;

const fn bit(sig: usize) -> u64 { 1 << (sig - 1) }
const UNBLOCKABLE: u64 = bit(SIGKILL) | bit(SIGSTOP);
const IGNORED_BY_DEFAULT: u64 = bit(SIGCHLD) | bit(SIGCONT) | bit(23) | bit(28);
fn stops(sig: usize) -> bool { (SIGSTOP..=22).contains(&sig) }
// Raised by the thread's own instruction: taken before any other.
const SYNCHRONOUS: u64 = bit(SIGSEGV) | bit(SIGBUS) | bit(SIGILL) | bit(SIGTRAP) | bit(SIGFPE);

const SIG_DFL: usize = 0;
const SIG_IGN: usize = 1;
pub const SA_NOCLDWAIT: usize = 2;
const SA_RESTORER: usize = 0x0400_0000;
const SA_ONSTACK: usize = 0x0800_0000;
const SA_RESTART: usize = 0x1000_0000;
const SA_NODEFER: usize = 0x4000_0000;
const SA_RESETHAND: usize = 0x8000_0000;

const SS_ONSTACK: u32 = 1;
const SS_DISABLE: u32 = 2;
const SS_AUTODISARM: u32 = 1 << 31;
const MINSIGSTKSZ: usize = 5120;

// siginfo codes.
const SI_USER: i32 = 0;
const SI_TKILL: i32 = -6;
pub const CLD_EXITED: i32 = 1;
pub const CLD_KILLED: i32 = 2;

// What a sender attaches: si_code, then the words at bytes 16 and 24 of
// siginfo (the sender's PID and UID, a child's PID and status, a fault's
// address, or a queued value).
#[derive(Clone, Copy)]
pub struct Info { pub code: i32, pub words: [u64; 2] }

impl Info {
    // From one process to another, which may know it by another number.
    pub fn from(code: i32, pid: usize, to: usize) -> Info {
        let uid = processes().ids(pid)[0];
        let number = pids::local(pids::of(to), pid);
        Info { code, words: [number as u32 as u64 | (uid as u64) << 32, 0] }
    }
}

#[derive(Clone, Copy)]
struct Action { group: usize, sig: usize, handler: usize, flags: usize, restorer: usize, mask: u64 }
const NO_ACTION: Action = Action { group: 0, sig: 0, handler: 0, flags: 0, restorer: 0, mask: 0 };

#[derive(Clone, Copy)]
struct Group { id: usize, pending: u64, stopped: bool, frozen: bool, starting: bool }
const NO_GROUP: Group = Group { id: 0, pending: 0, stopped: false, frozen: false, starting: false };

// waiting is the set an rt_sigtimedwait takes, which it unblocks while it
// waits. saved is the mask an rt_sigsuspend replaced, for its handler's
// frame to restore.
#[derive(Clone, Copy)]
struct Thread {
    tid: usize, group: usize, mask: u64, pending: u64, waiting: u64,
    saved: u64, has_saved: bool, alt_sp: usize, alt_size: usize, alt_flags: u32,
    policy: u16, // Its seccomp policy (seccomp.rs), or zero.
}
const NO_THREAD: Thread = Thread { tid: 0, group: 0, mask: 0, pending: 0, waiting: 0, saved: 0,
                                   has_saved: false, alt_sp: 0, alt_size: 0, alt_flags: SS_DISABLE, policy: 0 };

// The siginfo of a pending signal, by target: a thread's ID, or a process's
// with GROUP set. Signals do not queue: a second one while the first is
// pending is merged, keeping the first one's siginfo.
#[derive(Clone, Copy)]
struct Pending { target: usize, sig: usize, info: Info }
const NO_PENDING: Pending = Pending { target: 0, sig: 0, info: Info { code: 0, words: [0; 2] } };
const GROUP: usize = 1 << 63;

use crate::limits::processes::{PENDING_SIGNALS as INFOS, PROCESSES as GROUPS, SIGNAL_ACTIONS as ACTIONS, THREADS};

pub struct Signals {
    actions: [Action; ACTIONS],
    groups: [Group; GROUPS],
    threads: [Thread; THREADS],
    infos: [Pending; INFOS],
    context: [u8; CONTEXT_BYTES],
    frame: [u8; FRAME_BYTES],
}

// Zero-initialized, so it lives in the server's state region. A zero
// alt_flags reads as an enabled empty stack, so new threads set SS_DISABLE.
static mut SIGNALS_STATE: Signals = Signals {
    actions: [NO_ACTION; ACTIONS],
    groups: [NO_GROUP; GROUPS],
    threads: [NO_THREAD; THREADS],
    infos: [NO_PENDING; INFOS],
    context: [0; CONTEXT_BYTES],
    frame: [0; FRAME_BYTES],
};

fn state() -> &'static mut Signals { unsafe { &mut *(&raw mut SIGNALS_STATE) } }

// The rt_sigframe: siginfo, then the ucontext with the mcontext and its
// reserved area holding an FPSIMD record, then a frame record of the
// interrupted x29 and x30.
const UC: usize = 128;
const UC_STACK: usize = UC + 16;
const UC_SIGMASK: usize = UC + 40;
const UC_MCONTEXT: usize = UC + 176;
const UC_RESERVED: usize = UC + 464;
const SIGFRAME: usize = 128 + 4560;
const FRAME_BYTES: usize = SIGFRAME + 16;
const FPSIMD_MAGIC: u32 = 0x4650_8001;
const FPSIMD_SIZE: u32 = 528;
// Has the VFS look at its waits again, for signalfds and pidfds.
fn wake_waits() {
    if !crate::handoff::flag(crate::standalone::WINDOW + crate::handoff::SIGNAL_WOKEN, true) {
        abi::post([0, crate::handoff::NOTE_SIGNAL_WAKE, 0, 0]);
    }
}

// The saved state the kernel hands over (guest/server.rs).
const SP: usize = 31;
const PC: usize = 32;
const FP: usize = 288;

fn get(bytes: &[u8], at: usize) -> u64 { u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap()) }
fn put(bytes: &mut [u8], at: usize, value: u64) { bytes[at..at + 8].copy_from_slice(&value.to_le_bytes()) }
fn reg(context: &[u8], n: usize) -> usize { get(context, 8 * n) as usize }
fn set_reg(context: &mut [u8], n: usize, value: usize) { put(context, 8 * n, value as u64) }

fn default_action_ignores(sig: usize) -> bool { IGNORED_BY_DEFAULT & bit(sig) != 0 }

impl Signals {
    fn thread(&mut self, tid: usize) -> Option<&mut Thread> {
        self.threads.iter_mut().find(|t| t.tid == tid && tid != 0)
    }

    fn group(&mut self, id: usize) -> Option<&mut Group> {
        self.groups.iter_mut().find(|g| g.id == id && id != 0)
    }

    fn action(&self, group: usize, sig: usize) -> Action {
        self.actions.iter().find(|a| a.group == group && a.sig == sig).copied()
            .unwrap_or(Action { group, sig, ..NO_ACTION })
    }

    fn set_action(&mut self, action: Action) -> bool {
        let (group, sig) = (action.group, action.sig);
        let plain = action.handler == SIG_DFL && action.flags == 0 && action.mask == 0;
        if let Some(a) = self.actions.iter_mut().find(|a| a.group == group && a.sig == sig) {
            *a = if plain { NO_ACTION } else { action };
            return true
        }
        if plain { return true }
        let Some(a) = self.actions.iter_mut().find(|a| a.group == 0) else { return false };
        *a = action;
        true
    }

    fn ignores(&self, group: usize, sig: usize) -> bool {
        match self.action(group, sig).handler {
            SIG_IGN => true,
            SIG_DFL => default_action_ignores(sig),
            _ => false,
        }
    }

    // The signals a thread may act on now.
    fn open(t: &Thread) -> u64 { !(Self::mask(t) & !t.waiting) }

    // The mask in force: a wait for readiness in the VFS may bring its own.
    fn mask(t: &Thread) -> u64 {
        let slot = crate::handoff::wait_mask(crate::standalone::WINDOW, t.tid);
        slot.map_or(t.mask, |s| s[1].load(Acquire) & !UNBLOCKABLE)
    }

    // A signal ends such a wait: its mask becomes the thread's, whose own
    // goes in the handler's frame or back if there is no handler.
    fn adopt_mask(&mut self, tid: usize) {
        let Some(slot) = crate::handoff::wait_mask(crate::standalone::WINDOW, tid) else { return };
        let mask = slot[1].load(Acquire) & !UNBLOCKABLE;
        slot[0].store(0, Release);
        let Some(t) = self.thread(tid) else { return };
        if !t.has_saved { t.saved = t.mask; t.has_saved = true; }
        t.mask = mask;
    }

    fn deliverable(&mut self, tid: usize) -> bool {
        let Some(t) = self.thread(tid).copied() else { return false };
        let shared = self.group(t.group).map_or(0, |g| g.pending);
        (t.pending | shared) & Self::open(&t) != 0
    }

    fn info(&mut self, target: usize, sig: usize) -> Info {
        match self.infos.iter_mut().find(|p| p.target == target && p.sig == sig) {
            Some(p) => { let info = p.info; *p = NO_PENDING; info }
            None => Info { code: SI_USER, words: [0; 2] },
        }
    }

    fn record(&mut self, target: usize, sig: usize, info: Info) {
        if self.infos.iter().any(|p| p.target == target && p.sig == sig) { return }
        if let Some(p) = self.infos.iter_mut().find(|p| p.target == 0) { *p = Pending { target, sig, info }; }
    }

    fn publish_slot(&self, idx: usize) {
        let g = self.groups[idx];
        let bits = if g.id == 0 { 0 } else {
            g.pending | self.threads.iter().filter(|t| t.tid != 0 && t.group == g.id).fold(0u64, |a, t| a | t.pending)
        };
        let entry = [g.id as u64, bits];
        unsafe { core::ptr::write_volatile((crate::standalone::WINDOW + crate::handoff::SIGNALS + idx * 16) as *mut [u64; 2], entry); }
    }

    fn publish(&self, group: usize) {
        if let Some(idx) = self.groups.iter().position(|g| g.id == group && group != 0) {
            self.publish_slot(idx);
        }
    }

    // Drops a pending signal everywhere in the group.
    fn discard(&mut self, group: usize, sig: usize) {
        if let Some(g) = self.group(group) { g.pending &= !bit(sig); }
        for t in self.threads.iter_mut().filter(|t| t.tid != 0 && t.group == group) { t.pending &= !bit(sig); }
        for i in 0..INFOS {
            let p = self.infos[i];
            if p.sig != sig || p.target == 0 { continue }
            if p.target == group | GROUP || self.threads.iter().any(|t| t.tid == p.target && t.group == group) {
                self.infos[i] = NO_PENDING;
            }
        }
        self.publish(group);
    }

    // Takes the signal the thread acts on next, thread-directed first,
    // SIGKILL and synchronous signals before the rest, lowest number
    // first. Signals ignored by then are dropped on the way.
    fn take(&mut self, tid: usize) -> Option<(usize, Info)> {
        loop {
            let t = self.thread(tid).copied()?;
            let shared = self.group(t.group).map_or(0, |g| g.pending);
            let open = (t.pending | shared) & Self::open(&t);
            if open == 0 { return None }
            let urgent = open & (bit(SIGKILL) | SYNCHRONOUS);
            let pick = if urgent != 0 { urgent } else { open };
            let sig = pick.trailing_zeros() as usize + 1;
            let info = if t.pending & bit(sig) != 0 {
                self.thread(tid).unwrap().pending &= !bit(sig);
                self.info(tid, sig)
            } else {
                self.group(t.group).unwrap().pending &= !bit(sig);
                self.info(t.group | GROUP, sig)
            };
            self.publish(t.group);
            let action = self.action(t.group, sig);
            if sig != SIGKILL && (action.handler == SIG_IGN || action.handler == SIG_DFL && default_action_ignores(sig)) {
                continue
            }
            // One that waited for its mask to let it through is dropped now.
            if self.shielded(t.group, sig) { continue }
            return Some((sig, info))
        }
    }

    // Generation cancels the opposite pending signals. Even a blocked
    // or ignored SIGCONT resumes the whole process before delivery.
    fn generated(&mut self, group: usize, sig: usize) {
        if stops(sig) { self.discard(group, SIGCONT); }
        if sig == SIGCONT {
            for stop in SIGSTOP..=22 { self.discard(group, stop); }
        }
        if matches!(sig, SIGCONT | SIGKILL) && self.group(group).is_some_and(|g| g.stopped) {
            self.job_change(group, sig, 0);
        }
    }

    fn job_change(&mut self, group: usize, sig: usize, current: usize) {
        let stopped = stops(sig);
        self.group(group).unwrap().stopped = stopped;
        for t in &self.threads {
            if t.group == group && t.tid != 0 && t.tid != current { abi::nudge(t.tid); }
        }
        if sig == SIGKILL { return }
        let status = if stopped { sig << 8 | 0x7f } else { 0xffff };
        let parent = processes().job_change(group, status);
        crate::delegate::job_change(group, status);
        if parent != 0 && self.action(parent, SIGCHLD).flags & SA_NOCLDSTOP == 0 {
            let code = if stopped { CLD_STOPPED } else { CLD_CONTINUED };
            let mut info = Info::from(code, group, parent);
            info.words[1] = sig as u64;
            self.send_group(parent, SIGCHLD, info);
        }
    }

    // Signals without a handler do not touch the first process of a PID
    // namespace. Those that take none still end or stop it from outside;
    // kill_one and tkill turn them down from inside.
    fn shielded(&self, group: usize, sig: usize) -> bool {
        pids::is_init(group) && self.action(group, sig).handler == SIG_DFL && (group == 1 || !matches!(sig, SIGKILL | SIGSTOP))
    }

    // A signal for one thread. Ignored signals are dropped unless blocked,
    // which one that rt_sigtimedwait awaits still counts as.
    fn send_thread(&mut self, tid: usize, sig: usize, info: Info) -> bool {
        let Some(t) = self.thread(tid).copied() else { return false };
        if sig == 0 { return true }
        self.generated(t.group, sig);
        if Self::mask(&t) & bit(sig) == 0 && (self.ignores(t.group, sig) || self.shielded(t.group, sig)) { return true }
        self.thread(tid).unwrap().pending |= bit(sig);
        self.record(tid, sig, info);
        self.publish(t.group);
        fence(SeqCst); // A wait's mask set before this is seen below.
        wake_waits();
        if Self::open(&t) & bit(sig) != 0 { abi::nudge(tid); }
        true
    }

    fn catches(&mut self, tid: usize, sig: usize) -> bool {
        let Some(t) = self.thread(tid).copied() else { return false };
        t.mask & bit(sig) == 0 && !matches!(self.action(t.group, sig).handler, SIG_IGN | SIG_DFL)
    }

    // A signal for a process: the first thread that does not block it
    // takes it, or it waits until one unblocks it.
    fn send_group(&mut self, group: usize, sig: usize, info: Info) -> bool {
        if self.group(group).is_none() { return false }
        if sig == 0 { return true }
        self.generated(group, sig);
        let find = |s: &Self| s.threads.iter().find(|t| t.tid != 0 && t.group == group && Self::open(t) & bit(sig) != 0).map(|t| t.tid);
        let open = find(self);
        let awaited = self.threads.iter().any(|t| t.tid != 0 && t.group == group && t.waiting & bit(sig) != 0);
        if open.is_some() && !awaited && (self.ignores(group, sig) || self.shielded(group, sig)) { return true }
        self.group(group).unwrap().pending |= bit(sig);
        self.record(group | GROUP, sig, info);
        self.publish(group);
        fence(SeqCst); // A wait's mask set before this is seen below.
        wake_waits();
        if let Some(tid) = find(self) { abi::nudge(tid); }
        true
    }
}

// The seccomp policies, which stay with their threads.

pub fn policy(tid: usize) -> usize { state().thread(tid).map_or(0, |t| t.policy as usize) }

// Tells of the policy of each thread that has one.
pub fn policies(mut each: impl FnMut(usize)) {
    state().threads.iter().filter(|t| t.tid != 0 && t.policy != 0).for_each(|t| each(t.policy as usize));
}

// For one thread, or with tid zero the whole group.
pub fn set_policy(group: usize, tid: usize, policy: usize) {
    for t in state().threads.iter_mut().filter(|t| t.tid != 0 && t.group == group && (tid == 0 || t.tid == tid)) {
        t.policy = policy as u16;
    }
}

pub fn one_policy(group: usize) -> bool {
    let mut found = state().threads.iter().filter(|t| t.tid != 0 && t.group == group).map(|t| t.policy);
    let first = found.next();
    found.all(|p| Some(p) == first)
}

// Bookkeeping as processes and threads come and go.

// The first thread of a process the kernel launched.
pub fn launched(group: usize) -> bool {
    crate::python::launched();
    let s = state();
    if s.group(group).is_none() {
        let Some(g) = s.groups.iter_mut().find(|g| g.id == 0) else { return false };
        *g = Group { id: group, ..NO_GROUP };
        s.publish(group);
    }
    if s.thread(group).is_some() { return true }
    let Some(t) = s.threads.iter_mut().find(|t| t.tid == 0) else { return false };
    *t = Thread { tid: group, group, ..NO_THREAD };
    true
}

// A new thread starts with its creator's mask and no alternate stack.
pub fn cloned(parent: usize, tid: usize, group: usize) -> bool {
    let s = state();
    let (mask, policy) = s.thread(parent).map_or((0, 0), |t| (t.mask, t.policy));
    let Some(t) = s.threads.iter_mut().find(|t| t.tid == 0) else { return false };
    *t = Thread { tid, group, mask, policy, ..NO_THREAD };
    true
}

// A forked child gets a copy of its parent's actions, and of the forking
// thread's mask and alternate stack, and nothing pending.
pub fn forked(parent_tid: usize, parent: usize, child: usize) -> bool {
    let s = state();
    let from = s.thread(parent_tid).copied().unwrap_or(Thread { tid: parent_tid, group: parent, ..NO_THREAD });
    let copies = s.actions.iter().filter(|a| a.group == parent).count();
    if s.actions.iter().filter(|a| a.group == 0).count() < copies
        || !s.groups.iter().any(|g| g.id == 0) || !s.threads.iter().any(|t| t.tid == 0) {
        return false
    }
    for i in 0..ACTIONS {
        if s.actions[i].group != parent { continue }
        let copy = Action { group: child, ..s.actions[i] };
        s.set_action(copy);
    }
    *s.groups.iter_mut().find(|g| g.id == 0).unwrap() = Group { id: child, ..NO_GROUP };
    *s.threads.iter_mut().find(|t| t.tid == 0).unwrap() =
        Thread { tid: child, group: child, pending: 0, waiting: 0, has_saved: false, ..from };
    s.publish(child);
    true
}

pub fn thread_exited(tid: usize) {
    let s = state();
    for p in s.infos.iter_mut().filter(|p| p.target == tid) { *p = NO_PENDING; }
    let group = s.thread(tid).map(|t| { let g = t.group; *t = NO_THREAD; g });
    if let Some(g) = group { s.publish(g); }
}

pub fn exited(group: usize) {
    let s = state();
    for t in s.threads.iter_mut().filter(|t| t.group == group) {
        let tid = t.tid;
        if tid != group { pids::forget(tid); }
        *t = NO_THREAD;
        for p in s.infos.iter_mut().filter(|p| p.target == tid) { *p = NO_PENDING; }
    }
    for p in s.infos.iter_mut().filter(|p| p.target == group | GROUP) { *p = NO_PENDING; }
    for a in s.actions.iter_mut().filter(|a| a.group == group) { *a = NO_ACTION; }
    if let Some(idx) = s.groups.iter().position(|g| g.id == group && group != 0) {
        s.groups[idx] = NO_GROUP;
        s.publish_slot(idx);
        wake_waits();
    }
}

// A new program: the caller becomes the group's only thread, under the
// group's ID, keeping its mask and pending signals. Handlers go back to
// their defaults and ignored signals stay ignored; the alternate stack goes.
pub fn executed(tid: usize, group: usize) {
    let s = state();
    for t in s.threads.iter_mut().filter(|t| t.group == group && t.tid != tid) {
        if t.tid != group { pids::forget(t.tid); }
        *t = NO_THREAD;
    }
    if tid != group { pids::forget(tid); }
    if let Some(t) = s.thread(tid) {
        *t = Thread { tid: group, alt_sp: 0, alt_size: 0, alt_flags: SS_DISABLE, ..*t };
    }
    for p in s.infos.iter_mut().filter(|p| p.target == tid) { p.target = group; }
    for a in s.actions.iter_mut().filter(|a| a.group == group) {
        *a = if a.handler == SIG_IGN { Action { flags: 0, restorer: 0, mask: 0, ..*a } } else { NO_ACTION };
    }
    s.publish(group);
}

// Dequeues pending signals matching `mask` into 128-byte signalfd_siginfo records.
pub fn read_signalfd(req: &Request, mask: u64) -> usize {
    let [_, addr, count, ..] = req.args;
    if count < 128 { return (-22isize) as usize }
    let limit = count / 128;
    let s = state();
    let mut done = 0usize;
    for _ in 0..limit {
        let t_pending = s.thread(req.tid).map_or(0, |t| t.pending);
        let g_pending = s.group(req.group).map_or(0, |g| g.pending);
        let avail = (t_pending | g_pending) & mask;
        if avail == 0 { break }
        let sig = avail.trailing_zeros() as usize + 1;
        let info = if t_pending & bit(sig) != 0 {
            s.thread(req.tid).unwrap().pending &= !bit(sig);
            s.info(req.tid, sig)
        } else {
            s.group(req.group).unwrap().pending &= !bit(sig);
            s.info(req.group | GROUP, sig)
        };
        let mut out = [0u8; 128];
        out[0..4].copy_from_slice(&(sig as u32).to_le_bytes());
        out[8..12].copy_from_slice(&(info.code as u32).to_le_bytes());
        out[12..16].copy_from_slice(&(info.words[0] as u32).to_le_bytes());
        out[16..20].copy_from_slice(&((info.words[0] >> 32) as u32).to_le_bytes());
        out[40..44].copy_from_slice(&(info.words[1] as u32).to_le_bytes());
        out[44..48].copy_from_slice(&(info.words[1] as u32).to_le_bytes());
        out[48..56].copy_from_slice(&info.words[1].to_le_bytes());
        if !req.token.write(addr + done, &out) {
            s.publish(req.group);
            return if done > 0 { done } else { (-14isize) as usize }
        }
        done += 128;
    }
    s.publish(req.group);
    if done == 0 { (-11isize) as usize } else { done }
}

// Whether a parent's children leave no status to collect: SIGCHLD ignored
// or SA_NOCLDWAIT, as Linux treats both.
pub fn reaps_children(parent: usize) -> bool {
    let a = state().action(parent, SIGCHLD);
    a.handler == SIG_IGN || a.flags & SA_NOCLDWAIT != 0
}

// What a reply that ends a parent's wait carries. The SIGCHLD follows it, and
// a handler has run by the time the wait returns, so the thread checks in
// before it goes on.
pub fn before_return(parent: usize) -> &'static [[usize; 4]] {
    if matches!(state().action(parent, SIGCHLD).handler, SIG_IGN | SIG_DFL) { &[] }
    else { &[[crate::standalone::CHECK_IN, 0, 0, 0]] }
}

// A child's exit sends its parent SIGCHLD.
pub fn child_exited(parent: usize, pid: usize, code: i32, status: usize) {
    state().send_group(parent, SIGCHLD, Info { code, words: [pid as u32 as u64, status as u64] });
}

// The guest VFS's notice that a thread's write found no reader.
pub fn notice([_group, sig, tid, number]: [usize; 4]) {
    // Terminal signals from the guest VFS's line discipline.
    let info = Info { code: 128, words: [0; 2] }; // SI_KERNEL
    if sig == crate::handoff::NOTE_SIGNAL { state().send_group(tid, number, info); }
    if sig == crate::handoff::NOTE_SIGNAL_GROUP {
        let mut cursor = 0;
        while let Some(pid) = processes().next_member(tid, &mut cursor) { state().send_group(pid, number, info); }
    }
    // A timer is due before the thread's call in the VFS looks again.
    if sig == crate::handoff::NOTE_RETRY { abi::nudge(tid); }
    if sig == crate::handoff::NOTE_WAIT_MASK && state().deliverable(tid) { abi::nudge(tid); }
    if sig == SIGPIPE {
        let group = state().thread(tid).map_or(0, |t| t.group);
        state().send_thread(tid, SIGPIPE, Info::from(SI_USER, group, group));
    }
}

// Notices were lost, perhaps of waits' masks.
pub fn recheck_masks() {
    let s = state();
    for i in 0..THREADS {
        let tid = s.threads[i].tid;
        if tid != 0 && crate::handoff::wait_mask(crate::standalone::WINDOW, tid).is_some() && s.deliverable(tid) { abi::nudge(tid); }
    }
}

// Lifecycle delegation starts with a single known thread, the leader.
pub fn leader_only(group: usize) -> bool {
    let mut threads = state().threads.iter().filter(|t| t.group == group);
    threads.next().is_some_and(|t| t.tid == group) && threads.next().is_none()
}

// Whether a process can be signalled: alive, with this server's records.
pub fn exists(group: usize) -> bool { state().group(group).is_some() }

// The end of a process whose PID namespace ended.
pub fn end(group: usize) { send(group, SIGKILL, Info { code: 128, words: [0; 2] }); }

// PR_SET_PDEATHSIG: a process's parent has exited.
pub fn bereaved(group: usize, parent: usize, sig: usize) { send(group, sig, Info::from(SI_USER, parent, group)); }

// Sends to a live process, as kill does.
pub fn send(group: usize, sig: usize, info: Info) -> bool { state().send_group(group, sig, info) }

// A new program whose rights the dispatcher has yet to set waits for that
// before its first instruction, stopped as in a frozen cgroup.
pub fn hold(group: usize) {
    if let Some(g) = state().group(group) { g.starting = true; }
}

pub fn start(group: usize) {
    let s = state();
    let Some(g) = s.group(group).filter(|g| g.starting) else { return };
    g.starting = false;
    abi::nudge(group); // The only thread.
}

pub fn set_frozen(group: usize, frozen: bool) {
    let s = state();
    let Some(g) = s.group(group) else { return };
    if g.frozen == frozen { return }
    g.frozen = frozen;
    for t in s.threads.iter().filter(|t| t.tid != 0 && t.group == group) {
        abi::nudge(t.tid);
    }
}

pub fn count_threads(pred: impl Fn(usize) -> bool) -> usize {
    state().threads.iter().filter(|t| t.tid != 0 && pred(t.group)).count()
}

// Python owns the timers. Signal masks, pending sets and handler frames
// still belong to the supervisor, including for SIGEV_THREAD_ID.
pub fn timer(group: usize, tid: usize, bytes: [u8; 32]) -> usize {
    let sig = u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize;
    if sig == 0 || !valid(sig) { return EINVAL }
    let info = Info { code: -2, words: [
        u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
        u64::from_le_bytes(bytes[24..].try_into().unwrap()),
    ] };
    let s = state();
    let sent = if tid == 0 { s.send_group(group, sig, info) }
        else { s.thread(tid).is_some_and(|t| t.group == group) && s.send_thread(tid, sig, info) };
    if sent { 0 } else { ESRCH }
}

// Check the live thread mask, including any temporary signal-handler mask.
// A background read with SIGTTIN suppressed fails, while suppressed
// SIGTTOU permits the terminal write or mode change.
pub fn background(req: Request) -> Result<Request, Message> {
    let reading = matches!(req.number, 63 | 65);
    let sig = if reading { 21 } else { 22 };
    let s = state();
    let blocked = s.thread(req.tid).is_some_and(|t| t.mask & bit(sig) != 0);
    let eio = (-5isize) as usize;
    if blocked || s.ignores(req.group, sig) {
        return if reading { Err(req.token.reply_and_receive(eio, &[])) } else { Ok(req) }
    }
    let Some(pgid) = processes().pgid(req.group) else { return Err(req.token.reply_and_receive(ESRCH, &[])) };
    if processes().orphaned(pgid) { return Err(req.token.reply_and_receive(eio, &[])) }
    let mut cursor = 0;
    while let Some(pid) = processes().next_member(pgid, &mut cursor) {
        s.send_group(pid, sig, Info { code: 128, words: [0; 2] });
    }
    Err(interrupted(req, true))
}

// Acting on signals at a reply.

enum Act { Nothing, Stop, Kill(usize), Handle(usize, Info) }

fn next(tid: usize) -> Act {
    let s = state();
    let group = s.thread(tid).map_or(0, |t| t.group);
    if s.group(group).is_some_and(|g| g.stopped || g.frozen || g.starting) {
        if s.group(group).is_some_and(|g| g.pending & bit(SIGKILL) != 0)
            || s.thread(tid).is_some_and(|t| t.pending & bit(SIGKILL) != 0)
        {
            return Act::Kill(SIGKILL)
        }
        return Act::Stop
    }
    let Some((sig, info)) = s.take(tid) else { return Act::Nothing };
    if s.action(group, sig).handler != SIG_DFL { return Act::Handle(sig, info) }
    if stops(sig) {
        s.job_change(group, sig, tid);
        return Act::Stop
    }
    Act::Kill(sig)
}

pub fn kill(token: Token, sig: usize) -> Message {
    token.reply_and_receive(0, &[[crate::standalone::KILL, sig, 0, 0]])
}

// A check: act on the next signal, or let the thread go on unchanged.
pub fn check(req: Request) -> Message {
    // A nudge waking this wait also sets the kernel check flag. Return
    // unchanged and take the fresh CHECK before any user instruction.
    if req.event != 0 { return req.token.reply_and_receive(req.args[0], &[]) }
    match next(req.tid) {
        Act::Stop => req.token.wait_and_receive(CHECK, 0),
        Act::Nothing => req.token.reply_and_receive(req.args[0], &[]),
        Act::Kill(sig) => kill(req.token, sig),
        Act::Handle(sig, info) => deliver(req, sig, info, None),
    }
}

// A call that a check ended before it could finish. With a handler to run
// it fails with -EINTR, unless SA_RESTART restarts a restartable call; with
// none, as when the signal was taken meanwhile, it starts over.
pub fn interrupted(req: Request, restartable: bool) -> Message {
    interrupted_result(req, restartable, EINTR)
}

// Runs a delivered call again from the start, once `ops` are applied.
pub fn restart(token: Token, ops: &[[usize; 4]]) -> bool {
    let context = &mut state().context;
    if !token.context(context) { return false }
    let pc = reg(context, PC);
    set_reg(context, PC, pc - 4);
    let argument = reg(context, 0);
    token.set_context(context) && token.reply(argument, ops)
}

pub fn interrupted_result(req: Request, restartable: bool, result: usize) -> Message {
    state().adopt_mask(req.tid);
    let act = next(req.tid);
    let s = state();
    match act {
        Act::Kill(sig) => kill(req.token, sig),
        Act::Handle(sig, info) => {
            let group = s.thread(req.tid).map_or(0, |t| t.group);
            let restart = restartable && s.action(group, sig).flags & SA_RESTART != 0;
            deliver(req, sig, info, Some((restart, result)))
        }
        // Rewind interrupted calls. The outstanding nudge takes the
        // thread through CHECK, where it parks if the job is stopped.
        Act::Nothing | Act::Stop => {
            if let Some(t) = s.thread(req.tid) && core::mem::take(&mut t.has_saved) { t.mask = t.saved; }
            let context = &mut s.context;
            if !req.token.context(context) { return kill(req.token, SIGSEGV) }
            let pc = reg(context, PC);
            set_reg(context, PC, pc - 4);
            req.token.set_context(context);
            req.token.reply_and_receive(req.args[0], &[])
        }
    }
}

// Builds the handler's frame. restart is None for a thread between calls,
// whose x0 stays, or for an interrupted call whether it restarts.
fn deliver(req: Request, sig: usize, info: Info, restart: Option<(bool, usize)>) -> Message {
    let s = state();
    let token = req.token;
    let Some(t) = s.thread(req.tid).copied() else { return kill(token, sig) };
    let action = s.action(t.group, sig);
    let context = &mut s.context;
    if !token.context(context) { return kill(token, SIGSEGV) }
    match restart {
        Some((true, _)) => {
            set_reg(context, 0, req.args[0]);
            let pc = reg(context, PC);
            set_reg(context, PC, pc - 4);
        }
        Some((false, value)) => set_reg(context, 0, value),
        None => {}
    }
    let sp = reg(context, SP);
    let enabled = t.alt_flags & SS_DISABLE == 0 && t.alt_size != 0;
    let on_alt = enabled && sp > t.alt_sp && sp <= t.alt_sp + t.alt_size;
    let top = if action.flags & SA_ONSTACK != 0 && enabled && !on_alt { t.alt_sp + t.alt_size } else { sp };
    let base = (top - FRAME_BYTES) & !15;
    let frame = &mut s.frame;
    frame.fill(0);
    frame[0..4].copy_from_slice(&(sig as i32).to_le_bytes());
    frame[8..12].copy_from_slice(&info.code.to_le_bytes());
    put(frame, 16, info.words[0]);
    put(frame, 24, info.words[1]);
    put(frame, UC_STACK, t.alt_sp as u64);
    let alt_flags = if on_alt { SS_ONSTACK } else { 0 } | t.alt_flags & (SS_DISABLE | SS_AUTODISARM);
    frame[UC_STACK + 8..UC_STACK + 12].copy_from_slice(&alt_flags.to_le_bytes());
    put(frame, UC_STACK + 16, t.alt_size as u64);
    put(frame, UC_SIGMASK, if t.has_saved { t.saved } else { t.mask });
    let fault_address = if SYNCHRONOUS & bit(sig) != 0 { info.words[0] } else { 0 };
    put(frame, UC_MCONTEXT, fault_address);
    frame[UC_MCONTEXT + 8..UC_MCONTEXT + 8 + 8 * 34].copy_from_slice(&context[..8 * 34]);
    frame[UC_RESERVED..UC_RESERVED + 4].copy_from_slice(&FPSIMD_MAGIC.to_le_bytes());
    frame[UC_RESERVED + 4..UC_RESERVED + 8].copy_from_slice(&FPSIMD_SIZE.to_le_bytes());
    frame[UC_RESERVED + 8..UC_RESERVED + 12].copy_from_slice(&context[FP + 520..FP + 524]); // FPSR
    frame[UC_RESERVED + 12..UC_RESERVED + 16].copy_from_slice(&context[FP + 512..FP + 516]); // FPCR
    frame[UC_RESERVED + 16..UC_RESERVED + 16 + 512].copy_from_slice(&context[FP..FP + 512]);
    put(frame, SIGFRAME, reg(context, 29) as u64);
    put(frame, SIGFRAME + 8, reg(context, 30) as u64);
    if !token.write(base, &frame[..]) { return kill(token, SIGSEGV) }
    set_reg(context, 1, base);
    set_reg(context, 2, base + UC);
    set_reg(context, 29, base + SIGFRAME);
    // Without SA_RESTORER, as Go leaves it, the handler returns through the vDSO.
    set_reg(context, 30, if action.flags & SA_RESTORER != 0 { action.restorer } else { crate::load::TRAMPOLINE });
    set_reg(context, SP, base);
    set_reg(context, PC, action.handler);
    if !token.set_context(context) { return kill(token, SIGSEGV) }
    let t = s.thread(req.tid).unwrap();
    t.has_saved = false;
    t.mask = (t.mask | action.mask | if action.flags & SA_NODEFER != 0 { 0 } else { bit(sig) }) & !UNBLOCKABLE;
    if action.flags & SA_ONSTACK != 0 && t.alt_flags & SS_AUTODISARM != 0 && !on_alt && enabled {
        t.alt_sp = 0;
        t.alt_size = 0;
        t.alt_flags = SS_DISABLE;
    }
    if action.flags & SA_RESETHAND != 0 { s.set_action(Action { handler: SIG_DFL, flags: 0, restorer: 0, mask: 0, ..action }); }
    token.reply_and_receive(sig, &[])
}

// rt_sigreturn: the registers, FP state and mask that the frame at SP saved.
fn sigreturn(req: Request) -> Message {
    let s = state();
    let token = req.token;
    let context = &mut s.context;
    let frame = &mut s.frame;
    if !token.context(context) { return kill(token, SIGSEGV) }
    let sp = reg(context, SP);
    if sp % 16 != 0 || !token.read(sp, &mut frame[..SIGFRAME]) { return kill(token, SIGSEGV) }
    context[..8 * 34].copy_from_slice(&frame[UC_MCONTEXT + 8..UC_MCONTEXT + 8 + 8 * 34]);
    let magic = u32::from_le_bytes(frame[UC_RESERVED..UC_RESERVED + 4].try_into().unwrap());
    let size = u32::from_le_bytes(frame[UC_RESERVED + 4..UC_RESERVED + 8].try_into().unwrap());
    if magic == FPSIMD_MAGIC && size == FPSIMD_SIZE {
        context[FP + 520..FP + 524].copy_from_slice(&frame[UC_RESERVED + 8..UC_RESERVED + 12]);
        context[FP + 512..FP + 516].copy_from_slice(&frame[UC_RESERVED + 12..UC_RESERVED + 16]);
        context[FP..FP + 512].copy_from_slice(&frame[UC_RESERVED + 16..UC_RESERVED + 16 + 512]);
    }
    if !token.set_context(context) { return kill(token, SIGSEGV) }
    let mask = get(frame, UC_SIGMASK) & !UNBLOCKABLE;
    let x0 = reg(context, 0);
    if let Some(t) = s.thread(req.tid) { t.mask = mask; }
    if s.deliverable(req.tid) { abi::nudge(req.tid); }
    token.reply_and_receive(x0, &[])
}

// A synchronous exception the kernel did not resolve. A handler can catch
// it; blocked or ignored, it takes its default action, as on Linux.
pub fn fault(req: Request) -> Message {
    let s = state();
    let token = req.token;
    let [esr, address, ..] = req.args;
    let context = &mut s.context;
    if !token.context(context) { return kill(token, SIGSEGV) }
    let (pc, sp) = (reg(context, PC), reg(context, SP));
    let (sig, code, address) = match esr >> 26 {
        // A shared mapping goes on past its file's last page.
        _ if req.handoff & !crate::handoff::VALUE == crate::handoff::NO_PAGE => (SIGBUS, 2, address),
        0x20 | 0x21 | 0x24 | 0x25 => (SIGSEGV, if esr & 0x3c == 0x0c { 2 } else { 1 }, address),
        0x22 => (SIGBUS, 1, pc),
        0x26 => (SIGBUS, 1, sp),
        0x3c => (SIGTRAP, 1, pc),
        0x2c => (SIGFPE, 0, pc),
        _ => (SIGILL, 1, pc),
    };
    if !s.catches(req.tid, sig) { abi::log(b"nano: Linux app faulted\n"); }
    denied(req, sig, Info { code, words: [address as u64, 0] })
}

// A signal the thread brought on itself and cannot put off: the handler
// runs, or if it is blocked or ignored the process ends. The frame keeps x0
// as it was, as if there had been no call.
pub fn denied(req: Request, sig: usize, info: Info) -> Message {
    if !state().catches(req.tid, sig) { return kill(req.token, sig) }
    deliver(req, sig, info, None)
}

// The signal calls.
pub fn handle(req: Request) -> Message {
    let token = req.token;
    let [a, b, c, d, ..] = req.args;
    let result = match req.number {
        129 => kill_call(&req, a as i32 as isize, b),
        130 => tkill(&req, None, a, b, None),
        131 => tkill(&req, Some(a), b, c, None),
        138 => match queued(&req, a, b, c) { Ok(info) => kill_one(&req, a, b, Some(info)), Err(e) => e },
        240 => match queued(&req, a, c, d) { Ok(info) => tkill(&req, Some(a), b, c, Some(info)), Err(e) => e },
        134 => sigaction(&req, a, b, c, d),
        135 => sigprocmask(&req, a, b, c, d),
        136 => sigpending(&req, a, b),
        132 => sigaltstack(&req, a, b),
        133 => return sigsuspend(req, a, b),
        137 => return sigtimedwait(req),
        139 => return sigreturn(req),
        _ => crate::standalone::ENOSYS,
    };
    token.reply_and_receive(result, &[])
}

fn valid(sig: usize) -> bool { sig <= SIGNALS }

// kill(pid, sig): a process, the caller's process group (0), every process
// but the caller and PID 1 (-1), or a process group (below -1). A child
// that has exited but not been collected still exists.
fn kill_call(req: &Request, pid: isize, sig: usize) -> usize {
    if !valid(sig) { return EINVAL }
    if pid > 0 { return kill_one(req, pid as usize, sig, None) }
    let space = pids::of(req.group);
    let pgid = match pid {
        0 => processes().pgid(req.group).unwrap_or(req.group),
        -1 => 0,
        p => match pids::global(space, p.unsigned_abs()) { 0 => return ESRCH, g => g },
    };
    let mut found = false;
    let mut denied = false;
    let mut cursor = 0;
    while let Some(target) = processes().next_member(pgid, &mut cursor) {
        let number = pids::local(space, target);
        if number == 0 || pid == -1 && (target == req.group || number == 1) { continue }
        if !processes().may_signal(req.group, target, sig) { denied = true; continue }
        found = true;
        if exists(target) && !refused(req.group, target, sig) { send(target, sig, Info::from(SI_USER, req.group, target)); }
    }
    if found { 0 } else if denied { EPERM } else { ESRCH }
}

// SIGKILL and SIGSTOP from inside a PID namespace do not touch its first
// process. Linux reports no error.
fn refused(sender: usize, target: usize, sig: usize) -> bool {
    matches!(sig, SIGKILL | SIGSTOP) && pids::is_init(target) && pids::within(pids::of(sender), pids::of(target))
}

fn kill_one(req: &Request, pid: usize, sig: usize, info: Option<Info>) -> usize {
    if !valid(sig) { return EINVAL }
    let pid = pids::global(pids::of(req.group), pid);
    if !processes().known(pid) && !exists(pid) { return ESRCH }
    if !processes().may_signal(req.group, pid, sig) { return EPERM }
    if exists(pid) && !refused(req.group, pid, sig) { send(pid, sig, info.unwrap_or(Info::from(SI_USER, req.group, pid))); }
    0
}

pub fn pidfd_send_signal(req: &Request, target: usize, sig: usize, info_addr: usize) -> usize {
    if !valid(sig) { return EINVAL }
    let info = if info_addr != 0 {
        let mut raw = [0u8; 32];
        if !req.token.read(info_addr, &mut raw) { return EFAULT }
        let code = i32::from_le_bytes(raw[8..12].try_into().unwrap());
        if (code >= 0 || code == SI_TKILL) && target != req.group { return EPERM }
        Some(Info { code, words: [get(&raw, 16), get(&raw, 24)] })
    } else {
        None
    };
    if !exists(target) { return ESRCH }
    if !processes().may_signal(req.group, target, sig) { return EPERM }
    if !refused(req.group, target, sig) { send(target, sig, info.unwrap_or(Info::from(SI_USER, req.group, target))); }
    0
}

fn tkill(req: &Request, group: Option<usize>, tid: usize, sig: usize, info: Option<Info>) -> usize {
    if !valid(sig) || tid as isize <= 0 || group.is_some_and(|g| g as isize <= 0) { return EINVAL }
    let s = state();
    let space = pids::of(req.group);
    let (tid, group) = (pids::global(space, tid), group.map(|g| pids::global(space, g)));
    match s.thread(tid).copied() {
        Some(t) if group.is_none_or(|g| g == t.group) => {
            if !processes().may_signal(req.group, t.group, sig) { return EPERM }
            if refused(req.group, t.group, sig) { return 0 }
            s.send_thread(tid, sig, info.unwrap_or(Info::from(SI_TKILL, req.group, t.group)));
            0
        }
        _ => ESRCH,
    }
}

// rt_sigqueueinfo and rt_tgsigqueueinfo: the caller's siginfo, whose code
// must be negative unless it signals itself, as on Linux.
fn queued(req: &Request, group: usize, sig: usize, address: usize) -> Result<Info, usize> {
    let mut raw = [0u8; 32];
    if !req.token.read(address, &mut raw) { return Err(EFAULT) }
    let code = i32::from_le_bytes(raw[8..12].try_into().unwrap());
    if (code >= 0 || code == SI_TKILL) && pids::global(pids::of(req.group), group) != req.group { return Err(EPERM) }
    if !valid(sig) { return Err(EINVAL) }
    Ok(Info { code, words: [get(&raw, 16), get(&raw, 24)] })
}

fn sigaction(req: &Request, sig: usize, act: usize, old: usize, size: usize) -> usize {
    if size != 8 || sig == 0 || sig > SIGNALS { return EINVAL }
    if act != 0 && (sig == SIGKILL || sig == SIGSTOP) { return EINVAL }
    let mut new = [0u8; 32];
    if act != 0 && !req.token.read(act, &mut new) { return EFAULT }
    if old != 0 {
        let out = action_bytes(req.group, sig);
        if !req.token.write(old, &out) { return EFAULT }
    }
    if act == 0 { return 0 }
    install_action(req.group, sig, new)
}

fn action_bytes(group: usize, sig: usize) -> [u8; 32] {
    let a = state().action(group, sig);
    let mut out = [0u8; 32];
    put(&mut out, 0, a.handler as u64);
    put(&mut out, 8, a.flags as u64);
    put(&mut out, 16, a.restorer as u64);
    put(&mut out, 24, a.mask);
    out
}

fn install_action(group: usize, sig: usize, new: [u8; 32]) -> usize {
    let s = state();
    let action = Action { group, sig, handler: get(&new, 0) as usize, flags: get(&new, 8) as usize,
                          restorer: get(&new, 16) as usize, mask: get(&new, 24) & !UNBLOCKABLE };
    if !s.set_action(action) { return ENOMEM }
    if s.ignores(group, sig) { s.discard(group, sig); }
    0
}

fn sigprocmask(req: &Request, how: usize, set: usize, old: usize, size: usize) -> usize {
    if size != 8 { return EINVAL }
    let s = state();
    let Some(t) = s.thread(req.tid).copied() else { return ESRCH };
    let mut new = [0u8; 8];
    if set != 0 && !req.token.read(set, &mut new) { return EFAULT }
    if old != 0 && !req.token.write(old, &t.mask.to_le_bytes()) { return EFAULT }
    if set == 0 { return 0 }
    let new = u64::from_le_bytes(new);
    let mask = match how {
        0 => t.mask | new,
        1 => t.mask & !new,
        2 => new,
        _ => return EINVAL,
    } & !UNBLOCKABLE;
    install_mask(req.tid, mask)
}

fn install_mask(tid: usize, mask: u64) -> usize {
    let s = state();
    let Some(t) = s.thread(tid) else { return ESRCH };
    t.mask = mask & !UNBLOCKABLE;
    if s.deliverable(tid) { abi::nudge(tid); }
    0
}

// Stable for a live thread. The service broker tags its slot with both
// the serving mailbox identity and the current ticket.
pub fn thread_slot(tid: usize) -> Option<usize> {
    state().threads.iter().position(|t| t.tid == tid && tid != 0)
}

pub fn threads() -> usize { state().threads.iter().filter(|t| t.tid != 0).count() }

// A thread's group, and what /proc/<pid>/status says of its signals: those
// pending for it and for its group, blocked, ignored and caught.
pub fn sets(tid: usize) -> Option<(usize, [u64; 5])> {
    let s = state();
    let t = s.thread(tid).copied()?;
    let shared = s.group(t.group).map_or(0, |g| g.pending);
    let (mut ignored, mut caught) = (0, 0);
    for a in s.actions.iter().filter(|a| a.group == t.group) {
        match a.handler {
            SIG_IGN => ignored |= bit(a.sig),
            SIG_DFL => {}
            _ => caught |= bit(a.sig),
        }
    }
    Some((t.group, [t.pending, shared, Signals::mask(&t), ignored, caught]))
}

fn sigpending(req: &Request, set: usize, size: usize) -> usize {
    if size > 8 { return EINVAL }
    let s = state();
    let Some(t) = s.thread(req.tid).copied() else { return ESRCH };
    let shared = s.group(t.group).map_or(0, |g| g.pending);
    let pending = (t.pending | shared) & t.mask;
    if req.token.write(set, &pending.to_le_bytes()[..size]) { 0 } else { EFAULT }
}

fn sigaltstack(req: &Request, new: usize, old: usize) -> usize {
    let s = state();
    let Some(t) = s.thread(req.tid).copied() else { return ESRCH };
    let enabled = t.alt_flags & SS_DISABLE == 0 && t.alt_size != 0;
    let on = enabled && {
        if !req.token.context(&mut s.context) { return EFAULT }
        let sp = reg(&s.context, SP);
        sp > t.alt_sp && sp <= t.alt_sp + t.alt_size
    };
    let mut raw = [0u8; 24];
    if new != 0 && !req.token.read(new, &mut raw) { return EFAULT }
    if old != 0 {
        let mut out = [0u8; 24];
        put(&mut out, 0, t.alt_sp as u64);
        let flags = if on { SS_ONSTACK } else if enabled { 0 } else { SS_DISABLE } | t.alt_flags & SS_AUTODISARM;
        out[8..12].copy_from_slice(&flags.to_le_bytes());
        put(&mut out, 16, t.alt_size as u64);
        if !req.token.write(old, &out) { return EFAULT }
    }
    if new == 0 { return 0 }
    if on { return EPERM }
    let flags = u32::from_le_bytes(raw[8..12].try_into().unwrap());
    let (sp, size) = (get(&raw, 0) as usize, get(&raw, 16) as usize);
    let t = s.thread(req.tid).unwrap();
    match flags & !SS_AUTODISARM {
        SS_DISABLE => { t.alt_sp = 0; t.alt_size = 0; t.alt_flags = SS_DISABLE; }
        0 | SS_ONSTACK => {
            if size < MINSIGSTKSZ { return ENOMEM }
            t.alt_sp = sp;
            t.alt_size = size;
            t.alt_flags = flags & SS_AUTODISARM;
        }
        _ => return EINVAL,
    }
    0
}

// rt_sigsuspend: waits with the given mask until a signal is acted on. The
// handler's frame restores the mask the thread had.
fn sigsuspend(req: Request, set: usize, size: usize) -> Message {
    let token = req.token;
    let s = state();
    if req.event != 0 { return interrupted(req, false) }
    if size != 8 { return token.reply_and_receive(EINVAL, &[]) }
    let mut raw = [0u8; 8];
    if !token.read(set, &mut raw) { return token.reply_and_receive(EFAULT, &[]) }
    let Some(t) = s.thread(req.tid) else { return token.reply_and_receive(ESRCH, &[]) };
    if !t.has_saved { t.saved = t.mask; t.has_saved = true; }
    t.mask = u64::from_le_bytes(raw) & !UNBLOCKABLE;
    // A signal the new mask lets through ends the wait at once.
    if s.deliverable(req.tid) { abi::nudge(req.tid); }
    token.wait_and_receive(CHECK, 0)
}

// rt_sigtimedwait(set, info, timeout, size): takes a pending signal of the
// set, thread-directed first, without acting on it. The set is unblocked
// while the call waits, so sending one ends the wait.
fn sigtimedwait(req: Request) -> Message {
    let token = req.token;
    let [set, info, timeout, size, ..] = req.args;
    let s = state();
    if req.event != 0 {
        if let Some(t) = s.thread(req.tid) { t.waiting = 0; }
        if req.event & TIMER != 0 { return token.reply_and_receive(EAGAIN, &[]) }
    }
    if size != 8 { return token.reply_and_receive(EINVAL, &[]) }
    let mut raw = [0u8; 8];
    if !token.read(set, &mut raw) { return token.reply_and_receive(EFAULT, &[]) }
    let wanted = u64::from_le_bytes(raw) & !UNBLOCKABLE;
    let Some(t) = s.thread(req.tid).copied() else { return token.reply_and_receive(ESRCH, &[]) };
    let shared = s.group(t.group).map_or(0, |g| g.pending);
    let found = t.pending & wanted;
    let (found, target) = if found != 0 { (found, req.tid) } else { (shared & wanted, t.group | GROUP) };
    if found != 0 {
        let sig = found.trailing_zeros() as usize + 1;
        if target & GROUP != 0 { s.group(t.group).unwrap().pending &= !bit(sig); }
        else { s.thread(req.tid).unwrap().pending &= !bit(sig); }
        let i = s.info(target, sig);
        if info != 0 {
            let mut out = [0u8; 128];
            out[0..4].copy_from_slice(&(sig as i32).to_le_bytes());
            out[8..12].copy_from_slice(&i.code.to_le_bytes());
            put(&mut out, 16, i.words[0]);
            put(&mut out, 24, i.words[1]);
            if !token.write(info, &out) { return token.reply_and_receive(EFAULT, &[]) }
        }
        return token.reply_and_receive(sig, &[])
    }
    if req.event != 0 { return interrupted(req, false) }
    let deadline = if timeout == 0 { None } else {
        let mut raw = [0u8; 16];
        if !token.read(timeout, &mut raw) { return token.reply_and_receive(EFAULT, &[]) }
        let (seconds, nanos) = (get(&raw, 0) as i64, get(&raw, 8) as i64);
        if seconds < 0 || !(0..1_000_000_000).contains(&nanos) { return token.reply_and_receive(EINVAL, &[]) }
        let ns = seconds as u128 * 1_000_000_000 + nanos as u128;
        if ns == 0 { return token.reply_and_receive(EAGAIN, &[]) }
        let hz: usize;
        let now: usize;
        unsafe {
            asm!("mrs {}, cntfrq_el0", out(reg) hz, options(nostack));
            asm!("isb", "mrs {}, cntvct_el0", out(reg) now, options(nostack));
        }
        let ticks = (ns * hz as u128).div_ceil(1_000_000_000);
        Some(usize::try_from(ticks).ok().and_then(|t| now.checked_add(t)).unwrap_or(usize::MAX))
    };
    s.thread(req.tid).unwrap().waiting = wanted;
    match deadline {
        Some(d) if d != usize::MAX => token.wait_and_receive(CHECK | TIMER, d),
        _ => token.wait_and_receive(CHECK, 0),
    }
}
