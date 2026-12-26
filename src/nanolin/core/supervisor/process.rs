// Processes when the server runs alone: fork and vfork through clone, who
// is whose child, process groups and sessions, exit statuses until wait4
// or waitid collects them, and the callers waiting in those or for a
// vforked child to exec or exit. EL1 copies the address space and tells the
// server when a process's address space is gone, with its status
// (Message::Exited).
use crate::abi::{Message, Request, Token};
use crate::abi::events::CHECK;
use crate::{delegate, pids, signal};

const EPERM: usize = (-1isize) as usize;
const ESRCH: usize = (-3isize) as usize;
const ECHILD: usize = (-10isize) as usize;
const EFAULT: usize = (-14isize) as usize;
const EINVAL: usize = (-22isize) as usize;
const EAGAIN: usize = (-11isize) as usize;
const ENOSYS: usize = (-38isize) as usize;

// The kernel's exit statuses: 0-255 an exit code, FAULT a fault, FAULT plus
// a signal number a death by that signal, NOT_STARTED a fork that failed.
const FAULT: usize = 256;
const NOT_STARTED: usize = usize::MAX;
const SIGSEGV: usize = 11;

const WNOHANG: usize = 1;
const WSTOPPED: usize = 2; // WUNTRACED for wait4
const WEXITED: usize = 4;
const WCONTINUED: usize = 8;
const WNOWAIT: usize = 0x0100_0000;
// __WNOTHREAD, __WALL and __WCLONE change nothing here.
const THREAD_FLAGS: usize = 0x2000_0000 | 0x4000_0000 | 0x8000_0000;
const WAIT4_FLAGS: usize = WNOHANG | WSTOPPED | WCONTINUED | THREAD_FLAGS;
const WAITID_FLAGS: usize = WNOHANG | WSTOPPED | WEXITED | WCONTINUED | WNOWAIT | THREAD_FLAGS;
const RUSAGE: usize = 144;

// A process that is alive, or has exited and waits for its parent to
// collect it. The first process has no parent; an orphan's goes to PID 1.
#[derive(Clone, Copy)]
struct Process {
    pid: usize, parent: usize, pgid: usize, sid: usize, status: usize, transition: usize, exited: bool, ids: [u32; 3],
    nested: u32, // The PID namespace its children start in
    adopts: bool, // PR_SET_CHILD_SUBREAPER
    mourns: usize, // PR_SET_PDEATHSIG: the signal for its parent's exit
}
const NO_PROCESS: Process = Process {
    pid: 0, parent: 0, pgid: 0, sid: 0, status: 0, transition: 0, exited: false, ids: [0; 3],
    nested: 0, adopts: false, mourns: 0,
};

// Which children a wait takes.
#[derive(Clone, Copy, PartialEq)]
enum Wanted { Any, Pid(usize), Group(usize) }

// A wait4 or waitid caller parked until a matching child changes state. out is the
// status word or the siginfo; keep is WNOWAIT.
#[derive(Clone, Copy)]
struct Waiter { token: Token, group: usize, wanted: Wanted, options: usize, waitid: bool, keep: bool, out: usize, rusage: usize }
const NO_WAITER: Waiter = Waiter { token: Token::NONE, group: 0, wanted: Wanted::Any, options: 0, waitid: false, keep: false, out: 0, rusage: 0 };

// A vfork parent thread: it waits at its first check after the clone until
// the child execs or exits. result is the child's PID, its clone result.
#[derive(Clone, Copy)]
struct Vfork { child: usize, tid: usize, group: usize, token: Token, result: usize, done: bool }
const NO_VFORK: Vfork = Vfork { child: 0, tid: 0, group: 0, token: Token::NONE, result: 0, done: false };

use crate::limits::processes::{PROCESSES, VFORKS, WAITING_PARENTS as WAITERS};

// Soft and hard limits by resource. Reported and inherited, not enforced.
pub type Limits = [[u64; 2]; 16];
const INFINITY: u64 = u64::MAX;
pub const DESCRIPTORS: u64 = crate::limits::files::DESCRIPTORS as u64;
// Linux's defaults for an init process, as DEFAULT_LIMITS in
// ext/process/resources.py. NOFILE is the size of the VFS's tables.
const DEFAULT_LIMITS: Limits = [
    [INFINITY; 2], [INFINITY; 2], [INFINITY; 2], [8 << 20, INFINITY], // CPU, FSIZE, DATA, STACK
    [0, INFINITY], [INFINITY; 2], [4096; 2], [DESCRIPTORS; 2],        // CORE, RSS, NPROC, NOFILE
    [8 << 20; 2], [INFINITY; 2], [INFINITY; 2], [4096; 2],            // MEMLOCK, AS, LOCKS, SIGPENDING
    [819200; 2], [0; 2], [0; 2], [INFINITY; 2],                       // MSGQUEUE, NICE, RTPRIO, RTTIME
];

pub struct Processes {
    table: [Process; PROCESSES],
    waiters: [Waiter; WAITERS],
    vforks: [Vfork; VFORKS],
    limits: [Limits; PROCESSES], // Of the process in the same place in `table`.
}

// Zero-initialized, so it lives in the server's state region.
pub static mut PROCESSES_STATE: Processes = Processes {
    table: [NO_PROCESS; PROCESSES],
    waiters: [NO_WAITER; WAITERS],
    vforks: [NO_VFORK; VFORKS],
    limits: [[[0; 2]; 16]; PROCESSES],
};

pub fn processes() -> &'static mut Processes { unsafe { &mut *(&raw mut PROCESSES_STATE) } }

// Linux's wait status for a kernel exit status.
fn wait_status(status: usize) -> u32 {
    match status {
        0..=255 => (status as u32) << 8,
        FAULT => SIGSEGV as u32,
        s => ((s - FAULT) & 0x7f) as u32,
    }
}

// SIGCHLD's code and status for a kernel exit status.
fn child_status(status: usize) -> (i32, usize) {
    match status {
        0..=255 => (signal::CLD_EXITED, status),
        FAULT => (signal::CLD_KILLED, SIGSEGV),
        s => (signal::CLD_KILLED, (s - FAULT) & 0x7f),
    }
}

impl Processes {
    fn find(&self, pid: usize) -> Option<usize> {
        self.table.iter().position(|p| p.pid == pid && pid != 0)
    }

    // The process the kernel launched: its own group and session.
    pub fn launched(&mut self, pid: usize) -> bool {
        if self.find(pid).is_some() { return true }
        let Some(i) = self.table.iter().position(|p| p.pid == 0) else { return false };
        self.table[i] = Process { pid, pgid: pid, sid: pid, ..NO_PROCESS };
        self.limits[i] = DEFAULT_LIMITS;
        true
    }

    // Records a child about to be forked, in its maker's group and session.
    // Its parent is another with CLONE_PARENT. False if the table is full.
    pub fn add(&mut self, pid: usize, maker: usize, parent: usize, nested: u32) -> bool {
        let ids = self.ids(maker);
        let from = self.find(maker);
        let (pgid, sid) = from.map_or((maker, maker), |i| (self.table[i].pgid, self.table[i].sid));
        let Some(i) = self.table.iter().position(|p| p.pid == 0) else { return false };
        self.table[i] = Process { pid, parent, pgid, sid, ids, nested, ..NO_PROCESS };
        self.limits[i] = from.map_or(DEFAULT_LIMITS, |from| self.limits[from]);
        true
    }

    // Takes a process out of the table. Its PID is free once no process
    // group or session goes by it either.
    fn drop(&mut self, i: usize) {
        let gone = core::mem::replace(&mut self.table[i], NO_PROCESS);
        for id in [gone.pid, gone.pgid, gone.sid] {
            if !self.table.iter().any(|p| p.pid != 0 && [p.pid, p.pgid, p.sid].contains(&id)) { pids::forget(id); }
        }
        delegate::reaped(gone.pid);
    }

    // The PID namespace a process's children start in.
    pub fn nested(&self, pid: usize) -> u32 { self.find(pid).map_or(0, |i| self.table[i].nested) }
    pub fn nest(&mut self, pid: usize, id: u32) { if let Some(i) = self.find(pid) { self.table[i].nested = id; } }
    pub fn nests(&self, id: u32) -> bool { self.table.iter().any(|p| p.pid != 0 && p.nested == id) }

    pub fn adopt(&mut self, pid: usize, on: bool) { if let Some(i) = self.find(pid) { self.table[i].adopts = on; } }
    pub fn mourn(&mut self, pid: usize, sig: usize) { if let Some(i) = self.find(pid) { self.table[i].mourns = sig; } }

    // Who gets the children of a process that exits: the nearest ancestor
    // in its PID namespace that asked to, or the namespace's first process.
    pub fn heir(&self, pid: usize) -> usize {
        let alive = |at: usize| self.find(at).is_some_and(|i| !self.table[i].exited);
        let id = pids::of(pid);
        let mut at = self.parent(pid);
        while let Some(i) = self.find(at).filter(|_| pids::of(at) == id) {
            if self.table[i].adopts && !self.table[i].exited { return at }
            at = self.table[i].parent;
        }
        [pids::init(id), 1].into_iter().find(|&at| at != 0 && at != pid && alive(at)).unwrap_or(0)
    }

    // Makes the thread wait at its next check until the child execs or
    // exits, as vfork does. False if the table is full.
    pub fn add_vfork(&mut self, child: usize, tid: usize, group: usize, result: usize) -> bool {
        let Some(v) = self.vforks.iter_mut().find(|v| v.child == 0) else { return false };
        *v = Vfork { child, tid, group, token: Token::NONE, result, done: false };
        true
    }

    pub fn set_ids(&mut self, pid: usize, ids: [u32; 3]) {
        if let Some(i) = self.find(pid) { self.table[i].ids = ids; }
    }

    pub fn ids(&self, pid: usize) -> [u32; 3] {
        self.find(pid).map_or([0; 3], |i| self.table[i].ids)
    }

    // Same rules as process/signals.py for the initial user namespace.
    pub fn may_signal(&self, sender: usize, target: usize, sig: usize) -> bool {
        let [real, effective, _] = self.ids(sender);
        let [other, _, saved] = self.ids(target);
        sender == target || effective == 0 || [real, effective].iter().any(|&u| u == other || u == saved)
            || sig == 18 && self.getsid(sender, 0) == self.getsid(sender, target)
    }

    pub fn parent(&self, pid: usize) -> usize {
        self.find(pid).map_or(0, |i| self.table[i].parent)
    }

    pub fn pgid(&self, pid: usize) -> Option<usize> { self.find(pid).map(|i| self.table[i].pgid) }

    // Whether the process is alive or waits to be collected.
    pub fn known(&self, pid: usize) -> bool { self.find(pid).is_some() }

    // The dispatcher selected this zombie for a waitid, or with `transition`
    // this stop or continuation, and copied both outputs. False if a wait4
    // here has taken it since the dispatcher last heard.
    pub fn take(&mut self, parent: usize, pid: usize, transition: usize) -> bool {
        let Some(i) = self.find(pid).filter(|&i| self.table[i].parent == parent) else { return false };
        if transition != 0 {
            if self.table[i].exited || self.table[i].transition != transition { return false }
            self.table[i].transition = 0;
            return true
        }
        if !self.table[i].exited { return false }
        self.drop(i);
        self.settle(parent);
        true
    }

    // A stop or continuation that no wait has taken yet, or zero.
    pub fn transition(&self, pid: usize) -> usize { self.find(pid).map_or(0, |i| self.table[i].transition) }

    // The limits of a process that is alive, or also of a zombie.
    pub fn limits(&mut self, pid: usize, zombie: bool) -> Option<&mut Limits> {
        let i = self.find(pid).filter(|&i| zombie || !self.table[i].exited)?;
        Some(&mut self.limits[i])
    }

    // The processes of a process group, or with zero all of them.
    pub fn next_member(&self, pgid: usize, cursor: &mut usize) -> Option<usize> {
        while let Some(p) = self.table.get(*cursor) {
            *cursor += 1;
            if p.pid != 0 && (pgid == 0 || p.pgid == pgid) { return Some(p.pid) }
        }
        None
    }

    pub fn orphaned(&self, pgid: usize) -> bool {
        !self.table.iter().any(|p| p.pgid == pgid && !p.exited && self.find(p.parent).is_some_and(|i| {
            let parent = self.table[i];
            !parent.exited && parent.sid == p.sid && parent.pgid != pgid
        }))
    }

    pub fn job_change(&mut self, pid: usize, status: usize) -> usize {
        let Some(i) = self.find(pid) else { return 0 };
        let parent = self.table[i].parent;
        self.table[i].transition = status;
        if parent != 0 { self.wake(parent, pid); }
        parent
    }

    // A check from a vfork parent waits for its child. None if the thread
    // is not one. A signal does not end the wait, so it registers for no
    // event: the check after it acts on the signal.
    pub fn check(&mut self, req: &Request) -> Option<Message> {
        let i = self.vforks.iter().position(|v| v.child != 0 && v.tid == req.tid)?;
        let v = &mut self.vforks[i];
        if v.done {
            let result = v.result;
            *v = NO_VFORK;
            return Some(req.token.reply_and_receive(result, &[]))
        }
        v.token = req.token;
        Some(req.token.wait_and_receive(0, 0))
    }

    // The process has a new program, or is gone: its vfork parent goes on.
    pub fn released(&mut self, pid: usize) {
        for v in self.vforks.iter_mut().filter(|v| v.child == pid) {
            if v.token != Token::NONE {
                v.token.reply(v.result, &[]);
                *v = NO_VFORK;
            } else {
                v.done = true;
            }
        }
    }

    // A process is gone. Its live children go to PID 1, and its parent
    // gets SIGCHLD and can collect the status, unless it ignores SIGCHLD.
    // Its callers were revoked.
    pub fn exited(&mut self, pid: usize, status: usize) {
        self.released(pid);
        let heir = self.heir(pid);
        // Without its first process a PID namespace ends, and all in it.
        if let Some(id) = pids::ended(pid) {
            for i in 0..PROCESSES {
                let p = self.table[i];
                if p.pid != 0 && p.pid != pid && !p.exited && pids::within(pids::of(p.pid), id) {
                    signal::end(p.pid);
                }
            }
        }
        // Children that had already exited go along, and their new parent
        // hears of each as of a child's exit.
        for i in 0..PROCESSES {
            let c = self.table[i];
            if c.pid == 0 || c.parent != pid { continue }
            if c.mourns != 0 && !c.exited { signal::bereaved(c.pid, pid, c.mourns); }
            if heir == 0 {
                if c.exited { self.drop(i) } else { self.table[i].parent = 0 }
                continue
            }
            self.table[i].parent = heir;
            if !c.exited { continue }
            let number = pids::local(pids::of(heir), c.pid);
            if signal::reaps_children(heir) {
                self.drop(i);
                self.settle(heir);
            } else {
                self.wake(heir, c.pid);
            }
            let (code, value) = child_status(c.status);
            signal::child_exited(heir, number, code, value);
        }
        for w in self.waiters.iter_mut().filter(|w| w.group == pid) { *w = NO_WAITER; }
        for v in self.vforks.iter_mut().filter(|v| v.child != 0 && v.group == pid) { *v = NO_VFORK; }
        let Some(i) = self.find(pid) else { return };
        let parent = self.table[i].parent;
        if parent == 0 || status == NOT_STARTED {
            self.drop(i);
            return
        }
        // Collecting the child frees its number.
        let number = pids::local(pids::of(parent), pid);
        if signal::reaps_children(parent) {
            self.drop(i);
            self.settle(parent);
        } else {
            self.table[i].exited = true;
            self.table[i].status = status;
            self.wake(parent, pid);
        }
        let (code, value) = child_status(status);
        signal::child_exited(parent, number, code, value);
    }

    // The oldest waiter that this child satisfies collects it. Waiters
    // that only look (WNOWAIT) leave it for the next.
    fn wake(&mut self, parent: usize, pid: usize) {
        for w in 0..WAITERS {
            let waiter = self.waiters[w];
            if waiter.token == Token::NONE || waiter.group != parent || !self.wants(waiter.wanted, pid) { continue }
            if !waiter.token.live() { self.waiters[w] = NO_WAITER; continue }
            if let Some(result) = self.collect(&waiter) {
                self.waiters[w] = NO_WAITER;
                if waiter.token.reply(result, signal::before_return(parent)) && !waiter.keep && result != EFAULT { break }
            }
        }
    }

    // Waiters that no child left can satisfy fail with ECHILD, as for a
    // parent that ignores SIGCHLD once its children are gone.
    fn settle(&mut self, parent: usize) {
        for w in 0..WAITERS {
            let waiter = self.waiters[w];
            if waiter.token == Token::NONE || waiter.group != parent || self.has(parent, waiter.wanted) { continue }
            self.waiters[w] = NO_WAITER;
            waiter.token.reply(ECHILD, signal::before_return(parent));
        }
    }

    // Drops waiters whose callers have gone.
    pub fn revoke(&mut self) {
        for w in self.waiters.iter_mut().filter(|w| w.token != Token::NONE && !w.token.live()) { *w = NO_WAITER; }
        for v in self.vforks.iter_mut().filter(|v| v.token != Token::NONE && !v.token.live()) { *v = NO_VFORK; }
    }

    fn wants(&self, wanted: Wanted, pid: usize) -> bool {
        match wanted {
            Wanted::Any => true,
            Wanted::Pid(p) => p == pid,
            Wanted::Group(g) => self.pgid(pid) == Some(g),
        }
    }

    // Whether the parent has a child, alive or not, that the wait wants.
    fn has(&self, parent: usize, wanted: Wanted) -> bool {
        self.table.iter().any(|c| c.pid != 0 && c.parent == parent && self.wants(wanted, c.pid))
    }

    // wait4(pid, status, options, rusage): a PID, any child (-1), the
    // caller's process group (0), or a process group (below -1).
    pub fn wait4(&mut self, req: Request) -> Message {
        let [pid, status, options, rusage, ..] = req.args;
        let options = options as u32 as usize;
        if options & !WAIT4_FLAGS != 0 { return req.token.reply_and_receive(EINVAL, &[]) }
        // A number that its namespace has not given out matches no child.
        let space = pids::of(req.group);
        let wanted = match pid as i32 {
            -1 => Wanted::Any,
            0 => Wanted::Group(self.pgid(req.group).unwrap_or(req.group)),
            p if p < 0 => Wanted::Group(pids::global(space, p.unsigned_abs() as usize)),
            p => Wanted::Pid(pids::global(space, p as usize)),
        };
        let waiter = Waiter { token: req.token, group: req.group, wanted, options: options | WEXITED, waitid: false, keep: false, out: status, rusage };
        self.wait(req, waiter, options & WNOHANG != 0)
    }

    // waitid(idtype, id, infop, options, rusage): P_ALL, P_PID, or P_PGID
    // (the caller's own for zero).
    pub fn waitid(&mut self, req: Request) -> Message {
        let [kind, id, info, options, rusage, ..] = req.args;
        if options & !WAITID_FLAGS != 0 || options & (WEXITED | WSTOPPED | WCONTINUED) == 0 {
            return req.token.reply_and_receive(EINVAL, &[])
        }
        let wanted = match (kind, id as i32) {
            (0, _) => Wanted::Any,
            (1, p) if p > 0 => Wanted::Pid(p as usize),
            (2, 0) => Wanted::Group(self.pgid(req.group).unwrap_or(req.group)),
            (2, g) if g > 0 => Wanted::Group(g as usize),
            _ => return req.token.reply_and_receive(EINVAL, &[]),
        };
        let waiter = Waiter { token: req.token, group: req.group, wanted, options, waitid: true,
                              keep: options & WNOWAIT != 0, out: info, rusage };
        self.wait(req, waiter, options & WNOHANG != 0)
    }

    fn wait(&mut self, req: Request, waiter: Waiter, nohang: bool) -> Message {
        let token = req.token;
        // A check ended the wait: a signal is to be acted on, unless a
        // child is ready to collect after all.
        if req.event != 0 {
            if let Some(w) = self.waiters.iter_mut().find(|w| w.token == token) { *w = NO_WAITER; }
            if let Some(result) = self.collect(&waiter) { return token.reply_and_receive(result, &[]) }
            return signal::interrupted(req, true)
        }
        if !self.has(req.group, waiter.wanted) { return token.reply_and_receive(ECHILD, &[]) }
        if let Some(result) = self.collect(&waiter) { return token.reply_and_receive(result, &[]) }
        if nohang {
            // waitid reports no child with a zeroed siginfo.
            if waiter.waitid && waiter.out != 0 && !token.write(waiter.out, &[0; 32]) {
                return token.reply_and_receive(EFAULT, &[])
            }
            return token.reply_and_receive(0, &[])
        }
        let Some(w) = self.waiters.iter_mut().find(|w| w.token == Token::NONE) else {
            return token.reply_and_receive(EAGAIN, &[])
        };
        *w = waiter;
        token.wait_and_receive(CHECK, 0)
    }

    // A stop or continuation is consumable once without reaping the child.
    fn collect(&mut self, w: &Waiter) -> Option<usize> {
        let i = self.table.iter().position(|c| {
            let event = if c.exited { WEXITED } else if c.transition == 0xffff { WCONTINUED }
                        else if c.transition != 0 { WSTOPPED } else { 0 };
            event & w.options != 0 && c.parent == w.group && self.wants(w.wanted, c.pid)
        })?;
        let c = self.table[i];
        // Collecting the child may free its number.
        let number = pids::local(pids::of(w.group), c.pid);
        let status = if c.exited { wait_status(c.status) } else { c.transition as u32 };
        if w.waitid {
            if w.out != 0 {
                let (code, value) = if c.exited { child_status(c.status) }
                    else if status == 0xffff { (signal::CLD_CONTINUED, signal::SIGCONT) }
                    else { (signal::CLD_STOPPED, c.transition >> 8) };
                let mut info = [0u8; 32];
                info[0..4].copy_from_slice(&(signal::SIGCHLD as i32).to_le_bytes());
                info[8..12].copy_from_slice(&code.to_le_bytes());
                info[16..20].copy_from_slice(&(number as i32).to_le_bytes());
                info[20..24].copy_from_slice(&c.ids[0].to_le_bytes());
                info[24..28].copy_from_slice(&(value as i32).to_le_bytes());
                if !w.token.write(w.out, &info) { return Some(EFAULT) }
            }
        } else if w.out != 0 && !w.token.write(w.out, &status.to_le_bytes()) {
            return Some(EFAULT)
        }
        if w.rusage != 0 && !w.token.write(w.rusage, &[0; RUSAGE]) { return Some(EFAULT) }
        if !w.keep {
            if c.exited { self.drop(i); } else {
                self.table[i].transition = 0;
                delegate::collected(c.pid, c.transition);
            }
        }
        Some(if w.waitid { 0 } else { number })
    }

    // setpgid(pid, pgid): the caller or a child of it, not a session
    // leader, joins a group of its session or starts one under its own ID.
    pub fn setpgid(&mut self, caller: usize, pid: usize, pgid: usize) -> usize {
        let (pid, pgid) = (pid as i32, pgid as i32);
        if pid < 0 || pgid < 0 { return EINVAL }
        let pid = if pid == 0 { caller } else { pid as usize };
        let pgid = if pgid == 0 { pid } else { pgid as usize };
        let Some(i) = self.find(pid).filter(|&i| pid == caller || self.table[i].parent == caller) else { return ESRCH };
        let Some(me) = self.find(caller) else { return ESRCH };
        let (sid, target) = (self.table[me].sid, self.table[i]);
        if target.sid == target.pid || target.sid != sid { return EPERM }
        if pgid != pid && !self.table.iter().any(|p| p.pid != 0 && !p.exited && p.pgid == pgid && p.sid == sid) {
            return EPERM
        }
        self.table[i].pgid = pgid;
        0
    }

    pub fn getpgid(&self, caller: usize, pid: usize) -> usize {
        let pid = if pid as i32 == 0 { caller } else { pid as i32 as usize };
        self.find(pid).map_or(ESRCH, |i| self.table[i].pgid)
    }

    pub fn getsid(&self, caller: usize, pid: usize) -> usize {
        let pid = if pid as i32 == 0 { caller } else { pid as i32 as usize };
        self.find(pid).map_or(ESRCH, |i| self.table[i].sid)
    }

    // A process that leads no group starts a session and a group.
    pub fn setsid(&mut self, caller: usize) -> usize {
        if self.table.iter().any(|p| p.pid != 0 && p.pgid == caller) { return EPERM }
        let Some(i) = self.find(caller) else { return ESRCH };
        self.table[i].pgid = caller;
        self.table[i].sid = caller;
        caller
    }
}

// What a clone that is not a thread may ask for: an exit signal, a vfork
// (sharing memory only while the parent waits, which a copy serves as
// well), a thread pointer and the ID words.
pub const CLONE_VM: usize = 0x100;
pub const CLONE_VFORK: usize = 0x4000;
pub const CLONE_SETTLS: usize = 0x80000;
pub const CLONE_PARENT_SETTID: usize = 0x100000;
pub const CLONE_CHILD_CLEARTID: usize = 0x200000;
pub const CLONE_CHILD_SETTID: usize = 0x1000000;
pub const FORK_FLAGS: usize = 0xff | CLONE_VM | CLONE_VFORK | CLONE_SETTLS | CLONE_PARENT_SETTID
    | CLONE_CHILD_CLEARTID | CLONE_CHILD_SETTID;
// And with the dispatcher, which keeps all namespaces but those of mounts
// and PIDs. The VFS keeps apart the sockets of those of networks.
pub const CLONE_PARENT: usize = 0x8000;
pub const CLONE_NEWNS: usize = 0x20000;
pub const CLONE_NEWUSER: usize = 0x1000_0000;
pub const CLONE_NEWPID: usize = 0x2000_0000;
pub const NAMESPACES: usize = CLONE_NEWNS | CLONE_NEWUSER | CLONE_NEWPID | 0x0200_0000 | 0x0400_0000 | 0x0800_0000 | CLONE_NEWNET;
pub const CLONE_NEWNET: usize = 0x4000_0000;

pub fn unsupported(flags: usize, namespaces: Option<usize>, euid: u32) -> Option<usize> {
    let known = FORK_FLAGS | namespaces.map_or(0, |mask| CLONE_PARENT | mask);
    if flags & !known != 0 { return Some(ENOSYS) }
    // A new user namespace gives its creator the right to the others.
    if flags & NAMESPACES != 0 && flags & CLONE_NEWUSER == 0 && euid != 0 { return Some(EPERM) }
    if flags & CLONE_VM != 0 && flags & CLONE_VFORK == 0 { return Some(EINVAL) }
    None
}
