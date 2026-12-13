// Processes when the server runs alone: fork and vfork through clone, who
// is whose child, exit statuses until wait4 collects them, and the callers
// waiting in wait4 or for a vforked child to exec or exit. EL1 copies the
// address space and tells the server when a process's address space is
// gone, with its status (Message::Exited).
use crate::abi::{Message, Request, Token};
use crate::abi::events::CHECK;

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
// WUNTRACED, WCONTINUED, __WNOTHREAD, __WALL and __WCLONE change nothing
// without signals or stops.
const WAIT_FLAGS: usize = WNOHANG | 2 | 8 | 0x2000_0000 | 0x4000_0000 | 0x8000_0000;
const RUSAGE: usize = 144;

#[derive(Clone, Copy)]
struct Child { pid: usize, parent: usize, status: usize, exited: bool }
const NO_CHILD: Child = Child { pid: 0, parent: 0, status: 0, exited: false };

// A wait4 caller parked until one of its children exits.
#[derive(Clone, Copy)]
struct Waiter { token: Token, group: usize, pid: isize, status: usize, rusage: usize }
const NO_WAITER: Waiter = Waiter { token: Token::NONE, group: 0, pid: 0, status: 0, rusage: 0 };

// A vfork parent thread: it waits at its first check after the clone until
// the child execs or exits. result is the child's PID, its clone result.
#[derive(Clone, Copy)]
struct Vfork { child: usize, tid: usize, group: usize, token: Token, result: usize, done: bool }
const NO_VFORK: Vfork = Vfork { child: 0, tid: 0, group: 0, token: Token::NONE, result: 0, done: false };

const CHILDREN: usize = 1024;
const WAITERS: usize = 256;
const VFORKS: usize = 64;

pub struct Processes {
    children: [Child; CHILDREN],
    waiters: [Waiter; WAITERS],
    vforks: [Vfork; VFORKS],
}

// Zero-initialized, so it lives in the server's state region.
pub static mut PROCESSES: Processes = Processes {
    children: [NO_CHILD; CHILDREN],
    waiters: [NO_WAITER; WAITERS],
    vforks: [NO_VFORK; VFORKS],
};

pub fn processes() -> &'static mut Processes { unsafe { &mut *(&raw mut PROCESSES) } }

// Linux's wait status for a kernel exit status.
fn wait_status(status: usize) -> u32 {
    match status {
        0..=255 => (status as u32) << 8,
        FAULT => SIGSEGV as u32,
        s => ((s - FAULT) & 0x7f) as u32,
    }
}

impl Processes {
    // Records a child about to be forked. False if the table is full.
    pub fn add(&mut self, pid: usize, parent: usize) -> bool {
        let Some(c) = self.children.iter_mut().find(|c| c.pid == 0) else { return false };
        *c = Child { pid, parent, status: 0, exited: false };
        true
    }

    // Makes the thread wait at its next check until the child execs or
    // exits, as vfork does. False if the table is full.
    pub fn add_vfork(&mut self, child: usize, tid: usize, group: usize) -> bool {
        let Some(v) = self.vforks.iter_mut().find(|v| v.child == 0) else { return false };
        *v = Vfork { child, tid, group, token: Token::NONE, result: child, done: false };
        true
    }

    pub fn parent(&self, pid: usize) -> usize {
        self.children.iter().find(|c| c.pid == pid).map_or(0, |c| c.parent)
    }

    // A check from a vfork parent waits for its child. None if the thread
    // is not one.
    pub fn check(&mut self, req: &Request) -> Option<Message> {
        let i = self.vforks.iter().position(|v| v.child != 0 && v.tid == req.tid)?;
        let v = &mut self.vforks[i];
        if v.done {
            let result = v.result;
            *v = NO_VFORK;
            return Some(req.token.reply_and_receive(result, &[]))
        }
        v.token = req.token;
        Some(req.token.wait_and_receive(CHECK, 0))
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

    // A process is gone. Its parent can collect the status, its children
    // become orphans that nobody collects, and its callers were revoked.
    pub fn exited(&mut self, pid: usize, status: usize) {
        self.released(pid);
        for c in self.children.iter_mut().filter(|c| c.pid != 0 && c.parent == pid) {
            if c.exited { *c = NO_CHILD } else { c.parent = 0 }
        }
        for w in self.waiters.iter_mut().filter(|w| w.group == pid) { *w = NO_WAITER; }
        for v in self.vforks.iter_mut().filter(|v| v.child != 0 && v.group == pid) { *v = NO_VFORK; }
        let Some(i) = self.children.iter().position(|c| c.pid == pid) else { return };
        let parent = self.children[i].parent;
        if parent == 0 || status == NOT_STARTED {
            self.children[i] = NO_CHILD;
            return
        }
        self.children[i].exited = true;
        self.children[i].status = status;
        // The oldest waiter that this child satisfies collects it.
        for w in 0..WAITERS {
            let waiter = self.waiters[w];
            if waiter.group != parent || !matches(waiter.pid, pid) { continue }
            self.waiters[w] = NO_WAITER;
            if !waiter.token.live() { continue }
            if let Some(result) = self.collect(waiter.token, parent, waiter.pid, waiter.status, waiter.rusage) {
                if waiter.token.reply(result, &[]) { break }
            }
        }
    }

    // Drops waiters whose callers have gone.
    pub fn revoke(&mut self) {
        for w in self.waiters.iter_mut().filter(|w| w.token != Token::NONE && !w.token.live()) { *w = NO_WAITER; }
        for v in self.vforks.iter_mut().filter(|v| v.token != Token::NONE && !v.token.live()) { *v = NO_VFORK; }
    }

    // wait4(pid, status, options, rusage). A process group (0 or below -1)
    // means any child: there are no process groups yet.
    pub fn wait4(&mut self, req: Request) -> Message {
        let token = req.token;
        let [pid, status, options, rusage, ..] = req.args;
        let pid = pid as i32 as isize;
        if options & !WAIT_FLAGS != 0 {
            return token.reply_and_receive(EINVAL, &[])
        }
        // A check delivers a waiting call again: look afresh.
        if req.event != 0 {
            if let Some(w) = self.waiters.iter_mut().find(|w| w.token == token) { *w = NO_WAITER; }
        }
        if !self.children.iter().any(|c| c.pid != 0 && c.parent == req.group && matches(pid, c.pid)) {
            return token.reply_and_receive(ECHILD, &[])
        }
        if let Some(result) = self.collect(token, req.group, pid, status, rusage) {
            return token.reply_and_receive(result, &[])
        }
        if options & WNOHANG != 0 { return token.reply_and_receive(0, &[]) }
        let Some(w) = self.waiters.iter_mut().find(|w| w.token == Token::NONE) else {
            return token.reply_and_receive(EAGAIN, &[])
        };
        *w = Waiter { token, group: req.group, pid, status, rusage };
        token.wait_and_receive(CHECK, 0)
    }

    // Collects an exited child of the group, writing its status and zero
    // usage. None if none has exited yet.
    fn collect(&mut self, token: Token, group: usize, pid: isize, status: usize, rusage: usize) -> Option<usize> {
        let i = self.children.iter().position(|c| c.pid != 0 && c.exited && c.parent == group && matches(pid, c.pid))?;
        let c = self.children[i];
        if status != 0 && !token.write(status, &wait_status(c.status).to_le_bytes()) { return Some(EFAULT) }
        if rusage != 0 && !token.write(rusage, &[0; RUSAGE]) { return Some(EFAULT) }
        self.children[i] = NO_CHILD;
        Some(c.pid)
    }
}

fn matches(wanted: isize, pid: usize) -> bool {
    wanted <= 0 || wanted as usize == pid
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

pub fn unsupported(flags: usize) -> Option<usize> {
    if flags & !FORK_FLAGS != 0 { return Some(ENOSYS) }
    if flags & CLONE_VM != 0 && flags & CLONE_VFORK == 0 { return Some(EINVAL) }
    None
}
