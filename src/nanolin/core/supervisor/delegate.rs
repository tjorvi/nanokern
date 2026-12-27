// An opt-in second supervisor in a Linux parent (linux/service/guest.py).
// Keep the kernel tokens here. A parent can only answer a selected call
// from its bound tree, and access only that call's declared input and output buffers.
use crate::abi::{self, Message, Request, Token, events::{CHECK, TIMER}};
use crate::{handoff, pids, process::processes, python::{self, Turn}, seccomp, signal, standalone::{self, ENOSYS}};

const PR_SET_NAME: u32 = 15;
const PR_GET_NAME: u32 = 16;
const PR_SET_SECCOMP: u32 = 22;
pub const PR_NANO: usize = 0x4e414e4f;
const BIND: usize = 1;
const RECEIVE: usize = 2;
const REPLY: usize = 3;
const READ: usize = 4;
const WRITE: usize = 5;
const BIND_TREE: usize = 6;
const BIND_ASYNC: usize = 7;
const BIND_LIFECYCLE: usize = 8;
const BIND_SERVICE: usize = 9;
const TIMER_SIGNAL: usize = 10;
const SIGNAL_STATE: usize = 11;
const METADATA: usize = 12;
const RECEIVE_IMAGE: usize = 13;
const AREAS: usize = 14;
// Where a member's children start: a PID namespace by its number, or a new
// one inside the present one for zero. The result is its number.
const NEST: usize = 15;
const ADOPT: usize = 16; // PR_SET_CHILD_SUBREAPER
const MOURN: usize = 17; // PR_SET_PDEATHSIG
// A seccomp filter for the thread of a call: its program here and how many
// instructions, with bit 32 set for the thread's whole group.
const SECCOMP: usize = 18;
const CGROUP: usize = 19;
const SET_IDS: usize = 20;
const LIMITS: usize = 21;
// Drop namespace creation flags the dispatcher does not implement.
// Fork is committed before its notice can reach the dispatcher.
const DROP_NAMESPACES: usize = 22;
// RECEIVE results. INTERRUPT completes an already delivered CALL.
const CALL: usize = 1;
const FORK: usize = 2;
const EXIT: usize = 3;
const CANCEL: usize = 4;
const TIMEOUT: usize = 5;
const THREAD: usize = 6;
const THREAD_EXIT: usize = 7;
const EXEC: usize = 8;
const INTERRUPT: usize = 9;
const IO_READY: usize = 10;
const IO_INTERRUPTED: usize = 11;
const JOB_CHANGE: usize = 12;
const REAPED: usize = 13;
const SERVICE_MESSAGE: usize = 14;
const EINTR: usize = (-4isize) as usize;
const ERESTARTSYS: usize = (-512isize) as usize;
const ECHILD: usize = (-10isize) as usize;
const EFAULT: usize = (-14isize) as usize;
const EBUSY: usize = (-16isize) as usize;
const EINVAL: usize = (-22isize) as usize;
const ENOMEM: usize = (-12isize) as usize;
const ESRCH: usize = (-3isize) as usize;
const EAGAIN: usize = (-11isize) as usize;
const ENOSPC: usize = (-28isize) as usize;

struct Link {
    parent: usize,
    child: usize,
    tree: bool,
    receiver: Token,
    address: usize,
    asynchronous: bool,
    lifecycle: bool,
    service: bool,
    disabled_ns: u32,
    exec_buffer: usize,
    turn: Turn, // What Python is busy with.
    starting: usize, // The process whose exec it heard of last
}

const EMPTY: Link = Link { parent: 0, child: 0, tree: false, receiver: Token::NONE, address: 0, asynchronous: false, lifecycle: false, service: false, disabled_ns: 0, exec_buffer: 0, turn: Turn::NONE, starting: 0 };
use crate::limits::dispatcher::{CALLS as MOST_CALLS, EXEC_RECORD_BYTES as EXEC_BYTES, TASKS, TREES};
static mut LINKS: [Link; TREES] = [const { EMPTY }; TREES];

fn links() -> &'static mut [Link] { unsafe { &mut *(&raw mut LINKS) } }

// A process (FORK) or thread (THREAD, EXEC) reserves its exit notice
// when it joins. Exec and group exit implicitly retire surviving threads,
// but their earlier start notices must still reach the dispatcher.
// Bounded exec records survive until the corresponding ordered notice.
// Keep the bytes off the server stack when recycling a Member.
static mut IMAGES: [[u8; EXEC_BYTES]; TASKS] = [[0; EXEC_BYTES]; TASKS];
struct Member {
    image: usize,
    size: usize,
    argc: usize,
    root: usize,
    group: usize,
    tid: usize,
    parent: usize,
    creator: usize,
    kind: usize,
    start: usize,
    change: usize,
    transition: usize,
    exit: usize,
    status: usize,
    // The exit was delivered, and the parent, also in the tree, has yet to
    // collect the zombie. `gone` is when it did.
    zombie: bool,
    gone: usize,
    retired: bool,
    name: [u8; 16],
    // What the fork asked for, and the task's PID namespace and numbers.
    flags: usize,
    space: u32,
    numbers: [u32; pids::LEVELS],
    heir: usize, // Who gets an exited process's children.
}
impl Member {
    fn next(&self) -> usize {
        if self.start != 0 { self.start } else if self.change != 0 { self.change }
        else if self.zombie { self.gone } else { self.exit }
    }

    fn notice(&self, lifecycle: bool) -> (usize, [usize; 10]) {
        let mut packet = [0; 10];
        packet[0] = self.next();
        packet[1] = self.tid;
        if self.start != 0 && self.kind != EXEC {
            let n = self.numbers;
            packet[5] = self.space as usize;
            packet[6] = n[0] as usize | (n[1] as usize) << 32;
            packet[7] = n[2] as usize;
        }
        if self.kind == FORK {
            if self.start == 0 && self.change != 0 {
                packet[3] = self.transition;
                // Whether a wait has taken it already.
                packet[4] = (processes().transition(self.group) == 0) as usize;
                return (JOB_CHANGE, packet)
            }
            if self.zombie { return (REAPED, packet) }
            packet[2] = self.parent;
            if self.start == 0 { packet[3] = self.status; packet[4] = self.heir; } else { packet[4] = self.flags; }
            if lifecycle && self.start != 0 {
                packet[3] = self.creator;
                packet[8] = crate::cgroup::of(self.group) as usize;
            }
            (if self.start != 0 { FORK } else { EXIT }, packet)
        } else {
            packet[9] = self.group;
            if self.kind == EXEC && self.start != 0 {
                packet[3] = usize::from_le_bytes(self.name[..8].try_into().unwrap());
                packet[4] = usize::from_le_bytes(self.name[8..].try_into().unwrap());
                packet[5] = self.size;
                packet[6] = self.argc;
            }
            if self.start != 0 { packet[2] = self.creator; }
            (if self.start != 0 { self.kind } else { THREAD_EXIT }, packet)
        }
    }
}
const UNUSED: Member = Member {
    image: 0, size: 0, argc: 0,
    root: 0, group: 0, tid: 0, parent: 0, creator: 0, kind: 0, start: 0, change: 0, transition: 0, exit: 0, status: 0, zombie: false, gone: 0, retired: false, name: [0; 16],
    flags: 0, space: 0, numbers: [0; pids::LEVELS], heir: 0,
};
static mut MEMBERS: [Member; TASKS] = [const { UNUSED }; TASKS];
fn members() -> &'static mut [Member] { unsafe { &mut *(&raw mut MEMBERS) } }

fn join(root: usize, group: usize, parent: usize, creator: usize, lifecycle: bool,
        flags: usize, space: u32, numbers: [u32; pids::LEVELS]) -> bool {
    let mut free = members().iter_mut().filter(|m| m.root == 0);
    let Some(process) = free.next() else { return false };
    if lifecycle {
        let Some(leader) = free.next() else { return false };
        *leader = Member { root, group, tid: group, kind: THREAD, ..UNUSED };
    }
    *process = Member {
        root, group, tid: group, parent, creator, kind: FORK,
        start: if parent == 0 { 0 } else { sequence() }, flags, space, numbers, ..UNUSED
    };
    true
}

fn retire_threads(group: usize) {
    for m in members().iter_mut().filter(|m| m.group == group && m.kind != FORK && m.exit == 0) {
        if m.start == 0 { *m = UNUSED; } else { m.retired = true; }
    }
}

fn sequence() -> usize {
    unsafe { let seq = NEXT; NEXT = seq.wrapping_add(1).max(1); seq }
}

// Calls and notices share one sequence so a fork snapshots the parent's
// state before any later call by either process.
struct Pending {
    child: usize,
    caller: Token,
    delivered: bool,
    interrupt: Option<Request>,
    metadata: Option<handoff::Metadata>,
    kind: usize,
    queued: u64, // When it got here.
    packet: [usize; 10], // sequence, tid, syscall, six argument slots, tgid
}
const FREE: Pending = Pending { child: 0, caller: Token::NONE, delivered: false, interrupt: None, metadata: None, kind: CALL, queued: 0, packet: [0; 10] };
static mut CALLS: [Pending; MOST_CALLS] = [const { FREE }; MOST_CALLS];
static mut NEXT: usize = 1;

fn calls() -> &'static mut [Pending] { unsafe { &mut *(&raw mut CALLS) } }

impl Pending {
    // INTERRUPT can race the original reply while the dispatcher is
    // handling a call. Both refer to the same live sequence.
    fn accepts(&self, child: usize, sequence: usize) -> bool {
        self.child == child && (self.delivered || self.kind == INTERRUPT) && self.packet[0] == sequence
    }

    fn cancel(&mut self, asynchronous: bool) {
        if asynchronous && (self.delivered || self.kind == INTERRUPT) {
            self.interrupt = None;
            self.kind = CANCEL;
            // Keep the sequence until Python drops the deferred work.
            self.caller = Token::NONE;
            self.delivered = false;
        } else {
            *self = FREE;
        }
    }
}

// An exec can revoke a sibling's wait without ending the whole group.
pub fn revoke() {
    for link in links().iter_mut().filter(|l| l.child != 0) {
        if link.receiver != Token::NONE && !link.receiver.live() { link.receiver = Token::NONE; }
        for call in calls().iter_mut().filter(|c| c.child == link.child) {
            if call.caller != Token::NONE && !call.caller.live() {
                call.cancel(link.asynchronous);
            }
        }
        link.deliver();
    }
}

impl Link {
    fn deliver(&mut self) -> bool {
        if self.receiver == Token::NONE { return false }
        let call = calls().iter_mut().filter(|c| c.child == self.child && !c.delivered)
            .min_by_key(|c| c.packet[0]);
        let notice = members().iter_mut()
            .filter(|m| m.root == self.child && m.next() != 0)
            .min_by_key(|m| m.next());
        let (kind, packet) = match (call.as_deref(), notice.as_deref()) {
            (Some(c), n) if n.is_none_or(|m| c.packet[0] < m.next()) => {
                (c.kind, c.packet)
            }
            (_, Some(m)) => m.notice(self.lifecycle),
            _ => return false,
        };
        let receiver = core::mem::replace(&mut self.receiver, Token::NONE);
        let words = packet.map(usize::to_le_bytes);
        let count = if self.tree { 10 } else { 9 };
        let copied = if kind == EXEC && self.exec_buffer != 0 {
            let m = notice.as_ref().unwrap();
            receiver.write(self.exec_buffer, unsafe { &IMAGES[m.image][..m.size] })
        } else { true };
        if !copied || !receiver.write(self.address, words[..count].as_flattened()) {
            receiver.reply(EFAULT, &[]);
        } else if receiver.reply(kind, &[]) {
            let (what, queued) = match (kind, call.as_deref()) {
                (CALL, Some(c)) => (python::call(c.packet[2]), Some(c.queued)),
                (IO_READY | IO_INTERRUPTED, Some(c)) => (python::pass(c.packet[2]), Some(c.queued)),
                _ => (match kind {
                    FORK => python::FORK, EXIT => python::EXIT, THREAD => python::THREAD, EXEC => python::EXEC,
                    THREAD_EXIT => python::THREAD_EXIT, JOB_CHANGE => python::JOB, _ => python::INTERRUPT,
                }, None),
            };
            self.turn = Turn::start(what, queued);
            if matches!(kind, CALL | INTERRUPT | CANCEL | IO_READY | IO_INTERRUPTED | SERVICE_MESSAGE) {
                let slot = call.unwrap();
                if matches!(kind, CANCEL | SERVICE_MESSAGE) {
                    *slot = FREE;
                } else if kind == CALL && slot.interrupt.is_some() {
                    // A check arrived before the dispatcher saw the call.
                    // First register the wait, then deliver its interrupt.
                    slot.kind = INTERRUPT;
                } else {
                    slot.delivered = true;
                }
            } else if let Some(m) = notice {
                if kind == EXEC { self.starting = m.group; }
                if kind == JOB_CHANGE {
                    m.change = 0;
                } else if m.start != 0 && !m.retired {
                    m.start = 0;
                } else {
                    if kind == EXIT && self.service && m.status != usize::MAX && parent_lives(m) { m.zombie = true; }
                    else { *m = UNUSED; }
                    self.close();
                }
            }
        }
        true
    }

    // Ends the binding with its last member.
    fn close(&mut self) {
        if members().iter().any(|m| m.root == self.child) { return }
        let link = core::mem::replace(self, EMPTY);
        if link.receiver != Token::NONE { link.receiver.reply(ESRCH, &[]); }
    }

    fn copy(&self, req: &Request) -> usize {
        let [_, op, _, sequence, value, length] = req.args;
        let Some(slot) = calls().iter().find(|c| c.accepts(self.child, sequence))
            else { return ESRCH };
        if op == METADATA {
            let Some(info) = slot.metadata else { return EINVAL };
            let words = info.map(u64::to_le_bytes);
            return if req.token.write(value, words.as_flattened()) { 0 } else { EFAULT }
        }
        // Service bindings encode the argument index plus one in the
        // high byte. Never accept a raw child address from the parent.
        let selector = length >> 56;
        let length = length & ((1 << 56) - 1);
        if selector != 0 && !self.service { return EINVAL }
        // Only the parent's address comes from the control call. Derive
        // the child's address and exact byte count from the saved request.
        let [_, _, number, a, b, c, ..] = slot.packet;
        let (index, size) = match (op, number) {
            (WRITE, 43 | 44) => (1, 120),
            (WRITE, 78) if length <= slot.packet[6].min(4096) => (2, length),
            (WRITE, 29) if b==0x5401 => (2, 36),
            (READ, 29) if matches!(b, 0x5402..=0x5404) => (2, 36),
            (WRITE, 29) if matches!(b, 0x540f | 0x5429) => (2, 4),
            (READ, 29) if b==0x5410 => (2, 4),
            (WRITE, 29) if b==0x5413 => (2, 8),
            (READ, 29) if b==0x5414 => (2, 8),
            (READ | WRITE, 29) if b >> 8 == 0x89 && matches!(length, 16 | 40) => (2, length), // Interfaces
            (WRITE, 79) => (2, 128),
            (WRITE, 291) => (4, 256),
            (WRITE, 80) => (1, 128),
            (READ, 90 | 91) if length == 8 => (0, 8),
            (WRITE, 90 | 91) if length == 4 => (0, 4),
            (WRITE, 90) | (READ, 91) if matches!(length, 12 | 24) => (1, length),
            (WRITE, 95) if selector == 3 => (2, 128),
            (WRITE, 95) if selector == 5 => (4, 144),
            (READ, 101) => (0, 16),
            (WRITE, 102 | 108) | (READ, 103) => (1, 32),
            (WRITE, 103) => (2, 32),
            (READ, 107) => (1, 64),
            (WRITE, 107) => (2, 4),
            (READ, 110) => (2, 32),
            (WRITE, 110) => (3, 32),
            (READ, 115) => (2, 16),
            (WRITE, 148 | 150) if (1..=3).contains(&selector) => (selector - 1, 4),
            (WRITE, 158) if length % 4 == 0 && length / 4 <= (a as u32 as usize).min(65536) => (1, length),
            (READ, 159) if a <= 65536 => (1, a * 4),
            (WRITE, 160) => crate::windows::UNAME,
            (READ, 161 | 162) if b <= 64 => (0, b),
            (WRITE, 165) => (1, 144),
            (READ, 167) if a as u32 == PR_SET_NAME => (1, 15),
            // A filter's struct sock_fprog, or the action to ask about, and
            // below the instructions that the former points to.
            (READ, 167) if a as u32 == PR_SET_SECCOMP && selector == 0 => (2, 16),
            (READ, 277) if selector == 0 && matches!(length, 4 | 16) => (2, length),
            (READ, 167 | 277) if selector == 4 && length % 8 == 0 && length <= 8 * seccomp::MAX_PROGRAM
                && (number == 277 || a as u32 == PR_SET_SECCOMP) => (3, length),
            (WRITE, 167) if a as u32 == PR_GET_NAME => (1, 16),
            (WRITE, 167) if matches!(a as u32, 2 | 37) => (1, 4), // PR_GET_PDEATHSIG, PR_GET_CHILD_SUBREAPER
            (WRITE, 169) if selector == 1 => (0, 16),
            (WRITE, 169) if selector == 2 => (1, 8),
            // SysV control commands select a fixed ABI record or an array
            // whose count the dispatcher knows from the semaphore set.
            (WRITE, 187) if matches!(b as u32 & !256, 3 | 12) => (2, 32),
            (WRITE, 187) if matches!(b as u32 & !256, 2 | 11 | 13) => (2, 120),
            (READ, 187) if b as u32 & !256 == 1 => (2, 120),
            (WRITE, 188) if length >= 8 && length - 8 <= c.min(8192) => (1, length),
            (READ, 189) if c <= 8192 => (1, 8 + c),
            (WRITE, 191) if matches!(c as u32 & !256, 3 | 19) => (3, 40),
            (WRITE, 191) if matches!(c as u32 & !256, 2 | 18 | 20) => (3, 88),
            (READ, 191) if c as u32 & !256 == 1 => (3, 88),
            (WRITE, 191) if c as u32 & !256 == 13 && length % 2 == 0 && length <= 64000 => (3, length),
            (READ, 191) if c as u32 & !256 == 17 && length % 2 == 0 && length <= 64000 => (3, length),
            (READ, 192) if length == 16 => (3, 16),
            (READ, 192 | 193) if c <= 500 => (1, c * 6),
            _ => return EINVAL,
        };
        if length != size || (selector != 0 && selector != index + 1) { return EINVAL }
        let mut address = slot.packet[3 + index];
        if matches!(number, 167 | 277) && index == 3 {
            let mut program = [0u8; 16];
            if !slot.caller.read(c, &mut program) { return EFAULT }
            address = usize::from_le_bytes(program[8..].try_into().unwrap());
        }
        if size == 0 { return 0 }
        if address == 0 { return EFAULT }
        // Group lists can span 256 KiB. Bound stack use regardless of size.
        let mut buffer = [0; 1024];
        if op == READ && number == 167 && a as u32 == PR_SET_NAME {
            let bytes = &mut buffer[..size];
            // A short name can end just before an unmapped page. Never
            // expose bytes following its terminator to the dispatcher.
            let first = size.min(crate::load::PAGE - address % crate::load::PAGE);
            if !slot.caller.read(address, &mut bytes[..first]) { return EFAULT }
            if first < size && !bytes[..first].contains(&0) {
                let Some(next) = address.checked_add(first) else { return EFAULT };
                if !slot.caller.read(next, &mut bytes[first..]) { return EFAULT }
            }
            if let Some(end) = bytes.iter().position(|&b| b == 0) { bytes[end..].fill(0); }
            return if req.token.write(value, bytes) { 0 } else { EFAULT }
        }
        if address.checked_add(size).is_none() || value.checked_add(size).is_none() { return EFAULT }
        let (from, src, to, dst) = if op == READ {
            (slot.caller, address, req.token, value)
        } else {
            (req.token, value, slot.caller, address)
        };
        for offset in (0..size).step_by(buffer.len()) {
            let n = (size - offset).min(buffer.len());
            if !from.read(src + offset, &mut buffer[..n]) || !to.write(dst + offset, &buffer[..n]) {
                return EFAULT
            }
        }
        0
    }
}

// Whether Python keeps this process for its parent to collect.
fn parent_lives(m: &Member) -> bool {
    let parent = processes().parent(m.group);
    members().iter().any(|p| p.kind == FORK && p.group == parent && p.root == m.root && p.exit == 0)
}

// A process has been collected, or left nothing to collect. Under load
// Python may not have heard of its exit yet, nor even of its start. Then it
// need not hear of either, unless it is to hear of a child that inherits
// from it: short-lived processes do not add to the queue that outlives them.
pub fn reaped(pid: usize) {
    let Some(m) = members().iter_mut().find(|m| m.kind == FORK && m.group == pid && m.exit != 0) else { return };
    let child = m.root;
    let Some(link) = links().iter_mut().find(|l| l.child == child && l.service) else { return };
    if m.zombie {
        m.gone = sequence();
        link.deliver();
        return
    }
    m.status = usize::MAX;
    if members().iter().any(|n| n.kind == FORK && n.start != 0 && n.parent == pid) { return }
    // A namespace it was to start has more to it than the process.
    let unknown = m.start != 0 && m.flags & crate::process::NAMESPACES == 0;
    for m in members().iter_mut().filter(|m| m.root == child && m.group == pid) {
        if unknown || m.kind == EXEC && m.start != 0 { *m = UNUSED; }
    }
    link.close();
}

// A wait took a process's stop or continuation.
pub fn collected(pid: usize, status: usize) {
    let Some(m) = members().iter_mut().find(|m| m.kind == FORK && m.group == pid && m.exit == 0) else { return };
    if let Some(link) = links().iter_mut().find(|l| l.child == m.root && l.service) {
        m.transition = status;
        if m.change == 0 { m.change = sequence(); }
        link.deliver();
    }
}

fn root(pid: usize) -> usize {
    members().iter().find(|m| m.kind == FORK && m.group == pid && m.exit == 0).map_or(pid, |m| m.root)
}

pub fn bound(group: usize) -> bool {
    let child = root(group);
    links().iter().any(|l| l.child == child)
}

pub fn thread_name(group: usize, option: usize) -> bool {
    if !matches!(option as u32, PR_SET_NAME | PR_GET_NAME) { return false }
    let child = root(group);
    links().iter().any(|l| l.child == child && l.lifecycle)
}

pub fn fork_namespaces(group: usize) -> Option<usize> {
    let child = root(group);
    links().iter().find(|l| l.child == child && l.service)
        .map(|l| crate::process::NAMESPACES & !(l.disabled_ns as usize))
}

pub fn service(group: usize) -> bool { fork_namespaces(group).is_some() }

pub fn asynchronous(group: usize) -> bool {
    let child = root(group);
    links().iter().any(|l| l.child == child && l.asynchronous)
}

pub fn forked(parent: usize, creator: usize, pid: usize, flags: usize, space: u32, numbers: [u32; pids::LEVELS]) -> bool {
    let child = root(parent);
    let Some(link) = links().iter_mut().find(|l| l.child == child && l.tree) else { return true };
    if !join(child, pid, parent, creator, link.lifecycle, flags, space, numbers) { return false }
    link.deliver();
    true
}

pub fn cloned(group: usize, creator: usize, tid: usize, numbers: [u32; pids::LEVELS]) -> bool {
    let child = root(group);
    let Some(link) = links().iter_mut().find(|l| l.child == child && l.lifecycle) else { return true };
    let Some(m) = members().iter_mut().find(|m| m.root == 0) else { return false };
    *m = Member { root: child, group, tid, creator, kind: THREAD, start: sequence(), numbers, ..UNUSED };
    link.deliver();
    true
}

pub fn thread_exited(tid: usize) {
    let Some(m) = members().iter_mut().find(|m|
        m.tid == tid && m.kind != FORK && !m.retired && m.exit == 0
    ) else { return };
    m.exit = sequence();
    let child = m.root;
    if let Some(link) = links().iter_mut().find(|l| l.child == child) { link.deliver(); }
}

// `exe` is the path of the file that runs, which for a script is not the
// one it was started by.
pub fn executed(group: usize, creator: usize, strings: &crate::load::Strings, argc: usize, exe: &[u8]) -> bool {
    let path = strings.last_string();
    let child = root(group);
    let Some(link) = links().iter_mut().find(|l| l.child == child && l.lifecycle) else { return true };
    // Reuse a live thread slot if its start has already been delivered.
    let Some(slot) = members().iter().position(|m| m.root == 0 ||
        (m.group == group && m.kind != FORK && m.next() == 0)) else { return false };
    retire_threads(group);
    let m = &mut members()[slot];
    *m = Member { root: child, group, tid: group, creator, kind: EXEC, start: sequence(), ..UNUSED };
    let name = path.rsplit(|&b| b == b'/').next().unwrap();
    let n = name.len().min(15);
    m.name[..n].copy_from_slice(&name[..n]);
    if link.service {
        let data = strings.packed();
        let data = &data[..data.len() - path.len() - 1];
        m.size = (data.len() + exe.len() + 1).min(EXEC_BYTES);
        m.image = slot;
        m.argc = argc;
        // Keep the executable path even when the argument block is long.
        let prefix = exe.len() + 1;
        let image = unsafe { &mut IMAGES[slot] };
        image[..exe.len()].copy_from_slice(exe);
        image[exe.len()] = 0;
        image[prefix..m.size].copy_from_slice(&data[..m.size-prefix]);
    }
    // EXEC supersedes any outstanding work for the old address space.
    for call in calls().iter_mut().filter(|c| c.packet[9] == group) { *call = FREE; }
    true
}

// Whether a dispatcher is to hear of what became of the group.
pub fn follows(group: usize) -> bool {
    let child = root(group);
    child != 0 && links().iter().any(|l| l.child == child && l.lifecycle)
}

// The dispatcher hears of an exec once the kernel has made it, and so told
// the VFS. It asks the VFS at once for the owner and mode of the program,
// and before that would get those of the one the process ran until now.
pub fn announce(group: usize) {
    let child = root(group);
    if let Some(link) = links().iter_mut().find(|l| l.child == child) { link.deliver(); }
}

// Fork copies the VFS table. Publish subsequent group changes before
// the caller can resume, including setpgid on another process.
fn job_notice(pid: usize) -> [usize; 4] {
    let table = processes();
    let job = table.getsid(pid, 0) << 32 | table.getpgid(pid, 0);
    [standalone::NOTIFY_SECOND | pid << 32, handoff::NOTE_JOB, job, 0]
}

pub fn control(req: Request) -> Message {
    let [_, op, child, address, ..] = req.args;
    let token = req.token;
    if req.event != 0 {
        for link in links().iter_mut().filter(|l| l.receiver == token) {
            link.receiver = Token::NONE;
            if req.event == TIMER { link.turn = Turn::start(python::TIMER, None); }
        }
        if req.event == TIMER { return token.reply_and_receive(TIMEOUT, &[]) }
        return signal::interrupted(req, false)
    }
    let result = if matches!(op, BIND | BIND_TREE | BIND_ASYNC | BIND_LIFECYCLE | BIND_SERVICE) {
        if processes().parent(child) != req.group || !signal::exists(child) { ESRCH }
        else if bound(child) || op >= BIND_LIFECYCLE && !signal::leader_only(child) { EBUSY }
        else if let Some(link) = links().iter_mut().find(|l| l.child == 0) {
            let tree = op != BIND;
            let lifecycle = op >= BIND_LIFECYCLE;
            if tree && !join(child, child, 0, 0, lifecycle, 0, 0, [0; pids::LEVELS]) {
                return token.reply_and_receive(EAGAIN, &[])
            }
            *link = Link { parent: req.group, child, tree, asynchronous: op == BIND_ASYNC || lifecycle,
                           lifecycle, service: op == BIND_SERVICE, ..EMPTY };
            python::bound(req.group == 1);
            0
        } else { EAGAIN }
    } else if let Some(link) = links().iter_mut().find(|l| l.parent == req.group && l.child == child) {
        match op {
            TIMER_SIGNAL if link.service => {
                let [_, _, _, group, tid, pointer] = req.args;
                let mut info = [0u8; 32];
                if !members().iter().any(|m| m.root == child && m.kind == FORK && m.group == group && m.exit == 0) {
                    ESRCH
                } else if !token.read(pointer, &mut info) { EFAULT }
                else { signal::timer(group, tid, info) }
            }
            RECEIVE_IMAGE if !link.service => EINVAL,
            RECEIVE | RECEIVE_IMAGE if link.receiver != Token::NONE => EBUSY,
            RECEIVE if !link.asynchronous && calls().iter().any(|c| c.child == child && c.delivered) => EBUSY,
            RECEIVE | RECEIVE_IMAGE => {
                link.turn.end();
                // The dispatcher is done with what it heard of before.
                let started = core::mem::take(&mut link.starting);
                if started != 0 && !members().iter().any(|m| m.group == started && m.kind == EXEC && m.start != 0) {
                    signal::start(started);
                }
                link.receiver = token;
                link.address = address;
                link.exec_buffer = if op == RECEIVE_IMAGE { req.args[5] } else { 0 };
                if link.deliver() { return abi::receive() }
                if link.asynchronous && req.args[4] != 0 {
                    // Python's monotonic clock reads the same virtual counter.
                    let hz: usize;
                    unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) hz, options(nostack)); }
                    let ticks = (req.args[4] as u128 * hz as u128).div_ceil(1_000_000_000);
                    return token.wait_and_receive(CHECK | TIMER, ticks as usize)
                }
                return token.wait_and_receive(CHECK, 0)
            }
            REPLY => {
                let Some(slot) = calls().iter_mut().find(|c| c.accepts(child, address))
                    else { return token.reply_and_receive(ESRCH, &[]) };
                // Commit a successful waitid only after the dispatcher has
                // copied every requested output. If a wait4 was quicker the
                // call goes on, and the dispatcher looks for another child.
                if slot.packet[2] == 95 && req.args[5] != 0 && (req.args[4] as isize) >= 0 && slot.caller.live()
                    && !processes().take(slot.packet[9], req.args[5] as u32 as usize, req.args[5] >> 32) {
                    return token.reply_and_receive(ECHILD, &[])
                }
                let call = core::mem::replace(slot, FREE);
                if !call.caller.live() { return token.reply_and_receive(ESRCH, &[]) }
                let [_, _, number, a, b, ..] = call.packet;
                let group = call.packet[9];
                let mut value = req.args[4];
                // New contents for a proc file or directory: read them. Or
                // what netfilter has said of a connection or datagram.
                if value == ERESTARTSYS && call.interrupt.is_none() && matches!(number, 40 | 61 | 63..=67 | 69 | 203 | 206 | 211 | 269) {
                    signal::restart(call.caller, &[]);
                    return token.reply_and_receive(0, &[])
                }
                if let Some(interrupted) = call.interrupt {
                    // A completed IPC operation has consumed data or changed
                    // semaphore values. Never replay it after a racing check.
                    if value == ERESTARTSYS || !matches!(number, 95 | 188 | 189 | 192 | 193)
                        || value == EINTR {
                        token.reply(0, &[]);
                        if value == ERESTARTSYS { return signal::interrupted(interrupted, true) }
                        return signal::interrupted_result(interrupted, false, value)
                    }
                }
                if (value as isize) >= 0 {
                    // Publish the same credential change to both Rust endpoints
                    // on the client's completion. Fork inherits both snapshots.
                    if link.service && matches!(number, 143..=147 | 149 | 151 | 152) {
                        let mut raw = [0; 24];
                        if !token.read(req.args[5], &mut raw) {
                            call.caller.reply(EFAULT, &[]);
                            return token.reply_and_receive(EFAULT, &[])
                        }
                        let [ruid, euid, suid, fsuid, rgid, fsgid] = core::array::from_fn(|i|
                            u32::from_le_bytes(raw[i*4..i*4+4].try_into().unwrap()));
                        let (note, real, fs) = if matches!(number, 143 | 144 | 149 | 152) {
                            (handoff::NOTE_GID, rgid, fsgid)
                        } else { (handoff::NOTE_UID, ruid, fsuid) };
                        let ids = real as usize | (fs as usize) << 32;
                        if call.caller.reply(value, &[[standalone::NOTIFY_SECOND, note, ids, 0]]) {
                            processes().set_ids(group, [ruid, euid, suid]);
                        }
                        return token.reply_and_receive(0, &[])
                    }
                    // Signals and non-delegated relatives use this table too.
                    let space = pids::of(group);
                    let [a, b] = [a, b].map(|n| pids::global(space, n as u32 as usize));
                    if number == 154 { value = processes().setpgid(group, a, b); }
                    if number == 157 { value = processes().setsid(group); }
                    if matches!(number, 154 | 157) && (value as isize) >= 0 {
                        let pid = if number == 154 && a != 0 { a } else { group };
                        let value = if number == 157 { pids::local(space, value) } else { value };
                        call.caller.reply(value, &[job_notice(pid)]);
                        return token.reply_and_receive(0, &[])
                    }
                }
                if matches!(number, 167 | 277) && signal::policy(call.packet[1]) != 0 {
                    call.caller.reply(value, &[seccomp::subscribe(group, call.packet[1])]);
                    return token.reply_and_receive(0, &[])
                }
                call.caller.reply(value, &[]);
                if matches!(number, 154 | 157) && (value as isize) < 0 && value != req.args[4] { value } else { 0 }
            }
            READ | WRITE | METADATA => link.copy(&req),
            // A member thread's signal sets, for /proc/<pid>/status.
            SIGNAL_STATE if link.service => match signal::sets(address).filter(|&(group, _)| root(group) == child) {
                Some((_, sets)) => if token.write(req.args[4], sets.map(u64::to_le_bytes).as_flattened()) { 0 } else { EFAULT },
                None => ESRCH,
            },
            SECCOMP if !link.service => EINVAL,
            SECCOMP => match calls().iter().find(|c| c.accepts(child, address)) {
                Some(call) => match seccomp::install(token, req.args[4], req.args[5] as u32 as usize, call.packet[9], call.packet[1], req.args[5] >> 32 != 0) {
                    Some(true) => 0,
                    Some(false) => ENOMEM,
                    None => EFAULT,
                },
                None => ESRCH,
            },
            DROP_NAMESPACES if link.service && address & !crate::process::NAMESPACES == 0 => {
                link.disabled_ns |= address as u32;
                0
            }
            CGROUP if !link.service => EINVAL,
            CGROUP => crate::cgroup::control(&req) as usize,
            // A member's resource limits, for /proc/<pid>/limits.
            LIMITS if link.service && members().iter().any(|m| m.root == child && m.kind == FORK && m.group == address) => match processes().limits(address, true) {
                Some(limits) => {
                    let bytes = limits.map(|pair| pair.map(u64::to_le_bytes));
                    if token.write(req.args[4], bytes.as_flattened().as_flattened()) { 0 } else { EFAULT }
                }
                None => ESRCH,
            },
            LIMITS => ESRCH,
            // A member's memory map, for /proc/<pid>/maps.
            AREAS if link.service && root(address) == child =>
                standalone::export(address, token, req.args[4], req.args[5]),
            AREAS => ESRCH,
            NEST | ADOPT | MOURN if !link.service || root(address) != child => ESRCH,
            NEST => {
                let table = processes();
                let mut id = req.args[4] as u32;
                if id == 0 { id = pids::create(table.nested(address), |id| table.nests(id)); }
                if id == 0 { ENOSPC } else if !pids::exists(id) { EINVAL } else {
                    table.nest(address, id);
                    id as usize
                }
            }
            ADOPT => { processes().adopt(address, req.args[4] != 0); 0 }
            MOURN => { processes().mourn(address, req.args[4]); 0 }
            SET_IDS if !link.service || root(address) != child => ESRCH,
            SET_IDS => {
                let mut raw = [0u8; 24];
                if !token.read(req.args[4], &mut raw) { EFAULT } else {
                    let [ruid, euid, suid, fsuid, rgid, fsgid] = core::array::from_fn(|i|
                        u32::from_le_bytes(raw[i * 4..i * 4 + 4].try_into().unwrap()));
                    processes().set_ids(address, [ruid, euid, suid]);
                    abi::post([address, handoff::NOTE_UID, ruid as usize | (fsuid as usize) << 32, 0]);
                    abi::post([address, handoff::NOTE_GID, rgid as usize | (fsgid as usize) << 32, 0]);
                    0
                }
            }
            _ => EINVAL,
        }
    } else { ESRCH };
    if op == BIND_SERVICE && result == 0 {
        // NOTIFY_SECOND: mark this VFS table and future forks.
        return token.reply_and_receive(0, &[[standalone::NOTIFY_SECOND, handoff::NOTE_DELEGATE, child, 0], job_notice(child)])
    }
    token.reply_and_receive(result, &[])
}

// A service can post one question about its own blocked client through
// the descriptor broker. The dispatcher answers the provider separately.
// Do not hold the provider itself until Python receives or replies.
pub fn message(req: Request) -> Message {
    let Some(peer) = req.token.peer().filter(|_| req.handoff & !handoff::VALUE == handoff::SERVICE_MESSAGE)
        else { return req.token.reply_and_receive(EINVAL, &[]) };
    let child = root(peer.group);
    let Some(link) = links().iter_mut().find(|l| l.child == child && l.service)
        else { return req.token.reply_and_receive(ESRCH, &[]) };
    let Some(call) = calls().iter_mut().find(|c| c.child == 0)
        else { return req.token.reply_and_receive(EAGAIN, &[]) };
    call.child = child;
    call.kind = SERVICE_MESSAGE;
    call.packet = [sequence(), peer.tid, peer.number, req.handoff & handoff::VALUE, 0, 0, 0, 0, 0, peer.group];
    link.deliver();
    req.token.reply_and_receive(0, &[])
}

// The VFS holds blocked I/O until readiness or a check. Successful
// transfers have already taken effect, so preserve them on overload.
pub fn io(req: Request, ready: bool) -> Message {
    let result = req.handoff & handoff::VALUE;
    let child = root(req.group);
    let link = links().iter_mut().find(|l| l.child == child && l.service);
    let free = calls().iter_mut().find(|c| c.child == 0);
    let (Some(link), Some(call)) = (link, free) else {
        if ready { return req.token.reply_and_receive(result, &[]) }
        let restart = req.handoff & 1 == 0;
        return signal::interrupted(req, restart)
    };
    let token = req.token;
    call.child = child;
    call.caller = token;
    call.kind = if ready { IO_READY } else { IO_INTERRUPTED };
    call.queued = abi::metrics::now();
    call.packet = [sequence(), req.tid, req.number, result, 0, 0, 0, 0, 0, req.group];
    if !ready { call.interrupt = Some(req); }
    link.deliver();
    token.wait_and_receive(0, 0)
}

fn interruptible(number: usize) -> bool {
    matches!(number, 95 | 188 | 189 | 192 | 193)
}

pub fn forward(req: Request) -> Message {
    let token = req.token;
    let child = root(req.group);
    let Some(link) = links().iter_mut().find(|l| l.child == child) else {
        return token.reply_and_receive(ENOSYS, &[])
    };
    if req.event != 0 {
        if let Some(call) = calls().iter_mut().find(|c| c.caller == token) {
            if link.service && interruptible(req.number) {
                // Keep the token live for the remaining-time copy. No
                // further check can race the dispatcher's interrupt reply.
                if call.delivered { call.kind = INTERRUPT; }
                call.interrupt = Some(req);
                call.delivered = false;
                link.deliver();
                return token.wait_and_receive(0, 0)
            }
            call.cancel(link.asynchronous);
            link.deliver();
        }
        let restart = req.number == 95;
        return signal::interrupted(req, restart)
    }
    let Some(call) = calls().iter_mut().find(|c| c.child == 0) else {
        return token.reply_and_receive(EAGAIN, &[])
    };
    if matches!(req.number, 79 | 80 | 291) && req.handoff >> 47 & 1 != 0 {
        let Ok(info) = standalone::metadata(req.handoff) else { return token.reply_and_receive(EAGAIN, &[]) };
        call.metadata = Some(info);
        call.packet[8] = 1;
    }
    call.child = child;
    call.queued = abi::metrics::now();
    call.packet[9] = req.group;
    call.caller = token;
    call.packet[0] = sequence();
    call.packet[1] = req.tid;
    call.packet[2] = req.number;
    // Never expose unrelated register contents to the parent.
    let count = match req.number {
        23 | 92 | 97 | 109 | 111 | 144 | 146 | 151 | 152 | 155 | 156 | 160 | 166 => 1,
        43 | 44 | 80 | 268 | 90 | 91 | 101 | 102 | 108 | 141 | 143 | 145 | 154 | 158..=159 |
        161 | 162 | 165 | 169 | 186 => 2,
        167 if link.service && matches!(req.args[0] as u32, 38 | 39 | 47) => 5,
        167 if req.args[0] as u32 == PR_SET_SECCOMP => 3,
        167 => 2,
        24 | 25 | 27 | 29 | 34 | 35 | 48 | 53 | 62 | 103 | 107 | 140 | 147..=150 | 187 | 190 | 193 | 277 | 283 => 3,
        56 | 78 | 79 | 110 | 115 | 189 | 191 | 192 | 439 | 452 => 4,
        54 | 95 | 188 | 291 => 5,
        _ => 0,
    };
    call.packet[3..3 + count].copy_from_slice(&req.args[..count]);
    if matches!(req.number, 25 | 29 | 48 | 166 | 439) { call.packet[8] = req.handoff & handoff::VALUE; }
    if req.handoff & !handoff::VALUE == handoff::SNAPSHOT && req.handoff & handoff::SYNTHETIC != 0 {
        call.packet[8] = req.handoff & handoff::VALUE;
    }
    if req.number == 167 { call.packet[3] = req.args[0] as u32 as usize; }
    link.deliver();
    // Synchronous state changes complete before the next signal check.
    let mask = if !link.service || interruptible(req.number) { CHECK } else { 0 };
    token.wait_and_receive(mask, 0)
}

// Like a wait status, only the latest outstanding transition is retained.
// Order it with fork, calls and exit so Python can wake an existing waiter.
pub fn job_change(pid: usize, status: usize) {
    let Some(m) = members().iter_mut().find(|m| m.kind == FORK && m.group == pid && m.exit == 0) else { return };
    if let Some(link) = links().iter_mut().find(|l| l.child == m.root && l.service) {
        m.change = sequence();
        m.transition = status;
        link.deliver();
    }
}

pub fn exited(pid: usize, status: usize, heir: usize) {
    if let Some(m) = members().iter_mut().find(|m| m.kind == FORK && m.group == pid && m.exit == 0) {
        m.exit = sequence();
        let child = m.root;
        if let Some(link) = links().iter_mut().find(|l| l.child == child) {
            if link.service {
                m.status = if processes().known(pid) { status } else { usize::MAX };
                m.heir = heir;
            }
            retire_threads(pid);
            for call in calls().iter_mut().filter(|c| c.packet[9] == pid) {
                *call = FREE;
            }
            // Its zombies may have gone to a parent outside the tree.
            for z in members().iter_mut().filter(|z| z.root == child && z.zombie && z.gone == 0) {
                if !parent_lives(z) { *z = UNUSED; }
            }
            if link.service && !processes().known(pid) { reaped(pid); }
            link.deliver();
        }
    }
    for link in links().iter_mut().filter(|l| (!l.tree && l.child == pid) || l.parent == pid) {
        for m in members().iter_mut().filter(|m| m.root == link.child) {
            if m.kind == FORK { signal::start(m.group); }
            *m = UNUSED;
        }
        if link.receiver != Token::NONE { link.receiver.reply(0, &[]); }
        for call in calls().iter_mut().filter(|c| c.child == link.child) {
            if call.caller != Token::NONE {
                let result = if call.kind == IO_READY { call.packet[3] } else { ENOSYS };
                call.caller.reply(result, &[]);
            }
            *call = FREE;
        }
        *link = EMPTY;
    }
}
