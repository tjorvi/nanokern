// An opt-in second supervisor in a Linux parent (linux/service/guest.py).
// Keep the kernel tokens here. A parent can only answer a selected call
// from its bound tree, and access only that call's declared input and output buffers.
use crate::abi::{self, Message, Request, Token, events::{CHECK, TIMER}};
use crate::{process::processes, signal, standalone::ENOSYS};

const PR_SET_NAME: u32 = 15;
const PR_GET_NAME: u32 = 16;
pub const PR_NANO: usize = 0x4e414e4f;
const BIND: usize = 1;
const RECEIVE: usize = 2;
const REPLY: usize = 3;
const READ: usize = 4;
const WRITE: usize = 5;
const BIND_TREE: usize = 6;
const BIND_ASYNC: usize = 7;
const BIND_LIFECYCLE: usize = 8;
// RECEIVE results. Only CALL expects a reply.
const CALL: usize = 1;
const FORK: usize = 2;
const EXIT: usize = 3;
const CANCEL: usize = 4;
const TIMEOUT: usize = 5;
const THREAD: usize = 6;
const THREAD_EXIT: usize = 7;
const EXEC: usize = 8;
const EFAULT: usize = (-14isize) as usize;
const EBUSY: usize = (-16isize) as usize;
const EINVAL: usize = (-22isize) as usize;
const ESRCH: usize = (-3isize) as usize;
const EAGAIN: usize = (-11isize) as usize;

struct Link {
    parent: usize,
    child: usize,
    tree: bool,
    receiver: Token,
    address: usize,
    asynchronous: bool,
    lifecycle: bool,
}

const EMPTY: Link = Link { parent: 0, child: 0, tree: false, receiver: Token::NONE, address: 0, asynchronous: false, lifecycle: false };
static mut LINKS: [Link; 32] = [const { EMPTY }; 32];

fn links() -> &'static mut [Link] { unsafe { &mut *(&raw mut LINKS) } }

// A process (FORK) or thread (THREAD, EXEC) reserves its exit notice
// when it joins. Exec and group exit implicitly retire surviving threads,
// but their earlier start notices must still reach the dispatcher.
struct Member {
    root: usize,
    group: usize,
    tid: usize,
    parent: usize,
    creator: usize,
    kind: usize,
    start: usize,
    exit: usize,
    retired: bool,
    name: [u8; 16],
}
impl Member {
    fn next(&self) -> usize {
        if self.start != 0 { self.start } else { self.exit }
    }

    fn notice(&self, lifecycle: bool) -> (usize, [usize; 10]) {
        let mut packet = [0; 10];
        packet[0] = self.next();
        packet[1] = self.tid;
        if self.kind == FORK {
            packet[2] = self.parent;
            if lifecycle && self.start != 0 { packet[3] = self.creator; }
            (if self.start != 0 { FORK } else { EXIT }, packet)
        } else {
            packet[9] = self.group;
            if self.kind == EXEC && self.start != 0 {
                packet[3] = usize::from_le_bytes(self.name[..8].try_into().unwrap());
                packet[4] = usize::from_le_bytes(self.name[8..].try_into().unwrap());
            }
            if self.start != 0 { packet[2] = self.creator; }
            (if self.start != 0 { self.kind } else { THREAD_EXIT }, packet)
        }
    }
}
const UNUSED: Member = Member {
    root: 0, group: 0, tid: 0, parent: 0, creator: 0, kind: 0, start: 0, exit: 0, retired: false, name: [0; 16],
};
static mut MEMBERS: [Member; 1024] = [const { UNUSED }; 1024];
fn members() -> &'static mut [Member] { unsafe { &mut *(&raw mut MEMBERS) } }

fn join(root: usize, group: usize, parent: usize, creator: usize, lifecycle: bool) -> bool {
    let mut free = members().iter_mut().filter(|m| m.root == 0);
    let Some(process) = free.next() else { return false };
    if lifecycle {
        let Some(leader) = free.next() else { return false };
        *leader = Member { root, group, tid: group, kind: THREAD, ..UNUSED };
    }
    *process = Member {
        root, group, tid: group, parent, creator, kind: FORK,
        start: if parent == 0 { 0 } else { sequence() }, ..UNUSED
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
    packet: [usize; 10], // sequence, tid, syscall, six argument slots, tgid
}
const FREE: Pending = Pending { child: 0, caller: Token::NONE, delivered: false, packet: [0; 10] };
static mut CALLS: [Pending; 256] = [const { FREE }; 256];
static mut NEXT: usize = 1;

fn calls() -> &'static mut [Pending] { unsafe { &mut *(&raw mut CALLS) } }

impl Pending {
    fn cancel(&mut self, asynchronous: bool) {
        if asynchronous && self.delivered {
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
                (if c.caller == Token::NONE { CANCEL } else { CALL }, c.packet)
            }
            (_, Some(m)) => m.notice(self.lifecycle),
            _ => return false,
        };
        let receiver = core::mem::replace(&mut self.receiver, Token::NONE);
        let words = packet.map(usize::to_le_bytes);
        let count = if self.tree { 10 } else { 9 };
        if !receiver.write(self.address, words[..count].as_flattened()) {
            receiver.reply(EFAULT, &[]);
        } else if receiver.reply(kind, &[]) {
            if kind == CALL || kind == CANCEL {
                let slot = call.unwrap();
                if kind == CALL { slot.delivered = true; } else { *slot = FREE; }
            } else if let Some(m) = notice {
                if m.start != 0 && !m.retired {
                    m.start = 0;
                } else {
                    *m = UNUSED;
                    if !members().iter().any(|m| m.root == self.child) { *self = EMPTY; }
                }
            }
        }
        true
    }

    fn respond(&mut self, req: &Request) -> usize {
        let [_, op, _, sequence, value, length] = req.args;
        let Some(slot) = calls().iter_mut().find(|c| c.child == self.child && c.delivered && c.packet[0] == sequence)
            else { return ESRCH };
        if op == REPLY {
            let call = core::mem::replace(slot, FREE);
            call.caller.reply(value, &[]);
            return 0
        }
        // Only the parent's address comes from the control call. Derive
        // the child's address and exact byte count from the saved request.
        let [_, _, number, a, b, c, d, ..] = slot.packet;
        let (address, size) = match (op, number) {
            (READ, 101) => (a, 16), // nanosleep
            (READ, 115) => (c, 16), // clock_nanosleep
            (WRITE, 160) => (a, 6 * 65), // uname
            (READ, 161 | 162) if b <= 64 => (a, b), // hostname, domainname
            (WRITE, 163) | (READ, 164) => (b, 16), // get/setrlimit
            (WRITE, 165) => (b, 144), // getrusage
            (READ, 167) if a as u32 == PR_SET_NAME => (b, 15),
            (WRITE, 167) if a as u32 == PR_GET_NAME => (b, 16),
            (READ, 261) => (c, 16), // prlimit64 new
            (WRITE, 261) => (d, 16), // prlimit64 old
            _ => return EINVAL,
        };
        if length != size { return EINVAL }
        if size == 0 { return 0 }
        if address == 0 { return EFAULT }
        let mut buffer = [0; 6 * 65];
        let bytes = &mut buffer[..size];
        let ok = if op == READ && number == 167 {
            // A short name can end just before an unmapped page. Never
            // expose bytes following its terminator to the dispatcher.
            let first = size.min(crate::load::PAGE - address % crate::load::PAGE);
            if !slot.caller.read(address, &mut bytes[..first]) { return EFAULT }
            if first < size && !bytes[..first].contains(&0) {
                let Some(next) = address.checked_add(first) else { return EFAULT };
                if !slot.caller.read(next, &mut bytes[first..]) { return EFAULT }
            }
            if let Some(end) = bytes.iter().position(|&b| b == 0) { bytes[end..].fill(0); }
            req.token.write(value, bytes)
        } else if op == READ {
            slot.caller.read(address, bytes) && req.token.write(value, bytes)
        } else {
            req.token.read(value, bytes) && slot.caller.write(address, bytes)
        };
        if ok { 0 } else { EFAULT }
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

pub fn asynchronous(group: usize) -> bool {
    let child = root(group);
    links().iter().any(|l| l.child == child && l.asynchronous)
}

pub fn forked(parent: usize, creator: usize, pid: usize) -> bool {
    let child = root(parent);
    let Some(link) = links().iter_mut().find(|l| l.child == child && l.tree) else { return true };
    if !join(child, pid, parent, creator, link.lifecycle) { return false }
    link.deliver();
    true
}

pub fn cloned(group: usize, creator: usize, tid: usize) -> bool {
    let child = root(group);
    let Some(link) = links().iter_mut().find(|l| l.child == child && l.lifecycle) else { return true };
    let Some(m) = members().iter_mut().find(|m| m.root == 0) else { return false };
    *m = Member { root: child, group, tid, creator, kind: THREAD, start: sequence(), ..UNUSED };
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

pub fn executed(group: usize, creator: usize, path: &[u8]) -> bool {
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
    // EXEC supersedes any outstanding work for the old address space.
    for call in calls().iter_mut().filter(|c| c.packet[9] == group) { *call = FREE; }
    link.deliver();
    true
}

pub fn control(req: Request) -> Message {
    let [_, op, child, address, ..] = req.args;
    let token = req.token;
    if req.event != 0 {
        for link in links().iter_mut().filter(|l| l.receiver == token) { link.receiver = Token::NONE; }
        if req.event == TIMER { return token.reply_and_receive(TIMEOUT, &[]) }
        return signal::interrupted(req, false)
    }
    let result = if matches!(op, BIND | BIND_TREE | BIND_ASYNC | BIND_LIFECYCLE) {
        if processes().parent(child) != req.group || !signal::exists(child) { ESRCH }
        else if bound(child) || op == BIND_LIFECYCLE && !signal::leader_only(child) { EBUSY }
        else if let Some(link) = links().iter_mut().find(|l| l.child == 0) {
            let tree = op != BIND;
            let lifecycle = op == BIND_LIFECYCLE;
            if tree && !join(child, child, 0, 0, lifecycle) {
                return token.reply_and_receive(EAGAIN, &[])
            }
            *link = Link { parent: req.group, child, tree, asynchronous: op == BIND_ASYNC || lifecycle,
                           lifecycle, ..EMPTY };
            0
        } else { EAGAIN }
    } else if let Some(link) = links().iter_mut().find(|l| l.parent == req.group && l.child == child) {
        match op {
            RECEIVE if link.receiver != Token::NONE => EBUSY,
            RECEIVE if !link.asynchronous && calls().iter().any(|c| c.child == child && c.delivered) => EBUSY,
            RECEIVE => {
                link.receiver = token;
                link.address = address;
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
            REPLY | READ | WRITE => link.respond(&req),
            _ => EINVAL,
        }
    } else { ESRCH };
    token.reply_and_receive(result, &[])
}

pub fn forward(req: Request) -> Message {
    let token = req.token;
    let child = root(req.group);
    let Some(link) = links().iter_mut().find(|l| l.child == child) else {
        return token.reply_and_receive(ENOSYS, &[])
    };
    if req.event != 0 {
        if let Some(call) = calls().iter_mut().find(|c| c.caller == token) {
            call.cancel(link.asynchronous);
            link.deliver();
        }
        return signal::interrupted(req, false)
    }
    let Some(call) = calls().iter_mut().find(|c| c.child == 0) else {
        return token.reply_and_receive(EAGAIN, &[])
    };
    call.child = child;
    call.packet[9] = req.group;
    call.caller = token;
    call.packet[0] = sequence();
    call.packet[1] = req.tid;
    call.packet[2] = req.number;
    // Never expose unrelated register contents to the parent.
    let count = match req.number { 160 => 1, 140 => 3, 115 | 261 => 4, _ => 2 };
    call.packet[3..3 + count].copy_from_slice(&req.args[..count]);
    if req.number == 167 { call.packet[3] = req.args[0] as u32 as usize; }
    link.deliver();
    token.wait_and_receive(CHECK, 0)
}

pub fn exited(pid: usize) {
    if let Some(m) = members().iter_mut().find(|m| m.kind == FORK && m.group == pid && m.exit == 0) {
        m.exit = sequence();
        let child = m.root;
        retire_threads(pid);
        if let Some(link) = links().iter_mut().find(|l| l.child == child) {
            for call in calls().iter_mut().filter(|c| c.packet[9] == pid) {
                *call = FREE;
            }
            link.deliver();
        }
    }
    for link in links().iter_mut().filter(|l| (!l.tree && l.child == pid) || l.parent == pid) {
        for m in members().iter_mut().filter(|m| m.root == link.child) { *m = UNUSED; }
        if link.receiver != Token::NONE { link.receiver.reply(0, &[]); }
        for call in calls().iter_mut().filter(|c| c.child == link.child) {
            if call.caller != Token::NONE { call.caller.reply(ENOSYS, &[]); }
            *call = FREE;
        }
        *link = EMPTY;
    }
}
