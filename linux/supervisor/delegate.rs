// An opt-in second supervisor in a Linux parent (linux/service/guest.py).
// Keep the kernel tokens here. A parent can only answer a selected call
// from its bound tree, and access only that call's declared input and output buffers.
use crate::abi::{self, Message, Request, Token, events::CHECK};
use crate::{process::processes, signal, standalone::ENOSYS};

pub const PR_NANO: usize = 0x4e414e4f;
const BIND: usize = 1;
const RECEIVE: usize = 2;
const REPLY: usize = 3;
const READ: usize = 4;
const WRITE: usize = 5;
const BIND_TREE: usize = 6;
// RECEIVE results. Only CALL expects a reply.
const CALL: usize = 1;
const FORK: usize = 2;
const EXIT: usize = 3;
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
    delivered: usize, // Sequence awaiting a reply, or zero.
}

const EMPTY: Link = Link { parent: 0, child: 0, tree: false, receiver: Token::NONE, address: 0, delivered: 0 };
static mut LINKS: [Link; 32] = [const { EMPTY }; 32];

fn links() -> &'static mut [Link] { unsafe { &mut *(&raw mut LINKS) } }

// Reserve space for both notices when the process joins. Exit must
// always be reportable, even if every pending syscall slot is taken.
struct Member {
    root: usize,
    pid: usize,
    parent: usize,
    fork: usize,
    exit: usize,
}
impl Member {
    fn next(&self) -> usize {
        if self.fork != 0 { self.fork } else { self.exit }
    }
}
const UNUSED: Member = Member { root: 0, pid: 0, parent: 0, fork: 0, exit: 0 };
static mut MEMBERS: [Member; 1024] = [const { UNUSED }; 1024];
fn members() -> &'static mut [Member] { unsafe { &mut *(&raw mut MEMBERS) } }

fn sequence() -> usize {
    unsafe { let seq = NEXT; NEXT = seq.wrapping_add(1).max(1); seq }
}

// Calls and notices share one sequence so a fork snapshots the parent's
// state before any later call by either process.
struct Pending {
    child: usize,
    caller: Token,
    packet: [usize; 10], // sequence, tid, syscall, six argument slots, tgid
}
const FREE: Pending = Pending { child: 0, caller: Token::NONE, packet: [0; 10] };
static mut CALLS: [Pending; 256] = [const { FREE }; 256];
static mut NEXT: usize = 1;

fn calls() -> &'static mut [Pending] { unsafe { &mut *(&raw mut CALLS) } }

impl Link {
    fn deliver(&mut self) -> bool {
        if self.receiver == Token::NONE { return false }
        let call = calls().iter().filter(|c| c.child == self.child).min_by_key(|c| c.packet[0]);
        let notice = members().iter_mut()
            .filter(|m| m.root == self.child && m.next() != 0)
            .min_by_key(|m| m.next());
        let (kind, packet) = match (call, notice.as_deref()) {
            (Some(c), n) if n.is_none_or(|m| c.packet[0] < m.next()) => (CALL, c.packet),
            (_, Some(m)) => {
                let kind = if m.fork != 0 { FORK } else { EXIT };
                (kind, [m.next(), m.pid, m.parent, 0, 0, 0, 0, 0, 0, 0])
            }
            _ => return false,
        };
        let receiver = core::mem::replace(&mut self.receiver, Token::NONE);
        let words = packet.map(usize::to_le_bytes);
        let count = if self.tree { 10 } else { 9 };
        if !receiver.write(self.address, words[..count].as_flattened()) {
            receiver.reply(EFAULT, &[]);
        } else if receiver.reply(kind, &[]) {
            if kind == CALL {
                self.delivered = packet[0];
            } else if let Some(m) = notice {
                if kind == FORK {
                    m.fork = 0;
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
        if sequence == 0 || self.delivered != sequence { return ESRCH }
        let Some(slot) = calls().iter_mut().find(|c| c.child == self.child && c.packet[0] == sequence)
            else { return ESRCH };
        if op == REPLY {
            self.delivered = 0;
            let call = core::mem::replace(slot, FREE);
            call.caller.reply(value, &[]);
            return 0
        }
        // Only the parent's address comes from the control call. Derive
        // the child's address and exact byte count from the saved request.
        let [_, _, number, a, b, c, d, ..] = slot.packet;
        let (address, size) = match (op, number) {
            (WRITE, 160) => (a, 6 * 65), // uname
            (READ, 161 | 162) if b <= 64 => (a, b), // hostname, domainname
            (WRITE, 163) | (READ, 164) => (b, 16), // get/setrlimit
            (WRITE, 165) => (b, 144), // getrusage
            (READ, 261) => (c, 16), // prlimit64 new
            (WRITE, 261) => (d, 16), // prlimit64 old
            _ => return EINVAL,
        };
        if length != size { return EINVAL }
        if size == 0 { return 0 }
        if address == 0 { return EFAULT }
        let mut buffer = [0; 6 * 65];
        let bytes = &mut buffer[..size];
        let ok = if op == READ {
            slot.caller.read(address, bytes) && req.token.write(value, bytes)
        } else {
            req.token.read(value, bytes) && slot.caller.write(address, bytes)
        };
        if ok { 0 } else { EFAULT }
    }
}

fn root(pid: usize) -> usize {
    members().iter().find(|m| m.pid == pid && m.exit == 0).map_or(pid, |m| m.root)
}

pub fn bound(group: usize) -> bool {
    let child = root(group);
    links().iter().any(|l| l.child == child)
}

pub fn forked(parent: usize, pid: usize) -> bool {
    let child = root(parent);
    let Some(link) = links().iter_mut().find(|l| l.child == child && l.tree) else { return true };
    let Some(m) = members().iter_mut().find(|m| m.pid == 0) else { return false };
    *m = Member { root: child, pid, parent, fork: sequence(), exit: 0 };
    link.deliver();
    true
}

pub fn control(req: Request) -> Message {
    let [_, op, child, address, ..] = req.args;
    let token = req.token;
    if req.event != 0 {
        for link in links().iter_mut().filter(|l| l.receiver == token) { link.receiver = Token::NONE; }
        return signal::interrupted(req, false)
    }
    let result = if op == BIND || op == BIND_TREE {
        if processes().parent(child) != req.group || !signal::exists(child) { ESRCH }
        else if bound(child) { EBUSY }
        else if let Some(link) = links().iter_mut().find(|l| l.child == 0) {
            let tree = op == BIND_TREE;
            if tree {
                let Some(m) = members().iter_mut().find(|m| m.pid == 0) else {
                    return token.reply_and_receive(EAGAIN, &[])
                };
                *m = Member { root: child, pid: child, ..UNUSED };
            }
            *link = Link { parent: req.group, child, tree, ..EMPTY };
            0
        } else { EAGAIN }
    } else if let Some(link) = links().iter_mut().find(|l| l.parent == req.group && l.child == child) {
        match op {
            RECEIVE if link.receiver != Token::NONE || link.delivered != 0 => EBUSY,
            RECEIVE => {
                link.receiver = token;
                link.address = address;
                if link.deliver() { return abi::receive() }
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
            if link.delivered == call.packet[0] { link.delivered = 0; }
            *call = FREE;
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
    let count = match req.number { 160 => 1, 140 => 3, 261 => 4, _ => 2 };
    call.packet[3..3 + count].copy_from_slice(&req.args[..count]);
    link.deliver();
    token.wait_and_receive(CHECK, 0)
}

pub fn exited(pid: usize) {
    if let Some(m) = members().iter_mut().find(|m| m.pid == pid && m.exit == 0) {
        m.exit = sequence();
        let child = m.root;
        if let Some(link) = links().iter_mut().find(|l| l.child == child) {
            for call in calls().iter_mut().filter(|c| c.packet[9] == pid) {
                if link.delivered == call.packet[0] { link.delivered = 0; }
                *call = FREE;
            }
            link.deliver();
        }
    }
    for link in links().iter_mut().filter(|l| (!l.tree && l.child == pid) || l.parent == pid) {
        for m in members().iter_mut().filter(|m| m.root == link.child) { *m = UNUSED; }
        if link.receiver != Token::NONE { link.receiver.reply(0, &[]); }
        for call in calls().iter_mut().filter(|c| c.child == link.child) {
            call.caller.reply(ENOSYS, &[]);
            *call = FREE;
        }
        *link = EMPTY;
    }
}
