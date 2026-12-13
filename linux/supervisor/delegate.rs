// An opt-in second supervisor in a Linux parent (linux/service/guest.py).
// Keep the kernel tokens here. A parent can only answer a selected call
// from its own child, and access only that call's declared input and output buffers.
use crate::abi::{self, Message, Request, Token, events::CHECK};
use crate::{process::processes, signal, standalone::ENOSYS};

pub const PR_NANO: usize = 0x4e414e4f;
const BIND: usize = 1;
const RECEIVE: usize = 2;
const REPLY: usize = 3;
const READ: usize = 4;
const WRITE: usize = 5;
const EFAULT: usize = (-14isize) as usize;
const EBUSY: usize = (-16isize) as usize;
const EINVAL: usize = (-22isize) as usize;
const ESRCH: usize = (-3isize) as usize;
const EAGAIN: usize = (-11isize) as usize;

struct Link {
    parent: usize,
    child: usize,
    receiver: Token,
    address: usize,
    delivered: usize, // Sequence awaiting a reply, or zero.
}

const EMPTY: Link = Link { parent: 0, child: 0, receiver: Token::NONE, address: 0, delivered: 0 };
static mut LINKS: [Link; 32] = [const { EMPTY }; 32];

fn links() -> &'static mut [Link] { unsafe { &mut *(&raw mut LINKS) } }

// A single Python loop serves the child's threads in arrival order.
struct Pending {
    child: usize,
    caller: Token,
    packet: [usize; 9], // sequence, tid, syscall, six argument slots
}
const FREE: Pending = Pending { child: 0, caller: Token::NONE, packet: [0; 9] };
static mut CALLS: [Pending; 256] = [const { FREE }; 256];
static mut NEXT: usize = 1;

fn calls() -> &'static mut [Pending] { unsafe { &mut *(&raw mut CALLS) } }

impl Link {
    fn deliver(&mut self) -> bool {
        if self.receiver == Token::NONE { return false }
        let Some(call) = calls().iter().filter(|c| c.child == self.child).min_by_key(|c| c.packet[0])
            else { return false };
        let receiver = core::mem::replace(&mut self.receiver, Token::NONE);
        let words = call.packet.map(usize::to_le_bytes);
        if receiver.write(self.address, words.as_flattened()) {
            if receiver.reply(1, &[]) { self.delivered = call.packet[0]; }
        } else {
            receiver.reply(EFAULT, &[]);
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

pub fn bound(group: usize) -> bool {
    links().iter().any(|l| l.child == group)
}

pub fn control(req: Request) -> Message {
    let [_, op, child, address, ..] = req.args;
    let token = req.token;
    if req.event != 0 {
        for link in links().iter_mut().filter(|l| l.receiver == token) { link.receiver = Token::NONE; }
        return signal::interrupted(req, false)
    }
    let result = if op == BIND {
        if processes().parent(child) != req.group || !signal::exists(child) { ESRCH }
        else if links().iter().any(|l| l.child == child) { EBUSY }
        else if let Some(link) = links().iter_mut().find(|l| l.child == 0) {
            *link = Link { parent: req.group, child, ..EMPTY };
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
    let Some(link) = links().iter_mut().find(|l| l.child == req.group) else {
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
    call.child = req.group;
    call.caller = token;
    call.packet[0] = unsafe { let seq = NEXT; NEXT = seq.wrapping_add(1).max(1); seq };
    call.packet[1] = req.tid;
    call.packet[2] = req.number;
    // Never expose unrelated register contents to the parent.
    let count = match req.number { 160 => 1, 140 => 3, 261 => 4, _ => 2 };
    call.packet[3..3 + count].copy_from_slice(&req.args[..count]);
    link.deliver();
    token.wait_and_receive(CHECK, 0)
}

pub fn exited(pid: usize) {
    for link in links().iter_mut().filter(|l| l.child == pid || l.parent == pid) {
        if link.receiver != Token::NONE { link.receiver.reply(0, &[]); }
        for call in calls().iter_mut().filter(|c| c.child == link.child) {
            call.caller.reply(ENOSYS, &[]);
            *call = FREE;
        }
        *link = EMPTY;
    }
}
