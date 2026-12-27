//! Linux AArch64 public service ABI. The same operations as services.h.
//! Only the two ends of a particular request can exchange its data.
use core::arch::asm;

#[derive(Clone, Copy)]
pub struct Request {
    pub ticket: usize,
    pub number: usize,
    pub thread: usize,
    pub group: usize,
    pub args: [usize; 6],
    pub key: usize,
    pub tag: usize,
    pub event: usize,
}

pub fn receive() -> Request {
    exchange(3905, 0, 0)
}

pub fn reply_receive(ticket: usize, value: usize) -> Request {
    let r = exchange(3919, ticket, value);
    // A cancelled caller invalidates the reply, and no receive was armed.
    if (r.ticket as isize) < 0 {
        receive()
    } else {
        r
    }
}

fn exchange(op: usize, token: usize, value: usize) -> Request {
    let (ticket, number, thread, group, a, b, c, d, e, f, key, tag, event);
    unsafe {
        asm!("svc #0", inlateout("x0") token => ticket, inlateout("x1") value => number, out("x2") thread,
             out("x3") group, out("x4") a, out("x5") b, out("x6") c, out("x7") d,
             inlateout("x8") op => e, out("x9") f, out("x10") key, out("x11") tag,
             out("x12") event, options(nostack));
    }
    Request {
        ticket,
        number,
        thread,
        group,
        args: [a, b, c, d, e, f],
        key,
        tag,
        event,
    }
}

fn call(op: usize, mut ticket: usize, a: usize, b: usize, c: usize, d: usize) -> usize {
    unsafe {
        asm!("svc #0", inout("x0") ticket, in("x1") a, in("x2") b, in("x3") c,
             in("x4") d, in("x8") op, options(nostack));
    }
    ticket
}

pub fn read(ticket: usize, address: usize, out: &mut [u8]) -> bool {
    call(
        3909,
        ticket,
        address,
        out.as_mut_ptr() as usize,
        out.len(),
        0,
    ) == 0
}
pub fn write(ticket: usize, address: usize, data: &[u8]) -> bool {
    call(3910, ticket, address, data.as_ptr() as usize, data.len(), 0) == 0
}
pub fn reply(ticket: usize, value: usize) -> bool {
    call(3906, ticket, value, 0, 0, 0) == 0
}
pub fn export(words: &'static [core::sync::atomic::AtomicUsize]) -> bool {
    call(3918, words.as_ptr() as usize, words.len(), 0, 0, 0) == 0
}
// A provider can exchange description metadata with the personality at
// publication. The personality defines the record for its catalog image.
pub fn descriptor(ticket: usize, key: usize, flags: usize, index: usize, record: usize) -> bool {
    call(3913, ticket, key, index + 1, flags, record) == 0
}
// The broker derives the caller and routing authority from this ticket.
pub fn report(ticket: usize, kind: usize, key: usize, data: &[u8]) -> isize {
    call(3920, ticket, kind, key, data.as_ptr() as usize, data.len()) as isize
}
// Notify the publisher of changed status words. A nonzero return
// leaves the subscription active until the next update.
pub fn changed() -> bool {
    call(3914, 0, 0, 0, 0, 0) != 0
}
pub fn arm(ticket: usize, deadline: usize) -> bool {
    call(3915, ticket, deadline, 0, 0, 0) == 0
}
pub fn live(ticket: usize) -> bool {
    call(3916, ticket, 0, 0, 0, 0) == 1
}
pub fn interrupt(ticket: usize, error: isize) -> bool {
    call(3917, ticket, error as usize, 0, 0, 0) == 0
}
