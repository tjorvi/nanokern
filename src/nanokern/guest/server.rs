// The server keeps its own stack across receives. A token names a blocked
// caller, never a pointer into the kernel or a reusable thread ID.
use core::arch::asm;
#[path = "../abi/ipc.rs"]
mod ipc;
#[allow(unused_imports)] pub use ipc::{ATTACH,ATTACHED,POOL_FULL,SERVICE_EXIT};
#[path = "../abi/events.rs"]
pub mod events;
#[path = "panic.rs"]
mod panic;
#[path = "metrics.rs"]
pub mod metrics;

pub enum Message {
    Request(Request),
    Revoked, // Recheck retained tokens. Notifications may coalesce.
    // A supervisor's one-way notice: the group it concerns, then three
    // words of its own. It needs no reply.
    Notice([usize; 4]),
    Lost, // Notices overflowed: assume any of them might have arrived.
    // A supervised process's address space is gone: its ID and exit status
    // (0-255, 256 for a fault, 256 plus a signal number, or u64::MAX for a
    // forked child that never ran).
    Exited([usize; 2]),
}

pub struct Request {
    pub token: Token,
    pub number: usize,
    pub context: usize,
    pub tid: usize,
    pub group: usize,
    pub args: [usize; 6],
    pub reserved: usize,
    pub event: usize, // Zero for a new request.
    pub deadline: usize,
    pub payload: usize, // Opaque route value, independent of the continuation.
    pub handoff: usize, // The continuation an earlier endpoint forwarded with.
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Token(pub(crate) usize);

#[cfg(feature="public-service")]
#[path = "provider.rs"]
pub mod provider;

impl Token {
    pub const NONE: Token = Token(0); // Never names a caller.
}

// A trusted broker can inspect a service's live request and mediate
// a transfer. The service is its caller and must own the given ticket.
pub struct Peer {
    owner: Token,
    pub number: usize,
    pub tid: usize,
    pub group: usize,
    pub args: [usize; 6],
}
impl Token {
    pub fn sender(self) -> usize {
        let id: usize;
        unsafe { asm!("svc {op}", op=const ipc::SENDER, inlateout("x0") self.0 => id, options(nostack)); }
        id
    }

    pub fn peer(self) -> Option<Peer> {
        let (status, number, tid, group, a, b, c, d, e, f): (usize, _, _, _, _, _, _, _, _, _);
        unsafe {
            asm!("svc {op}", op=const ipc::PEER, inlateout("x0") self.0 => status,
                 out("x1") number, out("x2") tid, out("x3") group, out("x4") a, out("x5") b,
                 out("x6") c, out("x7") d, out("x8") e, out("x9") f, options(nostack));
        }
        (status == 0).then_some(Peer {owner:self, number, tid, group, args:[a,b,c,d,e,f]})
    }
}
impl Peer {
    pub fn read(&self, address: usize, out: &mut [u8]) -> bool {
        let status: usize;
        unsafe { asm!("svc {op}", op=const ipc::PEER_READ, inlateout("x0") self.owner.0 => status,
            in("x1") address, in("x2") out.as_mut_ptr(), in("x3") out.len(), options(nostack)); }
        status == 0
    }

    pub fn transfer(&self, address: usize, buffer: usize, len: usize, write: bool, reply: Option<usize>) -> usize {
        let status: usize;
        unsafe { asm!("svc {op}", op=const ipc::PEER_COPY, inlateout("x0") self.owner.0 => status,
            in("x1") address, in("x2") buffer, in("x3") len, in("x4") write as usize,
            in("x5") reply.is_some() as usize, in("x6") reply.unwrap_or(0), options(nostack)); }
        status
    }

    pub fn forward_check(self, tag: usize) -> bool {
        let status: usize;
        unsafe { asm!("svc {op}", op=const ipc::PEER_CHECK, inlateout("x0") self.owner.0 => status,
            in("x1") tag, options(nostack)); }
        status == 0
    }

    pub fn reply(self, value: usize) -> bool {
        let status: usize;
        unsafe { asm!("svc {op}", op=const ipc::PEER_REPLY, inlateout("x0") self.owner.0 => status,
            in("x1") value, options(nostack)); }
        status == 0
    }
}

// The last copy that failed: the caller, its address and whether it was a
// write to it.
static mut MISSING: (usize, usize, bool) = (0, 0, false);

#[allow(dead_code)]
pub fn set_member(group: usize, set: usize, key: usize, value: usize) -> bool {
    let ok: usize;
    unsafe {
        asm!("svc {op}", op = const ipc::SET_MEMBER, inlateout("x0") group => ok,
             in("x1") key, in("x2") value, in("x3") set, options(nostack));
    }
    ok != 0
}

#[allow(dead_code)]
pub fn observe(id: usize, offset: usize, watch: bool) -> Option<usize> {
    let (ok, value): (usize, usize);
    unsafe {
        asm!("svc {op}", op=const ipc::OBSERVE, inlateout("x0") id => ok,
             inlateout("x1") offset => value, in("x2") watch as usize, options(nostack));
    }
    (ok != 0).then_some(value)
}

#[allow(dead_code)]
pub fn unobserve(id: usize) {
    let _ = observe(id, usize::MAX, false);
}

#[allow(dead_code)]
pub fn binding(group:usize,slot:usize)->(usize,usize,bool) {
    let (endpoint,context,ready):(usize,usize,usize);
    unsafe {
        asm!("svc {op}",op=const ipc::BINDING,inlateout("x0") group=>endpoint,
            inlateout("x1") slot=>context,out("x2") ready,options(nostack));
    }
    (endpoint,context,ready!=0)
}

#[allow(dead_code)]
pub fn configure(token:Token,op:usize,spec:usize)->usize {
    let ok:usize;
    unsafe {
        asm!("svc {call}",call=const ipc::CONFIGURE,inlateout("x0") token.0=>ok,
            in("x1") op,in("x2") spec,options(nostack));
    }
    ok
}

pub fn receive() -> Message {
    exchange::<{ ipc::REPLY_RECEIVE }>(0, 0, 0)
}

impl Token {
    // The address that stopped this caller's last failed copy, if it was the
    // latest one, and whether the copy was to it.
    #[allow(dead_code)]
    pub fn missing(self) -> Option<(usize, bool)> {
        let (token, address, write) = unsafe { MISSING };
        (token == self.0 && address != 0).then_some((address, write))
    }

    pub fn reply_and_receive(self, result: usize, ops: &[[usize; 4]]) -> Message {
        exchange::<{ ipc::REPLY_RECEIVE }>(self.0, result, completion(ops))
    }

    pub fn requeue_and_receive(self, continuation: usize) -> Message {
        exchange::<{ ipc::REQUEUE_RECEIVE }>(self.0, continuation, 0)
    }

    pub fn forward_and_receive(self) -> Message {
        self.forward_with(0)
    }

    pub fn forward_with(self, continuation: usize) -> Message {
        self.forward_value(continuation, 0)
    }

    pub fn forward_value(self, continuation: usize, value: usize) -> Message {
        exchange::<{ ipc::FORWARD_RECEIVE }>(self.0, continuation, value)
    }

    pub fn forward(self, continuation: usize) { self.forward_async(continuation, 0) }

    pub fn forward_async(self, continuation: usize, value: usize) {
        unsafe {
            asm!("svc {op}", op = const ipc::FORWARD, inlateout("x0") self.0 => _,
                 in("x1") continuation, in("x2") value, options(nostack));
        }
    }

    pub fn wait_and_receive(self, mask: usize, deadline: usize) -> Message {
        exchange::<{ ipc::WAIT_RECEIVE }>(self.0, mask, deadline)
    }

    pub fn reply(self, result: usize, ops: &[[usize; 4]]) -> bool {
        let accepted: usize;
        unsafe {
            asm!("svc {op}", op = const ipc::REPLY, inlateout("x0") self.0 => accepted,
                 in("x1") result, in("x2") completion(ops), options(nostack));
        }
        accepted != 0
    }

    pub fn live(self) -> bool {
        let live: usize;
        unsafe {
            asm!("svc {op}", op = const ipc::LIVE, inlateout("x0") self.0 => live, options(nostack));
        }
        live != 0
    }

    #[cfg(feature="public-service")]
    pub fn read(self, address: usize, out: &mut [u8]) -> bool {
        provider::read(self.0, address, out)
    }
    #[cfg(feature="public-service")]
    pub fn write(self, address: usize, data: &[u8]) -> bool {
        provider::write(self.0, address, data)
    }

    #[cfg(not(feature="public-service"))]
    pub fn read(self, address: usize, out: &mut [u8]) -> bool {
        let (status, missing): (usize, usize);
        unsafe {
            asm!("svc {op}", op = const ipc::READ, inlateout("x0") self.0 => status,
                 inlateout("x1") address => missing, in("x2") out.as_mut_ptr(), in("x3") out.len(), options(nostack));
        }
        if status != 0 { unsafe { MISSING = (self.0, missing, false); } }
        status == 0
    }

    #[cfg(not(feature="public-service"))]
    pub fn write(self, address: usize, data: &[u8]) -> bool {
        let (status, missing): (usize, usize);
        unsafe {
            asm!("svc {op}", op = const ipc::WRITE, inlateout("x0") self.0 => status,
                 inlateout("x1") address => missing, in("x2") data.as_ptr(), in("x3") data.len(), options(nostack));
        }
        if status != 0 { unsafe { MISSING = (self.0, missing, true); } }
        status == 0
    }
}

// A caller's saved state: x0-x30, SP, PC, PSTATE and the thread pointer,
// then at byte 288 the vector registers, FPCR and FPSR.
pub const CONTEXT_BYTES: usize = ipc::CONTEXT_BYTES;

impl Token {
    pub fn context(self, out: &mut [u8; CONTEXT_BYTES]) -> bool {
        self.exchange_context(out.as_mut_ptr() as usize, 0)
    }

    // Only the condition flags of PSTATE change, and the thread pointer stays.
    pub fn set_context(self, state: &[u8; CONTEXT_BYTES]) -> bool {
        self.exchange_context(state.as_ptr() as usize, 1)
    }

    fn exchange_context(self, address: usize, write: usize) -> bool {
        let status: usize;
        unsafe {
            asm!("svc {op}", op = const ipc::CONTEXT, inlateout("x0") self.0 => status,
                 in("x1") address, in("x2") write, options(nostack));
        }
        status == 0
    }
}

// Asks the kernel to hand the thread to this server before it next runs in
// EL0, ending a wait it registered with CHECK. False if no such thread.
pub fn nudge(tid: usize) -> bool {
    let found: usize;
    unsafe {
        asm!("svc {op}", op = const ipc::NUDGE, inlateout("x0") tid => found, options(nostack));
    }
    found != 0
}

// How many of `pages` pages from `address` on have memory in a process.
pub fn resident(group: usize, address: usize, pages: usize) -> usize {
    let count: usize;
    unsafe {
        asm!("svc {op}", op = const ipc::RESIDENT, inlateout("x0") group => count, in("x1") address, in("x2") pages,
             options(nostack));
    }
    count
}

// The free pages of the memory processes are backed from, and all of them.
#[allow(dead_code)]
pub fn frames() -> (usize, usize) {
    let (free, all): (usize, usize);
    unsafe {
        asm!("svc {op}", op = const ipc::FRAMES, out("x0") free, out("x1") all, options(nostack));
    }
    (free, all)
}

// Whether the kernel holds any answers, so that forgetting none is free.
static mut REMEMBERED: bool = false;

// Lets the kernel give `result` again to callers in `context` that make call
// `number` with this text at x1 and, where `matter` has bits 0 and 1, the
// same x2 and x3. Only before the caller's reply.
#[allow(dead_code)]
pub fn remember(token: Token, number: usize, context: usize, matter: u64, args: [usize; 2], text: &[u8; 88], result: usize) {
    #[repr(C)]
    struct Answer { matter: u64, number: u32, context: u32, result: usize, args: [usize; 2], text: [u8; 88] }
    const _: () = assert!(size_of::<Answer>() == ipc::ANSWER_BYTES);
    let answer = Answer { matter, number: number as u32, context: context as u32, result, args, text: *text };
    unsafe {
        REMEMBERED = true;
        asm!("svc {op}", op = const ipc::REMEMBER, inlateout("x0") token.0 => _, in("x1") &raw const answer, options(nostack));
    }
}

// Ends all of those answers. Before the reply to what makes one wrong.
#[allow(dead_code)]
pub fn forget() {
    unsafe {
        if core::mem::take(&mut *(&raw mut REMEMBERED)) {
            asm!("svc {op}", op = const ipc::FORGET, out("x0") _, options(nostack));
        }
    }
}

// Sets a thread group's first-touch page budget; usize::MAX disables the cap.
#[allow(dead_code)]
pub fn set_budget(group: usize, pages: usize) -> bool {
    let result: usize;
    unsafe {
        asm!("svc {op}", op = const ipc::BUDGET, inlateout("x0") group => result, in("x1") pages,
             options(nostack));
    }
    result == 0
}

// Returns a thread group's accumulated CPU time in microseconds.
#[allow(dead_code)]
pub fn cpu_time(group: usize) -> u64 {
    let usec: u64;
    unsafe {
        asm!("svc {op}", op = const ipc::CPU_TIME, inlateout("x0") group => usec, options(nostack));
    }
    usec
}

// Takes pages of the NanoFS image out of every program that maps them.
#[allow(dead_code)]
pub fn recall(physical: usize, pages: usize) {
    let status: usize;
    unsafe {
        asm!("svc {op}", op = const ipc::RECALL, inlateout("x0") physical => status, in("x1") pages, options(nostack));
    }
    assert!(status == 0);
}

// A page of the image that programs have mapped, and none does now, is about
// to change. Before it does.
#[allow(dead_code)]
pub fn changed(physical: usize) {
    let status: usize;
    unsafe {
        asm!("svc {op}", op = const ipc::CHANGED, inlateout("x0") physical => status, in("x1") 1, options(nostack));
    }
    assert!(status == 0);
}

// Posts a notice to the other private server, which receives the words as
// they are, in order with the notices and requests that reach it.
#[allow(dead_code)]
pub fn post_to(other:usize, words:[usize;4]) {
    unsafe {
        asm!("svc {op}", op = const ipc::POST_TO, inlateout("x0") words[0] => _, in("x1") words[1],
             in("x2") words[2], in("x3") words[3], in("x4") other, options(nostack));
    }
}

#[allow(dead_code)]
pub fn post(words: [usize; 4]) {
    unsafe {
        asm!("svc {op}", op = const ipc::POST, inlateout("x0") words[0] => _, in("x1") words[1],
             in("x2") words[2], in("x3") words[3], options(nostack));
    }
}

// Writes to the console, as a native app's log call does.
pub fn log(bytes: &[u8]) {
    unsafe {
        asm!("svc {op}", op = const ipc::LOG, inlateout("x0") bytes.as_ptr() => _,
             in("x1") bytes.len(), options(nostack));
    }
}

// Every server's numbers, kept here so that each gets them without code of
// its own: how long it spent on each message, by call number, from receiving
// it to asking for the next, and how long it waited for messages.
mod served {
    use super::metrics::{Histogram, OWN, TICKS};
    pub const CALLS: usize = 500; // Linux call numbers; the rest are below.
    const NAMES: [&[u8]; 9] = [b"serve.check", b"serve.faulted", b"serve.write-fault", b"serve.first-touch",
        b"serve.device-wait", b"serve.other", b"serve.notice", b"serve.exited", b"serve.revoked"];
    pub const NOTICE: usize = CALLS + 6;
    pub const EXITED: usize = CALLS + 7;
    pub const REVOKED: usize = CALLS + 8;
    const WAITING: usize = CALLS + NAMES.len();
    const ABSENT: usize = 1; // Registration failed; don't try again.
    // Kept at the end of the metrics region, since a server built as one flat
    // page has no writable memory of its own: each slot's histogram, or zero
    // before its first use, then when the current message started and its slot
    // (plus one, so that zero means none).
    const STARTED: usize = WAITING + 1;
    const WORDS: usize = STARTED + 2;

    #[inline(always)]
    fn state() -> Option<&'static mut [u64; WORDS]> {
        OWN.kept(WORDS * 8).map(|p| unsafe { &mut *p.cast() })
    }

    pub fn slot(number: usize) -> usize {
        match number {
            0..CALLS => number,
            0x1000..=0x1004 => CALLS + number - 0x1000,
            _ => CALLS + 5,
        }
    }

    #[cold]
    fn register(slot: usize) -> usize {
        let mut text = [0u8; 16];
        let name: &[u8] = if slot < CALLS {
            text[..6].copy_from_slice(b"serve.");
            let (mut n, mut digits) = (slot, [0u8; 3]);
            let mut len = 0;
            loop { digits[len] = b'0' + (n % 10) as u8; len += 1; n /= 10; if n == 0 { break } }
            for i in 0..len { text[6 + i] = digits[len - 1 - i]; }
            &text[..6 + len]
        } else if slot == WAITING {
            b"receive"
        } else {
            NAMES[slot - CALLS]
        };
        Histogram::new(name, TICKS).map_or(ABSENT, |h| h.0 as usize)
    }

    #[inline(always)]
    fn record(state: &mut [u64; WORDS], slot: usize, ticks: u64) {
        let entry = &mut state[slot];
        if *entry == 0 { *entry = register(slot) as u64; }
        if *entry != ABSENT as u64 { Histogram(*entry as *mut u64).record(ticks); }
    }

    // The server is about to wait for a message.
    #[inline(always)]
    pub fn finish() -> u64 {
        let now = super::metrics::now();
        if let Some(state) = state() {
            let (started, slot) = (state[STARTED], state[STARTED + 1] as usize);
            if slot != 0 { record(state, slot - 1, now.wrapping_sub(started)); }
        }
        now
    }

    // A message arrived after waiting since `asked`.
    #[inline(always)]
    pub fn start(asked: u64, slot: usize) {
        let now = super::metrics::now();
        if let Some(state) = state() {
            record(state, WAITING, now.wrapping_sub(asked));
            state[STARTED] = now;
            state[STARTED + 1] = slot as u64 + 1;
        }
    }
}

fn exchange<const OP: usize>(token: usize, result: usize, page: usize) -> Message {
    let (id, number, context, tid, group, a, b, c, d, e, f, reserved, event, deadline, handoff, payload);
    let asked = served::finish();
    unsafe {
        asm!("svc {op}", op = const OP,
             inlateout("x0") token => id, inlateout("x1") result => number,
             inlateout("x2") page => context, lateout("x3") tid, lateout("x4") group,
             lateout("x5") a, lateout("x6") b, lateout("x7") c, lateout("x8") d,
             lateout("x9") e, lateout("x10") f, lateout("x11") reserved,
             lateout("x12") event, lateout("x13") deadline, lateout("x14") handoff, lateout("x15") payload, options(nostack));
    }
    served::start(asked, if id != 0 { served::slot(number) } else {
        match number { ipc::NOTICE => served::NOTICE, ipc::EXITED => served::EXITED, _ => served::REVOKED }
    });
    if id == 0 {
        return match number {
            ipc::NOTICE => Message::Notice([a, b, c, d]),
            ipc::LOST => Message::Lost,
            ipc::EXITED => Message::Exited([a, b]),
            _ => {
                debug_assert_eq!(number, ipc::REVOKED);
                Message::Revoked
            }
        }
    }
    Message::Request(Request { token: Token(id), number, context, tid, group,
                               args: [a, b, c, d, e, f], reserved, event, deadline, handoff, payload })
}

// The runner reserves the second 16 KiB page for completion operations.
fn completion(ops: &[[usize; 4]]) -> usize {
    if ops.is_empty() { return 0 }
    assert!(ops.len() <= (16384 - 24) / 32);
    let page = 0x2000_4000 as *mut usize;
    unsafe {
        page.add(2).write(ops.len());
        page.add(3).cast::<[usize; 4]>().copy_from_nonoverlapping(ops.as_ptr(), ops.len());
    }
    page as usize
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    panic::report(b"server", info, log);
    unsafe { asm!("brk #0", options(noreturn)) }
}
