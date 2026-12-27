// Each blocked caller owns its request. The receiving endpoint can reply
// or forward it once. Only the server personality can submit completion
// operations or inspect memory outside a declared request window.
use super::*;
#[path = "../../abi/ipc.rs"]
pub mod ipc;
use calls::{Call, Handler, Personality, Verdict, ARG0, ARG1, CONTEXT, DEADLINE, DELIVERED, EVENT, HANDOFF, TICKET};

pub static SERVER: Personality = Personality {
    decode: |syndrome, frame| Some((syndrome & 0xffff, [frame.regs[0], frame.regs[1]])),
    handlers: &[&calls::FirstTouch, &Mailbox],
    supervised: None,
};

// One-way notices wait here until the server receives: a supervisor's, the
// kernel's lifecycle notices and exits. They carry no token. A full ring
// drops the rest and reports the loss.
use limits::native::SERVER_NOTICES as NOTICES;
#[repr(C)]
struct Notice { kind: usize, words: [usize; 4] }
const _: () = assert!(limits::native::ENDPOINTS * NOTICES * size_of::<Notice>() <= 0x5_0000); // Room at __notices.
unsafe extern "C" { static mut __notices: [[Notice; NOTICES]; limits::native::ENDPOINTS]; }

pub struct Endpoint {
    pub(super) base: usize,
    pub(super) failed:bool,
    pub(super) service_id:usize,
    pub(super) references:usize,
    pub(super) words: (usize, usize),
    observed: bool,
    pub(super) attached: bool,
    index: usize,

    pages: [usize;RING_PAGES],
    serial: usize,
    pub(super) receiving: bool,
    initialized: bool,
    pub(super) retiring: bool,
    // A server continuing work after a requeue, even for another client,
    // runs on a normal, preemptible slice until its next receive.
    pub(super) own_turn: bool,
    pub(super) queued: Queue,
    revoked: bool,
    noticed: bool, // Dealing with something that came without a token.
    first_notice: usize,
    pending_notices: usize,
    lost: bool,
    // Immediate replies need no process search. Both completion and
    // cancellation invalidate this hint before the page can be recycled.
    recent: Option<(usize, usize)>,
}

// Only the two boot endpoints have fixed addresses. Other endpoint
// references are private slot addresses held by processes and bindings.
// EL0 sees only non-reused service identities, never slab addresses.
use limits::native::ENDPOINTS as BOOT;
const PER_PAGE:usize=PAGE/size_of::<Notice>();
const RING_PAGES:usize=NOTICES.div_ceil(PER_PAGE);
pub struct Directory {
    boot:[Endpoint;BOOT],
}
impl Directory {
    pub const fn new()->Self {Self{boot:[Endpoint::new(0),Endpoint::new(1)]}}
    pub fn iter(&self)->core::slice::Iter<'_,Endpoint>{self.boot.iter()}
    pub fn allocate(&mut self, id: usize)->Option<usize>{
        let page=Endpoint::allocate()?;
        let mut ep=Endpoint::new(page);
        ep.service_id=id;
        unsafe{(page as *mut Endpoint).write(ep)}
        Some(page)
    }
    pub fn remove(&mut self,index:usize){
        unsafe{Endpoint::release(index)}
    }
}
impl core::ops::Index<usize> for Directory {
    type Output=Endpoint;
    fn index(&self,index:usize)->&Endpoint {
        if index<BOOT {&self.boot[index]} else {unsafe{&*(index as *const Endpoint)}}
    }
}
impl core::ops::IndexMut<usize> for Directory {
    fn index_mut(&mut self,index:usize)->&mut Endpoint {
        if index<BOOT {&mut self.boot[index]} else {unsafe{&mut *(index as *mut Endpoint)}}
    }
}
static mut MAILBOXES: records::Pool<{size_of::<Endpoint>()}>=records::Pool::new();
impl Endpoint {
    pub(super) fn allocate()->Option<usize>{unsafe{(*(&raw mut MAILBOXES)).alloc()}}
    pub(super) unsafe fn release(index: usize) {
        unsafe {
            for page in (*(index as *mut Endpoint)).pages {
                if page != 0 { memory::free_page(page) }
            }
            (*(&raw mut MAILBOXES)).free(index)
        }
    }

    pub(super) fn empty(&self) -> bool {
        self.queued.is_empty() && self.pending_notices == 0 && !self.lost && !self.revoked
    }
}
impl Endpoint {
    pub const fn new(index: usize) -> Self {
        Self { base: 0, failed:false, service_id:0, references:0, words:(0,0), observed:false, attached:false, index, pages:[0;RING_PAGES], serial: 0, receiving: false, initialized: false, retiring: false, own_turn: false, queued: Queue::EMPTY, revoked: false, noticed: false,
               first_notice: 0, pending_notices: 0, lost: false, recent: None }
    }

    fn notice_at(&mut self,i:usize)->Option<*mut Notice>{
        if self.index<BOOT {return Some(unsafe{&raw mut __notices[self.index][i]})}
        let page=&mut self.pages[i/PER_PAGE];
        if *page==0 {*page=memory::alloc_page()?}
        Some(unsafe{(*page as *mut Notice).add(i%PER_PAGE)})
    }

    // Token zero with a kind in x1: a revocation, a notice or a loss.
    fn deliver_tokenless(&mut self, kind: usize, words: [usize; 4]) {
        let regs = unsafe { &mut (*saved(self.base)).frame.regs };
        self.noticed = true;
        regs[0] = 0;
        regs[1] = kind;
        if self.service_id != 0 {
            regs[2..13].fill(0);
            regs[4..8].copy_from_slice(&words);
        } else {
            regs[5..9].copy_from_slice(&words);
        }
        self.receiving = false;
    }

    fn deliver_notice(&mut self) -> bool {
        if core::mem::take(&mut self.lost) {
            self.deliver_tokenless(ipc::LOST, [0; 4]);
        } else if self.pending_notices != 0 {
            let Notice { kind, words } = unsafe { self.notice_at(self.first_notice).unwrap().read() };
            self.pending_notices -= 1;
            // From the start again when empty, to touch no more memory.
            self.first_notice = if self.pending_notices == 0 { 0 } else { (self.first_notice + 1) % NOTICES };
            self.deliver_tokenless(kind, words);
        } else {
            return false;
        }
        true
    }

    fn ticket(&mut self) -> usize {
        self.serial = self.serial.checked_add(1).unwrap();
        self.serial
    }

    fn deliver(&mut self, caller: usize) {
        let p = unsafe { &mut *process(caller) };
        let regs = unsafe { &mut (*saved(self.base)).frame.regs };
        if self.service_id!=0 {
            // Only public arguments, routing metadata and wake reason.
            // No private context, reserved child ID or kernel pointer.
            regs[..6].copy_from_slice(&[p.hooks[TICKET],p.call,p.id,p.group,p.hooks[ARG0],p.hooks[ARG1]]);
            regs[6..10].copy_from_slice(unsafe{&(&(*saved(caller)).frame.regs)[2..6]});
            // Preserve the original key and tag across a wake on this token.
            // Untagged misses belong only to the publisher. Preserve
            // them across an intervening scalar service's next().
            regs[10]=if p.hooks[HANDOFF] != 0 {p.hooks[calls::PAYLOAD]} else {0};
            regs[11]=p.hooks[HANDOFF];
            regs[12]=core::mem::take(&mut p.hooks[EVENT]);
            p.hooks[DEADLINE]=0;
            p.hooks[DELIVERED]=1;
            self.recent=Some((p.hooks[TICKET],caller));
            self.receiving=false;
            return
        }
        regs[..7].copy_from_slice(&[p.hooks[TICKET], p.call, p.hooks[CONTEXT], p.id, p.group,
                                    p.hooks[ARG0], p.hooks[ARG1]]);
        regs[7..11].copy_from_slice(unsafe { &(&(*saved(caller)).frame.regs)[2..6] });
        regs[11] = p.reserved;
        regs[12] = core::mem::take(&mut p.hooks[EVENT]);
        regs[13] = core::mem::take(&mut p.hooks[DEADLINE]);
        // An earlier forward or requeue may have left a continuation.
        regs[14] = core::mem::take(&mut p.hooks[HANDOFF]);
        regs[15] = core::mem::take(&mut p.hooks[calls::PAYLOAD]);
        p.hooks[DELIVERED] = 1;
        self.recent = Some((p.hooks[TICKET], caller));
        self.receiving = false;
    }

    pub(super) fn client(&self, token: usize, mut processes: Processes) -> Option<usize> {
        if token == 0 { return None }
        if let Some((ticket, base)) = self.recent {
            if ticket == token { return Some(base) }
        }
        processes.find(|&base| {
            let p = unsafe { &*process(base) };
            p.hooks[calls::ENDPOINT] == self.base && p.hooks[TICKET] == token && p.hooks[DELIVERED] != 0
        })
    }

    pub(super) fn forget(&mut self, caller: usize) {
        let p = unsafe { &mut *process(caller) };
        if self.recent == Some((p.hooks[TICKET], caller)) { self.recent = None; }
        // A queued wake still has a live token. A standalone reply or
        // cancellation can consume it before the next receive.
        if p.hooks[DELIVERED] == 0 || p.hooks[EVENT] != 0 { assert!(self.queued.remove(caller)); }
        p.hooks[EVENT] = 0;
        p.hooks[DEADLINE] = 0;
        p.hooks[TICKET] = 0;
        p.hooks[DELIVERED] = 0;
        if self.service_id != 0 && p.hooks[HANDOFF] != 0 {
            p.hooks[calls::PAYLOAD] = 0;
            p.hooks[HANDOFF] = 0;
        }
    }

    // The pending caller's queue link is free until we deliver it. A wait
    // uses the same link, and is unlinked before its wake is put back.
    pub(super) fn receive(&mut self, frame: &Frame, requeued: bool) {
        self.initialized = true;
        self.own_turn = false;
        self.noticed = false;
        unsafe { (*saved(self.base)).frame = *frame; }
        if core::mem::take(&mut self.revoked) {
            return self.deliver_tokenless(ipc::REVOKED, [0; 4]);
        }
        if self.deliver_notice() { return }
        if let Some(caller) = self.queued.pop() {
            self.own_turn = requeued;
            self.deliver(caller);
        } else {
            self.receiving = true;
        }
    }
}

// Deliver the selected message with the same token and original arguments.
// A busy server picks it up through the ordinary pending request queue.
pub(super) fn wake(scheduler: &mut Scheduler, caller: usize, event: usize, deadline: usize) {
    let p = unsafe { &mut *process(caller) };
    let public = p.services.pending != 0;
    let index = if public { p.services.pending }
        else { unsafe { (*process(p.hooks[calls::ENDPOINT])).mailbox } };
    let server=&mut scheduler.servers[index];
    p.hooks[EVENT] = event;
    p.hooks[DEADLINE] = deadline;
    if server.receiving {
        server.deliver(caller);
        let dest = server.base;
        if public { scheduler.cancel_wait(dest); }
        scheduler.enqueue(dest);
    } else {
        // Keep the original ticket order when waking an older call.
        let ticket = p.hooks[TICKET];
        server.queued.insert_before(caller, |b| unsafe { (*process(b)).hooks[TICKET] > ticket });
    }
}

impl Scheduler {
    // A notice for a server that has not started yet concerns nothing it
    // holds, so it is dropped.
    pub fn post_notice(&mut self, words: [usize; 4]) {
        self.notice(0, ipc::NOTICE, words);
    }

    pub fn lifecycle_notice(&mut self, words: [usize; 4]) {
        self.notice(1, ipc::NOTICE, words);
    }

    // Tells the private supervisor that a supervised process's address
    // space is gone, with its exit status, as the runner tells the host.
    pub fn exit_notice(&mut self, id: usize, status: usize) {
        self.notice(0, ipc::EXITED, [id, status, 0, 0]);
    }

    fn service(&self, id: usize) -> Option<usize> {
        if id == 0 { return None }
        self.processes().filter_map(|base| services::sender(self, base))
            .find(|&ep| self.servers[ep].service_id == id)
    }

    fn observe(&mut self, id: usize, index: usize, watch: bool) -> Option<usize> {
        let ep = self.service(id)?;
        if index == usize::MAX {
            self.servers[ep].observed = false;
            return Some(0);
        }
        let (address, count) = self.servers[ep].words;
        if index >= count { return None }
        if watch && !self.servers[ep].observed {
            self.servers[ep].observed = true;
            self.notice(ep, ipc::NOTICE, [0, 2, 0, 0]);
        }
        // The publisher can change mappings at any time. Never cache a
        // translation or lend the observer an alias of a service page.
        let root = unsafe { (*process(self.servers[ep].base)).root };
        let pa = memory::walk_user(root, address + index * size_of::<usize>(), false)?;
        let value = unsafe { &*(pa as *const core::sync::atomic::AtomicUsize) };
        Some(value.load(core::sync::atomic::Ordering::Acquire))
    }

    pub(super) fn has_clients(&self,index:usize)->bool {
        self.processes().any(|base| unsafe {
            let p=&*process(base);
            p.root!=0 && p.services.uses(index)
        })
    }

    // A failed image must never leave a route to a recycled process.
    // Invalidate all tokens, including waits, before dropping its record.
    pub(super) fn failed_service(&mut self,base:usize) {
        let index=unsafe{(*process(base)).mailbox};
        if index<BOOT {return}
        for b in self.processes() {
            let p=unsafe{&*process(b)};
            if p.hooks[calls::ENDPOINT]!=base || p.hooks[TICKET]==0 {continue}
            self.cancel_wait(b);
            self.servers[index].forget(b);
            services::clear(b);
            unsafe{(*saved(b)).frame.regs[0]=(-32isize) as usize}
            calls::complete(b,unsafe{(*process(b)).call});
            self.enqueue(b);
        }
        self.disconnect(index);
        // The worker can still be on the process list during teardown.
        unsafe { (*process(base)).mailbox = 0; }
        if self.servers[index].retiring { self.servers.remove(index) }
    }

    pub(super) fn disconnect(&mut self, index: usize) {
        let ep = &mut self.servers[index];
        ep.base = 0;
        ep.failed = true;
        ep.initialized = false;
        ep.receiving = false;
        if ep.attached {
            let id = ep.service_id;
            self.lifecycle_notice([0, ipc::SERVICE_EXIT, id, 0]);
        }
    }

    // Last client gone. Drain any in-flight server work before reclaiming
    // its address space. Servers block in receive off the ready queue.
    pub(super) fn retire_endpoint(&mut self,index:usize) {
        let base=self.servers[index].base;
        if base==0 {self.servers.remove(index);return}
        if !self.servers[index].receiving {
            self.servers[index].retiring=true;
            return
        }
        self.servers.remove(index);
        unsafe {memory::destroy((*process(base)).root);}
        self.release(base);
    }

    pub fn start_endpoint(&mut self, index: usize, image: Image) -> Option<()> {
        let base=if index<BOOT {
            let base=Self::allocate_process(image,usize::MAX-index,0,0)?;
            assert!(self.devices_free(image.devices));
            self.own_devices(base,image.devices);
            self.enqueue(base);
            base
        } else {
            self.create(image,0,0)?
        };
        self.servers[index].base=base;
        unsafe{(*process(base)).mailbox=index}
        Some(())
    }

    pub(crate) fn device_notice(&mut self, owner: usize, index: usize) -> bool {
        if let Some(s) = self.servers.iter().position(|s| s.base == owner) {
            if self.servers[s].receiving {
                self.notice(s, ipc::NOTICE, [0, 0, 0, index]);
                return true;
            }
        }
        false
    }

    // Whether only the places kept for exits are left.
    pub(super) fn notices_full(&self) -> bool {
        self.servers.iter().any(|s| s.pending_notices + limits::native::EXIT_NOTICES > NOTICES)
    }

    fn notice(&mut self, index: usize, kind: usize, words: [usize; 4]) {
        let server = &mut self.servers[index];
        if server.base == 0 { return }
        if server.pending_notices == NOTICES {
            server.lost = true;
        } else {
            let at = (server.first_notice + server.pending_notices) % NOTICES;
            if let Some(ptr)=server.notice_at(at) {
                unsafe {ptr.write(Notice {kind,words})}
                server.pending_notices+=1;
            } else {server.lost=true}
        }
        if server.receiving {
            server.deliver_notice();
            let dest = server.base;
            if index >= BOOT { self.cancel_wait(dest); }
            self.enqueue(dest);
        }
    }
}

// Which calls a Forward endpoint sends to its server: the listed ones, or
// every call, checks and faults included, for a chain the server ends.
pub enum Routes {
    Listed(&'static [usize]),
    All,
}

// Brings the calls of a group with a FILTER word to a server before the rest
// of the chain sees them, as supervisor::Filter does for the host. The
// server's forward passes one on; any other reply ends it.
pub struct Filter(pub usize);
impl Handler for Filter {
    fn enter(&self, scheduler: &mut Scheduler, frame: &mut Frame, call: &mut Call) -> Verdict {
        let p = unsafe { &mut *process(call.caller) };
        if call.number >= calls::CHECK || p.hooks[calls::FILTER] == 0 { return Verdict::Next }
        p.hooks[calls::FILTER_STATE] = supervisor::FILTER_PENDING;
        p.hooks[HANDOFF] = p.hooks[calls::FILTER];
        submit(scheduler, self.0, frame, call);
        Verdict::Pending
    }
}

// Queues a call for a server that has started, and goes on with the server
// or whoever is next.
pub(super) fn submit(scheduler: &mut Scheduler, index: usize, frame: &mut Frame, call: &Call) {
    let server = &mut scheduler.servers[index];
    let p = unsafe { &mut *process(call.caller) };
    p.hooks[calls::ENDPOINT] = server.base;
    p.hooks[TICKET] = server.ticket();
    [p.hooks[ARG0], p.hooks[ARG1]] = call.args;
    unsafe { (*saved(call.caller)).frame = *frame; }
    p.call = call.number;
    let dest = server.base;
    if server.receiving {
        server.deliver(call.caller);
        scheduler.switch_to(dest, frame);
    } else {
        server.queued.push(call.caller);
        scheduler.resume_next(frame);
    }
}

pub struct Forward(pub usize, pub Routes);
impl Handler for Forward {
    fn enter(&self, scheduler: &mut Scheduler, frame: &mut Frame, call: &mut Call) -> Verdict {
        if self.0 != 0 && scheduler.servers[self.0].base == 0 { return Verdict::Next }
        if let Routes::Listed(numbers) = self.1 && !numbers.contains(&call.number) {return Verdict::Next}
        let server = &scheduler.servers[self.0];
        if self.0 == 1 && server.pending_notices == 0 && !server.noticed && !server.lost
            && let Some(result) = answers::find(call.caller, call.number, &frame.regs) {
            frame.regs[0] = result;
            accounts::answer(accounts::GIVEN);
            return Verdict::Done
        }
        if scheduler.servers[self.0].base == 0 {
            let image = find_image(|kind, name| kind == 2 && name.is_empty()).unwrap();
            scheduler.start_endpoint(self.0, image).unwrap();
        }
        scheduler.reserve_child(call.number);
        submit(scheduler, self.0, frame, call);
        Verdict::Pending
    }

    fn cancel(&self, scheduler: &mut Scheduler, caller: usize) {
        let p = unsafe { &*process(caller) };
        if p.hooks[TICKET] == 0 || p.hooks[calls::ENDPOINT] != scheduler.servers[self.0].base { return }
        scheduler.cancel_request(self.0, caller)
    }
}

impl Scheduler {
    pub(super) fn cancel_request(&mut self, index: usize, caller: usize) {
        let delivered = unsafe { (*process(caller)).hooks[DELIVERED] != 0 };
        self.cancel_wait(caller);
        let server = &mut self.servers[index];
        server.forget(caller);
        if !delivered { return }
        if server.receiving {
            // Token zero asks the server to discard revoked work. Multiple
            // cancellations can share a single notification.
            server.deliver_tokenless(ipc::REVOKED, [0; 4]);
            let dest = server.base;
            if index >= BOOT { self.cancel_wait(dest) }
            self.enqueue(dest);
        } else {
            server.revoked = true;
        }
    }
}

// Copy through a bounded buffer, checking each side with its own EL0
// permissions. A missing page is left to the mapping owner. Writes to
// inherited pages use the same private split as client stores.
// Copies between the client's and the server's memory through the kernel's
// alias of physical memory. Translate both ranges before writing any bytes.
pub use limits::native::TRANSFER_BYTES as TRANSFER;

// A failure names the client's address the copy could not reach.
pub(super) fn transfer(client: usize, server: usize, frame: &Frame, write: bool) -> Result<(), usize> {
    let _in = accounts::enter(accounts::IN_COPY);
    let [_, address, buffer, len, ..] = frame.regs;
    if len > TRANSFER { return Err(0) }
    if len == 0 { return Ok(()) }
    let end = address.checked_add(len - 1).ok_or(0usize)?;
    let buf_end = buffer.checked_add(len - 1).ok_or(0usize)?;
    if (end | buf_end) >> 47 != 0 { return Err(0) }
    let mut physical = [0usize; TRANSFER / PAGE + 1];
    let pages = end / PAGE - address / PAGE + 1;
    let client_root = unsafe { (*process(client)).root };
    let server_root = unsafe { (*process(server)).root };
    for i in 0..pages {
        let va = ((address & !(PAGE - 1)) + i * PAGE).max(address);
        if write && !memory::make_writable(client_root, va) { return Err(va) }
        if !write { memory::touch(client_root, va); }
        let Some(pa) = memory::walk_user(client_root, va, write) else { return Err(va) };
        physical[i] = pa & !(PAGE - 1);
    }
    let mut buf_phys = [0usize; TRANSFER / PAGE + 1];
    let buf_pages = buf_end / PAGE - buffer / PAGE + 1;
    for i in 0..buf_pages {
        let va = ((buffer & !(PAGE - 1)) + i * PAGE).max(buffer);
        // A service can receive data on an inherited copy-on-write page.
        if !write && memory::walk_user(server_root, va, true).is_none() {
            memory::make_writable(server_root, va);
        }
        // IPC can be the first access to a server's private lazy buffer.
        let pa = memory::walk_user(server_root, va, !write).or_else(|| {
            if matches!(memory::touch(server_root, va),memory::Touch::Backed) {
                memory::walk_user(server_root, va, !write)
            } else {None}
        }).ok_or(0usize)?;
        buf_phys[i] = pa & !(PAGE - 1);
    }
    let mut done = 0usize;
    while done < len {
        let cva = address + done;
        let sva = buffer + done;
        let cwithin = cva % PAGE;
        let swithin = sva % PAGE;
        let n = (len - done).min(PAGE - cwithin).min(PAGE - swithin);
        let there = (physical[cva / PAGE - address / PAGE] + cwithin) as *mut u8;
        let here = (buf_phys[sva / PAGE - buffer / PAGE] + swithin) as *mut u8;
        unsafe {
            // The two user mappings could alias the same physical page.
            if write { core::ptr::copy(here, there, n) }
            else { core::ptr::copy(there, here, n) }
        }
        done += n;
    }
    Ok(())
}

// A blocked caller's saved state as the server sees it: the frame, eight
// bytes of padding, then the FP state, as in the caller's bookkeeping page.
// The caller is not running, so its FP state is in the page. A write keeps
// the thread pointer and all of PSTATE but the condition flags, so EL0
// cannot raise its level or unmask interrupts.
fn context(client: usize, buffer: usize, write: bool) -> bool {
    const FRAME: usize = size_of::<Frame>();
    const FP: usize = 288;
    const _: () = assert!(FP + size_of::<FpState>() == ipc::CONTEXT_BYTES);
    let p = unsafe { &mut *saved(client) };
    let mut bytes = [0u8; ipc::CONTEXT_BYTES];
    if !write {
        unsafe {
            core::ptr::copy_nonoverlapping((&raw const p.frame).cast::<u8>(), bytes.as_mut_ptr(), FRAME);
            core::ptr::copy_nonoverlapping((&raw const p.fp).cast::<u8>(), bytes[FP..].as_mut_ptr(), size_of::<FpState>());
        }
        return copy_to_user(buffer, &bytes);
    }
    if !copy_from_user(&mut bytes, buffer) { return false }
    let mut frame: Frame = unsafe { core::ptr::read_unaligned(bytes.as_ptr().cast()) };
    frame.thread_pointer = p.frame.thread_pointer;
    frame.status = frame.status & 0xf000_0000 | p.frame.status & !0xf000_0000;
    p.frame = frame;
    p.fp = unsafe { core::ptr::read_unaligned(bytes[FP..].as_ptr().cast()) };
    p.fp_cpu = 0; // The caller flushed it; no vCPU's registers hold this.
    true
}

impl Scheduler {
    // Flags a thread supervised by the EL0 server alone, so it checks in
    // before it next enters EL0, and ends any wait it registered for that.
    fn nudge(&mut self, id: usize) -> bool {
        let Some(base) = self.processes().find(|&base| {
            let p = unsafe { &*process(base) };
            p.id == id && p.root != 0 && !p.zombie && calls::lifecycle(p).is_some_and(|l| l.server_exits)
        }) else { return false };
        self.revoke(base);
        unsafe { (*process(base)).check = true; }
        self.notify(base, waits::events::CHECK);
        true
    }
}

fn completion(address: usize) -> *const usize {
    if address == 0 { return core::ptr::null() }
    assert!(address % PAGE == 0);
    memory::user_chunks(address, PAGE, false).unwrap().next().unwrap().as_ptr().cast()
}

struct Mailbox;
impl Handler for Mailbox {
    fn enter(&self, scheduler: &mut Scheduler, frame: &mut Frame, call: &mut Call) -> Verdict {
        let [token, result, address, ..] = frame.regs;
        if call.number == 12 {
            frame.regs[0] = scheduler.send_message(frame);
            return Verdict::Done;
        }
        if call.number == 16 {
            scheduler.wait_device(frame);
            return Verdict::Done;
        }
        if call.number == ipc::LOG {
            frame.regs[0] = match memory::user_chunks(frame.regs[0], frame.regs[1], false) {
                Some(chunks) => { chunks.for_each(|chunk| log(chunk)); 0 }
                None => usize::MAX,
            };
            return Verdict::Done;
        }
        let index = unsafe { (*process(call.caller)).mailbox };
        if call.number == ipc::POST_TO {
            let [a,b,c,d,to,..] = frame.regs;
            if index == 1 && to != 0 {
                let dest = scheduler.service(to);
                if let Some(ep) = dest { scheduler.notice(ep, ipc::NOTICE, [a,b,c,d]); }
            }
            return Verdict::Done;
        }
        if call.number == ipc::OBSERVE {
            let value = (index == 1).then(|| scheduler.observe(token, result, address != 0)).flatten();
            frame.regs[0] = value.is_some() as usize;
            frame.regs[1] = value.unwrap_or(0);
            return Verdict::Done;
        }
        if call.number == ipc::NUDGE {
            frame.regs[0] = (index == 0 && scheduler.nudge(token)) as usize;
            return Verdict::Done;
        }
        if call.number == ipc::POST {
            let [a, b, c, d, ..] = frame.regs;
            if index < 2 { scheduler.notice(1 - index, ipc::NOTICE, [a, b, c, d]); }
            return Verdict::Done;
        }
        if call.number == ipc::BINDING {
            let binding = (index==1 && token!=0).then(|| {
                let base=scheduler.group_records(token).next()?;
                unsafe { (*process(base)).services.binding(result) }
            }).flatten();
            let (endpoint,context)=binding.unwrap_or_default();
            frame.regs[0]=scheduler.servers[endpoint].service_id;
            frame.regs[1]=context;
            frame.regs[2]=(endpoint!=0 && scheduler.servers[endpoint].initialized) as usize;
            return Verdict::Done;
        }
        if call.number == ipc::SET_MEMBER {
            let slot = frame.regs[3];
            let found = index == 1 && token != 0
                && scheduler.group_records(token).next().is_some_and(|base| {
                    let p = unsafe { &*process(base) };
                    p.sets.get(slot).is_some_and(|set| unsafe { set.publish(result, address) })
                });
            frame.regs[0] = found as usize;
            return Verdict::Done;
        }
        let client = scheduler.servers[index].client(token, scheduler.processes());
        match call.number {
            ipc::SENDER => {
                frame.regs[0] = client.and_then(|owner| services::sender(scheduler, owner))
                    .map_or(0, |port| scheduler.servers[port].service_id);
                return Verdict::Done;
            }
            ipc::PEER | ipc::PEER_READ | ipc::PEER_COPY | ipc::PEER_REPLY | ipc::PEER_CHECK => {
                let Some((owner, (port, peer))) = client.filter(|_| index < BOOT)
                    .and_then(|owner| Some((owner, services::peer(scheduler, owner)?))) else {
                    frame.regs[0] = (-22isize) as usize;
                    return Verdict::Done
                };
                let p = unsafe { &*process(peer) };
                let status = match call.number {
                    ipc::PEER => {
                        frame.regs[1..6].copy_from_slice(&[p.call, p.id, p.group, p.hooks[ARG0], p.hooks[ARG1]]);
                        frame.regs[6..10].copy_from_slice(unsafe { &(&(*saved(peer)).frame.regs)[2..6] });
                        0
                    }
                    ipc::PEER_CHECK => {
                        if index != 0 || !p.check {
                            (-22isize) as usize
                        } else {
                            // The broker is handling this control request,
                            // so the original can wait for its next receive.
                            scheduler.cancel_wait(peer);
                            scheduler.servers[port].forget(peer);
                            services::clear(peer);
                            let next = &mut scheduler.servers[index];
                            let p = unsafe { &mut *process(peer) };
                            p.hooks[calls::ENDPOINT] = next.base;
                            p.hooks[TICKET] = next.ticket();
                            p.hooks[HANDOFF] = result;
                            next.queued.push(peer);
                            0
                        }
                    }
                    ipc::PEER_REPLY => {
                        services::resolve(scheduler, port, peer, result);
                        0
                    }
                    _ => {
                        let inspect = call.number == ipc::PEER_READ;
                        let dst = if inspect { call.caller } else { owner };
                        let write = !inspect && frame.regs[4] != 0;
                        let status = if transfer(peer, dst, frame, write).is_ok() {0} else {(-14isize) as usize};
                        // A combined copy and reply consumes the ticket even
                        // when a page fault prevents the copy.
                        if !inspect && frame.regs[5] != 0 {
                            services::resolve(scheduler, port, peer, if status == 0 {frame.regs[6]} else {status});
                            0
                        } else {status}
                    }
                };
                frame.regs[0] = status;
                return Verdict::Done
            }
            ipc::CONFIGURE => {
                frame.regs[0] = client.filter(|_| index==0).map_or(0, |base|
                    pipeline::configure(scheduler,base,result,address));
                return Verdict::Done
            }
            ipc::READ | ipc::WRITE => {
                let copied = client.ok_or(0).and_then(|b| transfer(b, call.caller, frame, call.number == ipc::WRITE));
                frame.regs[0] = if copied.is_ok() { 0 } else { usize::MAX };
                frame.regs[1] = copied.err().unwrap_or(0);
                return Verdict::Done;
            }
            ipc::CONTEXT => {
                let ok = client.is_some_and(|b| {
                    scheduler.flush_fp(b);
                    context(b, frame.regs[1], frame.regs[2] != 0)
                });
                frame.regs[0] = if ok { 0 } else { usize::MAX };
                return Verdict::Done;
            }
            ipc::RESIDENT => {
                let [id, from, pages, ..] = frame.regs;
                let found = scheduler.processes().find(|&base| {
                    let p = unsafe { &*process(base) };
                    p.id != 0 && p.group == id && p.root != 0 && calls::lifecycle(p).is_some()
                });
                frame.regs[0] = found.map_or(0, |base| memory::resident(unsafe { (*process(base)).root }, from, pages));
                return Verdict::Done;
            }
            ipc::FRAMES => {
                frame.regs[0] = frames::available();
                frame.regs[1] = frames::USABLE;
                return Verdict::Done;
            }
            ipc::REMEMBER => {
                let mut bytes = [0u8; ipc::ANSWER_BYTES];
                frame.regs[0] = match client {
                    Some(base) if index == 1 && copy_from_user(&mut bytes, result) =>
                        !answers::remember(base, unsafe { core::ptr::read_unaligned(bytes.as_ptr().cast()) }) as usize,
                    _ => usize::MAX,
                };
                return Verdict::Done;
            }
            ipc::FORGET => {
                if index == 1 { answers::forget(); }
                return Verdict::Done;
            }
            ipc::BUDGET => {
                let [id, limit, ..] = frame.regs;
                let mut found = false;
                for base in scheduler.processes() {
                    let p = unsafe { &mut *process(base) };
                    if p.id != 0 && p.group == id && calls::lifecycle(p).is_some() {
                        p.budget = limit;
                        found = true;
                    }
                }
                frame.regs[0] = if found { 0 } else { usize::MAX };
                return Verdict::Done;
            }
            ipc::RECALL | ipc::CHANGED => {
                let [first, pages, ..] = frame.regs;
                let end = pages.checked_mul(PAGE).and_then(|n| n.checked_add(first));
                let Some(end) = end.filter(|&end| first >= memory::PROGRAMS && end <= memory::PROGRAMS_END) else {
                    frame.regs[0] = usize::MAX;
                    return Verdict::Done;
                };
                memory::changed(first, end);
                if call.number == ipc::CHANGED {
                    frame.regs[0] = 0;
                    return Verdict::Done;
                }
                // Threads share a root, and usually follow one another here.
                let mut last = 0;
                for base in scheduler.processes() {
                    let p = unsafe { &*process(base) };
                    if p.root == 0 || p.root == last || calls::lifecycle(p).is_none() { continue }
                    last = p.root;
                    memory::recall(p.root, first, end);
                }
                memory::flush();
                frame.regs[0] = 0;
                return Verdict::Done;
            }
            ipc::CPU_TIME => {
                scheduler.charge();
                let id = frame.regs[0];
                let mut ticks = 0u64;
                for base in scheduler.processes() {
                    let p = unsafe { &*process(base) };
                    if p.id != 0 && p.group == id && calls::lifecycle(p).is_some() {
                        ticks = ticks.saturating_add(scheduler.ticks(base));
                    }
                }
                let freq = crate::frequency() as u128;
                frame.regs[0] = if freq > 0 { (ticks as u128 * 1_000_000 / freq) as usize } else { 0 };
                return Verdict::Done;
            }
            ipc::LIVE => {
                frame.regs[0] = client.is_some() as usize;
                return Verdict::Done;
            }
            ipc::REQUEUE_RECEIVE | ipc::WAIT_RECEIVE | ipc::REPLY_RECEIVE
                | ipc::FORWARD_RECEIVE | ipc::FORWARD | ipc::REPLY => {}
            _ => panic!(),
        }

        let forward = matches!(call.number, ipc::FORWARD_RECEIVE | ipc::FORWARD);
        let ready = client.and_then(|base| {
            scheduler.cancel_wait(base);
            if call.number == ipc::WAIT_RECEIVE {
                if unsafe { (*process(base)).hooks[EVENT] == 0 } {
                    scheduler.wait_for(base, result, address, wake);
                }
                return None
            }
            scheduler.servers[index].forget(base);
            if call.number == ipc::REQUEUE_RECEIVE {
                // A fresh ticket preserves FIFO order relative to future
                // wakes. The caller stays blocked at this chain position.
                let server = &mut scheduler.servers[index];
                let p = unsafe { &mut *process(base) };
                p.hooks[TICKET] = server.ticket();
                p.hooks[HANDOFF] = result;
                server.queued.push(base);
                return None
            }
            if forward {
                // The next endpoint receives the server's continuation word.
                unsafe {
                    (*process(base)).hooks[HANDOFF] = result;
                    (*process(base)).hooks[calls::PAYLOAD] = address;
                    (*process(base)).hooks[calls::FILTER_STATE] = 0;
                }
                return Some(base)
            }
            let server = unsafe { (*process(call.caller)).root };
            unsafe { scheduler.complete_request(base, result, completion(address), supervisor::Source::Server(server)) }
        });
        if call.number == ipc::REPLY {
            // Standalone reply leaves the server running.
            if let Some(base) = ready { scheduler.enqueue(base); }
            frame.regs[0] = client.is_some() as usize;
            return Verdict::Done;
        }

        if call.number == ipc::FORWARD {
            if ready.is_none() { return Verdict::Done }
            unsafe { (*saved(call.caller)).frame = *frame; }
            scheduler.enqueue(call.caller);
        } else {
            let requeued = call.number == ipc::REQUEUE_RECEIVE && client.is_some();
            let server = &mut scheduler.servers[index];
            server.receive(frame, requeued);
            if server.receiving && server.retiring {
                // resume_next can idle and drop the lock. Release the slot
                // before that happens, while this CPU still owns the worker.
                memory::kernel_space();
                scheduler.pay(0);
                scheduler.set_current(0);
                scheduler.retire_endpoint(index);
            } else if !server.receiving {
                if server.own_turn {
                    // Keep the service's slice across chunks, even when
                    // their callers differ. A fresh wake per chunk would
                    // let two long calls starve the entire local queue.
                    scheduler.switch_to(call.caller, frame);
                    return Verdict::Pending
                }
                // The reply can continue on this CPU. Let a short caller
                // return to the same server without ringing another CPU.
                scheduler.enqueue(call.caller);
                if ready.is_some() && !forward { scheduler.handoff = true; }
            } else {
                for i in 0..device::COUNT {
                    if scheduler.device_owners[i] == call.caller { gic::device_enabled(i, true); }
                }
            }
        }
        if let Some(base) = ready {
            // If another CPU is idle it can take a woken peer. Otherwise
            // let the normal queue order decide who gets the next turn.
            if scheduler.idle_cpus & scheduler.capacity.allowed != 0 { unsafe { (*saved(base)).busy = false; } }
            scheduler.switch_to(base, frame);
            if forward {
                let p = unsafe { &*process(base) };
                let args = [p.hooks[ARG0], p.hooks[ARG1]];
                calls::resume(scheduler, frame, Call { caller: base, number: p.call, args });
            }
        } else {
            scheduler.resume_next(frame);
        }
        Verdict::Pending
    }
}
