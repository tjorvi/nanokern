// Guest services use the same pending-call queues as the boot servers.
// They can answer a live token or continue that call. They never acquire
// the private server personality or arbitrary completion operations.
use super::*;
use calls::{Call, Handler, Verdict};
use server::Endpoint;

const INVALID: usize = (-22isize) as usize;
const GONE: usize = (-32isize) as usize;
const NO_MEMORY: usize = (-12isize) as usize;
const INTERRUPTED: usize = (-4isize) as usize;
const AGAIN: usize = (-11isize) as usize;

// All links and endpoint references are manipulated under the scheduler
// lock. A handle is inherited by fork. Only its creator can receive.
#[derive(Default)]
struct Port(usize);
impl Port {
    fn new(owner: usize, id: usize) -> Option<Self> {
        let page = Endpoint::allocate()?;
        let mut endpoint = Endpoint::new(page);
        endpoint.base = owner;
        endpoint.service_id = id;
        endpoint.references = 1;
        unsafe { (page as *mut Endpoint).write(endpoint) }
        Some(Self(page))
    }
}
impl Clone for Port {
    fn clone(&self) -> Self {
        if self.0 != 0 {
            unsafe { (*(self.0 as *mut Endpoint)).references += 1 }
        }
        Self(self.0)
    }
}
impl Drop for Port {
    fn drop(&mut self) {
        if self.0 == 0 {
            return;
        }
        unsafe {
            let ep = &mut *(self.0 as *mut Endpoint);
            ep.references -= 1;
            if ep.references == 0 {
                debug_assert!(ep.base == 0);
                Endpoint::release(self.0)
            }
        }
    }
}

enum Route {
    Number(usize, Port),
    Indexed(pipeline::Binding, Port),
}
struct Link {
    refs: usize,
    route: Route,
    next: usize,
}
static mut LINKS: records::Pool<{ size_of::<Link>() }> = records::Pool::new();
#[derive(Default)]
struct Chain(usize);
impl Chain {
    fn prepend(&mut self, route: Route) -> Option<()> {
        let page = unsafe { (*(&raw mut LINKS)).alloc()? };
        unsafe {
            (page as *mut Link).write(Link {
                refs: 1,
                route,
                next: self.0,
            })
        }
        self.0 = page;
        Some(())
    }
}
impl Clone for Chain {
    fn clone(&self) -> Self {
        if self.0 != 0 {
            unsafe { (*(self.0 as *mut Link)).refs += 1 }
        }
        Self(self.0)
    }
}
impl Drop for Chain {
    fn drop(&mut self) {
        // Iterative release bounds kernel stack use for long pipelines.
        while self.0 != 0 {
            unsafe {
                let link = self.0 as *mut Link;
                (*link).refs -= 1;
                if (*link).refs != 0 {
                    break;
                }
                let next = (*link).next;
                link.drop_in_place();
                (*(&raw mut LINKS)).free(self.0);
                self.0 = next;
            }
        }
    }
}

#[derive(Default)]
pub struct State {
    source: Port,
    chain: Chain,
    // These are borrowed from chain only while a call is in flight.
    pub(super) pending: usize,
    cursor: usize,
}
impl Clone for State {
    fn clone(&self) -> Self {
        Self {
            source: self.source.clone(),
            chain: self.chain.clone(),
            pending: 0,
            cursor: 0,
        }
    }
}
impl State {
    fn routes(&self) -> impl Iterator<Item = &Route> {
        let mut at = self.chain.0;
        core::iter::from_fn(move || {
            if at == 0 {
                return None;
            }
            let link = unsafe { &*(at as *const Link) };
            at = link.next;
            Some(&link.route)
        })
    }
    pub fn handles(&self, number: usize) -> bool {
        self.routes().any(|r| match r {
            Route::Number(n, _) => *n == number,
            Route::Indexed(b, _) => b.handles(number),
        })
    }
    pub fn bindings(&self) -> impl Iterator<Item = pipeline::Binding> + '_ {
        self.routes().filter_map(|r| match r {
            Route::Indexed(b, _keep_alive) => Some(*b),
            _ => None,
        })
    }
    pub fn listener(&self) -> usize {
        self.source.0
    }
    pub fn attach(&mut self, b: pipeline::Binding) -> Option<()> {
        let port = if b.managed() {
            Port::default()
        } else {
            self.source.clone()
        };
        self.chain.prepend(Route::Indexed(b, port))
    }
    pub fn uses(&self, ep: usize) -> bool {
        self.bindings().any(|b| b.endpoint == ep)
    }
    pub fn binding(&self, slot: usize) -> Option<(usize, usize)> {
        self.bindings()
            .find(|b| b.slot == slot)
            .map(|b| (b.endpoint, b.context()))
    }
    pub fn detach(&self, s: &mut Scheduler) {
        for b in self.bindings() {
            if b.managed() && !s.has_clients(b.endpoint) {
                s.retire_endpoint(b.endpoint)
            }
        }
    }
}

fn complete(base: usize, result: usize) {
    clear(base);
    unsafe {
        let p = &*process(base);
        (*saved(base)).frame.regs[0] = result;
        calls::complete(base, p.call);
    }
}

fn finish(s: &mut Scheduler, base: usize, result: usize) {
    complete(base, result);
    s.enqueue(base)
}

pub(super) fn source(p: &Process) -> usize {
    if p.personality == limits::native::INSTANCE_PERSONALITY {
        p.mailbox
    } else {
        p.services.listener()
    }
}

pub(super) fn sender(s: &Scheduler, owner: usize) -> Option<usize> {
    let port = source(unsafe { &*process(owner) });
    (port != 0 && s.servers[port].base == owner).then_some(port)
}

// Recheck the owner's mailbox and live ticket on every broker operation.
pub(super) fn peer(s: &Scheduler, owner: usize) -> Option<(usize, usize)> {
    let p = unsafe { &*process(owner) };
    let port = source(p);
    if port == 0 || s.servers[port].base != owner {
        return None;
    }
    let client = s.servers[port].client(p.hooks[calls::ARG0], s.processes())?;
    (unsafe { (*process(client)).services.pending } == port).then_some((port, client))
}

pub(super) fn clear(base: usize) {
    let state = unsafe { &mut (*process(base)).services };
    state.pending = 0;
    state.cursor = 0;
}

pub(super) fn resolve(s: &mut Scheduler, port: usize, client: usize, value: usize) {
    s.cancel_wait(client);
    s.servers[port].forget(client);
    finish(s, client, value);
}

// Called on exit and on replacement of the serving image. No caller
// remains parked on a dead owner, and a later occupant never sees its work.
pub fn close(s: &mut Scheduler, base: usize) {
    let port = unsafe { (*process(base)).services.source.0 };
    if port == 0 || s.servers[port].base != base {
        return;
    }
    for b in s.processes() {
        if unsafe { (*process(b)).services.pending } == port {
            resolve(s, port, b, GONE);
        }
    }
    s.disconnect(port);
    unsafe { (*process(base)).services.source = Port::default() }
}

fn interrupted(s: &mut Scheduler, base: usize, _: usize, _: usize) {
    let port = unsafe { (*process(base)).services.source.0 };
    s.servers[port].receiving = false;
    unsafe { (*saved(base)).frame.regs[0] = INTERRUPTED }
    s.enqueue(base);
}

pub(super) fn submit(s: &mut Scheduler, port: usize, frame: &mut Frame, call: &Call) -> Verdict {
    unsafe { (*process(call.caller)).services.pending = port }
    if s.servers[port].receiving {
        s.cancel_wait(s.servers[port].base)
    }
    server::submit(s, port, frame, call);
    Verdict::Pending
}

// The personality chooses where to expose these operations.
pub struct Services(pub usize);
impl Handler for Services {
    fn enter(&self, s: &mut Scheduler, frame: &mut Frame, call: &mut Call) -> Verdict {
        if call.number >= calls::CHECK {
            return Verdict::Next;
        }
        let base = call.caller;
        let p = unsafe { &mut *process(base) };
        let source = source(p);
        let owner = source != 0 && s.servers[source].base == base;
        let [a, b] = call.args;
        match call.number.wrapping_sub(self.0) {
            0 => {
                if owner {
                    frame.regs[0] = s.servers[source].service_id;
                    return Verdict::Done;
                }
                let Some(id) = s.last_id.checked_add(1).filter(|&id| id != LAUNCH_ERROR) else {
                    frame.regs[0] = AGAIN;
                    return Verdict::Done;
                };
                let Some(port) = Port::new(base, id) else {
                    frame.regs[0] = NO_MEMORY;
                    return Verdict::Done;
                };
                s.last_id = id;
                p.services.source = port;
                frame.regs[0] = id;
            }
            1 => {
                frame.regs[0] = if p.services.listener() == 0
                    || s.servers[source].service_id != a
                    || b >= calls::CHECK
                    || (self.0..=self.0 + 17).contains(&b)
                {
                    INVALID
                } else if s.servers[source].base == 0 {
                    GONE
                } else if p
                    .services
                    .chain
                    .prepend(Route::Number(b, p.services.source.clone()))
                    .is_none()
                {
                    NO_MEMORY
                } else {
                    0
                };
            }
            op @ (2 | 16) => {
                if !owner {
                    frame.regs[0] = INVALID;
                    return Verdict::Done;
                }
                // Atomically publish the next receive and return to the
                // client, just as on a private server's reply/receive.
                let ready = if op == 16 {
                    let Some(client) = s.servers[source].client(a, s.processes()) else {
                        frame.regs[0] = INVALID;
                        return Verdict::Done;
                    };
                    s.cancel_wait(client);
                    s.servers[source].forget(client);
                    complete(client, b);
                    Some(client)
                } else {
                    None
                };
                let ep = &mut s.servers[source];
                if ready.is_none() && a != 0 && ep.empty() {
                    frame.regs[0] = AGAIN;
                    return Verdict::Done;
                }
                ep.receive(frame, false);
                if !ep.receiving {
                    if ready.is_none() {
                        *frame = unsafe { (*saved(base)).frame };
                        return Verdict::Done;
                    }
                    s.enqueue(base);
                    s.handoff = true;
                } else if p.personality == limits::native::INSTANCE_PERSONALITY {
                    if ep.retiring {
                        memory::kernel_space();
                        s.pay(0);
                        s.set_current(0);
                        s.retire_endpoint(source);
                    }
                } else {
                    p.call = call.number;
                    s.wait_for(base, waits::events::CHECK, 0, interrupted);
                }
                if let Some(client) = ready {
                    if s.idle_cpus & s.capacity.allowed != 0 {
                        unsafe {
                            (*saved(client)).busy = false;
                        }
                    }
                    s.switch_to(client, frame);
                } else {
                    s.resume_next(frame);
                }
                return Verdict::Pending;
            }
            op @ (3 | 4) => {
                if !owner {
                    frame.regs[0] = INVALID;
                    return Verdict::Done;
                }
                let Some(client) = s.servers[source].client(a, s.processes()) else {
                    frame.regs[0] = INVALID;
                    return Verdict::Done;
                };
                s.cancel_wait(client);
                s.servers[source].forget(client);
                frame.regs[0] = 0;
                if op == 3 {
                    finish(s, client, b)
                } else {
                    let c = unsafe { &mut *process(client) };
                    c.services.pending = 0;
                    if c.services.cursor != 0 {
                        c.hooks[calls::CONTINUATION] -= 1
                    }
                    let next = Call {
                        number: c.call,
                        args: [c.hooks[calls::ARG0], c.hooks[calls::ARG1]],
                        caller: client,
                    };
                    unsafe { (*saved(base)).frame = *frame }
                    s.enqueue(base);
                    s.switch_to(client, frame);
                    calls::resume(s, frame, next);
                    return Verdict::Pending;
                }
            }
            op @ (6 | 7) if owner && frame.regs[4] == 0 => {
                let write = op == 7;
                let Some(client) = s.servers[source].client(a, s.processes()) else {
                    frame.regs[0] = INVALID;
                    return Verdict::Done;
                };
                let c = unsafe { &*process(client) };
                if c.services.pending != source
                    || !c.services.bindings().any(|binding| {
                        binding.endpoint == source
                            && binding.permits(client, b, frame.regs[3], write)
                    })
                {
                    return Verdict::Next;
                }
                frame.regs[0] = if server::transfer(client, base, frame, write).is_ok() {
                    0
                } else {
                    (-14isize) as usize
                };
            }
            // Arm a retained token for an interrupt and optionally a timer.
            // Wakeups reuse its ticket, so they can race with a normal reply.
            12 | 13 => {
                let client = owner
                    .then(|| s.servers[source].client(a, s.processes()))
                    .flatten();
                if call.number == self.0 + 13 {
                    frame.regs[0] = client.is_some() as usize;
                } else if let Some(client) = client {
                    s.cancel_wait(client);
                    let timer = if b == usize::MAX {
                        0
                    } else {
                        waits::events::TIMER
                    };
                    if unsafe { (*process(client)).hooks[calls::EVENT] } == 0 {
                        s.wait_for(client, waits::events::CHECK | timer, b, server::wake)
                    }
                    frame.regs[0] = 0;
                } else {
                    frame.regs[0] = INVALID;
                }
            }
            // Publish a read-only array of aligned words once per mailbox.
            15 => {
                let end = b
                    .checked_mul(size_of::<usize>())
                    .and_then(|n| a.checked_add(n));
                if !owner
                    || s.servers[source].words.1 != 0
                    || b == 0
                    || a == 0
                    || a % size_of::<usize>() != 0
                    || end.is_none_or(|n| n > 1 << 47)
                {
                    frame.regs[0] = INVALID;
                } else {
                    s.servers[source].words = (a, b);
                    frame.regs[0] = 0;
                }
            }
            // Only the personality brokers handle buffers and descriptors.
            5..=11 | 14 | 17 => return Verdict::Next,
            _ => {
                let mut at = core::mem::take(&mut p.services.cursor);
                if at == 0 {
                    p.hooks[calls::PAYLOAD] = 0;
                    at = p.services.chain.0
                }
                while at != 0 {
                    let link = unsafe { &*(at as *const Link) };
                    at = link.next;
                    let port = match &link.route {
                        Route::Number(number, port) if *number == call.number => port.0,
                        Route::Indexed(binding, _) => {
                            if s.servers[binding.endpoint].base != base && binding.direct(p, call) {
                                p.services.cursor = at;
                                return binding.dispatch(s, frame, call);
                            }
                            continue;
                        }
                        _ => continue,
                    };
                    let dst = s.servers[port].base;
                    if dst == 0 || dst == base {
                        continue;
                    }
                    p.services.cursor = at;
                    return submit(s, port, frame, call);
                }
                return Verdict::Next;
            }
        }
        Verdict::Done
    }

    fn cancel(&self, s: &mut Scheduler, caller: usize) {
        let state = unsafe { &mut (*process(caller)).services };
        let port = core::mem::take(&mut state.pending);
        state.cursor = 0;
        if port != 0 {
            s.cancel_request(port, caller);
        }
    }
}
