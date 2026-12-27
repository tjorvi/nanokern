// Guest services use the same pending-call queues as the boot servers.
// They can answer a live token or continue that call. They never acquire
// the server personality, memory operations or completion operations.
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
    Indexed(pipeline::Binding),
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
    pending: usize,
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
        self.routes()
            .any(|r| matches!(r,Route::Number(n,_) if *n==number))
    }
    pub fn bindings(&self) -> impl Iterator<Item = pipeline::Binding> + '_ {
        self.routes().filter_map(|r| match r {
            Route::Indexed(b) => Some(*b),
            _ => None,
        })
    }
    pub fn attach(&mut self, b: pipeline::Binding) -> Option<()> {
        self.chain.prepend(Route::Indexed(b))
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
            if !s.has_clients(b.endpoint) {
                s.retire_endpoint(b.endpoint)
            }
        }
    }
}

fn finish(s: &mut Scheduler, base: usize, result: usize) {
    unsafe {
        let p = &mut *process(base);
        p.services.pending = 0;
        p.services.cursor = 0;
        (*saved(base)).frame.regs[0] = result;
        calls::complete(base, p.call);
    }
    s.enqueue(base)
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
            s.servers[port].forget(b);
            finish(s, b, GONE);
        }
    }
    s.servers[port].base = 0;
    s.servers[port].receiving = false;
    unsafe { (*process(base)).services.source = Port::default() }
}

fn interrupted(s: &mut Scheduler, base: usize, _: usize, _: usize) {
    let port = unsafe { (*process(base)).services.source.0 };
    s.servers[port].receiving = false;
    unsafe { (*saved(base)).frame.regs[0] = INTERRUPTED }
    s.enqueue(base);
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
        let source = p.services.source.0;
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
                frame.regs[0] = if source == 0
                    || s.servers[source].service_id != a
                    || b >= calls::CHECK
                    || (self.0..=self.0 + 4).contains(&b)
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
            2 => {
                if !owner {
                    frame.regs[0] = INVALID;
                    return Verdict::Done;
                }
                let ep = &mut s.servers[source];
                if a != 0 && ep.queued.is_empty() {
                    frame.regs[0] = AGAIN;
                    return Verdict::Done;
                }
                ep.receive(frame, false);
                if !ep.receiving {
                    *frame = unsafe { (*saved(base)).frame };
                    return Verdict::Done;
                }
                p.call = call.number;
                s.wait_for(base, waits::events::CHECK, 0, interrupted);
                s.resume_next(frame);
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
            _ => {
                let mut at = core::mem::take(&mut p.services.cursor);
                if at == 0 {
                    at = p.services.chain.0
                }
                while at != 0 {
                    let link = unsafe { &*(at as *const Link) };
                    at = link.next;
                    let port = match &link.route {
                        Route::Number(number, port) if *number == call.number => port.0,
                        Route::Indexed(binding) => {
                            if binding.direct(p, call) {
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
                    p.services.pending = port;
                    p.services.cursor = at;
                    if s.servers[port].receiving {
                        s.cancel_wait(dst)
                    }
                    server::submit(s, port, frame, call);
                    return Verdict::Pending;
                }
                return Verdict::Next;
            }
        }
        Verdict::Done
    }

    fn cancel(&self, s: &mut Scheduler, caller: usize) {
        let state = unsafe { &mut (*process(caller)).services };
        let port = core::mem::take(&mut state.pending);
        if port != 0 {
            s.servers[port].forget(caller)
        }
        state.cursor = 0;
    }
}
