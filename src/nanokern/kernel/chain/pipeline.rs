// A personality can add an indexed selector to the same chain as a
// guest handler. Private tags describe its continuations through VFS.
use super::*;
use calls::{Call, HANDOFF, Handler, PAYLOAD, Verdict};
use limits::native::MEMBER_SETS;
use server::{Forward, Routes};
#[path = "../../abi/plan.rs"]
mod plan;
use plan::Spec;

#[derive(Clone, Copy)]
pub(super) struct Binding {
    pub(super) endpoint: usize,
    pub(super) slot: usize,
    spec: Spec,
}
impl Binding {
    pub(super) fn context(&self) -> usize {
        self.spec.context
    }
    pub(super) fn direct(&self, p: &mut Process, call: &Call) -> bool {
        let spec = &self.spec;
        if p.hooks[HANDOFF] != 0 {
            return false;
        }
        let key = call.args[spec.key_arg] & spec.key_mask;
        if call.number == spec.open && key < usize::BITS as usize && spec.values & (1 << key) != 0 {
            p.hooks[HANDOFF] = spec.relay | (spec.context & !spec.tag_mask);
            p.hooks[PAYLOAD] = 0;
            return true;
        }
        if !spec.contains(call.number) {
            return false;
        }
        let Some(value) = p.sets.get(self.slot).and_then(|map| map.lookup(key)) else {
            return false;
        };
        p.hooks[HANDOFF] = spec.hit;
        p.hooks[PAYLOAD] = value;
        true
    }
    pub(super) fn dispatch(
        &self,
        s: &mut Scheduler,
        frame: &mut Frame,
        call: &mut Call,
    ) -> Verdict {
        if s.servers[self.endpoint].failed
            || s.servers[self.endpoint].base == 0
                && image()
                    .and_then(|image| s.start_endpoint(self.endpoint, image))
                    .is_none()
        {
            let p = unsafe { &mut *process(call.caller) };
            p.hooks[HANDOFF] = 0;
            p.hooks[PAYLOAD] = 0;
            frame.regs[0] = self.spec.failure;
            return Verdict::Done;
        }
        Forward(self.endpoint, Routes::All).enter(s, frame, call)
    }
}
fn image() -> Option<Image> {
    find_image(|id, name| id == limits::native::INSTANCE_PERSONALITY && name.is_empty())
}
// Only the personality server can install, on behalf of its live caller.
pub fn configure(s: &mut Scheduler, base: usize, op: usize, address: usize) -> usize {
    if op != server::ipc::ATTACH {
        return 0;
    }
    if image().is_none() {
        return 0;
    }
    let p = unsafe { &*process(base) };
    let slot = p.services.bindings().count();
    let group = p.group;
    if slot >= MEMBER_SETS || s.members(group).any(|other| other != base) {
        return 0;
    }
    let mut spec = Spec::default();
    // Spec consists entirely of integer words.
    let buf =
        unsafe { core::slice::from_raw_parts_mut((&raw mut spec).cast::<u8>(), size_of::<Spec>()) };
    if !copy_from_user(buf, address) || spec.key_arg >= 2 || spec.tag_mask == 0 {
        return 0;
    }
    let p = unsafe { &*process(base) };
    let Some(life) = calls::lifecycle(p) else {
        return 0;
    };
    if !matches!(life.sets.get(slot), Some(sets::Inherit::Rebuild)) {
        return 0;
    }
    let Some(endpoint) = s.servers.allocate() else {
        return server::ipc::POOL_FULL;
    };
    let p = unsafe { &mut *process(base) };
    if p.sets.activate(slot, life.sets).is_none() {
        s.servers.remove(endpoint);
        return 0;
    }
    if p.services
        .attach(Binding {
            endpoint,
            slot,
            spec,
        })
        .is_none()
    {
        s.servers.remove(endpoint);
        return server::ipc::POOL_FULL;
    }
    server::ipc::ATTACHED
}

pub enum Stage {
    Relay,
    Return,
}
impl Handler for Stage {
    fn enter(&self, s: &mut Scheduler, frame: &mut Frame, call: &mut Call) -> Verdict {
        let p = unsafe { &*process(call.caller) };
        let handoff = p.hooks[HANDOFF];
        if handoff == 0 {
            return Verdict::Next;
        }
        for binding in p.services.bindings() {
            let tag = handoff & binding.spec.tag_mask;
            match self {
                Self::Relay if tag == binding.spec.relay => {
                    return binding.dispatch(s, frame, call);
                }
                Self::Return if tag == binding.spec.install => {
                    return Forward(1, Routes::All).enter(s, frame, call);
                }
                _ => {}
            }
        }
        Verdict::Next
    }
    fn cancel(&self, s: &mut Scheduler, caller: usize) {
        if matches!(self, Self::Relay) {
            for binding in unsafe { (*process(caller)).services.bindings() } {
                Forward(binding.endpoint, Routes::All).cancel(s, caller);
            }
        }
    }
}
