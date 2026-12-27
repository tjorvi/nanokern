// A personality can add an indexed selector to the same chain as a
// guest handler. Private tags describe its continuations through VFS.
use super::*;
use calls::{Call, HANDOFF, Handler, PAYLOAD, Verdict};
use limits::native::MEMBER_SETS;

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
    // Only a trusted personality can describe an argument window.
    // A miss is passed to it for the full, possibly indirect check.
    pub(super) fn permits(&self, base: usize, address: usize, len: usize, write: bool) -> bool {
        let p = unsafe { &*process(base) };
        let regs = unsafe { &(*saved(base)).frame.regs };
        let reg = |index: u8| match index {
            0 => Some(p.hooks[calls::ARG0]),
            1 => Some(p.hooks[calls::ARG1]),
            2..=5 => Some(regs[index as usize]),
            _ => None,
        };
        self.spec.windows.iter().any(|w| {
            if w.number as usize != p.call
                || w.direction != 1 + write as u8
                || (w.absent != 0 && reg(w.absent - 1) != Some(0))
            {
                return false;
            }
            let (Some(start), Some(size)) = (reg(w.address), reg(w.length)) else {
                return false;
            };
            start != 0
                && len <= server::TRANSFER
                && address
                    .checked_sub(start)
                    .and_then(|n| n.checked_add(len))
                    .is_some_and(|n| n <= size)
        })
    }

    pub(super) fn handles(&self, number: usize) -> bool {
        self.spec.open == number || self.spec.contains(number)
    }

    pub(super) fn managed(&self) -> bool {
        self.spec.image != 0
    }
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
            // Untagged payloads tell the publisher which selectors
            // matched the call but missed in their acceleration maps.
            // It can resolve a key while the child's table is rebuilt.
            const _: () = assert!(MEMBER_SETS <= usize::BITS as usize);
            p.hooks[PAYLOAD] |= 1 << self.slot;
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
                && image(self.spec.image)
                    .and_then(|image| s.start_endpoint(self.endpoint, image))
                    .is_none()
        {
            let p = unsafe { &mut *process(call.caller) };
            p.hooks[HANDOFF] = 0;
            p.hooks[PAYLOAD] = 0;
            services::clear(call.caller);
            frame.regs[0] = self.spec.failure;
            return Verdict::Done;
        }
        services::submit(s, self.endpoint, frame, call)
    }
}

fn image(key: usize) -> Option<Image> {
    if key == 0 {
        return None;
    }
    find_image(|id, name| id == limits::native::INSTANCE_PERSONALITY && name == key.to_le_bytes())
}
// Only the personality server can install, on behalf of its live caller.
pub fn configure(s: &mut Scheduler, base: usize, op: usize, address: usize) -> usize {
    if op != server::ipc::ATTACH {
        return 0;
    }
    let p = unsafe { &*process(base) };
    let slot = p.services.bindings().count();
    let group = p.group;
    if slot >= MEMBER_SETS || s.members(group).any(|other| other != base) {
        return 0;
    }
    let mut spec = Spec::default();
    // The wire format has only integer fields, with no invalid bit patterns.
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
    let endpoint = if spec.image != 0 {
        if spec.listener != 0 || image(spec.image).is_none() {
            return 0;
        }
        let Some(id) = s.last_id.checked_add(1).filter(|&id| id != LAUNCH_ERROR) else {
            return server::ipc::POOL_FULL;
        };
        let Some(port) = s.servers.allocate(id) else {
            return server::ipc::POOL_FULL;
        };
        s.last_id = id;
        port
    } else {
        let port = p.services.listener();
        if port == 0 || s.servers[port].base == 0 || s.servers[port].service_id != spec.listener {
            return 0;
        }
        port
    };
    let p = unsafe { &mut *process(base) };
    let binding = Binding {
        endpoint,
        slot,
        spec,
    };
    if p.sets.activate(slot, life.sets).is_none() || p.services.attach(binding).is_none() {
        if binding.managed() {
            s.servers.remove(endpoint)
        }
        return server::ipc::POOL_FULL;
    }
    s.servers[endpoint].attached = true;
    server::ipc::ATTACHED
}

// Fallback for a descriptor call the publisher resolved itself.
pub struct Relay;
impl Handler for Relay {
    fn enter(&self, s: &mut Scheduler, frame: &mut Frame, call: &mut Call) -> Verdict {
        let p = unsafe { &*process(call.caller) };
        let handoff = p.hooks[HANDOFF];
        if handoff != 0 {
            for binding in p.services.bindings() {
                if handoff & binding.spec.tag_mask == binding.spec.relay
                    && s.servers[binding.endpoint].base != call.caller
                {
                    return binding.dispatch(s, frame, call);
                }
            }
        }
        Verdict::Next
    }
}
