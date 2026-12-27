// The manager and the process it bound must have inherited the same
// provider. No control request accepts a provider identity from a guest.
use super::*;
use crate::routes::*;

pub(super) enum Control {
    Reply(i64),
    Relay(usize),
}

impl Vfs {
    pub(super) fn management(&mut self, manager: usize, r: &Request) -> Result<Control, i64> {
        let [group, _, op, key, _, len] = r.args;
        let t = self.dispatched_group(group, r.group)?;
        let (owner, context, _) = abi::binding(r.group, DESCRIPTORS);
        let stack = owner != 0 && context != GENERIC;
        if stack && abi::binding(group, DESCRIPTORS).0 != owner {
            return Err(EPERM);
        }
        if op == MANAGE {
            // The launcher can exec the manager. Merely inheriting the
            // stack lets another process use it, never replace its policy.
            if !stack || context >> 1 != r.group {
                // Regular dispatchers can serve a guest without a stack, or
                // run below another launcher such as the HTTP gateway.
                if key == 0 {
                    return Ok(Control::Reply(0));
                }
                return Err(if stack { EPERM } else { -19 }); // ENODEV
            }
            if self.nets.managers[manager] != 0 {
                return Err(EBUSY);
            }
            let scope = u32::try_from(r.group).map_err(|_| EAGAIN)?;
            self.nets.managers[manager] = owner;
            self.tables[t].net = NetworkContext::managed(scope);
            return Ok(Control::Reply(scope as i64));
        }
        let net = self.tables[t].net;
        if !stack || self.nets.managers[manager] != owner {
            // Only a private loopback has a separately enumerable view
            // below another launcher. Never enumerate that launcher's TCP.
            return match op {
                SOCKETS_VIEW
                    if stack
                        && NetworkContext::is_private(net.id())
                        && key == net.id() as usize =>
                {
                    Ok(Control::Relay(0))
                }
                SOCKETS_VIEW | NET_USED => Ok(Control::Reply(0)),
                _ => Err(EPERM),
            };
        }
        if op == NET_USED && self.net_used(net.with_id(key as u32)) {
            return Ok(Control::Reply(1));
        }
        if op == VERDICT {
            if len != FLOW_BYTES {
                return Err(EINVAL);
            }
            let s = self.synthetic_slot(group, key)?;
            let h = head(s);
            if stored(pending(s)) != b"/nat" || h[8] as usize != owner {
                return Err(ENOENT);
            }
            // The worker matches the original ticket, even if a different
            // description now occupies that fd. Never retry by fd number.
            h[0] = 0;
            return Ok(Control::Relay(h[7] as usize));
        }
        Ok(Control::Relay(0))
    }

    pub(super) fn stop_manager(&mut self, t: usize) {
        let owner = core::mem::take(&mut self.nets.managers[t]);
        if owner != 0 {
            abi::post_to(owner, [0, MANAGER_EXIT, self.tables[t].group, 0]);
        }
    }

    // A report can only concern the service's live caller. Socket keys
    // are unique within an instance. The VFS retains the process images.
    pub(super) fn report(&mut self, r: Request) -> Message {
        match self.report_for(&r) {
            Ok(Some(slot)) => r.token.forward_with(handoff::SERVICE_MESSAGE | slot),
            Ok(None) => r.token.reply_and_receive(0, &[]),
            Err(e) => r.token.reply_and_receive(e as usize, &[]),
        }
    }

    fn report_for(&mut self, r: &Request) -> Result<Option<usize>, i64> {
        let [ticket, kind, key, address, len, _] = r.args;
        let owner = r.token.sender();
        let peer = r.token.peer().ok_or(EINVAL)?;
        let (active, context, _) = abi::binding(peer.group, DESCRIPTORS);
        if owner == 0 || active != owner || context == GENERIC {
            return Err(EPERM);
        }
        let t = self.tables[..self.table_end]
            .iter()
            .position(|x| x.group == peer.group && peer.group != 0)
            .ok_or(EBADF)?;
        let i = self.routed_file(owner, key).ok_or(EBADF)?;
        match kind {
            CONNECTED if peer.number == 203 => self.origins.connected(i, t),
            DISCONNECTED if peer.number == 203 => self.origins.disconnected(i),
            DECIDE
                if matches!(peer.number, 64 | 66 | 203 | 206 | 211 | 269) && len == FLOW_BYTES =>
            {
                let dispatcher = self.tables[t].dispatcher;
                if dispatcher == 0
                    || !self.tables[..self.table_end]
                        .iter()
                        .enumerate()
                        .any(|(k, table)| {
                            table.group == dispatcher && self.nets.managers[k] == owner
                        })
                {
                    return Err(EACCES);
                }
                let s = self.stage_for(peer.tid, peer.group)?;
                let bytes = area(slot_base(s) + PATH, FLOW_BYTES);
                if !r.token.read(address, bytes) {
                    return Err(EFAULT);
                }
                let h = head(s);
                h[0] = handoff::SYNTHETIC as i64;
                h[2] = peer.number as i64;
                h[4] = i as i64;
                h[5] = self.files[i].serial as i64;
                h[6] = FLOW_BYTES as i64;
                h[7] = ticket as i64;
                h[8] = owner as i64;
                h[9] = key as i64;
                store(pending(s), b"/nat");
                return Ok(Some((h[15] as u32 as usize) << 12 | s));
            }
            _ => return Err(EINVAL),
        }
        Ok(None)
    }
}
