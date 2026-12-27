// Linux descriptor broker. A route is the pair (service identity, key).
// Only the VFS allocates file descriptions, publishes descriptor numbers,
// or decides whether a right can cross into another process tree.
use super::*;
use crate::routes::*;

pub(super) fn ready(file: Description, watch: bool) -> usize {
    if file.parent == 0 {
        return file.cursor;
    }
    // One-based offset into the service's public status words. A dead
    // owner or an invalid mapping reports POLLHUP | POLLERR.
    abi::observe(file.route.0, file.parent as usize - 1, watch).unwrap_or(0x18)
}

pub(super) fn close((owner, key): (usize, usize)) {
    if owner != 0 {
        abi::post_to(owner, [key, 0, 0, 0])
    }
}

impl Vfs {
    pub(super) fn share_flags(&self, file: usize) {
        let f = self.files[file];
        if f.route.0 != 0 {
            abi::post_to(f.route.0, [f.route.1, 1, f.flags & 0o6000, 0]);
        }
    }

    fn routed_file(&self, owner: usize, key: usize) -> Option<usize> {
        self.files[..=self.max_file]
            .iter()
            .position(|f| f.refs != 0 && f.route == (owner, key))
    }

    pub(super) fn descriptor_service(&mut self, r: &Request) -> Reply {
        let owner = r.token.sender();
        if owner == 0 {
            return Err(EPERM);
        }
        if r.number == 3914 {
            let [key, bits, ..] = r.args;
            if key == 0 {
                self.ipc_touch();
                self.ipc_settle();
                if self.polling() {
                    return Ok(1);
                }
                // The VFS processes one request at a time. A later wait
                // subscribes afresh before its first sample, even if the
                // service has not received this acknowledgement yet.
                abi::unobserve(owner);
                return Ok(0);
            }
            let i = self.routed_file(owner, key).ok_or(EBADF)?;
            if self.files[i].cursor != bits {
                self.files[i].cursor = bits;
                self.ipc_touch();
                self.ipc_settle();
            }
            return Ok(0);
        }
        let [_, key, offset, flags, ready, _] = r.args;
        let peer = r.token.peer().ok_or(EINVAL)?;
        if key == 0 || flags & !0o2004000 != 0 || self.routed_file(owner, key).is_some() {
            return Err(EINVAL);
        }
        let (active, context, _) = abi::binding(peer.group, DESCRIPTORS);
        if active != owner {
            return Err(EPERM);
        }
        let kind = if context == GENERIC {
            ipc::SERVICE
        } else {
            ipc::INET
        };
        let t = self
            .tables
            .iter()
            .position(|x| x.group == peer.group && peer.group != 0)
            .ok_or(EINVAL)?;
        let result = if self.tables[t].dispatcher != 0 {
            Err(EOPNOTSUPP)
        } else {
            self.install_routed(
                (owner, key),
                t,
                ipc::encode(kind, None, None),
                2 | (flags & 0o4000),
                flags & 0o2000000 != 0,
                b"",
            )
        };
        if let Ok(fd) = result {
            let i = self.tables[t].index(fd as usize)?;
            self.files[i].cursor = ready;
            self.files[i].parent = offset as i64;
        } else {
            close((owner, key));
        }
        if !peer.reply(result.unwrap_or_else(|e| e) as usize) {
            if let Ok(n) = result {
                let _ = self.close(t, n as usize);
            }
            return Err(EINVAL);
        }
        Ok(0)
    }

    pub(super) fn descriptor_route(&mut self, t: usize, r: &Request) -> Option<Message> {
        let n = r.number;
        if n == 3900 {
            let (ep, context, ready) = abi::binding(r.group, DESCRIPTORS);
            if ep == 0 || context == GENERIC {
                return Some(r.token.reply_and_receive((-38isize) as usize, &[]));
            }
            if !ready {
                return Some(r.token.reply_and_receive(0, &[]));
            }
            return Some(r.token.forward_with(TO_PROVIDER));
        }
        // On fork or exec the child can trap before the publication
        // notice is processed. A miss carries its selector bit, whereas
        // an explicit next() must never invoke the same handler twice.
        if r.handoff == 0
            && r.payload & (1 << DESCRIPTORS) != 0
            && self.socket_index(t, r.args[0], ipc::SERVICE).is_some()
        {
            let file = self.tables[t].index(r.args[0]).ok()?;
            return Some(r.token.forward_value(TO_PROVIDER, self.files[file].route.1));
        }
        let create = n == 198 && matches!(r.args[0], 2 | 10);
        if create
            || ((n == 200 || INPUT.contains(&n) || OUTPUT.contains(&n) || CONTROL.contains(&n))
                && self.socket_index(t, r.args[0], ipc::INET).is_some())
        {
            // Scoped creation is selected by the installed domain predicate.
            // Only the default VM-wide binding uses the VFS namespace path.
            if create && abi::binding(r.group, DESCRIPTORS).1 != usize::MAX {
                return Some(r.token.reply_and_receive((-97isize) as usize, &[]));
            }
            if self.tables[t].dispatcher != 0 || (create && matches!(r.args[2], 1 | 58)) {
                return Some(r.token.reply_and_receive((-95isize) as usize, &[]));
            }
            let c = self.tables[t].creds;
            let arg = if create {
                self.network(t, r.tid).id() as usize
            } else {
                c.fs.0 as usize | ((c.caps as usize & 1024) << 32)
            };
            let key = if create {
                0
            } else {
                let file = self.tables[t].index(r.args[0]).ok()?;
                self.files[file].route.1
            };
            return Some(r.token.forward_value(TO_PROVIDER | arg, key));
        }
        None
    }
}
