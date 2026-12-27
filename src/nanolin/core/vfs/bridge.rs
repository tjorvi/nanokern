use super::*;
use crate::limits::net::{BRIDGE, END, SOCKETS};
use crate::routes::*;
use core::sync::atomic::{AtomicUsize as Word, Ordering::*};

pub(super) struct Meta {
    pub key: Word,
    pub flags: Word,
    pub ready: Word,
}
pub(super) struct Shared {
    pub sockets: [Meta; SOCKETS],
    pub watch: Word,
    pub pulse: Word,
    pub direct: Word,
    pub slow: Word,
    pub open: Word,
}
const _: () = assert!(size_of::<Shared>() <= END - BRIDGE);
pub(super) fn shared() -> &'static Shared {
    unsafe { &*(BRIDGE as *const Shared) }
}
pub(super) fn close(i: usize) {
    abi::post_to(2, [shared().sockets[i].key.load(Acquire), 0, 0, 0])
}
pub(super) fn ready(i: usize) -> usize {
    shared().watch.store(1, SeqCst);
    shared().sockets[i].ready.load(SeqCst)
}
pub(super) fn ack() {
    shared().pulse.store(0, Release)
}
impl Vfs {
    pub(super) fn may_receive(&self, t: usize, file: usize) -> bool {
        let f = &self.files[file];
        self.tables[t].internet.is_some()
            || f.backend != Backend::Ipc
            || ipc::decode(f.ino).0 != ipc::INET
    }

    pub(super) fn share_flags(&self, file: usize) {
        if self.files[file].backend == Backend::Ipc {
            if let (ipc::INET, Some(i), _) = ipc::decode(self.files[file].ino) {
                shared().sockets[i]
                    .flags
                    .store(self.files[file].flags, Release);
            }
        }
    }
    pub(super) fn publish_route(&self, t: usize, fd: usize, present: bool) {
        let group = self.tables[t].group;
        let i = self.socket_index(t, fd, ipc::INET).unwrap();
        let value = if present {
            self.share_flags(self.tables[t].index(fd).unwrap());
            shared().sockets[i].key.load(Acquire)
        } else {
            0
        };
        // Allocation failure leaves the key absent. The VFS handles misses.
        abi::set_member(group, INTERNET, fd, value);
    }
    pub(super) fn network_route(&mut self, t: usize, r: &Request) -> Option<Message> {
        let n = r.number;
        if n == WITH_NETWORK {
            let result = if !self.internet_available {
                -97
            } else if self.tables[t].dispatcher != 0 {
                -95
            } else if self.tables[t].internet.is_some() {
                0
            } else if let Some(context) = NetworkContext::subtree(r.group)
                && abi::bind_set(r.group, INTERNET)
            {
                self.tables[t].internet = Some(context);
                0
            } else {
                EAGAIN
            };
            return Some(r.token.reply_and_receive(result as usize, &[]));
        }
        if n == 3900 {
            if self.tables[t].internet.is_none() {
                return Some(r.token.reply_and_receive((-38isize) as usize, &[]));
            }
            let s = shared();
            let value = match r.args[0] {
                0 => &s.direct,
                1 => &s.slow,
                _ => &s.open,
            }
            .load(Relaxed);
            return Some(r.token.reply_and_receive(value, &[]));
        }
        if r.handoff & TAG_MASK == INSTALL {
            let key = r.payload;
            let i = key % SOCKETS;
            if key == 0 || shared().sockets[i].key.load(Acquire) != key {
                return Some(r.token.reply_and_receive(EBADF as usize, &[]));
            }
            let how = match n {
                198 => r.args[1],
                242 => r.args[3],
                _ => 0,
            };
            let fd = self.install(
                t,
                ipc::encode(ipc::INET, Some(i), None),
                2 | (how & 0o4000),
                how & 0o2000000 != 0,
                b"",
            );
            if fd.is_err() {
                close(i)
            }
            return Some(
                r.token
                    .reply_and_receive(fd.unwrap_or_else(|e| e) as usize, &[]),
            );
        }
        let create = n == 198 && matches!(r.args[0], 2 | 10);
        if create
            || ((n == 200 || INPUT.contains(&n) || OUTPUT.contains(&n) || CONTROL.contains(&n))
                && self.socket_index(t, r.args[0], ipc::INET).is_some())
        {
            let Some(context) = self.tables[t].internet else {
                return Some(r.token.reply_and_receive((-97isize) as usize, &[]));
            };
            if self.tables[t].dispatcher != 0 || (create && matches!(r.args[2], 1 | 58)) {
                return Some(r.token.reply_and_receive((-95isize) as usize, &[]));
            }
            let c = self.tables[t].creds;
            let arg = if create {
                if context == NetworkContext::INITIAL {
                    self.network(t, r.tid).id() as usize
                } else {
                    context.id() as usize
                }
            } else {
                c.fs.0 as usize | ((c.caps as usize & 1024) << 32)
            };
            let key = if create {
                0
            } else {
                let i = self.socket_index(t, r.args[0], ipc::INET)?;
                shared().sockets[i].key.load(Acquire)
            };
            return Some(r.token.forward_value(TO_NET | arg, key));
        }
        None
    }
}
