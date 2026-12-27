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
    pub sequence: Word,
}
const _: () = assert!(size_of::<Shared>() <= END - BRIDGE);
use crate::limits::{native::ENDPOINTS as FIRST_INSTANCE, net::BRIDGES};
const STRIDE: usize = END - BRIDGE;
const WINDOWS: usize = (BRIDGE - BRIDGES) / STRIDE;
const _: () =
    assert!(WINDOWS >= crate::limits::processes::PROCESSES && WINDOWS < u16::MAX as usize);
fn region(index: usize) -> &'static Shared {
    assert!(index < WINDOWS);
    unsafe { &*((BRIDGES + index * STRIDE) as *const Shared) }
}
pub(super) fn shared() -> &'static Shared {
    unsafe { &*(BRIDGE as *const Shared) }
}
pub(super) fn index(rx: Option<usize>, tx: Option<usize>) -> usize {
    tx.unwrap() * SOCKETS + rx.unwrap()
}
fn instance(group: usize, slot: usize) -> Option<usize> {
    let (ep, _, ready) = abi::binding(group, slot);
    if !ready {
        return None;
    }
    ep.checked_sub(FIRST_INSTANCE).filter(|&i| i < WINDOWS)
}
fn meta(i: usize) -> &'static Meta {
    &region(i / SOCKETS).sockets[i % SOCKETS]
}
pub(super) fn same_worker(group: usize, slot: usize, i: usize, key: usize) -> bool {
    instance(group, slot) == Some(i / SOCKETS) && meta(i).key.load(Acquire) == key
}
pub(super) fn close(i: usize, key: usize) {
    abi::post_to(FIRST_INSTANCE + i / SOCKETS, [key, 0, 0, 0])
}
pub(super) fn ready(i: usize) -> usize {
    region(i / SOCKETS).watch.store(1, SeqCst);
    meta(i).ready.load(SeqCst)
}
pub(super) fn ack(endpoint: usize) {
    region(endpoint - FIRST_INSTANCE).pulse.store(0, Release)
}
impl Vfs {
    pub(super) fn share_flags(&self, file: usize) {
        if self.files[file].backend == Backend::Ipc {
            if let (ipc::INET, rx, tx) = ipc::decode(self.files[file].ino) {
                let i = index(rx, tx);
                meta(i).flags.store(self.files[file].flags, Release);
            }
        }
    }
    pub(super) fn network_route(&mut self, t: usize, r: &Request) -> Option<Message> {
        let n = r.number;
        if n == 3900 {
            let (ep, _, ready) = abi::binding(r.group, INTERNET);
            if ep == 0 {
                return Some(r.token.reply_and_receive((-38isize) as usize, &[]));
            }
            if !ready {
                return Some(r.token.reply_and_receive(0, &[]));
            }
            let s = region(ep - FIRST_INSTANCE);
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
            let Some(index) = instance(r.group, INTERNET) else {
                return Some(r.token.reply_and_receive(EBADF as usize, &[]));
            };
            let i = index * SOCKETS + key % SOCKETS;
            if key == 0 || meta(i).key.load(Acquire) != key {
                return Some(r.token.reply_and_receive(EBADF as usize, &[]));
            }
            if self.tables[t].dispatcher != 0 {
                close(i, key);
                return Some(r.token.reply_and_receive((-95isize) as usize, &[]));
            }
            let how = match n {
                198 => r.args[1],
                242 => r.args[3],
                _ => 0,
            };
            let fd = self.install_routed(
                (INTERNET, key),
                t,
                ipc::encode(ipc::INET, Some(i % SOCKETS), Some(index)),
                2 | (how & 0o4000),
                how & 0o2000000 != 0,
                b"",
            );
            if let Ok(number) = fd {
                self.share_flags(self.tables[t].index(number as usize).unwrap());
            } else {
                close(i, key)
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
            // Scoped creation is selected by the installed domain predicate.
            // Only the default VM-wide binding uses the VFS namespace path.
            if create && abi::binding(r.group, INTERNET).1 != usize::MAX {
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
            return Some(r.token.forward_value(TO_NET | arg, key));
        }
        None
    }
}
