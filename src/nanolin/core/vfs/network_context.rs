// The selected network is a thread binding. A socket captures it once, so
// later setns, descriptor transfers and the creator's exit cannot change it.
use super::*;
use crate::limits::processes::THREADS;

// The dispatcher uses the same numbering for CLONE_NEWNET.
const NETS_OF: u32 = 0xd000_0000;
// Launcher-provisioned loopback contexts have no mutable routing records.
// 0xd... is for clone, 0xe... for launch, 0xf... for dispatcher IDs.
const PRIVATE: u32 = 0xe000_0000;
const TAG: u32 = 0xf000_0000;

// A manager numbers its own networks. VFS-local objects (abstract Unix
// names, netlink ports and namespace handles) also need the manager's
// identity, since two independent workers both have a network zero.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct NetworkContext { scope: u32, id: u32 }

impl NetworkContext {
    pub const INITIAL: Self = Self { scope: 0, id: 0 };

    pub fn managed(scope:u32) -> Self { Self { scope, id: 0 } }
    pub fn scope(self) -> u32 { self.scope }
    pub fn with_id(self, id:u32) -> Self { Self { id, ..self } }
    pub fn handle(self) -> u64 { (self.scope as u64) << 32 | self.id as u64 }

    pub fn id(self) -> u32 { self.id }

    pub fn is_private(id: u32) -> bool { id & TAG == PRIVATE }
}

#[derive(Clone, Copy)]
struct Binding {
    tid: u32,
    group: u32,
    network: NetworkContext,
}

pub(super) struct Networks {
    pub(super) managers: [usize; GROUPS], // endpoint owned by a dispatcher, never inherited
    // Only threads that moved away from the group default need a record.
    threads: [Binding; THREADS],
    n: usize,
}

impl Vfs {
    // Called by the bound launcher before releasing its child. Use the
    // canonical group, never a guest-supplied namespace number.
    pub(super) fn private_network(&mut self, t: usize) -> Reply {
        let group = self.tables[t].group;
        if group > (!TAG) as usize { return Err(EAGAIN) }
        let id = PRIVATE | group as u32;
        self.forget_nets(group, None);
        self.tables[t].net = NetworkContext::INITIAL.with_id(id);
        Ok(id as i64)
    }

    pub(super) fn network(&self, t: usize, tid: usize) -> NetworkContext {
        let table = &self.tables[t];
        self.nets.threads[..self.nets.n].iter()
            .find(|b| b.tid == tid as u32 && b.group == table.group as u32)
            .map_or(table.net, |b| b.network)
    }

    pub(super) fn inherit_network(&mut self, parent: usize, tid: usize, child: usize) {
        self.tables[child].net = self.network(parent, tid);
    }

    // Sent after the descriptor table copy, before the new process runs.
    pub(super) fn new_network(&mut self, child: usize, group: usize) {
        self.tables[child].net = self.tables[child].net.with_id(NETS_OF + group as u32);
    }

    pub(super) fn forget_nets(&mut self, group: usize, tid: Option<usize>) {
        let mut k = 0;
        while k < self.nets.n {
            let b = self.nets.threads[k];
            if b.group == group as u32 && tid.is_none_or(|tid| b.tid == tid as u32) {
                self.nets.n -= 1;
                self.nets.threads[k] = self.nets.threads[self.nets.n];
            } else {
                k += 1;
            }
        }
    }

    pub(super) fn set_net(&mut self, t: usize, tid: usize, id: u32, alone: bool) -> Reply {
        if NetworkContext::is_private(id) || NetworkContext::is_private(self.tables[t].net.id()) {
            return Err(EPERM)
        }
        let group = self.tables[t].group;
        let network = self.tables[t].net.with_id(id);
        self.forget_nets(group, Some(tid));
        if alone {
            self.tables[t].net = network;
        } else {
            if self.nets.n == THREADS { return Err(EAGAIN) }
            self.nets.threads[self.nets.n] = Binding { tid: tid as u32, group: group as u32, network };
            self.nets.n += 1;
        }
        Ok(0)
    }

    pub(super) fn network_bound(&self, net: NetworkContext) -> bool {
        self.tables.iter().any(|t| t.group != 0 && t.net == net)
            || self.nets.threads[..self.nets.n].iter().any(|b| b.network == net)
    }
}
