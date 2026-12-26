// The selected network is a thread binding. A socket captures it once, so
// later setns, descriptor transfers and the creator's exit cannot change it.
use super::*;
use crate::limits::processes::THREADS;

// The dispatcher uses the same numbering for CLONE_NEWNET.
const NETS_OF: u32 = 0xd000_0000;

#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct NetworkContext(u32);

impl NetworkContext {
    pub const INITIAL: Self = Self(0);

    pub fn id(self) -> u32 { self.0 }
}

#[derive(Clone, Copy)]
struct Binding {
    tid: u32,
    group: u32,
    network: NetworkContext,
}

pub(super) struct Networks {
    // Only threads that moved away from the group default need a record.
    threads: [Binding; THREADS],
    n: usize,
}

impl Vfs {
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
        self.tables[child].net = NetworkContext(NETS_OF + group as u32);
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
        let group = self.tables[t].group;
        let network = NetworkContext(id);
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

    pub(super) fn network_bound(&self, id: u32) -> bool {
        let net = NetworkContext(id);
        self.tables.iter().any(|t| t.group != 0 && t.net == net)
            || self.nets.threads[..self.nets.n].iter().any(|b| b.network == net)
    }
}
