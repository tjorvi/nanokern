// Cgroup v2 enforcement in the EL0 supervisor: pids.max, memory.max (with
// OOM kill and memory.oom.group), and cgroup.freeze. The guest Python
// dispatcher owns the cgroupfs tree and syncs changes here via PR_NANO.
use crate::abi::{self, Request};
use crate::limits::processes::{CGROUPS, PROCESSES};
use crate::load::PAGE;
use crate::{signal, standalone};

// Zero-initialized: pids_limit == 0 and mem_limit == 0 mean "max" (unlimited);
// a finite limit L is stored as L + 1 so 0 can still be enforced.
#[derive(Clone, Copy)]
struct Node {
    id: u32,
    parent: u16,
    oom_group: bool,
    frozen: bool,
    pids_limit: u32,
    pids_events: u32,
    mem_limit: u64,
    mem_max_events: u32,
    oom_events: u32,
    oom_kills: u32,
    oom_group_kills: u32,
    cpu_usec: u64,
}

const EMPTY: Node = Node {
    id: 0, parent: 0, oom_group: false, frozen: false,
    pids_limit: 0, pids_events: 0, mem_limit: 0,
    mem_max_events: 0, oom_events: 0, oom_kills: 0, oom_group_kills: 0,
    cpu_usec: 0,
};

#[derive(Clone, Copy)]
struct Member { group: usize, cgroup: u16 }
const NO_MEMBER: Member = Member { group: 0, cgroup: 0 };

struct State {
    nodes: [Node; CGROUPS],
    members: [Member; PROCESSES],
}

static mut STATE: State = State { nodes: [EMPTY; CGROUPS], members: [NO_MEMBER; PROCESSES] };
fn state() -> &'static mut State { unsafe { &mut *(&raw mut STATE) } }

impl State {
    fn ensure_root(&mut self) {
        if self.nodes[0].id == 0 { self.nodes[0].id = 1; }
    }

    fn find(&self, id: u32) -> Option<usize> {
        if id == 1 { return Some(0) }
        self.nodes.iter().position(|n| n.id == id && id != 0)
    }

    fn slot_of(&self, group: usize) -> usize {
        self.members.iter().find(|m| m.group == group && group != 0).map_or(0, |m| m.cgroup as usize)
    }

    fn is_descendant(&self, mut slot: usize, ancestor: usize) -> bool {
        for _ in 0..CGROUPS {
            if slot == ancestor { return true }
            if slot == 0 { return false }
            slot = self.nodes[slot].parent as usize;
        }
        false
    }

    fn effective_frozen(&self, mut slot: usize) -> bool {
        for _ in 0..CGROUPS {
            if self.nodes[slot].frozen { return true }
            if slot == 0 { return false }
            slot = self.nodes[slot].parent as usize;
        }
        false
    }

    fn has_mem_limit(&self, mut slot: usize) -> bool {
        for _ in 0..CGROUPS {
            if self.nodes[slot].mem_limit != 0 { return true }
            if slot == 0 { return false }
            slot = self.nodes[slot].parent as usize;
        }
        false
    }

    fn subtree_resident(&self, ancestor: usize) -> u64 {
        let mut total = 0u64;
        for m in self.members.iter().filter(|m| m.group != 0) {
            if self.is_descendant(m.cgroup as usize, ancestor) {
                total = total.saturating_add(standalone::resident_bytes(m.group) as u64);
            }
        }
        total
    }

    fn refresh_budgets(&self, ancestor: usize) {
        for m in self.members.iter().filter(|m| m.group != 0) {
            if self.is_descendant(m.cgroup as usize, ancestor) {
                let budget = if self.has_mem_limit(m.cgroup as usize) { 0 } else { usize::MAX };
                abi::set_budget(m.group, budget);
            }
        }
    }

    fn apply_freeze(&self, ancestor: usize) {
        for m in self.members.iter().filter(|m| m.group != 0) {
            if self.is_descendant(m.cgroup as usize, ancestor) {
                signal::set_frozen(m.group, self.effective_frozen(m.cgroup as usize));
            }
        }
    }

    // Returns None if within all ancestor memory.max limits, or Some((ancestor, remaining_bytes))
    // where remaining_bytes is the tightest headroom across all constrained ancestors.
    // Returns Err(violated_ancestor) if `extra` bytes would exceed an ancestor's memory.max.
    fn check_memory(&self, group: usize, extra: u64) -> Result<Option<u64>, usize> {
        let mut slot = self.slot_of(group);
        let mut tightest: Option<u64> = None;
        for _ in 0..CGROUPS {
            let raw = self.nodes[slot].mem_limit;
            if raw != 0 {
                let limit = raw - 1;
                let used = self.subtree_resident(slot);
                if used.saturating_add(extra) > limit {
                    return Err(slot)
                }
                let rem = limit - used;
                tightest = Some(tightest.map_or(rem, |t| t.min(rem)));
            }
            if slot == 0 { break }
            slot = self.nodes[slot].parent as usize;
        }
        Ok(tightest)
    }

    fn oom_kill(&mut self, caller: usize, violated: usize) {
        let mut slot = violated;
        for _ in 0..CGROUPS {
            self.nodes[slot].mem_max_events = self.nodes[slot].mem_max_events.saturating_add(1);
            self.nodes[slot].oom_events = self.nodes[slot].oom_events.saturating_add(1);
            if slot == 0 { break }
            slot = self.nodes[slot].parent as usize;
        }
        if self.nodes[violated].oom_group {
            self.nodes[violated].oom_group_kills = self.nodes[violated].oom_group_kills.saturating_add(1);
            for i in 0..PROCESSES {
                let m = self.members[i];
                if m.group != 0 && self.is_descendant(m.cgroup as usize, violated) {
                    self.nodes[violated].oom_kills = self.nodes[violated].oom_kills.saturating_add(1);
                    signal::send(m.group, signal::SIGKILL, signal::Info { code: 0, words: [0; 2] });
                }
            }
        } else {
            self.nodes[violated].oom_kills = self.nodes[violated].oom_kills.saturating_add(1);
            signal::send(caller, signal::SIGKILL, signal::Info { code: 0, words: [0; 2] });
        }
    }
}

pub fn started(group: usize) {
    let s = state();
    s.ensure_root();
    if s.members.iter().any(|m| m.group == group) { return }
    if let Some(m) = s.members.iter_mut().find(|m| m.group == 0) {
        *m = Member { group, cgroup: 0 };
    }
}

pub fn forked(parent: usize, child: usize) {
    let s = state();
    s.ensure_root();
    let slot = s.slot_of(parent) as u16;
    if let Some(m) = s.members.iter_mut().find(|m| m.group == 0) {
        *m = Member { group: child, cgroup: slot };
    }
    if s.has_mem_limit(slot as usize) { abi::set_budget(child, 0); }
    if s.effective_frozen(slot as usize) { signal::set_frozen(child, true); }
}

// The ID of a process's cgroup, or zero once it has exited.
pub fn of(group: usize) -> u32 {
    let s = state();
    s.members.iter().find(|m| m.group == group).map_or(0, |m| s.nodes[m.cgroup as usize].id)
}

pub fn exited(group: usize) {
    let s = state();
    if let Some(m) = s.members.iter_mut().find(|m| m.group == group) { *m = NO_MEMBER; }
}

// Captures a thread group's CPU time into its cgroup hierarchy before exit.
pub fn record_exit_cpu(group: usize) {
    let usec = abi::cpu_time(group);
    if usec == 0 { return }
    let s = state();
    let mut slot = s.slot_of(group);
    for _ in 0..CGROUPS {
        s.nodes[slot].cpu_usec = s.nodes[slot].cpu_usec.saturating_add(usec);
        if slot == 0 { break }
        slot = s.nodes[slot].parent as usize;
    }
}

// Called before clone/fork creates a new task. Returns false (EAGAIN) if any
// ancestor cgroup has reached its pids.max limit.
pub fn check_pids(group: usize) -> bool {
    let s = state();
    s.ensure_root();
    let mut slot = s.slot_of(group);
    for _ in 0..CGROUPS {
        let raw = s.nodes[slot].pids_limit;
        if raw != 0 {
            let limit = (raw - 1) as usize;
            let count = signal::count_threads(|g| s.is_descendant(s.slot_of(g), slot));
            if count >= limit {
                s.nodes[slot].pids_events = s.nodes[slot].pids_events.saturating_add(1);
                return false
            }
        }
        if slot == 0 { break }
        slot = s.nodes[slot].parent as usize;
    }
    true
}

// Called when EL1 deferred a reserved-page first touch because budget == 0.
// Returns true if budget was granted and the fault should retry; false if OOM.
pub fn charge_fault(group: usize) -> bool {
    let s = state();
    s.ensure_root();
    match s.check_memory(group, PAGE as u64) {
        Ok(Some(rem)) => {
            let pages = ((rem as usize) / PAGE).clamp(1, 16);
            abi::set_budget(group, pages);
            true
        }
        Ok(None) => {
            abi::set_budget(group, usize::MAX);
            true
        }
        Err(violated) => {
            s.oom_kill(group, violated);
            false
        }
    }
}

// Called before an eager MAP (brk or small mmap). Returns false if OOM-killed.
pub fn check_map(group: usize, bytes: usize) -> bool {
    if bytes == 0 { return true }
    let s = state();
    s.ensure_root();
    if !s.has_mem_limit(s.slot_of(group)) { return true }
    match s.check_memory(group, bytes as u64) {
        Ok(_) => true,
        Err(violated) => {
            s.oom_kill(group, violated);
            false
        }
    }
}

// PR_NANO op CGROUP (19): x3 = sub-op, x4 = id/group, x5 = value/parent/addr.
pub fn control(req: &Request) -> isize {
    let [_, _, _, sub, a, b] = req.args;
    let s = state();
    s.ensure_root();
    match sub {
        // 1: create(id, parent_id)
        1 => {
            let (id, parent_id) = (a as u32, b as u32);
            if id == 0 { return -22 }
            if s.find(id).is_some() { return 0 }
            let parent = s.find(parent_id).unwrap_or(0) as u16;
            let Some(slot) = s.nodes.iter().position(|n| n.id == 0) else { return 0 };
            s.nodes[slot] = Node { id, parent, ..EMPTY };
            0
        }
        // 2: remove(id)
        2 => {
            if let Some(slot) = s.find(a as u32) && slot != 0 {
                let parent = s.nodes[slot].parent;
                for m in s.members.iter_mut().filter(|m| m.group != 0 && m.cgroup as usize == slot) {
                    m.cgroup = parent;
                }
                s.nodes[slot] = EMPTY;
            }
            0
        }
        // 3: move(group, cgroup_id)
        3 => {
            let group = a;
            let slot = s.find(b as u32).unwrap_or(0) as u16;
            if let Some(m) = s.members.iter_mut().find(|m| m.group == group && group != 0) {
                m.cgroup = slot;
            } else {
                return 0 // It has exited since.
            }
            let budget = if s.has_mem_limit(slot as usize) { 0 } else { usize::MAX };
            abi::set_budget(group, budget);
            signal::set_frozen(group, s.effective_frozen(slot as usize));
            0
        }
        // 4: set pids.max(id, limit; usize::MAX = max)
        4 => {
            let Some(slot) = s.find(a as u32) else { return 0 };
            s.nodes[slot].pids_limit = if b == usize::MAX { 0 } else { (b.min(u32::MAX as usize - 1) as u32) + 1 };
            0
        }
        // 5: set memory.max(id, limit; usize::MAX = max)
        5 => {
            let Some(slot) = s.find(a as u32) else { return 0 };
            s.nodes[slot].mem_limit = if b == usize::MAX { 0 } else { (b as u64).saturating_add(1) };
            s.refresh_budgets(slot);
            0
        }
        // 6: set memory.oom.group(id, 0|1)
        6 => {
            let Some(slot) = s.find(a as u32) else { return 0 };
            s.nodes[slot].oom_group = b != 0;
            0
        }
        // 7: set cgroup.freeze(id, 0|1)
        7 => {
            let Some(slot) = s.find(a as u32) else { return 0 };
            s.nodes[slot].frozen = b != 0;
            s.apply_freeze(slot);
            0
        }
        // 8: read events(id, out_addr) -> 5 u32s
        8 => {
            let n = s.find(a as u32).map_or(EMPTY, |slot| s.nodes[slot]);
            let words = [n.pids_events, n.mem_max_events, n.oom_events, n.oom_kills, n.oom_group_kills];
            let mut raw = [0u8; 20];
            for (i, w) in words.iter().enumerate() { raw[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes()); }
            if req.token.write(b, &raw) { 0 } else { -14 }
        }
        // 9: read cgroup subtree cpu_usec(id)
        9 => {
            let Some(slot) = s.find(a as u32) else { return 0 };
            let mut total = s.nodes[slot].cpu_usec;
            for m in s.members.iter().filter(|m| m.group != 0) {
                if s.is_descendant(m.cgroup as usize, slot) {
                    total = total.saturating_add(abi::cpu_time(m.group));
                }
            }
            total as isize
        }
        // 10: read process group cpu_usec(group)
        10 => abi::cpu_time(a) as isize,
        _ => -22,
    }
}
