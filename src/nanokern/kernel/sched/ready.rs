// A shared FIFO accepts starts and wakeups. Once admitted, a runnable
// thread stays on its CPU until it blocks, uses a slice or is stolen.
// Only the shared path changes queue membership. A local rotation can
// change the running thread without changing owners or queue lengths.
use super::*;

#[derive(Clone, Copy, PartialEq)]
pub enum Turn { Yield, Expired, Interrupted }

pub fn slice() -> usize { (frequency() * limits::native::MAX_US / 1_000_000).max(1) }

impl Saved {
    fn debit(&mut self, ticks: usize) {
        self.cpu_ticks = self.cpu_ticks.saturating_add(ticks as u64);
        self.slice = self.slice.saturating_sub(ticks);
    }

    fn renew(&mut self) {
        self.slice = slice();
        self.busy = true;
    }
}

impl Queue {
    fn insert(&mut self, base: usize, turn: Turn, admitting: bool) {
        if turn == Turn::Interrupted { return self.push_first(base) }
        if admitting && turn == Turn::Yield && !unsafe { (*saved(base)).busy } {
            let root = unsafe { (*process(base)).root };
            return self.insert_before(base, |other| unsafe { (*process(other)).root == root });
        }
        self.push(base);
    }
}

impl Scheduler {
    // A thread that starts or wakes.
    pub fn enqueue(&mut self, base: usize) {
        if smp::this_cpu().payer == base { self.pay(0); }
        unsafe { (*saved(base)).busy = false; }
        self.woken.push(base);
        self.ready += 1;
    }

    // On expiry, try the next CPU unless its queue is already longer.
    // A single CPU-bound worker should not monopolize one set of peers.
    // A wake interrupting a turn puts that turn back at the front.
    fn put(&mut self, base: usize, turn: Turn) {
        let mut id = smp::cpu_id();
        if turn == Turn::Expired {
            let peer = (id + 1) % self.capacity.width;
            if self.depth[peer] <= self.depth[id] + 1 { id = peer; }
        } else if turn == Turn::Yield && self.depth[id] != 0 {
            for i in 0..self.capacity.width {
                if self.depth[i] < self.depth[id] { id = i; }
            }
        }
        let admitting = !self.woken.is_empty();
        if !smp::try_visit(id, |c| {
            c.busy.insert(base, turn, admitting);
            // A previously unopposed CPU may have no preemption timer.
            if id != smp::cpu_id() && c.current != 0 && c.period == 0 {
                gic::send_resched(1 << id);
                c.check = true;
            }
        }) {
            id = smp::cpu_id();
            smp::this_cpu().busy.insert(base, turn, admitting);
        }
        self.depth[id] += 1;
        self.ready += 1;
        unsafe { (*process(base)).lane = (id + 1) as u8; }
    }

    // This vCPU waits for an interrupt with nothing to run.
    pub fn going_idle(&mut self) {
        self.handoff = false;
        self.idle_cpus |= 1 << smp::cpu_id();
        self.publish_capacity();
    }

    // This vCPU has the lock again after waiting.
    pub fn back_from_idle(&mut self) {
        let me = !(1u16 << smp::cpu_id());
        self.idle_cpus &= me;
        self.waking_cpus &= me;
    }

    // Publish once on the way out. One CPU already on its way for a task
    // saves an interrupt, a VM exit and an unnecessary wake of another CPU.
    // Only the CPU seeing pending wakeups must check back on its next yield.
    pub fn wake_for_ready(&mut self) -> Option<usize> {
        let _in = accounts::enter(accounts::IN_WAKE);
        smp::this_cpu().check = !self.woken.is_empty();
        let handoff = core::mem::take(&mut self.handoff);
        self.publish_capacity();
        let mut idle = self.idle_cpus & self.capacity.allowed;
        if idle == 0 { return None }
        let waking = (self.waking_cpus & self.capacity.allowed).count_ones() as usize;
        // A client often blocks again straight away. If only its server
        // would run, give it one trap or a short timer, whichever comes first.
        if handoff && self.ready == 1 && waking == 0 && self.serves(self.woken.head) {
            return Some(now() + frequency() * limits::native::HANDOFF_US / 1_000_000)
        }
        let mut wanted = self.ready.saturating_sub(waking).min(idle.count_ones() as usize);
        let mut mask = 0u16;
        while wanted > 0 {
            mask |= idle & idle.wrapping_neg();
            idle &= idle - 1;
            wanted -= 1;
        }
        self.idle_cpus &= !mask;
        self.waking_cpus |= mask;
        if mask != 0 { gic::send_resched(mask); }
        None
    }

    pub fn dequeue(&mut self, base: usize) {
        let lane = unsafe { (*process(base)).lane };
        if lane == 0 {
            if self.woken.remove(base) { self.ready -= 1; }
        } else {
            let id = lane as usize - 1;
            if smp::visit(id, |c| c.busy.remove(base)) {
                self.depth[id] -= 1;
                self.ready -= 1;
                unsafe { (*process(base)).lane = 0; }
            }
        }
    }

    pub fn idle(&self) -> bool { self.ready == 0 }

    // Prefer a wake, otherwise run locally. Only an empty CPU steals.
    pub fn next_ready(&mut self) -> Option<usize> {
        if self.idle() { return None }
        self.ready -= 1;
        if let Some(base) = self.woken.pop() { return Some(base) }
        let mut id = smp::cpu_id();
        if self.depth[id] == 0 {
            for i in 0..self.capacity.width {
                if self.depth[i] > self.depth[id] { id = i; }
            }
        }
        self.depth[id] -= 1;
        smp::visit(id, |c| c.busy.pop())
    }

    fn serves(&self, base: usize) -> bool { base != 0 && (self.servers.iter().any(|s| s.base == base) || unsafe{(*process(base)).personality==limits::native::INSTANCE_PERSONALITY}) }

    // A synchronous server normally borrows the caller's remaining slice.
    // Receiving work after a requeue opts into ordinary preemption.
    pub(super) fn borrows_turn(&self, base: usize) -> bool {
        self.serves(base) && !self.servers[unsafe{(*process(base)).mailbox}].own_turn
    }

    // Takes the time since the last charge off the paying thread's slice.
    pub fn charge(&mut self) {
        let time = now();
        let cpu = smp::this_cpu();
        let spent = time.saturating_sub(core::mem::replace(&mut cpu.charged, time));
        let period = core::mem::take(&mut cpu.period);
        if cpu.payer == 0 { return }
        let p = unsafe { &mut *saved(cpu.payer) };
        if period != 0 && spent >= period { p.slice = 0; }
        p.debit(spent);
    }

    // `next` is about to run.
    pub fn pay(&mut self, next: usize) {
        if next == smp::this_cpu().payer { return }
        if self.borrows_turn(next) { return }
        self.charge();
        smp::this_cpu().payer = next;
    }

    // A thread about to be copied splits what it has left with its child, so
    // that starting threads makes no time.
    pub fn share_slice(&mut self, parent: usize) {
        let p = unsafe { &mut *saved(parent) };
        p.slice /= 2;
    }

    // Detach the old thread before publishing it to another CPU. Take the
    // replacement first so a voluntary yield cannot select itself.
    pub fn rotate(&mut self, frame: &mut Frame, turn: Turn) {
        // A yield can race a reduction. Dispatch will save and withdraw
        // this thread, so leave the replacement for an eligible CPU.
        if !self.capacity.admitted() { return }
        let base = self.current();
        self.pay(0);
        unsafe { (*saved(base)).frame = *frame; }
        smp::this_cpu().save_leaving(base);
        self.set_current(0);
        let next = self.next_ready().unwrap();
        self.put(base, turn);
        self.switch_to(next, frame);
    }

    pub fn reschedule(&mut self, frame: &mut Frame) {
        let _in = accounts::enter(accounts::IN_PICK);
        let base = self.current();
        if base == 0 || self.borrows_turn(base) { return }
        let p = unsafe { &mut *saved(base) };
        if p.slice == 0 {
            p.renew();
            if !self.idle() { self.rotate(frame, Turn::Expired); }
        } else if p.busy && !self.woken.is_empty() {
            self.rotate(frame, Turn::Interrupted);
        }
    }
}

// A local yield can neither change ownership nor defer a wake or a
// supervisor check. There is no access to Scheduler or Process here.
#[inline]
pub fn local_yield(frame: &mut Frame, start: usize) -> bool {
    smp::local(|cpu| {
        let base = cpu.current;
        if cpu.check || base == 0 || cpu.payer != base || cpu.armed.is_some_and(|at| start >= at) { return false }
        let old = unsafe { (*saved(base)).local_root };
        if old == 0 { return false }
        let next = cpu.busy.head;
        let root = if next == 0 { 0 } else { unsafe { (*saved(next)).local_root } };
        if next != 0 && root == 0 { return false }
        frame.regs[0] = 0;
        if next == 0 { return true }
        let spent = start.saturating_sub(cpu.charged);
        cpu.charged = start;
        let p = unsafe { &mut *saved(base) };
        p.debit(spent);
        if p.slice == 0 { p.renew(); }
        p.frame = *frame;
        cpu.save_leaving(base);
        cpu.busy.pop();
        cpu.busy.push(base);
        cpu.payer = next;
        let s = unsafe { &mut *saved(next) };
        if s.slice == 0 { s.renew(); }
        accounts::change(cpu, s.account);
        cpu.restore(next, frame);
        if root != old { memory::install(root); }
        // Keep the existing CPU deadline across voluntary switches.
        // The next shared visit checks all wakes and thread budgets.
        true
    })
}
