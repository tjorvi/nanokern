// Which ready thread runs next. Threads that start or wake go in the first
// queue, and run before those in the second: the busy ones, which used up a
// slice of CPU time. Time adds up over waits, so a thread that keeps waking
// also moves to the second queue once it has had its slice, and the two
// kinds share the CPU. A wait earns back what busy threads ran meanwhile, so
// one that uses less than they do stays in the first. Private servers work for others, so their time is
// charged to the thread that ran before them, and they never go second.
use super::*;

#[derive(Clone, Copy)]
pub struct Queue { head: usize, tail: usize }

impl Queue {
    pub const EMPTY: Queue = Queue { head: 0, tail: 0 };

    pub fn is_empty(&self) -> bool { self.head == 0 }

    fn push(&mut self, base: usize) {
        unsafe {
            (*process(base)).next = 0;
            if self.tail == 0 { self.head = base; } else { (*process(self.tail)).next = base; }
        }
        self.tail = base;
    }

    fn push_first(&mut self, base: usize) {
        unsafe { (*process(base)).next = self.head; }
        self.head = base;
        if self.tail == 0 { self.tail = base; }
    }

    fn pop(&mut self) -> Option<usize> {
        let base = self.head;
        if base == 0 { return None }
        self.head = unsafe { (*process(base)).next };
        if self.head == 0 { self.tail = 0; }
        Some(base)
    }

    fn remove(&mut self, base: usize) -> bool {
        let mut previous = 0;
        let mut cursor = self.head;
        while cursor != 0 && cursor != base {
            previous = cursor;
            cursor = unsafe { (*process(cursor)).next };
        }
        if cursor == 0 { return false }
        let next = unsafe { (*process(base)).next };
        if previous == 0 { self.head = next } else { unsafe { (*process(previous)).next = next } }
        if self.tail == base { self.tail = previous; }
        true
    }
}

// 10 ms, in counter ticks.
pub fn slice() -> usize { (frequency() / 100).max(1) }

impl Scheduler {
    // A thread that starts or wakes.
    pub fn enqueue(&mut self, base: usize) {
        let p = unsafe { &mut *process(base) };
        p.busy = false;
        p.slice = slice().min(p.slice + (self.given - p.given));
        p.given = self.given;
        self.woken.push(base);
    }

    // A thread that lets every ready one go first.
    pub fn enqueue_last(&mut self, base: usize) {
        self.busy.push(base);
    }

    // Other vCPUs sitting idle and not yet woken, as a mask, and how many
    // were woken for ready work but have not taken the lock yet. Kept in the
    // scheduler rather than read from each vCPU's state, whose cache lines
    // the other vCPUs keep writing: checking them at the end of every trap
    // took a quarter of the time the kernel lock was held with 8 vCPUs.
    #[inline(always)]
    fn idle_others(&self) -> (u16, usize) {
        let others = !(1u16 << smp::cpu_id());
        (self.idle_cpus & others, (self.waking_cpus & others).count_ones() as usize)
    }

    // This vCPU waits for an interrupt with nothing to run.
    pub fn going_idle(&mut self) { self.idle_cpus |= 1 << smp::cpu_id(); }

    // This vCPU has the lock again after waiting.
    pub fn back_from_idle(&mut self) {
        let me = !(1u16 << smp::cpu_id());
        self.idle_cpus &= me;
        self.waking_cpus &= me;
    }

    // Ready threads, counted along both queues, but no further than `limit`.
    fn ready_up_to(&self, limit: usize) -> usize {
        let (mut count, mut cursor) = (0, self.woken.head);
        let mut second = false;
        while count < limit {
            if cursor == 0 {
                if second { break }
                (second, cursor) = (true, self.busy.head);
                continue;
            }
            count += 1;
            cursor = unsafe { (*process(cursor)).next };
        }
        count
    }

    // Whether an idle vCPU would be left over for a thread enqueued now, so it
    // starts at once without this one switching to it.
    pub fn idle_cpu_available(&self) -> bool {
        let _in = accounts::enter(accounts::IN_WAKE);
        let (idle, waking) = self.idle_others();
        let spare = idle.count_ones() as usize + waking;
        spare > self.ready_up_to(spare)
    }

    // Wakes one idle vCPU for each thread still waiting in the ready queues
    // that no vCPU already on its way will take. Run as a trap gives the lock
    // up, when this vCPU has already taken what it will run: waking at each
    // enqueue instead mostly woke vCPUs for the thread this one was about to
    // switch to, an SGI, a VM exit and a lock acquisition each time for
    // nothing. Counting the vCPUs on their way keeps every trap that ends
    // meanwhile from waking another one for the same thread.
    pub fn wake_for_ready(&mut self) {
        let _in = accounts::enter(accounts::IN_WAKE);
        let (mut idle, waking) = self.idle_others();
        if idle == 0 { return }
        let mut wanted = self.ready_up_to(idle.count_ones() as usize + waking).saturating_sub(waking);
        let mut mask = 0u16;
        while wanted > 0 {
            mask |= idle & idle.wrapping_neg();
            idle &= idle - 1;
            wanted -= 1;
        }
        self.idle_cpus &= !mask;
        self.waking_cpus |= mask;
        gic::send_resched(mask);
    }

    pub fn dequeue(&mut self, base: usize) {
        if !self.woken.remove(base) { self.busy.remove(base); }
    }

    pub fn idle(&self) -> bool { self.woken.is_empty() && self.busy.is_empty() }

    pub fn next_ready(&mut self) -> Option<usize> { self.woken.pop().or_else(|| self.busy.pop()) }

    fn serves(&self, base: usize) -> bool { base != 0 && self.servers.iter().any(|s| s.base == base) }

    // Takes the time since the last charge off the paying thread's slice.
    pub fn charge(&mut self) {
        let time = now();
        let cpu = smp::this_cpu();
        let spent = time.saturating_sub(core::mem::replace(&mut cpu.charged, time));
        if cpu.payer == 0 {
            self.given += spent;
            return
        }
        let p = unsafe { &mut *process(cpu.payer) };
        p.cpu_ticks = p.cpu_ticks.saturating_add(spent as u64);
        p.slice = p.slice.saturating_sub(spent);
        if p.busy { self.given += spent; }
        p.given = self.given;
    }

    // `next` is about to run.
    pub fn pay(&mut self, next: usize) {
        if next == smp::this_cpu().payer { return }
        if self.serves(next) { return }
        self.charge();
        smp::this_cpu().payer = next;
    }

    // A thread about to be copied splits what it has left with its child, so
    // that starting threads makes no time.
    pub fn share_slice(&mut self, parent: usize) {
        let p = unsafe { &mut *process(parent) };
        p.slice /= 2;
    }

    // What the paying thread has left, for the timer.
    pub fn remaining(&self) -> usize {
        match smp::this_cpu().payer {
            0 => slice(),
            base => match unsafe { (*process(base)).slice } { 0 => slice(), left => left },
        }
    }

    // Before the current thread returns to EL0: whether another goes first.
    pub fn reschedule(&mut self, frame: &mut Frame) {
        let _in = accounts::enter(accounts::IN_PICK);
        let base = self.current();
        if base == 0 { return }
        let p = unsafe { &mut *process(base) };
        if self.serves(base) { return }
        if p.slice == 0 {
            p.slice = slice();
            p.busy = true;
            if self.idle() { return }
            self.busy.push(base);
        } else if p.busy && !self.woken.is_empty() {
            // It goes on with its slice afterwards.
            self.busy.push_first(base);
        } else {
            return
        }
        p.frame = *frame;
        self.resume_next(frame);
    }
}
