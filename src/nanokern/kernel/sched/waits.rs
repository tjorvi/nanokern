// One selective wait per blocked thread. Notifications are independent of
// the bounded datagram inbox, so an unrelated message cannot steal a wake.
use super::*;
#[path = "../../abi/events.rs"]
pub mod events;
use events::{CHECK, MESSAGE, TIMER};

type Wake = fn(&mut Scheduler, usize, usize, usize);

#[derive(Clone, Copy)]
pub struct Wait {
    mask: usize,
    deadline: usize,
    wake: Wake,
    idle: usize, // What an idle guest waits on while this does (Scheduler.waiting).
}

impl Scheduler {
    // IRQs are masked through registration and the pending-message check.
    pub fn wait_for(&mut self, base: usize, mask: usize, deadline: usize, wake: Wake) {
        let p = unsafe { &mut *process(base) };
        assert!(p.wait.is_none());
        let ready = mask & (if p.check { CHECK } else { 0 } | if p.inbox_len != 0 { MESSAGE } else { 0 });
        if ready != 0 {
            return wake(self, base, ready & ready.wrapping_neg(), deadline);
        }
        let idle = self.idle_reason(base, mask);
        if idle < accounts::IDLE_NOTHING { self.waiting[idle] += 1; }
        p.wait = Some(Wait { mask, deadline, wake, idle });
        // Publish the owner and call together, so readers can reject a
        // recycled page without racing separate reads of the two fields.
        unsafe { write_volatile(&raw mut (*saved(base)).wait_status, (p.id << 32) | (p.call as u32 as usize)); }
        if mask & TIMER == 0 { return }
        self.sleeping.insert_before(base, |other| {
            unsafe { (*process(other)).wait.unwrap().deadline > deadline }
        });
        // A new earliest wait makes this CPU responsible for the timer.
        // Its old owner may get one early interrupt. Cancellation can only
        // move a deadline later, so it never needs a remote rearm.
        if self.sleeping.head == base {
            self.timer_cpu = if self.capacity.admitted() { smp::cpu_id() }
                else { gic::send_resched(1); 0 };
        }
    }

    pub fn cancel_wait(&mut self, base: usize) {
        let p = unsafe { &mut *process(base) };
        let Some(wait) = p.wait.take() else { return };
        unsafe { write_volatile(&raw mut (*saved(base)).wait_status, 0); }
        if wait.idle < accounts::IDLE_NOTHING { self.waiting[wait.idle] -= 1; }
        if wait.mask & TIMER != 0 {
            assert!(self.sleeping.remove(base));
        }
    }

    pub fn notify(&mut self, base: usize, event: usize) {
        let Some(wait) = (unsafe { (*process(base)).wait }) else { return };
        if wait.mask & event == 0 { return }
        self.cancel_wait(base);
        (wait.wake)(self, base, event, wait.deadline);
    }

    pub fn expire_timers(&mut self) {
        let _in = accounts::enter(accounts::IN_TIMERS);
        let time = now();
        frames::expire(time);
        while !self.sleeping.is_empty() {
            let deadline = unsafe { (*process(self.sleeping.head)).wait.unwrap().deadline };
            if deadline > time { break }
            self.notify(self.sleeping.head, TIMER);
        }
    }

    fn next_period(&self) -> usize {
        let ticks = ready::slice();
        let load = 1 + self.ready / self.capacity.width;
        (frequency() * limits::native::ROUND_MS / (1000 * load))
            .clamp(frequency() * limits::native::MIN_US / 1_000_000, ticks)
    }

    // Program once at the boundary to user code or WFI. No periodic tick
    // on an idle CPU. Keep servicing a pending host poll until drained.
    pub fn program_timer(&self, handoff: Option<usize>) {
        let cpu = smp::this_cpu();
        let mut first = handoff.unwrap_or(usize::MAX).min(frames::deadline().unwrap_or(usize::MAX));
        if !self.sleeping.is_empty() && self.timer_cpu == smp::cpu_id() {
            first = first.min(unsafe { (*process(self.sleeping.head)).wait.unwrap().deadline });
        }
        let at = if cpu.current != 0 && !self.idle() {
            if cpu.period == 0 { cpu.period = self.next_period(); }
            first.min(cpu.charged + cpu.period)
        } else {
            cpu.period = 0;
            if self.host_pending && smp::cpu_id() == 0 {
                first.min(now() + ready::slice())
            } else {
                first
            }
        };
        cpu.arm((at != usize::MAX).then_some(at));
    }
}
