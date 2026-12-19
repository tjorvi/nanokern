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

impl Wait {
    pub fn mask(&self) -> usize { self.mask }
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
        unsafe { write_volatile(&raw mut p.wait_status, (p.id << 32) | (p.call as u32 as usize)); }
        if mask & TIMER == 0 { return }
        let mut link = &mut self.sleeping;
        unsafe {
            while *link != 0 && (*process(*link)).wait.unwrap().deadline <= deadline {
                link = &mut (*process(*link)).next;
            }
        }
        p.next = *link;
        *link = base;
        if self.sleeping == base {
            // Never postpone the current scheduling quantum for a later wait.
            let armed: usize;
            unsafe { asm!("mrs {}, cntv_cval_el0", out(reg) armed, options(nostack)); }
            if deadline < armed { arm_timer(deadline); }
        }
    }

    pub fn cancel_wait(&mut self, base: usize) {
        let p = unsafe { &mut *process(base) };
        let Some(wait) = p.wait.take() else { return };
        unsafe { write_volatile(&raw mut p.wait_status, 0); }
        if wait.idle < accounts::IDLE_NOTHING { self.waiting[wait.idle] -= 1; }
        if wait.mask & TIMER != 0 {
            let mut link = &mut self.sleeping;
            while *link != base {
                link = unsafe { &mut (*process(*link)).next };
            }
            *link = p.next;
        }
    }

    pub fn notify(&mut self, base: usize, event: usize) {
        let Some(wait) = (unsafe { (*process(base)).wait }) else { return };
        if wait.mask & event == 0 { return }
        self.cancel_wait(base);
        (wait.wake)(self, base, event, wait.deadline);
    }

    pub fn expire_timers(&mut self) {
        let _in = accounts::enter(accounts::IN_SCHED);
        let time = now();
        let quantum = time + self.remaining();
        while self.sleeping != 0 {
            let deadline = unsafe { (*process(self.sleeping)).wait.unwrap().deadline };
            if deadline > time { return arm_timer(quantum.min(deadline)) }
            self.notify(self.sleeping, TIMER);
        }
        arm_timer(quantum);
    }
}
