//! The HTTP service as this process sees it: exchanges that block their
//! thread, over the window the runner granted. The provider's side of the
//! same is http/lib.rs.
use crate::limits::http::{HEAD_BYTES, SLOTS};
use crate::window::{Error, Half, Read, Side, Window};
use core::arch::asm;
use std::io;
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::Duration;

const BELL: usize = 0x6000_0000;
const ACKNOWLEDGE: usize = BELL + 4;
const MEMORY: usize = BELL + 0x4000;

struct Slot { half: Mutex<Half>, changed: Condvar }

pub struct Service {
    window: Window,
    slots: [Slot; SLOTS],
    // Slots nobody here uses. The provider may not be done with one yet.
    spare: Mutex<Vec<usize>>,
    freed: Condvar,
    tls_freed: Condvar,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> { mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) }

fn failure(error: Error) -> io::Error {
    match error {
        Error::Reset => io::Error::new(io::ErrorKind::ConnectionReset, "the provider gave up"),
        Error::Broken => io::Error::new(io::ErrorKind::InvalidData, "the provider broke the protocol"),
        Error::Gone => io::Error::new(io::ErrorKind::BrokenPipe, "there is no provider"),
    }
}

impl Service {
    /// None unless the runner granted the service to this program.
    pub fn new() -> Option<&'static Service> {
        // The window is not there without the grant, so the runner says so.
        std::env::var_os("NANO_HTTP")?;
        let window = unsafe { Window::new(MEMORY as *mut u8, Side::Guest) };
        if !window.current() { return None }
        let service: &'static Service = Box::leak(Box::new(Service {
            window,
            slots: std::array::from_fn(|_| Slot { half: Mutex::new(Half::NEW), changed: Condvar::new() }),
            spare: Mutex::new((0..SLOTS).rev().collect()),
            freed: Condvar::new(),
            tls_freed: Condvar::new(),
        }));
        std::thread::Builder::new().name("events".into()).spawn(|| service.listen()).ok()?;
        Some(service)
    }

    // Passes each event on to the thread it is for.
    fn listen(&self) {
        loop {
            if self.window.sleep() {
                unsafe {
                    asm!("svc #16", lateout("x0") _, clobber_abi("C"));
                    (ACKNOWLEDGE as *mut u32).write_volatile(1);
                }
                self.window.wake();
            }
            let gone = self.window.gone();
            let all = if gone { u64::MAX } else { self.window.changed() };
            let mut changed = all;
            while changed != 0 {
                let slot = changed.trailing_zeros() as usize;
                changed &= changed - 1;
                if slot >= SLOTS { break }
                drop(lock(&self.slots[slot].half)); // Whoever was about to wait now does.
                self.slots[slot].changed.notify_all();
            }
            // The provider may be done with a slot that nobody here uses. There
            // can be hundreds waiting for one, and most events are not that.
            let freed = lock(&self.spare).iter().filter(|&&slot| all >> slot & 1 == 1).count();
            for _ in 0..freed { self.freed.notify_one(); }
            if freed > 0 { self.tls_freed.notify_all(); }
            if gone { self.tls_freed.notify_all(); self.freed.notify_all(); return }
        }
    }

    fn announce(&self, slot: usize) {
        if self.window.announce(slot) { unsafe { (BELL as *mut u32).write_volatile(1); } }
    }

    /// Begins an exchange when a slot is free. The fields are the method, the
    /// URL, and each header's name and value.
    pub fn begin(&'static self, fields: &[&[u8]]) -> io::Result<Exchange> {
        let size = fields.iter().map(|field| 4 + field.len()).sum::<usize>();
        if size > HEAD_BYTES { return Err(io::Error::new(io::ErrorKind::InvalidInput, "the head is too large")) }
        let mut spare = lock(&self.spare);
        let tls = fields.first() == Some(&crate::window::TLS);
        let available = if tls { &self.tls_freed } else { &self.freed };
        let slot = loop {
            if self.window.gone() { return Err(failure(Error::Gone)) }
            if let Some(i) = spare.iter().rposition(|&slot| (tls || slot >= crate::limits::gateway::TLS_SLOTS) && self.window.open(slot, &mut lock(&self.slots[slot].half))) { break spare.remove(i) }
            spare = available.wait(spare).unwrap_or_else(|poisoned| poisoned.into_inner());
        };
        drop(spare);
        let exchange = Exchange { service: self, slot };
        let mut head = Vec::with_capacity(4 + size);
        head.extend((size as u32).to_le_bytes());
        for field in fields { head.extend((field.len() as u32).to_le_bytes()); head.extend(*field); }
        // It fits: the ring is empty.
        let n = self.window.write(slot, &mut lock(&self.slots[slot].half), &head).map_err(failure)?;
        if n != head.len() { return Err(failure(Error::Broken)) }
        self.announce(slot);
        Ok(exchange)
    }
}

/// A request and its response. Dropping it gives up what is left of both.
pub struct Exchange { service: &'static Service, slot: usize }

impl Exchange {
    // Repeats `attempt` until it gives something. `idle` runs now and then
    // while nothing happens and can end the wait.
    fn wait<T>(&self, every: Duration, mut idle: impl FnMut() -> io::Result<()>,
        mut attempt: impl FnMut(&Window, &mut Half) -> Result<Option<T>, Error>) -> io::Result<T>
    {
        let slot = &self.service.slots[self.slot];
        let mut half = lock(&slot.half);
        loop {
            if let Some(result) = attempt(&self.service.window, &mut half).map_err(failure)? { return Ok(result) }
            let (back, time) = slot.changed.wait_timeout(half, every).unwrap_or_else(|poisoned| poisoned.into_inner());
            half = back;
            if time.timed_out() {
                drop(half);
                idle()?;
                half = lock(&slot.half);
            }
        }
    }

    /// Sends part of the request's body. ConnectionReset means that the
    /// provider wants no more of it, and may have answered already.
    pub fn send(&self, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            let n = self.wait(Duration::from_secs(60), || Ok(()), |window, half| Ok(Some(window.write(self.slot, half, bytes)?).filter(|&n| n > 0)))?;
            self.service.announce(self.slot);
            bytes = &bytes[n..];
        }
        Ok(())
    }

    /// The whole request is sent.
    pub fn end(&self) {
        self.service.window.end(self.slot, &mut lock(&self.service.slots[self.slot].half));
        self.service.announce(self.slot);
    }

    /// Receives part of the response, or nothing at its end.
    pub fn receive(&self, bytes: &mut [u8], every: Duration, idle: impl FnMut() -> io::Result<()>) -> io::Result<usize> {
        let n = self.wait(every, idle, |window, half| Ok(match window.read(self.slot, half, bytes)? {
            Read::Bytes(n) => Some(n),
            Read::End => Some(0),
            Read::Wait => None,
        }))?;
        if n > 0 { self.service.announce(self.slot); }
        Ok(n)
    }

    /// The response's head, for window::Fields. Comes before its body.
    pub fn head(&self, every: Duration, mut idle: impl FnMut() -> io::Result<()>) -> io::Result<Vec<u8>> {
        let mut size = [0; 4];
        let mut fill = |bytes: &mut [u8]| {
            let mut done = 0;
            while done < bytes.len() {
                match self.receive(&mut bytes[done..], every, &mut idle)? {
                    0 => return Err(failure(Error::Broken)),
                    n => done += n,
                }
            }
            Ok(())
        };
        fill(&mut size)?;
        let size = u32::from_le_bytes(size) as usize;
        if size > HEAD_BYTES { return Err(failure(Error::Broken)) }
        let mut head = vec![0; size];
        fill(&mut head)?;
        Ok(head)
    }
}

impl Drop for Exchange {
    fn drop(&mut self) {
        let mut half = lock(&self.service.slots[self.slot].half);
        // A request that was not sent whole must not look as if it was.
        if half.ended() { self.service.window.done(self.slot, &mut half); } else { self.service.window.reset(self.slot, &mut half); }
        drop(half);
        self.service.announce(self.slot);
        lock(&self.service.spare).push(self.slot);
        self.service.freed.notify_one();
        self.service.tls_freed.notify_one();
    }
}
