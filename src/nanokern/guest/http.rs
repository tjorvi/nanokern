// The HTTP service's owner in the VM: the window, its doorbell and its
// interrupt. The runner grants all three to one process with --http. The
// crate root provides `limits` and `window`.
#![allow(dead_code)]
use crate::limits::http::HEAD_BYTES;
use crate::window::{Error, Half, Read, Side, Window};
use core::arch::asm;
use core::ptr::write_volatile;

const BELL: usize = 0x6000_0000;
const ACKNOWLEDGE: usize = BELL + 4;
const MEMORY: usize = BELL + 0x4000;

pub struct Http { pub window: Window }

impl Http {
    /// # Safety
    /// The catalog grants this process the service, and nothing else in it
    /// uses the window.
    pub unsafe fn new() -> Option<Http> {
        let window = unsafe { Window::new(MEMORY as *mut u8, Side::Guest) };
        window.current().then_some(Http { window })
    }

    // Tells the provider about a change, if it sleeps. Costs an exit then.
    pub fn announce(&self, slot: usize) {
        if self.window.announce(slot) { unsafe { write_volatile(BELL as *mut u32, 1); } }
    }

    // The slots that changed, after waiting for one if there is none. Gone
    // if the provider died, which all exchanges find out on their own too.
    pub fn wait(&self) -> Result<u64, Error> {
        if self.window.sleep() {
            unsafe {
                asm!("svc #16", lateout("x0") _, clobber_abi("C"));
                write_volatile(ACKNOWLEDGE as *mut u32, 1);
            }
            self.window.wake();
        }
        if self.window.gone() { return Err(Error::Gone) }
        Ok(self.window.changed())
    }

    // Begins an exchange in a slot if it is free. The fields are the method,
    // the URL and each header's name and value. False if it is not free, or
    // Broken if the head is too large. The caller announces it.
    pub fn begin(&self, slot: usize, half: &mut Half, fields: &[&[u8]]) -> Result<bool, Error> {
        let size = fields.iter().map(|field| 4 + field.len()).sum::<usize>();
        if size > HEAD_BYTES { return Err(Error::Broken) }
        if !self.window.open(slot, half) { return if self.window.gone() { Err(Error::Gone) } else { Ok(false) } }
        self.window.write(slot, half, &(size as u32).to_le_bytes())?;
        for field in fields {
            self.window.write(slot, half, &(field.len() as u32).to_le_bytes())?;
            self.window.write(slot, half, field)?;
        }
        Ok(true)
    }

    // The response's head, for window::Fields, or None if it is not there
    // yet. The provider writes all of it before it says so.
    pub fn response<'a>(&self, slot: usize, half: &mut Half, buffer: &'a mut [u8]) -> Result<Option<&'a [u8]>, Error> {
        let mut size = [0; 4];
        match self.window.read(slot, half, &mut size)? {
            Read::Wait => return Ok(None),
            Read::Bytes(4) => {}
            _ => return Err(Error::Broken),
        }
        let size = u32::from_le_bytes(size) as usize;
        let head = buffer.get_mut(..size).ok_or(Error::Broken)?;
        if self.window.read(slot, half, head)? != Read::Bytes(size) { return Err(Error::Broken) }
        Ok(Some(head))
    }
}
