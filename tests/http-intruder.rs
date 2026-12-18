// An app without the HTTP service's grant: touching the window or the
// doorbell ends it.
#![no_std]
#![no_main]
#[allow(dead_code)]
#[path = "../src/nanokern/guest/user.rs"]
mod user;

#[unsafe(no_mangle)]
extern "C" fn user_main() -> usize {
    #[cfg(bell)]
    unsafe { core::ptr::write_volatile(0x6000_0000 as *mut u32, 1); }
    #[cfg(not(bell))]
    unsafe { core::ptr::read_volatile(0x6000_4000 as *const u32); }
    7
}
