#![no_std]
#![no_main]
#[allow(dead_code)]
#[path = "../user.rs"]
mod user;

// All test processes use the same virtual address in the image's unused RAM.
#[cfg(not(probe))]
const MARKER: *mut u64 = 0x4000_c000 as *mut u64;

#[unsafe(no_mangle)]
extern "C" fn user_main() -> usize {
    #[cfg(probe)]
    {
        // This physical alias covers the kernel's app catalog. EL0 must fault.
        unsafe { core::ptr::read_volatile(0x4020_0000 as *const u8) };
        return 99;
    }
    #[cfg(not(probe))]
    unsafe {
        if MARKER.read_volatile() != 0 { return 1 }
        MARKER.write_volatile(42);
        #[cfg(child)]
        {
            if user::launch(b"probe") != 256 { return 2 }
            MARKER.write_volatile(17);
            return 23;
        }
        #[cfg(not(child))]
        {
            if user::launch(b"missing") != usize::MAX { return 3 }
            for _ in 0..2 {
                if user::launch(b"child") != 23 { return 4 }
                if MARKER.read_volatile() != 42 { return 5 }
            }
            return user::user_log(b"process checks passed\n");
        }
    }
}
