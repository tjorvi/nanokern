#![no_std]
#![no_main]
#[allow(dead_code)]
#[path = "../src/nanokern/guest/user.rs"]
mod user;

#[cfg(any(child, spinner))]
core::arch::global_asm!(include_str!("fp.S"));

unsafe extern "C" {
    #[cfg(child)]
    fn fp_check(iterations: usize) -> usize;
    #[cfg(spinner)]
    fn fp_spin() -> !;
}

// All test processes use the same virtual address in the image's unused RAM.
#[cfg(not(any(probe, spinner)))]
const MARKER: *mut u64 = 0x2000_4000 as *mut u64;

#[unsafe(no_mangle)]
extern "C" fn user_main() -> usize {
    #[cfg(spinner)]
    {
        user::user_log(b"spinner running\n");
        unsafe { fp_spin() }
    }
    #[cfg(probe)]
    {
        // This physical alias covers the kernel's app catalog. EL0 must fault.
        unsafe { core::ptr::read_volatile(0x4020_0000 as *const u8) };
        return 99;
    }
    #[cfg(not(any(probe, spinner)))]
    unsafe {
        if MARKER.read_volatile() != 0 { return 1 }
        MARKER.write_volatile(42);
        #[cfg(child)]
        {
            // Keep live registers across timer ticks while the spinner runs.
            let count = 80_000_000usize;
            if fp_check(count) != 0 { return 10 }
            let sum: usize;
            let thread_pointer: usize;
            core::arch::asm!(
                "msr tpidr_el0, {tag}", "mov {sum}, xzr",
                "2:", "add {sum}, {sum}, {n}", "subs {n}, {n}, #1", "b.ne 2b",
                "mrs {tls}, tpidr_el0",
                n = inout(reg) count => _, sum = out(reg) sum,
                tag = in(reg) 23usize, tls = lateout(reg) thread_pointer,
                options(nostack)
            );
            if sum != count * (count + 1) / 2 || thread_pointer != 23 { return 8 }
            if user::launch(b"probe") != 256 { return 2 }
            MARKER.write_volatile(17);
            return 23;
        }
        #[cfg(not(child))]
        {
            if user::spawn(b"missing") != usize::MAX { return 6 }
            if user::spawn(b"spinner") != 0 { return 7 }
            if user::sleep_ms(20) != 0 { return 9 }
            if user::launch(b"missing") != usize::MAX { return 3 }
            for _ in 0..2 {
                if user::launch(b"child") != 23 { return 4 }
                if MARKER.read_volatile() != 42 { return 5 }
            }
            return user::user_log(b"process checks passed\n");
        }
    }
}
