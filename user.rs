use core::arch::{asm, global_asm};

global_asm!(r#"
    // app.ld puts this executable section first. The kernel begins at byte
    // zero of the flat app image with SP_EL0 already set to the user stack.
    .section .text.boot,"ax"
    .global _start
_start:
    bl user_main    // Call Rust and set x30 so its ordinary return lands on the SVC below.
    svc #1          // Ask the guest kernel to finish. Rust left the return status in x0.
"#);


pub fn user_log(message: &[u8]) -> usize {
    let status;
    unsafe {
        // SVC takes a synchronous exception to EL1. Nano assigns immediate 0
        // to logging. x0 supplies the pointer on entry and receives the status
        // on return. x1 supplies the byte count, so no terminator is needed.
        asm!("svc #0", inlateout("x0") message.as_ptr() as usize => status,
             in("x1") message.len(), clobber_abi("C"));
    }
    status
}

pub fn launch(name: &[u8]) -> usize {
    let result;
    unsafe {
        asm!("svc #2", inlateout("x0") name.as_ptr() as usize => result,
             in("x1") name.len(), clobber_abi("C"));
    }
    result
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    // Use the same finish syscall with failure status 1. noreturn tells
    // Rust the kernel will finish the process instead of resuming this panic handler.
    unsafe { asm!("svc #1", in("x0") 1usize, options(noreturn)) }
}
