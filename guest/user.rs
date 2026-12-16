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

#[allow(dead_code)]
pub fn spawn(name: &[u8]) -> usize {
    let result;
    unsafe {
        asm!("svc #3", inlateout("x0") name.as_ptr() as usize => result,
             in("x1") name.len(), clobber_abi("C"));
    }
    result
}

#[allow(dead_code)]
pub fn sleep_ms(ms: usize) -> usize {
    let result;
    unsafe { asm!("svc #4", inlateout("x0") ms => result, clobber_abi("C")); }
    result
}

#[allow(dead_code)]
pub fn spawn_child(name: &[u8]) -> usize {
    let id;
    unsafe {
        asm!("svc #5", inlateout("x0") name.as_ptr() as usize => id,
             in("x1") name.len(), clobber_abi("C"));
    }
    id
}

#[allow(dead_code)]
pub fn wait_child(id: usize) -> usize {
    let status;
    unsafe { asm!("svc #6", inlateout("x0") id => status, clobber_abi("C")); }
    status
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    // Use the same finish syscall with failure status 1. noreturn tells
    // Rust the kernel will finish the process instead of resuming this panic handler.
    unsafe { asm!("svc #1", in("x0") 1usize, options(noreturn)) }
}

/// Returns the read end and write end, initially owned by this process.
pub fn pipe() -> Option<(usize, usize)> {
    let read: usize;
    unsafe { asm!("svc #7", lateout("x0") read, clobber_abi("C")); }
    if read == usize::MAX { None } else { Some((read, read + 1)) }
}

/// Transfers the write end on success. The child receives it in x0 at entry.
pub fn spawn_child_with_writer(name: &[u8], writer: usize) -> usize {
    let id;
    unsafe {
        asm!("svc #8", inlateout("x0") name.as_ptr() as usize => id,
             in("x1") name.len(), in("x2") writer, clobber_abi("C"));
    }
    id
}

pub fn pipe_read(reader: usize, dst: &mut [u8]) -> usize {
    let count;
    unsafe {
        asm!("svc #9", inlateout("x0") reader => count, in("x1") dst.as_mut_ptr(),
             in("x2") dst.len(), clobber_abi("C"));
    }
    count
}

pub fn pipe_write(writer: usize, src: &[u8]) -> usize {
    let count;
    unsafe {
        asm!("svc #10", inlateout("x0") writer => count, in("x1") src.as_ptr(),
             in("x2") src.len(), clobber_abi("C"));
    }
    count
}

pub fn pipe_close(end: usize) -> usize {
    let result;
    unsafe { asm!("svc #11", inlateout("x0") end => result, clobber_abi("C")); }
    result
}

pub const HOST: usize = 0;
pub use limits::native::MESSAGE_BYTES as MESSAGE_LIMIT;
#[path = "../limits.rs"]
mod limits;

#[derive(Debug, PartialEq, Eq)]
pub enum SendError { WouldBlock, InvalidOrUnavailable }

pub fn send(to: usize, bytes: &[u8]) -> Result<(), SendError> {
    let status: usize;
    unsafe {
        asm!("svc #12", inlateout("x0") to => status, in("x1") bytes.as_ptr(),
             in("x2") bytes.len(), clobber_abi("C"));
    }
    match status {
        0 => Ok(()),
        1 => Err(SendError::WouldBlock),
        _ => Err(SendError::InvalidOrUnavailable),
    }
}

/// Wait for the oldest message, then return its sender and payload.
pub fn receive(buf: &mut [u8; MESSAGE_LIMIT]) -> (usize, &[u8]) {
    let length: usize;
    let sender: usize;
    unsafe {
        asm!("svc #13", inlateout("x0") buf.as_mut_ptr() => length,
             lateout("x1") sender, clobber_abi("C"));
    }
    (sender, &buf[..length])
}

/// Like receive, but give up after ms milliseconds. Zero only polls.
#[allow(dead_code)]
pub fn receive_timeout(buf: &mut [u8; MESSAGE_LIMIT], ms: usize) -> Option<(usize, &[u8])> {
    let length: usize;
    let sender: usize;
    unsafe {
        asm!("svc #15", inlateout("x0") buf.as_mut_ptr() => length,
             inlateout("x1") ms => sender, clobber_abi("C"));
    }
    (length != usize::MAX - 1).then(|| (sender, &buf[..length]))
}

pub fn pid() -> usize {
    let id;
    unsafe { asm!("svc #14", lateout("x0") id, clobber_abi("C")); }
    id
}
