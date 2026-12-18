#![no_std]
#![no_main]
#[allow(dead_code)]
#[path = "../src/nanokern/guest/user.rs"]
mod user;

use user::*;
const ERROR: usize = usize::MAX;

#[unsafe(no_mangle)]
extern "C" fn user_main(handle: usize) -> usize {
    #[cfg(writer)]
    {
        // Owning the write end gives no access to its matching read end.
        if pipe_close(handle - 1) != ERROR { return 1 }
        let mut data = [0; 701];
        for (i, byte) in data.iter_mut().enumerate() { *byte = i as u8; }
        let mut sent = 0;
        while sent < data.len() {
            let count = pipe_write(handle, &data[sent..]);
            if count == ERROR { return 17 } // Parent closed the reader.
            if count == 0 || count > data.len() - sent { return 2 }
            sent += count;
        }
        return 42;
    }
    #[cfg(parent)]
    {
        if handle != 0 { return 1 }
        let (r, w) = pipe().unwrap();
        if pipe_read(r, &mut []) != 0 || pipe_write(w, &[]) != 0 { return 2 }
        if spawn_child_with_writer(b"missing", w) != ERROR { return 3 }
        if spawn_child_with_writer(b"writer", r) != ERROR { return 4 }
        let invalid: usize;
        unsafe {
            core::arch::asm!("svc #9", inlateout("x0") r => invalid,
                in("x1") 0x40200000usize, in("x2") 1usize, clobber_abi("C"));
        }
        if invalid != ERROR { return 5 }
        let id = spawn_child_with_writer(b"writer", w);
        if id == ERROR || pipe_write(w, b"x") != ERROR || pipe_close(w) != ERROR { return 6 }
        sleep_ms(30); // Let the child fill the ring and block.
        let mut buf = [0; 73];
        let mut received = 0;
        loop {
            let n = pipe_read(r, &mut buf);
            if n == 0 { break }
            if n > buf.len() { return 7 }
            for &byte in &buf[..n] {
                if byte != received as u8 { return 8 }
                received += 1;
            }
        }
        if received != 701 || wait_child(id) != 42 || pipe_close(r) != 0 { return 9 }

        let (reader, writer) = pipe().unwrap();
        let id = spawn_child_with_writer(b"writer", writer);
        sleep_ms(30);
        if pipe_close(reader) != 0 || wait_child(id) != 17 { return 10 }
        if pipe_close(r) != ERROR { return 11 }

        let (reader, writer) = pipe().unwrap();
        let id = spawn_child_with_writer(b"probe", writer);
        if pipe_read(reader, &mut buf) != 0 || wait_child(id) != 256 { return 12 }
        if pipe_close(reader) != 0 { return 13 }
        for _ in 0..32 {
            let (reader, writer) = pipe().unwrap();
            if pipe_close(writer) != 0 || pipe_read(reader, &mut buf) != 0 { return 14 }
            if pipe_close(reader) != 0 { return 15 }
        }
        user_log(b"pipe checks passed\n")
    }
}
