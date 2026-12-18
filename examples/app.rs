#![no_std]
#![no_main]
#[allow(dead_code)]
#[path = "../src/nanokern/guest/user.rs"]
mod user;

#[unsafe(no_mangle)]
extern "C" fn user_main() -> usize {
    let Some((reader, writer)) = user::pipe() else { return 1 };
    let child = user::spawn_child_with_writer(b"child", writer);
    if child == usize::MAX { return 2 }
    let mut buf = [0; 64];
    loop {
        let n = user::pipe_read(reader, &mut buf);
        if n == 0 { break }
        if n > buf.len() || user::user_log(&buf[..n]) != 0 { return 3 }
    }
    if user::pipe_close(reader) != 0 || user::wait_child(child) != 42 { return 4 }
    user::user_log(b"child exited with 42\n")
}
