#![no_std]
#![no_main]
#[allow(dead_code)]
#[path = "../src/nanokern/guest/user.rs"]
mod user;

#[unsafe(no_mangle)]
extern "C" fn user_main() -> usize {
    let child = user::spawn_child(b"hello");
    if child == usize::MAX { return 1 }
    let mut buf = [0; user::MESSAGE_LIMIT];
    if user::receive(&mut buf) != (user::HOST, &b"running"[..]) { return 2 }
    if user::send(child, b"ordinary mail").is_err() { return 3 }
    user::user_log(b"parent ran during syscall\n");
    if user::wait_child(child) != 42 { return 4 }
    0
}
