#![no_std]
#![no_main]
#![allow(dead_code)]
#[path = "../../src/nanokern/guest/services.rs"]
mod services;
#[path = "../../src/nanokern/guest/user.rs"]
mod user;

#[cfg(client)]
#[unsafe(no_mangle)]
extern "C" fn user_main() -> usize {
    let id: usize;
    let answer: usize;
    unsafe {
        core::arch::asm!("svc #14",out("x0") id);
        core::arch::asm!("svc #3800",inlateout("x0") id=>answer);
    }
    usize::from(answer != id + 100)
}

#[cfg(not(client))]
#[unsafe(no_mangle)]
extern "C" fn user_main() -> usize {
    let Ok(port) = services::listen() else {
        return 1;
    };
    if services::install(port, 3800).is_err() {
        return 2;
    }
    let a = user::spawn_child(b"client");
    let b = user::spawn_child(b"client");
    if a == usize::MAX || b == usize::MAX {
        return 3;
    }
    let Ok(first) = services::receive(false) else {
        return 4;
    };
    let Ok(second) = services::receive(false) else {
        return 5;
    };
    if first.thread == second.thread {
        return 6;
    }
    for r in [second, first] {
        if r.number != 3800 || r.thread != r.args[0] {
            return 7;
        }
        let result = r.thread + 100;
        if r.reply(result).is_err() {
            return 8;
        }
    }
    if user::wait_child(a) != 0 || user::wait_child(b) != 0 {
        return 9;
    }
    user::user_log(b"native service reverse replies passed\n")
}
