#![no_std]
#![no_main]
#[allow(dead_code)]
#[path = "../src/nanokern/guest/user.rs"]
mod user;

#[unsafe(no_mangle)]
extern "C" fn user_main(writer: usize) -> usize {
    let message = b"hello from child\n";
    #[cfg(not(immediate))]
    if user::sleep_ms(20) != 0 { return 1 }
    if user::pipe_write(writer, message) != message.len() { return 1 }
    42
}
