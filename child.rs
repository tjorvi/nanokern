#![no_std]
#![no_main]
#[allow(dead_code)]
mod user;

#[unsafe(no_mangle)]
extern "C" fn user_main() -> usize {
    user::user_log(b"hello from child\n");
    42
}
