#![no_std]
#![no_main]
mod user;

#[unsafe(no_mangle)]
extern "C" fn user_main() -> usize {
    if user::user_log(b"hello from userspace\n") != 0 { return 1 }
    if user::launch(b"child") != 42 { return 1 }
    user::user_log(b"parent resumed after child exited with 42\n")
}
