#![no_std]
#![no_main]
#[allow(dead_code)]
#[path = "../src/nanokern/guest/user.rs"]
mod user;

#[unsafe(no_mangle)]
extern "C" fn user_main() -> usize {
    #[cfg(sleeper)]
    {
        if user::sleep_ms(50) != 0 { return 1 }
        return 42;
    }
    #[cfg(not(sleeper))]
    {
        user::user_log(b"before sleep\n");
        if user::sleep_ms(0) != 0 || user::sleep_ms(50) != 0 { return 1 }
        user::user_log(b"after sleep\n");

        let child = user::spawn_child(b"sleeper");
        if child == usize::MAX || user::wait_child(child) != 42 { return 2 }
        let failed = user::spawn_child(b"probe");
        // Block on a different child while the probe faults and exits.
        if user::launch(b"sleeper") != 42 { return 3 }
        if user::wait_child(failed) != 256 { return 4 }
        if user::wait_child(child) != usize::MAX || user::wait_child(failed) != usize::MAX { return 5 }
        if user::wait_child(0) != usize::MAX || user::sleep_ms(usize::MAX) != usize::MAX { return 6 }
        return user::user_log(b"wait checks passed\n");
    }
}
