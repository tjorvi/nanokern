#![no_std]
#![no_main]
#[allow(dead_code)]
#[path = "../src/nanokern/guest/user.rs"]
mod user;
use user::*;

#[unsafe(no_mangle)]
extern "C" fn user_main() -> usize {
    let mut buf = [0; MESSAGE_LIMIT];
    #[cfg(peer)]
    {
        let (parent, data) = receive(&mut buf);
        if data != b"start" || parent == HOST { return 1 }
        send(HOST, b"peer").unwrap();
        let reply = receive(&mut buf);
        if reply != (HOST, &b"second"[..]) { return 2 }
        send(parent, b"done").unwrap();
        return 42;
    }
    #[cfg(router)]
    {
        let me = pid();
        for i in 0..8 { send(me, &[i]).unwrap(); }
        if send(me, b"full") != Err(SendError::WouldBlock) { return 1 }
        for i in 0..8 {
            if receive(&mut buf) != (me, &[i][..]) { return 2 }
        }
        send(me, &[]).unwrap();
        if receive(&mut buf) != (me, &[][..]) { return 3 }
        if send(me, &[0; MESSAGE_LIMIT + 1]).is_ok() { return 4 }
        let child = spawn_child(b"peer");
        send(HOST, b"root").unwrap();
        send(child, b"start").unwrap();
        // The host sends a burst while this inbox is still full.
        sleep_ms(100);
        for i in 0..12 {
            if receive(&mut buf) != (HOST, &[i][..]) { return 5 }
        }
        // Nothing more arrives until the host hears that the inbox drained.
        if receive_timeout(&mut buf, 0).is_some() || receive_timeout(&mut buf, 20).is_some() { return 8 }
        // Host waits for this before releasing the peer, whose message
        // arrives long before this timeout.
        send(HOST, b"drained").unwrap();
        if receive_timeout(&mut buf, 10_000) != Some((child, &b"done"[..])) { return 6 }
        if wait_child(child) != 42 || send(child, &[]).is_ok() { return 7 }
        return user_log(b"router checks passed\n");
    }
}
