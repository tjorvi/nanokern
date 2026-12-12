#![no_std]
#![no_main]
#[allow(dead_code)]
#[path = "../guest/user.rs"]
mod user;
use user::*;

struct Client(usize);

impl Client {
    fn call(&self, op: u8, node: i64, arg: &[u8]) -> ([u8; MESSAGE_LIMIT], usize) {
        let mut req = [op; MESSAGE_LIMIT];
        req[1..9].copy_from_slice(&node.to_le_bytes());
        req[9..9 + arg.len()].copy_from_slice(arg);
        send(self.0, &req[..9 + arg.len()]).unwrap();
        let mut buf = [0; MESSAGE_LIMIT];
        let (id, bytes) = receive_timeout(&mut buf, 3000).unwrap();
        assert!(id == self.0 && bytes.first() == Some(&0));
        let n = bytes.len();
        (buf, n)
    }

    fn lookup(&self, parent: i64, name: &[u8]) -> i64 {
        let (buf, n) = self.call(1, parent, name);
        assert!(n == 9);
        i64::from_le_bytes(buf[1..9].try_into().unwrap())
    }

    fn check(&self, ino: i64, offset: u64, expected: &[u8]) {
        let (buf, n) = self.call(2, ino, &offset.to_le_bytes());
        assert!(&buf[1..n] == expected);
    }
}

fn ticks() -> u64 {
    let value;
    unsafe { core::arch::asm!("isb", "mrs {}, cntvct_el0", out(reg) value, options(nostack)) }
    value
}

fn measure(op: impl Fn()) -> u64 {
    let hz: u64;
    unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) hz, options(nostack)) }
    let start = ticks();
    for _ in 0..1000 { op() }
    (ticks() - start) * 1_000_000 / hz
}

#[unsafe(no_mangle)]
extern "C" fn user_main() -> usize {
    let disk = Client(spawn_child(b"disk"));
    let nested = disk.lookup(1, b"nested");
    assert!(nested > 1 && disk.lookup(nested, b"missing") == -1);
    let file = disk.lookup(nested, b"file");
    disk.check(file, 0, b"hello");
    disk.check(file, 5, b"");
    disk.check(disk.lookup(disk.lookup(1, b"other"), b"file"), 0, b"world");
    let sparse = disk.lookup(1, b"sparse");
    disk.check(sparse, 16382, &[0; 255]);
    disk.check(sparse, 32766, b"\0\0end");
    // Mean nanoseconds per operation, including the client/worker handoff.
    let lookup = measure(|| assert!(disk.lookup(nested, b"file") == file));
    let read = measure(|| disk.check(file, 0, b"hello"));
    let mut report = [0; 16];
    report[..8].copy_from_slice(&lookup.to_le_bytes());
    report[8..].copy_from_slice(&read.to_le_bytes());
    send(HOST, &report).unwrap();
    send(disk.0, &[]).unwrap();
    assert!(wait_child(disk.0) == 0);
    user_log(b"DiskFS EL0 passed\n")
}
