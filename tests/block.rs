#![no_std]
#![no_main]
#[allow(dead_code)]
#[path = "../src/nanokern/guest/user.rs"]
mod user;
#[path = "../src/nanokern/guest/block.rs"]
mod block;
use core::arch::asm;

fn ticks() -> u64 {
    let t;
    unsafe { asm!("isb", "mrs {}, cntvct_el0", out(reg) t, options(nostack)) }
    t
}

#[unsafe(no_mangle)]
extern "C" fn user_main() -> usize {
    let mut disk = unsafe { block::Disk::open() }.unwrap();
    let hz: u64;
    unsafe { asm!("mrs {}, cntfrq_el0", out(reg) hz, options(nostack)) }
    let mut report = [0; 48];
    for (slot, n) in [4096, 16384, 131072].into_iter().enumerate() {
        let bytes = disk.read(512, n).unwrap();
        assert!(bytes.iter().enumerate().all(|(i, b)| *b == ((512 + i) % 251) as u8));
        let start = ticks();
        for _ in 0..1000 { assert!(disk.read(512, n).unwrap()[0] == 10); }
        let ns = (ticks() - start) * 1_000_000 / hz;
        report[8 * slot..8 * slot + 8].copy_from_slice(&ns.to_le_bytes());
    }
    assert!(disk.read(0, 131073).is_none());
    assert!(disk.read(131072, 1024).is_none());
    assert!(disk.read(509, 8).unwrap() == [7,8,9,10,11,12,13,14]);
    if disk.writable {
        for (slot, n) in [4096, 16384, 131072].into_iter().enumerate() {
            let start = ticks();
            for _ in 0..1000 {
                disk.write_with(512, n, |buf| buf.fill(0xa5)).unwrap();
            }
            let ns = (ticks() - start) * 1_000_000 / hz;
            report[24+8 * slot..32+8 * slot].copy_from_slice(&ns.to_le_bytes());
            assert!(disk.read(512, n).unwrap().iter().all(|&b| b == 0xa5));
        }
        disk.write(511, b"bulk").unwrap();
        disk.flush().unwrap();
        assert!(disk.read(510, 6).unwrap() == b"\x08bulk\xa5");
    } else { assert!(disk.write(0, b"deny").is_none()); }
    user::send(user::HOST, &report).unwrap();
    user::user_log(b"block passed\n")
}
