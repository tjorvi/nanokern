// Compile on the host, using the exact guest dense map implementation.
#[path = "../../src/nanokern/limits.rs"]
mod limits;
#[path = "../../src/nanokern/kernel/chain/sets.rs"]
mod sets;
use sets::{Bindings, Inherit::*};
use std::sync::{
    Barrier,
    atomic::{AtomicUsize, Ordering::*},
};
const PAGE: usize = 16384;
mod memory {
    use super::*;
    use std::alloc::{Layout, alloc, dealloc};
    pub static LIVE: AtomicUsize = AtomicUsize::new(0);
    pub static FAIL: AtomicUsize = AtomicUsize::new(0);
    fn layout() -> Layout {
        Layout::from_size_align(PAGE, PAGE).unwrap()
    }
    pub fn alloc_page() -> Option<usize> {
        if FAIL.load(Relaxed) != 0 {
            return None;
        }
        let p = unsafe { alloc(layout()) };
        if p.is_null() {
            return None;
        }
        LIVE.fetch_add(1, Relaxed);
        Some(p as usize)
    }
    pub fn free_page(page: usize) {
        unsafe { dealloc(page as *mut u8, layout()) };
        LIVE.fetch_sub(1, Relaxed);
    }
}

fn main() {
    let live = || memory::LIVE.load(Relaxed);
    let modes = [Snapshot, Share];
    let p = Bindings::new(&modes).unwrap();
    let map = p.get(0).unwrap();
    let thread = p.clone();
    assert_eq!(live(), 1);
    assert!(p.get(2).is_none());
    assert_eq!(map.lookup(usize::MAX), None);
    // This thread has exclusive access to the allocator throughout.
    unsafe {
        assert!(!map.publish(1024, 1));
        assert!(map.publish(0, 0));
        memory::FAIL.store(1, Relaxed);
        assert!(!map.publish(5, usize::MAX));
        assert_eq!(map.lookup(5), None);
        memory::FAIL.store(0, Relaxed);
        assert!(map.publish(5, usize::MAX));
        assert_eq!(thread.get(0).unwrap().lookup(5), Some(usize::MAX));
        assert!(p.get(1).unwrap().publish(1023, 17));
    }
    assert_eq!(live(), 2);
    memory::FAIL.store(1, Relaxed);
    assert!(p.fork(&modes).is_none());
    memory::FAIL.store(0, Relaxed);
    let child = p.fork(&modes).unwrap();
    let fresh = p.fork(&[Rebuild, Share]).unwrap();
    assert_eq!(fresh.get(0).unwrap().lookup(5), None);
    unsafe {
        assert!(fresh.get(0).unwrap().publish(5, 42));
        assert!(fresh.get(1).unwrap().publish(1023, 9));
        assert!(child.get(0).unwrap().publish(5, 0));
    }
    fresh.exec(&[Rebuild, Share]);
    assert_eq!(fresh.get(0).unwrap().lookup(5), None);
    assert_eq!(child.get(0).unwrap().lookup(5), None);
    assert_eq!(map.lookup(5), Some(usize::MAX));
    assert_eq!(child.get(1).unwrap().lookup(1023), Some(9));
    let gate = Barrier::new(9);
    std::thread::scope(|s| {
        for k in 0..8 {
            let gate = &gate;
            s.spawn(move || {
                gate.wait();
                for _ in 0..100000 {
                    // The backing array was allocated before spawning.
                    unsafe {
                        assert!(map.publish(k, usize::MAX - k));
                        assert_eq!(map.lookup(k), Some(usize::MAX - k));
                        assert!(map.publish(k, 0));
                    }
                }
            });
        }
        gate.wait();
        for i in 0..1000000 {
            let k = i % 8;
            if let Some(v) = map.lookup(k) {
                assert!(v == usize::MAX - k || (k == 5 && v == usize::MAX))
            }
        }
    });
    drop((p, thread, fresh, child));
    assert_eq!(live(), 0);
    println!("full-width publication, thread sharing, fork, exec, allocation failure passed");
    fn enabled() -> Bindings {
        let mut group = Bindings::new(&[Rebuild]).unwrap();
        group.activate(0, &[Rebuild]).unwrap();
        group
    }
    let mut offline = Bindings::new(&[Rebuild]).unwrap();
    let sibling = offline.clone();
    let mut thread = offline.clone();
    assert!(offline.fork(&[Rebuild]).unwrap().get(0).is_none());
    offline.exec(&[Rebuild]);
    assert_eq!(live(), 0);
    assert!(offline.activate(1, &[Rebuild]).is_none());
    assert!(offline.activate(0, &[Rebuild]).is_some());
    thread.attach(0, &offline);
    assert!(std::ptr::eq(
        thread.get(0).unwrap(),
        offline.get(0).unwrap()
    ));
    assert!(sibling.get(0).is_none());
    assert!(offline.fork(&[Rebuild]).unwrap().get(0).is_some());
    drop((offline, sibling, thread));
    assert_eq!(live(), 0);
    for active in [0, 1, 2, 10, 100, 1024] {
        let mut groups: Vec<_> = (0..1024).map(|_| enabled()).collect();
        for g in groups.iter().take(active) {
            unsafe { assert!(g.get(0).unwrap().publish(0, 1)) }
        }
        println!(
            "1024 bindings, {active} populated: {} KiB",
            live() * PAGE / 1024
        );
        assert_eq!(live(), 2 + active.div_ceil(2));
        let mut i = 0;
        groups.retain(|_| {
            i += 1;
            i % 2 == 0
        });
        for _ in 0..512 {
            let g = enabled();
            unsafe { assert!(g.get(0).unwrap().publish(1023, usize::MAX)) }
            assert_eq!(g.get(0).unwrap().lookup(0), None);
            groups.push(g);
        }
        drop(groups);
        assert_eq!(live(), 0);
    }
    println!("slab recycling and page accounting passed");
}
