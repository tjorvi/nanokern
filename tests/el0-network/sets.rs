// Compile on the host, using the exact guest bitmap implementation.
#[path="../../src/nanokern/limits.rs"] mod limits;
#[path="../../src/nanokern/kernel/chain/sets.rs"] mod sets;
use sets::{Bindings,Bitmap,Inherit::*};
use std::sync::{Barrier,atomic::{AtomicUsize, Ordering::*}};
const PAGE:usize=16384;
mod memory {
    use super::*;
    use std::alloc::{Layout,alloc,dealloc};
    pub static LIVE:AtomicUsize=AtomicUsize::new(0);
    pub static FAIL:AtomicUsize=AtomicUsize::new(0);
    fn layout()->Layout{Layout::from_size_align(PAGE,PAGE).unwrap()}
    pub fn alloc_page()->Option<usize>{
        if FAIL.load(Relaxed)!=0 {return None}
        let p=unsafe{alloc(layout())};
        if p.is_null(){return None}
        LIVE.fetch_add(1,Relaxed);
        Some(p as usize)
    }
    pub fn free_page(page:usize){
        unsafe{dealloc(page as *mut u8,layout())};
        LIVE.fetch_sub(1,Relaxed);
    }
}

#[unsafe(no_mangle)]
#[inline(never)]
pub fn lookup(set:&Bitmap,key:usize)->bool{set.contains(key)}

fn main(){
    let late=[Rebuild,Share];
    let parent=Bindings::new(&late).unwrap();
    assert!(parent.get(0).unwrap().publish(5,true));
    let fresh=parent.fork(&late).unwrap();
    assert!(!fresh.get(0).unwrap().contains(5));
    assert!(fresh.get(0).unwrap().publish(6,true));
    assert!(fresh.get(1).unwrap().publish(7,true));
    fresh.exec(&late);
    assert!(!fresh.get(0).unwrap().contains(6));
    assert!(parent.get(0).unwrap().contains(5));
    assert!(parent.get(1).unwrap().contains(7));
    drop(parent);drop(fresh);
    let modes=[Snapshot,Share];
    let p=Bindings::new(&modes).unwrap();
    assert!(!lookup(p.get(0).unwrap(),usize::MAX));
    assert!(p.get(2).is_none());
    assert!(!p.get(0).unwrap().publish(1024,true));
    let thread=p.clone();
    let bits=p.get(0).unwrap();
    assert!(std::ptr::eq(bits,thread.get(0).unwrap()));
    let gate=Barrier::new(9);
    std::thread::scope(|s|{
        for k in 0..8{
            let gate=&gate;
            s.spawn(move||{
                gate.wait();
                for i in 0..100000 {
                    bits.publish(k,true);
                    assert!(lookup(bits,k));
                    bits.publish(k,false);
                    assert!(!lookup(bits,k));
                    if i%1000==0 {std::thread::yield_now();}
                }
                bits.publish(k,true);
            });
        }
        gate.wait();
        for i in 0..1000000 {std::hint::black_box(lookup(bits,i%8));}
    });
    for k in 0..8 {assert!(lookup(bits,k));}
    println!("8 concurrent same-word publishers and independent reader passed");
    let child=p.fork(&modes).unwrap();
    assert!(!std::ptr::eq(bits,child.get(0).unwrap()));
    assert!(std::ptr::eq(p.get(1).unwrap(),child.get(1).unwrap()));
    child.get(0).unwrap().publish(2,false);
    child.get(1).unwrap().publish(1023,true);
    assert!(lookup(bits,2) && lookup(p.get(1).unwrap(),1023));
    drop(p);drop(thread);
    assert!(lookup(child.get(1).unwrap(),1023));
    drop(child);
    assert_eq!(memory::LIVE.load(Relaxed),0);
    for _ in 0..20 {
        let mut sets=Vec::new();
        for _ in 0..512 {sets.push(Bindings::new(&modes).unwrap());}
        let mut i=0;
        sets.retain(|_|{i+=1; i%3==0});
        drop(sets);
        assert_eq!(memory::LIVE.load(Relaxed),0);
    }
    // Force an out-of-pages error in the middle of a multi-set allocation.
    let mut live=vec![];
    while memory::LIVE.load(Relaxed)==0 {live.push(Bindings::new(&[Snapshot]).unwrap());}
    memory::FAIL.store(1,Relaxed);
    while let Some(set)=Bindings::new(&modes) {live.push(set);}
    let last=Bindings::new(&[Snapshot]).unwrap();
    assert!(last.fork(&[Snapshot]).is_none());
    assert!(last.get(0).unwrap().publish(0,true));
    drop(last);drop(live);
    assert_eq!(memory::LIVE.load(Relaxed),0);
    println!("fork modes, retained handles, slab recycling and allocation failure passed");
}
