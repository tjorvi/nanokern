// The scheduler serializes binding lifetime, first allocation, fork and exec.
// Readers need no lock. A published array stays alive until the last Set drops.
use super::{
    PAGE,
    limits::native::{MEMBER_SETS, ROUTE_KEYS},
    memory,
};
use core::{
    cell::Cell,
    ptr::NonNull,
    sync::atomic::{AtomicPtr, AtomicUsize, Ordering::*},
};
type Values = [AtomicUsize; ROUTE_KEYS];
const HALF: usize = size_of::<Values>();
const _: () = assert!(HALF * 2 == PAGE && PAGE.is_power_of_two());

// A free half stores its own link. The other half remains in use.
// An empty page returns to the frame allocator on the last drop.
static mut FREE_HALF: usize = 0;
unsafe fn allocate() -> Option<*mut Values> {
    unsafe {
        let addr = if FREE_HALF == 0 {
            let base = memory::alloc_page()?;
            FREE_HALF = base + HALF;
            (FREE_HALF as *mut usize).write(0);
            base
        } else {
            let addr = FREE_HALF;
            FREE_HALF = (addr as *const usize).read();
            addr
        };
        (addr as *mut u8).write_bytes(0, HALF);
        Some(addr as *mut Values)
    }
}
unsafe fn release(addr: usize) {
    unsafe {
        let mut link = &raw mut FREE_HALF;
        while *link != 0 {
            if *link == addr ^ HALF {
                *link = (*link as *const usize).read();
                memory::free_page(addr & !(PAGE - 1));
                return;
            }
            link = *link as *mut usize;
        }
        (addr as *mut usize).write(FREE_HALF);
        FREE_HALF = addr;
    }
}

pub struct Map(AtomicPtr<Values>);
impl Map {
    fn values(&self) -> Option<&Values> {
        unsafe { self.0.load(Acquire).as_ref() }
    }
    #[inline(always)]
    pub fn lookup(&self, key: usize) -> Option<usize> {
        let value = self.values()?.get(key)?.load(Acquire);
        (value != 0).then_some(value)
    }
    // Safety: initial allocation requires scheduler exclusion. After
    // publication independent writers may update entries concurrently.
    pub unsafe fn publish(&self, key: usize, value: usize) -> bool {
        if key >= ROUTE_KEYS {
            return false;
        }
        if let Some(values) = self.values() {
            values[key].store(value, Release);
        } else if value != 0 {
            let Some(ptr) = (unsafe { allocate() }) else {
                return false;
            };
            unsafe {
                (*ptr)[key].store(value, Relaxed);
            }
            self.0.store(ptr, Release);
        }
        true
    }
}

// Metadata has a separate slab so a refcount never displaces a value.
struct Slot {
    refs: Cell<usize>,
    data: Map,
}
struct Header {
    next: usize,
    used: usize,
    recycled: usize,
    fresh: usize,
}
const COUNT: usize = (PAGE - size_of::<Header>()) / size_of::<Slot>();
static mut PARTIAL: usize = 0;
struct Set(NonNull<Slot>);
impl Set {
    fn new() -> Option<Self> {
        unsafe {
            if PARTIAL == 0 {
                PARTIAL = memory::alloc_page()?;
                (PARTIAL as *mut Header).write(Header {
                    next: 0,
                    used: 0,
                    recycled: 0,
                    fresh: 0,
                });
            }
            let page = PARTIAL as *mut Header;
            let slot = if (*page).recycled != 0 {
                let slot = (*page).recycled as *mut usize;
                (*page).recycled = slot.read();
                slot.cast::<Slot>()
            } else {
                let slot = page.add(1).cast::<Slot>().add((*page).fresh);
                (*page).fresh += 1;
                slot
            };
            (*page).used += 1;
            if (*page).used == COUNT {
                PARTIAL = (*page).next;
            }
            slot.write(Slot {
                refs: Cell::new(1),
                data: Map(AtomicPtr::new(core::ptr::null_mut())),
            });
            Some(Set(NonNull::new_unchecked(slot)))
        }
    }
    fn data(&self) -> &Map {
        unsafe { &self.0.as_ref().data }
    }
    fn snapshot(&self) -> Option<Self> {
        let copy = Self::new()?;
        if let Some(src) = self.data().values() {
            let dst = unsafe { allocate()? };
            for (k, v) in src.iter().enumerate() {
                unsafe { (*dst)[k].store(v.load(Acquire), Relaxed) }
            }
            copy.data().0.store(dst, Release);
        }
        Some(copy)
    }
}
impl Clone for Set {
    fn clone(&self) -> Self {
        let refs = unsafe { &self.0.as_ref().refs };
        refs.set(refs.get().checked_add(1).unwrap());
        Set(self.0)
    }
}
impl Drop for Set {
    fn drop(&mut self) {
        unsafe {
            let refs = &self.0.as_ref().refs;
            refs.set(refs.get() - 1);
            if refs.get() != 0 {
                return;
            }
            let values = self.data().0.load(Acquire);
            if !values.is_null() {
                release(values as usize)
            }
            let addr = self.0.as_ptr() as usize;
            let base = addr & !(PAGE - 1);
            let page = base as *mut Header;
            if (*page).used == COUNT {
                (*page).next = PARTIAL;
                PARTIAL = base;
            }
            (addr as *mut usize).write((*page).recycled);
            (*page).recycled = addr;
            (*page).used -= 1;
            if (*page).used != 0 {
                return;
            }
            let mut link = &raw mut PARTIAL;
            while *link != base {
                link = &raw mut (*(*link as *mut Header)).next;
            }
            *link = (*page).next;
            memory::free_page(base);
        }
    }
}
#[derive(Clone, Copy)]
pub enum Inherit {
    Share,
    #[allow(dead_code)]
    Snapshot,
    // The publisher snapshots the source of truth later, on its fork notice.
    // Until then no key routes directly.
    Rebuild,
}

#[derive(Clone)]
pub struct Bindings([Option<Set>; MEMBER_SETS]);

impl Bindings {
    pub fn new(modes: &[Inherit]) -> Option<Self> {
        let mut out = Self([const { None }; MEMBER_SETS]);
        for (slot, mode) in out.0.get_mut(..modes.len())?.iter_mut().zip(modes) {
            if !matches!(mode, Inherit::Rebuild) {
                *slot = Some(Set::new()?);
            }
        }
        Some(out)
    }

    // Rebuild slots start unbound. The publisher selects which process
    // trees use them. Existing threads share the newly attached set.
    pub fn activate(&mut self, i: usize, modes: &[Inherit]) -> Option<()> {
        if !matches!(modes.get(i), Some(Inherit::Rebuild)) {
            return None;
        }
        let slot = self.0.get_mut(i)?;
        if slot.is_none() {
            *slot = Some(Set::new()?);
        }
        Some(())
    }
    pub fn attach(&mut self, i: usize, source: &Self) {
        self.0[i] = source.0[i].clone();
    }

    // After sibling threads stop, before the new image runs. Rebuild
    // slots are private to this group. Exec may discard some keys.
    pub fn exec(&self, modes: &[Inherit]) {
        for (i, mode) in modes.iter().enumerate() {
            if matches!(mode, Inherit::Rebuild) {
                if let Some(values) = self.get(i).and_then(Map::values) {
                    for word in values {
                        word.store(0, core::sync::atomic::Ordering::Release);
                    }
                }
            }
        }
    }

    pub fn fork(&self, modes: &[Inherit]) -> Option<Self> {
        let mut child = self.clone();
        for (i, mode) in modes.iter().enumerate() {
            match mode {
                Inherit::Share => {}
                Inherit::Snapshot => child.0[i] = Some(self.0.get(i)?.as_ref()?.snapshot()?),
                Inherit::Rebuild => {
                    if self.0[i].is_some() {
                        child.0[i] = Some(Set::new()?);
                    }
                }
            }
        }
        Some(child)
    }

    #[inline(always)]
    pub fn get(&self, slot: usize) -> Option<&Map> {
        self.0.get(slot)?.as_ref().map(Set::data)
    }
}
