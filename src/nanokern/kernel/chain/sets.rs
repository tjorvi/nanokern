// Membership never locks. A binding keeps the bitmap alive for a reader.
// The scheduler serializes allocation, handle lifetime, publication and fork.
// In particular a snapshot cannot interleave with a publisher's update.
use super::{limits::native::{MEMBER_WORDS, MEMBER_SETS}, memory, PAGE};
use core::{cell::Cell, ptr::NonNull, sync::atomic::{AtomicUsize, Ordering}};

pub struct Bitmap([AtomicUsize; MEMBER_WORDS]);

impl Bitmap {
    pub fn empty() -> Self { Self([const { AtomicUsize::new(0) }; MEMBER_WORDS]) }

    #[inline(always)]
    fn locate(&self, key: usize) -> Option<(&AtomicUsize, usize)> {
        let bits = usize::BITS as usize;
        Some((self.0.get(key / bits)?, 1 << (key % bits)))
    }

    #[inline(always)]
    pub fn contains(&self, key: usize) -> bool {
        self.locate(key).is_some_and(|(word, mask)| word.load(Ordering::Acquire) & mask != 0)
    }

    pub fn publish(&self, key: usize, present: bool) -> bool {
        let Some((word, mask)) = self.locate(key) else { return false };
        if present { word.fetch_or(mask, Ordering::Release); }
        else { word.fetch_and(!mask, Ordering::Release); }
        true
    }

    fn snapshot(&self) -> Self {
        Self(core::array::from_fn(|i| AtomicUsize::new(self.0[i].load(Ordering::Acquire))))
    }
}

// The allocator packs sets into kernel pages. Only non-full pages are linked.
// A handle cannot be sent to another thread outside scheduler protection.
// Its borrowed bitmap, however, can be read concurrently.
struct Slot { refs: Cell<usize>, data: Bitmap }
struct Header { free: u128, next: usize }
const COUNT: usize = (PAGE - size_of::<Header>()) / size_of::<Slot>();
const _: () = assert!(COUNT > 0 && COUNT < u128::BITS as usize && PAGE.is_power_of_two());
const EMPTY: u128 = (1 << COUNT) - 1;
static mut PARTIAL: usize = 0;
struct Set(NonNull<Slot>);

impl Set {
    fn new(data: Bitmap) -> Option<Self> {
        unsafe {
            if PARTIAL == 0 {
                PARTIAL = memory::alloc_page()?;
                (PARTIAL as *mut Header).write(Header { free: EMPTY, next: 0 });
            }
            let page = PARTIAL as *mut Header;
            let i = (*page).free.trailing_zeros() as usize;
            (*page).free &= (*page).free - 1;
            if (*page).free == 0 { PARTIAL = (*page).next; }
            let slot = page.add(1).cast::<Slot>().add(i);
            slot.write(Slot { refs: Cell::new(1), data });
            Some(Set(NonNull::new_unchecked(slot)))
        }
    }

    fn data(&self) -> &Bitmap { unsafe { &self.0.as_ref().data } }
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
            if refs.get() != 0 { return }
            let addr = self.0.as_ptr() as usize;
            let base = addr & !(PAGE - 1);
            let page = base as *mut Header;
            let i = (addr - base - size_of::<Header>()) / size_of::<Slot>();
            if (*page).free == 0 {
                (*page).next = PARTIAL;
                PARTIAL = base;
            }
            (*page).free |= 1 << i;
            if (*page).free != EMPTY { return }
            let mut link = &raw mut PARTIAL;
            while *link != base { link = &raw mut (*(*link as *mut Header)).next; }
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
        for slot in out.0.get_mut(..modes.len())? { *slot = Some(Set::new(Bitmap::empty())?); }
        Some(out)
    }

    // After sibling threads stop, before the new image runs. Rebuild
    // slots are private to this group. Exec may discard some keys.
    pub fn exec(&self, modes: &[Inherit]) {
        for (i, mode) in modes.iter().enumerate() {
            if matches!(mode, Inherit::Rebuild) {
                for word in &self.get(i).unwrap().0 { word.store(0, Ordering::Release); }
            }
        }
    }

    pub fn fork(&self, modes: &[Inherit]) -> Option<Self> {
        let mut child = self.clone();
        for (i, mode) in modes.iter().enumerate() {
            match mode {
                Inherit::Share => {}
                Inherit::Snapshot => child.0[i] = Some(Set::new(self.get(i)?.snapshot())?),
                Inherit::Rebuild => child.0[i] = Some(Set::new(Bitmap::empty())?),
            }
        }
        Some(child)
    }

    #[inline(always)]
    pub fn get(&self, slot: usize) -> Option<&Bitmap> {
        self.0.get(slot)?.as_ref().map(Set::data)
    }
}
