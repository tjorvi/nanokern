// A thread slot includes the saved state and inbox. Only pages with free
// slots are linked. The bitmap and link live after the last slot. Reclaim
// an empty page even when the process list churns for the life of the VM.
use super::{PAGE, Process, Saved, memory, messages};

struct Tail {
    free: u128,
    next: usize,
}
const STRIDE: usize = (size_of::<Saved>() + size_of::<Process>() + messages::INBOX)
    .next_multiple_of(align_of::<Saved>());
// Thread records, endpoint mailboxes and immutable hook links all use
// aligned slots. Each pool uses a bitmap in the last bytes of its pages.
pub struct Pool<const N: usize> {
    partial: usize,
}
impl<const N: usize> Pool<N> {
    const COUNT: usize = (PAGE - size_of::<Tail>()) / N;
    const EMPTY: u128 = (1 << Self::COUNT) - 1;
    pub const fn new() -> Self {
        assert!(Self::COUNT > 0 && Self::COUNT < u128::BITS as usize);
        Self { partial: 0 }
    }
    pub fn alloc(&mut self) -> Option<usize> {
        unsafe {
            if self.partial == 0 {
                self.partial = memory::alloc_page()?;
                tail(self.partial).write(Tail {
                    free: Self::EMPTY,
                    next: 0,
                });
            }
            let page = self.partial;
            let t = &mut *tail(page);
            let at = t.free.trailing_zeros() as usize;
            t.free &= t.free - 1;
            if t.free == 0 {
                self.partial = t.next;
            }
            Some(page + at * N)
        }
    }
    // The caller has dropped the contents and owns this slot exclusively.
    pub unsafe fn free(&mut self, base: usize) {
        let page = base & !(PAGE - 1);
        unsafe {
            let t = &mut *tail(page);
            if t.free == 0 {
                t.next = self.partial;
                self.partial = page;
            }
            t.free |= 1 << ((base - page) / N);
            if t.free != Self::EMPTY {
                return;
            }
            let mut link = &raw mut self.partial;
            while *link != page {
                link = &raw mut (*tail(*link)).next
            }
            *link = t.next;
            memory::free_page(page);
        }
    }
}

fn tail(page: usize) -> *mut Tail {
    (page + PAGE - size_of::<Tail>()) as *mut Tail
}
const _: () = assert!(STRIDE % align_of::<Process>() == 0);
static mut THREADS: Pool<STRIDE> = Pool::new();
pub fn alloc() -> Option<usize> {
    unsafe { (*(&raw mut THREADS)).alloc() }
}
pub fn free(base: usize) {
    unsafe { (*(&raw mut THREADS)).free(base) }
}
