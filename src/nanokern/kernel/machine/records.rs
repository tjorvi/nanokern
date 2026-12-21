// A slot is a complete thread, including its inbox. Only pages with free
// slots are linked. The bitmap and link live after the last slot. Reclaim
// an empty page even when the process list churns for the life of the VM.
use super::{memory, messages, Process, Saved, PAGE};

struct Tail { free: usize, next: usize }
const STRIDE: usize = (size_of::<Saved>() + size_of::<Process>() + messages::INBOX).next_multiple_of(align_of::<Saved>());
const COUNT: usize = (PAGE - size_of::<Tail>()) / STRIDE;
const _: () = assert!(COUNT > 0 && COUNT < usize::BITS as usize && STRIDE % align_of::<Process>() == 0);
const EMPTY: usize = (1 << COUNT) - 1;

// Access only under the kernel lock.
static mut PARTIAL: usize = 0;
fn tail(page: usize) -> *mut Tail { (page + PAGE - size_of::<Tail>()) as *mut Tail }

pub fn alloc() -> Option<usize> {
    unsafe {
        if PARTIAL == 0 {
            PARTIAL = memory::alloc_page()?;
            tail(PARTIAL).write(Tail { free: EMPTY, next: 0 });
        }
        let page = PARTIAL;
        let t = &mut *tail(page);
        let at = t.free.trailing_zeros() as usize;
        t.free &= t.free - 1;
        if t.free == 0 { PARTIAL = t.next; }
        Some(page + at * STRIDE)
    }
}

pub fn free(base: usize) {
    let page = base & !(PAGE - 1);
    unsafe {
        let t = &mut *tail(page);
        if t.free == 0 {
            t.next = PARTIAL;
            PARTIAL = page;
        }
        t.free |= 1 << ((base - page) / STRIDE);
        if t.free != EMPTY { return }
        let mut link = &raw mut PARTIAL;
        while *link != page { link = &raw mut (*tail(*link)).next; }
        *link = t.next;
        memory::free_page(page);
    }
}
