// The private part of the host memory window: pages EL1 hands out to
// supervised processes, counts across fork, and takes back when the last
// mapping goes. Supervisors ask for memory with MAP operations and never
// see these physical addresses. The runner only backs the window with
// lazily committed macOS memory and returns pages to macOS when told.
//
// The bookkeeping lives at the top of the private part, so macOS commits it
// only as far as it is used: a u32 count per page, a stack of free pages, a
// list of freed pages awaiting discard, and the runner's staging area for
// bytes it loads into fresh pages. Pages below are never used until the
// bump pointer reaches them, so they start zero.
use super::*;
use memory::{HOST_MEMORY, PAGE, SHARED_MEMORY};

const FRAMES: usize = (SHARED_MEMORY - HOST_MEMORY) / PAGE;
pub const STAGING_PAGES: usize = 64;
pub const STAGING: usize = SHARED_MEMORY - STAGING_PAGES * PAGE;
const DISCARDS: usize = STAGING - PAGE;
const DISCARD_CAPACITY: usize = PAGE / size_of::<u32>();
const STACK: usize = DISCARDS - FRAMES * 4;
const COUNTS: usize = STACK - FRAMES * 4;
// Pages from HOST_MEMORY up to here are handed out.
pub const USABLE: usize = (COUNTS - HOST_MEMORY) / PAGE;
const _: () = assert!(COUNTS % PAGE == 0);

// Sent with the number of page indices at DISCARDS.
const DISCARD: *mut u32 = 0x7000_0038 as *mut u32;

static mut FRESH: usize = 0;   // Pages below this have been handed out at least once.
static mut FREE: usize = 0;    // Entries on the free stack.
static mut PENDING: usize = 0; // High end of stack, awaiting translation invalidation.

fn counts() -> *mut u32 { COUNTS as *mut u32 }
fn stack() -> *mut u32 { STACK as *mut u32 }
fn discards() -> *mut u32 { DISCARDS as *mut u32 }

fn index(physical: usize) -> Option<usize> {
    (HOST_MEMORY..COUNTS).contains(&physical).then(|| (physical - HOST_MEMORY) / PAGE)
}

pub fn owned(physical: usize) -> bool { index(physical).is_some() }

pub fn available() -> usize {
    unsafe { FREE + (USABLE - FRESH) }
}

// Notify the runner of every release as soon as the last mapping and
// any old translations are gone. Only the indices remain on our stack.
pub fn unmapped() {
    unsafe {
        while PENDING != 0 {
            let n = PENDING.min(DISCARD_CAPACITY);
            let here = stack().add(USABLE - PENDING);
            here.copy_to_nonoverlapping(discards(), n);
            messages::exchange(DISCARD, n as u32);
            here.copy_to(stack().add(FREE), n);
            FREE += n;
            PENDING -= n;
        }
    }
}

// A zeroed page with a count of one, or None when the window is full.
pub fn alloc() -> Option<usize> {
    unsafe {
        let page = if FREE > 0 {
            FREE -= 1;
            stack().add(FREE).read() as usize
        } else if FRESH < USABLE {
            FRESH += 1;
            FRESH - 1
        } else {
            return None
        };
        counts().add(page).write(1);
        Some(HOST_MEMORY + page * PAGE)
    }
}

// Another mapping of the page, as fork makes.
pub fn retain(physical: usize) {
    if let Some(i) = index(physical) {
        unsafe { counts().add(i).write(counts().add(i).read() + 1); }
    }
}

pub fn shared(physical: usize) -> bool {
    index(physical).is_some_and(|i| unsafe { counts().add(i).read() } > 1)
}

pub fn release(physical: usize) {
    let Some(i) = index(physical) else { return };
    unsafe {
        let count = counts().add(i).read();
        if count == 0 { stop_guest(1) }
        counts().add(i).write(count - 1);
        if count > 1 { return }
        PENDING += 1;
        stack().add(USABLE - PENDING).write(i as u32);
    }
}
