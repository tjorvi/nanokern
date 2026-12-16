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
const DISCARD_CAPACITY: usize = PAGE / 4;
const STACK: usize = DISCARDS - FRAMES * 4;
const COUNTS: usize = STACK - FRAMES * 4;
// Pages from HOST_MEMORY up to here are handed out.
pub const USABLE: usize = (COUNTS - HOST_MEMORY) / PAGE;
const _: () = assert!(COUNTS % PAGE == 0);

// Sent with the number of page indices at DISCARDS.
const DISCARD: *mut u32 = 0x1000_002c as *mut u32;

static mut FRESH: usize = 0;   // Pages below this have been handed out at least once.
static mut FREE: usize = 0;    // Entries on the free stack.
static mut PENDING: usize = 0; // Entries on the discard list.

fn counts() -> *mut u32 { COUNTS as *mut u32 }
fn stack() -> *mut u32 { STACK as *mut u32 }
fn discards() -> *mut u32 { DISCARDS as *mut u32 }

fn index(physical: usize) -> Option<usize> {
    (HOST_MEMORY..COUNTS).contains(&physical).then(|| (physical - HOST_MEMORY) / PAGE)
}

pub fn owned(physical: usize) -> bool { index(physical).is_some() }

pub fn available() -> usize {
    unsafe { FREE + PENDING + (USABLE - FRESH) }
}

// Has the runner give the freed pages back to macOS, then makes them
// available again. A page waits here until then, so no discard can reach
// a page that is in use.
fn flush() {
    unsafe {
        if PENDING == 0 { return }
        messages::exchange(DISCARD, PENDING as u32);
        for i in 0..PENDING {
            stack().add(FREE).write(discards().add(i).read());
            FREE += 1;
        }
        PENDING = 0;
    }
}

// A zeroed page with a count of one, or None when the window is full.
pub fn alloc() -> Option<usize> {
    unsafe {
        if FREE == 0 && FRESH == USABLE { flush(); }
        let page = if FREE > 0 {
            FREE -= 1;
            let i = stack().add(FREE).read() as usize;
            let page = HOST_MEMORY + i * PAGE;
            (page as *mut u8).write_bytes(0, PAGE);
            i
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
        discards().add(PENDING).write(i as u32);
        PENDING += 1;
        if PENDING == DISCARD_CAPACITY { flush(); }
    }
}
