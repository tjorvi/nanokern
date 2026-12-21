// One intrusive link per thread. A thread can be runnable, sleeping or
// waiting for delivery to a server, never more than one at a time. The
// queue owner has exclusive access to its members' links.
use super::saved;

#[derive(Clone, Copy)]
pub struct Queue { pub head: usize, tail: usize }

impl Queue {
    pub const EMPTY: Queue = Queue { head: 0, tail: 0 };

    pub fn is_empty(&self) -> bool { self.head == 0 }

    pub fn push(&mut self, base: usize) {
        unsafe {
            (*saved(base)).next = 0;
            if self.tail == 0 { self.head = base; } else { (*saved(self.tail)).next = base; }
        }
        self.tail = base;
    }

    pub fn push_first(&mut self, base: usize) {
        unsafe { (*saved(base)).next = self.head; }
        self.head = base;
        if self.tail == 0 { self.tail = base; }
    }

    pub fn pop(&mut self) -> Option<usize> {
        let base = self.head;
        if base == 0 { return None }
        self.head = unsafe { (*saved(base)).next };
        if self.head == 0 { self.tail = 0; }
        Some(base)
    }

    pub fn insert_before(&mut self, base: usize, before: impl Fn(usize) -> bool) {
        unsafe {
            let mut link = &mut self.head;
            while *link != 0 && !before(*link) { link = &mut (*saved(*link)).next; }
            if *link == 0 { self.tail = base; }
            (*saved(base)).next = *link;
            *link = base;
        }
    }

    pub fn remove(&mut self, base: usize) -> bool {
        let mut previous = 0;
        let mut cursor = self.head;
        while cursor != 0 && cursor != base {
            previous = cursor;
            cursor = unsafe { (*saved(cursor)).next };
        }
        if cursor == 0 { return false }
        let next = unsafe { (*saved(base)).next };
        if previous == 0 { self.head = next } else { unsafe { (*saved(previous)).next = next } }
        if self.tail == base { self.tail = previous; }
        true
    }
}
