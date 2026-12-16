// What each process maps, for /proc/<pid>/maps and for mprotect's and
// munmap's checks. The kernel's page tables hold only pages, so the range,
// file and offset of every mapping are kept here: a sorted list of areas
// per process out of one pool, and one record per mapped file. Every change
// asks for room first, so none stops halfway.
use crate::load::PAGE;
use crate::handoff::{MAX_OBJECTS, MAX_PAGE_INS, OBJECTS, PAGE_INS, PageIn, RELEASED};
use crate::standalone::WINDOW;

use crate::limits::memory::{MAPPED_FILES as FILES, MAPPINGS as AREAS};
const PATH: usize = 992;

// Linux's protection bits, then whether the mapping is shared, whether the
// kernel backs it with pages, and whether it awaits the kernel's word that
// it fit in memory.
pub const ACCESS: u16 = 7;
pub const WRITE: u16 = 2;
pub const SHARED: u16 = 8;
pub const BACKED: u16 = 16;
pub const TENTATIVE: u16 = 32;
pub const READ_ONLY: u16 = 64; // Shared, from a descriptor that cannot write.

// Files that stand for no file.
pub const ANONYMOUS: u16 = 0;
pub const HEAP: u16 = 1;
pub const STACK: u16 = 2;
pub const VDSO: u16 = 3;
const NAMED: u16 = 4; // The first real one.

#[derive(Clone, Copy)]
pub struct Area { pub start: usize, pub end: usize, pub offset: usize, pub file: u16, pub flags: u16, pub object: u16, next: u16 }
pub struct File { refs: u32, len: u32, pub dev: usize, pub ino: usize, path: [u8; PATH] }

// Area 0 ends every list. `TOP` areas have been used, and the released ones
// among them are linked from `FREED`.
static mut POOL: [Area; AREAS] = [Area { start: 0, end: 0, offset: 0, file: 0, flags: 0, object: 0, next: 0 }; AREAS];
static mut TOP: usize = 0;
static mut FREED: u16 = 0;
static mut USED: usize = 0;
static mut TABLE: [File; FILES] = [const { File { refs: 0, len: 0, dev: 0, ino: 0, path: [0; PATH] } }; FILES];
// The areas of the program an exec is loading.
pub static mut STAGED: u16 = 0;

fn pool() -> &'static mut [Area; AREAS] { unsafe { &mut *(&raw mut POOL) } }
fn table() -> &'static mut [File; FILES] { unsafe { &mut *(&raw mut TABLE) } }
pub fn staged() -> &'static mut u16 { unsafe { &mut *(&raw mut STAGED) } }

impl Area {
    pub fn new(start: usize, end: usize, flags: u16, file: u16, offset: usize) -> Area {
        Area { start, end, offset, file, flags, object: 0, next: 0 }
    }

    // Whether the offset means anything.
    fn placed(&self) -> bool { self.file >= NAMED || self.object != 0 }

    fn joins(&self, next: &Area) -> bool {
        self.end == next.start && self.flags == next.flags && self.file == next.file && self.object == next.object
            && self.flags & TENTATIVE == 0 && (!self.placed() || self.offset + (self.end - self.start) == next.offset)
    }

    pub fn name(&self) -> &'static [u8] {
        match self.file {
            ANONYMOUS => b"",
            HEAP => b"[heap]",
            STACK => b"[stack]",
            VDSO => b"[vdso]",
            n => { let f = &table()[n as usize]; &f.path[..f.len as usize] }
        }
    }

    // Device and inode.
    pub fn identity(&self) -> [usize; 2] {
        let f = &table()[self.file as usize];
        if self.file < NAMED { [0, 0] } else { [f.dev, f.ino] }
    }
}

// Whether `n` more areas fit.
pub fn room(n: usize) -> bool { unsafe { USED + n < AREAS } }

fn hold(file: u16) { if file >= NAMED { table()[file as usize].refs += 1; } }

// What the VFS knows of shared areas (handoff.rs). Area objects count from
// one, as zero means none.
fn objects() -> &'static mut [[u32; 2]; MAX_OBJECTS] { unsafe { &mut *((WINDOW + OBJECTS) as *mut _) } }
fn page_ins() -> &'static mut [PageIn; MAX_PAGE_INS] { unsafe { &mut *((WINDOW + PAGE_INS) as *mut _) } }
static mut NEXT_PAGE_IN: usize = 0;

// Asks the VFS for the page of `area` at `address`, and returns the record.
pub fn page_in(tid: usize, area: &Area, address: usize, access: usize) -> usize {
    let at = (address - area.start) / PAGE;
    let n = unsafe { NEXT_PAGE_IN = (NEXT_PAGE_IN + 1) % MAX_PAGE_INS; NEXT_PAGE_IN };
    page_ins()[n] = [tid, address & !(PAGE - 1), area.object as usize - 1, area.offset / PAGE + at, at,
                     (area.end - area.start) / PAGE - at - 1, access, 0];
    n
}

// Asks the VFS to copy `count` pages of `object` starting at file page `index`
// into fresh private pages at `address`, then drop one object reference.
pub fn copy_private(tid: usize, address: usize, object: usize, index: usize, count: usize, access: usize) -> usize {
    let n = unsafe { NEXT_PAGE_IN = (NEXT_PAGE_IN + 1) % MAX_PAGE_INS; NEXT_PAGE_IN };
    page_ins()[n] = [tid, address, object, index, count, 0, access, 1];
    n
}

// A shared area changed, so what was asked for its sake no longer holds.
// Those who asked try again.
fn void_page_ins() { page_ins().iter_mut().for_each(|r| r[0] = 0); }

// Whether an object lost its last area since the last call.
static mut UNUSED: bool = false;
pub fn unused() -> bool { unsafe { core::mem::take(&mut *(&raw mut UNUSED)) } }

pub fn find(head: u16, address: usize) -> Option<&'static Area> {
    each(head).find(|a| a.start <= address && address < a.end)
}

// The first address from `from` on with `len` free bytes and a guard page
// before them. Mappings that grew in place or were put at a fixed address
// can lie ahead of where the last one left off.
pub fn room_for(head: u16, from: usize, len: usize) -> usize {
    let mut at = from;
    for area in each(head) {
        if area.start >= at.saturating_add(len) { break }
        at = at.max(area.end + PAGE);
    }
    at
}

fn allocate(area: Area) -> u16 {
    let i = unsafe {
        USED += 1;
        if FREED != 0 {
            let i = FREED;
            FREED = pool()[i as usize].next;
            i
        } else {
            TOP += 1;
            TOP as u16
        }
    };
    hold(area.file);
    if area.object != 0 {
        let object = &mut objects()[area.object as usize - 1];
        object[0] += 1;
        if area.flags & (SHARED | WRITE | READ_ONLY) == (SHARED | WRITE) { object[1] = 1; }
    }
    pool()[i as usize] = area;
    i
}

fn release(i: u16) {
    let area = &mut pool()[i as usize];
    if area.file >= NAMED { table()[area.file as usize].refs -= 1; }
    if area.object != 0 {
        let object = &mut objects()[area.object as usize - 1];
        object[0] -= 1;
        if object[0] == 0 { unsafe { UNUSED = true; *((WINDOW + RELEASED) as *mut u32) = 1; } }
        area.object = 0;
        void_page_ins();
    }
    unsafe {
        area.next = FREED;
        FREED = i;
        USED -= 1;
    }
}

// The record of a mapped file, for an area made before the next call. A
// path longer than the record keeps its start.
pub fn file(dev: usize, ino: usize, path: &[u8]) -> Option<u16> {
    let path = &path[..path.len().min(PATH)];
    let files = table();
    let same = |f: &File| f.refs > 0 && f.dev == dev && f.ino == ino && f.path[..f.len as usize] == *path;
    let i = (NAMED as usize..FILES).find(|&i| same(&files[i]))
        .or_else(|| (NAMED as usize..FILES).find(|&i| files[i].refs == 0))?;
    if files[i].refs == 0 {
        files[i].path[..path.len()].copy_from_slice(path);
        (files[i].len, files[i].dev, files[i].ino) = (path.len() as u32, dev, ino);
    }
    Some(i as u16)
}

pub fn each(head: u16) -> impl Iterator<Item = &'static Area> {
    let mut i = head;
    core::iter::from_fn(move || {
        if i == 0 { return None }
        let area = &unsafe { &*(&raw const POOL) }[i as usize];
        i = area.next;
        Some(area)
    })
}

// Makes `at` a boundary between areas.
fn split(head: u16, at: usize) {
    let mut i = head;
    while i != 0 {
        let area = pool()[i as usize];
        if area.start < at && at < area.end {
            let offset = if !area.placed() { 0 } else { area.offset + (at - area.start) };
            let rest = allocate(Area { start: at, offset, ..area });
            let first = &mut pool()[i as usize];
            first.end = at;
            first.next = rest;
            return
        }
        i = area.next;
    }
}

fn join(head: u16) {
    let mut i = head;
    while i != 0 {
        let area = pool()[i as usize];
        let next = area.next;
        if next != 0 && area.joins(&pool()[next as usize]) {
            let after = pool()[next as usize];
            pool()[i as usize].end = after.end;
            pool()[i as usize].next = after.next;
            release(next);
        } else {
            i = next;
        }
    }
}

// Forgets [start, end). Takes one area at most.
pub fn remove(head: &mut u16, start: usize, end: usize) {
    split(*head, start);
    split(*head, end);
    let (mut before, mut i) = (0, *head);
    while i != 0 {
        let area = pool()[i as usize];
        if start <= area.start && area.end <= end {
            if before == 0 { *head = area.next; } else { pool()[before as usize].next = area.next; }
            release(i);
        } else {
            before = i;
        }
        i = area.next;
    }
}

// Records an area in place of what its range held. Takes two at most.
pub fn insert(head: &mut u16, area: Area) {
    if area.start >= area.end { return }
    remove(head, area.start, area.end);
    let new = allocate(area);
    let (mut before, mut i) = (0, *head);
    while i != 0 && pool()[i as usize].start < area.start {
        before = i;
        i = pool()[i as usize].next;
    }
    pool()[new as usize].next = i;
    if before == 0 { *head = new; } else { pool()[before as usize].next = new; }
    join(*head);
}

pub fn covered(head: u16, start: usize, end: usize) -> bool {
    let mut at = start;
    for area in each(head) {
        if area.end <= at { continue }
        if area.start > at || at >= end { break }
        at = area.end;
    }
    at >= end
}

// Detaches a single subrange [start, end) from its VFS object without
// decrementing the object's refcount (the VFS decrements it after copying).
pub fn detach_object(head: u16, start: usize, end: usize) {
    split(head, start);
    split(head, end);
    let mut i = head;
    while i != 0 {
        let area = &mut pool()[i as usize];
        if start <= area.start && area.end <= end && area.object != 0 {
            area.object = 0;
            void_page_ins();
        }
        i = area.next;
    }
}

// Gives [start, end) new access, all of it backed if it has any, and calls
// `change` with each piece as it was. Takes two areas at most.
pub fn protect(head: u16, start: usize, end: usize, access: u16, mut change: impl FnMut(&Area)) {
    split(head, start);
    split(head, end);
    let mut i = head;
    while i != 0 {
        let area = &mut pool()[i as usize];
        if start <= area.start && area.end <= end {
            change(area);
            area.flags = area.flags & !ACCESS | access;
            if area.object != 0 {
                void_page_ins();
                if access & WRITE != 0 && area.flags & SHARED != 0 { objects()[area.object as usize - 1][1] = 1; }
            }
            if access != 0 { area.flags |= BACKED; }
        }
        i = area.next;
    }
    join(head);
}

// The mapping at `start` fit in memory.
pub fn confirm(head: u16, start: usize) {
    let mut i = head;
    while i != 0 {
        let area = &mut pool()[i as usize];
        if area.start == start { area.flags &= !TENTATIVE; }
        i = area.next;
    }
    join(head);
}

// A forked child's copy.
pub fn copy(head: u16) -> Option<u16> {
    if !room(each(head).count()) { return None }
    let (mut first, mut last) = (0, 0);
    for area in each(head) {
        let new = allocate(Area { next: 0, ..*area });
        if last == 0 { first = new; } else { pool()[last as usize].next = new; }
        last = new;
    }
    Some(first)
}

pub fn clear(head: &mut u16) {
    let mut i = core::mem::take(head);
    while i != 0 {
        let next = pool()[i as usize].next;
        release(i);
        i = next;
    }
}

// An ELF segment: the file's pages, then zeroed ones. `from` is the first
// page not shared with the segment before it.
pub fn segment(file: u16, flags: usize, from: usize, top: usize, va: usize, offset: usize, filesz: usize) {
    let access = (flags & 1) << 2 | flags & 2 | (flags & 4) >> 2;
    let data = if filesz == 0 { from } else { (va + filesz).next_multiple_of(PAGE).clamp(from, top) };
    let start = (offset + from).wrapping_sub(va) & !(PAGE - 1);
    insert(staged(), Area::new(from, data, access as u16 | BACKED, file, start));
    insert(staged(), Area::new(data, top, access as u16 | BACKED, ANONYMOUS, 0));
}
