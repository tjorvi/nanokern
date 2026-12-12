// A private driver serves one trusted VFS client. The client owns the bulk
// window until send, the worker owns it until reply. Never pass a user VA.
use super::*;

unsafe extern "C" {
    fn inode_info(ino: i64, out: *mut i64) -> i32;
    fn directory(ino: i64, out: *mut u8, cap: i32, key_len: i32) -> i32;
    fn add_entry(parent: i64, name: *const u8, len: i32, mode: i32,
                 target_len: i32, source: i64, now: i64) -> i64;
    fn remove_entry(parent: i64, name: *const u8, len: i32, ino: i64, dir: i32, now: i64) -> i32;
    fn collect_orphans(ino: i64) -> i32;
    fn resize_inode(ino: i64, size: i64, now: i64) -> i32;
    fn attributes(ino: i64, field: i32, a: i64, b: i64, now: i64) -> i32;
    fn in_transaction() -> i32;
    fn batching() -> i32;
    fn link_count(ino: i64) -> i64;
    fn move_entry(from: i64, to: i64, ino: i64, dir: i32, names: *const u8,
                  old_len: i32, new_len: i32, now: i64) -> i32;
    fn used_pages() -> i64;
    fn tmp_used(root:i64) -> i64;
}

// Wire operation numbers shared with host/linux_worker.py.
const LOOKUP: i64 = 1;
const ADD: i64 = 2;
const REMOVE: i64 = 3;
const INFO: i64 = 4;
const LIST: i64 = 5;
const OPEN: i64 = 6;
const CLOSE: i64 = 7;
const READ: i64 = 8;
const WRITE: i64 = 9;
const SEEK: i64 = 10;
const SYNC: i64 = 11;
// SYNC's first argument. See Volume::operation.
const SYNC_CLEAN: i64 = 0;
const SYNC_COMMIT: i64 = 1;
const SYNC_DATA: i64 = 2;
const USED: i64 = 12;
const RESIZE: i64 = 13;
const ATTR: i64 = 14;
const RENAME: i64 = 15;

const WINDOW: usize = 0x3002_8000;
const EIO: i64 = -5;
const EINVAL: i64 = -22;
type Reply = Result<i64, i64>;

#[derive(Clone, Copy, Default)]
struct File { ino: i64, pos: i64 }

struct Volume {
    files: [File; 1024],
    quota: Option<(i64, i64)>, // TmpFS root and limit in pages
    writable: bool,
}

fn check(ok: i32) -> Result<(), i64> {
    if ok != 0 { Ok(()) } else { Err(EIO) }
}

// Writeback, as a journaling filesystem does it. Operations on the
// persistent volume join one running transaction, which commits when it
// is 5 s old or large, or when someone asks for durability. A commit
// flushes file data, then commits the metadata with SQLite's WAL sync, so
// a crash never publishes an extent whose data is missing. A crash loses
// at most the running transaction. Ephemeral volumes commit each operation.
const INTERVAL: u64 = 5; // seconds
const LIMIT: u32 = 4096; // operations
const TRACKED: usize = 64;

struct Batch {
    start: u64,               // Counter value at the first change; zero when none
    changes: u32,
    freed: bool,              // Pages wait in the freeing table
    files: [i64; TRACKED],    // Inodes whose size or allocation changed
    nfiles: usize,            // Past TRACKED, every inode counts
    failed: bool,             // A commit failed: the running transaction is gone
}

static mut BATCH: Batch = Batch { start: 0, changes: 0, freed: false, files: [0; TRACKED], nfiles: 0, failed: false };

fn batch() -> &'static mut Batch { unsafe { &mut *(&raw mut BATCH) } }

fn counter() -> (u64, u64) {
    let (now, frequency): (u64, u64);
    unsafe {
        core::arch::asm!("isb; mrs {}, cntvct_el0", out(reg) now, options(nomem, nostack));
        core::arch::asm!("mrs {}, cntfrq_el0", out(reg) frequency, options(nomem, nostack));
    }
    (now, frequency)
}

// Run one operation as a savepoint of the running transaction.
fn transaction(f: impl FnOnce() -> Reply) -> Reply {
    unsafe {
        if batching() != 0 && batch().failed { return Err(EIO) }
        check(begin_write())?;
        let result = match f() {
            Ok(n) if end_write() != 0 => Ok(n),
            result => {
                abort_write();
                Err(result.err().unwrap_or(EIO))
            }
        };
        if batching() == 0 {
            if result.is_ok() { check(commit_changes())?; }
            return result
        }
        let b = batch();
        if in_transaction() == 0 {
            // SQLite rolled back everything after an error.
            if b.start != 0 { b.failed = true; }
            return result.and(Err(EIO))
        }
        if b.start == 0 { b.start = counter().0.max(1); }
        b.changes += 1;
        result
    }
}

// Record that fdatasync on this inode needs the running transaction.
fn grew(ino: i64) {
    if unsafe { batching() } == 0 { return }
    let b = batch();
    if b.files[..b.nfiles.min(TRACKED)].contains(&ino) { return }
    if b.nfiles < TRACKED { b.files[b.nfiles] = ino; }
    b.nfiles += 1;
}

pub fn due() -> bool {
    let b = batch();
    let (now, frequency) = counter();
    b.start != 0 && (b.changes >= LIMIT || now.wrapping_sub(b.start) >= INTERVAL * frequency)
}

// Make every completed operation durable. The volume must be selected.
pub fn commit() -> Result<(), i64> {
    if unsafe { batching() } == 0 { return Ok(()) }
    let b = batch();
    if b.failed { return Err(EIO) }
    check(storage_flush())?;
    if unsafe { in_transaction() } != 0 && unsafe { commit_changes() } == 0 {
        b.failed = true;
        return Err(EIO)
    }
    *b = Batch { start: 0, changes: 0, freed: false, files: [0; TRACKED], nfiles: 0, failed: false };
    Ok(())
}

// Pages wait in the freeing table until the running transaction commits.
fn freed() {
    if unsafe { batching() } != 0 { batch().freed = true; }
}

// fdatasync: the data, and the metadata needed to read it back.
fn sync_data(ino: i64) -> Result<(), i64> {
    let b = batch();
    if b.nfiles > TRACKED || b.files[..b.nfiles].contains(&ino) { return commit() }
    if b.failed { return Err(EIO) }
    check(storage_flush())
}

fn resize(ino: i64, size: i64, now: i64) -> Reply {
    if size < 0 { return Err(EINVAL) }
    let old = unsafe { file_size(ino) };
    if old < 0 { return Err(EIO) }
    let within = size as u64 % PAGE;
    if size < old && within != 0 {
        let page = unsafe { dev_page(ino, size / PAGE as i64) };
        if page != -1 {
            if !(0..=i64::MAX / (2 * PAGE as i64)).contains(&page) { return Err(EIO) }
            let zeros = [0; PAGE as usize];
            write_at(unsafe { data_offset(page as u64) } + within, &zeros[within as usize..]).ok_or(EIO)?;
        }
    }
    check(unsafe { resize_inode(ino, size, now) })?;
    grew(ino);
    if size < old { freed(); }
    Ok(0)
}

impl Volume {
    fn pinned(&self, ino: i64) -> bool { self.files.iter().any(|f| f.ino == ino) }

    fn file(&mut self, handle: i64) -> Result<&mut File, i64> {
        self.files.get_mut(handle as usize).filter(|f| f.ino > 0).ok_or(-9)
    }

    fn remove(&self, parent: i64, name: &[u8], ino: i64, dir: bool, now: i64) -> Reply {
        if dir {
            let mut scratch = [0; 512];
            match unsafe { directory(ino, scratch.as_mut_ptr(), 512, 0) } {
                0 => (), n if n > 0 => return Err(-39), _ => return Err(EIO),
            }
        }
        check(unsafe { remove_entry(parent, name.as_ptr(), name.len() as i32, ino, dir as i32, now) })?;
        if !self.pinned(ino) {
            check(unsafe { collect_orphans(ino) })?;
            freed();
        }
        Ok(0)
    }

    // The first argument is a stable inode for namespace operations and a
    // description slot for I/O. -1 selects the current position, -2 append.
    fn request(&mut self, words: [i64; 6], buf: &mut [u8]) -> Reply {
        let result = self.operation(words, buf);
        if unsafe { batching() } != 0 && due() {
            // Background writeback has no one to report to. A failure
            // stays for the next sync.
            let _ = commit();
        }
        result
    }

    fn operation(&mut self, [op, id, a, b, c, now]: [i64; 6], buf: &mut [u8]) -> Reply {
        if id < 0 || now < 0 { return Err(EINVAL) }
        let writable = self.writable;
        match op {
            LOOKUP | ADD | REMOVE => {
                if !(1..=255).contains(&a) { return Err(-36) }
                let name = &buf[..a as usize];
                if name.contains(&0) || name.contains(&b'/') || matches!(name, b"." | b"..") {
                    return Err(EINVAL)
                }
                let ino = unsafe { lookup(id, name.as_ptr(), a as i32) };
                if ino < -1 { return Err(EIO) }
                if op == LOOKUP { return if ino == -1 { Err(-2) } else { Ok(ino) } }
                if !writable { return Err(-30) }
                if op == ADD {
                    if ino != -1 { return Err(-17) }
                    let (target, source) = if b == 0 { (0,c) } else { (c,0) };
                    if !(0..=4096).contains(&target) { return Err(EINVAL) }
                    return transaction(|| {
                        let n = unsafe { add_entry(id, buf.as_ptr(), a as i32, b as i32, target as i32, source, now) };
                        if n > 0 { grew(n); Ok(n) } else { Err(EIO) }
                    })
                }
                if ino == -1 { return Err(-2) }
                transaction(|| self.remove(id, name, ino, b != 0, now))
            }
            INFO => Ok(unsafe { inode_info(id, buf.as_mut_ptr().cast()) } as i64),
            LIST if (0..=255).contains(&a) => {
                let capacity=if b>0 {buf.len().min(b as usize)} else {buf.len()};
                Ok(unsafe { directory(id, buf.as_mut_ptr(), capacity as i32, a as i32) } as i64)
            }
            OPEN => {
                let slot = self.files.iter().position(|f| f.ino == 0).ok_or(-24)?;
                if id == 0 || unsafe { file_size(id) } < 0 { return Err(-2) }
                self.files[slot] = File { ino: id, pos: 0 };
                Ok(slot as i64)
            }
            CLOSE => {
                let ino = core::mem::take(self.file(id)?).ino;
                if writable && !self.pinned(ino) {
                    match unsafe { link_count(ino) } {
                        0 => {
                            transaction(|| check(unsafe { collect_orphans(ino) }).map(|_| 0))?;
                            freed();
                        }
                        n if n < 0 => return Err(EIO),
                        _ => (),
                    }
                }
                Ok(0)
            }
            READ | WRITE => {
                let quota = self.quota;
                let f = self.file(id)?;
                let pos = match a {
                    -2 if op == WRITE => unsafe { file_size(f.ino) },
                    -1 => f.pos,
                    n => n,
                };
                if pos < 0 || !(0..=buf.len() as i64).contains(&b) { return Err(EINVAL) }
                let data = &mut buf[..b as usize];
                let n = if op == READ {
                    read_file(f.ino, pos as u64, data).ok_or(EIO)? as i64
                } else {
                    if !writable { return Err(-30) }
                    if pos.checked_add(b).is_none() { return Err(-27) }
                    if b == 0 { return Ok(0) }
                    if let Some((root,limit)) = quota {
                        let holes = (pos / PAGE as i64..=(pos+b-1) / PAGE as i64)
                            .filter(|&index| unsafe { dev_page(f.ino, index) } == -1).count();
                        if holes > 0 {
                            let local = unsafe { tmp_used(root) };
                            let total = unsafe { used_pages() };
                            if local < 0 || total < 0 { return Err(EIO) }
                            if local + holes as i64 > limit || total + holes as i64 > RAM_PAGES {
                                return Err(-28)
                            }
                        }
                    }
                    let ino = f.ino;
                    let write = || match write_file(ino, pos as u64, now, data) {
                        Some(true) => { grew(ino); Ok(b) }
                        Some(false) => Ok(b),
                        None => Err(EIO),
                    };
                    match transaction(write) {
                        // Pages freed in the running transaction become
                        // usable once it commits.
                        Err(EIO) if unsafe { batching() } != 0 && batch().freed => {
                            commit()?;
                            transaction(|| match write_file(ino, pos as u64, now, data) {
                                Some(true) => { grew(ino); Ok(b) }
                                Some(false) => Ok(b),
                                None => Err(EIO),
                            })?
                        }
                        result => result?,
                    }
                };
                if a < 0 { f.pos = pos + n; }
                Ok(n)
            }
            SEEK => {
                let f = self.file(id)?;
                let base = match b {
                    0 => 0, 1 => f.pos, 2 => unsafe { file_size(f.ino) }, _ => return Err(EINVAL),
                };
                f.pos = base.checked_add(a).filter(|&n| n >= 0).ok_or(EINVAL)?;
                Ok(f.pos)
            }
            // 0 cleans the image, 1 commits (fsync, syncfs and sync) and
            // 2 makes inode b's data readable after a crash (fdatasync).
            SYNC => match a {
                _ if unsafe { batching() } == 0 => Ok(0),
                SYNC_CLEAN => { commit()?; check(unsafe { sync_db_image() })?; Ok(0) }
                SYNC_COMMIT => commit().map(|_| 0),
                SYNC_DATA => sync_data(b).map(|_| 0),
                _ => Err(EINVAL),
            },
            USED => Ok(unsafe { used_pages() }),
            _ if !writable => Err(-30),
            RESIZE => transaction(|| resize(id, a, now)),
            ATTR => transaction(|| {
                check(unsafe { attributes(id, a as i32, b, c, now) })?;
                Ok(0)
            }),
            RENAME if (1..=255).contains(&b) && (1..=255).contains(&c.abs()) => {
                let dir = c < 0;
                let len = c.abs() as i32;
                let new = &buf[b as usize..b as usize + len as usize];
                let ino = unsafe { lookup(id, buf.as_ptr(), b as i32) };
                let replaced = unsafe { lookup(a, new.as_ptr(), len) };
                if ino < 1 || replaced < -1 { return Err(EIO) }
                if ino == replaced { return Ok(0) }
                transaction(|| {
                    if replaced > 0 { self.remove(a, new, replaced, dir, now)?; }
                    check(unsafe { move_entry(id, a, ino, dir as i32, buf.as_ptr(), b as i32, len, now) })?;
                    Ok(0)
                })
            }
            _ => Err(EINVAL),
        }
    }
}


#[cfg(fileserver)]
#[path = "linux.rs"]
pub mod linux;

#[cfg(not(fileserver))]
pub fn serve(mounted: bool, writable: bool) -> usize {
    let mut volume = Volume { files: [File::default(); 1024], writable, quota:None };
    let ready = mounted && (!writable || transaction(|| {
        check(unsafe { collect_orphans(0) })?;
        Ok(0)
    }).and(commit()).is_ok());
    let capacity = unsafe { (*(&raw const DEVICE)).as_ref().unwrap().capacity };
    let size = if ready { capacity } else { 0 };
    if send(HOST, &size.to_le_bytes()).is_err() || !ready { return 1 }
    let mut buf = [0; MESSAGE_LIMIT];
    loop {
        let (sender, req) = receive(&mut buf);
        if sender != HOST || req.len() != 48 { continue }
        let words = core::array::from_fn(|i| i64::from_le_bytes(req[i*8..i*8+8].try_into().unwrap()));
        let window = unsafe { core::slice::from_raw_parts_mut(WINDOW as *mut u8, block::MAX) };
        let result = volume.request(words, window).unwrap_or_else(|e| e);
        if send(HOST, &result.to_le_bytes()).is_err() { return 2 }
    }
}
