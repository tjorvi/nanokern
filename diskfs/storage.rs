// DiskFS storage: the block device or RAM behind an image, the SQLite
// callbacks that reach it, and file data reads and writes by extent.
// Shared by the private worker and the Linux VFS file server.
use super::*;

unsafe extern "C" {
    pub(crate) fn data_offset(page: u64) -> u64;
    pub(crate) fn mount_db(writable: i32) -> i32;
    pub(crate) fn unmount_db() -> i32;
    pub(crate) fn begin_tx() -> i32;
    pub(crate) fn begin_write() -> i32;
    pub(crate) fn abort_write();
    pub(crate) fn end_write() -> i32;
    pub(crate) fn commit_changes() -> i32;
    pub(crate) fn allocate_page(ino: i64, index: i64) -> i64;
    pub(crate) fn extend_file(ino: i64, end: i64, now: i64) -> i32;
    pub(crate) fn sync_db_image() -> i32;
    pub(crate) fn lookup(parent: i64, name: *const u8, len: i32) -> i64;
    #[allow(dead_code)]
    pub(crate) fn lookup_mode(parent: i64, name: *const u8, len: i32, mode: *mut i64) -> i64;
    #[allow(dead_code)]
    pub(crate) fn inode_mode(ino: i64) -> i64;
    pub(crate) fn file_size(ino: i64) -> i64;
    pub(crate) fn dev_page(ino: i64, page: i64) -> i64;
}

// Single-threaded worker. Each SQLite callback borrows the driver for one
// operation, never across a call back into SQLite.
pub(crate) static mut DEVICE: Option<block::Disk> = None;

pub(crate) const RAM_PAGES: i64 = (256 << 20) / PAGE as i64;
pub(crate) static mut RAM_LIMIT: u64 = 0;
// Whether the device has writes that no flush has covered yet.
pub(crate) static mut UNFLUSHED: bool = false;

pub(crate) fn ram(offset: u64, len: usize) -> Option<*mut u8> {
    (offset.checked_add(len as u64)? <= unsafe { RAM_LIMIT })
        .then(|| (0x8000_0000 + offset) as *mut u8)
}

pub(crate) fn read_at(offset: u64, out: &mut [u8]) -> Option<usize> {
    if unsafe { RAM_LIMIT } != 0 {
        unsafe { out.copy_from_slice(core::slice::from_raw_parts(ram(offset, out.len())?, out.len())) }
        return Some(out.len())
    }
    let disk = unsafe { (*(&raw mut DEVICE)).as_mut()? };
    out.copy_from_slice(disk.read(offset, out.len())?);
    Some(out.len())
}

#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn storage_read(offset: u64, dst: *mut u8, n: i32) -> i32 {
    // The C destination can contain uninitialized bytes.
    let Some(disk) = (unsafe { (*(&raw mut DEVICE)).as_mut() }) else { return -1 };
    let Some(data) = disk.read(offset, n as usize) else { return -1 };
    unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), dst, data.len()); }
    n
}

pub(crate) fn write_at(offset: u64, data: &[u8]) -> Option<()> { write_some(offset, data, false) }

// Writes to the device by where they land in the image (diskfs/image.h): its
// header, SQLite's database, its log, its rollback journal, file data. Each
// a count of requests and of bytes, made on first use.
static mut WRITES: [usize; 10] = [0; 10];
const NAMES: [&[u8]; 10] = [b"disk.writes.header", b"disk.writes.db", b"disk.writes.log", b"disk.writes.journal",
    b"disk.writes.data", b"disk.bytes.header", b"disk.bytes.db", b"disk.bytes.log", b"disk.bytes.journal", b"disk.bytes.data"];

fn count_write(offset: u64, n: usize) {
    use super::block::metrics::{Counter, BYTES, EVENTS};
    const SUPER: u64 = 16384;
    const STRIPE: u64 = 262144;
    let counters = unsafe { &mut *(&raw mut WRITES) };
    if counters[0] == 0 {
        for (i, name) in NAMES.iter().enumerate() {
            counters[i] = Counter::new(name, if i < 5 { EVENTS } else { BYTES }).map_or(1, |c| c.0 as usize);
        }
    }
    let at = if offset < SUPER { 0 } else { (((offset - SUPER) / STRIPE) % 16).min(3) as usize + 1 };
    for (i, add) in [(at, 1), (at + 5, n as u64)] {
        if counters[i] != 1 { Counter(counters[i] as *mut u64).add(add); }
    }
}

// `last`: nothing after these bytes is kept (see write_end in diskfs/vfs.h).
fn write_some(offset: u64, data: &[u8], last: bool) -> Option<()> {
    if unsafe { RAM_LIMIT } != 0 {
        unsafe { ram(offset, data.len())?.copy_from_nonoverlapping(data.as_ptr(), data.len()) }
        return Some(())
    }
    unsafe { UNFLUSHED = true; }
    count_write(offset, data.len());
    let disk = unsafe { (*(&raw mut DEVICE)).as_mut()? };
    if last { disk.write_last(offset, data) } else { disk.write(offset, data) }
}

#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn storage_write(offset: u64, src: *const u8, n: i32) -> i32 {
    let data = unsafe { core::slice::from_raw_parts(src, n as usize) };
    write_some(offset, data, false).is_some() as i32
}

#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn storage_write_end(offset: u64, src: *const u8, n: i32) -> i32 {
    let data = unsafe { core::slice::from_raw_parts(src, n as usize) };
    write_some(offset, data, true).is_some() as i32
}

#[unsafe(no_mangle)]
pub(crate) extern "C" fn storage_push() -> i32 {
    if unsafe { RAM_LIMIT != 0 } { return 1 }
    unsafe { (*(&raw mut DEVICE)).as_mut() }.and_then(|disk| disk.push()).is_some() as i32
}

#[unsafe(no_mangle)]
pub(crate) extern "C" fn storage_flush() -> i32 {
    if unsafe { RAM_LIMIT != 0 || !UNFLUSHED } { return 1 }
    let done = unsafe { (*(&raw mut DEVICE)).as_mut() }.and_then(|disk| disk.flush()).is_some();
    if done { unsafe { UNFLUSHED = false; } }
    done as i32
}

pub(crate) const PAGE: u64 = 16384;

pub(crate) fn read_file(ino: i64, mut offset: u64, out: &mut [u8]) -> Option<usize> {
    let size = u64::try_from(unsafe { file_size(ino) }).ok()?;
    let len = out.len().min(size.saturating_sub(offset) as usize);
    let mut rest = &mut out[..len];
    while !rest.is_empty() {
        let within = offset % PAGE;
        let count = rest.len().min((PAGE - within) as usize);
        let (chunk, tail) = rest.split_at_mut(count);
        match unsafe { dev_page(ino, (offset / PAGE) as i64) } {
            -1 => chunk.fill(0),
            page => {
                let page = u64::try_from(page).ok()?;
                if page > i64::MAX as u64 / (2 * PAGE) { return None }
                let base = unsafe { data_offset(page) };
                if read_at(base + within, chunk)? != count { return None }
            }
        }
        offset += count as u64;
        rest = tail;
    }
    Some(len)
}

// Write within the caller's transaction. Returns whether the file's size
// or allocation changed, which fdatasync must make durable.
pub(crate) fn write_file(ino: i64, mut offset: u64, now: i64, mut data: &[u8]) -> Option<bool> {
    let end = i64::try_from(offset.checked_add(data.len() as u64)?).ok()?;
    let size = unsafe { file_size(ino) };
    if size < 0 || now < 0 || data.is_empty() { return None }
    let mut allocated = false;
    while !data.is_empty() {
        let index = (offset / PAGE) as i64;
        let within = (offset % PAGE) as usize;
        let count = data.len().min(PAGE as usize - within);
        let (chunk, tail) = data.split_at(count);
        let page = unsafe { dev_page(ino, index) };
        if page == -1 {
            let fresh = u64::try_from(unsafe { allocate_page(ino, index) }).ok()?;
            allocated = true;
            // Recycled pages may contain data from the previous inode.
            let base = unsafe { data_offset(fresh) };
            if unsafe { RAM_LIMIT } != 0 {
                let dst = unsafe { core::slice::from_raw_parts_mut(ram(base, PAGE as usize)?, PAGE as usize) };
                dst[..within].fill(0);
                dst[within..within + count].copy_from_slice(chunk);
                dst[within + count..].fill(0);
            } else {
                unsafe { UNFLUSHED = true; }
                count_write(base, PAGE as usize);
                let disk = unsafe { (*(&raw mut DEVICE)).as_mut()? };
                disk.write_with(base, PAGE as usize, |dst| {
                    dst[..within].fill(0);
                    dst[within..within + count].copy_from_slice(chunk);
                    dst[within + count..].fill(0);
                })?;
            }
        } else {
            let page = u64::try_from(page).ok()?;
            if page > i64::MAX as u64 / (2 * PAGE) { return None }
            write_at(unsafe { data_offset(page) } + within as u64, chunk)?;
        }
        offset += count as u64;
        data = tail;
    }
    // The commit flushes this data before it publishes the extents.
    (unsafe { extend_file(ino, end, now) } != 0).then_some(allocated || end > size)
}
