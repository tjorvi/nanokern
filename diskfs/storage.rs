// DiskFS storage: the block device or RAM behind an image, the SQLite
// callbacks that reach it, and file data reads and writes by extent.
// Shared by the private worker and the Linux VFS file server.
use super::*;

unsafe extern "C" {
    pub(crate) fn data_offset(page: u64) -> u64;
    pub(crate) fn mount_db(writable: i32) -> i32;
    pub(crate) fn unmount_db() -> i32;
    pub(crate) fn begin_write() -> i32;
    pub(crate) fn abort_write();
    pub(crate) fn end_write() -> i32;
    pub(crate) fn commit_changes() -> i32;
    pub(crate) fn allocate_page(ino: i64, index: i64) -> i64;
    pub(crate) fn extend_file(ino: i64, end: i64, now: i64) -> i32;
    pub(crate) fn sync_db_image() -> i32;
    pub(crate) fn lookup(parent: i64, name: *const u8, len: i32) -> i64;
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

pub(crate) fn write_at(offset: u64, data: &[u8]) -> Option<()> {
    if unsafe { RAM_LIMIT } != 0 {
        unsafe { ram(offset, data.len())?.copy_from_nonoverlapping(data.as_ptr(), data.len()) }
        return Some(())
    }
    unsafe { UNFLUSHED = true; }
    unsafe { (*(&raw mut DEVICE)).as_mut()? }.write(offset, data)
}

#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn storage_write(offset: u64, src: *const u8, n: i32) -> i32 {
    let data = unsafe { core::slice::from_raw_parts(src, n as usize) };
    write_at(offset, data).is_some() as i32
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
            let mut zeroed = [0; PAGE as usize];
            zeroed[within..within + count].copy_from_slice(chunk);
            write_at(unsafe { data_offset(fresh) }, &zeroed)?;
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
