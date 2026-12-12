#![no_std]
#![no_main]
#![cfg_attr(fileserver, allow(dead_code))]
#[cfg(fileserver)]
#[path = "../supervisor/abi.rs"]
mod abi;
#[cfg(not(fileserver))]
#[allow(dead_code)]
#[path = "../guest/user.rs"]
mod user;

#[cfg(not(fileserver))]
use user::{HOST, MESSAGE_LIMIT, receive, send};
#[path = "../guest/block.rs"]
mod block;
mod service;
use core::arch::global_asm;

global_asm!(r#"
    .section .worker_start,"ax"
    .global worker_start
worker_start:
    ldr x9, =stack_top
    mov sp, x9
    bl user_main
    svc #1
"#);

unsafe extern "C" {
    fn data_offset(page: u64) -> u64;
    fn mount_db(writable: i32) -> i32;
    fn unmount_db() -> i32;
    fn begin_write() -> i32;
    fn abort_write();
    fn end_write() -> i32;
    fn commit_changes() -> i32;
    fn allocate_page(ino: i64, index: i64) -> i64;
    fn extend_file(ino: i64, end: i64, now: i64) -> i32;
    fn sync_db_image() -> i32;
    fn lookup(parent: i64, name: *const u8, len: i32) -> i64;
    fn file_size(ino: i64) -> i64;
    fn dev_page(ino: i64, page: i64) -> i64;
}

// Single-threaded worker. Each SQLite callback borrows the driver for one
// operation, never across a call back into SQLite.
static mut DEVICE: Option<block::Disk> = None;

const RAM_PAGES: i64 = (256 << 20) / PAGE as i64;
static mut RAM_LIMIT: u64 = 0;
// Whether the device has writes that no flush has covered yet.
static mut UNFLUSHED: bool = false;

fn ram(offset: u64, len: usize) -> Option<*mut u8> {
    (offset.checked_add(len as u64)? <= unsafe { RAM_LIMIT })
        .then(|| (0x8000_0000 + offset) as *mut u8)
}

fn read_at(offset: u64, out: &mut [u8]) -> Option<usize> {
    if unsafe { RAM_LIMIT } != 0 {
        unsafe { out.copy_from_slice(core::slice::from_raw_parts(ram(offset, out.len())?, out.len())) }
        return Some(out.len())
    }
    let disk = unsafe { (*(&raw mut DEVICE)).as_mut()? };
    out.copy_from_slice(disk.read(offset, out.len())?);
    Some(out.len())
}

#[unsafe(no_mangle)]
unsafe extern "C" fn storage_read(offset: u64, dst: *mut u8, n: i32) -> i32 {
    // The C destination can contain uninitialized bytes.
    let Some(disk) = (unsafe { (*(&raw mut DEVICE)).as_mut() }) else { return -1 };
    let Some(data) = disk.read(offset, n as usize) else { return -1 };
    unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), dst, data.len()); }
    n
}

fn write_at(offset: u64, data: &[u8]) -> Option<()> {
    if unsafe { RAM_LIMIT } != 0 {
        unsafe { ram(offset, data.len())?.copy_from_nonoverlapping(data.as_ptr(), data.len()) }
        return Some(())
    }
    unsafe { UNFLUSHED = true; }
    unsafe { (*(&raw mut DEVICE)).as_mut()? }.write(offset, data)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn storage_write(offset: u64, src: *const u8, n: i32) -> i32 {
    let data = unsafe { core::slice::from_raw_parts(src, n as usize) };
    write_at(offset, data).is_some() as i32
}

#[unsafe(no_mangle)]
extern "C" fn storage_flush() -> i32 {
    if unsafe { RAM_LIMIT != 0 || !UNFLUSHED } { return 1 }
    let done = unsafe { (*(&raw mut DEVICE)).as_mut() }.and_then(|disk| disk.flush()).is_some();
    if done { unsafe { UNFLUSHED = false; } }
    done as i32
}

const PAGE: u64 = 16384;

fn read_file(ino: i64, mut offset: u64, out: &mut [u8]) -> Option<usize> {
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
fn write_file(ino: i64, mut offset: u64, now: i64, mut data: &[u8]) -> Option<bool> {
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

// Single-client probe protocol. Lookup takes a parent and a single name.
// Read takes an inode and an offset. The first reply byte is a status.
fn handle(req: &[u8], out: &mut [u8]) -> Option<usize> {
    let ino = i64::from_le_bytes(req.get(1..9)?.try_into().ok()?);
    match req[0] {
        1 => {
            let name = &req[9..];
            let node = unsafe { lookup(ino, name.as_ptr(), name.len() as i32) };
            out[..8].copy_from_slice(&node.to_le_bytes());
            Some(8)
        }
        2 => read_file(ino, u64::from_le_bytes(req[9..].try_into().ok()?), out),
        3 => {
            let offset = u64::from_le_bytes(req.get(9..17)?.try_into().ok()?);
            let now = i64::from_le_bytes(req.get(17..25)?.try_into().ok()?);
            // Each probe write is durable: data, then its metadata.
            if unsafe { begin_write() } == 0 { return None }
            let result = write_file(ino, offset, now, &req[25..]).filter(|_| unsafe {
                end_write() != 0 && storage_flush() != 0 && commit_changes() != 0
            });
            if result.is_none() { unsafe { abort_write(); } }
            result.map(|_| 0)
        }
        4 => (unsafe { sync_db_image() } != 0).then_some(0),
        _ => None,
    }
}

#[cfg(fileserver)]
#[unsafe(no_mangle)]
extern "C" fn user_main() -> ! { service::linux::run() }

#[cfg(not(fileserver))]
#[unsafe(no_mangle)]
extern "C" fn user_main(host_client: usize) -> usize {
    let Some(disk) = (unsafe { block::Disk::open() }) else { return 1 };
    let writable = disk.writable;
    unsafe { DEVICE = Some(disk); }
    let mounted = unsafe { mount_db(writable as i32) } != 0;
    if host_client == 1 { return service::serve(mounted, writable) }
    if !mounted { return 1 }
    let mut buf = [0; MESSAGE_LIMIT];
    let (client, mut req) = receive(&mut buf);
    if client == HOST { return 1 }
    while !req.is_empty() {
        let mut reply = [0; MESSAGE_LIMIT];
        let n = handle(req, &mut reply[1..]).unwrap_or_else(|| { reply[0] = 1; 0 });
        if send(client, &reply[..=n]).is_err() { return 2 }
        let (sender, next) = receive(&mut buf);
        if sender != client { return 3 }
        req = next;
    }
    (unsafe { unmount_db() } == 0) as usize
}
