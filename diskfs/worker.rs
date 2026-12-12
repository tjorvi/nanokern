#![no_std]
#![no_main]
#[allow(dead_code)]
#[path = "../guest/user.rs"]
mod user;

use user::{HOST, MESSAGE_LIMIT, receive, receive_timeout, send};
use core::arch::global_asm;

global_asm!(r#"
    .section .worker_start,"ax"
    .global worker_start
worker_start:
    ldr x9, =stack_top
    mov sp, x9
    b _start
"#);

unsafe extern "C" {
    fn mount_db() -> i32;
    fn lookup(parent: i64, name: *const u8, len: i32) -> i64;
    fn file_size(ino: i64) -> i64;
    fn dev_page(ino: i64, page: i64) -> i64;
}

// One outstanding storage request. Count zero asks for the size. Only a
// single client may use this prototype, waiting for each reply before sending.
fn storage(file: u8, offset: u64, count: usize, buf: &mut [u8; MESSAGE_LIMIT]) -> Option<&[u8]> {
    let mut req = [file; 11];
    req[1..9].copy_from_slice(&offset.to_le_bytes());
    req[9..].copy_from_slice(&(count as u16).to_le_bytes());
    send(HOST, &req).ok()?;
    let (from, bytes) = receive_timeout(buf, 2000)?;
    (from == HOST).then_some(bytes)
}

#[unsafe(no_mangle)]
extern "C" fn storage_size(file: u8) -> i64 {
    storage(file, 0, 0, &mut [0; MESSAGE_LIMIT])
        .and_then(|b| b.try_into().ok()).map(i64::from_le_bytes).unwrap_or(-1)
}

fn read_at(file: u8, offset: u64, out: &mut [u8]) -> Option<usize> {
    let mut done = 0;
    for dst in out.chunks_mut(MESSAGE_LIMIT) {
        let mut buf = [0; MESSAGE_LIMIT];
        let bytes = storage(file, offset.checked_add(done as u64)?, dst.len(), &mut buf)?;
        dst.get_mut(..bytes.len())?.copy_from_slice(bytes);
        done += bytes.len();
        if bytes.len() < dst.len() { break }
    }
    Some(done)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn storage_read(file: u8, offset: u64, dst: *mut u8, n: i32) -> i32 {
    // SQLite supplies a writable buffer of n bytes to xRead.
    let out = unsafe { core::slice::from_raw_parts_mut(dst, n as usize) };
    read_at(file, offset, out).map_or(-1, |n| n as i32)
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
                let base = u64::try_from(page).ok()?.checked_mul(PAGE)?;
                if read_at(1, base + within, chunk)? != count { return None }
            }
        }
        offset += count as u64;
        rest = tail;
    }
    Some(len)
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
        _ => None,
    }
}

#[unsafe(no_mangle)]
extern "C" fn user_main() -> usize {
    let mut buf = [0; MESSAGE_LIMIT];
    let (client, mut req) = receive(&mut buf);
    if client == HOST || unsafe { mount_db() } == 0 { return 1 }
    while !req.is_empty() {
        let mut reply = [0; MESSAGE_LIMIT];
        let n = handle(req, &mut reply[1..]).unwrap_or_else(|| { reply[0] = 1; 0 });
        if send(client, &reply[..=n]).is_err() { return 2 }
        let (sender, next) = receive(&mut buf);
        if sender != client { return 3 }
        req = next;
    }
    0
}
