#![no_std]
#![no_main]
// The private DiskFS worker (disk.nano): one volume on a virtio-blk device,
// served to the host's --disk-el0 client or to a single probe client.
#[allow(dead_code)]
#[path = "../guest/user.rs"]
mod user;
use user::{HOST, MESSAGE_LIMIT, receive, send};
#[path = "../guest/block.rs"]
mod block;
#[path = "../limits.rs"]
mod limits;
mod storage;
mod volume;
use storage::*;
use volume::*;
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

#[unsafe(no_mangle)]
extern "C" fn user_main(host_client: usize) -> usize {
    let Some(disk) = (unsafe { block::Disk::open() }) else { return 1 };
    let writable = disk.writable;
    unsafe { DEVICE = Some(disk); }
    let mounted = unsafe { mount_db(writable as i32) } != 0;
    if host_client == 1 { return serve(mounted, writable) }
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

// The --disk-el0 host protocol: 48-byte requests on the bulk window.
pub fn serve(mounted: bool, writable: bool) -> usize {
    let mut volume = Volume { files: [File::default(); FILES], writable, quota:None };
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
