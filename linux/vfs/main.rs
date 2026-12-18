#![no_std]
#![no_main]
// The Linux VFS file server (files.nano): an EL0 endpoint in the Linux
// chain that owns descriptors, mounts and path resolution. It keeps DiskFS
// volumes and tmpfs in its own process through the diskfs/ storage library.
#![allow(dead_code)]
#[path = "../../limits.rs"]
mod limits;
#[path = "../handoff.rs"]
mod handoff;
#[path = "../../guest/server.rs"]
mod abi;
#[path = "../../guest/block.rs"]
mod block;
#[path = "../../diskfs/storage.rs"]
mod storage;
#[path = "../../diskfs/volume.rs"]
mod volume;
#[path = "../../nanofs/mod.rs"]
mod nanofs;
use storage::*;
use volume::*;
mod vfs;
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

#[unsafe(no_mangle)]
extern "C" fn user_main() -> ! { vfs::run() }
