#![no_std]
#![no_main]
// The Linux VFS file server (files.nano): an EL0 endpoint in the Linux
// chain that owns descriptors, mounts and path resolution. It serves NanoFS
// volumes and in-memory tmpfs (backed by RAM NanoFS) directly in this process.
#![allow(dead_code)]
#[path = "../../../nanokern/limits.rs"]
mod limits;
#[path = "../network_routes.rs"]
mod routes;
#[path = "../handoff.rs"]
mod handoff;
#[path = "../../../nanokern/guest/server.rs"]
mod abi;
mod ops;
#[path = "../../../nanofs/mod.rs"]
mod nanofs;
use ops::*;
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
extern "C" fn user_main(_endpoint:usize) -> ! { #[cfg(feature="internet")] {vfs::network_run(_endpoint)} #[cfg(not(feature="internet"))] {vfs::run()} }
