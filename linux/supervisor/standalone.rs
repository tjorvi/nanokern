// Linux without the host service (--no-linux-service). The personality's
// chain ends at this server, so it answers every call, the check that starts
// an app and its faults included. It loads static executables that the
// runner put in its window of host memory (runner/LinuxEL0.swift) and backs
// their memory from the same window: a page the server fills here is
// installed in a client by its physical address. Memory is never reused,
// and there is one console.
use crate::abi::{self, Message, Request};
use core::arch::asm;

// The window in the server's address space, and where it lies in guest
// physical memory (el0WindowAddress and hostMemoryBase in the runner).
const WINDOW: usize = 0x10_0000_0000;
const PHYSICAL: usize = 0x1_0000_0000;
const WINDOW_END: usize = WINDOW + 32768 * PAGE; // el0WindowPages in runner/LinuxEL0.swift
const PAGE: usize = 16384;
const STACK_TOP: usize = 1 << 47;
const STACK_PAGES: usize = 8;
const MMAP_BASE: usize = 0x20_0000_0000;

// Pseudo calls (kernel/chain/calls.rs).
const CHECK: usize = 0x1000;
const FAULTED: usize = 0x1001;
// Completion operations (kernel/chain/supervisor.rs).
const UNMAP: usize = 1;
const INSTALL: usize = 2;
const PROTECT: usize = 3;
const EXEC: usize = 6;
const KILL: usize = 8;
const CONTEXT: usize = 10;

const EBADF: usize = (-9isize) as usize;
const ENOENT: usize = (-2isize) as usize;
const ENOMEM: usize = (-12isize) as usize;
const EFAULT: usize = (-14isize) as usize;
const ENODEV: usize = (-19isize) as usize;
const EINVAL: usize = (-22isize) as usize;
const ENOTTY: usize = (-25isize) as usize;
const ENOSYS: usize = (-38isize) as usize;

#[derive(Clone, Copy)]
struct Group { id: usize, brk_start: usize, brk: usize, brk_mapped: usize, mmap_next: usize }

// Zero-initialized, so they live in the server's state region.
static mut ACTIVE: bool = false;
static mut NEXT_FREE: usize = 0;
static mut GROUPS: [Group; 16] = [Group { id: 0, brk_start: 0, brk: 0, brk_mapped: 0, mmap_next: 0 }; 16];

fn word(address: usize) -> usize { unsafe { (address as *const usize).read_unaligned() } }
fn half(address: usize) -> usize { unsafe { (address as *const u16).read_unaligned() as usize } }
fn page_up(n: usize) -> usize { n.next_multiple_of(PAGE) }

// Zeroed pages from the window. They start zero because nothing reuses them.
fn alloc(pages: usize) -> Option<usize> {
    unsafe {
        if NEXT_FREE == 0 { NEXT_FREE = WINDOW + word(WINDOW + 8); }
        let start = NEXT_FREE;
        let end = start.checked_add(pages.checked_mul(PAGE)?)?;
        if end > WINDOW_END { return None }
        NEXT_FREE = end;
        Some(start)
    }
}

fn group(id: usize) -> Option<&'static mut Group> {
    let groups = unsafe { &mut *(&raw mut GROUPS) };
    if let Some(i) = groups.iter().position(|g| g.id == id) { return Some(&mut groups[i]) }
    let g = groups.iter_mut().find(|g| g.id == 0)?;
    *g = Group { id, brk_start: 0, brk: 0, brk_mapped: 0, mmap_next: MMAP_BASE };
    Some(g)
}

// Maps pages the server filled at `local` into the client at `va`.
fn install(va: usize, pages: usize, flags: usize, local: usize) -> [usize; 4] {
    [INSTALL | flags << 32, va, pages, local - WINDOW + PHYSICAL]
}

// Linux PROT_READ, PROT_WRITE and PROT_EXEC as the kernel's R, W and X bits.
fn protection(prot: usize) -> usize {
    (prot & 1) << 2 | prot & 2 | (prot & 4) >> 2
}

pub fn handle(req: Request) -> Message {
    // In the service's chain the server sees only its routed calls, never a
    // check, so a check is the first sign that it runs alone.
    if req.number == CHECK && req.context == 0 { return launch(req) }
    if !unsafe { ACTIVE } { return req.token.forward_and_receive() }
    let token = req.token;
    let [a, b, c, d, ..] = req.args;
    let result = match req.number {
        CHECK => a, // Nothing to deliver: keep the thread's x0.
        FAULTED => {
            abi::log(b"nano: Linux app faulted\n");
            return token.reply_and_receive(0, &[[KILL, 11, 0, 0]])
        }
        64 => write(&req, a, b, c),
        66 => writev(&req, a, b, c),
        29 => ENOTTY, // ioctl: the console is not a terminal.
        // Path lookups the guest VFS passed on: no volume holds the path.
        // (faccessat, readlinkat, openat, newfstatat, statx, faccessat2)
        48 | 78 | 56 | 79 | 291 | 439 => ENOENT,
        93 | 94 => 0, // exit and exit_group: the kernel ends the thread or group.
        96 | 178 => req.tid, // set_tid_address, gettid
        113 => clock_gettime(&req, b),
        134 | 135 => 0, // rt_sigaction, rt_sigprocmask: no signals yet.
        160 => uname(&req, a),
        174..=177 => 0, // getuid, geteuid, getgid, getegid
        214 => return brk(req, a),
        215 => return token.reply_and_receive(0, &[[UNMAP, a, b.div_ceil(PAGE), 0]]),
        222 => return mmap(req, a, b, c, d),
        226 => return token.reply_and_receive(0, &[[PROTECT | protection(c) << 32, a, b.div_ceil(PAGE), 0]]),
        _ => ENOSYS,
    };
    token.reply_and_receive(result, &[])
}

fn write(req: &Request, fd: usize, address: usize, len: usize) -> usize {
    if fd != 1 && fd != 2 { return EBADF }
    let mut buffer = [0u8; 1024];
    let mut done = 0;
    while done < len {
        let n = (len - done).min(buffer.len());
        if !req.token.read(address + done, &mut buffer[..n]) { return if done == 0 { EFAULT } else { done } }
        abi::log(&buffer[..n]);
        done += n;
    }
    len
}

fn writev(req: &Request, fd: usize, iov: usize, count: usize) -> usize {
    let mut vectors = [0u8; 64 * 16];
    if count > 64 { return EINVAL }
    if !req.token.read(iov, &mut vectors[..count * 16]) { return EFAULT }
    let mut total = 0;
    for i in 0..count {
        let v = vectors.as_ptr() as usize + 16 * i;
        let n = write(req, fd, word(v), word(v + 8));
        if n as isize >= 0 { total += n } else { return if total == 0 { n } else { total } }
    }
    total
}

// Every clock reads the virtual counter. There is no wall-clock offset yet.
fn clock_gettime(req: &Request, address: usize) -> usize {
    let (ticks, hz): (usize, usize);
    unsafe { asm!("isb", "mrs {}, cntvct_el0", "mrs {}, cntfrq_el0", out(reg) ticks, out(reg) hz, options(nostack)); }
    let ns = (ticks as u128 * 1_000_000_000 / hz as u128) as usize;
    let out = [ns / 1_000_000_000, ns % 1_000_000_000];
    let bytes = unsafe { core::slice::from_raw_parts(out.as_ptr().cast::<u8>(), 16) };
    if req.token.write(address, bytes) { 0 } else { EFAULT }
}

// Each field is 65 bytes. Only the bytes up to each terminator are written.
fn uname(req: &Request, address: usize) -> usize {
    let fields: [&[u8]; 6] = [b"Linux\0", b"nano\0", b"6.1.0\0", b"#1\0", b"aarch64\0", b"\0"];
    let ok = (0..6).all(|i| req.token.write(address + 65 * i, fields[i]));
    if ok { 0 } else { EFAULT }
}

fn brk(req: Request, address: usize) -> Message {
    let Some(g) = group(req.group) else { return req.token.reply_and_receive(ENOMEM, &[]) };
    if address <= g.brk_mapped {
        if address >= g.brk_start { g.brk = address; }
        return req.token.reply_and_receive(g.brk, &[]);
    }
    let pages = (page_up(address) - g.brk_mapped) / PAGE;
    let Some(physical) = alloc(pages) else { return req.token.reply_and_receive(g.brk, &[]) };
    let op = install(g.brk_mapped, pages, 6, physical);
    g.brk_mapped = page_up(address);
    g.brk = address;
    req.token.reply_and_receive(address, &[op])
}

fn mmap(req: Request, address: usize, len: usize, prot: usize, flags: usize) -> Message {
    let token = req.token;
    if flags & 0x20 == 0 { return token.reply_and_receive(ENODEV, &[]) } // Only MAP_ANONYMOUS.
    if len == 0 { return token.reply_and_receive(EINVAL, &[]) }
    let Some(g) = group(req.group) else { return token.reply_and_receive(ENOMEM, &[]) };
    let pages = len.div_ceil(PAGE);
    let va = if flags & 0x10 != 0 { // MAP_FIXED
        if address % PAGE != 0 { return token.reply_and_receive(EINVAL, &[]) }
        address
    } else {
        let va = g.mmap_next;
        g.mmap_next += (pages + 1) * PAGE; // Leave a guard page.
        va
    };
    if prot == 0 { return token.reply_and_receive(va, &[]) }
    let Some(physical) = alloc(pages) else { return token.reply_and_receive(ENOMEM, &[]) };
    token.reply_and_receive(va, &[install(va, pages, protection(prot), physical)])
}

// Makes code written through the data side visible to instruction fetch.
fn sync_code(start: usize, len: usize) {
    for line in (start & !63..start + len).step_by(64) {
        unsafe { asm!("dc cvau, {}", in(reg) line, options(nostack)); }
    }
    unsafe { asm!("dsb ish", options(nostack)); }
    for line in (start & !63..start + len).step_by(64) {
        unsafe { asm!("ic ivau, {}", in(reg) line, options(nostack)); }
    }
    unsafe { asm!("dsb ish", "isb", options(nostack)); }
}

// The first check of an app the kernel launched: x0 is its catalog name
// address, which the runner's table maps to its file and arguments.
fn launch(req: Request) -> Message {
    let kill = |token: abi::Token| token.reply_and_receive(0, &[[KILL, 9, 0, 0]]);
    let count = word(WINDOW);
    let Some(entry) = (0..count).map(|i| WINDOW + 16 + 48 * i).find(|&e| word(e) == req.args[0]) else {
        return kill(req.token)
    };
    let [file, size, args, args_size, argc] = [1, 2, 3, 4, 5].map(|i| word(entry + 8 * i));
    let file = WINDOW + file;
    // A static aarch64 executable: ELF64, little-endian, ET_EXEC, EM_AARCH64.
    if size < 64 || word(file) & 0xffff_ffff_ffff != 0x01_01_02_46_4c_45_7f_u64 as usize & 0xffff_ffff_ffff
        || half(file + 16) != 2 || half(file + 18) != 183 {
        abi::log(b"nano: not a static aarch64 executable\n");
        return kill(req.token)
    }
    let (start, phoff, phnum) = (word(file + 24), word(file + 32), half(file + 56));
    if phoff + 56 * phnum > size { return kill(req.token) }

    let mut ops = [[0usize; 4]; 32];
    let mut n = 1; // ops[0] becomes the exec once the stack is built.
    let (mut phdr, mut end) = (0, 0);
    let mut last: Option<(usize, usize, usize)> = None; // Last page: VA, physical, flags.
    for i in 0..phnum {
        let ph = file + phoff + 56 * i;
        if word(ph) as u32 != 1 { continue } // PT_LOAD
        let flags = word(ph) >> 32 & 7;
        let [offset, va, _, filesz, memsz] = [8, 16, 24, 32, 40].map(|o| word(ph + o));
        if filesz > memsz || offset + filesz > size || n == ops.len() - 2 { return kill(req.token) }
        let first = va & !(PAGE - 1);
        let pages = (page_up(va + memsz) - first) / PAGE;
        let Some(physical) = alloc(pages) else { return kill(req.token) };
        let mut merged = flags;
        // Segments sharing a page share its contents and permissions.
        if let Some((page, previous, f)) = last && page == first {
            unsafe { core::ptr::copy_nonoverlapping(previous as *const u8, physical as *mut u8, PAGE); }
            merged |= f;
        }
        unsafe { core::ptr::copy_nonoverlapping((file + offset) as *const u8, (physical + va - first) as *mut u8, filesz); }
        if merged & 1 != 0 { sync_code(physical, pages * PAGE); }
        ops[n] = install(first, pages, merged, physical);
        n += 1;
        last = Some((first + (pages - 1) * PAGE, physical + (pages - 1) * PAGE, merged));
        if (offset..offset + filesz).contains(&phoff) { phdr = va + phoff - offset; }
        end = end.max(va + memsz);
    }

    // The initial stack: argc, argv, an empty environment and the auxiliary
    // vector, with the argument strings and AT_RANDOM's bytes above them.
    let Some(stack) = alloc(STACK_PAGES) else { return kill(req.token) };
    let base = STACK_TOP - STACK_PAGES * PAGE;
    let at = |va: usize| stack + va - base;
    let strings = (STACK_TOP - args_size - 16) & !15;
    unsafe { core::ptr::copy_nonoverlapping((WINDOW + args) as *const u8, at(strings) as *mut u8, args_size); }
    let random = strings - 16;
    let ticks: usize;
    unsafe { asm!("mrs {}, cntvct_el0", out(reg) ticks, options(nostack)); }
    unsafe { (at(random) as *mut [usize; 2]).write([ticks.rotate_left(17) ^ req.group, ticks]); }
    let auxv = [3, phdr, 4, 56, 5, phnum, 6, PAGE, 9, start, 11, 0, 12, 0, 13, 0, 14, 0, 23, 0, 25, random, 0, 0];
    let words = 1 + argc + 1 + 1 + auxv.len();
    if argc > 64 || words * 8 + 32 + args_size > STACK_PAGES * PAGE { return kill(req.token) }
    let sp = (random - words * 8) & !15;
    let mut cursor = sp;
    let mut push = |value: usize| { unsafe { (at(cursor) as *mut usize).write(value); } cursor += 8; };
    push(argc);
    let mut string = strings;
    for _ in 0..argc {
        push(string);
        while unsafe { *(at(string) as *const u8) } != 0 { string += 1; }
        string += 1;
    }
    push(0); // argv
    push(0); // envp
    auxv.iter().for_each(|&w| push(w));

    ops[0] = [EXEC, start, sp, 0];
    ops[n] = install(base, STACK_PAGES, 6, stack);
    ops[n + 1] = [CONTEXT, req.group, req.group, 0]; // getpid answers the group.
    let Some(g) = group(req.group) else { return kill(req.token) };
    let heap = page_up(end);
    *g = Group { id: req.group, brk_start: heap, brk: heap, brk_mapped: heap, mmap_next: MMAP_BASE };
    unsafe { ACTIVE = true; }
    req.token.reply_and_receive(0, &ops[..n + 2])
}
