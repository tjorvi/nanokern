// Linux without the host service (--no-linux-service). The personality's
// chain ends at this server, so it answers every call, the check that starts
// an app and its faults included. It loads static executables that the
// runner put in its window of host memory (runner/LinuxEL0.swift), and ones
// on the guest VFS's volumes, whose pages the VFS stages for execve, with
// their PT_INTERP loader when they are dynamically linked. The loader maps
// libraries with mmap of guest files, whose pages the VFS stages too. The
// kernel backs its clients' memory: MAP asks for fresh pages, FILL copies
// bytes from this server into them, and UNMAP gives them back. There is one
// console.
use crate::abi::{self, Message, Request};
use crate::load::{self, map, File, Loaded, PAGE, PROTECT, RESERVED, STACK_PAGES, STACK_TOP, UNMAP};
use core::arch::{asm, global_asm};

// The window in the server's address space (el0WindowAddress in the runner).
const WINDOW: usize = 0x10_0000_0000;
const MMAP_BASE: usize = 0x20_0000_0000;
// The program break grows from here, as with the host service, clear of the
// kernel's own ranges below.
const BRK_BASE: usize = 0x10_0000_0000;

// Pseudo calls (kernel/chain/calls.rs).
const CHECK: usize = 0x1000;
const FAULTED: usize = 0x1001;
// Completion operations (kernel/chain/supervisor.rs), besides the loader's.
const KILL: usize = 8;
const CONTEXT: usize = 10;
const NOTIFY_SECOND: usize = 12;

// The guest VFS's staging pages and the handoff word it forwards a staged
// call with (linux/vfs/vfs.rs and linux/vfs/route.rs; Python's copy is in
// linux/service/fs/proxy.py). Its grant and this server's window are the
// same host pages.
const SLOT_OFFSET: usize = 0x1100_0000;
const SLOT_SIZE: usize = 16384;
const HEAD: usize = 256;
const RUNS: usize = 240;
const STAGE_EXEC: i64 = 4;
const STAGE_MAP: i64 = 8;
const TAG: usize = 0x5646;
// The notice that lets the VFS drop its hold on the staged pages.
const NOTE_RELEASE: usize = 6;

const ENOEXEC: usize = (-8isize) as usize;
const EBADF: usize = (-9isize) as usize;
const EAGAIN: usize = (-11isize) as usize;
const E2BIG: usize = (-7isize) as usize;
const ENOENT: usize = (-2isize) as usize;
const ELIBBAD: usize = (-80isize) as usize;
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
static mut GROUPS: [Group; 16] = [Group { id: 0, brk_start: 0, brk: 0, brk_mapped: 0, mmap_next: 0 }; 16];

fn word(address: usize) -> usize { unsafe { (address as *const usize).read_unaligned() } }
fn page_up(n: usize) -> usize { n.next_multiple_of(PAGE) }

fn group(id: usize) -> Option<&'static mut Group> {
    let groups = unsafe { &mut *(&raw mut GROUPS) };
    if let Some(i) = groups.iter().position(|g| g.id == id) { return Some(&mut groups[i]) }
    let g = groups.iter_mut().find(|g| g.id == 0)?;
    *g = Group { id, brk_start: 0, brk: 0, brk_mapped: 0, mmap_next: MMAP_BASE };
    Some(g)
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
    let [a, b, c, d, _, f] = req.args;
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
        221 => return execve(req, a, b, c),
        281 => return execve(req, b, c, d), // execveat: the VFS resolved dirfd and flags.
        174..=177 => 0, // getuid, geteuid, getgid, getegid
        214 => return brk(req, a),
        215 => return token.reply_and_receive(0, &[[UNMAP, a, b.div_ceil(PAGE), 0]]),
        222 => return mmap(req, a, b, c, d, f),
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

// The kernel answers -ENOMEM in place of the result if the pages run out.
fn brk(req: Request, address: usize) -> Message {
    let Some(g) = group(req.group) else { return req.token.reply_and_receive(ENOMEM, &[]) };
    if address < g.brk_start || address > MMAP_BASE { return req.token.reply_and_receive(g.brk, &[]) }
    let end = page_up(address);
    let op = if end > g.brk_mapped {
        map(g.brk_mapped, (end - g.brk_mapped) / PAGE, 6)
    } else {
        [UNMAP, end, (g.brk_mapped - end) / PAGE, 0]
    };
    g.brk_mapped = end;
    g.brk = address;
    req.token.reply_and_receive(address, &[op])
}

// A guest file's mapping arrives with its pages staged, from the offset on
// and as many bytes as the file has there. Private mappings get a copy.
// Shared ones get one too while nothing can write through them: no
// writable shared mappings yet.
fn mmap(req: Request, address: usize, len: usize, prot: usize, flags: usize, offset: usize) -> Message {
    let token = req.token;
    let slot = if flags & 0x20 != 0 { None } else {
        match staged(req.handoff, STAGE_MAP) {
            Ok(slot) => Some(slot),
            Err(_) => return token.reply_and_receive(ENODEV, &[]), // A host file: the console.
        }
    };
    let release = slot.map(|slot| [NOTIFY_SECOND | 1 << 32, NOTE_RELEASE, word(slot + 48), 0]);
    let fail = |error: usize| token.reply_and_receive(error, release.as_slice());
    if slot.is_some() && matches!(flags & 3, 1 | 3) && prot & 2 != 0 { return fail(ENODEV) }
    if len == 0 || offset % PAGE != 0 { return fail(EINVAL) }
    let Some(g) = group(req.group) else { return fail(ENOMEM) };
    let pages = len.div_ceil(PAGE);
    let va = if flags & 0x10 != 0 { // MAP_FIXED
        if address % PAGE != 0 { return fail(EINVAL) }
        let Some(top) = address.checked_add(pages * PAGE).filter(|&top| top <= STACK_TOP - STACK_PAGES * PAGE) else {
            return fail(ENOMEM)
        };
        if RESERVED.iter().any(|&(low, high)| address < high && low < top) { return fail(ENOMEM) }
        address
    } else {
        let va = g.mmap_next;
        g.mmap_next += (pages + 1) * PAGE; // Leave a guard page.
        va
    };
    let Some(slot) = slot else {
        if prot == 0 { return token.reply_and_receive(va, &[]) }
        return token.reply_and_receive(va, &[map(va, pages, protection(prot))])
    };
    let (ops, data) = (ops(), file());
    ops.n = 0;
    staged_file(data, slot, 0, word(slot + 56), word(slot + 64));
    if ops.push(map(va, pages, protection(prot))).is_err() || data.fill(ops, va, 0, data.size).is_err()
        || ops.push(release.unwrap()).is_err() {
        return fail(ENOMEM)
    }
    token.reply_and_receive(va, &ops.list[..ops.n])
}

// The staging slot of a call the guest VFS staged as `kind`. Err(ENOENT)
// when it staged nothing, Err(EAGAIN) when the slot holds another call.
fn staged(handoff: usize, kind: i64) -> Result<usize, usize> {
    let c = handoff;
    if c >> 48 != TAG || c >> 47 & 1 == 0 { return Err(ENOENT) }
    let slot = WINDOW + SLOT_OFFSET + (c & 4095) * SLOT_SIZE;
    let head = unsafe { &*(slot as *const [i64; 32]) };
    if head[15] as u32 as usize != c >> 12 & 0xffff_ffff || head[0] & kind == 0 { return Err(EAGAIN) }
    Ok(slot)
}

// A file of `size` bytes in the slot's runs [first, first + count).
fn staged_file(file: &mut File, slot: usize, first: usize, size: usize, count: usize) -> bool {
    file.reset(size);
    (first..first + count).all(|i| {
        let run = slot + HEAD + 16 * i;
        first + count <= RUNS && file.add(WINDOW + word(run), word(run + 8) * PAGE)
    })
}


// Where an app named by a guest path starts: it calls execve(path, argv,
// envp) with the words below its stack, so the guest VFS finds and stages
// the program as for any exec. If that fails it writes the message those
// words name to stderr and exits with status 127. Its page goes away with
// the rest of the stub's address space.
global_asm!(r#"
    .section .text.exec_stub,"ax"
    .balign 4
    .global exec_stub
exec_stub:
    ldp x0, x1, [sp]
    ldr x2, [sp, #16]
    mov x8, #221
    svc #0
    mov x0, #2
    ldp x1, x2, [sp, #24]
    mov x8, #64
    svc #0
    mov x0, #127
    mov x8, #94
    svc #0
    .global exec_stub_end
exec_stub_end:
"#);
unsafe extern "C" {
    static exec_stub: u8;
    static exec_stub_end: u8;
}
const STUB: usize = 0x10_0000;

static mut FILE: File = File::new(0);
static mut INTERP: File = File::new(0);

fn ops() -> &'static mut load::Ops { unsafe { &mut *(&raw mut load::OPS) } }
fn strings() -> &'static mut load::Strings { unsafe { &mut *(&raw mut load::STRINGS) } }
fn file() -> &'static mut File { unsafe { &mut *(&raw mut FILE) } }
fn interp() -> &'static mut File { unsafe { &mut *(&raw mut INTERP) } }

// The first check of an app the kernel launched: x0 is its catalog name
// address, which the runner's table maps to its file or guest path, its
// arguments and its environment.
fn launch(req: Request) -> Message {
    let kill = |token: abi::Token| token.reply_and_receive(0, &[[KILL, 9, 0, 0]]);
    let count = word(WINDOW);
    let Some(entry) = (0..count).map(|i| WINDOW + 16 + 80 * i).find(|&e| word(e) == req.args[0]) else {
        return kill(req.token)
    };
    let [file_at, size, args, args_size, argc, env, env_size, envc, flags] =
        [1, 2, 3, 4, 5, 6, 7, 8, 9].map(|i| word(entry + 8 * i));
    let window = |offset: usize, len: usize| unsafe { core::slice::from_raw_parts((WINDOW + offset) as *const u8, len) };
    let (ops, strings) = (ops(), strings());
    ops.n = 1; // ops[0] becomes the exec once the stack is built.
    strings.clear();
    if !strings.block(window(args, args_size), argc) || !strings.block(window(env, env_size), envc) {
        return kill(req.token)
    }
    let guest = flags & 1 != 0;
    let program = if guest {
        let path = window(file_at, size);
        if !strings.add(&[path]) || !strings.add(&[b"nano: cannot execute ", path, b"\n"]) { return kill(req.token) }
        Loaded { entry: STUB, phdr: 0, phnum: 0, end: STUB + PAGE, interp: false, bias: 0 }
    } else {
        let image = file();
        image.reset(size);
        image.add(WINDOW + file_at, size);
        match load::load(image, ops, load::PIE_BASE) {
            Ok(program) if program.interp => {
                abi::log(b"nano: dynamically linked programs run from guest volumes\n");
                return kill(req.token)
            }
            Ok(program) => program,
            Err(why) => {
                abi::log(b"nano: ");
                abi::log(why);
                abi::log(b"\n");
                return kill(req.token)
            }
        }
    };
    let below = if guest { 5 } else { 0 };
    let execfn = if guest { argc + envc } else { 0 };
    let Some((stack, pointers)) = load::stack(ops, strings, argc, envc, &program, 0, execfn, req.group, below) else {
        return kill(req.token)
    };
    let mut sp = stack.sp;
    if guest {
        let (code, end) = (&raw const exec_stub as usize, &raw const exec_stub_end as usize);
        let message = pointers[argc + envc + 1];
        let words = [pointers[argc + envc], stack.sp + 8, stack.sp + 8 * (argc + 2), message,
                     size + 22];
        words.iter().enumerate().for_each(|(i, &w)| load::below(&stack, i, w));
        sp = stack.low;
        if ops.push(map(STUB, 1, 5)).is_err() || ops.push(load::fill(STUB, end - code, code)).is_err() {
            return kill(req.token)
        }
    }
    if ops.push([CONTEXT, req.group, req.group, 0]).is_err() || !begin(req.group, program.entry, program.end, sp) {
        return kill(req.token)
    }
    unsafe { ACTIVE = true; }
    req.token.reply_and_receive(0, &ops.list[..ops.n])
}

// execve and execveat. The guest VFS resolved the path and staged the
// file's pages, and its loader's after them if it names one on a guest
// volume; a path no volume holds arrives unstaged.
fn execve(req: Request, path: usize, argv: usize, envp: usize) -> Message {
    let token = req.token;
    let slot = match staged(req.handoff, STAGE_EXEC) {
        Ok(slot) => slot,
        Err(error) => return token.reply_and_receive(error, &[]),
    };
    let [key, size, count] = [6, 7, 8].map(|i| word(slot + 8 * i));
    let [loader_key, loader_size, loader_count] = [26, 27, 28].map(|i| word(slot + 8 * i));
    // The VFS holds the pages until these notices, after the copies.
    let releases = [[NOTIFY_SECOND | 1 << 32, NOTE_RELEASE, key, 0],
                    [NOTIFY_SECOND | 1 << 32, NOTE_RELEASE, loader_key, 0]];
    let releases = &releases[..if loader_count > 0 { 2 } else { 1 }];
    let fail = |error: usize| token.reply_and_receive(error, releases);
    let (image, loader) = (file(), interp());
    if !staged_file(image, slot, 0, size, count) { return fail(ENOEXEC) }
    // Everything the new stack needs comes from the old address space.
    let (ops, strings) = (ops(), strings());
    ops.n = 1;
    strings.clear();
    let too_big = |strings: &load::Strings| fail(if strings.full { E2BIG } else { EFAULT });
    let Some(argc) = strings.read_vector(token, argv) else { return too_big(strings) };
    let Some(envc) = strings.read_vector(token, envp) else { return too_big(strings) };
    if !strings.read(token, path) { return too_big(strings) }
    let Ok(program) = load::load(image, ops, load::PIE_BASE) else { return fail(ENOEXEC) };
    // A dynamically linked program starts in its loader, which finds the
    // program through AT_PHDR and AT_ENTRY and itself through AT_BASE.
    let (entry, base) = if program.interp {
        if loader_count == 0 { return fail(ENOENT) }
        if !staged_file(loader, slot, count, loader_size, loader_count) { return fail(ELIBBAD) }
        match load::load(loader, ops, load::INTERP_BASE) {
            Ok(l) if !l.interp && l.bias != 0 && l.end <= BRK_BASE => (l.entry, l.bias),
            _ => return fail(ELIBBAD),
        }
    } else {
        (program.entry, 0)
    };
    let Some((stack, _)) = load::stack(ops, strings, argc, envc, &program, base, argc + envc, req.group, 0) else {
        return fail(E2BIG)
    };
    if releases.iter().any(|&r| ops.push(r).is_err()) || !begin(req.group, entry, program.end, stack.sp) {
        return fail(ENOEXEC)
    }
    token.reply_and_receive(0, &ops.list[..ops.n])
}

// Starts the group's new program: the exec goes first, and the break
// starts over above it.
fn begin(id: usize, entry: usize, end: usize, sp: usize) -> bool {
    let Some(g) = group(id) else { return false };
    if end > BRK_BASE { return false }
    *g = Group { id, brk_start: BRK_BASE, brk: BRK_BASE, brk_mapped: BRK_BASE, mmap_next: MMAP_BASE };
    ops().list[0] = [load::EXEC, entry, sp, 0];
    true
}
