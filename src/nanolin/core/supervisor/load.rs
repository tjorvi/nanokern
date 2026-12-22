// Loading an aarch64 executable, and any dynamic loader it names, into a
// client, for the EL0 server that runs Linux without the host service. A
// file is a list of runs of bytes this server can read: one run in the
// runner's window, or the guest VFS's page cache, which this server sees
// through the same host pages.
// The result is completion operations: the kernel maps fresh pages and
// copies the file's bytes and the new stack into them.
use crate::abi::Token;
use crate::areas::{self, Area};
use core::ptr::copy_nonoverlapping;

pub const PAGE: usize = 16384;
pub const STACK_TOP: usize = 1 << 47;
// 8 MiB, Linux's default RLIMIT_STACK, reserved up front: nothing grows it.
pub use crate::limits::processes::STACK_PAGES;
// The vDSO's page, right below the stack's, and what linux/vdso/vdso.ld fixes
// in it: the signal return trampoline, then two words the loader fills in.
pub const VDSO: usize = STACK_TOP - (STACK_PAGES + 1) * PAGE;
pub const TRAMPOLINE: usize = VDSO + 0x1000;
const VDSO_CLOCK: usize = 0x1010;
static VDSO_IMAGE: &[u8] = include_bytes!(env!("VDSO"));
const _: () = assert!(include_bytes!(env!("VDSO")).len() <= PAGE);
// Where a position-independent executable's lowest page goes, and its
// PT_INTERP loader's, as the service's loader puts them: below the program
// break, far enough apart for either to grow to 16 GiB.
pub const PIE_BASE: usize = 0x4_0000_0000;
pub const INTERP_BASE: usize = 0x8_0000_0000;
// Ranges no process can map (SPEC.md): MMIO, the kernel's RAM, the host window.
pub const RESERVED: [(usize, usize); 4] = [(0x4000_0000, 0x5000_0000), (0x7000_0000, 0x7600_0000),
                                           (0x1_0000_0000, 0x3_0000_0000), (0xc_0000_0000, 0x10_0000_0000)];

// Completion operations (kernel/chain/supervisor.rs).
pub const UNMAP: usize = 1;
pub const MAP: usize = 2;
pub const PROTECT: usize = 3;
pub const EXEC: usize = 6;
pub const FILL: usize = 7;
const RESERVE: usize = 16;
pub const REMAP: usize = 17;

// Fresh zeroed pages in the client at `va`.
pub fn map(va: usize, pages: usize, flags: usize) -> [usize; 4] { [MAP | flags << 32, va, pages, 0] }

// The same, but past the first few pages a process asks for at once they
// get their memory when it first touches them.
pub fn reserve(va: usize, pages: usize, flags: usize) -> [usize; 4] {
    let op = if pages > crate::limits::memory::EAGER_PAGES { RESERVE } else { MAP };
    [op | flags << 32, va, pages, 0]
}

// Copies `len` bytes from this server's `from` into the client at `va`.
pub fn fill(va: usize, len: usize, from: usize) -> [usize; 4] { [FILL, va, len, from] }

fn page_up(n: usize) -> usize { n.next_multiple_of(PAGE) }

// The operations of one completion, which holds up to 511.
pub struct Ops { pub list: [[usize; 4]; 500], pub n: usize }
impl Ops {
    pub fn push(&mut self, op: [usize; 4]) -> Result<(), &'static [u8]> {
        if self.n == self.list.len() { return Err(b"too many pieces") }
        self.list[self.n] = op;
        self.n += 1;
        Ok(())
    }
}
// Too big for the server's one stack page.
pub static mut OPS: Ops = Ops { list: [[0; 4]; 500], n: 0 };

const RUNS: usize = 240;

pub struct File { runs: [(usize, usize, usize); RUNS], n: usize, end: usize, pub size: usize, pub object: u16 }

impl File {
    pub const fn new(size: usize) -> File { File { runs: [(0, 0, 0); RUNS], n: 0, end: 0, size, object: 0 } }

    pub fn reset(&mut self, size: usize) { self.n = 0; self.end = 0; self.size = size; self.object = 0; }

    pub fn add(&mut self, address: usize, len: usize) -> bool {
        let offset = self.end;
        if !self.add_at(offset, address, len) { return false }
        self.end = offset + len;
        true
    }

    pub fn add_at(&mut self, offset: usize, address: usize, len: usize) -> bool {
        if self.n == RUNS { return false }
        self.runs[self.n] = (offset, address, len);
        self.n += 1;
        true
    }

    // The address of byte `offset` and how many bytes follow it in its run.
    fn piece(&self, offset: usize) -> Option<(usize, usize)> {
        for &(base, address, len) in &self.runs[..self.n] {
            if offset >= base && offset < base + len { return Some((address + offset - base, base + len - offset)) }
        }
        None
    }

    fn copy(&self, offset: usize, out: &mut [u8]) -> bool {
        if offset.checked_add(out.len()).is_none_or(|end| end > self.size) { return false }
        let mut done = 0;
        while done < out.len() {
            let Some((address, n)) = self.piece(offset + done) else { return false };
            let n = n.min(out.len() - done);
            unsafe { copy_nonoverlapping(address as *const u8, out[done..].as_mut_ptr(), n); }
            done += n;
        }
        true
    }

    // Copies file bytes [offset, offset + len) to the client at `va`.
    pub fn fill(&self, ops: &mut Ops, va: usize, offset: usize, len: usize) -> Result<(), &'static [u8]> {
        let mut done = 0;
        while done < len {
            let (address, n) = self.piece(offset + done).ok_or(b"truncated file".as_slice())?;
            let n = n.min(len - done);
            ops.push(fill(va + done, n, address))?;
            done += n;
        }
        Ok(())
    }
}

// `interp` says the file names a loader (PT_INTERP) to start it, `bias`
// how far a position-independent file moved.
pub struct Loaded { pub entry: usize, pub phdr: usize, pub phnum: usize, pub end: usize, pub interp: bool, pub bias: usize }

fn u16_at(b: &[u8], at: usize) -> usize { u16::from_le_bytes([b[at], b[at + 1]]) as usize }
fn u32_at(b: &[u8], at: usize) -> usize { u32::from_le_bytes(b[at..at + 4].try_into().unwrap()) as usize }
fn u64_at(b: &[u8], at: usize) -> usize { u64::from_le_bytes(b[at..at + 8].try_into().unwrap()) as usize }

const PHDRS: usize = 64;
static mut HEADERS: [u8; PHDRS * 56] = [0; PHDRS * 56];

// Appends the operations that map and fill the file's segments. A
// position-independent one moves its lowest page to `base`. The segments
// are recorded as the staged program's, mapped from the file `name`.
pub fn load(file: &File, ops: &mut Ops, base: usize, name: u16) -> Result<Loaded, &'static [u8]> {
    let mut eh = [0u8; 64];
    // ELF64, little-endian, version 1, EM_AARCH64, ET_EXEC or ET_DYN.
    if !file.copy(0, &mut eh) || eh[..7] != [0x7f, b'E', b'L', b'F', 2, 1, 1] || u16_at(&eh, 18) != 183 {
        return Err(b"not an aarch64 executable")
    }
    let kind = u16_at(&eh, 16);
    if kind != 2 && kind != 3 { return Err(b"not an executable") }
    let (entry, phoff, phentsize, phnum) = (u64_at(&eh, 24), u64_at(&eh, 32), u16_at(&eh, 54), u16_at(&eh, 56));
    if phentsize != 56 || phnum == 0 || phnum > PHDRS { return Err(b"bad program headers") }
    let headers = unsafe { &mut (&mut *(&raw mut HEADERS))[..56 * phnum] };
    if !file.copy(phoff, headers) { return Err(b"bad program headers") }
    let ph = |i: usize| &headers[56 * i..56 * i + 56];
    let loads = || (0..phnum).map(ph).filter(|h| u32_at(h, 0) == 1);
    let interp = (0..phnum).any(|i| u32_at(ph(i), 0) == 3);
    let low = loads().map(|h| u64_at(h, 16)).min().ok_or(b"nothing to load".as_slice())?;
    let bias = if kind == 3 { base.wrapping_sub(low & !(PAGE - 1)) } else { 0 };

    let (mut phdr, mut end) = (0, 0);
    let mut last: Option<(usize, usize, bool)> = None; // The last mapped page, its flags, and whether it is shared.
    for h in loads() {
        let flags = u32_at(h, 4) & 7;
        let [offset, va, filesz, memsz] = [8, 16, 32, 40].map(|o| u64_at(h, o));
        let va = va.wrapping_add(bias); // At or above `base`: va is at least low.
        let top = va.checked_add(memsz).map(page_up).ok_or(b"bad segment".as_slice())?;
        if filesz > memsz || offset.checked_add(filesz).is_none_or(|e| e > file.size) || memsz == 0
            || va < PAGE || top > VDSO
            || RESERVED.iter().any(|&(l, r)| va < r && l < top) {
            return Err(b"bad segment")
        }
        let first = va & !(PAGE - 1);
        let mut from = first;
        let mut first_flags = flags;
        // Segments sharing a page share its contents and permissions.
        if let Some((page, f, shared)) = last && page == first {
            if shared { return Err(b"overlapping segment") }
            first_flags |= f;
            ops.push([PROTECT | first_flags << 32, first, 1, 0])?;
            let access = (first_flags & 1) << 2 | first_flags & 2 | (first_flags & 4) >> 2;
            areas::protect(*areas::staged(), first, first + PAGE, access as u16, |_| ());
            from += PAGE;
        }
        let access = ((flags & 1) << 2 | flags & 2 | (flags & 4) >> 2) as u16;
        let share_start = if va > from { page_up(va) } else { from };
        let share_end = (va + filesz) & !(PAGE - 1);
        if file.object != 0 && flags & 2 == 0 && va % PAGE == offset % PAGE && share_end > share_start {
            if share_start > from {
                ops.push(map(from, (share_start - from) / PAGE, flags))?;
                let start = (offset + from).wrapping_sub(va) & !(PAGE - 1);
                areas::insert(areas::staged(), Area::new(from, share_start, access | areas::BACKED, name, start));
            }
            if va < share_start { file.fill(ops, va, offset, share_start - va)?; }
            let mut shared_area = Area::new(share_start, share_end, access | areas::BACKED, name, offset + (share_start - va));
            shared_area.object = file.object;
            areas::insert(areas::staged(), shared_area);
            let data_end = if va + filesz > share_end { page_up(va + filesz) } else { share_end };
            if data_end > share_end {
                ops.push(map(share_end, (data_end - share_end) / PAGE, flags))?;
                areas::insert(areas::staged(), Area::new(share_end, data_end, access | areas::BACKED, name, offset + (share_end - va)));
                file.fill(ops, share_end, offset + (share_end - va), va + filesz - share_end)?;
            }
            if top > data_end {
                ops.push(reserve(data_end, (top - data_end) / PAGE, flags))?;
                areas::insert(areas::staged(), Area::new(data_end, top, access | areas::BACKED, areas::ANONYMOUS, 0));
            }
            last = Some((top - PAGE, if top - PAGE == first { first_flags } else { flags }, top == share_end));
        } else {
            if top > from {
                ops.push(map(from, (top - from) / PAGE, flags))?;
                areas::segment(name, flags, from, top, va, offset, filesz);
            }
            file.fill(ops, va, offset, filesz)?;
            last = Some((top - PAGE, if top - PAGE == first { first_flags } else { flags }, false));
        }
        if (offset..offset + filesz).contains(&phoff) { phdr = va + phoff - offset; }
        end = end.max(va + memsz);
    }
    if let Some(h) = (0..phnum).map(ph).find(|h| u32_at(h, 0) == 6) { phdr = u64_at(h, 16) + bias; } // PT_PHDR
    Ok(Loaded { entry: entry.wrapping_add(bias), phdr, phnum, end, interp, bias })
}

// The strings a new stack holds, each NUL-terminated: the arguments, then
// the environment, then any the caller adds after them.
use crate::limits::processes::ARGUMENT_BYTES as STRING_BYTES;
// `full` records that a read ran out of room rather than into a bad address.
pub struct Strings { bytes: [u8; STRING_BYTES], pub len: usize, pub count: usize, pub full: bool }
pub static mut STRINGS: Strings = Strings { bytes: [0; STRING_BYTES], len: 0, count: 0, full: false };

impl Strings {
    pub fn clear(&mut self) { self.len = 0; self.count = 0; self.full = false; }

    // Adds `count` strings from a NUL-separated block.
    pub fn block(&mut self, block: &[u8], count: usize) -> bool {
        if self.len + block.len() > STRING_BYTES || block.iter().filter(|&&b| b == 0).count() != count { return false }
        self.bytes[self.len..self.len + block.len()].copy_from_slice(block);
        self.len += block.len();
        self.count += count;
        true
    }

    // Adds the start of a string, which the next addition goes on with.
    pub fn prefix(&mut self, parts: &[&[u8]]) -> bool {
        let len: usize = parts.iter().map(|p| p.len()).sum();
        if self.len + len + 1 > STRING_BYTES { return false }
        for part in parts {
            self.bytes[self.len..self.len + part.len()].copy_from_slice(part);
            self.len += part.len();
        }
        true
    }

    // Adds one string made of `parts`.
    pub fn add(&mut self, parts: &[&[u8]]) -> bool {
        if !self.prefix(parts) { return false }
        self.bytes[self.len] = 0;
        self.len += 1;
        self.count += 1;
        true
    }

    // Adds the string at `address` in the client, reading up to page ends.
    pub fn read(&mut self, token: Token, mut address: usize) -> bool {
        loop {
            let n = (PAGE - address % PAGE).min(256).min(STRING_BYTES - self.len);
            if n == 0 {
                self.full = true;
                return false
            }
            let out = &mut self.bytes[self.len..self.len + n];
            if !token.read(address, out) { return false }
            if let Some(i) = out.iter().position(|&b| b == 0) {
                self.len += i + 1;
                self.count += 1;
                return true
            }
            self.len += n;
            address += n;
        }
    }

    pub fn packed(&self) -> &[u8] { &self.bytes[..self.len] }

    pub fn last_string(&self) -> &[u8] {
        self.bytes[..self.len - 1].rsplit(|&b| b == 0).next().unwrap()
    }

    // Adds the strings of a NULL-terminated pointer array in the client.
    pub fn read_vector(&mut self, token: Token, address: usize) -> Option<usize> {
        let mut count = 0;
        if address == 0 { return Some(0) }
        loop {
            let mut word = [0u8; 8];
            if count == 4096 {
                self.full = true;
                return None
            }
            if !token.read(address + 8 * count, &mut word) { return None }
            let pointer = usize::from_le_bytes(word);
            if pointer == 0 { return Some(count) }
            if !self.read(token, pointer) { return None }
            count += 1;
        }
    }
}

// The top of a new stack, built here and copied into the client.
const IMAGE: usize = STRING_BYTES + 32 * 1024;
static mut STACK_IMAGE: [u8; IMAGE] = [0; IMAGE];
static mut POINTERS: [usize; 8192 + 4] = [0; 8192 + 4];

pub struct Stack { pub sp: usize, pub low: usize }

// Lays out argc, argv, the environment and the auxiliary vector below the
// strings and AT_RANDOM's bytes, then `below` words under it all, and
// appends the operations that map and fill the stack. Returns the stack
// and the addresses each string got.
// AT_BASE is `loader`: where the program's loader is, if it has one.
pub fn stack(ops: &mut Ops, strings: &Strings, argc: usize, envc: usize, program: &Loaded, loader: usize,
             execfn: usize, random_bytes: [usize; 2], below: usize) -> Option<(Stack, &'static [usize])> {
    let image = (&raw mut STACK_IMAGE) as usize;
    let floor = STACK_TOP - IMAGE;
    let at = |va: usize| image + va - floor;
    if argc + envc > strings.count || strings.count > unsafe { (*(&raw const POINTERS)).len() } { return None }
    let pointers = unsafe { &mut (&mut *(&raw mut POINTERS))[..strings.count] };
    let base = (STACK_TOP - strings.len - 16) & !15;
    let mut string = base;
    for p in pointers.iter_mut() {
        *p = string;
        string += strings.bytes[string - base..].iter().position(|&b| b == 0)? + 1;
    }
    let random = base - 16;
    let execfn = pointers.get(execfn).copied().unwrap_or(0);
    const HWCAP: usize = 0xB3F7FB; // Same ARMv8 features as linux/service/process/loader.py
    let auxv = [3, program.phdr, 4, 56, 5, program.phnum, 6, PAGE, 7, loader, 9, program.entry,
                11, 0, 12, 0, 13, 0, 14, 0, 16, HWCAP, 17, 100, 23, 0, 25, random, 31, execfn, 33, VDSO, 0, 0];
    let words = 1 + argc + 1 + envc + 1 + auxv.len();
    let sp = (random - words * 8) & !15;
    let low = (sp - below * 8) & !15;
    if low < floor { return None }
    // Clear all padding, but only touch the range copied to this program.
    unsafe {
        (at(low) as *mut u8).write_bytes(0, STACK_TOP - low);
        copy_nonoverlapping(strings.bytes.as_ptr(), at(base) as *mut u8, strings.len);
        (at(random) as *mut [usize; 2]).write(random_bytes);
    }
    let mut cursor = sp;
    let mut push = |value: usize| { unsafe { (at(cursor) as *mut usize).write(value); } cursor += 8; };
    push(argc);
    pointers[..argc].iter().for_each(|&p| push(p));
    push(0);
    pointers[argc..argc + envc].iter().for_each(|&p| push(p));
    push(0);
    auxv.iter().for_each(|&w| push(w));
    // Below the stack's pages, as Linux leaves them, nothing is mapped.
    let bottom = STACK_TOP - STACK_PAGES * PAGE;
    ops.push(reserve(bottom, STACK_PAGES, 6)).ok()?;
    areas::insert(areas::staged(), Area::new(bottom, STACK_TOP, 3 | areas::BACKED, areas::STACK, 0));
    ops.push(fill(low, STACK_TOP - low, at(low))).ok()?;
    vdso(ops).ok()?;
    Some((Stack { sp, low }, pointers))
}

// Maps the vDSO: the clocks, which then take no call, and the way back from
// signal handlers that name none. This server's clocks add nothing to the
// counter, so only the wall clock has an offset.
fn vdso(ops: &mut Ops) -> Result<(), &'static [u8]> {
    static mut CLOCK: [u64; 2] = [0; 2];
    unsafe { CLOCK[1] = crate::standalone::wall_offset(); }
    ops.push(map(VDSO, 1, 5))?;
    ops.push(fill(VDSO, VDSO_IMAGE.len(), VDSO_IMAGE.as_ptr() as usize))?;
    ops.push(fill(VDSO + VDSO_CLOCK, 16, (&raw const CLOCK) as usize))?;
    areas::insert(areas::staged(), Area::new(VDSO, VDSO + PAGE, 5 | areas::BACKED, areas::VDSO, 0));
    Ok(())
}

// Writes a word below the stack's argc, at `low` plus 8 * index.
pub fn below(stack: &Stack, index: usize, value: usize) {
    let image = (&raw mut STACK_IMAGE) as usize;
    let address = image + stack.low + 8 * index - (STACK_TOP - IMAGE);
    unsafe { (address as *mut usize).write(value); }
}
