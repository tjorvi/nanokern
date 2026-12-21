//! Host coordinator for multi-VM shared NanoFS (NANOFS01).
//!
//! Usage:
//!   nanofs-coord IMAGE.nfs SOCKET_PATH
//!
//! Each VM maps IMAGE.nfs read-only (MAP_SHARED + HV_MEMORY_READ) and executes
//! all reads, stat, readdir, and path walks locally at memory speed. Mutations
//! arrive here over SOCKET_PATH, are linearized under a single mutex, and are
//! published to the MAP_SHARED image with Release ordering so all VMs see them
//! immediately without tearing.
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering, fence};
use std::sync::{Arc, Mutex};

const SHM_SIZE: usize = 128 * 1024;
const SHM_EVT_RING: usize = 123904; // 0x1E400: 32-byte hdr + 16 * 320 = 5152 bytes (< 130944)
const EVT_RING_SLOTS: usize = 16;
const EVT_REC_SIZE: usize = 320;
const SHM_REQ_SEQ: usize = SHM_SIZE - 128;
const SHM_REP_SEQ: usize = SHM_SIZE - 120;
const SHM_COORD_SLEEP: usize = SHM_SIZE - 112;
const SHM_RUNNER_SLEEP: usize = SHM_SIZE - 108;

const IN_MODIFY: u32 = 0x2;
const IN_ATTRIB: u32 = 0x4;
const IN_MOVED_FROM: u32 = 0x40;
const IN_MOVED_TO: u32 = 0x80;
const IN_CREATE: u32 = 0x100;
const IN_DELETE: u32 = 0x200;
const IN_DELETE_SELF: u32 = 0x400;
const IN_MOVE_SELF: u32 = 0x800;

mod nfs;

pub(crate) const PAGE: usize = 4096;
const MAGIC: [u8; 8] = *b"NANOFS01";
const PTRS_PER_PAGE: usize = PAGE / 8;
const INLINE_MAX: usize = 40;
const DIR_HDR: usize = 16;
const ENT_HDR: usize = 14;
const DIR_PROMOTE_PAGES: usize = 1;
const MAX_PAYLOAD: usize = 120 * 1024;

const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;
const S_IFLNK: u32 = 0o120000;
const FLAG_INLINE: u8 = 1;
const SB_FLAG_COW: u32 = 1;
const CKPT_TABLE_OFF: usize = 256;
const MAX_CHECKPOINTS: usize = 30;
const CKPT_META_MAX: usize = 86;
const UNDO_PER_PAGE: usize = 31;
const TOMB_BIT: u64 = 1u64 << 63;

// Opcodes matching diskfs/volume.rs
pub(crate) const ADD: i64 = 2;
pub(crate) const REMOVE: i64 = 3;
pub(crate) const WRITE: i64 = 9;
pub(crate) const SYNC: i64 = 11;
pub(crate) const RESIZE: i64 = 13;
pub(crate) const ATTR: i64 = 14;
pub(crate) const RENAME: i64 = 15;
pub(crate) const CHECKPOINT_OP: i64 = 20;

const EINVAL: i64 = -22;
const EIO: i64 = -5;
const MSG_DONTWAIT: i32 = 0x80;

unsafe extern "C" {
    fn mmap(addr: *mut u8, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut u8;
    fn munmap(addr: *mut u8, len: usize) -> i32;
    fn msync(addr: *mut u8, len: usize, flags: i32) -> i32;
    fn recvmsg(fd: i32, msg: *mut MsgHdr, flags: i32) -> isize;
    fn send(fd: i32, buf: *const u8, len: usize, flags: i32) -> isize;
    fn write(fd: i32, buf: *const u8, len: usize) -> isize;
}

#[repr(C)]
struct IoVec {
    base: *mut u8,
    len: usize,
}

#[repr(C)]
struct MsgHdr {
    name: *mut u8,
    namelen: u32,
    _pad0: u32,
    iov: *mut IoVec,
    iovlen: i32,
    _pad1: i32,
    control: *mut u8,
    controllen: u32,
    flags: i32,
}

#[repr(C)]
struct CMsgHdr {
    len: u32,
    level: i32,
    kind: i32,
}

enum Handshake {
    Vm(OwnedFd, OwnedFd),
    Control,
}

fn recv_handshake(sock: RawFd) -> Option<Handshake> {
    let mut byte = [0u8; 1];
    let mut iov = IoVec { base: byte.as_mut_ptr(), len: 1 };
    let mut ctrl = [0u64; 8];
    let mut msg = MsgHdr {
        name: std::ptr::null_mut(),
        namelen: 0,
        _pad0: 0,
        iov: &mut iov,
        iovlen: 1,
        _pad1: 0,
        control: ctrl.as_mut_ptr() as *mut u8,
        controllen: std::mem::size_of_val(&ctrl) as u32,
        flags: 0,
    };
    let n = unsafe { recvmsg(sock, &mut msg, 0) };
    if n <= 0 { return None }
    if byte[0] == b'C' { return Some(Handshake::Control) }
    if msg.controllen < 20 { return None }
    let cmsg = unsafe { &*(ctrl.as_ptr() as *const CMsgHdr) };
    if cmsg.level == 0xffff && cmsg.kind == 1 && cmsg.len >= 20 {
        // SOL_SOCKET = 0xffff, SCM_RIGHTS = 1 on macOS
        let fd0 = unsafe { *((ctrl.as_ptr() as *const u8).add(12) as *const i32) };
        let fd1 = unsafe { *((ctrl.as_ptr() as *const u8).add(16) as *const i32) };
        if fd0 >= 0 && fd1 >= 0 {
            return Some(Handshake::Vm(unsafe { OwnedFd::from_raw_fd(fd0) }, unsafe { OwnedFd::from_raw_fd(fd1) }));
        }
    }
    None
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Superblock {
    magic: [u8; 8],
    page_size: u32,
    flags: u32,
    generation: u64,
    total_pages: u64,
    inode_cap: u64,
    inode_offset: u64,
    data_offset: u64,
    next_ino: u64,
    next_page: u64,
    free_head: u64,
    free_count: u64,
    root_ino: u64,
    epoch: u64,
    checkpoint_id: u32,
    ckpt_count: u32,
    ckpt_next_ino: u64,
    ckpt_next_page: u64,
    undo_head: u64,
    undo_used: u32,
    _sb_pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CheckpointEntry {
    id: u32,
    trigger: u16,
    flags: u16,
    timestamp_ns: i64,
    next_ino: u64,
    next_page: u64,
    undo_head: u64,
    meta_len: u16,
    meta: [u8; CKPT_META_MAX],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct InodeSlot {
    pub ino: u64,
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub atime_ns: i64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    pub root_page: u64,
    pub tree_depth: u8,
    pub flags: u8,
    pub _pad0: [u8; 2],
    pub mod_ckpt: u32,
    pub blocks: u64,
    pub generation: u64,
    pub inline: [u8; INLINE_MAX],
}

fn hash_name(name: &[u8]) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for &b in name {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

struct EventClient {
    id: u64,
    shm_ptr: usize,
    evt_fd: RawFd,
}

pub(crate) struct CoordFs {
    base: usize,
    size: usize,
    sb: Superblock,
    max_data_pages: u64,
    clients: Vec<EventClient>,
    next_client_id: u64,
    rename_cookie: u32,
    parent_hints: HashMap<i64, (i64, Vec<u8>)>,
}

unsafe impl Send for CoordFs {}

impl Drop for CoordFs {
    fn drop(&mut self) {
        self.sync_superblock();
        unsafe {
            msync(self.base as *mut u8, self.size, 0x0010); // MS_SYNC
            munmap(self.base as *mut u8, self.size);
        }
    }
}

impl CoordFs {
    fn open(path: &str) -> io::Result<Self> {
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        let size = file.metadata()?.len() as usize;
        if size < 32 * 1024 * 1024 || size % (32 * 1024 * 1024) != 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "image size must be a 32 MiB multiple"));
        }
        let ptr = unsafe { mmap(std::ptr::null_mut(), size, 3, 1, file.as_raw_fd(), 0) };
        if ptr as isize == -1 {
            return Err(io::Error::last_os_error());
        }
        let base = ptr as usize;
        let sb0 = unsafe { std::ptr::read_volatile(base as *const Superblock) };
        let sb1 = unsafe { std::ptr::read_volatile((base + PAGE) as *const Superblock) };
        let sb = match (sb0.magic == MAGIC, sb1.magic == MAGIC) {
            (true, true) => if sb1.generation > sb0.generation { sb1 } else { sb0 },
            (true, false) => sb0,
            (false, true) => sb1,
            (false, false) => {
                unsafe { munmap(ptr, size); }
                return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid NANOFS01 magic"));
            }
        };
        let max_data_pages = (size as u64 - sb.data_offset) / PAGE as u64;
        Ok(Self {
            base, size, sb, max_data_pages,
            clients: Vec::new(), next_client_id: 1, rename_cookie: 0,
            parent_hints: HashMap::new(),
        })
    }

    pub(crate) fn note_parent(&mut self, ino: i64, parent: i64, name: &[u8]) {
        if self.parent_hints.len() >= 65536 { self.parent_hints.clear(); }
        self.parent_hints.insert(ino, (parent, name.to_vec()));
    }

    fn emit(&self, origin: u64, ino: i64, parent: i64, own: u32, up: u32, cookie: u32, dir: bool, gone: bool, name: &[u8]) {
        let nlen = name.len().min(255);
        let flags: u16 = (dir as u16) | ((gone as u16) << 1);
        for c in &self.clients {
            if c.id == origin { continue }
            let ring = (c.shm_ptr + SHM_EVT_RING) as *mut u8;
            let watch_active = unsafe { &*(ring.add(24) as *const AtomicU32) };
            if watch_active.load(Ordering::Acquire) == 0 { continue }
            let head = unsafe { &*(ring as *const AtomicU64) };
            let tail = unsafe { &*(ring.add(8) as *const AtomicU64) };
            let overflow = unsafe { &*(ring.add(16) as *const AtomicU64) };
            let h = head.load(Ordering::Relaxed);
            let t = tail.load(Ordering::Acquire);
            if h.wrapping_sub(t) >= EVT_RING_SLOTS as u64 {
                overflow.fetch_add(1, Ordering::Release);
            } else {
                let slot = (h as usize) % EVT_RING_SLOTS;
                unsafe {
                    let rec = ring.add(32 + slot * EVT_REC_SIZE);
                    std::ptr::write_unaligned(rec as *mut i64, ino);
                    std::ptr::write_unaligned(rec.add(8) as *mut i64, parent);
                    std::ptr::write_unaligned(rec.add(16) as *mut u32, own);
                    std::ptr::write_unaligned(rec.add(20) as *mut u32, up);
                    std::ptr::write_unaligned(rec.add(24) as *mut u32, cookie);
                    std::ptr::write_unaligned(rec.add(28) as *mut u16, flags);
                    std::ptr::write_unaligned(rec.add(30) as *mut u16, nlen as u16);
                    if nlen > 0 {
                        std::ptr::copy_nonoverlapping(name.as_ptr(), rec.add(32), nlen);
                    }
                }
                head.store(h.wrapping_add(1), Ordering::Release);
            }
            let b: u8 = 1;
            unsafe { write(c.evt_fd, &b as *const u8, 1); }
        }
    }

    pub(crate) fn sync_superblock(&mut self) {
        let old_slot = (self.sb.generation & 1) as usize;
        self.sb.generation = self.sb.generation.wrapping_add(1);
        let slot = (self.sb.generation & 1) as usize;
        unsafe {
            std::ptr::copy_nonoverlapping(
                (self.base + old_slot * PAGE + CKPT_TABLE_OFF) as *const u8,
                (self.base + slot * PAGE + CKPT_TABLE_OFF) as *mut u8,
                PAGE - CKPT_TABLE_OFF,
            );
            fence(Ordering::Release);
            std::ptr::write_volatile((self.base + slot * PAGE) as *mut Superblock, self.sb);
        }
    }

    fn active_ckpt(&self) -> u32 { self.sb.checkpoint_id.wrapping_add(1) }

    fn cow_inode(&mut self, ino: i64) -> Result<(), i64> {
        let old = *self.inode(ino).ok_or(-2)?;
        let active = self.active_ckpt();
        if self.sb.flags & SB_FLAG_COW != 0
            && (ino as u64) < self.sb.ckpt_next_ino
            && old.mod_ckpt <= self.sb.checkpoint_id
        {
            if self.sb.undo_head == 0 || (self.sb.undo_used as usize) >= UNDO_PER_PAGE {
                let pg = self.alloc_page()?;
                let prev = self.sb.undo_head;
                let data = self.page_mut(pg).ok_or(EIO)?;
                data[0..8].copy_from_slice(&prev.to_le_bytes());
                data[8..12].copy_from_slice(&0u32.to_le_bytes());
                self.sb.undo_head = pg;
                self.sb.undo_used = 0;
            }
            let idx = self.sb.undo_used as usize;
            let new_used = self.sb.undo_used + 1;
            let upg = self.sb.undo_head;
            let data = self.page_mut(upg).ok_or(EIO)?;
            unsafe {
                let dst = data.as_mut_ptr().add(128 + idx * 128) as *mut InodeSlot;
                *dst = old;
            }
            data[8..12].copy_from_slice(&new_used.to_le_bytes());
            self.sb.undo_used = new_used;
        }
        if let Some(s) = self.inode_mut(ino) { s.mod_ckpt = active; }
        Ok(())
    }

    fn cow_page(&mut self, pg: u64) -> Result<u64, i64> {
        if self.sb.flags & SB_FLAG_COW == 0 || pg == 0 || pg >= self.sb.ckpt_next_page {
            return Ok(pg);
        }
        let fresh = self.alloc_page()?;
        let src = self.page_ptr(pg).ok_or(EIO)?;
        let dst = self.page_ptr(fresh).ok_or(EIO)?;
        unsafe { std::ptr::copy_nonoverlapping(src, dst, PAGE); }
        Ok(fresh)
    }

    fn take_checkpoint(&mut self, trigger: u16, now: i64, meta: &[u8]) -> Result<i64, i64> {
        let old_slot = (self.sb.generation & 1) as usize;
        let mut table = [CheckpointEntry {
            id: 0, trigger: 0, flags: 0, timestamp_ns: 0,
            next_ino: 0, next_page: 0, undo_head: 0, meta_len: 0, meta: [0; CKPT_META_MAX],
        }; MAX_CHECKPOINTS];
        unsafe {
            std::ptr::copy_nonoverlapping(
                (self.base + old_slot * PAGE + CKPT_TABLE_OFF) as *const CheckpointEntry,
                table.as_mut_ptr(),
                MAX_CHECKPOINTS,
            );
        }
        let new_id = self.sb.checkpoint_id.wrapping_add(1).max(1);
        let mlen = meta.len().min(CKPT_META_MAX);
        let mut entry = CheckpointEntry {
            id: new_id,
            trigger,
            flags: if self.sb.flags & SB_FLAG_COW != 0 { 1 } else { 0 },
            timestamp_ns: now,
            next_ino: self.sb.next_ino,
            next_page: self.sb.next_page,
            undo_head: self.sb.undo_head,
            meta_len: mlen as u16,
            meta: [0; CKPT_META_MAX],
        };
        if mlen > 0 { entry.meta[..mlen].copy_from_slice(&meta[..mlen]); }
        let count = (self.sb.ckpt_count as usize).min(MAX_CHECKPOINTS);
        if count < MAX_CHECKPOINTS {
            table[count] = entry;
            self.sb.ckpt_count = (count + 1) as u32;
        } else {
            table.copy_within(1..MAX_CHECKPOINTS, 0);
            table[MAX_CHECKPOINTS - 1] = entry;
        }
        self.sb.checkpoint_id = new_id;
        self.sb.ckpt_next_ino = self.sb.next_ino;
        self.sb.ckpt_next_page = self.sb.next_page;
        self.sb.undo_head = 0;
        self.sb.undo_used = 0;
        if self.sb.flags & SB_FLAG_COW != 0 {
            self.sb.free_head = 0;
            self.sb.free_count = 0;
        }
        self.sb.generation = self.sb.generation.wrapping_add(1);
        let slot = (self.sb.generation & 1) as usize;
        unsafe {
            std::ptr::copy_nonoverlapping(
                table.as_ptr(),
                (self.base + slot * PAGE + CKPT_TABLE_OFF) as *mut CheckpointEntry,
                MAX_CHECKPOINTS,
            );
            fence(Ordering::Release);
            std::ptr::write_volatile((self.base + slot * PAGE) as *mut Superblock, self.sb);
        }
        Ok(new_id as i64)
    }

    #[inline]
    fn inode_ptr(&self, ino: i64) -> Option<*mut InodeSlot> {
        if ino <= 0 || ino as u64 >= self.sb.inode_cap { return None }
        let off = self.sb.inode_offset as usize + (ino as usize) * 128;
        if off + 128 > self.size { return None }
        let p = (self.base + off) as *mut InodeSlot;
        if unsafe { (*p).ino } != ino as u64 { return None }
        Some(p)
    }

    #[inline]
    fn inode(&self, ino: i64) -> Option<&InodeSlot> {
        self.inode_ptr(ino).map(|p| unsafe { &*p })
    }

    #[inline]
    fn inode_mut(&mut self, ino: i64) -> Option<&mut InodeSlot> {
        self.inode_ptr(ino).map(|p| unsafe { &mut *p })
    }

    #[inline]
    fn page_ptr(&self, page: u64) -> Option<*mut u8> {
        if page == 0 || page > self.max_data_pages { return None }
        Some((self.base + self.sb.data_offset as usize + (page as usize - 1) * PAGE) as *mut u8)
    }

    #[inline]
    fn page(&self, page: u64) -> Option<&[u8]> {
        self.page_ptr(page).map(|p| unsafe { std::slice::from_raw_parts(p, PAGE) })
    }

    #[inline]
    fn page_mut(&mut self, page: u64) -> Option<&mut [u8]> {
        self.page_ptr(page).map(|p| unsafe { std::slice::from_raw_parts_mut(p, PAGE) })
    }

    #[inline]
    fn page_u64s(&self, page: u64) -> Option<&[u64; PTRS_PER_PAGE]> {
        self.page_ptr(page).map(|p| unsafe { &*(p as *const [u64; PTRS_PER_PAGE]) })
    }

    #[inline]
    fn page_u64s_mut(&mut self, page: u64) -> Option<&mut [u64; PTRS_PER_PAGE]> {
        self.page_ptr(page).map(|p| unsafe { &mut *(p as *mut [u64; PTRS_PER_PAGE]) })
    }

    // In shared mode, always bump-allocate fresh pages so concurrent lock-free
    // readers never experience use-after-free on retired pages.
    fn alloc_page(&mut self) -> Result<u64, i64> {
        let p = self.sb.next_page;
        if p == 0 || p > self.max_data_pages { return Err(-28) } // ENOSPC
        self.sb.next_page = p + 1;
        // A rollback can reuse pages from a discarded branch.
        self.page_mut(p).ok_or(EIO)?.fill(0);
        Ok(p)
    }

    fn alloc_inode(&mut self) -> Result<u64, i64> {
        let ino = self.sb.next_ino;
        if ino == 0 || ino >= self.sb.inode_cap { return Err(-28) }
        self.sb.next_ino = ino + 1;
        Ok(ino)
    }

    fn dir_chain_find(&self, mut pg: u64, h: u32, name: &[u8]) -> Option<(u64, usize, i64)> {
        while pg != 0 {
            let data = self.page(pg)?;
            let next = u64::from_le_bytes(data[0..8].try_into().unwrap());
            let used = u16::from_le_bytes(data[8..10].try_into().unwrap()) as usize;
            let mut pos = DIR_HDR;
            while pos + ENT_HDR <= used {
                let nlen = data[pos + 12] as usize;
                let step = (ENT_HDR + nlen + 7) & !7;
                if pos + step > used { break }
                let ino = u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap());
                if (ino as i64) > 0 && nlen == name.len() {
                    let eh = u32::from_le_bytes(data[pos + 8..pos + 12].try_into().unwrap());
                    if eh == h && &data[pos + ENT_HDR..pos + ENT_HDR + nlen] == name {
                        return Some((pg, pos, ino as i64));
                    }
                }
                pos += step;
            }
            pg = next;
        }
        None
    }

    fn dir_find(&self, parent: i64, name: &[u8]) -> Result<Option<(u64, usize, i64)>, i64> {
        let slot = self.inode(parent).ok_or(-2)?;
        if slot.mode & S_IFMT != S_IFDIR { return Err(-20) }
        if slot.root_page == 0 { return Ok(None) }
        let h = hash_name(name);
        let head = if slot.tree_depth == 0 {
            slot.root_page
        } else {
            self.page_u64s(slot.root_page).ok_or(EIO)?[(h as usize) & (PTRS_PER_PAGE - 1)]
        };
        Ok(self.dir_chain_find(head, h, name))
    }

    fn dir_chain_insert(&mut self, head: u64, ino: u64, h: u32, d_type: u8, name: &[u8]) -> Result<(u64, usize), i64> {
        let need = (ENT_HDR + name.len() + 7) & !7;
        let mut pg = head;
        let mut pages = 0usize;
        while pg != 0 {
            pages += 1;
            if self.sb.flags & SB_FLAG_COW != 0 && pg < self.sb.ckpt_next_page {
                pg = u64::from_le_bytes(self.page(pg).ok_or(EIO)?[0..8].try_into().unwrap());
                continue;
            }
            let data = self.page_mut(pg).ok_or(EIO)?;
            let used = u16::from_le_bytes(data[8..10].try_into().unwrap()) as usize;
            let used = used.max(DIR_HDR);
            if used + need <= PAGE {
                data[used..used + 8].copy_from_slice(&ino.to_le_bytes());
                data[used + 8..used + 12].copy_from_slice(&h.to_le_bytes());
                data[used + 12] = name.len() as u8;
                data[used + 13] = d_type;
                data[used + ENT_HDR..used + ENT_HDR + name.len()].copy_from_slice(name);
                // Publish entry bytes before advancing `used`.
                fence(Ordering::Release);
                let new_used = (used + need) as u16;
                data[8..10].copy_from_slice(&new_used.to_le_bytes());
                let cnt = u16::from_le_bytes(data[10..12].try_into().unwrap()) + 1;
                data[10..12].copy_from_slice(&cnt.to_le_bytes());
                return Ok((head, pages));
            }
            pg = u64::from_le_bytes(data[0..8].try_into().unwrap());
        }
        let fresh = self.alloc_page()?;
        let data = self.page_mut(fresh).ok_or(EIO)?;
        data[0..8].copy_from_slice(&head.to_le_bytes());
        let pos = DIR_HDR;
        data[pos..pos + 8].copy_from_slice(&ino.to_le_bytes());
        data[pos + 8..pos + 12].copy_from_slice(&h.to_le_bytes());
        data[pos + 12] = name.len() as u8;
        data[pos + 13] = d_type;
        data[pos + ENT_HDR..pos + ENT_HDR + name.len()].copy_from_slice(name);
        let new_used = (pos + need) as u16;
        data[8..10].copy_from_slice(&new_used.to_le_bytes());
        data[10..12].copy_from_slice(&1u16.to_le_bytes());
        data[12..16].fill(0);
        fence(Ordering::Release);
        Ok((fresh, pages + 1))
    }

    fn dir_promote(&mut self, parent: i64) -> Result<(), i64> {
        let old_head = self.inode(parent).ok_or(EIO)?.root_page;
        let table_pg = self.alloc_page()?;
        let mut pg = old_head;
        while pg != 0 {
            let mut copy = [0u8; PAGE];
            copy.copy_from_slice(self.page(pg).ok_or(EIO)?);
            let next = u64::from_le_bytes(copy[0..8].try_into().unwrap());
            let used = u16::from_le_bytes(copy[8..10].try_into().unwrap()) as usize;
            let mut pos = DIR_HDR;
            while pos + ENT_HDR <= used {
                let nlen = copy[pos + 12] as usize;
                let step = (ENT_HDR + nlen + 7) & !7;
                if pos + step > used { break }
                let ino = u64::from_le_bytes(copy[pos..pos + 8].try_into().unwrap());
                if ino != 0 {
                    let h = u32::from_le_bytes(copy[pos + 8..pos + 12].try_into().unwrap());
                    let dt = copy[pos + 13];
                    let b = (h as usize) & (PTRS_PER_PAGE - 1);
                    let bhead = self.page_u64s(table_pg).ok_or(EIO)?[b];
                    let (new_head, _) = self.dir_chain_insert(bhead, ino, h, dt, &copy[pos + ENT_HDR..pos + ENT_HDR + nlen])?;
                    self.page_u64s_mut(table_pg).ok_or(EIO)?[b] = new_head;
                }
                pos += step;
            }
            pg = next;
        }
        fence(Ordering::Release);
        let slot = self.inode_mut(parent).ok_or(EIO)?;
        slot.root_page = table_pg;
        slot.tree_depth = 1;
        Ok(())
    }

    fn dir_insert(&mut self, parent: i64, name: &[u8], ino: u64, mode: u32) -> Result<(), i64> {
        self.cow_inode(parent)?;
        let h = hash_name(name);
        let dt = ((mode >> 12) & 15) as u8;
        let (mut root, depth) = {
            let s = self.inode(parent).ok_or(-2)?;
            (s.root_page, s.tree_depth)
        };
        if depth == 0 {
            let (new_head, pages) = self.dir_chain_insert(root, ino, h, dt, name)?;
            fence(Ordering::Release);
            let s = self.inode_mut(parent).ok_or(EIO)?;
            s.root_page = new_head;
            s.size += 1;
            if pages > DIR_PROMOTE_PAGES {
                self.dir_promote(parent)?;
            }
        } else {
            let new_root = self.cow_page(root)?;
            if new_root != root {
                root = new_root;
                fence(Ordering::Release);
                self.inode_mut(parent).ok_or(EIO)?.root_page = root;
            }
            let b = (h as usize) & (PTRS_PER_PAGE - 1);
            let bhead = self.page_u64s(root).ok_or(EIO)?[b];
            let (new_head, _) = self.dir_chain_insert(bhead, ino, h, dt, name)?;
            fence(Ordering::Release);
            self.page_u64s_mut(root).ok_or(EIO)?[b] = new_head;
            self.inode_mut(parent).ok_or(EIO)?.size += 1;
        }
        Ok(())
    }

    fn cow_dir_chain(&mut self, head: u64, target: u64) -> Result<(u64, u64), i64> {
        if self.sb.flags & SB_FLAG_COW == 0 || target >= self.sb.ckpt_next_page {
            return Ok((head, target));
        }
        if head == target {
            let fresh = self.cow_page(target)?;
            return Ok((fresh, fresh));
        }
        let mut chain = Vec::new();
        let mut cur = head;
        while cur != 0 {
            chain.push(cur);
            if cur == target { break }
            cur = u64::from_le_bytes(self.page(cur).ok_or(EIO)?[0..8].try_into().unwrap());
        }
        if chain.last().copied() != Some(target) { return Err(EIO) }
        let mut child_new = self.cow_page(target)?;
        let new_target = child_new;
        for &node in chain[..chain.len() - 1].iter().rev() {
            let p_new = self.cow_page(node)?;
            self.page_mut(p_new).ok_or(EIO)?[0..8].copy_from_slice(&child_new.to_le_bytes());
            child_new = p_new;
        }
        Ok((child_new, new_target))
    }

    fn dir_erase(&mut self, parent: i64, mut pg: u64, pos: usize) -> Result<(), i64> {
        self.cow_inode(parent)?;
        if self.sb.flags & SB_FLAG_COW != 0 && pg < self.sb.ckpt_next_page {
            let (mut root, depth) = {
                let s = self.inode(parent).ok_or(EIO)?;
                (s.root_page, s.tree_depth)
            };
            if depth == 0 {
                let (new_head, new_pg) = self.cow_dir_chain(root, pg)?;
                fence(Ordering::Release);
                self.inode_mut(parent).ok_or(EIO)?.root_page = new_head;
                pg = new_pg;
            } else {
                let h = u32::from_le_bytes(self.page(pg).ok_or(EIO)?[pos + 8..pos + 12].try_into().unwrap());
                let new_root = self.cow_page(root)?;
                if new_root != root {
                    root = new_root;
                    fence(Ordering::Release);
                    self.inode_mut(parent).ok_or(EIO)?.root_page = root;
                }
                let b = (h as usize) & (PTRS_PER_PAGE - 1);
                let bhead = self.page_u64s(root).ok_or(EIO)?[b];
                let (new_head, new_pg) = self.cow_dir_chain(bhead, pg)?;
                fence(Ordering::Release);
                self.page_u64s_mut(root).ok_or(EIO)?[b] = new_head;
                pg = new_pg;
            }
        }
        let ckpt_id = self.sb.checkpoint_id;
        let ckpt_next_ino = self.sb.ckpt_next_ino;
        let data = self.page_mut(pg).ok_or(EIO)?;
        let del_ino = u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap());
        let marker: u64 = if ckpt_id > 0 && del_ino < ckpt_next_ino {
            TOMB_BIT | (ckpt_id.wrapping_add(1) as u64)
        } else {
            0
        };
        data[pos..pos + 8].copy_from_slice(&marker.to_le_bytes());
        let cnt = u16::from_le_bytes(data[10..12].try_into().unwrap()).saturating_sub(1);
        data[10..12].copy_from_slice(&cnt.to_le_bytes());
        fence(Ordering::Release);
        let s = self.inode_mut(parent).ok_or(EIO)?;
        s.size = s.size.saturating_sub(1);
        Ok(())
    }

    fn file_promote_inline(&mut self, ino: i64) -> Result<(), i64> {
        let (size, inline) = {
            let s = self.inode(ino).ok_or(EIO)?;
            if s.flags & FLAG_INLINE == 0 { return Ok(()) }
            (s.size as usize, s.inline)
        };
        let pg = self.alloc_page()?;
        if size > 0 {
            let take = size.min(INLINE_MAX);
            self.page_mut(pg).ok_or(EIO)?[..take].copy_from_slice(&inline[..take]);
        }
        fence(Ordering::Release);
        let s = self.inode_mut(ino).ok_or(EIO)?;
        s.root_page = pg;
        s.tree_depth = 0;
        s.blocks = 1;
        s.flags &= !FLAG_INLINE;
        Ok(())
    }

    fn file_ensure_page(&mut self, ino: i64, index: u64) -> Result<u64, i64> {
        if index >= (PTRS_PER_PAGE * PTRS_PER_PAGE) as u64 { return Err(-27) }
        let (is_inline, mut root, mut depth) = {
            let s = self.inode(ino).ok_or(EIO)?;
            (s.flags & FLAG_INLINE != 0, s.root_page, s.tree_depth)
        };
        if is_inline {
            self.file_promote_inline(ino)?;
            let s = self.inode(ino).ok_or(EIO)?;
            root = s.root_page;
            depth = s.tree_depth;
        }
        let need_depth: u8 = if index == 0 { 0 } else if index < PTRS_PER_PAGE as u64 { 1 } else { 2 };
        while depth < need_depth {
            let new_root = self.alloc_page()?;
            if root != 0 {
                self.page_u64s_mut(new_root).ok_or(EIO)?[0] = root;
            }
            fence(Ordering::Release);
            root = new_root;
            depth += 1;
            let s = self.inode_mut(ino).ok_or(EIO)?;
            s.root_page = root;
            s.tree_depth = depth;
        }
        match depth {
            0 => {
                if root == 0 {
                    let pg = self.alloc_page()?;
                    fence(Ordering::Release);
                    let s = self.inode_mut(ino).ok_or(EIO)?;
                    s.root_page = pg;
                    s.blocks += 1;
                    Ok(pg)
                } else {
                    let pg = self.cow_page(root)?;
                    if pg != root {
                        fence(Ordering::Release);
                        self.inode_mut(ino).ok_or(EIO)?.root_page = pg;
                    }
                    Ok(pg)
                }
            }
            1 => {
                let new_root = self.cow_page(root)?;
                if new_root != root {
                    root = new_root;
                    fence(Ordering::Release);
                    self.inode_mut(ino).ok_or(EIO)?.root_page = root;
                }
                let existing = self.page_u64s(root).ok_or(EIO)?[index as usize];
                if existing != 0 {
                    let pg = self.cow_page(existing)?;
                    if pg != existing {
                        fence(Ordering::Release);
                        self.page_u64s_mut(root).ok_or(EIO)?[index as usize] = pg;
                    }
                    return Ok(pg);
                }
                let pg = self.alloc_page()?;
                fence(Ordering::Release);
                self.page_u64s_mut(root).ok_or(EIO)?[index as usize] = pg;
                self.inode_mut(ino).ok_or(EIO)?.blocks += 1;
                Ok(pg)
            }
            2 => {
                let new_root = self.cow_page(root)?;
                if new_root != root {
                    root = new_root;
                    fence(Ordering::Release);
                    self.inode_mut(ino).ok_or(EIO)?.root_page = root;
                }
                let hi = (index / PTRS_PER_PAGE as u64) as usize;
                let lo = (index % PTRS_PER_PAGE as u64) as usize;
                let mut l1 = self.page_u64s(root).ok_or(EIO)?[hi];
                if l1 == 0 {
                    l1 = self.alloc_page()?;
                    fence(Ordering::Release);
                    self.page_u64s_mut(root).ok_or(EIO)?[hi] = l1;
                } else {
                    let new_l1 = self.cow_page(l1)?;
                    if new_l1 != l1 {
                        l1 = new_l1;
                        fence(Ordering::Release);
                        self.page_u64s_mut(root).ok_or(EIO)?[hi] = l1;
                    }
                }
                let existing = self.page_u64s(l1).ok_or(EIO)?[lo];
                if existing != 0 {
                    let pg = self.cow_page(existing)?;
                    if pg != existing {
                        fence(Ordering::Release);
                        self.page_u64s_mut(l1).ok_or(EIO)?[lo] = pg;
                    }
                    return Ok(pg);
                }
                let pg = self.alloc_page()?;
                fence(Ordering::Release);
                self.page_u64s_mut(l1).ok_or(EIO)?[lo] = pg;
                self.inode_mut(ino).ok_or(EIO)?.blocks += 1;
                Ok(pg)
            }
            _ => Err(EIO),
        }
    }

    fn write_file(&mut self, ino: i64, mut offset: u64, now: i64, mut data: &[u8]) -> Result<i64, i64> {
        let total = data.len();
        if total == 0 { return Ok(0) }
        let end = offset.checked_add(total as u64).ok_or(-27)?;
        self.cow_inode(ino)?;
        {
            let s = self.inode_mut(ino).ok_or(-2)?;
            // A file that truncate grew past the inline area needs pages.
            if (s.flags & FLAG_INLINE != 0 || s.root_page == 0) && end.max(s.size) <= INLINE_MAX as u64 {
                if s.flags & FLAG_INLINE == 0 {
                    s.flags |= FLAG_INLINE;
                    s.inline.fill(0);
                }
                s.inline[offset as usize..end as usize].copy_from_slice(data);
                fence(Ordering::Release);
                if end > s.size { s.size = end; }
                s.mtime_ns = now;
                s.ctime_ns = now;
                s.generation += 1;
                return Ok(total as i64);
            }
        }
        while !data.is_empty() {
            let index = offset / PAGE as u64;
            let within = (offset % PAGE as u64) as usize;
            let count = data.len().min(PAGE - within);
            let (chunk, tail) = data.split_at(count);
            let pg = self.file_ensure_page(ino, index)?;
            self.page_mut(pg).ok_or(EIO)?[within..within + count].copy_from_slice(chunk);
            offset += count as u64;
            data = tail;
        }
        fence(Ordering::Release);
        let s = self.inode_mut(ino).ok_or(EIO)?;
        if end > s.size { s.size = end; }
        s.mtime_ns = now;
        s.ctime_ns = now;
        s.generation += 1;
        Ok(total as i64)
    }

    pub(crate) fn stat_inode(&self, ino: i64) -> Option<InodeSlot> {
        self.inode(ino).copied()
    }

    pub(crate) fn lookup_child(&self, parent: i64, name: &[u8]) -> Result<Option<i64>, i64> {
        Ok(self.dir_find(parent, name)?.map(|(_, _, ino)| ino))
    }

    pub(crate) fn read_symlink(&self, ino: i64) -> Result<Vec<u8>, i64> {
        let s = *self.inode(ino).ok_or(-2)?;
        if s.mode & S_IFMT != S_IFLNK { return Err(EINVAL) }
        let len = (s.size as usize).min(4096);
        if s.flags & FLAG_INLINE != 0 {
            Ok(s.inline[..len].to_vec())
        } else if s.root_page != 0 {
            Ok(self.page(s.root_page).ok_or(EIO)?[..len].to_vec())
        } else {
            Ok(Vec::new())
        }
    }

    fn file_get_page(&self, slot: &InodeSlot, index: u64) -> u64 {
        if slot.flags & FLAG_INLINE != 0 || slot.root_page == 0 { return 0 }
        match slot.tree_depth {
            0 => if index == 0 { slot.root_page } else { 0 },
            1 => {
                if index >= PTRS_PER_PAGE as u64 { return 0 }
                self.page_u64s(slot.root_page).map_or(0, |t| t[index as usize])
            }
            2 => {
                let hi = (index / PTRS_PER_PAGE as u64) as usize;
                let lo = (index % PTRS_PER_PAGE as u64) as usize;
                if hi >= PTRS_PER_PAGE { return 0 }
                let l1 = self.page_u64s(slot.root_page).map_or(0, |t| t[hi]);
                if l1 == 0 { 0 } else { self.page_u64s(l1).map_or(0, |t| t[lo]) }
            }
            _ => 0,
        }
    }

    pub(crate) fn read_file_bytes(&self, ino: i64, mut offset: u64, out: &mut [u8]) -> Result<(usize, bool), i64> {
        let slot = *self.inode(ino).ok_or(-2)?;
        if offset >= slot.size { return Ok((0, true)) }
        let len = out.len().min((slot.size - offset) as usize);
        let eof = offset + len as u64 >= slot.size;
        if slot.flags & FLAG_INLINE != 0 {
            // Older images can hold inline files that claim to be larger. The rest is a hole.
            let start = (offset as usize).min(INLINE_MAX);
            let take = len.min(INLINE_MAX - start);
            out[..take].copy_from_slice(&slot.inline[start..start + take]);
            out[take..len].fill(0);
            return Ok((len, eof));
        }
        let mut rest = &mut out[..len];
        while !rest.is_empty() {
            let index = offset / PAGE as u64;
            let within = (offset % PAGE as u64) as usize;
            let count = rest.len().min(PAGE - within);
            let (chunk, tail) = rest.split_at_mut(count);
            let pg = self.file_get_page(&slot, index);
            if pg == 0 {
                chunk.fill(0);
            } else {
                let src = self.page(pg).ok_or(EIO)?;
                chunk.copy_from_slice(&src[within..within + count]);
            }
            offset += count as u64;
            rest = tail;
        }
        Ok((len, eof))
    }

    pub(crate) fn list_entries(&self, parent: i64) -> Result<Vec<(i64, Vec<u8>)>, i64> {
        let slot = *self.inode(parent).ok_or(-2)?;
        if slot.mode & S_IFMT != S_IFDIR { return Err(-20) }
        let mut out = vec![(parent, b".".to_vec()), (1, b"..".to_vec())];
        if slot.root_page == 0 { return Ok(out) }
        let buckets = if slot.tree_depth == 0 { 1 } else { PTRS_PER_PAGE };
        for b in 0..buckets {
            let mut pg = if slot.tree_depth == 0 {
                slot.root_page
            } else {
                self.page_u64s(slot.root_page).ok_or(EIO)?[b]
            };
            while pg != 0 {
                let data = self.page(pg).ok_or(EIO)?;
                let next = u64::from_le_bytes(data[0..8].try_into().unwrap());
                let end = u16::from_le_bytes(data[8..10].try_into().unwrap()) as usize;
                let mut pos = DIR_HDR;
                while pos + ENT_HDR <= end {
                    let nlen = data[pos + 12] as usize;
                    let step = (ENT_HDR + nlen + 7) & !7;
                    if pos + step > end { break }
                    let ino = u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap());
                    if (ino as i64) > 0 {
                        out.push((ino as i64, data[pos + ENT_HDR..pos + ENT_HDR + nlen].to_vec()));
                    }
                    pos += step;
                }
                pg = next;
            }
        }
        Ok(out)
    }

    pub(crate) fn fs_stats(&self) -> (u64, u64, u64, u64) {
        let tbytes = self.max_data_pages * PAGE as u64;
        let used_pages = self.sb.next_page.saturating_sub(1);
        let fbytes = self.max_data_pages.saturating_sub(used_pages) * PAGE as u64;
        let tfiles = self.sb.inode_cap;
        let ffiles = self.sb.inode_cap.saturating_sub(self.sb.next_ino);
        (tbytes, fbytes, tfiles, ffiles)
    }

    pub(crate) fn handle(&mut self, hdr: [i64; 8], payload: &[u8]) -> Result<i64, i64> {
        self.handle_from(0, hdr, payload)
    }

    pub(crate) fn handle_from(&mut self, origin: u64, hdr: [i64; 8], payload: &[u8]) -> Result<i64, i64> {
        let [op, id, a, b, c, now, uid_gid, _] = hdr;
        let owner = ((uid_gid as u64 & 0xffff_ffff) as u32, ((uid_gid as u64) >> 32) as u32);
        if id < 0 || now < 0 { return Err(EINVAL) }
        let res = match op {
            ADD | REMOVE => {
                if !(1..=255).contains(&a) { return Err(-36) }
                let nlen = a as usize;
                if payload.len() < nlen { return Err(EINVAL) }
                let name = &payload[..nlen];
                if name.contains(&0) || name.contains(&b'/') || matches!(name, b"." | b"..") { return Err(EINVAL) }
                let found = self.dir_find(id, name)?;
                if op == ADD {
                    if found.is_some() { return Err(-17) } // EEXIST (atomic O_CREAT|O_EXCL!)
                    let (target_len, source) = if b == 0 { (0usize, c) } else { (c as usize, 0) };
                    if target_len > 4096 || payload.len() < nlen + target_len { return Err(EINVAL) }
                    let dir = (b as u32 & S_IFMT) == S_IFDIR;
                    let (ino, mode) = if source != 0 {
                        self.cow_inode(source)?;
                        let s = self.inode_mut(source).ok_or(-2)?;
                        if s.mode & S_IFMT == S_IFDIR { return Err(-1) }
                        s.nlink += 1;
                        s.ctime_ns = now;
                        (source as u64, s.mode)
                    } else {
                        let mut mode = b as u32;
                        let mut gid = owner.1;
                        if let Some(p) = self.inode(id) {
                            if p.mode & 0o2000 != 0 {
                                if dir { mode |= 0o2000; }
                                gid = p.gid;
                            }
                        }
                        let ino = self.alloc_inode()?;
                        let mut slot = InodeSlot {
                            ino, mode, nlink: if dir { 2 } else { 1 }, uid: owner.0, gid,
                            size: target_len as u64, atime_ns: now, mtime_ns: now, ctime_ns: now,
                            root_page: 0, tree_depth: 0, flags: 0, _pad0: [0; 2], mod_ckpt: self.active_ckpt(), blocks: 0,
                            generation: 1, inline: [0; INLINE_MAX],
                        };
                        if target_len > 0 {
                            let target = &payload[nlen..nlen + target_len];
                            if target_len <= INLINE_MAX {
                                slot.flags = FLAG_INLINE;
                                slot.inline[..target_len].copy_from_slice(target);
                            } else {
                                let pg = self.alloc_page()?;
                                self.page_mut(pg).ok_or(EIO)?[..target_len].copy_from_slice(target);
                                slot.root_page = pg;
                                slot.blocks = 1;
                            }
                        }
                        fence(Ordering::Release);
                        let off = self.sb.inode_offset as usize + (ino as usize) * 128;
                        unsafe { *((self.base + off) as *mut InodeSlot) = slot; }
                        (ino, mode)
                    };
                    self.dir_insert(id, name, ino, mode)?;
                    let p = self.inode_mut(id).ok_or(EIO)?;
                    if dir { p.nlink += 1; }
                    p.mtime_ns = now;
                    p.ctime_ns = now;
                    self.note_parent(ino as i64, id, name);
                    let own = if source != 0 { IN_ATTRIB } else { 0 };
                    self.emit(origin, ino as i64, id, own, IN_CREATE, 0, dir, false, name);
                    Ok(ino as i64)
                } else {
                    let Some((pg, pos, ino)) = found else { return Err(-2) };
                    let dir = b != 0;
                    if dir && self.inode(ino).ok_or(EIO)?.size > 0 { return Err(-39) }
                    self.dir_erase(id, pg, pos)?;
                    let p = self.inode_mut(id).ok_or(EIO)?;
                    if dir { p.nlink = p.nlink.saturating_sub(1); }
                    p.mtime_ns = now;
                    p.ctime_ns = now;
                    let mut gone = dir;
                    let _ = self.cow_inode(ino);
                    if let Some(s) = self.inode_mut(ino) {
                        s.nlink = s.nlink.saturating_sub(if dir { 2 } else { 1 });
                        s.ctime_ns = now;
                        if s.nlink == 0 { gone = true; }
                    }
                    if gone { self.parent_hints.remove(&ino); }
                    self.emit(origin, ino, id, if gone { IN_DELETE_SELF } else { IN_ATTRIB }, IN_DELETE, 0, dir, gone, name);
                    Ok(0)
                }
            }
            WRITE => {
                let off = if a == -2 {
                    self.inode(id).ok_or(-2)?.size
                } else if a >= 0 {
                    a as u64
                } else {
                    return Err(EINVAL);
                };
                let len = (b as usize).min(payload.len());
                let written = self.write_file(id, off, now, &payload[..len])?;
                if written > 0 {
                    let hint = self.parent_hints.get(&id).cloned();
                    let (parent, name) = match &hint {
                        Some((p, n)) => (*p, n.as_slice()),
                        None => (0, &[][..]),
                    };
                    self.emit(origin, id, parent, IN_MODIFY, if parent != 0 { IN_MODIFY } else { 0 }, 0, false, false, name);
                }
                Ok(written)
            }
            RESIZE => {
                self.cow_inode(id)?;
                let new_size = a as u64;
                let old = *self.inode(id).ok_or(-2)?;
                let mut inline_done = false;
                if old.flags & FLAG_INLINE != 0 {
                    if new_size <= INLINE_MAX as u64 {
                        let s = self.inode_mut(id).ok_or(EIO)?;
                        if new_size < old.size { s.inline[new_size as usize..].fill(0); }
                        s.size = new_size;
                        s.mtime_ns = now;
                        s.ctime_ns = now;
                        inline_done = true;
                    } else {
                        self.file_promote_inline(id)?;
                    }
                }
                if !inline_done {
                    if new_size < old.size && new_size % PAGE as u64 != 0 {
                        let idx = new_size / PAGE as u64;
                        let pg = self.file_ensure_page(id, idx)?;
                        self.page_mut(pg).ok_or(EIO)?[(new_size % PAGE as u64) as usize..].fill(0);
                    }
                    fence(Ordering::Release);
                    let s = self.inode_mut(id).ok_or(EIO)?;
                    s.size = new_size;
                    s.mtime_ns = now;
                    s.ctime_ns = now;
                    s.generation += 1;
                }
                let hint = self.parent_hints.get(&id).cloned();
                let (parent, name) = match &hint {
                    Some((p, n)) => (*p, n.as_slice()),
                    None => (0, &[][..]),
                };
                self.emit(origin, id, parent, IN_MODIFY, if parent != 0 { IN_MODIFY } else { 0 }, 0, false, false, name);
                Ok(0)
            }
            ATTR => {
                self.cow_inode(id)?;
                let is_dir = {
                    let s = self.inode_mut(id).ok_or(-2)?;
                    match a {
                        0 => { s.mode = (s.mode & S_IFMT) | (b as u32 & 0o7777); s.ctime_ns = now; }
                        1 => {
                            if b as u32 != u32::MAX { s.uid = b as u32; }
                            if c as u32 != u32::MAX { s.gid = c as u32; }
                            s.ctime_ns = now;
                        }
                        2 => { s.atime_ns = b; s.mtime_ns = c; s.ctime_ns = now; }
                        _ => return Err(EINVAL),
                    }
                    (s.mode & S_IFMT) == S_IFDIR
                };
                let hint = self.parent_hints.get(&id).cloned();
                let (parent, name) = match &hint {
                    Some((p, n)) => (*p, n.as_slice()),
                    None => (0, &[][..]),
                };
                self.emit(origin, id, parent, IN_ATTRIB, if parent != 0 { IN_ATTRIB } else { 0 }, 0, is_dir, false, name);
                Ok(0)
            }
            RENAME if (1..=255).contains(&b) && (1..=255).contains(&c.abs()) => {
                let dir = c < 0;
                let (olen, nlen) = (b as usize, c.abs() as usize);
                if payload.len() < olen + nlen { return Err(EINVAL) }
                let (old_name, new_name) = (&payload[..olen], &payload[olen..olen + nlen]);
                let Some((opg, opos, ino)) = self.dir_find(id, old_name)? else { return Err(-2) };
                let replaced = self.dir_find(a, new_name)?;
                if let Some((_, _, rino)) = replaced {
                    if rino == ino { return Ok(0) }
                    if dir && self.inode(rino).ok_or(EIO)?.size > 0 { return Err(-39) }
                }
                let mut replaced_info: Option<(i64, bool)> = None;
                if let Some((rpg, rpos, rino)) = replaced {
                    self.dir_erase(a, rpg, rpos)?;
                    let dst_p = self.inode_mut(a).ok_or(EIO)?;
                    if dir { dst_p.nlink = dst_p.nlink.saturating_sub(1); }
                    let mut rgone = dir;
                    let _ = self.cow_inode(rino);
                    if let Some(rs) = self.inode_mut(rino) {
                        rs.nlink = rs.nlink.saturating_sub(if dir { 2 } else { 1 });
                        rs.ctime_ns = now;
                        if rs.nlink == 0 { rgone = true; }
                    }
                    if rgone { self.parent_hints.remove(&rino); }
                    replaced_info = Some((rino, rgone));
                }
                let mode = self.inode(ino).ok_or(EIO)?.mode;
                self.dir_insert(a, new_name, ino as u64, mode)?;
                // Inserting into the same directory can promote it to hashed
                // pages or copy a checkpointed page. Erase the live record,
                // never the stale location in the original page.
                let (opg, opos) = if id == a {
                    let (pg, pos, src) = self.dir_find(id, old_name)?.ok_or(EIO)?;
                    if src != ino { return Err(EIO) }
                    (pg, pos)
                } else {
                    (opg, opos)
                };
                self.dir_erase(id, opg, opos)?;
                if id == a {
                    let p = self.inode_mut(id).ok_or(EIO)?;
                    p.mtime_ns = now;
                    p.ctime_ns = now;
                } else {
                    let p1 = self.inode_mut(id).ok_or(EIO)?;
                    if dir { p1.nlink = p1.nlink.saturating_sub(1); }
                    p1.mtime_ns = now;
                    p1.ctime_ns = now;
                    let p2 = self.inode_mut(a).ok_or(EIO)?;
                    if dir { p2.nlink += 1; }
                    p2.mtime_ns = now;
                    p2.ctime_ns = now;
                }
                let _ = self.cow_inode(ino);
                if let Some(s) = self.inode_mut(ino) { s.ctime_ns = now; }
                self.note_parent(ino, a, new_name);
                self.rename_cookie = self.rename_cookie.wrapping_add(1).max(1);
                let cookie = self.rename_cookie;
                if let Some((rino, rgone)) = replaced_info {
                    self.emit(origin, rino, 0, if rgone { IN_DELETE_SELF } else { IN_ATTRIB }, 0, 0, dir, rgone, &[]);
                }
                self.emit(origin, ino, id, IN_MOVE_SELF, IN_MOVED_FROM, cookie, dir, false, old_name);
                self.emit(origin, ino, a, 0, IN_MOVED_TO, cookie, dir, false, new_name);
                Ok(0)
            }
            SYNC => {
                self.sync_superblock();
                Ok(0)
            }
            CHECKPOINT_OP => {
                self.take_checkpoint(id as u16, now, payload)
            }
            _ => Err(EINVAL),
        };
        if res.is_ok() && op != SYNC && op != CHECKPOINT_OP {
            self.sb.epoch += 1;
            fence(Ordering::Release);
            let slot = (self.sb.generation & 1) as usize;
            unsafe { std::ptr::write_volatile((self.base + slot * PAGE) as *mut Superblock, self.sb); }
        }
        res
    }
}

fn serve_client(mut stream: UnixStream, fs: Arc<Mutex<CoordFs>>) {
    let (shm_fd, evt_fd) = match recv_handshake(stream.as_raw_fd()) {
        Some(Handshake::Vm(a, b)) => (a, b),
        Some(Handshake::Control) => {
            let mut hdr = [0u8; 4];
            if stream.read_exact(&mut hdr).is_err() { return }
            let trigger = u16::from_le_bytes([hdr[0], hdr[1]]);
            let mlen = (u16::from_le_bytes([hdr[2], hdr[3]]) as usize).min(CKPT_META_MAX);
            let mut meta = [0u8; CKPT_META_MAX];
            if mlen > 0 && stream.read_exact(&mut meta[..mlen]).is_err() { return }
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos() as i64);
            let id = {
                let mut guard = fs.lock().unwrap_or_else(|p| p.into_inner());
                guard.take_checkpoint(trigger, now, &meta[..mlen]).unwrap_or(0) as u32
            };
            let _ = stream.write_all(&id.to_le_bytes());
            return;
        }
        None => return,
    };
    let ptr = unsafe { mmap(std::ptr::null_mut(), SHM_SIZE, 3, 1, shm_fd.as_raw_fd(), 0) };
    if ptr as isize == -1 { return }
    if stream.write_all(b"K").is_err() {
        unsafe { munmap(ptr, SHM_SIZE); }
        return;
    }
    let client_id = {
        let mut guard = fs.lock().unwrap_or_else(|p| p.into_inner());
        let id = guard.next_client_id;
        guard.next_client_id += 1;
        guard.clients.push(EventClient { id, shm_ptr: ptr as usize, evt_fd: evt_fd.as_raw_fd() });
        id
    };
    let req_seq = unsafe { &*(ptr.add(SHM_REQ_SEQ) as *const AtomicU64) };
    let rep_seq = unsafe { &*(ptr.add(SHM_REP_SEQ) as *const AtomicU64) };
    let coord_sleep = unsafe { &*(ptr.add(SHM_COORD_SLEEP) as *const AtomicU32) };
    let runner_sleep = unsafe { &*(ptr.add(SHM_RUNNER_SLEEP) as *const AtomicU32) };

    let mut last_seq = 0u64;
    let mut wake = [0u8; 64];
    loop {
        // Brief spin catches back-to-back mutations in ~50 ns with 0 syscalls.
        let mut seq = req_seq.load(Ordering::Acquire);
        if seq == last_seq {
            for _ in 0..4000 {
                std::hint::spin_loop();
                seq = req_seq.load(Ordering::Acquire);
                if seq != last_seq { break }
            }
        }
        if seq == last_seq {
            coord_sleep.store(1, Ordering::SeqCst);
            fence(Ordering::SeqCst);
            seq = req_seq.load(Ordering::SeqCst);
            if seq == last_seq {
                let n = stream.read(&mut wake).unwrap_or(0);
                coord_sleep.store(0, Ordering::SeqCst);
                if n == 0 { break }
                seq = req_seq.load(Ordering::SeqCst);
                if seq == last_seq { continue }
            } else {
                coord_sleep.store(0, Ordering::SeqCst);
            }
        }
        last_seq = seq;

        let mut hdr = [0i64; 8];
        unsafe {
            let src = ptr as *const i64;
            for i in 0..8 { hdr[i] = std::ptr::read_volatile(src.add(i)); }
        }
        let plen = hdr[7].clamp(0, MAX_PAYLOAD as i64) as usize;
        let payload = unsafe { std::slice::from_raw_parts(ptr.add(64), plen) };
        let reply = {
            let mut guard = fs.lock().unwrap_or_else(|p| p.into_inner());
            match guard.handle_from(client_id, hdr, payload) {
                Ok(v) => v,
                Err(e) => e,
            }
        };
        unsafe { std::ptr::write_volatile(ptr as *mut i64, reply); }
        rep_seq.store(seq, Ordering::Release);
        fence(Ordering::SeqCst);
        if runner_sleep.load(Ordering::Acquire) != 0 {
            let b: u8 = 1;
            unsafe { send(stream.as_raw_fd(), &b as *const u8 as *const u8, 1, MSG_DONTWAIT); }
        }
    }
    {
        let mut guard = fs.lock().unwrap_or_else(|p| p.into_inner());
        guard.clients.retain(|c| c.id != client_id);
    }
    drop(evt_fd);
    unsafe { munmap(ptr, SHM_SIZE); }
}

fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 2 {
        eprintln!("usage: nanofs-coord IMAGE.nfs SOCKET_PATH [--nfs 127.0.0.1:PORT]");
        std::process::exit(2);
    }
    let fs = Arc::new(Mutex::new(CoordFs::open(&args[0])?));
    if args.len() >= 4 && args[2] == "--nfs" {
        let addr = args[3].clone();
        let nfs_fs = Arc::clone(&fs);
        std::thread::spawn(move || {
            if let Err(e) = nfs::serve(&addr, nfs_fs) {
                eprintln!("nanofs-coord: nfs serve error: {e}");
            }
        });
    }
    let _ = std::fs::remove_file(&args[1]);
    let listener = UnixListener::bind(&args[1])?;
    for conn in listener.incoming() {
        let Ok(stream) = conn else { continue };
        let fs = Arc::clone(&fs);
        std::thread::spawn(move || serve_client(stream, fs));
    }
    Ok(())
}
