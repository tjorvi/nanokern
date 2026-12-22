// NanoFS (NANOFS01): a single-file, mmap-backed microVM filesystem.
//
// All metadata (double-buffered superblock, flat InodeSlot table) and fixed
// 4 KiB pages (file data, radix-tree nodes, directory pages, freelist) live
// directly in the host-mapped image file. Zero guest RAM cache, zero SQLite,
// zero virtio-blk. Designed with flat per-inode roots and fixed CoW-friendly
// pages so multi-VM RO+RCU reads and host-coordinated writes layer on cleanly.
use core::arch::asm;
use core::ptr::{read_volatile, write_volatile};

use crate::ops::{
    ADD, ATTR, CLOSE, EINVAL, EIO, FILES, File, INFO, LIST, LOOKUP, OPEN, READ, REMOVE, RENAME,
    RESIZE, Reply, SEEK, SYNC, USED, WRITE, XATTR_GET, XATTR_LIST, XATTR_REMOVE, XATTR_SET,
};

use crate::limits::nanofs::{
    CKPT_META_MAX, DIR_PROMOTE_PAGES, DIRECT_IO_PAGES, INLINE_MAX, MAX_CHECKPOINTS, UNDO_PER_PAGE,
};

pub const MAGIC: [u8; 8] = *b"NANOFS01";
pub const PAGE: usize = 4096;
const PTRS_PER_PAGE: usize = PAGE / 8; // 512
const DIR_HDR: usize = 16; // next_page: u64, used: u16, count: u16, pad: u32
const ENT_HDR: usize = 14; // ino: u64, hash: u32, name_len: u8, d_type: u8

const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;
const S_IFREG: u32 = 0o100000;
const S_IFLNK: u32 = 0o120000;
const S_IFIFO: u32 = 0o010000;

const FLAG_INLINE: u8 = 1;
pub const SB_FLAG_COW: u32 = 1;
pub const SB_FLAG_AUTO_CKPT: u32 = 2;
pub const CKPT_TRIGGER_MANUAL: u16 = 0;
pub const CKPT_TRIGGER_VM_START: u16 = 1;
pub const CKPT_TRIGGER_VM_STOP: u16 = 2;
pub const CKPT_TRIGGER_GUEST: u16 = 3;
pub const CKPT_TRIGGER_APPLY: u16 = 4;
const CHECKPOINT_OP: i64 = 20;
const TOMB_BIT: u64 = 1u64 << 63;
const CKPT_TABLE_OFF: usize = 256;
const RPC_BELL: usize = 0x3000_0000;
const RPC_EVT_ACK: usize = 0x3000_0004;
const RPC_WINDOW: usize = 0x3000_4000; // BlockDevice.base + 16 KiB
const RPC_MAX_PAYLOAD: usize = 120 * 1024;
const SHM_EVT_RING: usize = 123904; // 0x1E400 inside 128 KiB RPC window
const EVT_RING_SLOTS: usize = crate::limits::nanofs::EVT_RING_SLOTS;
const EVT_REC_SIZE: usize = crate::limits::nanofs::EVT_REC_SIZE;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Superblock {
    pub magic: [u8; 8],
    pub page_size: u32,
    pub flags: u32,
    pub generation: u64,
    pub total_pages: u64,
    pub inode_cap: u64,
    pub inode_offset: u64,
    pub data_offset: u64,
    pub next_ino: u64,
    pub next_page: u64,
    pub free_head: u64,
    pub free_count: u64,
    pub root_ino: u64,
    pub epoch: u64,
    pub checkpoint_id: u32,
    pub ckpt_count: u32,
    pub ckpt_next_ino: u64,
    pub ckpt_next_page: u64,
    pub undo_head: u64,
    pub undo_used: u32,
    pub _sb_pad: u32,
}
const _: () = assert!(core::mem::size_of::<Superblock>() <= CKPT_TABLE_OFF);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CheckpointEntry {
    pub id: u32,
    pub trigger: u16,
    pub flags: u16,
    pub timestamp_ns: i64,
    pub next_ino: u64,
    pub next_page: u64,
    pub undo_head: u64,
    pub meta_len: u16,
    pub meta: [u8; CKPT_META_MAX],
}
const _: () = assert!(core::mem::size_of::<CheckpointEntry>() == 128);
const _: () = assert!(CKPT_TABLE_OFF + MAX_CHECKPOINTS * core::mem::size_of::<CheckpointEntry>() <= PAGE);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct InodeSlot {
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
const _: () = assert!(core::mem::size_of::<InodeSlot>() == 128);

fn hash_name(name: &[u8]) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for &b in name {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

pub struct NanoFs {
    base: usize,
    len: usize,
    pub writable: bool,
    pub shared: bool,
    pub durable: bool,
    pub writeback_failed: bool,
    pub mounted: bool,
    sb: Superblock,
    max_data_pages: u64,
    files: [File; FILES],
    // Exclusive upper bound on live handles, in memory only.
    handle_end: usize,
    // While any hold lasts, freed pages keep their contents and no file gets
    // them. `held` is the first page of a list like the freelist's, but never
    // made of the freed pages themselves. In memory only: a VM that stops
    // first leaks them, as it does unlinked files still open.
    holds: usize,
    held: u64,
    // Whether programs have mapped pages of this volume in place (LENT).
    lends: bool,
}

// Called before a name comes to be or goes, in any volume.
pub static mut RENAMED: fn() = || {};

// Called with a 16 KiB page of the image before it changes, once for each
// time it was lent.
pub static mut CHANGED: fn(usize) = |_| {};

// Which 16 KiB pages of the image programs have mapped since they last
// changed, a bit each. Only the volume with an image lends pages. 128 KiB for
// the 16 GiB an image can have, committed as far as used.
const LENT_PAGE: usize = 16 * 1024;
static mut LENT: [u64; (16 << 30) / LENT_PAGE / 64] = [0; (16 << 30) / LENT_PAGE / 64];

impl NanoFs {
    // mode: 0 = exclusive rw, 1 = ro, 2 = shared (RO mmap + host coordinator RPC), 3 = durable private
    pub fn mount(&mut self, base: usize, len: usize, mode: u8) -> bool {
        if base == 0 || len < 65536 { return false }
        let sb0 = unsafe { read_volatile(base as *const Superblock) };
        let sb1 = unsafe { read_volatile((base + PAGE) as *const Superblock) };
        let v0 = sb0.magic == MAGIC && sb0.page_size == PAGE as u32;
        let v1 = sb1.magic == MAGIC && sb1.page_size == PAGE as u32;
        let sb = match (v0, v1) {
            (true, true) => if sb1.generation > sb0.generation { sb1 } else { sb0 },
            (true, false) => sb0,
            (false, true) => sb1,
            (false, false) => return false,
        };
        if sb.inode_offset as usize + (sb.inode_cap as usize).saturating_mul(128) > sb.data_offset as usize
            || sb.data_offset as usize >= len
        {
            return false;
        }
        self.base = base;
        self.len = len;
        self.shared = mode == 2;
        self.durable = mode == 3;
        self.writable = mode != 1;
        self.sb = sb;
        self.max_data_pages = (len as u64 - sb.data_offset) / PAGE as u64;
        self.mounted = true;
        true
    }

    pub fn capacity(&self) -> u64 { self.len as u64 }

    // Format and mount an in-memory NanoFs volume over zeroed RAM (used for tmpfs).
    pub fn init_ram(&mut self, base: usize, len: usize, now: i64) -> bool {
        if base == 0 || len < (8 << 20) { return false }
        let inode_offset = (2 * PAGE) as u64;
        let inode_cap: u64 = 32768; // 4 MiB inode table
        let data_offset = inode_offset + inode_cap * 128;
        if data_offset as usize >= len { return false }
        let max_data_pages = (len as u64 - data_offset) / PAGE as u64;
        self.base = base;
        self.len = len;
        self.shared = false;
        self.writable = true;
        self.max_data_pages = max_data_pages;
        self.sb = Superblock {
            magic: MAGIC,
            page_size: PAGE as u32,
            flags: 0,
            generation: 1,
            total_pages: (len / PAGE) as u64,
            inode_cap,
            inode_offset,
            data_offset,
            next_ino: 2,
            next_page: 1,
            free_head: 0,
            free_count: 0,
            root_ino: 1,
            epoch: 0,
            checkpoint_id: 0,
            ckpt_count: 0,
            ckpt_next_ino: 0,
            ckpt_next_page: 0,
            undo_head: 0,
            undo_used: 0,
            _sb_pad: 0,
        };
        self.mounted = true;
        unsafe {
            let p = (self.base + inode_offset as usize + 128) as *mut InodeSlot;
            p.write(InodeSlot {
                ino: 1,
                mode: S_IFDIR | 0o1777,
                nlink: 2,
                uid: 0,
                gid: 0,
                size: 0,
                atime_ns: now,
                mtime_ns: now,
                ctime_ns: now,
                root_page: 0,
                tree_depth: 0,
                flags: 0,
                _pad0: [0; 2],
                mod_ckpt: 0,
                blocks: 0,
                generation: 1,
                inline: [0; INLINE_MAX],
            });
        }
        true
    }

    // Create an isolated root directory inode for an additional tmpfs mount.
    pub fn create_root_dir(&mut self, mode: u32, uid: u32, gid: u32, now: i64) -> Reply {
        if !self.mounted { return Err(EIO) }
        let ino = self.alloc_inode()?;
        unsafe {
            let p = (self.base + self.sb.inode_offset as usize + (ino as usize) * 128) as *mut InodeSlot;
            p.write(InodeSlot {
                ino,
                mode: S_IFDIR | (mode & 0o7777),
                nlink: 2,
                uid,
                gid,
                size: 0,
                atime_ns: now,
                mtime_ns: now,
                ctime_ns: now,
                root_page: 0,
                tree_depth: 0,
                flags: 0,
                _pad0: [0; 2],
                mod_ckpt: 0,
                blocks: 0,
                generation: 1,
                inline: [0; INLINE_MAX],
            });
        }
        Ok(ino as i64)
    }

    // Reclaim an unmounted tmpfs instance's root and its children.
    pub fn drop_subtree(&mut self, root_ino: i64) {
        if !self.mounted || root_ino <= 0 { return }
        let mut stack = [0i64; 64];
        let mut sp = 1usize;
        stack[0] = root_ino;
        while sp > 0 {
            sp -= 1;
            let ino = stack[sp];
            let Some(slot) = self.inode(ino).copied() else { continue };
            if slot.ino == 0 { continue }
            if slot.mode & S_IFMT == S_IFDIR && slot.root_page != 0 {
                let walk_chain = |mut pg: u64, stack: &mut [i64; 64], sp: &mut usize| {
                    while pg != 0 {
                        let Some(bytes) = self.page(pg) else { break };
                        let next = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
                        let used = u16::from_le_bytes(bytes[8..10].try_into().unwrap()) as usize;
                        let mut pos = DIR_HDR;
                        while pos + ENT_HDR <= used.min(PAGE) {
                            let cino = u64::from_le_bytes(bytes[pos..pos + 8].try_into().unwrap());
                            let nlen = bytes[pos + 12] as usize;
                            let rec = (ENT_HDR + nlen + 7) & !7;
                            if rec == 0 || pos + rec > PAGE { break }
                            if cino != 0 && (cino & TOMB_BIT) == 0 && *sp < stack.len() {
                                stack[*sp] = cino as i64;
                                *sp += 1;
                            }
                            pos += rec;
                        }
                        pg = next;
                    }
                };
                if slot.tree_depth == 0 {
                    walk_chain(slot.root_page, &mut stack, &mut sp);
                } else if let Some(buckets) = self.page_u64s(slot.root_page).copied() {
                    for &head in &buckets {
                        if head != 0 { walk_chain(head, &mut stack, &mut sp); }
                    }
                }
            }
            if !self.pinned(ino) {
                self.reclaim_inode(ino);
            }
        }
    }

    pub fn used_pages_16k(&self) -> u64 {
        if !self.mounted { return 0 }
        let used_4k = self.sb.next_page.saturating_sub(1).saturating_sub(self.sb.free_count);
        (used_4k * PAGE as u64).div_ceil(16384)
    }

    pub fn set_watch_active(&self, active: bool) {
        if !self.mounted || !self.shared { return }
        unsafe {
            let p = (RPC_WINDOW + SHM_EVT_RING + 24) as *mut u32;
            write_volatile(p, active as u32);
            asm!("dmb ish", options(nostack, preserves_flags));
        }
    }

    pub fn ack_events(&self) {
        if !self.mounted || !self.shared { return }
        unsafe {
            write_volatile(RPC_EVT_ACK as *mut u32, 1);
            asm!("dmb ish", options(nostack, preserves_flags));
        }
    }

    // Drain remote mutation events published by nanofs-coord into the shared
    // RPC window's event ring. Returns true if the ring overflowed.
    pub fn drain_events<F: FnMut(i64, i64, u32, u32, u32, bool, bool, &[u8])>(&self, mut f: F) -> bool {
        if !self.mounted || !self.shared { return false }
        let ring = RPC_WINDOW + SHM_EVT_RING;
        unsafe {
            let head_p = ring as *const u64;
            let tail_p = (ring + 8) as *mut u64;
            let ovf_p = (ring + 16) as *mut u64;
            let head = read_volatile(head_p);
            asm!("dmb ish", options(nostack, preserves_flags));
            let mut tail = read_volatile(tail_p);
            let mut name = [0u8; 255];
            while tail != head {
                let slot = (tail as usize) % EVT_RING_SLOTS;
                let rec = (ring + 32 + slot * EVT_REC_SIZE) as *const u8;
                let ino = core::ptr::read_unaligned(rec as *const i64);
                let parent = core::ptr::read_unaligned(rec.add(8) as *const i64);
                let own = core::ptr::read_unaligned(rec.add(16) as *const u32);
                let up = core::ptr::read_unaligned(rec.add(20) as *const u32);
                let cookie = core::ptr::read_unaligned(rec.add(24) as *const u32);
                let flags = core::ptr::read_unaligned(rec.add(28) as *const u16);
                let nlen = (core::ptr::read_unaligned(rec.add(30) as *const u16) as usize).min(255);
                if nlen > 0 {
                    core::ptr::copy_nonoverlapping(rec.add(32), name.as_mut_ptr(), nlen);
                }
                tail = tail.wrapping_add(1);
                asm!("dmb ish", options(nostack, preserves_flags));
                write_volatile(tail_p, tail);
                f(ino, parent, own, up, cookie, flags & 1 != 0, flags & 2 != 0, &name[..nlen]);
            }
            let ovf = read_volatile(ovf_p);
            if ovf != 0 {
                write_volatile(ovf_p, 0);
                true
            } else {
                false
            }
        }
    }

    fn rpc_in_place(&self, op: i64, id: i64, a: i64, b: i64, c: i64, now: i64, owner: (u32, u32), plen: usize) -> Reply {
        if plen > RPC_MAX_PAYLOAD { return Err(EINVAL) }
        let uid_gid = (owner.0 as u64 | ((owner.1 as u64) << 32)) as i64;
        let hdr: [i64; 8] = [op, id, a, b, c, now, uid_gid, plen as i64];
        unsafe {
            let dst = RPC_WINDOW as *mut i64;
            for (i, &w) in hdr.iter().enumerate() { write_volatile(dst.add(i), w); }
            asm!("dmb ish", options(nostack, preserves_flags));
            write_volatile(RPC_BELL as *mut u32, 1);
            asm!("dmb ish", options(nostack, preserves_flags));
            let reply = read_volatile(RPC_WINDOW as *const i64);
            if reply < 0 { Err(reply) } else { Ok(reply) }
        }
    }

    fn rpc(&self, op: i64, id: i64, a: i64, b: i64, c: i64, now: i64, owner: (u32, u32), payload: &[u8]) -> Reply {
        if payload.len() > RPC_MAX_PAYLOAD { return Err(EINVAL) }
        if !payload.is_empty() {
            unsafe {
                core::ptr::copy_nonoverlapping(payload.as_ptr(), (RPC_WINDOW + 64) as *mut u8, payload.len());
            }
        }
        self.rpc_in_place(op, id, a, b, c, now, owner, payload.len())
    }

    pub fn commit(&mut self, mode: i64) -> Reply {
        if self.durable || mode == crate::ops::SYNC_CLEAN { self.sync_superblock(); }
        if self.durable {
            return self.rpc(SYNC, mode, self.writeback_failed as i64, 0, 0, 0, (0, 0), &[])
        }
        Ok(0)
    }

    pub fn sync_superblock(&mut self) {
        if !self.mounted || !self.writable { return }
        if self.shared {
            let _ = self.rpc(SYNC, 0, 0, 0, 0, 0, (0, 0), &[]);
            return;
        }
        let old_slot = (self.sb.generation & 1) as usize;
        self.sb.generation = self.sb.generation.wrapping_add(1);
        let slot = (self.sb.generation & 1) as usize;
        unsafe {
            // Preserve the checkpoint table when ping-ponging superblock pages.
            core::ptr::copy_nonoverlapping(
                (self.base + old_slot * PAGE + CKPT_TABLE_OFF) as *const u8,
                (self.base + slot * PAGE + CKPT_TABLE_OFF) as *mut u8,
                PAGE - CKPT_TABLE_OFF,
            );
            asm!("dmb ish", options(nostack, preserves_flags));
            write_volatile((self.base + slot * PAGE) as *mut Superblock, self.sb);
            asm!("dmb ish", options(nostack, preserves_flags));
        }
    }

    pub fn live_checkpoint_id(&self) -> u32 {
        if !self.mounted { return 0 }
        if !self.shared { return self.sb.checkpoint_id }
        let sb0 = unsafe { read_volatile(self.base as *const Superblock) };
        let sb1 = unsafe { read_volatile((self.base + PAGE) as *const Superblock) };
        if sb1.magic == MAGIC && sb1.generation > sb0.generation { sb1.checkpoint_id } else { sb0.checkpoint_id }
    }

    pub fn take_checkpoint(&mut self, trigger: u16, now: i64, meta: &[u8]) -> Result<u32, i64> {
        if !self.mounted || !self.writable { return Err(-30) }
        let mlen = meta.len().min(CKPT_META_MAX);
        if self.shared {
            let id = self.rpc(CHECKPOINT_OP, trigger as i64, 0, 0, 0, now, (0, 0), &meta[..mlen])?;
            return Ok(id as u32);
        }
        let old_slot = (self.sb.generation & 1) as usize;
        let mut table = [CheckpointEntry {
            id: 0, trigger: 0, flags: 0, timestamp_ns: 0,
            next_ino: 0, next_page: 0, undo_head: 0, meta_len: 0, meta: [0; CKPT_META_MAX],
        }; MAX_CHECKPOINTS];
        unsafe {
            core::ptr::copy_nonoverlapping(
                (self.base + old_slot * PAGE + CKPT_TABLE_OFF) as *const CheckpointEntry,
                table.as_mut_ptr(),
                MAX_CHECKPOINTS,
            );
        }
        let new_id = self.sb.checkpoint_id.wrapping_add(1).max(1);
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
            core::ptr::copy_nonoverlapping(
                table.as_ptr(),
                (self.base + slot * PAGE + CKPT_TABLE_OFF) as *mut CheckpointEntry,
                MAX_CHECKPOINTS,
            );
            asm!("dmb ish", options(nostack, preserves_flags));
            write_volatile((self.base + slot * PAGE) as *mut Superblock, self.sb);
            asm!("dmb ish", options(nostack, preserves_flags));
        }
        Ok(new_id)
    }

    #[inline]
    fn active_ckpt(&self) -> u32 { self.sb.checkpoint_id.wrapping_add(1) }

    fn cow_inode(&mut self, ino: i64) -> Result<(), i64> {
        let old = *self.inode(ino).ok_or(-2)?;
        let active = self.active_ckpt();
        if self.sb.flags & SB_FLAG_COW != 0
            && (ino as u64) < self.sb.ckpt_next_ino
            && old.mod_ckpt <= self.sb.checkpoint_id
        {
            if self.sb.undo_head == 0 || (self.sb.undo_used as usize) >= UNDO_PER_PAGE {
                let pg = self.alloc_page(true)?;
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
        if let Some(s) = self.inode_mut(ino) {
            s.mod_ckpt = active;
        }
        Ok(())
    }

    fn cow_page(&mut self, pg: u64) -> Result<u64, i64> {
        if self.sb.flags & SB_FLAG_COW == 0 || pg == 0 || pg >= self.sb.ckpt_next_page {
            return Ok(pg);
        }
        let fresh = self.alloc_page(false)?;
        let src = self.page_ptr(pg).ok_or(EIO)?;
        let dst = self.page_ptr_mut(fresh).ok_or(EIO)?;
        unsafe { core::ptr::copy_nonoverlapping(src, dst, PAGE); }
        Ok(fresh)
    }

    #[inline]
    fn inode_ptr(&self, ino: i64) -> Option<*mut InodeSlot> {
        if ino <= 0 || ino as u64 >= self.sb.inode_cap { return None }
        let off = self.sb.inode_offset as usize + (ino as usize) * 128;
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

    // The same page, about to be written: whatever writes one comes here, so
    // that code in it is not run from a stale cache.
    #[inline]
    fn page_ptr_mut(&mut self, page: u64) -> Option<*mut u8> {
        let p = self.page_ptr(page)?;
        if self.lends {
            let index = (p as usize - self.base) / LENT_PAGE;
            let word = unsafe { (*(&raw mut LENT)).get_mut(index / 64) };
            if let Some(word) = word.filter(|word| **word >> (index % 64) & 1 != 0) {
                *word &= !(1 << (index % 64));
                unsafe { CHANGED(index); }
            }
        }
        Some(p)
    }

    // Programs map 16 KiB pages [first, first + count) of the image.
    pub fn lend(&mut self, first: u32, count: u32) {
        self.lends = true;
        for index in first as usize..(first + count) as usize {
            unsafe { (*(&raw mut LENT))[index / 64] |= 1 << (index % 64); }
        }
    }

    #[inline]
    fn page(&self, page: u64) -> Option<&[u8]> {
        self.page_ptr(page).map(|p| unsafe { core::slice::from_raw_parts(p, PAGE) })
    }

    #[inline]
    fn page_mut(&mut self, page: u64) -> Option<&mut [u8]> {
        self.page_ptr_mut(page).map(|p| unsafe { core::slice::from_raw_parts_mut(p, PAGE) })
    }

    #[inline]
    fn page_u64s(&self, page: u64) -> Option<&[u64; PTRS_PER_PAGE]> {
        self.page_ptr(page).map(|p| unsafe { &*(p as *const [u64; PTRS_PER_PAGE]) })
    }

    #[inline]
    fn page_u64s_mut(&mut self, page: u64) -> Option<&mut [u64; PTRS_PER_PAGE]> {
        self.page_ptr_mut(page).map(|p| unsafe { &mut *(p as *mut [u64; PTRS_PER_PAGE]) })
    }

    fn alloc_page(&mut self, zero: bool) -> Result<u64, i64> {
        if self.sb.free_head != 0 {
            let head = self.sb.free_head;
            let words = self.page_u64s_mut(head).ok_or(EIO)?;
            let count = words[1];
            if count > 0 {
                let p = words[1 + count as usize];
                words[1] = count - 1;
                self.sb.free_count = self.sb.free_count.saturating_sub(1);
                if zero { if let Some(buf) = self.page_mut(p) { buf.fill(0); } }
                return Ok(p);
            }
            self.sb.free_head = words[0];
            self.sb.free_count = self.sb.free_count.saturating_sub(1);
            if zero { if let Some(buf) = self.page_mut(head) { buf.fill(0); } }
            return Ok(head);
        }
        let p = self.sb.next_page;
        if p == 0 || p > self.max_data_pages { return Err(-28) } // ENOSPC
        self.sb.next_page = p + 1;
        // Rollback rewinds next_page without punching out the discarded
        // branch. Metadata and partial writes must never inherit its bytes.
        if zero { self.page_mut(p).ok_or(EIO)?.fill(0); }
        Ok(p)
    }

    fn alloc_pages_contiguous(&mut self, count: u64) -> Option<u64> {
        if count == 0 || self.sb.free_head != 0 { return None }
        let p = self.sb.next_page;
        if p == 0 || p.checked_add(count - 1)? > self.max_data_pages { return None }
        self.sb.next_page = p + count;
        Some(p)
    }

    pub fn hold(&mut self) { self.holds += 1; }

    pub fn release(&mut self) {
        self.holds -= 1;
        if self.holds > 0 { return }
        let mut p = core::mem::take(&mut self.held);
        while p != 0 {
            let Some(&words) = self.page_u64s(p) else { return };
            for &freed in &words[2..2 + words[1] as usize] { self.free_page(freed); }
            self.free_page(p);
            p = words[0];
        }
    }

    // Which 16 KiB page of the image holds all of the file's 16 KiB page
    // `index`, if one does.
    pub fn whole_page(&self, ino: i64, index: u64) -> Option<u32> {
        const GROUP: u64 = 4;
        if self.shared { return None }
        let slot = self.inode(ino)?;
        if (index + 1) * GROUP * PAGE as u64 > slot.size { return None }
        let first = self.file_get_page(slot, index * GROUP);
        let at = self.page_ptr(first)? as usize - self.base;
        if at % (GROUP as usize * PAGE) != 0
            || (1..GROUP).any(|i| self.file_get_page(slot, index * GROUP + i) != first + i) { return None }
        Some((at / (GROUP as usize * PAGE)) as u32)
    }

    pub fn opened(&self, handle: i64) -> i64 { self.files.get(handle as usize).map_or(0, |f| f.ino) }

    fn free_page(&mut self, p: u64) {
        if p == 0 || p > self.max_data_pages { return }
        if self.sb.flags & SB_FLAG_COW != 0 && p < self.sb.ckpt_next_page { return }
        if self.holds > 0 {
            let full = self.page_u64s(self.held).is_none_or(|words| words[1] as usize == PTRS_PER_PAGE - 2);
            if full {
                // On a full volume the page is lost until `nanofs-tool compact`,
                // rather than changed under a program.
                let Ok(list) = self.alloc_page(true) else { return };
                let next = core::mem::replace(&mut self.held, list);
                if let Some(words) = self.page_u64s_mut(list) { words[0] = next; }
            }
            if let Some(words) = self.page_u64s_mut(self.held) {
                words[2 + words[1] as usize] = p;
                words[1] += 1;
            }
            return;
        }
        if self.sb.free_head != 0 {
            if let Some(words) = self.page_u64s_mut(self.sb.free_head) {
                let count = words[1] as usize;
                if count < PTRS_PER_PAGE - 2 {
                    words[2 + count] = p;
                    words[1] = (count + 1) as u64;
                    self.sb.free_count += 1;
                    return;
                }
            }
        }
        let prev = self.sb.free_head;
        if let Some(words) = self.page_u64s_mut(p) {
            words[0] = prev;
            words[1] = 0;
            self.sb.free_head = p;
            self.sb.free_count += 1;
        }
    }

    fn alloc_inode(&mut self) -> Result<u64, i64> {
        let ino = self.sb.next_ino;
        if ino == 0 || ino >= self.sb.inode_cap { return Err(-28) }
        self.sb.next_ino = ino + 1;
        Ok(ino)
    }

    fn pinned(&self, ino: i64) -> bool { self.files[..self.handle_end].iter().any(|f| f.ino == ino) }

    fn file(&mut self, handle: i64) -> Result<&mut File, i64> {
        self.files.get_mut(handle as usize).filter(|f| f.ino > 0).ok_or(-9)
    }

    // --- Directory operations ---

    fn dir_chain_find(&self, mut pg: u64, h: u32, name: &[u8]) -> Option<(u64, usize, i64, u8)> {
        while pg != 0 {
            let data = self.page(pg)?;
            let next = u64::from_le_bytes(data[0..8].try_into().unwrap());
            let used = u16::from_le_bytes(data[8..10].try_into().unwrap()) as usize;
            if self.shared { unsafe { asm!("dmb ishld", options(nostack, preserves_flags)); } }
            let mut pos = DIR_HDR;
            while pos + ENT_HDR <= used {
                let nlen = data[pos + 12] as usize;
                let step = (ENT_HDR + nlen + 7) & !7;
                if pos + step > used { break }
                let ino = u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap());
                if (ino as i64) > 0 && nlen == name.len() {
                    let eh = u32::from_le_bytes(data[pos + 8..pos + 12].try_into().unwrap());
                    if eh == h && &data[pos + ENT_HDR..pos + ENT_HDR + nlen] == name {
                        return Some((pg, pos, ino as i64, data[pos + 13]));
                    }
                }
                pos += step;
            }
            pg = next;
        }
        None
    }

    fn dir_find(&self, parent: i64, name: &[u8]) -> Result<Option<(u64, usize, i64, u8)>, i64> {
        let slot = self.inode(parent).ok_or(-2)?;
        if slot.mode & S_IFMT != S_IFDIR { return Err(-20) }
        if slot.root_page == 0 { return Ok(None) }
        let h = hash_name(name);
        let head = if slot.tree_depth == 0 {
            slot.root_page
        } else {
            let table = self.page_u64s(slot.root_page).ok_or(EIO)?;
            table[(h as usize) & (PTRS_PER_PAGE - 1)]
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
                let next = u64::from_le_bytes(self.page(pg).ok_or(EIO)?[0..8].try_into().unwrap());
                pg = next;
                continue;
            }
            let data = self.page_mut(pg).ok_or(EIO)?;
            let used = u16::from_le_bytes(data[8..10].try_into().unwrap()) as usize;
            let used = if used < DIR_HDR { DIR_HDR } else { used };
            if used + need <= PAGE {
                data[used..used + 8].copy_from_slice(&ino.to_le_bytes());
                data[used + 8..used + 12].copy_from_slice(&h.to_le_bytes());
                data[used + 12] = name.len() as u8;
                data[used + 13] = d_type;
                data[used + ENT_HDR..used + ENT_HDR + name.len()].copy_from_slice(name);
                let new_used = (used + need) as u16;
                data[8..10].copy_from_slice(&new_used.to_le_bytes());
                let cnt = u16::from_le_bytes(data[10..12].try_into().unwrap()) + 1;
                data[10..12].copy_from_slice(&cnt.to_le_bytes());
                return Ok((head, pages));
            }
            pg = u64::from_le_bytes(data[0..8].try_into().unwrap());
        }
        let fresh = self.alloc_page(false)?;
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
        Ok((fresh, pages + 1))
    }

    fn dir_promote(&mut self, parent: i64) -> Result<(), i64> {
        let old_head = self.inode(parent).ok_or(EIO)?.root_page;
        let table_pg = self.alloc_page(true)?;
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
            self.free_page(pg);
            pg = next;
        }
        let slot = self.inode_mut(parent).ok_or(EIO)?;
        slot.root_page = table_pg;
        slot.tree_depth = 1;
        Ok(())
    }

    fn dir_insert(&mut self, parent: i64, name: &[u8], ino: u64, mode: u32) -> Result<(), i64> {
        unsafe { RENAMED(); }
        self.cow_inode(parent)?;
        let h = hash_name(name);
        let dt = ((mode >> 12) & 15) as u8;
        let (mut root, depth) = {
            let s = self.inode(parent).ok_or(-2)?;
            (s.root_page, s.tree_depth)
        };
        if depth == 0 {
            let (new_head, pages) = self.dir_chain_insert(root, ino, h, dt, name)?;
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
                self.inode_mut(parent).ok_or(EIO)?.root_page = root;
            }
            let b = (h as usize) & (PTRS_PER_PAGE - 1);
            let bhead = self.page_u64s(root).ok_or(EIO)?[b];
            let (new_head, _) = self.dir_chain_insert(bhead, ino, h, dt, name)?;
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
        // CoW nodes from head down to target so links never mutate pre-checkpoint pages.
        let mut chain = [0u64; 64];
        let mut n = 0usize;
        let mut cur = head;
        while cur != 0 && n < chain.len() {
            chain[n] = cur;
            n += 1;
            if cur == target { break }
            cur = u64::from_le_bytes(self.page(cur).ok_or(EIO)?[0..8].try_into().unwrap());
        }
        if n == 0 || chain[n - 1] != target { return Err(EIO) }
        let mut child_new = self.cow_page(target)?;
        let new_target = child_new;
        for i in (0..n - 1).rev() {
            let p_new = self.cow_page(chain[i])?;
            self.page_mut(p_new).ok_or(EIO)?[0..8].copy_from_slice(&child_new.to_le_bytes());
            child_new = p_new;
        }
        Ok((child_new, new_target))
    }

    fn dir_erase(&mut self, parent: i64, mut pg: u64, pos: usize) -> Result<(), i64> {
        unsafe { RENAMED(); }
        self.cow_inode(parent)?;
        if self.sb.flags & SB_FLAG_COW != 0 && pg < self.sb.ckpt_next_page {
            let (mut root, depth) = {
                let s = self.inode(parent).ok_or(EIO)?;
                (s.root_page, s.tree_depth)
            };
            if depth == 0 {
                let (new_head, new_pg) = self.cow_dir_chain(root, pg)?;
                self.inode_mut(parent).ok_or(EIO)?.root_page = new_head;
                pg = new_pg;
            } else {
                let h = u32::from_le_bytes(self.page(pg).ok_or(EIO)?[pos + 8..pos + 12].try_into().unwrap());
                let new_root = self.cow_page(root)?;
                if new_root != root {
                    root = new_root;
                    self.inode_mut(parent).ok_or(EIO)?.root_page = root;
                }
                let b = (h as usize) & (PTRS_PER_PAGE - 1);
                let bhead = self.page_u64s(root).ok_or(EIO)?[b];
                let (new_head, new_pg) = self.cow_dir_chain(bhead, pg)?;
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
        let s = self.inode_mut(parent).ok_or(EIO)?;
        s.size = s.size.saturating_sub(1);
        Ok(())
    }

    fn free_dir_pages(&mut self, root: u64, depth: u8) {
        if root == 0 { return }
        if depth == 0 {
            let mut pg = root;
            while pg != 0 {
                let next = self.page(pg).map_or(0, |d| u64::from_le_bytes(d[0..8].try_into().unwrap()));
                self.free_page(pg);
                pg = next;
            }
        } else {
            for i in 0..PTRS_PER_PAGE {
                let mut pg = self.page_u64s(root).map_or(0, |t| t[i]);
                while pg != 0 {
                    let next = self.page(pg).map_or(0, |d| u64::from_le_bytes(d[0..8].try_into().unwrap()));
                    self.free_page(pg);
                    pg = next;
                }
            }
            self.free_page(root);
        }
    }

    // --- File radix-tree operations ---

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

    fn file_promote_inline(&mut self, ino: i64) -> Result<(), i64> {
        let (size, inline) = {
            let s = self.inode(ino).ok_or(EIO)?;
            if s.flags & FLAG_INLINE == 0 { return Ok(()) }
            (s.size as usize, s.inline)
        };
        let pg = self.alloc_page(true)?;
        if size > 0 {
            let take = size.min(INLINE_MAX);
            self.page_mut(pg).ok_or(EIO)?[..take].copy_from_slice(&inline[..take]);
        }
        let s = self.inode_mut(ino).ok_or(EIO)?;
        s.flags &= !FLAG_INLINE;
        s.root_page = pg;
        s.tree_depth = 0;
        s.blocks = 1;
        Ok(())
    }

    fn file_ensure_page(&mut self, ino: i64, index: u64, zero_data: bool) -> Result<u64, i64> {
        if index >= (PTRS_PER_PAGE * PTRS_PER_PAGE) as u64 { return Err(-27) } // EFBIG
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
        // Promote depth if needed
        let need_depth: u8 = if index == 0 { 0 } else if index < PTRS_PER_PAGE as u64 { 1 } else { 2 };
        while depth < need_depth {
            let new_root = self.alloc_page(true)?;
            if root != 0 {
                self.page_u64s_mut(new_root).ok_or(EIO)?[0] = root;
            }
            root = new_root;
            depth += 1;
            let s = self.inode_mut(ino).ok_or(EIO)?;
            s.root_page = root;
            s.tree_depth = depth;
        }
        match depth {
            0 => {
                if root == 0 {
                    let pg = self.alloc_page(zero_data)?;
                    let s = self.inode_mut(ino).ok_or(EIO)?;
                    s.root_page = pg;
                    s.blocks += 1;
                    Ok(pg)
                } else {
                    let pg = self.cow_page(root)?;
                    if pg != root { self.inode_mut(ino).ok_or(EIO)?.root_page = pg; }
                    Ok(pg)
                }
            }
            1 => {
                let new_root = self.cow_page(root)?;
                if new_root != root {
                    root = new_root;
                    self.inode_mut(ino).ok_or(EIO)?.root_page = root;
                }
                let existing = self.page_u64s(root).ok_or(EIO)?[index as usize];
                if existing != 0 {
                    let pg = self.cow_page(existing)?;
                    if pg != existing { self.page_u64s_mut(root).ok_or(EIO)?[index as usize] = pg; }
                    return Ok(pg);
                }
                let pg = self.alloc_page(zero_data)?;
                self.page_u64s_mut(root).ok_or(EIO)?[index as usize] = pg;
                self.inode_mut(ino).ok_or(EIO)?.blocks += 1;
                Ok(pg)
            }
            2 => {
                let new_root = self.cow_page(root)?;
                if new_root != root {
                    root = new_root;
                    self.inode_mut(ino).ok_or(EIO)?.root_page = root;
                }
                let hi = (index / PTRS_PER_PAGE as u64) as usize;
                let lo = (index % PTRS_PER_PAGE as u64) as usize;
                let mut l1 = self.page_u64s(root).ok_or(EIO)?[hi];
                if l1 == 0 {
                    l1 = self.alloc_page(true)?;
                    self.page_u64s_mut(root).ok_or(EIO)?[hi] = l1;
                } else {
                    let new_l1 = self.cow_page(l1)?;
                    if new_l1 != l1 {
                        l1 = new_l1;
                        self.page_u64s_mut(root).ok_or(EIO)?[hi] = l1;
                    }
                }
                let existing = self.page_u64s(l1).ok_or(EIO)?[lo];
                if existing != 0 {
                    let pg = self.cow_page(existing)?;
                    if pg != existing { self.page_u64s_mut(l1).ok_or(EIO)?[lo] = pg; }
                    return Ok(pg);
                }
                let pg = self.alloc_page(zero_data)?;
                self.page_u64s_mut(l1).ok_or(EIO)?[lo] = pg;
                self.inode_mut(ino).ok_or(EIO)?.blocks += 1;
                Ok(pg)
            }
            _ => Err(EIO),
        }
    }

    fn free_file_pages(&mut self, root: u64, depth: u8, from_index: u64) -> (u64, u64) {
        if root == 0 { return (0, 0) }
        let mut freed = 0u64;
        let mut new_root = root;
        match depth {
            0 => {
                if from_index == 0 {
                    self.free_page(root);
                    freed = 1;
                    new_root = 0;
                }
            }
            1 => {
                let mut r = root;
                if from_index > 0 && self.sb.flags & SB_FLAG_COW != 0 && r < self.sb.ckpt_next_page {
                    if let Ok(nr) = self.cow_page(r) { r = nr; new_root = nr; }
                }
                for i in (from_index as usize)..PTRS_PER_PAGE {
                    let pg = self.page_u64s(r).map_or(0, |t| t[i]);
                    if pg != 0 {
                        if from_index > 0 { if let Some(t) = self.page_u64s_mut(r) { t[i] = 0; } }
                        self.free_page(pg);
                        freed += 1;
                    }
                }
                if from_index == 0 { self.free_page(r); new_root = 0; }
            }
            2 => {
                let start_hi = (from_index / PTRS_PER_PAGE as u64) as usize;
                let start_lo = (from_index % PTRS_PER_PAGE as u64) as usize;
                let mut r = root;
                if from_index > 0 && self.sb.flags & SB_FLAG_COW != 0 && r < self.sb.ckpt_next_page {
                    if let Ok(nr) = self.cow_page(r) { r = nr; new_root = nr; }
                }
                for hi in start_hi..PTRS_PER_PAGE {
                    let mut l1 = self.page_u64s(r).map_or(0, |t| t[hi]);
                    if l1 == 0 { continue }
                    let lo0 = if hi == start_hi { start_lo } else { 0 };
                    if from_index > 0 && lo0 > 0 && self.sb.flags & SB_FLAG_COW != 0 && l1 < self.sb.ckpt_next_page {
                        if let Ok(nl1) = self.cow_page(l1) {
                            l1 = nl1;
                            if let Some(t) = self.page_u64s_mut(r) { t[hi] = l1; }
                        }
                    }
                    for lo in lo0..PTRS_PER_PAGE {
                        let pg = self.page_u64s(l1).map_or(0, |t| t[lo]);
                        if pg != 0 {
                            if from_index > 0 && lo0 > 0 { if let Some(t) = self.page_u64s_mut(l1) { t[lo] = 0; } }
                            self.free_page(pg);
                            freed += 1;
                        }
                    }
                    if lo0 == 0 {
                        if from_index > 0 { if let Some(t) = self.page_u64s_mut(r) { t[hi] = 0; } }
                        self.free_page(l1);
                    }
                }
                if from_index == 0 { self.free_page(r); new_root = 0; }
            }
            _ => {}
        }
        (freed, new_root)
    }

    fn reclaim_inode(&mut self, ino: i64) {
        let Some(slot) = self.inode(ino).copied() else { return };
        if slot.nlink != 0 || self.pinned(ino) { return }
        let _ = self.cow_inode(ino);
        if slot.flags & FLAG_INLINE == 0 && slot.root_page != 0 {
            if slot.mode & S_IFMT == S_IFDIR {
                self.free_dir_pages(slot.root_page, slot.tree_depth);
            } else {
                self.free_file_pages(slot.root_page, slot.tree_depth, 0);
            }
        }
        if let Some(s) = self.inode_mut(ino) { s.ino = 0; }
    }

    // --- Fast direct VFS helpers ---

    pub fn lookup_mode(&self, parent: i64, name: &[u8]) -> Result<(i64, i64), i64> {
        if !(1..=255).contains(&name.len()) { return Err(-36) }
        if name.contains(&0) || name.contains(&b'/') || matches!(name, b"." | b"..") { return Err(EINVAL) }
        let Some((_, _, ino, dt)) = self.dir_find(parent, name)? else { return Err(-2) };
        if dt != 0 {
            Ok((ino, (dt as i64) << 12))
        } else {
            let mode = self.inode(ino).ok_or(EIO)?.mode as i64;
            Ok((ino, mode))
        }
    }

    /// Fast create/link when VFS resolve() already confirmed the name does not exist.
    pub fn add_absent(&mut self, parent: i64, name: &[u8], mut mode: u32, source: i64, target: &[u8], now: i64, mut owner: (u32, u32)) -> Reply {
        if !self.writable { return Err(-30) }
        if !(1..=255).contains(&name.len()) { return Err(-36) }
        if name.contains(&0) || name.contains(&b'/') || matches!(name, b"." | b"..") { return Err(EINVAL) }
        if target.len() > 4096 { return Err(EINVAL) }
        if self.shared {
            unsafe {
                let dst = (RPC_WINDOW + 64) as *mut u8;
                core::ptr::copy_nonoverlapping(name.as_ptr(), dst, name.len());
                if !target.is_empty() {
                    core::ptr::copy_nonoverlapping(target.as_ptr(), dst.add(name.len()), target.len());
                }
            }
            let (b_arg, c_arg) = if source != 0 { (0, source) } else { (mode as i64, target.len() as i64) };
            return self.rpc_in_place(ADD, parent, name.len() as i64, b_arg, c_arg, now, owner, name.len() + target.len());
        }
        let dir = (mode & S_IFMT) == S_IFDIR;
        let (ino, imode) = if source != 0 {
            self.cow_inode(source)?;
            let s = self.inode_mut(source).ok_or(-2)?;
            if s.mode & S_IFMT == S_IFDIR { return Err(-1) }
            s.nlink += 1;
            s.ctime_ns = now;
            (source as u64, s.mode)
        } else {
            let p = self.inode(parent).ok_or(-2)?;
            if p.mode & 0o2000 != 0 {
                if dir { mode |= 0o2000; }
                owner.1 = p.gid;
            }
            let ino = self.alloc_inode()?;
            let mut slot = InodeSlot {
                ino,
                mode,
                nlink: if dir { 2 } else { 1 },
                uid: owner.0,
                gid: owner.1,
                size: target.len() as u64,
                atime_ns: now,
                mtime_ns: now,
                ctime_ns: now,
                root_page: 0,
                tree_depth: 0,
                flags: 0,
                _pad0: [0; 2],
                mod_ckpt: self.active_ckpt(),
                blocks: 0,
                generation: 1,
                inline: [0; INLINE_MAX],
            };
            if !target.is_empty() {
                if target.len() <= INLINE_MAX {
                    slot.flags = FLAG_INLINE;
                    slot.inline[..target.len()].copy_from_slice(target);
                } else {
                    let pg = self.alloc_page(false)?;
                    self.page_mut(pg).ok_or(EIO)?[..target.len()].copy_from_slice(target);
                    slot.root_page = pg;
                    slot.blocks = 1;
                }
            }
            let off = self.sb.inode_offset as usize + (ino as usize) * 128;
            unsafe { *((self.base + off) as *mut InodeSlot) = slot; }
            (ino, mode)
        };
        self.dir_insert(parent, name, ino, imode)?;
        let p = self.inode_mut(parent).ok_or(EIO)?;
        if dir { p.nlink += 1; }
        p.mtime_ns = now;
        p.ctime_ns = now;
        Ok(ino as i64)
    }

    pub fn inode_mode(&self, ino: i64) -> Result<i64, i64> {
        let slot = self.inode(ino).ok_or(-2)?;
        Ok(slot.mode as i64)
    }

    pub fn read_file(&self, ino: i64, mut offset: u64, out: &mut [u8]) -> Result<usize, i64> {
        let slot = self.inode(ino).ok_or(-2)?;
        if offset >= slot.size { return Ok(0) }
        let len = out.len().min((slot.size - offset) as usize);
        if slot.flags & FLAG_INLINE != 0 {
            // Older images can hold inline files that claim to be larger. The rest is a hole.
            let start = (offset as usize).min(INLINE_MAX);
            let take = len.min(INLINE_MAX - start);
            out[..take].copy_from_slice(&slot.inline[start..start + take]);
            out[take..len].fill(0);
            return Ok(len);
        }
        let mut rest = &mut out[..len];
        while !rest.is_empty() {
            let index = offset / PAGE as u64;
            let within = (offset % PAGE as u64) as usize;
            let count = rest.len().min(PAGE - within);
            let (chunk, tail) = rest.split_at_mut(count);
            let pg = self.file_get_page(slot, index);
            if pg == 0 {
                chunk.fill(0);
            } else {
                let src = self.page(pg).ok_or(EIO)?;
                chunk.copy_from_slice(&src[within..within + count]);
            }
            offset += count as u64;
            rest = tail;
        }
        Ok(len)
    }

    fn write_file(&mut self, ino: i64, mut offset: u64, now: i64, mut data: &[u8]) -> Result<usize, i64> {
        let total = data.len();
        if total == 0 { return Ok(0) }
        let end = offset.checked_add(total as u64).ok_or(-27)?;
        self.cow_inode(ino)?;
        // Fast inline path for tiny files <= 40 bytes
        {
            let s = self.inode_mut(ino).ok_or(-2)?;
            // A file that truncate grew past the inline area needs pages.
            if (s.flags & FLAG_INLINE != 0 || s.root_page == 0) && end.max(s.size) <= INLINE_MAX as u64 {
                if s.flags & FLAG_INLINE == 0 {
                    s.flags |= FLAG_INLINE;
                    s.inline.fill(0);
                }
                s.inline[offset as usize..end as usize].copy_from_slice(data);
                if end > s.size { s.size = end; }
                s.mtime_ns = now;
                s.ctime_ns = now;
                s.generation += 1;
                return Ok(total);
            }
        }
        while !data.is_empty() {
            let index = offset / PAGE as u64;
            let within = (offset % PAGE as u64) as usize;
            let count = data.len().min(PAGE - within);
            let (chunk, tail) = data.split_at(count);
            let pg = self.file_ensure_page(ino, index, !(within == 0 && count == PAGE))?;
            self.page_mut(pg).ok_or(EIO)?[within..within + count].copy_from_slice(chunk);
            offset += count as u64;
            data = tail;
        }
        let s = self.inode_mut(ino).ok_or(EIO)?;
        if end > s.size { s.size = end; }
        s.mtime_ns = now;
        s.ctime_ns = now;
        s.generation += 1;
        Ok(total)
    }

    /// Zero-copy read directly from NanoFS mmap pages via `copy_out(done, slice)`.
    pub fn read_direct<F>(&mut self, handle: i64, pos: i64, len: usize, mut copy_out: F) -> Reply
    where
        F: FnMut(usize, &[u8]) -> Result<(), i64>,
    {
        static ZERO_PAGE: [u8; PAGE] = [0u8; PAGE];
        let f = *self.file(handle)?;
        let mut offset = match pos {
            -1 => f.pos,
            n if n >= 0 => n,
            _ => return Err(EINVAL),
        } as u64;
        let slot = *self.inode(f.ino).ok_or(-2)?;
        if offset >= slot.size || len == 0 { return Ok(0) }
        let total = len.min((slot.size - offset) as usize);
        let mut done = 0usize;
        if slot.flags & FLAG_INLINE != 0 && offset < INLINE_MAX as u64 {
            // Older images can hold inline files that claim to be larger. The rest is a hole.
            let start = offset as usize;
            done = total.min(INLINE_MAX - start);
            copy_out(0, &slot.inline[start..start + done])?;
            offset += done as u64;
        }
        while done < total {
            let index = offset / PAGE as u64;
            let within = (offset % PAGE as u64) as usize;
            let rem = total - done;
            let pg = self.file_get_page(&slot, index);
            if pg == 0 {
                let count = rem.min(PAGE - within);
                copy_out(done, &ZERO_PAGE[..count])?;
                offset += count as u64;
                done += count;
                continue;
            }
            // Coalesce contiguous NanoFS pages into one transfer (up to 256 KiB).
            let mut run_bytes = rem.min(PAGE - within);
            let mut run_pages = 1u64;
            while run_bytes < rem && run_pages < DIRECT_IO_PAGES as u64 {
                let next_pg = self.file_get_page(&slot, index + run_pages);
                if next_pg != pg + run_pages { break }
                run_pages += 1;
                run_bytes = (run_bytes + PAGE).min(rem);
            }
            let ptr = self.page_ptr(pg).ok_or(EIO)?;
            let slice = unsafe { core::slice::from_raw_parts(ptr.add(within), run_bytes) };
            copy_out(done, slice)?;
            offset += run_bytes as u64;
            done += run_bytes;
        }
        if pos < 0 { self.file(handle)?.pos = offset as i64; }
        Ok(done as i64)
    }

    /// Zero-copy write directly into NanoFS mmap pages via `copy_in(done, slice)`.
    pub fn write_direct<F>(&mut self, handle: i64, pos: i64, now: i64, len: usize, mut copy_in: F) -> Reply
    where
        F: FnMut(usize, &mut [u8]) -> Result<(), i64>,
    {
        if !self.writable { return Err(-30) }
        let f = *self.file(handle)?;
        if self.shared {
            if len == 0 { return Ok(0) }
            let mut offset = match pos {
                -2 => self.inode(f.ino).ok_or(-2)?.size as i64,
                -1 => f.pos,
                n if n >= 0 => n,
                _ => return Err(EINVAL),
            };
            let mut done = 0usize;
            while done < len {
                let chunk = (len - done).min(RPC_MAX_PAYLOAD);
                let dst = unsafe { core::slice::from_raw_parts_mut((RPC_WINDOW + 64) as *mut u8, chunk) };
                copy_in(done, dst)?;
                let req_off = if pos == -2 && done == 0 { -2 } else { offset };
                let n = self.rpc_in_place(WRITE, f.ino, req_off, chunk as i64, 0, now, (0, 0), chunk)? as usize;
                offset = if req_off == -2 {
                    self.inode(f.ino).map_or(offset + n as i64, |s| s.size as i64)
                } else {
                    offset + n as i64
                };
                done += n;
                if n < chunk { break }
            }
            if pos < 0 { self.file(handle)?.pos = offset; }
            return Ok(done as i64);
        }
        let mut offset = match pos {
            -2 => self.inode(f.ino).ok_or(-2)?.size as i64,
            -1 => f.pos,
            n if n >= 0 => n,
            _ => return Err(EINVAL),
        } as u64;
        if len == 0 { return Ok(0) }
        let end = offset.checked_add(len as u64).ok_or(-27)?;
        self.cow_inode(f.ino)?;
        // Fast inline path for tiny files <= 40 bytes.
        {
            let s = self.inode_mut(f.ino).ok_or(-2)?;
            // A file that truncate grew past the inline area needs pages.
            if (s.flags & FLAG_INLINE != 0 || s.root_page == 0) && end.max(s.size) <= INLINE_MAX as u64 {
                if s.flags & FLAG_INLINE == 0 {
                    s.flags |= FLAG_INLINE;
                    s.inline.fill(0);
                }
                copy_in(0, &mut s.inline[offset as usize..end as usize])?;
                if end > s.size { s.size = end; }
                s.mtime_ns = now;
                s.ctime_ns = now;
                s.generation += 1;
                if pos < 0 { self.file(handle)?.pos = end as i64; }
                return Ok(len as i64);
            }
        }
        let mut done = 0usize;
        while done < len {
            let index = offset / PAGE as u64;
            let within = (offset % PAGE as u64) as usize;
            let rem = len - done;
            // Fast contiguous multi-page allocation & transfer for page-aligned writes.
            if within == 0 && rem > PAGE && self.sb.free_head == 0
                && (self.sb.flags & SB_FLAG_COW == 0 || (f.ino as u64) >= self.sb.ckpt_next_ino)
            {
                let want = rem.div_ceil(PAGE).min(DIRECT_IO_PAGES);
                let last_index = index + want as u64 - 1;
                if last_index < (PTRS_PER_PAGE * PTRS_PER_PAGE) as u64 && want >= 2 {
                    // Promote inline/depth once for the whole run.
                    let (is_inline, mut root, mut depth) = {
                        let s = self.inode(f.ino).ok_or(EIO)?;
                        (s.flags & FLAG_INLINE != 0, s.root_page, s.tree_depth)
                    };
                    if is_inline {
                        self.file_promote_inline(f.ino)?;
                        let s = self.inode(f.ino).ok_or(EIO)?;
                        root = s.root_page;
                        depth = s.tree_depth;
                    }
                    let need_depth: u8 = if last_index < PTRS_PER_PAGE as u64 { 1 } else { 2 };
                    while depth < need_depth {
                        let new_root = self.alloc_page(true)?;
                        if root != 0 {
                            self.page_u64s_mut(new_root).ok_or(EIO)?[0] = root;
                        }
                        root = new_root;
                        depth += 1;
                        let s = self.inode_mut(f.ino).ok_or(EIO)?;
                        s.root_page = root;
                        s.tree_depth = depth;
                    }
                    let table_pg = if depth == 1 {
                        root
                    } else {
                        let hi = (index / PTRS_PER_PAGE as u64) as usize;
                        let mut l1 = self.page_u64s(root).ok_or(EIO)?[hi];
                        if l1 == 0 {
                            l1 = self.alloc_page(true)?;
                            self.page_u64s_mut(root).ok_or(EIO)?[hi] = l1;
                        }
                        l1
                    };
                    let lo = (index % PTRS_PER_PAGE as u64) as usize;
                    let max_here = want.min(PTRS_PER_PAGE - lo);
                    let table = self.page_u64s(table_pg).ok_or(EIO)?;
                    let mut empty_run = 0usize;
                    while empty_run < max_here && table[lo + empty_run] == 0 {
                        empty_run += 1;
                    }
                    if empty_run >= 2 {
                        if let Some(first_pg) = self.alloc_pages_contiguous(empty_run as u64) {
                            let table_mut = self.page_u64s_mut(table_pg).ok_or(EIO)?;
                            for k in 0..empty_run {
                                table_mut[lo + k] = first_pg + k as u64;
                            }
                            self.inode_mut(f.ino).ok_or(EIO)?.blocks += empty_run as u64;
                            let run_bytes = (empty_run * PAGE).min(rem);
                            let ptr = self.page_ptr_mut(first_pg).ok_or(EIO)?;
                            for k in 1..empty_run as u64 { self.page_ptr_mut(first_pg + k); }
                            let slice = unsafe { core::slice::from_raw_parts_mut(ptr, run_bytes) };
                            copy_in(done, slice)?;
                            offset += run_bytes as u64;
                            done += run_bytes;
                            continue;
                        }
                    }
                }
            }
            let count = rem.min(PAGE - within);
            let pg = self.file_ensure_page(f.ino, index, !(within == 0 && count == PAGE))?;
            let dst = &mut self.page_mut(pg).ok_or(EIO)?[within..within + count];
            copy_in(done, dst)?;
            offset += count as u64;
            done += count;
        }
        let s = self.inode_mut(f.ino).ok_or(EIO)?;
        if end > s.size { s.size = end; }
        s.mtime_ns = now;
        s.ctime_ns = now;
        s.generation += 1;
        if pos < 0 { self.file(handle)?.pos = offset as i64; }
        Ok(done as i64)
    }

    fn resize_file(&mut self, ino: i64, new_size: u64, now: i64) -> Result<i64, i64> {
        self.cow_inode(ino)?;
        let old = *self.inode(ino).ok_or(-2)?;
        if old.flags & FLAG_INLINE != 0 {
            if new_size <= INLINE_MAX as u64 {
                let s = self.inode_mut(ino).ok_or(EIO)?;
                if new_size < old.size { s.inline[new_size as usize..].fill(0); }
                s.size = new_size;
                s.mtime_ns = now;
                s.ctime_ns = now;
                return Ok(0);
            }
            self.file_promote_inline(ino)?;
        }
        if new_size < old.size {
            let first_drop = new_size.div_ceil(PAGE as u64);
            if new_size % PAGE as u64 != 0 {
                let existing = self.file_get_page(self.inode(ino).ok_or(EIO)?, new_size / PAGE as u64);
                if existing != 0 {
                    let pg = self.file_ensure_page(ino, new_size / PAGE as u64, true)?;
                    self.page_mut(pg).ok_or(EIO)?[(new_size % PAGE as u64) as usize..].fill(0);
                }
            }
            let (root, depth) = {
                let s = self.inode(ino).ok_or(EIO)?;
                (s.root_page, s.tree_depth)
            };
            let (freed, new_root) = self.free_file_pages(root, depth, first_drop);
            let s = self.inode_mut(ino).ok_or(EIO)?;
            s.blocks = s.blocks.saturating_sub(freed);
            s.root_page = new_root;
            if first_drop == 0 { s.tree_depth = 0; }
        }
        let s = self.inode_mut(ino).ok_or(EIO)?;
        s.size = new_size;
        s.mtime_ns = now;
        s.ctime_ns = now;
        s.generation += 1;
        Ok(0)
    }

    fn list_dir(&self, parent: i64, buf: &mut [u8], key_len: usize, cap: usize, sorted: bool) -> Result<i64, i64> {
        let slot = self.inode(parent).ok_or(-2)?;
        if slot.mode & S_IFMT != S_IFDIR { return Err(-20) }
        if slot.root_page == 0 { return Ok(0) }
        let mut key = [0u8; 256];
        if key_len > 0 { key[..key_len].copy_from_slice(&buf[..key_len]); }
        let mut skipping = key_len > 0;
        let mut used = 0usize;
        let mut full = false;

        let buckets: usize = if slot.tree_depth == 0 { 1 } else { PTRS_PER_PAGE };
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
                if self.shared { unsafe { asm!("dmb ishld", options(nostack, preserves_flags)); } }
                let mut pos = DIR_HDR;
                while pos + ENT_HDR <= end {
                    let nlen = data[pos + 12] as usize;
                    let step = (ENT_HDR + nlen + 7) & !7;
                    if pos + step > end { break }
                    let ino = u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap());
                    if (ino as i64) > 0 {
                        let name = &data[pos + ENT_HDR..pos + ENT_HDR + nlen];
                        if sorted {
                            // Overlay pages share a lexical cursor across layers.
                            // The key can be absent here. Keep the first page
                            // after it in the caller's buffer, even for hashed dirs.
                            let size = 10 + nlen;
                            if name > &key[..key_len] {
                                let mut at = 0;
                                while at < used {
                                    let end = at + 10 + buf[at + 9] as usize;
                                    if name < &buf[at + 10..end] { break }
                                    at = end;
                                }
                                if at + size > cap {
                                    // This entry belongs before any later names.
                                    used = at;
                                    full = true;
                                } else if at < used || !full {
                                    let mut keep = at;
                                    while keep < used {
                                        let end = keep + 10 + buf[keep + 9] as usize;
                                        if end + size > cap { full = true; break }
                                        keep = end;
                                    }
                                    buf.copy_within(at..keep, at + size);
                                    buf[at..at + 8].copy_from_slice(&ino.to_le_bytes());
                                    buf[at + 8] = data[pos + 13];
                                    buf[at + 9] = nlen as u8;
                                    buf[at + 10..at + size].copy_from_slice(name);
                                    used = keep + size;
                                }
                            }
                        } else if skipping {
                            if nlen == key_len && name == &key[..key_len] { skipping = false; }
                        } else {
                            if used + 10 + nlen > cap { return Ok(used as i64) }
                            buf[used..used + 8].copy_from_slice(&ino.to_le_bytes());
                            buf[used + 8] = data[pos + 13];
                            buf[used + 9] = nlen as u8;
                            buf[used + 10..used + 10 + nlen].copy_from_slice(name);
                            used += 10 + nlen;
                        }
                    }
                    pos += step;
                }
                pg = next;
            }
        }
        Ok(used as i64)
    }

    // --- Volume::operation-compatible entry point ---

    pub fn request_as(&mut self, [op, id, a, b, c, now]: [i64; 6], buf: &mut [u8], owner: (u32, u32)) -> Reply {
        if id < 0 || now < 0 { return Err(EINVAL) }
        match op {
            LOOKUP | ADD | REMOVE => {
                if !(1..=255).contains(&a) { return Err(-36) }
                let nlen = a as usize;
                let mut name = [0u8; 256];
                name[..nlen].copy_from_slice(&buf[..nlen]);
                let name = &name[..nlen];
                if name.contains(&0) || name.contains(&b'/') || matches!(name, b"." | b"..") {
                    return Err(EINVAL);
                }
                let found = self.dir_find(id, name)?;
                if op == LOOKUP {
                    return found.map(|(_, _, ino, _)| ino).ok_or(-2);
                }
                if !self.writable { return Err(-30) }
                if self.shared {
                    let plen = if op == ADD && b != 0 { nlen + (c as usize).min(4096) } else { nlen };
                    return self.rpc(op, id, a, b, c, now, owner, &buf[..plen.min(buf.len())]);
                }
                if op == ADD {
                    if found.is_some() { return Err(-17) }
                    let (target_len, source) = if b == 0 { (0usize, c) } else { (c as usize, 0) };
                    if target_len > 4096 { return Err(EINVAL) }
                    let dir = (b as u32 & S_IFMT) == S_IFDIR;
                    let (ino, mode) = if source != 0 {
                        self.cow_inode(source)?;
                        let s = self.inode_mut(source).ok_or(-2)?;
                        if s.mode & S_IFMT == S_IFDIR { return Err(-1) }
                        s.nlink += 1;
                        s.ctime_ns = now;
                        (source as u64, s.mode)
                    } else {
                        let ino = self.alloc_inode()?;
                        let mode = b as u32;
                        let mut slot = InodeSlot {
                            ino,
                            mode,
                            nlink: if dir { 2 } else { 1 },
                            uid: owner.0,
                            gid: owner.1,
                            size: target_len as u64,
                            atime_ns: now,
                            mtime_ns: now,
                            ctime_ns: now,
                            root_page: 0,
                            tree_depth: 0,
                            flags: 0,
                            _pad0: [0; 2],
                            mod_ckpt: self.active_ckpt(),
                            blocks: 0,
                            generation: 1,
                            inline: [0; INLINE_MAX],
                        };
                        if target_len > 0 {
                            let target = &buf[nlen..nlen + target_len];
                            if target_len <= INLINE_MAX {
                                slot.flags = FLAG_INLINE;
                                slot.inline[..target_len].copy_from_slice(target);
                            } else {
                                let pg = self.alloc_page(false)?;
                                self.page_mut(pg).ok_or(EIO)?[..target_len].copy_from_slice(target);
                                slot.root_page = pg;
                                slot.blocks = 1;
                            }
                        }
                        let off = self.sb.inode_offset as usize + (ino as usize) * 128;
                        unsafe { *((self.base + off) as *mut InodeSlot) = slot; }
                        (ino, mode)
                    };
                    self.dir_insert(id, name, ino, mode)?;
                    let p = self.inode_mut(id).ok_or(EIO)?;
                    if dir { p.nlink += 1; }
                    p.mtime_ns = now;
                    p.ctime_ns = now;
                    Ok(ino as i64)
                } else {
                    let Some((pg, pos, ino, _)) = found else { return Err(-2) };
                    let dir = b != 0;
                    if dir && self.inode(ino).ok_or(EIO)?.size > 0 { return Err(-39) }
                    self.dir_erase(id, pg, pos)?;
                    let p = self.inode_mut(id).ok_or(EIO)?;
                    if dir { p.nlink = p.nlink.saturating_sub(1); }
                    p.mtime_ns = now;
                    p.ctime_ns = now;
                    let _ = self.cow_inode(ino);
                    if let Some(s) = self.inode_mut(ino) {
                        s.nlink = s.nlink.saturating_sub(if dir { 2 } else { 1 });
                        s.ctime_ns = now;
                    }
                    self.reclaim_inode(ino);
                    Ok(0)
                }
            }
            INFO => {
                let s = *self.inode(id).ok_or(-2)?;
                let blk = if s.blocks > 0 { s.blocks.div_ceil(4) } else if s.size > 0 { 1 } else { 0 };
                let words: [i64; 11] = [
                    s.ino as i64, s.mode as i64, s.uid as i64, s.gid as i64,
                    s.nlink as i64, s.size as i64, s.atime_ns, s.mtime_ns,
                    s.ctime_ns, s.ctime_ns, blk as i64,
                ];
                for (i, w) in words.iter().enumerate() {
                    buf[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
                }
                if s.mode & S_IFMT == S_IFLNK || (s.mode & S_IFMT == 0o020000 && s.size > 0) {
                    let tlen = (s.size as usize).min(4096);
                    if s.flags & FLAG_INLINE != 0 {
                        buf[88..88 + tlen].copy_from_slice(&s.inline[..tlen]);
                    } else if s.root_page != 0 {
                        buf[88..88 + tlen].copy_from_slice(&self.page(s.root_page).ok_or(EIO)?[..tlen]);
                    }
                    Ok(tlen as i64)
                } else {
                    Ok(0)
                }
            }
            LIST if (0..=255).contains(&a) => {
                let cap = if b > 0 { buf.len().min(b as usize) } else { buf.len() };
                self.list_dir(id, buf, a as usize, cap, b > 0)
            }
            OPEN => {
                let slot = self.files.iter().position(|f| f.ino == 0).ok_or(-23)?;
                let s = self.inode(id).ok_or(-2)?;
                if !matches!(s.mode & S_IFMT, S_IFREG | S_IFIFO) { return Err(-2) }
                self.handle_end = self.handle_end.max(slot + 1);
                self.files[slot] = File { ino: id, pos: 0 };
                Ok(slot as i64)
            }
            CLOSE => {
                let ino = core::mem::take(self.file(id)?).ino;
                while self.handle_end > 0 && self.files[self.handle_end - 1].ino == 0 {
                    self.handle_end -= 1;
                }
                if self.writable && !self.shared { self.reclaim_inode(ino); }
                Ok(0)
            }
            READ | WRITE => {
                let f = *self.file(id)?;
                let pos = match a {
                    -2 if op == WRITE => self.inode(f.ino).ok_or(-2)?.size as i64,
                    -1 => f.pos,
                    n => n,
                };
                if pos < 0 || !(0..=buf.len() as i64).contains(&b) { return Err(EINVAL) }
                let n = if op == READ {
                    self.read_file(f.ino, pos as u64, &mut buf[..b as usize])? as i64
                } else {
                    if !self.writable { return Err(-30) }
                    if self.shared {
                        let mut done = 0usize;
                        let total = b as usize;
                        let mut off = pos;
                        while done < total {
                            let chunk = (total - done).min(RPC_MAX_PAYLOAD);
                            let req_off = if a == -2 && done == 0 { -2 } else { off };
                            let w = self.rpc(WRITE, f.ino, req_off, chunk as i64, 0, now, owner, &buf[done..done + chunk])? as usize;
                            off = if req_off == -2 {
                                self.inode(f.ino).map_or(off + w as i64, |s| s.size as i64)
                            } else {
                                off + w as i64
                            };
                            done += w;
                            if w < chunk { break }
                        }
                        if a < 0 { self.file(id)?.pos = off; }
                        return Ok(done as i64);
                    }
                    self.write_file(f.ino, pos as u64, now, &buf[..b as usize])? as i64
                };
                if a < 0 { self.file(id)?.pos = pos + n; }
                Ok(n)
            }
            SEEK => {
                let f = *self.file(id)?;
                let base = match b {
                    0 => 0,
                    1 => f.pos,
                    2 => self.inode(f.ino).ok_or(-2)?.size as i64,
                    _ => return Err(EINVAL),
                };
                let new_pos = base.checked_add(a).filter(|&n| n >= 0).ok_or(EINVAL)?;
                self.file(id)?.pos = new_pos;
                Ok(new_pos)
            }
            SYNC => {
                if a == 0 { self.sync_superblock(); }
                Ok(0)
            }
            USED => Ok((self.sb.next_page.saturating_sub(self.sb.free_count) / 4) as i64),
            RESIZE => {
                if !self.writable { return Err(-30) }
                if self.shared { return self.rpc(RESIZE, id, a, 0, 0, now, owner, &[]) }
                self.resize_file(id, a as u64, now)
            }
            ATTR => {
                if !self.writable { return Err(-30) }
                if self.shared { return self.rpc(ATTR, id, a, b, c, now, owner, &[]) }
                self.cow_inode(id)?;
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
                Ok(0)
            }
            RENAME if (1..=255).contains(&b) && (1..=255).contains(&c.abs()) => {
                if !self.writable { return Err(-30) }
                let dir = c < 0;
                let (olen, nlen) = (b as usize, c.abs() as usize);
                if self.shared {
                    return self.rpc(RENAME, id, a, b, c, now, owner, &buf[..olen + nlen]);
                }
                let mut old_name = [0u8; 256];
                let mut new_name = [0u8; 256];
                old_name[..olen].copy_from_slice(&buf[..olen]);
                new_name[..nlen].copy_from_slice(&buf[olen..olen + nlen]);
                let (old_name, new_name) = (&old_name[..olen], &new_name[..nlen]);
                let Some((opg, opos, ino, _)) = self.dir_find(id, old_name)? else { return Err(-2) };
                let replaced = self.dir_find(a, new_name)?;
                if let Some((_, _, rino, _)) = replaced {
                    if rino == ino { return Ok(0) }
                    if dir && self.inode(rino).ok_or(EIO)?.size > 0 { return Err(-39) }
                }
                if let Some((rpg, rpos, rino, _)) = replaced {
                    self.dir_erase(a, rpg, rpos)?;
                    let dst_p = self.inode_mut(a).ok_or(EIO)?;
                    if dir { dst_p.nlink = dst_p.nlink.saturating_sub(1); }
                    let _ = self.cow_inode(rino);
                    if let Some(rs) = self.inode_mut(rino) {
                        rs.nlink = rs.nlink.saturating_sub(if dir { 2 } else { 1 });
                        rs.ctime_ns = now;
                    }
                    self.reclaim_inode(rino);
                }
                let mode = self.inode(ino).ok_or(EIO)?.mode;
                self.dir_erase(id, opg, opos)?;
                self.dir_insert(a, new_name, ino as u64, mode)?;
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
                Ok(0)
            }
            XATTR_GET => {
                let nlen = (a as usize).min(buf.len());
                if &buf[..nlen] == b"user.nanofs.checkpoint" {
                    let mut num = self.live_checkpoint_id();
                    let mut tmp = [0u8; 16];
                    let mut k = 0usize;
                    if num == 0 {
                        tmp[0] = b'0';
                        k = 1;
                    } else {
                        while num > 0 {
                            tmp[k] = b'0' + (num % 10) as u8;
                            num /= 10;
                            k += 1;
                        }
                        tmp[..k].reverse();
                    }
                    let cap = b as usize;
                    if cap == 0 { return Ok(k as i64) }
                    if cap < k { return Err(-34) } // ERANGE
                    buf[..k].copy_from_slice(&tmp[..k]);
                    return Ok(k as i64);
                }
                Err(-61) // ENODATA
            }
            XATTR_LIST => Ok(0),
            XATTR_SET => {
                let nlen = (a as usize).min(buf.len());
                let vlen = (b as usize).min(buf.len().saturating_sub(nlen));
                if &buf[..nlen] == b"user.nanofs.checkpoint" {
                    let mut label = [0u8; CKPT_META_MAX];
                    let take = vlen.min(CKPT_META_MAX);
                    label[..take].copy_from_slice(&buf[nlen..nlen + take]);
                    self.take_checkpoint(CKPT_TRIGGER_GUEST, now, &label[..take])?;
                    return Ok(0);
                }
                Err(-95) // EOPNOTSUPP
            }
            XATTR_REMOVE => Err(-95),
            _ => Err(EINVAL),
        }
    }
}
