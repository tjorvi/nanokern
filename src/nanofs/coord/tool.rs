//! Composable CLI for NanoFS (NANOFS01): checkpoints, CoW rollback, OCI layer
//! extraction & application, and offline compaction. Zero external deps.
//!
//! Usage:
//!   nanofs-tool list IMAGE.nfs
//!   nanofs-tool config IMAGE.nfs [--cow=on|off] [--auto-ckpt=on|off]
//!   nanofs-tool checkpoint IMAGE.nfs [--label LABEL]
//!   nanofs-tool checkpoint --socket SOCK [--label LABEL]
//!   nanofs-tool rollback IMAGE.nfs ID
//!   nanofs-tool layer IMAGE.nfs FROM_ID [--to ID] [OUT.tar]
//!   nanofs-tool apply IMAGE.nfs LAYER.tar [--label LABEL]
//!   nanofs-tool compact IMAGE.nfs
use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{Ordering, fence};

const PAGE: usize = 4096;
const MAGIC: [u8; 8] = *b"NANOFS01";
const PTRS_PER_PAGE: usize = PAGE / 8;
const GROUP: usize = 4; // Pages in one of the guest's 16 KiB pages.
const INLINE_MAX: usize = 40;
const DIR_HDR: usize = 16;
const ENT_HDR: usize = 14;
const DIR_PROMOTE_PAGES: usize = 1;
const CKPT_TABLE_OFF: usize = 256;
const MAX_CHECKPOINTS: usize = 30;
const CKPT_META_MAX: usize = 86;
const UNDO_PER_PAGE: usize = 31;
const TOMB_BIT: u64 = 1u64 << 63;

const SB_FLAG_COW: u32 = 1;
const SB_FLAG_AUTO_CKPT: u32 = 2;
const FLAG_INLINE: u8 = 1;

const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;
const S_IFREG: u32 = 0o100000;
const S_IFLNK: u32 = 0o120000;

unsafe extern "C" {
    fn mmap(addr: *mut u8, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut u8;
    fn munmap(addr: *mut u8, len: usize) -> i32;
    fn msync(addr: *mut u8, len: usize, flags: i32) -> i32;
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

impl Default for CheckpointEntry {
    fn default() -> Self {
        Self {
            id: 0, trigger: 0, flags: 0, timestamp_ns: 0,
            next_ino: 0, next_page: 0, undo_head: 0, meta_len: 0,
            meta: [0; CKPT_META_MAX],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct InodeSlot {
    ino: u64,
    mode: u32,
    nlink: u32,
    uid: u32,
    gid: u32,
    size: u64,
    atime_ns: i64,
    mtime_ns: i64,
    ctime_ns: i64,
    root_page: u64,
    tree_depth: u8,
    flags: u8,
    _pad0: [u8; 2],
    mod_ckpt: u32,
    blocks: u64,
    generation: u64,
    inline: [u8; INLINE_MAX],
}

fn hash_name(name: &[u8]) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for &b in name {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

fn now_ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as i64)
}

fn fmt_utc(ns: i64) -> String {
    if ns <= 0 { return "-".to_string() }
    let secs = ns / 1_000_000_000;
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // Howard Hinnant civil_from_days
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = y + if mo <= 2 { 1 } else { 0 };
    format!("{yr:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

fn trigger_name(t: u16) -> &'static str {
    match t {
        0 => "manual",
        1 => "vm_start",
        2 => "vm_stop",
        3 => "guest",
        4 => "apply_layer",
        _ => "other",
    }
}

struct Image {
    base: usize,
    size: usize,
    writable: bool,
    sb: Superblock,
    max_data_pages: u64,
    // Pages skipped to align a group since the last checkpoint, for whatever
    // needs one page. Lost if none does before the tool exits.
    spare: Vec<u64>,
}

impl Drop for Image {
    fn drop(&mut self) {
        unsafe {
            if self.writable { msync(self.base as *mut u8, self.size, 0x0010); }
            munmap(self.base as *mut u8, self.size);
        }
    }
}

impl Image {
    fn open(path: &str, writable: bool) -> io::Result<Self> {
        let file = OpenOptions::new().read(true).write(writable).open(path)?;
        let size = file.metadata()?.len() as usize;
        if size < 2 * PAGE {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "truncated NanoFS image"));
        }
        // Private mappings allow undo replay without modifying the input file.
        let prot = 3;
        let flags = if writable { 1 } else { 2 }; // MAP_SHARED / MAP_PRIVATE
        let ptr = unsafe { mmap(std::ptr::null_mut(), size, prot, flags, file.as_raw_fd(), 0) };
        if ptr as isize == -1 { return Err(io::Error::last_os_error()) }
        let base = ptr as usize;
        let sb0 = unsafe { std::ptr::read_volatile(base as *const Superblock) };
        let sb1 = unsafe { std::ptr::read_volatile((base + PAGE) as *const Superblock) };
        let sb = match (sb0.magic == MAGIC, sb1.magic == MAGIC) {
            (true, true) => if sb1.generation > sb0.generation { sb1 } else { sb0 },
            (true, false) => sb0,
            (false, true) => sb1,
            (false, false) => {
                unsafe { munmap(ptr, size); }
                return Err(io::Error::new(io::ErrorKind::InvalidData, "not a NANOFS01 image"));
            }
        };
        let max_data_pages = (size as u64 - sb.data_offset) / PAGE as u64;
        Ok(Self { base, size, writable, sb, max_data_pages, spare: Vec::new() })
    }

    fn checkpoints(&self) -> Vec<CheckpointEntry> {
        let slot = (self.sb.generation & 1) as usize;
        let count = (self.sb.ckpt_count as usize).min(MAX_CHECKPOINTS);
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let e = unsafe {
                std::ptr::read_volatile((self.base + slot * PAGE + CKPT_TABLE_OFF + i * 128) as *const CheckpointEntry)
            };
            out.push(e);
        }
        out
    }

    fn commit_superblock(&mut self, table: &[CheckpointEntry]) {
        self.sb.generation = self.sb.generation.wrapping_add(1);
        let slot = (self.sb.generation & 1) as usize;
        let count = table.len().min(MAX_CHECKPOINTS);
        self.sb.ckpt_count = count as u32;
        unsafe {
            let dst = (self.base + slot * PAGE + CKPT_TABLE_OFF) as *mut u8;
            std::ptr::write_bytes(dst, 0, PAGE - CKPT_TABLE_OFF);
            std::ptr::copy_nonoverlapping(table.as_ptr(), dst as *mut CheckpointEntry, count);
            fence(Ordering::Release);
            std::ptr::write_volatile((self.base + slot * PAGE) as *mut Superblock, self.sb);
        }
    }

    fn inode(&self, ino: u64) -> Option<InodeSlot> {
        if ino == 0 || ino >= self.sb.inode_cap { return None }
        let off = self.sb.inode_offset as usize + (ino as usize) * 128;
        if off + 128 > self.size { return None }
        let s = unsafe { std::ptr::read_volatile((self.base + off) as *const InodeSlot) };
        if s.ino != ino { None } else { Some(s) }
    }

    fn write_inode(&mut self, ino: u64, slot: InodeSlot) {
        let off = self.sb.inode_offset as usize + (ino as usize) * 128;
        unsafe { std::ptr::write_volatile((self.base + off) as *mut InodeSlot, slot); }
    }

    fn page(&self, pg: u64) -> Option<&[u8]> {
        if pg == 0 || pg > self.max_data_pages { return None }
        let off = self.sb.data_offset as usize + (pg as usize - 1) * PAGE;
        Some(unsafe { std::slice::from_raw_parts((self.base + off) as *const u8, PAGE) })
    }

    fn page_mut(&mut self, pg: u64) -> Option<&mut [u8]> {
        if pg == 0 || pg > self.max_data_pages { return None }
        let off = self.sb.data_offset as usize + (pg as usize - 1) * PAGE;
        Some(unsafe { std::slice::from_raw_parts_mut((self.base + off) as *mut u8, PAGE) })
    }

    fn page_u64s(&self, pg: u64) -> Option<&[u64; PTRS_PER_PAGE]> {
        if pg == 0 || pg > self.max_data_pages { return None }
        let off = self.sb.data_offset as usize + (pg as usize - 1) * PAGE;
        Some(unsafe { &*((self.base + off) as *const [u64; PTRS_PER_PAGE]) })
    }

    fn page_u64s_mut(&mut self, pg: u64) -> Option<&mut [u64; PTRS_PER_PAGE]> {
        if pg == 0 || pg > self.max_data_pages { return None }
        let off = self.sb.data_offset as usize + (pg as usize - 1) * PAGE;
        Some(unsafe { &mut *((self.base + off) as *mut [u64; PTRS_PER_PAGE]) })
    }

    // The first of GROUP pages that lie in one 16 KiB page of the image, which
    // a VM can map into programs where it is.
    fn alloc_group(&mut self) -> io::Result<u64> {
        let offset = |p: u64| self.sb.data_offset + (p - 1) * PAGE as u64;
        let mut p = self.sb.next_page;
        if p == 0 { return Err(io::Error::other("invalid NanoFS allocation")) }
        while offset(p) % (GROUP * PAGE) as u64 != 0 { p += 1; }
        if p + GROUP as u64 - 1 > self.max_data_pages {
            return Err(io::Error::new(io::ErrorKind::StorageFull, "NanoFS out of pages"));
        }
        self.spare.extend(self.sb.next_page..p);
        self.sb.next_page = p + GROUP as u64;
        Ok(p)
    }

    fn alloc_page(&mut self) -> io::Result<u64> {
        if let Some(p) = self.spare.pop() {
            self.page_mut(p).ok_or(io::Error::other("invalid NanoFS allocation"))?.fill(0);
            return Ok(p);
        }
        let p = self.sb.next_page;
        if p == 0 || p > self.max_data_pages {
            return Err(io::Error::new(io::ErrorKind::StorageFull, "NanoFS out of pages"));
        }
        self.sb.next_page = p + 1;
        // A rollback can reuse pages from a discarded branch.
        self.page_mut(p).ok_or(io::Error::other("invalid NanoFS allocation"))?.fill(0);
        Ok(p)
    }

    fn alloc_inode(&mut self) -> io::Result<u64> {
        let ino = self.sb.next_ino;
        if ino == 0 || ino >= self.sb.inode_cap {
            return Err(io::Error::new(io::ErrorKind::StorageFull, "NanoFS out of inodes"));
        }
        self.sb.next_ino = ino + 1;
        Ok(ino)
    }

    fn file_get_page(&self, slot: &InodeSlot, index: u64) -> u64 {
        if slot.flags & FLAG_INLINE != 0 || slot.root_page == 0 { return 0 }
        match slot.tree_depth {
            0 => if index == 0 { slot.root_page } else { 0 },
            1 => self.page_u64s(slot.root_page).map_or(0, |t| t.get(index as usize).copied().unwrap_or(0)),
            2 => {
                let hi = (index / PTRS_PER_PAGE as u64) as usize;
                let lo = (index % PTRS_PER_PAGE as u64) as usize;
                let l1 = self.page_u64s(slot.root_page).map_or(0, |t| t.get(hi).copied().unwrap_or(0));
                if l1 == 0 { 0 } else { self.page_u64s(l1).map_or(0, |t| t[lo]) }
            }
            _ => 0,
        }
    }

    fn read_all_file(&self, slot: &InodeSlot) -> Vec<u8> {
        let len = slot.size as usize;
        let mut out = vec![0u8; len];
        if len == 0 { return out }
        if slot.flags & FLAG_INLINE != 0 {
            let take = len.min(INLINE_MAX);
            out[..take].copy_from_slice(&slot.inline[..take]);
            return out;
        }
        let mut off = 0usize;
        while off < len {
            let idx = (off / PAGE) as u64;
            let take = (len - off).min(PAGE);
            let pg = self.file_get_page(slot, idx);
            if pg != 0 {
                if let Some(src) = self.page(pg) {
                    out[off..off + take].copy_from_slice(&src[..take]);
                }
            }
            off += take;
        }
        out
    }

    // Returns (live_entries: Vec<(name, ino)>, tombstones: Vec<(name, del_ckpt)>)
    fn dir_scan(&self, dir_ino: u64) -> (Vec<(Vec<u8>, u64)>, Vec<(Vec<u8>, u32)>) {
        let mut live = Vec::new();
        let mut tombs = Vec::new();
        let Some(slot) = self.inode(dir_ino) else { return (live, tombs) };
        if slot.root_page == 0 { return (live, tombs) }
        let buckets = if slot.tree_depth == 0 { 1 } else { PTRS_PER_PAGE };
        for b in 0..buckets {
            let mut pg = if slot.tree_depth == 0 {
                slot.root_page
            } else {
                self.page_u64s(slot.root_page).map_or(0, |t| t[b])
            };
            while pg != 0 {
                let Some(data) = self.page(pg) else { break };
                let next = u64::from_le_bytes(data[0..8].try_into().unwrap());
                let used = u16::from_le_bytes(data[8..10].try_into().unwrap()) as usize;
                let mut pos = DIR_HDR;
                while pos + ENT_HDR <= used {
                    let nlen = data[pos + 12] as usize;
                    let step = (ENT_HDR + nlen + 7) & !7;
                    if pos + step > used { break }
                    let raw = u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap());
                    let name = data[pos + ENT_HDR..pos + ENT_HDR + nlen].to_vec();
                    if raw & TOMB_BIT != 0 {
                        tombs.push((name, (raw & !TOMB_BIT) as u32));
                    } else if raw != 0 {
                        live.push((name, raw));
                    }
                    pos += step;
                }
                pg = next;
            }
        }
        (live, tombs)
    }

    fn take_checkpoint(&mut self, trigger: u16, label: &str) -> u32 {
        let mut table = self.checkpoints();
        let new_id = self.sb.checkpoint_id.wrapping_add(1).max(1);
        let mbytes = label.as_bytes();
        let mlen = mbytes.len().min(CKPT_META_MAX);
        let mut entry = CheckpointEntry {
            id: new_id,
            trigger,
            flags: if self.sb.flags & SB_FLAG_COW != 0 { 1 } else { 0 },
            timestamp_ns: now_ns(),
            next_ino: self.sb.next_ino,
            next_page: self.sb.next_page,
            undo_head: self.sb.undo_head,
            meta_len: mlen as u16,
            meta: [0; CKPT_META_MAX],
        };
        entry.meta[..mlen].copy_from_slice(&mbytes[..mlen]);
        if table.len() < MAX_CHECKPOINTS {
            table.push(entry);
        } else {
            table.remove(0);
            table.push(entry);
        }
        self.sb.checkpoint_id = new_id;
        self.sb.ckpt_next_ino = self.sb.next_ino;
        self.sb.ckpt_next_page = self.sb.next_page;
        self.spare.clear(); // Now the checkpoint's.
        self.sb.undo_head = 0;
        self.sb.undo_used = 0;
        if self.sb.flags & SB_FLAG_COW != 0 {
            self.sb.free_head = 0;
            self.sb.free_count = 0;
        }
        self.commit_superblock(&table);
        new_id
    }

    fn replay_undo_chain(&mut self, mut pg: u64) -> usize {
        let mut restored = 0usize;
        while pg != 0 {
            let Some(data) = self.page(pg) else { break };
            let prev = u64::from_le_bytes(data[0..8].try_into().unwrap());
            let count = (u32::from_le_bytes(data[8..12].try_into().unwrap()) as usize).min(UNDO_PER_PAGE);
            let mut saved = Vec::with_capacity(count);
            for i in 0..count {
                let s = unsafe { std::ptr::read_unaligned(data.as_ptr().add(128 + i * 128) as *const InodeSlot) };
                saved.push(s);
            }
            for s in saved.into_iter().rev() {
                if s.ino > 0 && s.ino < self.sb.inode_cap {
                    self.write_inode(s.ino, s);
                    restored += 1;
                }
            }
            pg = prev;
        }
        restored
    }

    fn cow_inode(&mut self, ino: u64) -> io::Result<()> {
        let Some(old) = self.inode(ino) else { return Ok(()) };
        let active = self.sb.checkpoint_id.wrapping_add(1);
        if self.sb.flags & SB_FLAG_COW != 0
            && ino < self.sb.ckpt_next_ino
            && old.mod_ckpt <= self.sb.checkpoint_id
        {
            if self.sb.undo_head == 0 || (self.sb.undo_used as usize) >= UNDO_PER_PAGE {
                let pg = self.alloc_page()?;
                let prev = self.sb.undo_head;
                let data = self.page_mut(pg).unwrap();
                data.fill(0);
                data[0..8].copy_from_slice(&prev.to_le_bytes());
                self.sb.undo_head = pg;
                self.sb.undo_used = 0;
            }
            let idx = self.sb.undo_used as usize;
            let new_used = self.sb.undo_used + 1;
            let upg = self.sb.undo_head;
            let data = self.page_mut(upg).unwrap();
            unsafe { *(data.as_mut_ptr().add(128 + idx * 128) as *mut InodeSlot) = old; }
            data[8..12].copy_from_slice(&new_used.to_le_bytes());
            self.sb.undo_used = new_used;
        }
        let mut s = old;
        s.mod_ckpt = active;
        self.write_inode(ino, s);
        Ok(())
    }

    fn cow_page(&mut self, pg: u64) -> io::Result<u64> {
        if self.sb.flags & SB_FLAG_COW == 0 || pg == 0 || pg >= self.sb.ckpt_next_page {
            return Ok(pg);
        }
        let fresh = self.alloc_page()?;
        let copy = self.page(pg).unwrap().to_vec();
        self.page_mut(fresh).unwrap().copy_from_slice(&copy);
        Ok(fresh)
    }

    fn dir_find(&self, parent: u64, name: &[u8]) -> Option<(u64, usize, u64)> {
        let slot = self.inode(parent)?;
        if slot.root_page == 0 { return None }
        let h = hash_name(name);
        let mut pg = if slot.tree_depth == 0 {
            slot.root_page
        } else {
            self.page_u64s(slot.root_page)?[(h as usize) & (PTRS_PER_PAGE - 1)]
        };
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
                        return Some((pg, pos, ino));
                    }
                }
                pos += step;
            }
            pg = next;
        }
        None
    }

    fn dir_chain_insert(&mut self, head: u64, ino: u64, h: u32, dt: u8, name: &[u8]) -> io::Result<(u64, usize)> {
        let need = (ENT_HDR + name.len() + 7) & !7;
        let mut pg = head;
        let mut pages = 0usize;
        while pg != 0 {
            pages += 1;
            if self.sb.flags & SB_FLAG_COW != 0 && pg < self.sb.ckpt_next_page {
                pg = u64::from_le_bytes(self.page(pg).unwrap()[0..8].try_into().unwrap());
                continue;
            }
            let data = self.page_mut(pg).unwrap();
            let used = (u16::from_le_bytes(data[8..10].try_into().unwrap()) as usize).max(DIR_HDR);
            if used + need <= PAGE {
                data[used..used + 8].copy_from_slice(&ino.to_le_bytes());
                data[used + 8..used + 12].copy_from_slice(&h.to_le_bytes());
                data[used + 12] = name.len() as u8;
                data[used + 13] = dt;
                data[used + ENT_HDR..used + ENT_HDR + name.len()].copy_from_slice(name);
                data[8..10].copy_from_slice(&((used + need) as u16).to_le_bytes());
                let cnt = u16::from_le_bytes(data[10..12].try_into().unwrap()) + 1;
                data[10..12].copy_from_slice(&cnt.to_le_bytes());
                return Ok((head, pages));
            }
            pg = u64::from_le_bytes(data[0..8].try_into().unwrap());
        }
        let fresh = self.alloc_page()?;
        let data = self.page_mut(fresh).unwrap();
        data.fill(0);
        data[0..8].copy_from_slice(&head.to_le_bytes());
        let pos = DIR_HDR;
        data[pos..pos + 8].copy_from_slice(&ino.to_le_bytes());
        data[pos + 8..pos + 12].copy_from_slice(&h.to_le_bytes());
        data[pos + 12] = name.len() as u8;
        data[pos + 13] = dt;
        data[pos + ENT_HDR..pos + ENT_HDR + name.len()].copy_from_slice(name);
        data[8..10].copy_from_slice(&((pos + need) as u16).to_le_bytes());
        data[10..12].copy_from_slice(&1u16.to_le_bytes());
        Ok((fresh, pages + 1))
    }

    fn dir_insert(&mut self, parent: u64, name: &[u8], ino: u64, mode: u32) -> io::Result<()> {
        self.cow_inode(parent)?;
        let h = hash_name(name);
        let dt = ((mode >> 12) & 15) as u8;
        let mut p = self.inode(parent).unwrap();
        if p.tree_depth == 0 {
            let (new_head, pages) = self.dir_chain_insert(p.root_page, ino, h, dt, name)?;
            p.root_page = new_head;
            p.size += 1;
            self.write_inode(parent, p);
            if pages > DIR_PROMOTE_PAGES {
                let table_pg = self.alloc_page()?;
                self.page_mut(table_pg).unwrap().fill(0);
                let mut pg = p.root_page;
                while pg != 0 {
                    let copy = self.page(pg).unwrap().to_vec();
                    let next = u64::from_le_bytes(copy[0..8].try_into().unwrap());
                    let used = u16::from_le_bytes(copy[8..10].try_into().unwrap()) as usize;
                    let mut pos = DIR_HDR;
                    while pos + ENT_HDR <= used {
                        let nlen = copy[pos + 12] as usize;
                        let step = (ENT_HDR + nlen + 7) & !7;
                        if pos + step > used { break }
                        let eino = u64::from_le_bytes(copy[pos..pos + 8].try_into().unwrap());
                        if eino != 0 {
                            let eh = u32::from_le_bytes(copy[pos + 8..pos + 12].try_into().unwrap());
                            let edt = copy[pos + 13];
                            let b = (eh as usize) & (PTRS_PER_PAGE - 1);
                            let bhead = self.page_u64s(table_pg).unwrap()[b];
                            let (nh, _) = self.dir_chain_insert(bhead, eino, eh, edt, &copy[pos + ENT_HDR..pos + ENT_HDR + nlen])?;
                            self.page_u64s_mut(table_pg).unwrap()[b] = nh;
                        }
                        pos += step;
                    }
                    pg = next;
                }
                p.root_page = table_pg;
                p.tree_depth = 1;
                self.write_inode(parent, p);
            }
        } else {
            let nr = self.cow_page(p.root_page)?;
            p.root_page = nr;
            let b = (h as usize) & (PTRS_PER_PAGE - 1);
            let bhead = self.page_u64s(nr).unwrap()[b];
            let (nh, _) = self.dir_chain_insert(bhead, ino, h, dt, name)?;
            self.page_u64s_mut(nr).unwrap()[b] = nh;
            p.size += 1;
            self.write_inode(parent, p);
        }
        Ok(())
    }

    fn dir_erase(&mut self, parent: u64, name: &[u8]) -> io::Result<Option<u64>> {
        let Some((mut pg, pos, del_ino)) = self.dir_find(parent, name) else { return Ok(None) };
        self.cow_inode(parent)?;
        if self.sb.flags & SB_FLAG_COW != 0 && pg < self.sb.ckpt_next_page {
            let mut p = self.inode(parent).unwrap();
            let cow_chain = |img: &mut Self, head: u64, target: u64| -> io::Result<(u64, u64)> {
                let mut chain = Vec::new();
                let mut cur = head;
                while cur != 0 {
                    chain.push(cur);
                    if cur == target { break }
                    cur = u64::from_le_bytes(img.page(cur).unwrap()[0..8].try_into().unwrap());
                }
                let mut child = img.cow_page(target)?;
                let new_t = child;
                for &node in chain[..chain.len() - 1].iter().rev() {
                    let pn = img.cow_page(node)?;
                    img.page_mut(pn).unwrap()[0..8].copy_from_slice(&child.to_le_bytes());
                    child = pn;
                }
                Ok((child, new_t))
            };
            if p.tree_depth == 0 {
                let (nh, npg) = cow_chain(self, p.root_page, pg)?;
                p.root_page = nh;
                self.write_inode(parent, p);
                pg = npg;
            } else {
                let h = hash_name(name);
                let nr = self.cow_page(p.root_page)?;
                p.root_page = nr;
                self.write_inode(parent, p);
                let b = (h as usize) & (PTRS_PER_PAGE - 1);
                let bhead = self.page_u64s(nr).unwrap()[b];
                let (nh, npg) = cow_chain(self, bhead, pg)?;
                self.page_u64s_mut(nr).unwrap()[b] = nh;
                pg = npg;
            }
        }
        let ckpt_id = self.sb.checkpoint_id;
        let ckpt_next_ino = self.sb.ckpt_next_ino;
        let marker: u64 = if ckpt_id > 0 && del_ino < ckpt_next_ino {
            TOMB_BIT | (ckpt_id.wrapping_add(1) as u64)
        } else {
            0
        };
        let data = self.page_mut(pg).unwrap();
        data[pos..pos + 8].copy_from_slice(&marker.to_le_bytes());
        let cnt = u16::from_le_bytes(data[10..12].try_into().unwrap()).saturating_sub(1);
        data[10..12].copy_from_slice(&cnt.to_le_bytes());
        let mut p = self.inode(parent).unwrap();
        p.size = p.size.saturating_sub(1);
        self.write_inode(parent, p);
        Ok(Some(del_ino))
    }

    fn write_file_all(&mut self, ino: u64, bytes: &[u8]) -> io::Result<()> {
        let mut s = self.inode(ino).unwrap();
        s.size = bytes.len() as u64;
        if bytes.len() <= INLINE_MAX {
            s.flags = FLAG_INLINE;
            s.root_page = 0;
            s.tree_depth = 0;
            s.blocks = 0;
            s.inline = [0; INLINE_MAX];
            s.inline[..bytes.len()].copy_from_slice(bytes);
            self.write_inode(ino, s);
            return Ok(());
        }
        let npages = bytes.len().div_ceil(PAGE);
        let mut pages = Vec::with_capacity(npages);
        let whole = bytes.len() / (GROUP * PAGE) * GROUP;
        let mut group = 0;
        for (i, chunk) in bytes.chunks(PAGE).enumerate() {
            if i < whole && i % GROUP == 0 { group = self.alloc_group()?; }
            let pg = if i < whole { group + (i % GROUP) as u64 } else { self.alloc_page()? };
            let dst = self.page_mut(pg).unwrap();
            dst[..chunk.len()].copy_from_slice(chunk);
            if chunk.len() < PAGE { dst[chunk.len()..].fill(0); }
            pages.push(pg);
        }
        s.flags = 0;
        s.blocks = npages as u64;
        if npages == 1 {
            s.tree_depth = 0;
            s.root_page = pages[0];
        } else if npages <= PTRS_PER_PAGE {
            let l1 = self.alloc_page()?;
            let t = self.page_u64s_mut(l1).unwrap();
            t.fill(0);
            for (i, &pg) in pages.iter().enumerate() { t[i] = pg; }
            s.tree_depth = 1;
            s.root_page = l1;
        } else {
            let l2 = self.alloc_page()?;
            self.page_u64s_mut(l2).unwrap().fill(0);
            for (hi, group) in pages.chunks(PTRS_PER_PAGE).enumerate() {
                let l1 = self.alloc_page()?;
                let t = self.page_u64s_mut(l1).unwrap();
                t.fill(0);
                for (lo, &pg) in group.iter().enumerate() { t[lo] = pg; }
                self.page_u64s_mut(l2).unwrap()[hi] = l1;
            }
            s.tree_depth = 2;
            s.root_page = l2;
        }
        self.write_inode(ino, s);
        Ok(())
    }
}

// --- USTAR + PAX tar writer (standard OCI layer format) ---

fn write_tar_header<W: Write>(
    w: &mut W,
    path: &str,
    mode: u32,
    uid: u32,
    gid: u32,
    size: u64,
    mtime: i64,
    typeflag: u8,
    linkname: &str,
) -> io::Result<()> {
    // Emit PAX extended header if path > 100 bytes or linkname > 100 bytes.
    if path.len() > 100 || linkname.len() > 100 {
        let mut pax = Vec::new();
        let add_rec = |buf: &mut Vec<u8>, k: &str, v: &str| {
            let body = format!(" {k}={v}\n");
            let mut len = body.len() + 1;
            loop {
                let s = format!("{len}{body}");
                if s.len() == len { buf.extend_from_slice(s.as_bytes()); break }
                len = s.len();
            }
        };
        if path.len() > 100 { add_rec(&mut pax, "path", path); }
        if linkname.len() > 100 { add_rec(&mut pax, "linkpath", linkname); }
        let short = "PaxHeader";
        write_ustar_block(w, short, 0o644, 0, 0, pax.len() as u64, mtime, b'x', "")?;
        w.write_all(&pax)?;
        let pad = (512 - (pax.len() % 512)) % 512;
        if pad > 0 { w.write_all(&vec![0u8; pad])?; }
    }
    let p = if path.len() > 100 { "PaxEntry" } else { path };
    let l = if linkname.len() > 100 { "" } else { linkname };
    write_ustar_block(w, p, mode & 0o7777, uid, gid, size, mtime, typeflag, l)
}

fn write_ustar_block<W: Write>(
    w: &mut W,
    name: &str,
    mode: u32,
    uid: u32,
    gid: u32,
    size: u64,
    mtime: i64,
    typeflag: u8,
    linkname: &str,
) -> io::Result<()> {
    let mut hdr = [0u8; 512];
    let nb = name.as_bytes();
    hdr[..nb.len().min(100)].copy_from_slice(&nb[..nb.len().min(100)]);
    hdr[100..108].copy_from_slice(format!("{:07o}\0", mode & 0o7777).as_bytes());
    hdr[108..116].copy_from_slice(format!("{:07o}\0", uid & 0o7777777).as_bytes());
    hdr[116..124].copy_from_slice(format!("{:07o}\0", gid & 0o7777777).as_bytes());
    hdr[124..136].copy_from_slice(format!("{:011o}\0", size).as_bytes());
    let mt = mtime.max(0) as u64;
    hdr[136..148].copy_from_slice(format!("{:011o}\0", mt).as_bytes());
    hdr[148..156].fill(b' ');
    hdr[156] = typeflag;
    let lb = linkname.as_bytes();
    hdr[157..157 + lb.len().min(100)].copy_from_slice(&lb[..lb.len().min(100)]);
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    let csum: u32 = hdr.iter().map(|&b| b as u32).sum();
    hdr[148..156].copy_from_slice(format!("{:06o}\0 ", csum).as_bytes());
    w.write_all(&hdr)
}

fn cmd_list(path: &str) -> io::Result<()> {
    let img = Image::open(path, false)?;
    println!(
        "image={} size={}MiB gen={} next_ino={} next_page={} flags=[cow={},auto_ckpt={}] active_ckpt={}",
        path,
        img.size / (1024 * 1024),
        img.sb.generation,
        img.sb.next_ino,
        img.sb.next_page,
        (img.sb.flags & SB_FLAG_COW) != 0,
        (img.sb.flags & SB_FLAG_AUTO_CKPT) != 0,
        img.sb.checkpoint_id,
    );
    let ckpts = img.checkpoints();
    if ckpts.is_empty() {
        println!("(no checkpoints)");
        return Ok(());
    }
    println!("{:>4}  {:20}  {:11}  {:3}  {:>8}  {:>9}  {}", "ID", "DATE (UTC)", "TRIGGER", "COW", "INODES", "PAGES", "LABEL");
    for c in ckpts {
        let mlen = (c.meta_len as usize).min(CKPT_META_MAX);
        let label = String::from_utf8_lossy(&c.meta[..mlen]);
        println!(
            "{:>4}  {:20}  {:11}  {:3}  {:>8}  {:>9}  {}",
            c.id,
            fmt_utc(c.timestamp_ns),
            trigger_name(c.trigger),
            if c.flags & 1 != 0 { "yes" } else { "no" },
            c.next_ino,
            c.next_page,
            label,
        );
    }
    Ok(())
}

fn cmd_config(path: &str, args: &[String]) -> io::Result<()> {
    let mut img = Image::open(path, true)?;
    for a in args {
        match a.as_str() {
            "--cow=on" | "--cow" => img.sb.flags |= SB_FLAG_COW,
            "--cow=off" => img.sb.flags &= !SB_FLAG_COW,
            "--auto-ckpt=on" | "--auto-ckpt" => img.sb.flags |= SB_FLAG_AUTO_CKPT,
            "--auto-ckpt=off" => img.sb.flags &= !SB_FLAG_AUTO_CKPT,
            _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("unknown config flag: {a}"))),
        }
    }
    let table = img.checkpoints();
    img.commit_superblock(&table);
    println!("updated flags: cow={} auto_ckpt={}", (img.sb.flags & SB_FLAG_COW) != 0, (img.sb.flags & SB_FLAG_AUTO_CKPT) != 0);
    Ok(())
}

fn cmd_checkpoint(args: &[String]) -> io::Result<()> {
    let mut sock: Option<String> = None;
    let mut img_path: Option<String> = None;
    let mut label = String::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--socket" => { i += 1; sock = args.get(i).cloned(); }
            "--label" => { i += 1; label = args.get(i).cloned().unwrap_or_default(); }
            s if !s.starts_with('-') && img_path.is_none() => img_path = Some(s.to_string()),
            other => return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("unknown arg: {other}"))),
        }
        i += 1;
    }
    if let Some(sp) = sock {
        let mut s = UnixStream::connect(&sp)?;
        let mbytes = label.as_bytes();
        let mlen = mbytes.len().min(CKPT_META_MAX) as u16;
        let mut pkt = Vec::with_capacity(5 + mlen as usize);
        pkt.push(b'C');
        pkt.extend_from_slice(&0u16.to_le_bytes()); // manual
        pkt.extend_from_slice(&mlen.to_le_bytes());
        pkt.extend_from_slice(&mbytes[..mlen as usize]);
        s.write_all(&pkt)?;
        let mut rep = [0u8; 4];
        s.read_exact(&mut rep)?;
        println!("{}", u32::from_le_bytes(rep));
        return Ok(());
    }
    let path = img_path.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing IMAGE.nfs or --socket"))?;
    let mut img = Image::open(&path, true)?;
    let id = img.take_checkpoint(0, &label);
    println!("{id}");
    Ok(())
}

fn cmd_rollback(path: &str, target_id: u32) -> io::Result<()> {
    let mut img = Image::open(path, true)?;
    let restored = rewind(&mut img, target_id)?;
    println!("rolled back to checkpoint {target_id} (restored {restored} pre-checkpoint inodes, next_ino={}, next_page={})",
        img.sb.next_ino, img.sb.next_page);
    Ok(())
}

fn rewind(img: &mut Image, target_id: u32) -> io::Result<usize> {
    let ckpts = img.checkpoints();
    let Some(pos) = ckpts.iter().position(|c| c.id == target_id) else {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("checkpoint {target_id} not found")));
    };
    if ckpts[pos].flags & 1 == 0 {
        return Err(io::Error::new(io::ErrorKind::Unsupported, format!("checkpoint {target_id} was not taken with CoW enabled")));
    }
    for c in &ckpts[pos + 1..] {
        if c.flags & 1 == 0 {
            return Err(io::Error::new(io::ErrorKind::Unsupported, format!("intermediate checkpoint {} lacked CoW", c.id)));
        }
    }
    let mut restored = 0usize;
    // Replay uncommitted mutations since the latest checkpoint first.
    restored += img.replay_undo_chain(img.sb.undo_head);
    // Replay each subsequent checkpoint's undo log in reverse order.
    for c in ckpts[pos + 1..].iter().rev() {
        restored += img.replay_undo_chain(c.undo_head);
    }
    let target = ckpts[pos];
    img.sb.next_ino = target.next_ino;
    img.sb.next_page = target.next_page;
    img.sb.checkpoint_id = target.id;
    img.sb.ckpt_next_ino = target.next_ino;
    img.sb.ckpt_next_page = target.next_page;
    img.spare.clear();
    img.sb.undo_head = 0;
    img.sb.undo_used = 0;
    img.sb.free_head = 0;
    img.sb.free_count = 0;
    img.commit_superblock(&ckpts[..=pos]);
    Ok(restored)
}

fn emit_layer_dir<W: Write>(
    img: &Image,
    dir_ino: u64,
    prefix: &str,
    from_id: u32,
    from_next_ino: u64,
    force_emit: bool,
    seen_hardlinks: &mut HashMap<u64, String>,
    w: &mut W,
) -> io::Result<usize> {
    let mut count = 0usize;
    let (live, tombs) = img.dir_scan(dir_ino);
    let live_map: HashMap<&[u8], u64> = live.iter().map(|(n, i)| (n.as_slice(), *i)).collect();
    let mut opaque_children: HashSet<Vec<u8>> = HashSet::new();
    let mut emitted_wh: HashSet<Vec<u8>> = HashSet::new();

    if from_id > 0 && !force_emit {
        for (name, del_ckpt) in &tombs {
            if *del_ckpt <= from_id { continue }
            if let Some(&child_ino) = live_map.get(name.as_slice()) {
                if let Some(cs) = img.inode(child_ino) {
                    if (cs.mode & S_IFMT) == S_IFDIR && child_ino >= from_next_ino {
                        opaque_children.insert(name.clone());
                    }
                }
            } else if emitted_wh.insert(name.clone()) {
                let name_str = String::from_utf8_lossy(name);
                let wh_path = if prefix.is_empty() {
                    format!(".wh.{name_str}")
                } else {
                    format!("{prefix}/.wh.{name_str}")
                };
                write_tar_header(w, &wh_path, 0o644, 0, 0, 0, 0, b'0', "")?;
                count += 1;
            }
        }
    }

    let mut sorted = live;
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, ino) in sorted {
        let Some(slot) = img.inode(ino) else { continue };
        let name_str = String::from_utf8_lossy(&name);
        let rel = if prefix.is_empty() { name_str.into_owned() } else { format!("{prefix}/{name_str}") };
        let is_dir = (slot.mode & S_IFMT) == S_IFDIR;
        let is_opaque = opaque_children.contains(&name);
        let touched = force_emit || from_id == 0 || ino >= from_next_ino || slot.mod_ckpt > from_id || is_opaque;
        let mtime_s = slot.mtime_ns / 1_000_000_000;

        if is_dir {
            if touched {
                let dpath = format!("{rel}/");
                write_tar_header(w, &dpath, slot.mode, slot.uid, slot.gid, 0, mtime_s, b'5', "")?;
                count += 1;
                if is_opaque {
                    let opq = format!("{rel}/.wh..wh..opq");
                    write_tar_header(w, &opq, 0o644, 0, 0, 0, mtime_s, b'0', "")?;
                    count += 1;
                }
            }
            // Recurse: if directory was moved/recreated, force-emit its whole subtree.
            let child_force = force_emit || is_opaque || (from_id > 0 && ino < from_next_ino && slot.mod_ckpt > from_id && false);
            count += emit_layer_dir(img, ino, &rel, from_id, from_next_ino, child_force, seen_hardlinks, w)?;
        } else if touched {
            if (slot.mode & S_IFMT) == S_IFLNK {
                let target_bytes = img.read_all_file(&slot);
                let target = String::from_utf8_lossy(&target_bytes);
                write_tar_header(w, &rel, slot.mode, slot.uid, slot.gid, 0, mtime_s, b'2', &target)?;
                count += 1;
            } else if (slot.mode & S_IFMT) == S_IFREG {
                if slot.nlink > 1 {
                    if let Some(first) = seen_hardlinks.get(&ino) {
                        write_tar_header(w, &rel, slot.mode, slot.uid, slot.gid, 0, mtime_s, b'1', first)?;
                        count += 1;
                        continue;
                    }
                    seen_hardlinks.insert(ino, rel.clone());
                }
                write_tar_header(w, &rel, slot.mode, slot.uid, slot.gid, slot.size, mtime_s, b'0', "")?;
                let data = img.read_all_file(&slot);
                w.write_all(&data)?;
                let pad = (512 - (data.len() % 512)) % 512;
                if pad > 0 { w.write_all(&vec![0u8; pad])?; }
                count += 1;
            }
        }
    }
    Ok(count)
}

fn cmd_layer(path: &str, from_id: u32, to_id: Option<u32>, out_path: Option<&str>) -> io::Result<()> {
    let mut img = Image::open(path, false)?;
    if let Some(to) = to_id {
        if from_id >= to {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "expected FROM_ID < TO_ID"));
        }
        if img.sb.flags & SB_FLAG_COW == 0 {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "historical export requires CoW"));
        }
        rewind(&mut img, to)?;
    }
    let from_next_ino = if from_id == 0 {
        0
    } else {
        let ckpts = img.checkpoints();
        ckpts.iter().find(|c| c.id == from_id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("checkpoint {from_id} not found")))?
            .next_ino
    };
    let mut seen = HashMap::new();
    let count = match out_path {
        Some(p) if p != "-" => {
            let mut w = BufWriter::new(File::create(p)?);
            let n = emit_layer_dir(&img, img.sb.root_ino, "", from_id, from_next_ino, false, &mut seen, &mut w)?;
            w.write_all(&[0u8; 1024])?;
            w.flush()?;
            n
        }
        _ => {
            let stdout = io::stdout();
            let mut w = BufWriter::new(stdout.lock());
            let n = emit_layer_dir(&img, img.sb.root_ino, "", from_id, from_next_ino, false, &mut seen, &mut w)?;
            w.write_all(&[0u8; 1024])?;
            w.flush()?;
            n
        }
    };
    eprintln!("extracted {count} tar entries (from checkpoint {from_id})");
    Ok(())
}

fn parse_octal(b: &[u8]) -> u64 {
    let s = std::str::from_utf8(b).unwrap_or("").trim_matches(|c: char| c == '\0' || c == ' ');
    u64::from_str_radix(s, 8).unwrap_or(0)
}

fn ensure_dir_path(img: &mut Image, parts: &[&str], now: i64) -> io::Result<u64> {
    let mut cur = img.sb.root_ino;
    for &part in parts {
        if part.is_empty() || part == "." { continue }
        if let Some((_, _, child)) = img.dir_find(cur, part.as_bytes()) {
            cur = child;
        } else {
            let ino = img.alloc_inode()?;
            let slot = InodeSlot {
                ino, mode: S_IFDIR | 0o755, nlink: 2, uid: 0, gid: 0, size: 0,
                atime_ns: now, mtime_ns: now, ctime_ns: now, root_page: 0, tree_depth: 0,
                flags: 0, _pad0: [0; 2], mod_ckpt: img.sb.checkpoint_id.wrapping_add(1),
                blocks: 0, generation: 1, inline: [0; INLINE_MAX],
            };
            img.write_inode(ino, slot);
            img.dir_insert(cur, part.as_bytes(), ino, S_IFDIR | 0o755)?;
            cur = ino;
        }
    }
    Ok(cur)
}

fn cmd_apply(path: &str, tar_path: &str, label: Option<&str>) -> io::Result<()> {
    let mut img = Image::open(path, true)?;
    let mut f = File::open(tar_path)?;
    let now = now_ns();
    let mut hdr = [0u8; 512];
    let mut pax_path: Option<String> = None;
    let mut pax_link: Option<String> = None;
    let mut applied = 0usize;

    loop {
        if f.read_exact(&mut hdr).is_err() { break }
        if hdr.iter().all(|&b| b == 0) { break }
        let name_end = hdr[..100].iter().position(|&b| b == 0).unwrap_or(100);
        let raw_name = String::from_utf8_lossy(&hdr[..name_end]).into_owned();
        let prefix_end = hdr[345..500].iter().position(|&b| b == 0).unwrap_or(155);
        let prefix = String::from_utf8_lossy(&hdr[345..345 + prefix_end]).into_owned();
        let full_name = if let Some(p) = pax_path.take() {
            p
        } else if !prefix.is_empty() {
            format!("{prefix}/{raw_name}")
        } else {
            raw_name
        };
        let mode = parse_octal(&hdr[100..108]) as u32;
        let uid = parse_octal(&hdr[108..116]) as u32;
        let gid = parse_octal(&hdr[116..124]) as u32;
        let size = parse_octal(&hdr[124..136]) as usize;
        let mtime_ns = (parse_octal(&hdr[136..148]) as i64) * 1_000_000_000;
        let typeflag = hdr[156];
        let link_end = hdr[157..257].iter().position(|&b| b == 0).unwrap_or(100);
        let linkname = pax_link.take().unwrap_or_else(|| String::from_utf8_lossy(&hdr[157..157 + link_end]).into_owned());

        let mut data = vec![0u8; size];
        if size > 0 { f.read_exact(&mut data)?; }
        let pad = (512 - (size % 512)) % 512;
        if pad > 0 {
            let mut skip = [0u8; 512];
            f.read_exact(&mut skip[..pad])?;
        }

        if typeflag == b'x' {
            let text = String::from_utf8_lossy(&data);
            for line in text.lines() {
                if let Some((_, kv)) = line.split_once(' ') {
                    if let Some((k, v)) = kv.split_once('=') {
                        if k == "path" { pax_path = Some(v.to_string()); }
                        if k == "linkpath" { pax_link = Some(v.to_string()); }
                    }
                }
            }
            continue;
        }

        let clean = full_name.trim_start_matches("./").trim_start_matches('/').trim_end_matches('/');
        if clean.is_empty() { continue }
        let parts: Vec<&str> = clean.split('/').filter(|s| !s.is_empty()).collect();
        let (parent_parts, base) = (&parts[..parts.len() - 1], parts[parts.len() - 1]);
        let parent = ensure_dir_path(&mut img, parent_parts, now)?;

        if base == ".wh..wh..opq" {
            let (live, _) = img.dir_scan(parent);
            for (ename, _) in live {
                let _ = img.dir_erase(parent, &ename)?;
            }
            applied += 1;
            continue;
        }
        if let Some(target_name) = base.strip_prefix(".wh.") {
            let _ = img.dir_erase(parent, target_name.as_bytes())?;
            applied += 1;
            continue;
        }

        match typeflag {
            b'5' => {
                if let Some((_, _, existing)) = img.dir_find(parent, base.as_bytes()) {
                    img.cow_inode(existing)?;
                    let mut s = img.inode(existing).unwrap();
                    s.mode = S_IFDIR | (mode & 0o7777);
                    s.uid = uid; s.gid = gid; s.mtime_ns = mtime_ns; s.ctime_ns = now;
                    img.write_inode(existing, s);
                } else {
                    let ino = img.alloc_inode()?;
                    let slot = InodeSlot {
                        ino, mode: S_IFDIR | (mode & 0o7777), nlink: 2, uid, gid, size: 0,
                        atime_ns: mtime_ns, mtime_ns, ctime_ns: now, root_page: 0, tree_depth: 0,
                        flags: 0, _pad0: [0; 2], mod_ckpt: img.sb.checkpoint_id.wrapping_add(1),
                        blocks: 0, generation: 1, inline: [0; INLINE_MAX],
                    };
                    img.write_inode(ino, slot);
                    img.dir_insert(parent, base.as_bytes(), ino, S_IFDIR | (mode & 0o7777))?;
                }
            }
            b'0' | 0 | b'2' => {
                let _ = img.dir_erase(parent, base.as_bytes())?;
                let is_link = typeflag == b'2';
                let fmode = (if is_link { S_IFLNK } else { S_IFREG }) | (mode & 0o7777);
                let ino = img.alloc_inode()?;
                let slot = InodeSlot {
                    ino, mode: fmode, nlink: 1, uid, gid, size: 0,
                    atime_ns: mtime_ns, mtime_ns, ctime_ns: now, root_page: 0, tree_depth: 0,
                    flags: 0, _pad0: [0; 2], mod_ckpt: img.sb.checkpoint_id.wrapping_add(1),
                    blocks: 0, generation: 1, inline: [0; INLINE_MAX],
                };
                img.write_inode(ino, slot);
                if is_link {
                    img.write_file_all(ino, linkname.as_bytes())?;
                } else {
                    img.write_file_all(ino, &data)?;
                }
                img.dir_insert(parent, base.as_bytes(), ino, fmode)?;
            }
            b'1' => {
                let lclean = linkname.trim_start_matches("./").trim_start_matches('/');
                let lparts: Vec<&str> = lclean.split('/').filter(|s| !s.is_empty()).collect();
                let mut cur = img.sb.root_ino;
                let mut found = None;
                for (idx, &p) in lparts.iter().enumerate() {
                    if let Some((_, _, c)) = img.dir_find(cur, p.as_bytes()) {
                        cur = c;
                        if idx + 1 == lparts.len() { found = Some(c); }
                    } else { break }
                }
                if let Some(target_ino) = found {
                    let _ = img.dir_erase(parent, base.as_bytes())?;
                    img.cow_inode(target_ino)?;
                    let mut s = img.inode(target_ino).unwrap();
                    s.nlink += 1;
                    img.write_inode(target_ino, s);
                    img.dir_insert(parent, base.as_bytes(), target_ino, s.mode)?;
                }
            }
            _ => {}
        }
        applied += 1;
    }

    let id = img.take_checkpoint(4, label.unwrap_or(tar_path));
    println!("applied {applied} tar entries (checkpoint {id})");
    Ok(())
}

fn cmd_compact(path: &str) -> io::Result<()> {
    let src = Image::open(path, false)?;
    let tmp_path = format!("{path}.compact");
    {
        let f = OpenOptions::new().read(true).write(true).create(true).truncate(true).open(&tmp_path)?;
        f.set_len(src.size as u64)?;
    }
    let mut dst_sb = src.sb;
    dst_sb.generation = 1;
    dst_sb.next_ino = 2;
    dst_sb.next_page = 1;
    dst_sb.free_head = 0;
    dst_sb.free_count = 0;
    dst_sb.checkpoint_id = 0;
    dst_sb.ckpt_count = 0;
    dst_sb.ckpt_next_ino = 0;
    dst_sb.ckpt_next_page = 0;
    dst_sb.undo_head = 0;
    dst_sb.undo_used = 0;
    {
        let f = OpenOptions::new().read(true).write(true).open(&tmp_path)?;
        let ptr = unsafe { mmap(std::ptr::null_mut(), src.size, 3, 1, f.as_raw_fd(), 0) };
        if ptr as isize == -1 { return Err(io::Error::last_os_error()) }
        unsafe {
            std::ptr::write_volatile(ptr as *mut Superblock, dst_sb);
            let root = src.inode(src.sb.root_ino).unwrap();
            let mut clean_root = root;
            clean_root.ino = 1;
            clean_root.root_page = 0;
            clean_root.tree_depth = 0;
            clean_root.size = 0;
            clean_root.mod_ckpt = 0;
            std::ptr::write_volatile((ptr as usize + dst_sb.inode_offset as usize + 128) as *mut InodeSlot, clean_root);
            munmap(ptr, src.size);
        }
    }
    let mut dst = Image::open(&tmp_path, true)?;
    let mut map: HashMap<u64, u64> = HashMap::new();
    map.insert(src.sb.root_ino, 1);

    fn copy_tree(src: &Image, dst: &mut Image, src_dir: u64, dst_dir: u64, map: &mut HashMap<u64, u64>) -> io::Result<()> {
        let (live, _) = src.dir_scan(src_dir);
        for (name, old_ino) in live {
            let Some(slot) = src.inode(old_ino) else { continue };
            if let Some(&new_ino) = map.get(&old_ino) {
                dst.dir_insert(dst_dir, &name, new_ino, slot.mode)?;
                continue;
            }
            let new_ino = dst.alloc_inode()?;
            map.insert(old_ino, new_ino);
            let mut ns = slot;
            ns.ino = new_ino;
            ns.root_page = 0;
            ns.tree_depth = 0;
            ns.blocks = 0;
            ns.mod_ckpt = 0;
            if (slot.mode & S_IFMT) == S_IFDIR {
                ns.size = 0;
                dst.write_inode(new_ino, ns);
                dst.dir_insert(dst_dir, &name, new_ino, ns.mode)?;
                copy_tree(src, dst, old_ino, new_ino, map)?;
            } else {
                dst.write_inode(new_ino, ns);
                let bytes = src.read_all_file(&slot);
                dst.write_file_all(new_ino, &bytes)?;
                dst.dir_insert(dst_dir, &name, new_ino, ns.mode)?;
            }
        }
        Ok(())
    }

    copy_tree(&src, &mut dst, src.sb.root_ino, 1, &mut map)?;
    dst.sb.ckpt_next_ino = dst.sb.next_ino;
    dst.sb.ckpt_next_page = dst.sb.next_page;
    let old_pages = src.sb.next_page;
    let new_pages = dst.sb.next_page;
    let old_inos = src.sb.next_ino;
    let new_inos = dst.sb.next_ino;
    dst.commit_superblock(&[]);
    drop(dst);
    drop(src);
    std::fs::rename(&tmp_path, path)?;
    println!("compacted {path}: inodes {old_inos} -> {new_inos}, pages {old_pages} -> {new_pages}");
    Ok(())
}

fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("usage: nanofs-tool <list|config|checkpoint|rollback|layer|apply|compact> ...");
        std::process::exit(2);
    }
    match args[0].as_str() {
        "list" if args.len() >= 2 => cmd_list(&args[1]),
        "config" if args.len() >= 2 => cmd_config(&args[1], &args[2..]),
        "checkpoint" => cmd_checkpoint(&args[1..]),
        "rollback" if args.len() >= 3 => {
            let id: u32 = args[2].parse().map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad checkpoint id"))?;
            cmd_rollback(&args[1], id)
        }
        "layer" if args.len() >= 3 => {
            let id: u32 = args[2].parse().map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad checkpoint id"))?;
            let (to, rest) = if args.get(3).is_some_and(|a| a == "--to") {
                let to = args.get(4).and_then(|a| a.parse().ok())
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "expected --to ID"))?;
                (Some(to), &args[5..])
            } else {
                (None, &args[3..])
            };
            if rest.len() > 1 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "expected [--to ID] [OUT.tar]"));
            }
            cmd_layer(&args[1], id, to, rest.first().map(String::as_str))
        }
        "apply" if args.len() >= 3 => {
            let label = args.windows(2).find(|w| w[0] == "--label").map(|w| w[1].as_str());
            cmd_apply(&args[1], &args[2], label)
        }
        "compact" if args.len() >= 2 => cmd_compact(&args[1]),
        _ => {
            eprintln!("usage: nanofs-tool <list|config|checkpoint|rollback|layer|apply|compact> ...");
            std::process::exit(2);
        }
    }
}
