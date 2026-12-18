//! Built-in NFSv3 + MOUNTv3 server (RFC 1813) over TCP for macOS host access
//! to the same live NanoFS workspace shared with nanokern VMs.
//!
//! Mount on macOS with:
//!   mount_nfs -o nolocks,vers=3,tcp,port=PORT,mountport=PORT,noresvport 127.0.0.1:/ /path/to/mnt
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::{CoordFs, InodeSlot, PAGE};

const PROG_NFS: u32 = 100003;
const PROG_MOUNT: u32 = 100005;

// NFSv3 status codes
const NFS3_OK: u32 = 0;
const NFS3ERR_PERM: u32 = 1;
const NFS3ERR_NOENT: u32 = 2;
const NFS3ERR_IO: u32 = 5;
const NFS3ERR_EXIST: u32 = 17;
const NFS3ERR_NOTDIR: u32 = 20;
const NFS3ERR_ISDIR: u32 = 21;
const NFS3ERR_INVAL: u32 = 22;
const NFS3ERR_NOSPC: u32 = 28;
const NFS3ERR_NAMETOOLONG: u32 = 63;
const NFS3ERR_NOTEMPTY: u32 = 66;
const NFS3ERR_STALE: u32 = 70;
const NFS3ERR_NOTSUPP: u32 = 10004;

fn map_err(e: i64) -> u32 {
    match e {
        -1 => NFS3ERR_PERM,
        -2 => NFS3ERR_NOENT,
        -17 => NFS3ERR_EXIST,
        -20 => NFS3ERR_NOTDIR,
        -21 => NFS3ERR_ISDIR,
        -22 => NFS3ERR_INVAL,
        -28 => NFS3ERR_NOSPC,
        -36 => NFS3ERR_NAMETOOLONG,
        -39 => NFS3ERR_NOTEMPTY,
        _ => NFS3ERR_IO,
    }
}

fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

// --- Minimal XDR reader/writer ---

struct XdrIn<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> XdrIn<'a> {
    fn new(buf: &'a [u8]) -> Self { Self { buf, pos: 0 } }

    fn u32(&mut self) -> Option<u32> {
        let s = self.buf.get(self.pos..self.pos + 4)?;
        self.pos += 4;
        Some(u32::from_be_bytes(s.try_into().unwrap()))
    }

    fn u64(&mut self) -> Option<u64> {
        let s = self.buf.get(self.pos..self.pos + 8)?;
        self.pos += 8;
        Some(u64::from_be_bytes(s.try_into().unwrap()))
    }

    fn bytes(&mut self) -> Option<&'a [u8]> {
        let len = self.u32()? as usize;
        let pad = (4 - (len % 4)) % 4;
        let s = self.buf.get(self.pos..self.pos + len)?;
        self.pos += len + pad;
        Some(s)
    }

    fn fh(&mut self) -> Option<i64> {
        let b = self.bytes()?;
        if b.len() != 8 { return None }
        Some(u64::from_le_bytes(b.try_into().unwrap()) as i64)
    }

    fn skip_auth(&mut self) -> Option<(u32, u32)> {
        let flavor = self.u32()?;
        let body = self.bytes()?;
        if flavor == 1 && body.len() >= 16 {
            // AUTH_UNIX: stamp(4), machinename(string), uid(4), gid(4)
            let mut sub = XdrIn::new(body);
            let _stamp = sub.u32()?;
            let _name = sub.bytes()?;
            let uid = sub.u32()?;
            let gid = sub.u32()?;
            return Some((uid, gid));
        }
        Some((0, 0))
    }

    fn sattr3(&mut self) -> Option<Sattr3> {
        let mode = if self.u32()? != 0 { Some(self.u32()?) } else { None };
        let uid = if self.u32()? != 0 { Some(self.u32()?) } else { None };
        let gid = if self.u32()? != 0 { Some(self.u32()?) } else { None };
        let size = if self.u32()? != 0 { Some(self.u64()?) } else { None };
        let atime = match self.u32()? {
            0 => None,
            1 => Some(now_ns()),
            2 => Some(self.u32()? as i64 * 1_000_000_000 + self.u32()? as i64),
            _ => return None,
        };
        let mtime = match self.u32()? {
            0 => None,
            1 => Some(now_ns()),
            2 => Some(self.u32()? as i64 * 1_000_000_000 + self.u32()? as i64),
            _ => return None,
        };
        Some(Sattr3 { mode, uid, gid, size, atime, mtime })
    }
}

struct Sattr3 {
    mode: Option<u32>,
    uid: Option<u32>,
    gid: Option<u32>,
    size: Option<u64>,
    atime: Option<i64>,
    mtime: Option<i64>,
}

struct XdrOut {
    buf: Vec<u8>,
}

impl XdrOut {
    fn new() -> Self { Self { buf: Vec::with_capacity(512) } }
    fn u32(&mut self, v: u32) { self.buf.extend_from_slice(&v.to_be_bytes()); }
    fn u64(&mut self, v: u64) { self.buf.extend_from_slice(&v.to_be_bytes()); }

    fn bytes(&mut self, data: &[u8]) {
        self.u32(data.len() as u32);
        self.buf.extend_from_slice(data);
        let pad = (4 - (data.len() % 4)) % 4;
        for _ in 0..pad { self.buf.push(0); }
    }

    fn fh(&mut self, ino: i64) {
        self.bytes(&(ino as u64).to_le_bytes());
    }

    fn fattr3(&mut self, s: &InodeSlot) {
        let ftype: u32 = match s.mode & 0o170000 {
            0o100000 => 1, // NF3REG
            0o040000 => 2, // NF3DIR
            0o060000 => 3, // NF3BLK
            0o020000 => 4, // NF3CHR
            0o120000 => 5, // NF3LNK
            0o140000 => 6, // NF3SOCK
            0o010000 => 7, // NF3FIFO
            _ => 1,
        };
        self.u32(ftype);
        self.u32(s.mode & 0o7777);
        self.u32(s.nlink.max(1));
        self.u32(s.uid);
        self.u32(s.gid);
        self.u64(s.size);
        self.u64(s.blocks * PAGE as u64); // used bytes
        self.u32(0); self.u32(0);         // rdev
        self.u64(1);                      // fsid
        self.u64(s.ino);                  // fileid
        let put_ts = |out: &mut XdrOut, ns: i64| {
            let n = ns.max(0) as u64;
            out.u32((n / 1_000_000_000) as u32);
            out.u32((n % 1_000_000_000) as u32);
        };
        put_ts(self, s.atime_ns);
        put_ts(self, s.mtime_ns);
        put_ts(self, s.ctime_ns);
    }

    fn post_op_attr(&mut self, slot: Option<InodeSlot>) {
        if let Some(s) = slot {
            self.u32(1);
            self.fattr3(&s);
        } else {
            self.u32(0);
        }
    }

    fn wcc_data(&mut self, after: Option<InodeSlot>) {
        self.u32(0); // no pre_op_attr
        self.post_op_attr(after);
    }
}

fn apply_sattr(fs: &mut CoordFs, ino: i64, a: &Sattr3, now: i64, owner: (u32, u32)) -> Result<(), u32> {
    let uid_gid = (owner.0 as u64 | ((owner.1 as u64) << 32)) as i64;
    if let Some(m) = a.mode {
        fs.handle([crate::ATTR, ino, 0, m as i64, 0, now, uid_gid, 0], &[]).map_err(map_err)?;
    }
    if a.uid.is_some() || a.gid.is_some() {
        let u = a.uid.unwrap_or(u32::MAX) as i64;
        let g = a.gid.unwrap_or(u32::MAX) as i64;
        fs.handle([crate::ATTR, ino, 1, u, g, now, uid_gid, 0], &[]).map_err(map_err)?;
    }
    if a.atime.is_some() || a.mtime.is_some() {
        let cur = fs.stat_inode(ino).ok_or(NFS3ERR_STALE)?;
        let at = a.atime.unwrap_or(cur.atime_ns);
        let mt = a.mtime.unwrap_or(cur.mtime_ns);
        fs.handle([crate::ATTR, ino, 2, at, mt, now, uid_gid, 0], &[]).map_err(map_err)?;
    }
    if let Some(sz) = a.size {
        fs.handle([crate::RESIZE, ino, sz as i64, 0, 0, now, uid_gid, 0], &[]).map_err(map_err)?;
    }
    Ok(())
}

fn handle_mount(proc: u32, _req: &mut XdrIn, out: &mut XdrOut) {
    match proc {
        0 => {} // NULL
        1 => {
            // MNT
            out.u32(0); // MNT3_OK
            out.fh(1);  // root inode = 1
            out.u32(2); // 2 auth flavors
            out.u32(0); // AUTH_NONE
            out.u32(1); // AUTH_UNIX
        }
        3 => {} // UMNT
        5 => {
            // EXPORT: one entry "/" with empty groups
            out.u32(1);
            out.bytes(b"/");
            out.u32(0);
            out.u32(0);
        }
        _ => {}
    }
}

fn handle_nfs(proc: u32, req: &mut XdrIn, owner: (u32, u32), fs: &mut CoordFs, out: &mut XdrOut) {
    let now = now_ns();
    let uid_gid = (owner.0 as u64 | ((owner.1 as u64) << 32)) as i64;
    match proc {
        0 => {} // NULL
        1 => {
            // GETATTR
            let Some(ino) = req.fh() else { out.u32(NFS3ERR_INVAL); return };
            match fs.stat_inode(ino) {
                Some(s) => { out.u32(NFS3_OK); out.fattr3(&s); }
                None => out.u32(NFS3ERR_STALE),
            }
        }
        2 => {
            // SETATTR
            let (Some(ino), Some(sattr)) = (req.fh(), req.sattr3()) else { out.u32(NFS3ERR_INVAL); return };
            match apply_sattr(fs, ino, &sattr, now, owner) {
                Ok(()) => { out.u32(NFS3_OK); out.wcc_data(fs.stat_inode(ino)); }
                Err(e) => { out.u32(e); out.wcc_data(fs.stat_inode(ino)); }
            }
        }
        3 => {
            // LOOKUP
            let (Some(dir), Some(name)) = (req.fh(), req.bytes()) else { out.u32(NFS3ERR_INVAL); return };
            let dir_attr = fs.stat_inode(dir);
            let child = if name == b"." {
                Ok(Some(dir))
            } else if name == b".." {
                Ok(Some(1)) // simplified parent fallback
            } else {
                fs.lookup_child(dir, name)
            };
            match child {
                Ok(Some(cino)) => {
                    if name != b"." && name != b".." { fs.note_parent(cino, dir, name); }
                    out.u32(NFS3_OK);
                    out.fh(cino);
                    out.post_op_attr(fs.stat_inode(cino));
                    out.post_op_attr(dir_attr);
                }
                Ok(None) => { out.u32(NFS3ERR_NOENT); out.post_op_attr(dir_attr); }
                Err(e) => { out.u32(map_err(e)); out.post_op_attr(dir_attr); }
            }
        }
        4 => {
            // ACCESS
            let (Some(ino), Some(access)) = (req.fh(), req.u32()) else { out.u32(NFS3ERR_INVAL); return };
            let attr = fs.stat_inode(ino);
            out.u32(NFS3_OK);
            out.post_op_attr(attr);
            out.u32(access);
        }
        5 => {
            // READLINK
            let Some(ino) = req.fh() else { out.u32(NFS3ERR_INVAL); return };
            let attr = fs.stat_inode(ino);
            match fs.read_symlink(ino) {
                Ok(target) => { out.u32(NFS3_OK); out.post_op_attr(attr); out.bytes(&target); }
                Err(e) => { out.u32(map_err(e)); out.post_op_attr(attr); }
            }
        }
        6 => {
            // READ
            let (Some(ino), Some(off), Some(count)) = (req.fh(), req.u64(), req.u32()) else {
                out.u32(NFS3ERR_INVAL); return
            };
            let cap = (count as usize).min(128 * 1024);
            let mut data = vec![0u8; cap];
            match fs.read_file_bytes(ino, off, &mut data) {
                Ok((n, eof)) => {
                    let attr = fs.stat_inode(ino);
                    out.u32(NFS3_OK);
                    out.post_op_attr(attr);
                    out.u32(n as u32);
                    out.u32(eof as u32);
                    out.bytes(&data[..n]);
                }
                Err(e) => { out.u32(map_err(e)); out.post_op_attr(fs.stat_inode(ino)); }
            }
        }
        7 => {
            // WRITE
            let (Some(ino), Some(off), Some(count), Some(_stable), Some(data)) =
                (req.fh(), req.u64(), req.u32(), req.u32(), req.bytes())
            else { out.u32(NFS3ERR_INVAL); return };
            let len = (count as usize).min(data.len());
            match fs.handle([crate::WRITE, ino, off as i64, len as i64, 0, now, uid_gid, len as i64], &data[..len]) {
                Ok(written) => {
                    out.u32(NFS3_OK);
                    out.wcc_data(fs.stat_inode(ino));
                    out.u32(written as u32);
                    out.u32(2); // FILE_SYNC
                    out.u64(1); // writeverf3
                }
                Err(e) => { out.u32(map_err(e)); out.wcc_data(fs.stat_inode(ino)); }
            }
        }
        8 => {
            // CREATE
            let (Some(dir), Some(name), Some(cmode)) = (req.fh(), req.bytes(), req.u32()) else {
                out.u32(NFS3ERR_INVAL); return
            };
            let sattr = if cmode == 2 {
                let _verf = req.u64(); // EXCLUSIVE verifier
                Sattr3 { mode: Some(0o644), uid: None, gid: None, size: None, atime: None, mtime: None }
            } else {
                match req.sattr3() { Some(s) => s, None => { out.u32(NFS3ERR_INVAL); return } }
            };
            let fmode = 0o100000 | (sattr.mode.unwrap_or(0o644) & 0o7777);
            let res = fs.handle([crate::ADD, dir, name.len() as i64, fmode as i64, 0, now, uid_gid, name.len() as i64], name);
            match res {
                Ok(ino) => {
                    let _ = apply_sattr(fs, ino, &sattr, now, owner);
                    out.u32(NFS3_OK);
                    out.u32(1); out.fh(ino);
                    out.post_op_attr(fs.stat_inode(ino));
                    out.wcc_data(fs.stat_inode(dir));
                }
                Err(-17) if cmode == 0 => {
                    // UNCHECKED: open existing and apply sattr
                    if let Ok(Some(ino)) = fs.lookup_child(dir, name) {
                        let _ = apply_sattr(fs, ino, &sattr, now, owner);
                        out.u32(NFS3_OK);
                        out.u32(1); out.fh(ino);
                        out.post_op_attr(fs.stat_inode(ino));
                        out.wcc_data(fs.stat_inode(dir));
                    } else {
                        out.u32(NFS3ERR_IO); out.wcc_data(fs.stat_inode(dir));
                    }
                }
                Err(e) => { out.u32(map_err(e)); out.wcc_data(fs.stat_inode(dir)); }
            }
        }
        9 => {
            // MKDIR
            let (Some(dir), Some(name), Some(sattr)) = (req.fh(), req.bytes(), req.sattr3()) else {
                out.u32(NFS3ERR_INVAL); return
            };
            let dmode = 0o040000 | (sattr.mode.unwrap_or(0o755) & 0o7777);
            match fs.handle([crate::ADD, dir, name.len() as i64, dmode as i64, 0, now, uid_gid, name.len() as i64], name) {
                Ok(ino) => {
                    out.u32(NFS3_OK);
                    out.u32(1); out.fh(ino);
                    out.post_op_attr(fs.stat_inode(ino));
                    out.wcc_data(fs.stat_inode(dir));
                }
                Err(e) => { out.u32(map_err(e)); out.wcc_data(fs.stat_inode(dir)); }
            }
        }
        10 => {
            // SYMLINK
            let (Some(dir), Some(name), Some(_sattr), Some(target)) =
                (req.fh(), req.bytes(), req.sattr3(), req.bytes())
            else { out.u32(NFS3ERR_INVAL); return };
            let mut payload = Vec::with_capacity(name.len() + target.len());
            payload.extend_from_slice(name);
            payload.extend_from_slice(target);
            let lmode = 0o120777i64;
            match fs.handle([crate::ADD, dir, name.len() as i64, lmode, target.len() as i64, now, uid_gid, payload.len() as i64], &payload) {
                Ok(ino) => {
                    out.u32(NFS3_OK);
                    out.u32(1); out.fh(ino);
                    out.post_op_attr(fs.stat_inode(ino));
                    out.wcc_data(fs.stat_inode(dir));
                }
                Err(e) => { out.u32(map_err(e)); out.wcc_data(fs.stat_inode(dir)); }
            }
        }
        12 | 13 => {
            // REMOVE (12) / RMDIR (13)
            let (Some(dir), Some(name)) = (req.fh(), req.bytes()) else { out.u32(NFS3ERR_INVAL); return };
            let is_dir = if proc == 13 { 1 } else { 0 };
            match fs.handle([crate::REMOVE, dir, name.len() as i64, is_dir, 0, now, uid_gid, name.len() as i64], name) {
                Ok(_) => { out.u32(NFS3_OK); out.wcc_data(fs.stat_inode(dir)); }
                Err(e) => { out.u32(map_err(e)); out.wcc_data(fs.stat_inode(dir)); }
            }
        }
        14 => {
            // RENAME
            let (Some(from_dir), Some(from_name), Some(to_dir), Some(to_name)) =
                (req.fh(), req.bytes(), req.fh(), req.bytes())
            else { out.u32(NFS3ERR_INVAL); return };
            let is_dir = fs.lookup_child(from_dir, from_name).ok().flatten()
                .and_then(|ino| fs.stat_inode(ino))
                .is_some_and(|s| s.mode & 0o170000 == 0o040000);
            let mut payload = Vec::with_capacity(from_name.len() + to_name.len());
            payload.extend_from_slice(from_name);
            payload.extend_from_slice(to_name);
            let c_arg = if is_dir { -(to_name.len() as i64) } else { to_name.len() as i64 };
            match fs.handle([crate::RENAME, from_dir, to_dir, from_name.len() as i64, c_arg, now, uid_gid, payload.len() as i64], &payload) {
                Ok(_) => {
                    out.u32(NFS3_OK);
                    out.wcc_data(fs.stat_inode(from_dir));
                    out.wcc_data(fs.stat_inode(to_dir));
                }
                Err(e) => {
                    out.u32(map_err(e));
                    out.wcc_data(fs.stat_inode(from_dir));
                    out.wcc_data(fs.stat_inode(to_dir));
                }
            }
        }
        15 => {
            // LINK
            let (Some(file_ino), Some(dir), Some(name)) = (req.fh(), req.fh(), req.bytes()) else {
                out.u32(NFS3ERR_INVAL); return
            };
            match fs.handle([crate::ADD, dir, name.len() as i64, 0, file_ino, now, uid_gid, name.len() as i64], name) {
                Ok(_) => {
                    out.u32(NFS3_OK);
                    out.post_op_attr(fs.stat_inode(file_ino));
                    out.wcc_data(fs.stat_inode(dir));
                }
                Err(e) => {
                    out.u32(map_err(e));
                    out.post_op_attr(fs.stat_inode(file_ino));
                    out.wcc_data(fs.stat_inode(dir));
                }
            }
        }
        16 | 17 => {
            // READDIR (16) / READDIRPLUS (17)
            let plus = proc == 17;
            let (Some(dir), Some(cookie), Some(_verf)) = (req.fh(), req.u64(), req.u64()) else {
                out.u32(NFS3ERR_INVAL); return
            };
            let _dircount = if plus { req.u32() } else { Some(0) };
            let maxcount = req.u32().unwrap_or(8192).min(65536) as usize;
            let attr = fs.stat_inode(dir);
            let entries = match fs.list_entries(dir) {
                Ok(v) => v,
                Err(e) => { out.u32(map_err(e)); out.post_op_attr(attr); return }
            };
            out.u32(NFS3_OK);
            out.post_op_attr(attr);
            out.u64(1); // cookieverf
            let start = cookie as usize;
            let mut eof = true;
            for (idx, (eino, name)) in entries.into_iter().enumerate().skip(start) {
                if out.buf.len() + 128 + name.len() > maxcount {
                    eof = false;
                    break;
                }
                out.u32(1); // value follows
                out.u64(eino as u64);
                out.bytes(&name);
                out.u64((idx + 1) as u64);
                if plus {
                    out.post_op_attr(fs.stat_inode(eino));
                    out.u32(1); out.fh(eino);
                }
            }
            out.u32(0); // end of list
            out.u32(eof as u32);
        }
        18 => {
            // FSSTAT
            let Some(ino) = req.fh() else { out.u32(NFS3ERR_INVAL); return };
            let (tbytes, fbytes, tfiles, ffiles) = fs.fs_stats();
            out.u32(NFS3_OK);
            out.post_op_attr(fs.stat_inode(ino));
            out.u64(tbytes); out.u64(fbytes); out.u64(fbytes);
            out.u64(tfiles); out.u64(ffiles); out.u64(ffiles);
            out.u32(0);
        }
        19 => {
            // FSINFO
            let Some(ino) = req.fh() else { out.u32(NFS3ERR_INVAL); return };
            out.u32(NFS3_OK);
            out.post_op_attr(fs.stat_inode(ino));
            out.u32(65536); out.u32(65536); out.u32(4096); // rtmax, rtpref, rtmult
            out.u32(65536); out.u32(65536); out.u32(4096); // wtmax, wtpref, wtmult
            out.u32(8192);                                 // dtpref
            out.u64(1 << 30);                              // maxfilesize (1 GiB)
            out.u32(0); out.u32(1);                        // time_delta
            out.u32(0x1b);                                 // LINK|SYMLINK|HOMOGENEOUS|CANSETTIME
        }
        20 => {
            // PATHCONF
            let Some(ino) = req.fh() else { out.u32(NFS3ERR_INVAL); return };
            out.u32(NFS3_OK);
            out.post_op_attr(fs.stat_inode(ino));
            out.u32(32000); // linkmax
            out.u32(255);   // name_max
            out.u32(1);     // no_trunc
            out.u32(0);     // chown_restricted
            out.u32(0);     // case_insensitive
            out.u32(1);     // case_preserving
        }
        21 => {
            // COMMIT
            let Some(ino) = req.fh() else { out.u32(NFS3ERR_INVAL); return };
            fs.sync_superblock();
            out.u32(NFS3_OK);
            out.wcc_data(fs.stat_inode(ino));
            out.u64(1);
        }
        _ => out.u32(NFS3ERR_NOTSUPP),
    }
}

fn read_record(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut msg = Vec::new();
    loop {
        let mut hdr = [0u8; 4];
        stream.read_exact(&mut hdr)?;
        let word = u32::from_be_bytes(hdr);
        let last = (word & 0x8000_0000) != 0;
        let len = (word & 0x7fff_ffff) as usize;
        if len > 2 * 1024 * 1024 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "RPC record too large"));
        }
        let start = msg.len();
        msg.resize(start + len, 0);
        stream.read_exact(&mut msg[start..])?;
        if last { return Ok(msg) }
    }
}

fn write_record(stream: &mut TcpStream, body: &[u8]) -> io::Result<()> {
    let hdr = (0x8000_0000u32 | (body.len() as u32)).to_be_bytes();
    stream.write_all(&hdr)?;
    stream.write_all(body)
}

fn serve_tcp(mut stream: TcpStream, fs: Arc<Mutex<CoordFs>>) {
    let _ = stream.set_nodelay(true);
    while let Ok(msg) = read_record(&mut stream) {
        let mut req = XdrIn::new(&msg);
        let (Some(xid), Some(mtype), Some(_rpcvers), Some(prog), Some(_vers), Some(proc)) =
            (req.u32(), req.u32(), req.u32(), req.u32(), req.u32(), req.u32())
        else { break };
        if mtype != 0 { break } // must be CALL
        let Some(owner) = req.skip_auth() else { break };
        let Some(_) = req.skip_auth() else { break }; // verifier

        let mut out = XdrOut::new();
        out.u32(xid);
        out.u32(1); // REPLY
        out.u32(0); // MSG_ACCEPTED
        out.u32(0); out.u32(0); // AUTH_NONE verf
        out.u32(0); // SUCCESS

        match prog {
            PROG_MOUNT => handle_mount(proc, &mut req, &mut out),
            PROG_NFS => {
                let mut guard = fs.lock().unwrap_or_else(|p| p.into_inner());
                handle_nfs(proc, &mut req, owner, &mut guard, &mut out);
            }
            _ => {
                // PROG_UNAVAIL
                let len = out.buf.len();
                out.buf[len - 4..len].copy_from_slice(&1u32.to_be_bytes());
            }
        }
        if write_record(&mut stream, &out.buf).is_err() {
            break;
        }
    }
}

pub fn serve(addr: &str, fs: Arc<Mutex<CoordFs>>) -> io::Result<()> {
    let listener = TcpListener::bind(addr)?;
    for conn in listener.incoming() {
        let Ok(stream) = conn else { continue };
        let fs = Arc::clone(&fs);
        std::thread::spawn(move || serve_tcp(stream, fs));
    }
    Ok(())
}
