// Linux VFS endpoint. Every file call enters here. A mount selects a
// backend: DiskFS and tmpfs are served in this process, host mounts and
// /proc by Python through a proxy. Descriptors carry that choice across dup,
// fork, unlink and rename. Proxy requests hand off the caller's token, so
// the VFS stays runnable during blocking host calls.
//
// Paths are resolved here: the working directory, directory descriptors,
// `..` and symlinks inside guest mounts. HostFS receives operations on one
// backend. A symlink can restart the walk here. Services which still take
// Linux calls can use the original or a staged path. Record locks on guest
// files, mapped pages and executed images of guest files live here too.
use super::*;
use crate::abi::{self, Request, Token, Message, events::CHECK};
use core::arch::asm;

const CONFIG: usize = 0x2fff_c000;
const PATH: usize = 4096;
const FDS: usize = 1024;
const GROUPS: usize = 1024;
const CLOEXEC: u16 = 1 << 15;
const EPERM: i64 = -1;
const ENOENT: i64 = -2;
const EAGAIN: i64 = -11;
const ENOMEM: i64 = -12;
const EACCES: i64 = -13;
const EBADF: i64 = -9;
const EFAULT: i64 = -14;
const EBUSY: i64 = -16;
const EEXIST: i64 = -17;
const EXDEV: i64 = -18;
const ENOTDIR: i64 = -20;
const EISDIR: i64 = -21;
const ENFILE: i64 = -23;
const ENOTTY: i64 = -25;
const EROFS: i64 = -30;
const EADDRINUSE: i64 = -98;
const ECONNREFUSED: i64 = -111;
const SOCK: i64 = 0o140000;
const CHR: i64 = 0o020000;
const FIFO: i64 = 0o010000;
const ENXIO: i64 = -6;
// The character devices the service fakes, by Linux number. A device node
// on a guest volume with any other number opens as ENXIO.
const DEVICES: [(u64,u64,&[u8]);6] = [(1,3,b"null"),(1,5,b"zero"),(1,7,b"full"),
    (1,8,b"random"),(1,9,b"urandom"),(1,11,b"kmsg")];
// The staged argument index naming a socket address, which may sit in a
// msghdr rather than in an argument. Python reads it as "socket".
const SOCKET_ARG: usize = 6;
const EDEADLK: i64 = -35;
const ENAMETOOLONG: i64 = -36;
const ENOLCK: i64 = -37;
const ELOOP: i64 = -40;
const EOPNOTSUPP: i64 = -95;
const ERANGE: i64 = -34;
const DIR: i64 = 0o040000;
const REG: i64 = 0o100000;
const LINK: i64 = 0o120000;
const TYPE: i64 = 0o170000;
const O_PATH: usize = 0o10000000;
// Not an open flag: the description came through a read-only mount, which
// fstatfs reports, as runc's check of its read-only bind-mounted copy needs.
const VIA_RO: usize = 1<<40;
const O_DSYNC: usize = 0o10000;
const O_SYNC: usize = 0o4010000;
const O_TMPFILE: usize = 0o20000000;
const AT_FDCWD: i32 = -100;
const AT_SYMLINK_NOFOLLOW: usize = 0x100;
const AT_EMPTY_PATH: usize = 0x1000;
const PAGE_SIZE: usize = PAGE as usize;

// The runner's grant, which Python sees at SERVICE_BASE + offset. Tmpfs
// data uses the first 256 MiB. The rest belongs to this VFS.
const GRANT: usize = 0x8000_0000;
// The VFS writes these and Python reads them. Shared with host/linux_proxy.py.
const GROUP_INFO: usize = GRANT + 0x1000_0000;  // Per table: group, mount namespace
const NS_INFO: usize = GRANT + 0x1001_0000;     // Per namespace: Python's id, generation
const MOUNT_TABLE: usize = GRANT + 0x1002_0000; // MOUNTS records of 512 bytes
const INIT: usize = GRANT + 0x1030_0000;        // Python's initial mounts, read once
const CWDS: usize = GRANT + 0x1040_0000;        // A working directory per table
const ROOTS: usize = GRANT + 0x1080_0000;       // A root directory per table
const DIR_PATHS: usize = GRANT + 0x10c0_0000;   // A path per directory description
const DIR_SLOTS: usize = 1024;
// inotify. Python appends its host paths' events to a ring; each instance
// queues events in the grant and reports how many bytes wait there.
const NOTIFY_INFO: usize = GRANT + 0x1031_0000;  // Ring head, tail, lost; per instance: serial, queued, Python waits
const EVENT_RING: usize = GRANT + 0x1031_1000;   // EVENT_RECS records of 512 bytes
const EVENT_RECS: u64 = 256;
const NOTIFY_QUEUES: usize = GRANT + 0x1020_0000; // NOTIFIERS queues of QUEUE bytes
const NAMES: usize = GRANT + 0x1038_0000;        // Per description: the length of its name, then the name
const NOTIFIERS: usize = 128; // Linux allows 128 per user; kubelet, containerd and kube-proxy each hold several
const QUEUE: usize = 8192;
const WATCHES: usize = 512;
const READERS: usize = 64;
const SLOT_OFFSET: usize = 0x1100_0000;         // A staging page per calling thread
const SLOT_SIZE: usize = 16384;
const SLOTS: usize = 4096;
// /proc/<pid>/fd for guest descriptors. The VFS refreshes the tables before
// it hands a call to /proc; the paths change only when a description opens.
const FD_TABLES: usize = GRANT + 0x1500_0000;   // Per table: FDS u16 slots
const FD_PATHS: usize = GRANT + 0x1520_0000;    // Per description: what readlink shows
// Per cache entry, MAP_RECORD bytes: generation, whether used, the extent
// count, then extents of index, page and count. Python maps pages that a
// file gained after a lazy MAP_SHARED mapping from here.
const MAP_TABLE: usize = GRANT + 0x1570_0000;
const MAP_RECORD: usize = 1024;
const HEAP: usize = GRANT + 0x1580_0000;        // SQLite's heap
const HEAP_SIZE: usize = 0x200_0000;
const CACHE_OFFSET: usize = 0x1780_0000;        // Mapped and executed file pages
const NSES: usize = 256;
const MOUNTS: usize = 4096;
const MOUNT_PATH: usize = 480;
const MOUNT_RO: u32 = 1;      // Mounted read-only
const BACKEND_RO: u32 = 2;    // The backend itself cannot write
const STACKED: u32 = 1;       // pivot_root(".", ".") left the old root beneath
const DETACHED: u32 = 2;
const CACHE_PAGES: usize = (0x2000_0000 - CACHE_OFFSET) / PAGE_SIZE;
const ENTRIES: usize = 64;
const EXTENTS: usize = 32;
const RUNS: usize = 240;
const HEAD: usize = 256;
// Shared mappings up to this many pages get a cache page each. Longer
// ones get pages up to the end of the file and more as writes extend it.
const EAGER: u64 = 2048;

// What a staging page holds for Python (word 0), shared with linux_proxy.py.
const STAGE_PATH0: i64 = 1;
const STAGE_PATH1: i64 = 2;
const STAGE_EXEC: i64 = 4;
const STAGE_REMOTE_EXEC: i64 = 1<<19;
const STAGE_MAP: i64 = 8;
const STAGE_READY: i64 = 16;  // Guest descriptors in a poll set, always ready
const STAGE_DUP: i64 = 32;    // Python closes its descriptor at the target
const STAGE_RESTART: i64 = 64; // A lock wait a check ended: answer a restart
const STAGE_CHDIR: i64 = 128;
const STAGE_CANON: i64 = 256;  // Python canonicalizes the staged paths, then restarts
const STAGE_MOUNT: i64 = 512;  // Python builds a backend for mount(2)
const STAGE_CHROOT: i64 = 1024;
const STAGE_GUEST_TARGET: i64 = 2048; // The mount target is a verified guest directory
const STAGE_NOTIFY: i64 = 4096; // inotify instances: in words 23-25, or listed after the poll set
const REDIRECT0: i64 = 1 << 16; // Python's walk for path 0 (1) reached a guest mount:
const REDIRECT1: i64 = 1 << 17; // resume from its canonical base and the rest

// Notices from Python, shared with linux_proxy.py.
const NOTE_FD: usize = 4;
const NOTE_CWD: usize = 5;
const NOTE_RELEASE: usize = 6;
const NOTE_INIT: usize = 7;   // Python's initial mounts are in INIT
const NOTE_NS: usize = 8;     // A group moves to Python's mount namespace `kind`
const NOTE_MOUNT: usize = 9;  // mount(2) built backends: records in the staging page
const NOTE_ROOT: usize = 10;  // chroot
const NOTE_FS: usize = 12;    // A thread unshared CLONE_FS (kind 1) or exited (kind 0)
// A thread with its own cwd, root and mount namespace keeps them in a table
// of its own, keyed by this bit and its tid. Its descriptors stay its group's.
const THREAD_FS: usize = 1<<40;
const NOTE_EVENTS: usize = 11; // Python appended host events to the ring(2) to the staged canonical path
const FD_DIR: usize = 1 << 14;

unsafe extern "C" {
    fn mount_tmp() -> i32;
    fn select_db(index: i32);
    fn use_heap(base: *mut u8, size: i32);
}

#[repr(u8)]
#[derive(Clone,Copy,PartialEq,Eq)]
enum Backend { Disk, Tmp(u16), Host, Proc, Notify, Remote(u32) }

// A backend-local object. Inode zero is reserved for unused slots.
#[derive(Clone,Copy)]
struct Location { fs:Backend, ino:i64 }
const EMPTY_ROOT:Location=Location{fs:Backend::Disk,ino:0};

#[path = "tmpfs.rs"]
mod tmpfs;
#[path = "overlay.rs"]
mod overlay;
#[path = "hostfs.rs"]
mod hostfs;

impl Backend {
    fn proxy(self) -> bool { matches!(self, Self::Host | Self::Proc) }
    fn continuation(self) -> usize { if self == Self::Proc { 2 } else { 1 } }
}

#[derive(Clone,Copy)]
struct Description {
    view:Option<overlay::View>,
    backend: Backend,
    ino: i64,
    handle: i64,
    flags: usize,
    refs: usize,
    cursor: usize,
    dir: u16,     // Its path, for directories, as a DIR_PATHS index plus one
    serial: u32,  // Tells flock and OFD lock owners apart across reuse
    parent: i64,  // The directory it was opened in; its name is in NAMES
}
const EMPTY: Description = Description { view:None, backend:Backend::Disk, ino:0, handle:0, flags:0, refs:0, cursor:0, dir:0, serial:0, parent:0 };

#[derive(Clone,Copy)]
struct Table {
    group: usize,
    slots: [u16; FDS],
    mask: usize,
}
const UNUSED: Table = Table {group:0,slots:[0;FDS],mask:0};
impl Table {
    fn free(&self, low:usize) -> Result<usize,i64> {
        (low..FDS).find(|&i| self.slots[i]==0).ok_or(-24)
    }
    fn index(&self, fd:usize) -> Result<usize,i64> {
        let slot = *self.slots.get(fd as u32 as usize).ok_or(EBADF)? & !CLOEXEC;
        if slot==0 { Err(EBADF) } else { Ok(slot as usize) }
    }
}

#[derive(Clone,Copy)]
struct Extent { index: u32, page: u32, count: u32 }
// The cached pages of one file, shared by its mappings and executions.
#[derive(Clone,Copy)]
struct Entry { used: bool, fs: Backend, ino: i64, handle: i64, generation: u32, maps: u32, writable: bool, reach: u32, n: usize, ext: [Extent; EXTENTS] }
const NO_ENTRY: Entry = Entry { used:false, fs:Backend::Disk, ino:0, handle:-1, generation:0, maps:0, writable:false, reach:0, n:0, ext:[Extent{index:0,page:0,count:0};EXTENTS] };

const POSIX: u8 = 0;
const OFD: u8 = 1;
const FLOCK: u8 = 2;
const LOCKS: usize = 256;
const WAITS: usize = 64;
const END: u64 = u64::MAX;
#[derive(Clone,Copy)]
struct Lock { fs: Backend, ino: i64, start: u64, end: u64, write: bool, owner: usize, kind: u8, pid: usize }
const NO_LOCK: Lock = Lock { fs:Backend::Disk, ino:0, start:0, end:0, write:false, owner:0, kind:0, pid:0 };
#[derive(Clone,Copy)]
struct Wait { token: Token, lock: Lock }

#[derive(Clone,Copy)]
struct Notifier { used:bool, serial:u32, len:usize, last:usize, wd:i32, host:bool }
const NO_NOTIFIER: Notifier = Notifier { used:false, serial:0, len:0, last:usize::MAX, wd:1, host:false };
#[derive(Clone,Copy)]
struct Watch { inst:u8, wd:i32, mask:u32, fs:Backend, ino:i64 }
#[derive(Clone,Copy)]
struct Reader { token:Token, k:usize, addr:usize, count:usize }

#[repr(align(8))]
struct Buffer([u8;block::MAX]);
struct Vfs {
    tables:[Table;GROUPS],
    files:[Description;FDS+3],
    volumes:[Volume;2],
    roots:[&'static [u8];2],
    disk_size:u64,
    tmp:[tmpfs::Instance;MOUNTS],
    layers:overlay::Layers,
    stacks:[overlay::View;overlay::STACKS],
    stack_refs:[u32;overlay::STACKS],
    reap:bool,
    query_slot:Option<usize>,
    query_tid:usize,
    query_group:usize,
    scratch:[hostfs::Scratch;SLOTS],
    journals:[hostfs::Journal;SLOTS],
    query_cursor:usize,
    boot:i64,
    ticks:u64,
    serial:u32,
    dirs:[bool;DIR_SLOTS],
    slot_tids:[u32;SLOTS],
    slot_groups:[u32;SLOTS],
    seq:u32,
    entries:[Entry;ENTRIES],
    pages:[u64;CACHE_PAGES/64],
    generation:u32,
    locks:[Lock;LOCKS],
    nlocks:usize,
    waits:[Wait;WAITS],
    nwaits:usize,
    mnext:[u16;MOUNTS],   // The next record in its namespace's list, plus one
    nshead:[u16;NSES],
    nsrefs:[u32;NSES],
    tns:[u16;GROUPS],     // Each table's mount namespace
    owner:[u32;GROUPS],   // The group of a thread's own filesystem table
    // Each process's program when it lies on a guest volume, for
    // /proc/self/exe; and the one its pending exec staged. Inode 0: none.
    exe:[(Backend,i64,bool);GROUPS],
    next_exe:[(Backend,i64,bool);GROUPS],
    threads_fs:usize,     // How many threads have their own
    caller:(usize,usize), // The request's descriptor table and filesystem table
    mount_id:u32,
    init_group:usize,     // The initial process, whose exit ends the VM
    // A redirect Python left for this call's path arguments: canonical
    // base, then the rest to walk, and the mode it found.
    rbuf:[[u8;PATH];2],
    rbase:[usize;2],
    rlen:[usize;2],
    redirect_lengths:[usize;2],
    rva:[usize;2],
    rmode:[i64;2],
    rcount:[u8;SLOTS],
    notifiers:[Notifier;NOTIFIERS],
    watches:[Watch;WATCHES],
    nwatch:usize,
    nserial:u32,
    cookie:u32,
    readers:[Reader;READERS],
    nreaders:usize,
    buf:Buffer,
}
static mut STATE:core::mem::MaybeUninit<Vfs> = core::mem::MaybeUninit::zeroed();

fn counter() -> u64 {
    let t;
    unsafe { asm!("mrs {}, cntvct_el0",out(reg) t,options(nomem,nostack)); }
    t
}

fn try_send_host(n:i64)->usize {
    let status:usize;
    unsafe { asm!("svc #12", inlateout("x0") 0usize=>status,in("x1") &n,in("x2") 8usize,clobber_abi("C")); }
    status
}

fn send_host(n:i64) {
    let status:usize;
    unsafe { asm!("svc #12", inlateout("x0") 0usize=>status,in("x1") &n,in("x2") 8usize,clobber_abi("C")); }
    assert_eq!(status,0);
}

fn matches_path(path:&[u8], root:&[u8])->bool {
    !root.is_empty() && path.starts_with(root) && (path.len()==root.len() || path[root.len()]==b'/')
}

fn area(addr:usize, len:usize)->&'static mut [u8] {
    unsafe { core::slice::from_raw_parts_mut(addr as *mut u8, len) }
}

// A NUL-terminated path in the grant.
fn stored(addr:usize)->&'static [u8] {
    let a=area(addr,PATH);
    &a[..a.iter().position(|&b| b==0).unwrap_or(0)]
}

fn store(addr:usize, path:&[u8]) {
    let a=area(addr,PATH);
    a[..path.len()].copy_from_slice(path);
    a[path.len()]=0;
}

fn cwd(t:usize)->usize { CWDS+t*PATH }
fn fd_path(i:usize)->usize { FD_PATHS+i*PATH }
fn dir_path(d:u16)->usize { DIR_PATHS+(d as usize-1)*PATH }
fn slot_base(s:usize)->usize { GRANT+SLOT_OFFSET+s*SLOT_SIZE }
fn head(s:usize)->&'static mut [i64;32] { unsafe { &mut *(slot_base(s) as *mut [i64;32]) } }
fn pending(s:usize)->usize { slot_base(s)+3*PATH }
fn page_bytes(page:u32)->&'static mut [u8] { area(GRANT+CACHE_OFFSET+page as usize*PAGE_SIZE, PAGE_SIZE) }

fn root_path(t:usize)->usize { ROOTS+t*PATH }

#[repr(C)]
struct MountRec { ns:u32, flags:u32, backend:u64, id:u32, parent:u32, len:u32, kind:u32, path:[u8;MOUNT_PATH] }
impl MountRec { fn path(&self)->&[u8] { &self.path[..self.len as usize] } }
fn rec(i:usize)->&'static mut MountRec { unsafe { &mut *((MOUNT_TABLE+i*512) as *mut MountRec) } }
#[repr(C)]
struct NsRec { id:u64, generation:u64, flags:u32, pad:u32, old_root:u32, pad2:u32 }
fn nsrec(n:usize)->&'static mut NsRec { unsafe { &mut *((NS_INFO+n*64) as *mut NsRec) } }
fn grec(t:usize)->&'static mut [u64;2] { unsafe { &mut *((GROUP_INFO+t*16) as *mut [u64;2]) } }
fn kind_backend(kind:u32)->Backend {
    match kind & 255 {
        0=>Backend::Disk, 1=>Backend::Tmp((kind>>8) as u16),
        3=>Backend::Proc, _=>Backend::Host
    }
}
// `path` is `inside` or below it.
fn under(path:&[u8],inside:&[u8])->bool { inside==b"/" || matches_path(path,inside) }
fn barrier() { unsafe { asm!("dmb ish",options(nostack)); } }

fn last_name(path:&[u8])->&[u8] {
    &path[path.iter().rposition(|&b| b==b'/').map_or(0,|i| i+1)..]
}

impl Vfs {
    fn mount(&mut self) -> bool {
        let mut p = CONFIG as *const u8;
        let word = |p:&mut *const u8| unsafe {
            let n=(*p as *const u64).read_unaligned();
            *p=p.add(8);
            n
        };
        let size=word(&mut p);
        let tmp_rw=word(&mut p)==0;
        self.boot=word(&mut p) as i64;
        self.ticks=counter();
        for root in &mut self.roots {
            let n=word(&mut p) as usize;
            unsafe { *root=core::slice::from_raw_parts(p,n); p=p.add(n); }
        }
        self.files[1].backend=Backend::Host;
        self.files[2].backend=Backend::Proc;
        if !self.roots[0].is_empty() {
            let Some(disk)=(unsafe { block::Disk::open() }) else { return false };
            let rw=disk.writable;
            self.disk_size=disk.capacity;
            self.volumes[0].writable=rw;
            unsafe { DEVICE=Some(disk); }
            if unsafe { mount_db(rw as i32) }==0 { return false }
            if rw && transaction(|| { check(unsafe { collect_orphans(0) })?; Ok(0) }).and(commit()).is_err() { return false }
        }
        if !self.roots[1].is_empty() {
            self.tmp[0]=tmpfs::Instance::new(1,size,tmp_rw);
            if unsafe { mount_tmp() }==0 { return false }
        }
        self.changing(0);
        for kind in 0..2 {
            let root=self.roots[kind];
            if root.is_empty() { continue }
            let ro=if self.writable(kind_backend(kind as u32)) {0} else {BACKEND_RO|MOUNT_RO};
            if self.add_mount(0,root,kind as u32,1,ro).is_err() { return false }
        }
        self.changing(0);
        true
    }

    fn now(&self)->i64 {
        let frequency:u64;
        unsafe { asm!("mrs {}, cntfrq_el0",out(reg) frequency,options(nomem,nostack)); }
        let t=counter()-self.ticks;
        self.boot + ((t/frequency)*1_000_000_000 + (t%frequency)*1_000_000_000/frequency) as i64
    }

    fn call(&mut self, fs:Backend, op:i64, key:i64, a:i64,b:i64,c:i64)->Reply {
        let now=self.now();
        let volume=match fs {
            Backend::Remote(id)=>return self.remote(id,op,key,a,b),
            Backend::Disk => {
                unsafe { select_db(0); RAM_LIMIT=0; }
                &mut self.volumes[0]
            }
            Backend::Tmp(id) => {
                let instance=self.tmp[id as usize];
                instance.select(&mut self.volumes[1]);
                if op==USED { return instance.used() }
                &mut self.volumes[1]
            }
            _ => return Err(EOPNOTSUPP),
        };
        let n=volume.request([op,key,a,b,c,now],&mut self.buf.0)?;
        if n<0 { Err(n) } else { Ok(n) }
    }

    // Durability on a volume: SYNC_CLEAN also folds the WAL into the
    // database, SYNC_COMMIT commits the running transaction, and
    // SYNC_DATA does only what fdatasync on the inode needs.
    fn sync(&mut self,fs:Backend,mode:i64,ino:i64)->Reply {
        if fs!=Backend::Disk || self.roots[0].is_empty() { return Ok(0) }
        self.call(fs,SYNC,0,mode,ino,0)
    }

    // A write through an O_SYNC or O_DSYNC description is durable on return.
    fn write_through(&mut self,f:Description)->Result<(),i64> {
        if f.flags&O_DSYNC==0 { return Ok(()) }
        let mode=if f.flags&O_SYNC==O_SYNC {SYNC_COMMIT} else {SYNC_DATA};
        self.sync(f.backend,mode,f.ino).map(|_|())
    }

    fn size(&mut self,fs:Backend,ino:i64)->Reply {
        self.call(fs,INFO,ino,0,0,0)?;
        Ok(word(&self.buf.0,5))
    }

    // The filesystem table of thread tid in descriptor table t.
    fn fs_of(&self,t:usize,tid:usize)->usize {
        if self.threads_fs==0 { return t }
        self.tables.iter().position(|x| x.group==THREAD_FS|tid).unwrap_or(t)
    }

    // Table t's cwd, root and namespace, or the calling thread's own.
    fn fx(&self,t:usize)->usize { if t==self.caller.0 {self.caller.1} else {t} }

    fn thread_fs(&mut self,group:usize,tid:usize,create:bool) {
        let key=THREAD_FS|tid;
        if let Some(c)=self.tables.iter().position(|x| x.group==key) {
            self.release_ns(self.tns[c] as usize);
            self.tables[c]=UNUSED;
            self.tns[c]=0;
            self.owner[c]=0;
            *grec(c)=[0,0];
            self.threads_fs-=1;
        }
        if !create { return }
        let t=self.table(group);
        let c=self.table(key);
        self.owner[c]=group as u32;
        self.threads_fs+=1;
        self.tables[c].slots[..3].fill(0);
        store(cwd(c),stored(cwd(t)));
        store(root_path(c),stored(root_path(t)));
        self.set_ns(c,self.tns[t] as usize);
    }

    fn table(&mut self,group:usize)->usize {
        if let Some(t)=self.tables.iter().position(|t| t.group==group) { return t }
        let t=self.tables.iter().position(|t| t.group==0).expect("VFS group limit");
        // The initial process is the only one until it forks.
        if self.init_group==0 { self.init_group=group; }
        self.tables[t]=UNUSED;
        self.tables[t].slots[..3].fill(1);
        self.tables[t].group=group;
        self.tables[t].mask=0o22;
        store(cwd(t),b"/");
        store(root_path(t),b"/");
        self.tns[t]=0;
        self.nsrefs[0]+=1;
        *grec(t)=[group as u64,0];
        t
    }

    fn describe(&mut self,d:Description)->Result<usize,i64> {
        let idx=(3..self.files.len()).find(|&i|self.files[i].refs==0).ok_or(ENFILE)?;
        self.serial=self.serial.wrapping_add(1);
        self.files[idx]=Description{serial:self.serial,..d};
        store(fd_path(idx),match d.backend { Backend::Notify=>b"anon_inode:inotify" as &[u8], _=>b"" });
        Ok(idx)
    }

    fn keep_dir(&mut self,path:&[u8])->u16 {
        let Some(i)=self.dirs.iter().position(|&u|!u) else { return 0 };
        self.dirs[i]=true;
        let d=(i+1) as u16;
        store(dir_path(d),path);
        d
    }

    fn close(&mut self,t:usize,fd:usize)->Reply {
        let i=self.tables[t].index(fd)?;
        self.tables[t].slots[fd]=0;
        if i<=2 { return Ok(0) }
        let f=self.files[i];
        if !f.backend.proxy() && self.nlocks>0 {
            let group=self.tables[t].group;
            self.unlock_owner(POSIX,group,Some((f.backend,f.ino)));
        }
        self.files[i].refs-=1;
        if f.refs==1 {
            self.check_detached(f.backend);
            if f.dir!=0 && f.view.is_some() {self.reap=true}
        }
        if f.refs>1 { return Ok(0) }
        if f.backend==Backend::Notify { self.free_notifier(f.ino as usize); return Ok(0) }
        if !f.backend.proxy() && f.flags&O_PATH==0 {
            self.fd_event(i,if f.flags&3!=0 {IN_CLOSE_WRITE} else {IN_CLOSE_NOWRITE});
        }
        if f.dir!=0 { self.dirs[f.dir as usize-1]=false; }
        if !f.backend.proxy() && self.nlocks>0 {
            self.unlock_owner(OFD,i<<32|f.serial as usize,None);
            self.unlock_owner(FLOCK,i<<32|f.serial as usize,None);
        }
        if f.handle>=0 {
            self.call(f.backend,CLOSE,f.handle,0,0,0)?;
            if self.nwatch>0 && self.unlinked(f.backend,f.ino,false) {
                self.notify(f.backend,f.ino,IN_DELETE_SELF,0,&[],0,0,false,true);
            }
        }
        Ok(0)
    }

    // Staging pages are per thread: a thread has one call at a time.
    fn slot(&mut self,tid:usize,group:usize)->Option<usize> {
        let tid=tid as u32;
        let start=(tid as usize).wrapping_mul(2654435761)%SLOTS;
        let mut free=None;
        for k in 0..SLOTS {
            let i=(start+k)%SLOTS;
            match self.slot_tids[i] {
                0=>{ free.get_or_insert(i); break }
                u32::MAX=>{ free.get_or_insert(i); }
                x if x==tid=>return Some(i),
                _=>(),
            }
        }
        let i=free?;
        self.slot_tids[i]=tid;
        self.slot_groups[i]=group as u32;
        Some(i)
    }

    fn drop_slot(&mut self,tid:usize) {
        if let Some(i)=self.slot_tids.iter().position(|&x| x==tid as u32) { self.release_scratch(i); self.slot_tids[i]=u32::MAX; }
    }

    fn stage(&mut self,r:&Request)->Result<usize,i64> {
        let s=self.slot(r.tid,r.group).ok_or(EAGAIN)?;
        self.seq=self.seq.wrapping_add(1);
        *head(s)=[0;32];
        head(s)[1]=-1;
        head(s)[15]=self.seq as i64;
        Ok(s)
    }

    // A path argument for Python: its canonical base, NUL, and the rest to
    // walk from there. Python ignores the argument's dirfd.
    fn stage_path(&mut self,s:usize,which:usize,arg:usize,dirfd:Option<usize>,out:&[u8],res:&Resolved) {
        let a=area(slot_base(s)+(1+which)*PATH,PATH);
        let cut=res.trusted.clamp(1,res.len.max(1));
        let base=&out[..cut];
        let mut rest=&out[cut.min(res.len)..res.len];
        while rest.first()==Some(&b'/') { rest=&rest[1..] }
        a[..base.len()].copy_from_slice(base);
        a[base.len()]=0;
        let mut k=base.len()+1;
        a[k..k+rest.len()].copy_from_slice(rest);
        k+=rest.len();
        if res.slash && k+3<PATH {
            if rest.is_empty() { a[k]=b'.'; k+=1; }
            a[k]=b'/';
            k+=1;
        }
        a[k]=0;
        let h=head(s);
        h[0]|=if which==0 {STAGE_PATH0} else {STAGE_PATH1};
        let shift=which*8;
        h[1]&=!(0xff<<shift | 0xff<<(16+shift));
        h[1]|=(arg as i64)<<shift | (dirfd.unwrap_or(0xff) as i64)<<(16+shift);
    }

    fn notice(&mut self,[group,op,arg,kind]:[usize;4]) {
        if op==3 && !self.tables.iter().any(|x|x.group==group) {return}
        if op==NOTE_RELEASE { self.release_entry(arg,kind as u32); return }
        let t=self.table(group);
        match op {
            1 => {
                // A namespace Python already gave the child stays.
                let named=self.tables.iter().any(|x| x.group==arg);
                let child=self.table(arg);
                self.tables[child]=self.tables[t];
                self.tables[child].group=arg;
                self.exe[child]=self.exe[t];
                self.next_exe[child]=(Backend::Disk,0,false);
                let here=stored(cwd(t));
                store(cwd(child),here);
                let root=stored(root_path(t));
                store(root_path(child),root);
                if !named { self.set_ns(child,self.tns[t] as usize); }
                for &slot in &self.tables[t].slots {
                    let i=(slot & !CLOEXEC) as usize;
                    if i>2 { self.files[i].refs+=1; }
                }
            }
            2|3 => {
                // An exec's program is the one it staged, if any.
                self.exe[t]=if op==2 {self.next_exe[t]} else {(Backend::Disk,0,false)};
                self.next_exe[t]=(Backend::Disk,0,false);
                for fd in 0..FDS {
                    let slot=self.tables[t].slots[fd];
                    if slot!=0 && (op==3 || slot&CLOEXEC!=0) { let _=self.close(t,fd); }
                }
                if op==3 {
                    for c in 0..GROUPS {
                        if self.owner[c]==group as u32 && self.tables[c].group&THREAD_FS!=0 {
                            let tid=self.tables[c].group&!THREAD_FS;
                            self.thread_fs(group,tid,false);
                        }
                    }
                    self.unlock_owner(POSIX,group,None);
                    self.tables[t]=UNUSED;
                    self.release_ns(self.tns[t] as usize);
                    self.tns[t]=0;
                    *grec(t)=[0,0];
                    for i in 0..SLOTS {
                        if self.slot_groups[i]==group as u32 && !matches!(self.slot_tids[i],0|u32::MAX) {
                            self.release_scratch(i);
                            self.slot_tids[i]=u32::MAX;
                        }
                    }
                }
            }
            // Proxy completions ride the original syscall reply. A failed
            // open releases its reservation, a successful one records the
            // backend and close-on-exec flag. A directory keeps the path the
            // VFS staged for it. No callback to the host.
            NOTE_FD => {
                if arg<FDS {
                    let _=self.close(t,arg);
                    let value=(kind&0xffff) as u16;
                    let s=kind>>16;
                    if kind&hostfs::FD_FILE!=0 && kind&FD_DIR==0 {
                        if let Ok(idx)=self.describe(Description{backend:Backend::Host,handle:hostfs::FILE,refs:1,..EMPTY}) {
                            self.tables[t].slots[arg]=idx as u16 | (value&CLOEXEC);
                            return
                        }
                    }
                    if kind&FD_DIR!=0 && s!=0 && s<=SLOTS && !stored(pending(s-1)).is_empty() {
                        let path=stored(pending(s-1));
                        let backend=if value&3==2 {Backend::Proc} else {Backend::Host};
                        let d=self.keep_dir(path);
                        if d!=0 {
                            let flags=0;
                            if let Ok(idx)=self.describe(Description{view:None,backend,ino:0,handle:if kind&hostfs::FD_FILE!=0 {hostfs::FILE} else {-1},flags,refs:1,cursor:0,dir:d,serial:0,parent:0}) {
                                self.tables[t].slots[arg]=idx as u16 | (value&CLOEXEC);
                                return
                            }
                            self.dirs[d as usize-1]=false;
                        }
                    }
                    self.tables[t].slots[arg]=value&(3|CLOEXEC);
                }
            }
            NOTE_CWD|NOTE_ROOT => {
                if arg<SLOTS {
                    let c=self.fs_of(t,self.slot_tids[arg] as usize);
                    let path=stored(pending(arg));
                    if path.first()==Some(&b'/') { store(if op==NOTE_CWD {cwd(c)} else {root_path(c)},path); }
                }
            }
            NOTE_FS => self.thread_fs(group,arg,kind!=0),
            NOTE_INIT => self.init_mounts(),
            NOTE_EVENTS => self.host_events(),
            NOTE_MOUNT => if arg<SLOTS { let c=self.fs_of(t,self.slot_tids[arg] as usize); self.mounted(c,arg) },
            NOTE_NS => {
                let target=self.table(arg);
                let id=kind as u64;
                let n=match self.ns_index(id) {
                    Some(n)=>Some(n),
                    None=>self.copy_ns(self.tns[t] as usize,id),
                };
                if let Some(n)=n { self.set_ns(target,n); }
            }
            _ => (),
        }
    }
}

// Mount namespaces. Each lists its mounts by canonical path; a path belongs
// to its longest matching mount point. Records live in the grant, where
// Python reads them to walk host paths. A namespace's generation is odd
// while its records change.
impl Vfs {
    fn mount_of(&self,ns:usize,path:&[u8])->Option<usize> {
        let (mut best,mut length)=(None,0);
        let mut i=self.nshead[ns];
        while i!=0 {
            let m=(i-1) as usize;
            let p=rec(m).path();
            if under(path,p) && (best.is_none() || p.len()>length) { best=Some(m); length=p.len(); }
            i=self.mnext[m];
        }
        best
    }

    fn mounts(&self,ns:usize)->impl Iterator<Item=usize>+'_ {
        let mut i=self.nshead[ns];
        core::iter::from_fn(move || {
            if i==0 { return None }
            let m=(i-1) as usize;
            i=self.mnext[m];
            Some(m)
        })
    }

    // A mount point or a directory above one: canonical when mounted.
    fn mount_related(&self,ns:usize,path:&[u8])->bool {
        self.mounts(ns).any(|m| under(rec(m).path(),path))
    }

    // Mount paths are canonical. When the remaining components name a
    // deeper mount directly, its ancestors need no backend lookups. In
    // particular a guest volume stays local under a host-backed root.
    fn mount_ahead(&self,ns:usize,prefix:&[u8],rest:&[u8])->bool {
        self.mounts(ns).any(|i| {
            let Some(tail)=rec(i).path().strip_prefix(prefix) else {return false};
            tail.starts_with(b"/") && under(rest,tail)
        })
    }

    fn guest(&self,m:Option<usize>)->bool { m.is_some_and(|m| matches!(rec(m).kind&255,0|1|4)) }

    fn backend_of(&self,m:Option<usize>)->Backend {
        let Some(m)=m else {return Backend::Host};
        match self.view(m) {
            Some(view)=>view.backend(),
            None=>kind_backend(rec(m).kind),
        }
    }

    fn layer_root(&mut self,t:usize,name:&[u8])->Result<(overlay::View,bool),i64> {
        if name.len()>=PATH {return Err(ENAMETOOLONG)}
        let mut out=[0;PATH];
        let res=self.resolve(t,AT_FDCWD as usize,name,true,&mut out)?;
        if res.fs.proxy() {
            let (fs,ino)=self.host_layer(&res,&out[..res.len])?;
            let ro=rec(res.mount.unwrap()).flags&(MOUNT_RO|BACKEND_RO)!=0;
            return Ok((overlay::View::single(Location{fs,ino}),ro))
        }
        self.is_dir(&res)?;
        let root=Location{fs:res.fs,ino:res.node.ok_or(ENOENT)?.ino};
        Ok((res.view.unwrap_or(overlay::View::single(root)),res.ro))
    }

    fn changing(&self,ns:usize) {
        let g=&mut nsrec(ns).generation;
        unsafe { core::ptr::write_volatile(g,*g+1); }
        barrier();
    }

    fn add_mount(&mut self,ns:usize,path:&[u8],kind:u32,backend:u64,flags:u32)->Result<usize,i64> {
        if path.len()>MOUNT_PATH { return Err(ENAMETOOLONG) }
        let m=(0..MOUNTS).find(|&i| rec(i).ns==0).ok_or(ENOMEM)?;
        self.mount_id+=1;
        let r=rec(m);
        r.flags=flags; r.backend=backend; r.id=self.mount_id; r.parent=0;
        r.len=path.len() as u32; r.kind=kind;
        r.path[..path.len()].copy_from_slice(path);
        r.ns=ns as u32+1;
        if let Backend::Tmp(id)=kind_backend(kind) { self.tmp[id as usize].mounts+=1; }
        if let Some(i)=overlay::index(kind) { self.stack_refs[i]+=1; }
        // Append, so a listing keeps mount order.
        self.mnext[m]=0;
        let tail=self.mounts(ns).last();
        match tail {
            Some(tail)=>self.mnext[tail]=m as u16+1,
            None=>self.nshead[ns]=m as u16+1,
        }
        Ok(m)
    }

    fn drop_mount(&mut self,ns:usize,m:usize) {
        let next=self.mnext[m];
        if self.nshead[ns]==m as u16+1 { self.nshead[ns]=next; }
        else {
            let p=self.mounts(ns).find(|&p| self.mnext[p]==m as u16+1);
            if let Some(p)=p { self.mnext[p]=next; }
        }
        if let Backend::Tmp(id)=kind_backend(rec(m).kind) {
            self.tmp[id as usize].mounts-=1;
            self.reap |= self.tmp[id as usize].mounts==0;
        }
        if let Some(i)=overlay::index(rec(m).kind) {
            self.stack_refs[i]-=1;
            self.reap |= self.stack_refs[i]==0;
        }
        rec(m).ns=0;
    }

    // Mounts at or below `path`, or strictly below.
    fn drop_under(&mut self,ns:usize,path:&[u8],itself:bool) {
        loop {
            let found=self.mounts(ns).find(|&m| under(rec(m).path(),path) && (itself || rec(m).path()!=path));
            let Some(m)=found else { break };
            self.drop_mount(ns,m);
        }
    }

    fn rename_mount(&mut self,m:usize,path:&[u8])->Result<(),i64> {
        if path.len()>MOUNT_PATH { return Err(ENAMETOOLONG) }
        let r=rec(m);
        r.path[..path.len()].copy_from_slice(path);
        r.len=path.len() as u32;
        Ok(())
    }

    fn ns_index(&self,id:u64)->Option<usize> {
        (0..NSES).find(|&n| nsrec(n).id==id && (n==0 || self.nsrefs[n]>0))
    }

    fn copy_ns(&mut self,from:usize,id:u64)->Option<usize> {
        let n=(1..NSES).find(|&n| self.nsrefs[n]==0 && self.nshead[n]==0)?;
        self.changing(n);
        nsrec(n).id=id;
        nsrec(n).flags=nsrec(from).flags;
        let list:Smallvec=self.mounts(from).collect();
        for &m in list.iter() {
            let r=rec(m as usize);
            let mut path=[0u8;MOUNT_PATH];
            let len=r.len as usize;
            path[..len].copy_from_slice(r.path());
            if self.add_mount(n,&path[..len],r.kind,r.backend,r.flags).is_err() { break }
        }
        self.changing(n);
        Some(n)
    }

    fn set_ns(&mut self,t:usize,n:usize) {
        let old=self.tns[t] as usize;
        self.nsrefs[n]+=1;
        self.tns[t]=n as u16;
        grec(t)[1]=n as u64;
        self.release_ns(old);
    }

    fn release_ns(&mut self,n:usize) {
        self.nsrefs[n]=self.nsrefs[n].saturating_sub(1);
        if self.nsrefs[n]>0 || n==0 { return }
        self.changing(n);
        loop {
            let first=self.mounts(n).next();
            let Some(m)=first else { break };
            self.drop_mount(n,m);
        }
        nsrec(n).id=0;
        self.changing(n);
    }
}

// A fixed list of mount indexes, to change the table while going through it.
struct Smallvec { items:[u16;MOUNTS], n:usize }
impl Smallvec {
    fn iter(&self)->core::slice::Iter<'_,u16> { self.items[..self.n].iter() }
}
impl core::iter::FromIterator<usize> for Smallvec {
    fn from_iter<I:IntoIterator<Item=usize>>(it:I)->Self {
        let mut v=Smallvec{items:[0;MOUNTS],n:0};
        for m in it { v.items[v.n]=m as u16; v.n+=1; }
        v
    }
}

// Path resolution. Canonical paths are namespace-absolute. Inside guest
// mounts each component is looked up. Elsewhere the walk is lexical, and
// only trusted (known canonical) up to a mount point or a directory above
// one: past that, a `..` or a guest mount could hide behind a host
// symlink, so Python walks the rest from the trusted prefix.
impl Vfs {
    fn resolve(&mut self,t:usize,dirfd:usize,raw:&[u8],follow:bool,out:&mut [u8;PATH])->Result<Resolved,i64> {
        if raw.is_empty() { return Err(ENOENT) }
        let base:&[u8]=if raw[0]==b'/' { stored(root_path(self.fx(t))) } else {
            let fd=dirfd as u32 as i32;
            if fd==AT_FDCWD { stored(cwd(self.fx(t))) } else {
                if fd<0 { return Err(EBADF) }
                let f=self.files[self.tables[t].index(fd as usize)?];
                if f.dir==0 {
                    // Python resolves against its own description.
                    if f.backend.proxy() { return Ok(Resolved{raw:true,..NOWHERE}) }
                    return Err(ENOTDIR)
                }
                stored(dir_path(f.dir))
            }
        };
        let len=base.len();
        out[..len].copy_from_slice(base);
        self.resolve_at(t,out,len,false,raw,follow)
    }

    // Resolves `raw` from the canonical path in out[..len].
    fn resolve_at(&mut self,t:usize,out:&mut [u8;PATH],mut len:usize,mut touched:bool,raw:&[u8],follow:bool)->Result<Resolved,i64> {
        let ns=self.tns[self.fx(t)] as usize;
        let slash=raw.ends_with(b"/");
        let mut work=[0u8;PATH];
        work[..raw.len()].copy_from_slice(raw);
        let (mut pos,mut end)=(0,raw.len());
        let mut trusted=len;
        let mut m=self.mount_of(ns,&out[..len]);
        if self.guest(m) { touched=true; }
        let mut view=None;
        let mut node:Option<Node>=None; // Of out[..len], inside a guest mount
        let (mut parent,mut found,mut exact)=(0,None,false);
        let mut links=0;
        let mut handoff=false;
        loop {
            while pos<end && work[pos]==b'/' { pos+=1 }
            if pos==end { break }
            let start=pos;
            while pos<end && work[pos]!=b'/' { pos+=1 }
            let n=pos-start;
            if n>255 { return Err(ENAMETOOLONG) }
            let mut name=[0u8;256];
            name[..n].copy_from_slice(&work[start..pos]);
            let name=&name[..n];
            let last=work[pos..end].iter().all(|&b| b==b'/');
            exact=false;
            if name==b"." { continue }
            let untrusted=trusted<len;
            if name==b".." && !untrusted {
                if &out[..len]==stored(root_path(self.fx(t))) { continue }
                while len>1 && out[len-1]!=b'/' { len-=1 }
                if len>1 { len-=1 }
                trusted=len;
                node=None;
                m=self.mount_of(ns,&out[..len]);
                if self.guest(m) { touched=true; }
                continue
            }
            let before=len;
            let prev=m;
            if before+n+1>=PATH { return Err(ENAMETOOLONG) }
            if before!=1 { out[len]=b'/'; len+=1; }
            out[len..len+n].copy_from_slice(name);
            len+=n;
            m=self.mount_of(ns,&out[..len]);
            if name==b".." || untrusted && (self.guest(m) || m!=prev) {
                // Python walks the rest from what is known.
                len=before;
                let rest=&work[start..end];
                if len+1+rest.len()>=PATH { return Err(ENAMETOOLONG) }
                out[len]=b'/';
                out[len+1..len+1+rest.len()].copy_from_slice(rest);
                len+=1+rest.len();
                handoff=true;
                break
            }
            if !last && !untrusted && self.mount_ahead(ns,&out[..len],&work[pos..end]) {
                trusted=len;
                node=None;
                view=None;
                continue
            }
            // Synthetic devices have no directory entry in a layered root.
            if last && &out[..before]==b"/dev" && self.guest(m)
                && (name==b"ptmx" || DEVICES.iter().any(|d|d.2==name)) {
                return Ok(Resolved{len,trusted:len,raw:false,slash,..NOWHERE})
            }
            if !self.guest(m) {
                node=None;
                if !untrusted && self.mount_related(ns,&out[..len]) { trusted=len; }
                continue
            }
            touched=true;
            let mi=m.unwrap();
            let mut fs=self.backend_of(m);
            if len==rec(mi).len as usize {
                let root=self.node(fs,rec(mi).backend as i64)?;
                view=self.view(mi);
                node=Some(root);
                (parent,found,exact)=(0,Some(root),true);
                trusted=len;
                continue
            }
            let dir=match node {
                Some(p) if prev==m => p,
                _=>{
                    let (parent,at)=self.walk_mount(mi,&out[..before])?;
                    view=at;
                    parent
                }
            };
            if !dir.dir() { return Err(ENOTDIR) }
            let mut next=None;
            let child=if let Some(parents)=view {
                self.layer_child(parents,name).map(|(n,v)| {
                    fs=v.backend();
                    next=Some(v);
                    n
                })
            } else {self.lookup_name(fs,dir.ino,name)};
            match child {
                Err(ENOENT) if last => { (parent,found,exact)=(dir.ino,None,true); node=None; trusted=len; }
                Err(e) => return Err(e),
                Ok(child) if child.link() && (!last || follow || slash) => {
                    links+=1;
                    if links>40 { return Err(ELOOP) }
                    let size=self.call(fs,INFO,child.ino,0,0,0)? as usize;
                    let rest=end-pos;
                    if size==0 { return Err(ENOENT) }
                    if size+1+rest>=PATH { return Err(ENAMETOOLONG) }
                    let mut next=[0u8;PATH];
                    next[..size].copy_from_slice(&self.buf.0[88..88+size]);
                    next[size]=b'/';
                    next[size+1..size+1+rest].copy_from_slice(&work[pos..end]);
                    work=next;
                    (pos,end)=(0,size+1+rest);
                    if work[0]==b'/' {
                        let root=stored(root_path(self.fx(t)));
                        len=root.len();
                        out[..len].copy_from_slice(root);
                        node=None;
                        m=self.mount_of(ns,&out[..len]);
                    } else {
                        len=before;
                        node=Some(dir);
                        m=Some(mi);
                    }
                    trusted=len;
                }
                Ok(child) => {
                    view=next;
                    node=Some(child);
                    trusted=len;
                    if last { (parent,found,exact)=(dir.ino,Some(child),true); }
                }
            }
        }
        if handoff || !self.guest(m) {
            let fs=self.backend_of(self.mount_of(ns,&out[..trusted.min(len)]));
            return Ok(Resolved{fs,mount:m,len,trusted,raw:!touched,slash,..NOWHERE})
        }
        let mi=m.unwrap();
        let mut fs=self.backend_of(m);
        if !exact {
            let top=rec(mi).len as usize;
            let (node,at)=self.walk_mount(mi,&out[..len])?;
            found=Some(node);
            view=at;
            parent=if len==top {0} else {
                let i=out[..len].iter().rposition(|&b|b==b'/').unwrap();
                self.walk_mount(mi,&out[..i.max(1)])?.0.ino
            };
        }
        if slash && found.is_some_and(|n| !n.dir()) { return Err(ENOTDIR) }
        let ro=rec(mi).flags&MOUNT_RO!=0 || !self.writable(fs);
        if found.is_none() {view=None}
        if let Some(v)=view {fs=v.backend()}
        Ok(Resolved{fs,view,mount:m,len,trusted:len,parent,node:found,raw:false,slash,ro,mode:0})
    }

    // A canonical path inside guest mount m.
    fn walk_mount(&mut self,m:usize,name:&[u8])->Result<(Node,Option<overlay::View>),i64> {
        if self.view(m).is_some() {return self.overlay_walk(m,name,false).map(|(n,v)|(n,Some(v)))}
        let fs=kind_backend(rec(m).kind);
        let mut node=self.node(fs,rec(m).backend as i64)?;
        let top=rec(m).len as usize;
        for part in name[top.min(name.len())..].split(|&b|b==b'/') {
            if part.is_empty() {continue}
            if !node.dir(){return Err(ENOTDIR)}
            node=self.lookup_name(fs,node.ino,part)?;
        }
        Ok((node,None))
    }

    // The path argument `arg`: Python's redirect for it if it left one,
    // else the caller's string.
    fn user_path(&mut self,t:usize,r:&Request,arg:usize,dirfd:usize,follow:bool,out:&mut [u8;PATH])->Result<Resolved,i64> {
        let addr=r.args[arg];
        if let Some(k)=(0..2).find(|&k| self.rlen[k]>0 && self.rva[k]==addr) {
            let (base,len)=(self.rbase[k],self.rlen[k]);
            out[..base].copy_from_slice(&self.rbuf[k][..base]);
            let mut rest=[0u8;PATH];
            let n=len-base;
            rest[..n].copy_from_slice(&self.rbuf[k][base..len]);
            let mode=self.rmode[k];
            self.rlen[k]=0;
            let mut res=self.resolve_at(t,out,base,true,&rest[..n],follow)?;
            res.mode=mode;
            return Ok(res)
        }
        let mut raw=[0u8;PATH];
        let len=path(r.token,addr,&mut raw)?;
        if let Some(res)=self.magic_fd(t,&raw[..len],follow,out) { return res }
        // Opening, running, inspecting or bind-mounting the program.
        if matches!(r.number,40|48|56|79|221|281|291|439) {
            if let Some(res)=self.magic_exe(t,&raw[..len],follow,out) { return res }
        }
        self.resolve(t,dirfd,&raw[..len],follow,out)
    }

    // /proc/self/fd/N and /proc/thread-self/fd/N name the file a guest
    // descriptor opened, as the kernel follows that magic link. runc
    // mounts onto such paths. Python cannot follow them into guest mounts.
    fn magic_fd(&mut self,t:usize,raw:&[u8],follow:bool,out:&mut [u8;PATH])->Option<Result<Resolved,i64>> {
        let rest=raw.strip_prefix(b"/proc/self/fd/").or_else(|| raw.strip_prefix(b"/proc/thread-self/fd/"))?;
        let end=rest.iter().position(|&b|b==b'/').unwrap_or(rest.len());
        if end==0 || end>4 || !rest[..end].iter().all(u8::is_ascii_digit) { return None }
        let fd=rest[..end].iter().fold(0usize,|n,&b|n*10+(b-b'0') as usize);
        let i=self.guest_fd(t,fd)?;
        let name=stored(fd_path(i));
        if name.first()!=Some(&b'/') || name.len()>=PATH { return None }
        let base=name.len();
        out[..base].copy_from_slice(name);
        let tail=&rest[end..];
        // The link itself, without following, is Python's /proc entry.
        if tail.is_empty() && !follow { return None }
        let found=self.resolve_at(t,out,base,true,tail,follow);
        if !tail.is_empty() { return Some(found) }
        // The link leads to the descriptor's file even where its path no
        // longer does, as after runc's pivot_root it reopens its exec FIFO.
        let f=self.files[i];
        if matches!(&found,Ok(res) if res.fs==f.backend && res.node.is_some_and(|n|n.ino==f.ino)) { return Some(found) }
        if f.backend.proxy() || f.backend==Backend::Notify { return Some(found) }
        let node=match self.node(f.backend,f.ino) { Ok(n)=>n, Err(_)=>return Some(found) };
        let ns=self.tns[self.fx(t)] as usize;
        let mount=self.mounts(ns).find(|&m| (rec(m).kind&255)<2 && kind_backend(rec(m).kind)==f.backend);
        Some(Ok(Resolved{fs:f.backend,view:f.view,node:Some(node),mount,ro:f.flags&VIA_RO!=0,
            len:base,trusted:base,raw:false,..NOWHERE}))
    }

    // /proc/self/exe names the program itself, even once its path is gone,
    // as runc's cloned copy of itself relies on.
    fn magic_exe(&mut self,t:usize,raw:&[u8],follow:bool,out:&mut [u8;PATH])->Option<Result<Resolved,i64>> {
        if raw!=b"/proc/self/exe" || !follow { return None }
        let (fs,ino,ro)=self.exe[t];
        if ino==0 { return None }
        let node=match self.node(fs,ino) { Ok(n)=>n, Err(_)=>return None };
        out[..raw.len()].copy_from_slice(raw);
        // A bind mount takes its backend and flags from a mount of it.
        let ns=self.tns[self.fx(t)] as usize;
        let mount=self.mounts(ns).find(|&m| (rec(m).kind&255)<2 && kind_backend(rec(m).kind)==fs);
        Some(Ok(Resolved{fs,node:Some(node),mount,ro,len:raw.len(),trusted:raw.len(),raw:false,..NOWHERE}))
    }

    // Python's redirects for this call, if they match it.
    fn take_redirect(&mut self,r:&Request)->Result<(),i64> {
        self.rlen=[0;2];
        self.redirect_lengths=[0;2];
        let slot=self.slot_tids.iter().position(|&x| x==r.tid as u32);
        self.start_query(r,slot);
        let Some(s)=slot else {return Ok(())};
        let h=head(s);
        let flags=h[0];
        if flags==hostfs::QUERY {return Ok(())}
        h[0]&=!(REDIRECT0|REDIRECT1);
        if flags&(REDIRECT0|REDIRECT1)==0 || h[9]!=r.number as i64 { self.rcount[s]=0; return Ok(()) }
        self.rcount[s]+=1;
        if self.rcount[s]>40 { self.rcount[s]=0; return Err(ELOOP) }
        for k in 0..2 {
            if flags&(REDIRECT0<<k)==0 { continue }
            let at=slot_base(s)+(1+k)*PATH;
            let a=area(at,PATH);
            let base=a.iter().position(|&b| b==0).unwrap_or(0);
            let rest=a[base+1..].iter().position(|&b| b==0).unwrap_or(0);
            if base==0 || base+rest>=PATH { continue }
            self.rbuf[k][..base].copy_from_slice(&a[..base]);
            self.rbuf[k][base..base+rest].copy_from_slice(&a[base+1..base+1+rest]);
            self.rbase[k]=base;
            self.rlen[k]=base+rest;
            self.redirect_lengths[k]=base+rest;
            self.rva[k]=h[10+k] as usize;
            self.rmode[k]=h[if k==0 {13} else {16}];
        }
        Ok(())
    }
}

const MS_RDONLY: usize = 1;
const MS_REMOUNT: usize = 32;
const MS_BIND: usize = 4096;
const MS_MOVE: usize = 8192;
const MS_REC: usize = 16384;
const MS_PROPAGATION: usize = 0xf << 17;

// mount, umount2, pivot_root and chroot change the calling namespace's
// table here. Python only builds backends for new host file systems and
// canonicalizes paths that pass through host mounts.
impl Vfs {
    // Python canonicalizes these path arguments and the call restarts.
    fn canon(&mut self,r:&Request,paths:&[(usize,Option<usize>,bool,&Resolved,&[u8])])->Result<Step,i64> {
        let s=self.stage(r)?;
        for (k,&(arg,dirfd,follow,res,out)) in paths.iter().enumerate() {
            if !res.raw { self.stage_path(s,k,arg,dirfd,out,res); }
            let h=head(s);
            h[12]|=1<<k | (follow as i64)<<(4+k);
            h[19+k]=arg as i64;
            h[21+k]=dirfd.map_or(-1,|d| d as i64);
        }
        head(s)[0]|=STAGE_CANON;
        Ok(Step::Proxy(Backend::Host,Some(s)))
    }

    fn is_dir(&mut self,res:&Resolved)->Result<(),i64> {
        if self.guest(res.mount) {
            let node=res.node.ok_or(ENOENT)?;
            return if node.dir() {Ok(())} else {Err(ENOTDIR)}
        }
        // Mode zero: trusted without asking Python, a mount point or above.
        if res.mode!=0 && res.mode&TYPE!=DIR { return Err(if res.mode<0 {res.mode} else {ENOTDIR}) }
        Ok(())
    }

    fn umount(&mut self,t:usize,path:&[u8],flags:usize,exists:bool)->Reply {
        if flags & !15 !=0 { return Err(-22) }
        let ns=self.tns[self.fx(t)] as usize;
        let detach=flags&2!=0;
        if path==b"/" {
            let f=&mut nsrec(ns).flags;
            if detach && *f&STACKED!=0 { *f=(*f&!STACKED)|DETACHED; return Ok(0) }
            if detach && *f&DETACHED!=0 { *f&=!DETACHED; return Err(-22) }
            return Err(EBUSY)
        }
        if path==b"/dev/pts" { return Ok(0) }
        let at=self.mounts(ns).any(|m| rec(m).path()==path);
        let children=self.mounts(ns).any(|m| matches_path(rec(m).path(),path) && rec(m).path()!=path);
        if !at && !(detach && children) { return Err(if exists {-22} else {ENOENT}) }
        if at && children && !detach { return Err(EBUSY) }
        self.changing(ns);
        self.drop_under(ns,path,at);
        self.changing(ns);
        Ok(0)
    }

    fn mount_call(&mut self,t:usize,r:&Request)->Result<Step,i64> {
        let [source,_,fstype,flags,_,_]=r.args;
        let ns=self.tns[self.fx(t)] as usize;
        let at=AT_FDCWD as usize;
        if r.number==41 {
            let (mut o1,mut o2)=([0u8;PATH],[0u8;PATH]);
            let a=self.user_path(t,r,0,at,true,&mut o1)?;
            let b=self.user_path(t,r,1,at,true,&mut o2)?;
            if a.trusted<a.len || b.trusted<b.len {
                return self.canon(r,&[(0,None,true,&a,&o1[..]),(1,None,true,&b,&o2[..])])
            }
            self.is_dir(&a)?;
            self.is_dir(&b)?;
            return Ok(Step::Reply(self.pivot(t,&o1[..a.len],&o2[..b.len])?))
        }
        let flags=flags&0xffff_ffff;
        let (mut tout,mut sout)=([0u8;PATH],[0u8;PATH]);
        let target=self.user_path(t,r,1,at,true,&mut tout)?;
        let wants_source=flags&(MS_BIND|MS_MOVE)!=0 && flags&MS_REMOUNT==0 && flags&MS_PROPAGATION==0;
        if wants_source && source==0 { return Err(-22) }
        let src=if wants_source { Some(self.user_path(t,r,0,at,true,&mut sout)?) } else { None };
        let unsure=|x:&Resolved| x.trusted<x.len;
        if unsure(&target) || src.as_ref().is_some_and(unsure) {
            return match src {
                Some(s)=>self.canon(r,&[(0,None,true,&s,&sout[..]),(1,None,true,&target,&tout[..])]),
                None=>self.canon(r,&[(1,None,true,&target,&tout[..])]),
            }
        }
        if flags&MS_PROPAGATION!=0 { return Ok(Step::Reply(0)) }
        let tpath=&tout[..target.len];
        if flags&MS_REMOUNT!=0 { return Ok(Step::Reply(self.remount(ns,tpath,flags&MS_RDONLY!=0)?)) }
        if flags&MS_BIND!=0 {
            let s=src.unwrap();
            if self.guest(target.mount) { target.node.ok_or(ENOENT)?; }
            else if target.mode<0 { return Err(target.mode) }
            if self.guest(s.mount) {
                let node=s.node.ok_or(ENOENT)?;
                return Ok(Step::Reply(self.bind_guest(ns,&s,node,&sout[..s.len],tpath,flags)?))
            }
            return self.mount_python(r,&target,&tout,src.as_ref(),&sout,flags)
        }
        self.is_dir(&target)?;
        if flags&MS_MOVE!=0 { return Ok(Step::Reply(self.move_mount(ns,&sout[..src.unwrap().len],tpath)?)) }
        if fstype==0 { return Err(-22) }
        let mut ty=[0u8;32];
        let n=path(r.token,fstype,&mut ty)?;
        if &ty[..n]==b"tmpfs" {
            return self.mount_tmpfs(ns,tpath,flags,r).map(Step::Reply)
        }
        if &ty[..n]==b"overlay" {
            return self.mount_overlay(t,r,tpath).map(Step::Reply)
        }
        if &ty[..n]==b"proc" {
            self.changing(ns);
            self.drop_under(ns,tpath,true);
            let added=self.add_mount(ns,tpath,3,0,(flags&MS_RDONLY) as u32);
            self.changing(ns);
            return Ok(Step::Reply(added.map(|_|0)?))
        }
        self.mount_python(r,&target,&tout,None,&sout,flags)
    }

    // Python builds the backend and reports it with NOTE_MOUNT.
    fn mount_python(&mut self,r:&Request,target:&Resolved,tout:&[u8],src:Option<&Resolved>,sout:&[u8],flags:usize)->Result<Step,i64> {
        let s=self.stage(r)?;
        if self.guest(target.mount) {
            self.is_dir(target).or_else(|e| if flags&MS_BIND!=0 && e==ENOTDIR {Ok(())} else {Err(e)})?;
            self.stage_path(s,1,1,None,tout,target);
            head(s)[0]|=STAGE_GUEST_TARGET;
        } else if !target.raw {
            self.stage_path(s,1,1,None,tout,target);
        }
        if let Some(x)=src {
            // Recursive binds copy submounts from the canonical source.
            self.stage_path(s,0,0,None,sout,x);
        }
        head(s)[0]|=STAGE_MOUNT;
        head(s)[18]=flags as i64;
        Ok(Step::Proxy(Backend::Host,Some(s)))
    }

    fn submounts(&self,ns:usize,from:&[u8])->Smallvec {
        self.mounts(ns).filter(|&m| matches_path(rec(m).path(),from) && rec(m).path()!=from).collect()
    }

    // Copies of the mounts below `from`, below `to` instead.
    fn copy_below(&mut self,ns:usize,list:&Smallvec,from:&[u8],to:&[u8],ro:u32)->Result<(),i64> {
        for &m in list.iter() {
            let r=rec(m as usize);
            let suffix=&r.path()[from.len()..];
            let mut path=[0u8;PATH];
            let base=if to==b"/" {0} else {to.len()};
            if base+suffix.len()>MOUNT_PATH { return Err(ENAMETOOLONG) }
            path[..base].copy_from_slice(&to[..base]);
            path[base..base+suffix.len()].copy_from_slice(suffix);
            let (kind,backend,flags)=(r.kind,r.backend,r.flags|ro);
            self.add_mount(ns,&path[..base+suffix.len()],kind,backend,flags)?;
        }
        Ok(())
    }

    fn bind_guest(&mut self,ns:usize,s:&Resolved,node:Node,from:&[u8],to:&[u8],flags:usize)->Reply {
        let source=rec(s.mount.unwrap());
        let kind=match s.view {
            Some(view) if source.path()!=from=>self.register_view(view)?,
            _=>source.kind,
        };
        let mut ro=source.flags | (flags&MS_RDONLY!=0) as u32*MOUNT_RO;
        if s.view.is_some_and(|v|v.lower()) {ro|=MOUNT_RO|BACKEND_RO}
        let list=if flags&MS_REC!=0 { self.submounts(ns,from) } else { Smallvec{items:[0;MOUNTS],n:0} };
        self.changing(ns);
        self.drop_under(ns,to,true);
        let done=self.add_mount(ns,to,kind,node.ino as u64,ro).and_then(|_| self.copy_below(ns,&list,from,to,ro));
        self.changing(ns);
        done.map(|_|0)
    }

    fn remount(&mut self,ns:usize,path:&[u8],ro:bool)->Reply {
        let m=self.mounts(ns).find(|&m| rec(m).path()==path).ok_or(-22)?;
        let r=rec(m);
        if !ro && (r.flags&BACKEND_RO!=0 || (r.kind&255)<2 && !self.writable(kind_backend(r.kind))) { return Err(EACCES) }
        self.changing(ns);
        if ro { r.flags|=MOUNT_RO } else { r.flags&=!MOUNT_RO }
        self.changing(ns);
        Ok(0)
    }

    fn move_mount(&mut self,ns:usize,from:&[u8],to:&[u8])->Reply {
        if from==b"/" || under(to,from) { return Err(-22) }
        if !self.mounts(ns).any(|m| rec(m).path()==from) { return Err(-22) }
        let moved:Smallvec=self.mounts(ns).filter(|&m| under(rec(m).path(),from)).collect();
        self.changing(ns);
        loop {
            let found=self.mounts(ns).find(|&m| under(rec(m).path(),to) && !moved.iter().any(|&x| x as usize==m));
            let Some(m)=found else { break };
            self.drop_mount(ns,m);
        }
        let mut result=Ok(0);
        for &m in moved.iter() {
            let r=rec(m as usize);
            let mut path=[0u8;PATH];
            let suffix=&r.path()[from.len()..];
            path[..to.len()].copy_from_slice(to);
            path[to.len()..to.len()+suffix.len()].copy_from_slice(suffix);
            if let Err(e)=self.rename_mount(m as usize,&path[..to.len()+suffix.len()]) { result=Err(e); }
        }
        self.changing(ns);
        result
    }

    // pivot_root: the mount at `new` becomes the root, the old root moves
    // to `old`, and the namespace's root and working directories follow.
    fn pivot(&mut self,t:usize,new:&[u8],old:&[u8])->Reply {
        let ns=self.tns[self.fx(t)] as usize;
        if new==b"/" { return Err(EBUSY) }
        if !self.mounts(ns).any(|m| rec(m).path()==new) { return Err(-22) }
        if !under(old,new) { return Err(-22) }
        let mut keep=[0u8;PATH];
        let rel_len=old.len()-new.len();
        keep[..rel_len].copy_from_slice(&old[new.len()..]);
        let rel=&keep[..rel_len];
        let stacked=rel.is_empty();
        // Rebases a canonical path: below `new` it loses that prefix,
        // elsewhere it moves below `rel` (or goes, when stacking).
        let rebase=|path:&[u8],out:&mut [u8;PATH]|->Option<usize> {
            if under(path,new) {
                let s=&path[new.len()..];
                if s.is_empty() { out[0]=b'/'; return Some(1) }
                out[..s.len()].copy_from_slice(s);
                Some(s.len())
            } else if stacked { None } else {
                let s=if path==b"/" {&path[..0]} else {path};
                if rel.len()+s.len()>=PATH { return None }
                out[..rel.len()].copy_from_slice(rel);
                out[rel.len()..rel.len()+s.len()].copy_from_slice(s);
                Some(rel.len()+s.len())
            }
        };
        self.changing(ns);
        let all:Smallvec=self.mounts(ns).collect();
        for &m in all.iter() {
            let mut out=[0u8;PATH];
            match rebase(rec(m as usize).path(),&mut out) {
                Some(n) if n<=MOUNT_PATH => { let _=self.rename_mount(m as usize,&out[..n]); }
                _ => self.drop_mount(ns,m as usize),
            }
        }
        let f=&mut nsrec(ns).flags;
        *f=if stacked {STACKED} else {0};
        self.changing(ns);
        for u in 0..GROUPS {
            if self.tables[u].group==0 || self.tns[u] as usize!=ns { continue }
            for at in [root_path(u),cwd(u)] {
                let mut out=[0u8;PATH];
                let n=rebase(stored(at),&mut out).unwrap_or_else(|| { out[0]=b'/'; 1 });
                store(at,&out[..n]);
            }
        }
        store(root_path(self.fx(t)),b"/");
        store(cwd(self.fx(t)),b"/");
        Ok(0)
    }

    // Python's reply to a mount: records of mounts to add.
    fn mounted(&mut self,t:usize,s:usize) {
        let ns=self.tns[t] as usize;
        let flags=head(s)[18] as usize;
        let page=area(pending(s),PATH);
        let count=u64::from_le_bytes(page[..8].try_into().unwrap()) as usize;
        let mut source=[0u8;PATH];
        let src=stored(slot_base(s)+PATH);
        source[..src.len()].copy_from_slice(src);
        let source=&source[..src.len()];
        let list=if flags&(MS_BIND|MS_REC)==MS_BIND|MS_REC && !source.is_empty() { self.submounts(ns,source) } else { Smallvec{items:[0;MOUNTS],n:0} };
        self.changing(ns);
        let mut at=8;
        for k in 0..count {
            if at+24>PATH { break }
            let word=|i:usize| u64::from_le_bytes(page[i..i+8].try_into().unwrap());
            let (kind,mflags)=(word(at) as u32,(word(at)>>32) as u32);
            let backend=word(at+8);
            let len=word(at+16) as usize;
            if at+24+len>PATH { break }
            let mut path=[0u8;MOUNT_PATH];
            if len>MOUNT_PATH { break }
            path[..len].copy_from_slice(&page[at+24..at+24+len]);
            at+=24+len.div_ceil(8)*8;
            self.drop_under(ns,&path[..len],true);
            if self.add_mount(ns,&path[..len],kind,backend,mflags).is_err() { break }
            if k==0 && list.n>0 {
                let ro=mflags&MOUNT_RO;
                let _=self.copy_below(ns,&list,source,&path[..len],ro);
            }
        }
        self.changing(ns);
    }

    // Python's initial table, then the guest mounts, in the first namespace.
    fn init_mounts(&mut self) {
        let page=area(INIT,65536);
        let word=|i:usize| u64::from_le_bytes(page[i..i+8].try_into().unwrap());
        self.changing(0);
        nsrec(0).id=word(0);
        let count=word(8) as usize;
        let mut at=16;
        let mut view=None;
        for _ in 0..count {
            let (kind,flags)=(word(at) as u32,(word(at)>>32) as u32);
            let backend=word(at+8);
            let len=word(at+16) as usize;
            if len>MOUNT_PATH || at+24+len>65536 { break }
            let mut path=[0u8;MOUNT_PATH];
            path[..len].copy_from_slice(&page[at+24..at+24+len]);
            at+=24+len.div_ceil(8)*8;
            if kind==6 {
                self.initial_layer(&mut view,backend,flags!=0).expect("initial overlay capacity");
                continue
            }
            let (kind,backend)=if kind==4 {
                self.initial_overlay(view.take().expect("empty overlay"),flags).expect("initial overlay")
            } else {(kind,backend)};
            let _=self.add_mount(0,&path[..len],kind,backend,flags);
        }
        self.changing(0);
    }
}

pub fn run()->! {
    // All-zero is valid for the integers, bools and first enum variant.
    // Initialize slice references before forming the unique mutable borrow.
    let fs=unsafe {
        let ptr=(&raw mut STATE).cast::<Vfs>();
        core::ptr::addr_of_mut!((*ptr).roots).write([&[],&[]]);
        &mut *ptr
    };
    unsafe { use_heap(HEAP as *mut u8,HEAP_SIZE as i32); }
    let ready=fs.mount();
    send_host(if ready {0} else {-5});
    let mut msg=abi::receive();
    loop {
        msg=match msg {
            Message::Request(r) if r.context!=0 => fs.dispatch(r),
            Message::Request(r)=>r.token.forward_and_receive(),
            Message::Notice(words)=>{ fs.notice(words); abi::receive() }
            Message::Revoked=>{ fs.revoke(); abi::receive() }
            Message::Lost=>panic!("VFS lifecycle notice lost"),
        }
    }
}

fn path(token:Token,addr:usize,out:&mut [u8])->Result<usize,i64>{
    let mut n=0;
    while n<out.len() {
        let at=addr.checked_add(n).ok_or(EFAULT)?;
        let count=(out.len()-n).min(256).min(PAGE as usize-at%PAGE as usize);
        if !token.read(at,&mut out[n..n+count]) {return Err(EFAULT)}
        if let Some(i)=out[n..n+count].iter().position(|&b| b==0) {return Ok(n+i)}
        n+=count;
    }
    Err(ENAMETOOLONG)
}

// The kernel moves up to 256 KiB per transfer.
const TRANSFER: usize = 256*1024;

fn copy(token:Token,addr:usize,bytes:&mut [u8],out:bool)->Result<(),i64>{
    for (i,chunk) in bytes.chunks_mut(TRANSFER).enumerate(){
        let p=addr.checked_add(i*TRANSFER).ok_or(EFAULT)?;
        if !(if out {token.write(p,chunk)} else {token.read(p,chunk)}) {return Err(EFAULT)}
    }
    Ok(())
}

fn copy_out(token:Token,addr:usize,bytes:&[u8])->Result<(),i64>{
    for (i,chunk) in bytes.chunks(TRANSFER).enumerate(){
        let p=addr.checked_add(i*TRANSFER).ok_or(EFAULT)?;
        if !token.write(p,chunk) {return Err(EFAULT)}
    }
    Ok(())
}

fn put(token:Token,addr:usize,bytes:&[u8])->Reply {
    if token.write(addr,bytes) { Ok(0) } else { Err(EFAULT) }
}

fn word(data:&[u8],i:usize)->i64 {
    i64::from_le_bytes(data[8*i..8*i+8].try_into().unwrap())
}

#[derive(Clone,Copy)]
struct Node { ino:i64, mode:i64 }
impl Node {
    fn dir(self)->bool { self.mode&TYPE==DIR }
    fn link(self)->bool { self.mode&TYPE==LINK }
}

// Where a path led. For a guest mount, the parent directory (zero for the
// mount's root) and the node, if it exists. `raw` says Python can take the
// caller's own path and directory descriptor. An empty path means the base
// was a proxy directory whose path the VFS does not know.
#[derive(Clone,Copy)]
struct Resolved { fs:Backend, view:Option<overlay::View>, mount:Option<usize>, len:usize, trusted:usize, parent:i64, node:Option<Node>, raw:bool, slash:bool, ro:bool, mode:i64 }
const NOWHERE: Resolved = Resolved{fs:Backend::Host,view:None,mount:None,len:0,trusted:0,parent:0,node:None,raw:true,slash:false,ro:false,mode:0};

enum Step { Reply(i64), Proxy(Backend,Option<usize>), Wait }

impl Vfs {
    // Some backends use a temporary object handle for addressing. Only
    // the filesystem inode number may be used in persistent metadata.
    fn inode_number(&mut self,fs:Backend,ino:i64)->Reply {
        if !matches!(fs,Backend::Remote(_)) {return Ok(ino)}
        self.call(fs,INFO,ino,0,0,0)?;
        Ok(word(&self.buf.0,0))
    }

    fn node(&mut self,fs:Backend,ino:i64)->Result<Node,i64>{
        self.call(fs,INFO,ino,0,0,0)?;
        Ok(Node{ino,mode:word(&self.buf.0,1)})
    }

    fn lookup_name(&mut self,fs:Backend,parent:i64,name:&[u8])->Result<Node,i64>{
        if let Backend::Remote(id)=fs {return self.host_child(id,parent,name)}
        self.buf.0[..name.len()].copy_from_slice(name);
        let ino=self.call(fs,LOOKUP,parent,name.len() as i64,0,0)?;
        self.node(fs,ino)
    }

    // The resolved path again for Python, unless it can use its own.
    // Every forwarded path call has a staging page, where Python can leave
    // a redirect when a host symlink leads into a guest mount.
    fn forward(&mut self,r:&Request,res:&Resolved,out:&[u8],arg:usize,dirfd:Option<usize>)->Result<Step,i64> {
        let s=self.stage(r)?;
        if !res.raw { self.stage_path(s,0,arg,dirfd,out,res); }
        Ok(Step::Proxy(res.fs,Some(s)))
    }

    fn proxy(&mut self,t:usize,r:&Request,backend:Backend,slot:Option<usize>)->Message {
        let [a,b,c,..]=r.args;
        let (count,low)=match r.number {
            59|199=>(2,0),
            212|243=>(4,0),
            25 if b==0 || b==1030=>(1,c),
            74 if a as i32 == -1 =>(1,0),
            280 if a==5 =>(1,0),
            29 if b==0x5441 =>(1,0), // TIOCGPTPEER
            19|20|23|26|56|85|180|198|202|242|279|434|438=>(1,0),
            _=>(0,0),
        };
        if backend==Backend::Proc { self.publish_tables(); }
        let mut handoff=0x5646usize<<48 | backend.continuation()<<44;
        let mut fds=[0usize;4];
        for fd in fds.iter_mut().take(count) {
            let Ok(n)=self.tables[t].free(low) else {break};
            // A reserved slot is unavailable to concurrent opens.
            self.tables[t].slots[n]=1;
            *fd=n+1;
        }
        match slot {
            Some(s)=>{
                let h=head(s);
                for i in 0..4 { h[2+i]=fds[i] as i64; }
                handoff|=1<<47 | s | (h[15] as u32 as usize)<<12;
            }
            None=>for (i,&fd) in fds.iter().enumerate() { handoff|=fd<<(i*11); },
        }
        r.token.forward_with(handoff)
    }

    // Python lists and follows /proc/<pid>/fd links to guest descriptors
    // from these copies.
    fn publish_tables(&self) {
        for (t,table) in self.tables.iter().enumerate() {
            if table.group==0 { continue }
            let out=unsafe { &mut *((FD_TABLES+t*FDS*2) as *mut [u16;FDS]) };
            *out=table.slots;
        }
        barrier();
    }

    fn dispatch(&mut self,r:Request)->Message {
        self.collect_layers();
        if self.reap { self.reap_tmpfs(); }
        // Writeback runs between requests: the VFS has no timer of its own.
        if due() { let _=self.sync(Backend::Disk,SYNC_COMMIT,0); }
        let t=self.table(r.group);
        self.caller=(t,self.fs_of(t,r.tid as usize));
        if r.event!=0 { return self.woken(t,r) }
        if let Err(e)=self.take_redirect(&r) { return r.token.reply_and_receive(e as usize,&[]) }
        let result=self.route(t,&r);
        if matches!(result,Err(hostfs::DEFER)) {return self.defer_query(r)}
        self.finish_query();
        match result {
            Ok(Step::Reply(n))=>r.token.reply_and_receive(n as usize,&[]),
            Ok(Step::Proxy(backend,slot))=>self.proxy(t,&r,backend,slot),
            Ok(Step::Wait)=>r.token.wait_and_receive(CHECK,0),
            Err(e)=>r.token.reply_and_receive(e as usize,&[]),
        }
    }

    fn guest_fd(&self,t:usize,fd:usize)->Option<usize> {
        let i=self.tables[t].index(fd).ok()?;
        (!self.files[i].backend.proxy()).then_some(i)
    }

    fn route(&mut self,t:usize,r:&Request)->Result<Step,i64> {
        let [a,b,c,d,e,_]=r.args;
        let n=r.number;
        // Each exec attempt stages its own program, or none from here.
        if matches!(n,221|281) && self.redirect_lengths==[0,0] { self.next_exe[t]=(Backend::Disk,0,false); }
        // Path calls: (dirfd argument, path argument, follow the last link).
        let spec=match n {
            33|34|35|78=>Some((Some(0),1,false)),
            36=>Some((Some(1),2,false)),
            37=>Some((Some(0),1,e&0x400!=0)),
            38|276=>Some((Some(0),1,false)),
            43|45|49|221|5|8|11|14=>Some((None,0,true)),
            6|9|12|15=>Some((None,0,false)),
            51=>Some((None,0,true)),
            39=>Some((None,0,b&8==0)),
            27=>Some((None,1,c&0x0200_0000==0)),
            48=>Some((Some(0),1,true)),
            53=>Some((Some(0),1,true)),
            439|452=>Some((Some(0),1,d&AT_SYMLINK_NOFOLLOW==0)),
            54|281=>Some((Some(0),1,e&AT_SYMLINK_NOFOLLOW==0)),
            56=>Some((Some(0),1,c&0o100000==0 && c&0o300!=0o300)),
            79|88=>Some((Some(0),1,d&AT_SYMLINK_NOFOLLOW==0)),
            291=>Some((Some(0),1,c&AT_SYMLINK_NOFOLLOW==0)),
            _=>None,
        };
        if matches!(n,40|41) { return self.mount_call(t,r) }
        if matches!(n,200|203|206|211) {
            if let Some(step)=self.guest_socket(t,r)? { return Ok(step) }
        }
        if let Some((dirfd,arg,follow))=spec {
            let dirfd_value=dirfd.map_or(AT_FDCWD as usize,|i| r.args[i]);
            let addr=r.args[arg];
            // An empty path with AT_EMPTY_PATH, and futimens, name the
            // descriptor. readlinkat needs no flag: it reads an O_PATH
            // descriptor of a symlink, as runc does with /proc/self/fd links.
            let flags=match n { 37|54|281=>e, 79|88|439|452=>d, 291=>c, 78=>AT_EMPTY_PATH, _=>0 };
            // A restarted call's redirect names a path, as for an exec's loader.
            let redirected=(0..2).any(|k| self.rlen[k]>0 && self.rva[k]==addr);
            if n==88 && addr==0 || flags&AT_EMPTY_PATH!=0 && !redirected && {
                let mut probe=[0u8;1];
                r.token.read(addr,&mut probe) && probe[0]==0
            } {
                let fd=dirfd_value as u32 as i32;
                if fd==AT_FDCWD && n==78 { return Err(ENOENT) }
                if fd==AT_FDCWD && n!=88 {
                    // The working directory itself.
                    let mut out=[0u8;PATH];
                    let res=self.resolve(t,AT_FDCWD as usize,b".",true,&mut out)?;
                    return self.at_path(t,r,res,&out,arg,dirfd)
                }
                let i=self.tables[t].index(fd as usize)?;
                let f=self.files[i];
                if n==37 { return self.link_fd(t,r,f) }
                if n==281 && !f.backend.proxy() && f.backend!=Backend::Notify { return self.exec_fd(t,r,i,f) }
                if f.handle==hostfs::FILE {
                    if let Some(step)=self.host_fd(r)? {return Ok(step)}
                }
                if f.backend.proxy() { return Ok(Step::Proxy(f.backend,None)) }
                let done=self.fd_meta(r,f)?;
                if matches!(n,54|88|452) { self.fd_event(i,IN_ATTRIB); }
                return Ok(Step::Reply(done))
            }
            let mut out=[0u8;PATH];
            let res=self.user_path(t,r,arg,dirfd_value,follow,&mut out)?;
            return self.at_path(t,r,res,&out,arg,dirfd)
        }
        match n {
            17=>{
                // The working directory as the root sees it.
                let (here,root)=(stored(cwd(self.fx(t))),stored(root_path(self.fx(t))));
                let mut buf=[0u8;PATH+16];
                let n=if root==b"/" { buf[..here.len()].copy_from_slice(here); here.len() }
                else if here==root { buf[0]=b'/'; 1 }
                else if matches_path(here,root) { let k=here.len()-root.len(); buf[..k].copy_from_slice(&here[root.len()..]); k }
                else { buf[..13].copy_from_slice(b"(unreachable)"); buf[13..13+here.len()].copy_from_slice(here); 13+here.len() };
                if n+1>b { return Err(ERANGE) }
                copy_out(r.token,a,&buf[..n+1])?;
                Ok(Step::Reply(n as i64+1))
            }
            26=>self.inotify_init(t,a),
            28=>self.rm_watch(t,r),
            72=>self.select(t,r),
            73=>self.poll(t,r),
            // Exits write mappings back. The initial process's exit ends
            // the VM, so it cleans the image as an unmount would. msync
            // with MS_SYNC (4) and sync make everything durable.
            81|93|94|227=>{
                self.flush_maps();
                let mode=match n {
                    93|94 if r.group==self.init_group=>Some(SYNC_CLEAN),
                    81=>Some(SYNC_COMMIT),
                    227 if c&4!=0=>Some(SYNC_COMMIT),
                    _=>None,
                };
                if let Some(mode)=mode.filter(|_|!self.roots[0].is_empty()) {
                    if let Err(e)=self.sync(Backend::Disk,mode,0) {
                        if n==81 || n==227 {return Err(e)}
                    }
                }
                if n==93 { self.drop_slot(r.tid); }
                Ok(Step::Proxy(Backend::Host,None))
            }
            166=>{self.tables[t].mask=a&0o777;Ok(Step::Proxy(Backend::Host,None))}
            21=>match self.notifier_of(t,c) {
                Some(k)=>{
                    let s=self.stage(r)?;
                    self.list_notifiers(s,&[(c,k)]);
                    Ok(Step::Proxy(Backend::Host,Some(s)))
                }
                None if self.guest_fd(t,c).is_some()=>Err(EPERM),
                None=>Ok(Step::Proxy(Backend::Host,None)),
            },
            71|76|285=>{
                let (src,dst)=match n { 71=>(b,a), 76|285=>(a,c), _=>unreachable!() };
                if self.guest_fd(t,src).is_some() || self.guest_fd(t,dst).is_some() {
                    // Callers fall back to read and write.
                    return Err(if n==285 {EXDEV} else {-22})
                }
                Ok(Step::Proxy(Backend::Host,None))
            }
            436=>{
                // close_range: guest descriptors here, Python's by proxy.
                let (first,last)=(a as u32 as usize,b as u32 as usize);
                if first>last || c & !6 !=0 { return Err(-22) }
                for fd in first..=last.min(FDS-1) {
                    let slot=self.tables[t].slots[fd];
                    if slot==0 { continue }
                    let host=matches!(slot&!CLOEXEC,1|2) || self.files[(slot&!CLOEXEC) as usize].backend.proxy();
                    if c&4!=0 { self.tables[t].slots[fd]|=CLOEXEC; }
                    else if host && slot&!CLOEXEC<=2 { self.tables[t].slots[fd]=0; }
                    else { let _=self.close(t,fd); }
                }
                Ok(Step::Proxy(Backend::Host,None))
            }
            222=>self.mmap(t,r),
            267=>{
                let Ok(i)=self.tables[t].index(a) else {return Err(EBADF)};
                let f=self.files[i];
                if f.backend.proxy(){return Ok(Step::Proxy(f.backend,None))}
                if f.backend==Backend::Notify { return Ok(Step::Reply(0)) }
                self.flush_maps();
                Ok(Step::Reply(self.sync(f.backend,SYNC_COMMIT,0)?))
            }
            7|10|13|16|23|24|25|29|32|44|46|47|50|52|55|57|61..=70|80|82|83|223=>{
                let i=self.tables[t].index(a)?;
                let f=self.files[i];
                if f.backend.proxy(){
                    if f.handle==hostfs::FILE {
                        if let Some(step)=self.host_fd(r)? {return Ok(step)}
                    }
                    if n==50 { return self.fchdir_host(t,r,f) }
                    return Ok(Step::Proxy(f.backend,None))
                }
                if f.backend==Backend::Notify && !matches!(n,23|24|25|57|32) { return self.notify_fd(t,r,i) }
                self.by_fd(t,r,i)
            }
            _=>Ok(Step::Proxy(Backend::Host,None)),
        }
    }

    fn fchdir_host(&mut self,t:usize,r:&Request,f:Description)->Result<Step,i64> {
        // A directory Python opened keeps the canonical path it reported.
        if f.dir!=0 { store(cwd(self.fx(t)),stored(dir_path(f.dir))); return Ok(Step::Reply(0)) }
        let s=self.stage(r)?;
        head(s)[0]|=STAGE_CHDIR;
        store(pending(s),b"");
        Ok(Step::Proxy(f.backend,Some(s)))
    }

    // linkat(fd, "", ..., AT_EMPTY_PATH): a new name for the open file.
    fn link_fd(&mut self,t:usize,r:&Request,f:Description)->Result<Step,i64> {
        let mut out=[0u8;PATH];
        let dest=self.user_path(t,r,3,r.args[2],false,&mut out)?;
        if f.backend.proxy()!=dest.fs.proxy() { return Err(EXDEV) }
        if f.backend.proxy() { return self.forward_at(r,&dest,&out,3,Some(2),1) }
        if f.view.is_some() || dest.mount.is_some_and(|m|self.view(m).is_some()) {return Err(EOPNOTSUPP)}
        if f.backend!=dest.fs { return Err(EXDEV) }
        if dest.ro { return Err(EROFS) }
        if self.node(f.backend,f.ino)?.dir() { return Err(EPERM) }
        self.create(&dest,&out[..dest.len],0,f.ino,&[])?;
        self.notify(f.backend,f.ino,IN_ATTRIB,dest.parent,last_name(&out[..dest.len]),IN_CREATE,0,false,false);
        Ok(Step::Reply(0))
    }

    // A Unix socket path on a guest volume. Sockets are Python's host
    // sockets, but their names live here: bind makes the socket inode and
    // connect and send need one. Python gets the inode's identity, which
    // holds across renames, bind mounts and namespaces, to find its host
    // socket by. Paths elsewhere stay Python's to walk.
    fn guest_socket(&mut self,t:usize,r:&Request)->Result<Option<Step>,i64> {
        let n=r.number;
        let (address,len)=match n {
            200|203=>(r.args[1],r.args[2]),
            206=>(r.args[4],r.args[5]),
            _=>{
                let mut header=[0u8;16];
                if !r.token.read(r.args[1],&mut header) { return Ok(None) }
                (u64::from_le_bytes(header[..8].try_into().unwrap()) as usize,
                 u32::from_le_bytes(header[8..12].try_into().unwrap()) as usize)
            }
        };
        let mut start=[0u8;3];
        if address==0 || len<3 || !r.token.read(address,&mut start) { return Ok(None) }
        // AF_UNIX with a path, not an abstract name, on a socket Python holds.
        if u16::from_le_bytes([start[0],start[1]])!=1 || start[2]==0 { return Ok(None) }
        let python=match self.tables[t].index(r.args[0]) {
            Ok(i)=>i<=2 || self.files[i].backend.proxy(),
            Err(_)=>false,
        };
        if !python { return Ok(None) }
        let mut raw=[0u8;PATH];
        let length=path(r.token,address+2,&mut raw)?.min(len-2);
        let bind=n==200;
        let mut out=[0u8;PATH];
        let mut res=self.resolve(t,AT_FDCWD as usize,&raw[..length],!bind,&mut out)?;
        if let Some(m)=res.mount.filter(|&m|self.view(m).is_some()) {
            if bind {
                if res.node.is_some() {return Err(EADDRINUSE)}
                if res.ro {return Err(EROFS)}
                let name=&out[..res.len];
                self.overlay_change(m,&mut res,name,r)?;
            }
            if let Backend::Remote(id)=res.fs {
                let key=if bind {res.parent} else {res.node.ok_or(ENOENT)?.ino};
                let leaf=if bind {last_name(&out[..res.len])} else {&[]};
                let s=self.stage(r)?;
                head(s)[6]=id as i64;
                head(s)[7]=key;
                self.stage_components(s,b"/.nano-remote",leaf,SOCKET_ARG);
                return Ok(Some(Step::Proxy(Backend::Host,Some(s))))
            }
        }
        if res.fs.proxy() || res.trusted<res.len { return Ok(None) }
        let ino=if bind {
            if res.node.is_some() { return Err(EADDRINUSE) }
            if res.ro { return Err(EROFS) }
            let name=&out[..res.len];
            let mode=SOCK|(0o777&!(self.tables[t].mask as i64));
            let ino=self.create(&res,name,mode,0,&[])?;
            self.notify(res.fs,ino,0,res.parent,last_name(name),IN_CREATE,0,false,false);
            ino
        } else {
            let node=res.node.ok_or(ENOENT)?;
            if node.mode&TYPE!=SOCK { return Err(ECONNREFUSED) }
            node.ino
        };
        let identity=self.identity(res.fs,ino);
        Ok(Some(self.stage_name(r,b"/.nano-socket",&identity,SOCKET_ARG)?))
    }

    // "<dev>-<ino>" in hex: a node's identity for Python, which holds
    // across renames, bind mounts and namespaces.
    fn identity(&self,fs:Backend,ino:i64)->[u8;33] {
        let mut out=[b'-';33];
        for (i,value) in [self.dev(fs),ino as u64].into_iter().enumerate() {
            for shift in 0..16 {
                out[i*17+15-shift]=b"0123456789abcdef"[(value>>(shift*4)&15) as usize];
            }
        }
        out
    }

    // Hands Python a call with argument `arg` staged as base and name: a
    // node Python serves by what the VFS found, not by its path.
    fn stage_name(&mut self,r:&Request,base:&[u8],name:&[u8],arg:usize)->Result<Step,i64> {
        let s=self.stage(r)?;
        self.stage_components(s,base,name,arg);
        Ok(Step::Proxy(Backend::Host,Some(s)))
    }

    fn stage_components(&self,s:usize,base:&[u8],name:&[u8],arg:usize) {
        let a=area(slot_base(s)+PATH,PATH);
        a[..base.len()].copy_from_slice(base);
        a[base.len()]=0;
        a[base.len()+1..base.len()+1+name.len()].copy_from_slice(name);
        a[base.len()+1+name.len()]=0;
        let h=head(s);
        h[0]|=STAGE_PATH0;
        h[1]&=!(0xff|0xff<<16);
        h[1]|=arg as i64|0xff<<16;
    }

    // The Linux device number of a node whose INFO is in the buffer, given
    // INFO's reply: the target length.
    fn rdev(&self,length:i64)->u64 {
        let mode=word(&self.buf.0,1);
        if mode&TYPE!=CHR || length!=8 { return 0 }
        u64::from_le_bytes(self.buf.0[88..96].try_into().unwrap())
    }

    // Opens a device node by handing Python the name of the fake device
    // its number names, staged as "/.nano-device" and that name.
    fn guest_device(&mut self,r:&Request,fs:Backend,ino:i64)->Result<Step,i64> {
        let length=self.call(fs,INFO,ino,0,0,0)?;
        let rdev=self.rdev(length);
        let (major,minor)=((rdev>>8)&0xfff,(rdev&0xff)|((rdev>>12)&0xfff00));
        let name=DEVICES.iter().find(|d|d.0==major && d.1==minor).ok_or(ENXIO)?.2;
        self.stage_name(r,b"/.nano-device",name,1)
    }

    // A forward that stages path argument `arg` as path `which`.
    fn forward_at(&mut self,r:&Request,res:&Resolved,out:&[u8],arg:usize,dirfd:Option<usize>,which:usize)->Result<Step,i64> {
        let s=self.stage(r)?;
        if !res.raw { self.stage_path(s,which,arg,dirfd,out,res); }
        Ok(Step::Proxy(res.fs,Some(s)))
    }

    // fstat, statx, fchownat and utimensat of a descriptor itself.
    fn fd_meta(&mut self,r:&Request,f:Description)->Reply {
        let [_,_,c,d,e,_]=r.args;
        if f.view.is_some_and(|v|v.lower()) && matches!(r.number,54|88|452) {return Err(EOPNOTSUPP)}
        if f.backend==Backend::Notify {
            return match r.number { 79=>self.anon_stat(f,r.token,c), 78=>Err(ENOENT), _=>Err(-22) }
        }
        match r.number {
            79=>self.stat(f.backend,f.ino,r.token,c),
            291=>self.statx(f.backend,f.ino,r.token,e),
            54=>self.call(f.backend,ATTR,f.ino,1,c as u32 as i64,d as u32 as i64),
            // fchmodat2 and faccessat2 of the descriptor, as runc uses.
            452=>self.call(f.backend,ATTR,f.ino,0,c as i64,0),
            439=>{
                let node=self.node(f.backend,f.ino)?;
                if c&2!=0 && !self.writable(f.backend) { Err(EROFS) }
                else if c&1!=0 && !node.dir() && node.mode&0o111==0 { Err(EACCES) }
                else { Ok(0) }
            }
            88=>self.utimes(f.backend,f.ino,r.token,c),
            78=>{
                if !self.node(f.backend,f.ino)?.link() { return Err(ENOENT) }
                let size=(self.call(f.backend,INFO,f.ino,0,0,0)? as usize).min(r.args[3]);
                copy(r.token,r.args[2],&mut self.buf.0[88..88+size],true)?;
                Ok(size as i64)
            }
            _=>Err(EBADF),
        }
    }

    fn at_path(&mut self,t:usize,r:&Request,mut res:Resolved,out:&[u8;PATH],arg:usize,dirfd:Option<usize>)->Result<Step,i64> {
        let n=r.number;
        let [a,b,c,d,e,_]=r.args;
        // Two-path calls resolve their destination too.
        if matches!(n,37|38|276) {
            let mut out2=[0u8;PATH];
            let mut dest=self.user_path(t,r,3,c,false,&mut out2)?;
            let guest=!res.fs.proxy() || !dest.fs.proxy();
            if guest && res.mount!=dest.mount || res.fs.proxy()!=dest.fs.proxy() { return Err(EXDEV) }
            if res.fs.proxy() {
                if let Some(step)=self.host_path(t,r,&res,out,arg,Some((&dest,&out2)))? {return Ok(step)}
                let s=self.stage(r)?;
                if !(res.raw && dest.raw) {
                    self.stage_path(s,0,1,Some(0),&out[..],&res);
                    self.stage_path(s,1,3,Some(2),&out2[..],&dest);
                }
                return Ok(Step::Proxy(res.fs,Some(s)))
            }
            if let Some(m)=res.mount.filter(|&m|self.view(m).is_some()) {
                let (from,to)=(&out[..res.len],&out2[..dest.len]);
                self.overlay_pair(m,r,&mut res,from,&mut dest,to)?;
                if matches!(res.fs,Backend::Remote(_)) {
                    return self.host_path(t,r,&res,out,arg,Some((&dest,&out2)))?.ok_or(EOPNOTSUPP)
                }
            }
            if res.ro || dest.ro { return Err(EROFS) }
            return Ok(Step::Reply(self.two_paths(r,res,&out[..res.len],dest,&out2[..dest.len])?))
        }
        if n==27 { return self.add_watch(t,r,&res,out,arg) }
        if res.fs.proxy() {
            if let Some(step)=self.host_path(t,r,&res,out,arg,None)? {return Ok(step)}
            return match n {
                // Python reports the canonical path of a new working
                // directory, root or directory description in the page.
                49|51=>{
                    let s=self.stage(r)?;
                    if !res.raw { self.stage_path(s,0,arg,dirfd,&out[..],&res); }
                    head(s)[0]|=if n==49 {STAGE_CHDIR} else {STAGE_CHROOT};
                    store(pending(s),b"");
                    Ok(Step::Proxy(res.fs,Some(s)))
                }
                56 => {
                    let s=self.stage(r)?;
                    if !res.raw { self.stage_path(s,0,arg,dirfd,&out[..],&res); }
                    store(pending(s),b"");
                    Ok(Step::Proxy(res.fs,Some(s)))
                }
                39 if res.trusted<res.len => self.canon(r,&[(0,None,b&8==0,&res,&out[..])]),
                39 => Ok(Step::Reply(self.umount(t,&out[..res.len],b,res.mode>=0)?)),
                _=>self.forward(r,&res,&out[..],arg,dirfd),
            }
        }
        // Device nodes open the service's fake devices; sockets don't open.
        if n==56 && c&O_PATH==0 {
            if let Some(node)=res.node {
                if node.mode&TYPE==SOCK { return Err(ENXIO) }
                if node.mode&TYPE==CHR { return self.guest_device(r,res.fs,node.ino) }
                // Python opens a host FIFO kept for this node.
                if node.mode&TYPE==FIFO && !matches!(res.fs,Backend::Remote(_)) {
                    let identity=self.identity(res.fs,node.ino);
                    return self.stage_name(r,b"/.nano-fifo",&identity,1)
                }
            }
        }
        let name=&out[..res.len];
        let writable=!res.ro;
        // A read-only mount refuses changes; a read-only volume refuses them too.
        let changes=match n {
            33|34|35|36|45|53|54|88|452 => true,
            56 => c&O_PATH==0 && (c&3!=0 || c&0o1000!=0 || c&0o100!=0 && res.node.is_none()),
            _ => false,
        };
        if changes && res.ro { return Err(EROFS) }
        let overlay=res.mount.filter(|&m|self.view(m).is_some());
        if changes {
            if let Some(m)=overlay {
                if let Some(result)=self.overlay_change(m,&mut res,name,r)? {return Ok(Step::Reply(result))}
            }
        }
        let fs=res.fs;
        if let Backend::Remote(id)=fs {
            if changes || matches!(n,56|79|291) && res.node.is_some_and(|node|!node.dir()) {
                if let Some(step)=self.host_path(t,r,&res,out,arg,None)? {return Ok(step)}
                return Err(EOPNOTSUPP)
            }
            // The loader runs on the host. Pass it the selected backend
            // object directly instead of copying the ELF through two caches.
            if n==221 || n==281 {
                let node=res.node.ok_or(ENOENT)?;
                let s=self.stage(r)?;
                self.stage_path(s,0,arg,dirfd,name,&res);
                head(s)[0]|=STAGE_REMOTE_EXEC;
                head(s)[6]=id as i64;
                head(s)[7]=node.ino;
                return Ok(Step::Proxy(Backend::Host,Some(s)))
            }
        }
        let exists=|res:&Resolved| res.node.ok_or(ENOENT);
        let perm=|mode:usize| (mode&0o7777&!self.tables[t].mask) as i64;
        let base=last_name(name);
        let result=match n {
            33=>{
                let kind=c as i64&TYPE;
                if kind!=0 && kind!=REG && kind!=CHR && kind!=FIFO { return Err(EPERM) }
                // A device node keeps its number as its target.
                let rdev=(d as u32 as u64).to_le_bytes();
                let ino=if kind==CHR { self.create(&res,name,CHR|perm(c),0,&rdev)? }
                    else if kind==FIFO { self.create(&res,name,FIFO|perm(c),0,&[])? }
                    else { self.create(&res,name,REG|perm(c),0,&[])? };
                self.notify(fs,ino,0,res.parent,base,IN_CREATE,0,false,false);
                Ok(0)
            }
            34=>{
                let ino=self.create(&res,name,DIR|perm(c),0,&[])?;
                self.notify(fs,ino,0,res.parent,base,IN_CREATE,0,true,false);
                Ok(0)
            }
            35=>{
                let old=exists(&res)?;
                if res.parent==0 { return Err(EBUSY) }
                if old.dir()!=(c&512!=0){return Err(if old.dir(){EISDIR}else{ENOTDIR})}
                self.buf.0[..base.len()].copy_from_slice(base);
                let done=self.call(fs,REMOVE,res.parent,base.len() as i64,old.dir() as i64,0)?;
                if self.nwatch>0 {
                    let gone=self.unlinked(fs,old.ino,old.dir());
                    self.notify(fs,old.ino,if gone {IN_DELETE_SELF} else {IN_ATTRIB},res.parent,base,IN_DELETE,0,old.dir(),gone);
                }
                Ok(done)
            }
            36=>{
                let mut target=[0u8;PATH];
                let len=path(r.token,a,&mut target)?;
                if len==0 { return Err(ENOENT) }
                let ino=self.create(&res,name,LINK|0o777,0,&target[..len])?;
                self.notify(fs,ino,0,res.parent,base,IN_CREATE,0,false,false);
                Ok(0)
            }
            43=>self.statfs(self.backend_of(res.mount),r.token,b,overlay.is_some(),res.ro),
            45=>{
                let node=exists(&res)?;
                if node.dir() { return Err(EISDIR) }
                let r=self.call(fs,RESIZE,node.ino,b as i64,0,0)?;
                self.truncated(fs,node.ino,b as u64);
                self.notify(fs,node.ino,IN_MODIFY,res.parent,base,IN_MODIFY,0,false,false);
                Ok(r)
            }
            48|439=>{
                let node=exists(&res)?;
                if c&2!=0 && !writable { Err(EROFS) }
                else if c&1!=0 && !node.dir() && self.node_mode(fs,node.ino)?&0o111==0 { Err(EACCES) }
                else { Ok(0) }
            }
            49|51=>{
                let node=exists(&res)?;
                if !node.dir() { return Err(ENOTDIR) }
                store(if n==49 {cwd(self.fx(t))} else {root_path(self.fx(t))},name);
                Ok(0)
            }
            39=>self.umount(t,name,b,res.node.is_some()),
            53|452|54|88=>{
                let node=exists(&res)?;
                let done=match n {
                    53|452=>self.call(fs,ATTR,node.ino,0,c as i64,0),
                    54=>self.call(fs,ATTR,node.ino,1,c as u32 as i64,d as u32 as i64),
                    _=>self.utimes(fs,node.ino,r.token,c),
                }?;
                self.notify(fs,node.ino,IN_ATTRIB,res.parent,base,IN_ATTRIB,0,node.dir(),false);
                Ok(done)
            }
            56=>self.open(t,&res,name,c,perm(d)),
            78=>{
                let node=exists(&res)?;
                if !node.link() { return Err(-22) }
                let size=(self.call(fs,INFO,node.ino,0,0,0)? as usize).min(d);
                copy(r.token,c,&mut self.buf.0[88..88+size],true)?;
                Ok(size as i64)
            }
            79=>self.stat(fs,exists(&res)?.ino,r.token,c),
            291=>self.statx(fs,exists(&res)?.ino,r.token,e),
            221|281=>return self.exec(t,r,&res,name,arg,dirfd),
            // Extended attributes are not supported on guest mounts.
            5|6|8|9|11|12|14|15=>{ exists(&res)?; Err(EOPNOTSUPP) }
            _=>Err(EOPNOTSUPP),
        };
        Ok(Step::Reply(result?))
    }

    fn node_mode(&mut self,fs:Backend,ino:i64)->Reply {
        self.call(fs,INFO,ino,0,0,0)?;
        Ok(word(&self.buf.0,1))
    }

    fn create(&mut self,res:&Resolved,name:&[u8],mode:i64,source:i64,target:&[u8])->Reply {
        if res.node.is_some() { return Err(EEXIST) }
        if res.parent==0 { return Err(EEXIST) }
        let base=last_name(name);
        if base.len()>255 { return Err(ENAMETOOLONG) }
        self.buf.0[..base.len()].copy_from_slice(base);
        self.buf.0[base.len()..base.len()+target.len()].copy_from_slice(target);
        self.call(res.fs,ADD,res.parent,base.len() as i64,mode,if source!=0 {source} else {target.len() as i64})
    }

    fn two_paths(&mut self,r:&Request,old:Resolved,from:&[u8],dest:Resolved,to:&[u8])->Reply {
        let fs=old.fs;
        let node=old.node.ok_or(ENOENT)?;
        if r.number==37 {
            if node.dir(){return Err(EPERM)}
            self.create(&dest,to,0,node.ino,&[])?;
            self.notify(fs,node.ino,IN_ATTRIB,dest.parent,last_name(to),IN_CREATE,0,false,false);
            return Ok(0)
        }
        let flags=if r.number==276 {r.args[4]} else {0};
        if flags & !1 !=0 { return Err(-22) }
        if old.parent==0 || dest.parent==0 && dest.node.is_some() { return Err(EBUSY) }
        if node.dir() && to!=from && matches_path(to,from) {return Err(-22)}
        if let Some(dst)=dest.node {
            if flags&1!=0 { return Err(EEXIST) }
            if dst.dir()!=node.dir() {return Err(if dst.dir(){EISDIR}else{ENOTDIR})}
        }
        let (x,y)=(last_name(from),last_name(to));
        if y.len()>255 { return Err(ENAMETOOLONG) }
        self.buf.0[..x.len()].copy_from_slice(x);
        self.buf.0[x.len()..x.len()+y.len()].copy_from_slice(y);
        let done=self.call(fs,RENAME,old.parent,dest.parent,x.len() as i64,if node.dir(){-(y.len() as i64)}else{y.len() as i64})?;
        // Open descriptions follow the file to its new name.
        for i in 3..self.files.len() {
            let f=self.files[i];
            if f.refs>0 && f.backend==fs && f.ino==node.ino { self.named(i,dest.parent,y); }
        }
        if self.nwatch>0 {
            self.cookie=self.cookie.wrapping_add(1).max(1);
            let cookie=self.cookie;
            if let Some(dst)=dest.node.filter(|d| d.ino!=node.ino) {
                let gone=self.unlinked(fs,dst.ino,dst.dir());
                self.notify(fs,dst.ino,if gone {IN_DELETE_SELF} else {IN_ATTRIB},0,&[],0,0,dst.dir(),gone);
            }
            self.notify(fs,node.ino,IN_MOVE_SELF,old.parent,x,IN_MOVED_FROM,cookie,node.dir(),false);
            self.notify(fs,node.ino,0,dest.parent,y,IN_MOVED_TO,cookie,node.dir(),false);
        }
        Ok(done)
    }

    fn open(&mut self,t:usize,res:&Resolved,name:&[u8],flags:usize,mode:i64)->Reply {
        let fs=res.fs;
        if flags&O_TMPFILE==O_TMPFILE { return Err(EOPNOTSUPP) }
        let fd=self.tables[t].free(0)?;
        let path=flags&O_PATH!=0;
        let create=flags&0o100!=0 && !path;
        let writing=flags&(3|0o1000)!=0 && !path;
        let node=match res.node {
            Some(_) if create && flags&0o200!=0=>return Err(EEXIST),
            Some(n)=>n,
            None if create && flags&0o40000==0 && !res.slash=>{
                let ino=self.create(res,name,REG|mode,0,&[])?;
                self.notify(fs,ino,0,res.parent,last_name(name),IN_CREATE,0,false,false);
                Node {ino,mode:REG}
            }
            None=>return Err(ENOENT),
        };
        if node.dir() && (writing||create) {return Err(EISDIR)}
        if !node.dir() && flags&0o40000!=0 {return Err(ENOTDIR)}
        if writing && !self.writable(fs) {return Err(EROFS)}
        if node.link() && !path {return Err(ELOOP)}
        let view=match res.view {
            Some(v)=>Some(v),
            None=>res.mount.and_then(|m|self.view(m)).map(|v|v.upper_file(node.ino)),
        };
        // An O_PATH descriptor of a file keeps it alive too, as on Linux:
        // runc execs one after unlinking its name.
        let handle=if node.dir() || path && node.mode&TYPE!=REG {-1} else {
            if flags&0o1000!=0 && !path {
                self.call(fs,RESIZE,node.ino,0,0,0)?;
                self.truncated(fs,node.ino,0);
                self.notify(fs,node.ino,IN_MODIFY,res.parent,last_name(name),IN_MODIFY,0,false,false);
            }
            self.call(fs,OPEN,node.ino,0,0,0)?
        };
        let dir=if node.dir() { self.keep_dir(name) } else { 0 };
        let idx=match self.describe(Description{view,backend:fs,ino:node.ino,handle,flags:flags|if res.ro {VIA_RO} else {0},refs:1,cursor:0,dir,serial:0,parent:res.parent}) {
            Ok(i)=>i,
            Err(e)=>{
                if handle>=0 { let _=self.call(fs,CLOSE,handle,0,0,0); }
                if dir!=0 { self.dirs[dir as usize-1]=false; }
                return Err(e)
            }
        };
        self.tables[t].slots[fd]=idx as u16 | if flags&0o2000000!=0 {CLOEXEC}else{0};
        store(fd_path(idx),name);
        self.named(idx,res.parent,last_name(name));
        if !path { self.fd_event(idx,IN_OPEN); }
        Ok(fd as i64)
    }

    fn stat(&mut self,fs:Backend,ino:i64,token:Token,addr:usize)->Reply{
        let length=self.call(fs,INFO,ino,0,0,0)?;
        let rdev=self.rdev(length);
        let get=|i|word(&self.buf.0,i) as u64;
        let mut out=[0u8;128];
        let mut store=|i:usize,n:u64|out[i*8..i*8+8].copy_from_slice(&n.to_le_bytes());
        store(0,self.dev(fs)); store(1,get(0));
        store(2,get(1)|(get(4)<<32)); store(3,get(2)|(get(3)<<32));
        store(4,rdev);
        // A device node's target is its number, not its size.
        store(6,if get(1) as i64&TYPE==CHR {0} else {get(5)});store(7,PAGE);store(8,get(10)*32);
        for i in 0..3 {
            store(9+i*2,get(6+i)/1_000_000_000);
            store(10+i*2,get(6+i)%1_000_000_000);
        }
        put(token,addr,&out)
    }

    fn statx(&mut self,fs:Backend,ino:i64,token:Token,addr:usize)->Reply{
        let length=self.call(fs,INFO,ino,0,0,0)?;
        let rdev=self.rdev(length);
        let get=|i|word(&self.buf.0,i) as u64;
        let mut out=[0u8;256];
        let mut put32=|at:usize,n:u32|out[at..at+4].copy_from_slice(&n.to_le_bytes());
        put32(0,0x7ff);
        put32(4,PAGE as u32);
        put32(16,get(4) as u32);
        put32(20,get(2) as u32);
        put32(24,get(3) as u32);
        let dev=self.dev(fs);
        put32(128,((rdev>>8)&0xfff) as u32);
        put32(132,((rdev&0xff)|((rdev>>12)&!0xff)) as u32);
        put32(136,((dev>>8)&0xfff) as u32);
        put32(140,((dev&0xff)|((dev>>12)&!0xff)) as u32);
        out[28..30].copy_from_slice(&(get(1) as u16).to_le_bytes());
        out[32..40].copy_from_slice(&get(0).to_le_bytes());
        out[40..48].copy_from_slice(&(if get(1) as i64&TYPE==CHR {0} else {get(5)}).to_le_bytes());
        out[48..56].copy_from_slice(&(get(10)*32).to_le_bytes());
        // atime, btime (ctime stands in), ctime, mtime
        for (at,i) in [(64,6),(80,8),(96,8),(112,7)] {
            out[at..at+8].copy_from_slice(&(get(i)/1_000_000_000).to_le_bytes());
            out[at+8..at+12].copy_from_slice(&((get(i)%1_000_000_000) as u32).to_le_bytes());
        }
        copy_out(token,addr,&out)?;
        Ok(0)
    }

    fn utimes(&mut self,fs:Backend,ino:i64,token:Token,addr:usize)->Reply {
        if !self.writable(fs) { return Err(EROFS) }
        let now=self.now();
        self.call(fs,INFO,ino,0,0,0)?;
        let mut times=[word(&self.buf.0,6),word(&self.buf.0,7)];
        if addr==0 { times=[now,now]; } else {
            let mut raw=[0u8;32];
            if !token.read(addr,&mut raw) { return Err(EFAULT) }
            for (i,time) in times.iter_mut().enumerate() {
                let (sec,nsec)=(word(&raw,2*i),word(&raw,2*i+1));
                match nsec {
                    0x3fff_ffff=>*time=now,
                    0x3fff_fffe=>(),
                    0..=999_999_999=>*time=sec.saturating_mul(1_000_000_000).saturating_add(nsec),
                    _=>return Err(-22),
                }
            }
        }
        self.call(fs,ATTR,ino,2,times[0],times[1])
    }

    fn statfs(&mut self,fs:Backend,token:Token,addr:usize,overlay:bool,ro:bool)->Reply{
        let size=match fs {
            Backend::Tmp(id)=>self.tmp[id as usize].pages as u64*PAGE,
            Backend::Disk=>self.disk_size,
            Backend::Remote(_)=>0,
            _=>return Err(EOPNOTSUPP),
        };
        let (magic,total)=if fs==Backend::Disk {
            let n=size.saturating_sub(PAGE);
            (0xef53,n/4194304*208+(n%4194304).saturating_sub(786432)/PAGE)
        } else {(0x01021994,size/PAGE)};
        let magic=if overlay {0x794c7630} else {magic};
        let free=total.saturating_sub(self.call(fs,USED,0,0,0,0)? as u64);
        let mut out=[0;120];
        for (i,n) in [magic,PAGE,total,free,free,0,0,0,255,PAGE,32+(ro || !self.writable(fs)) as u64].iter().enumerate(){
            out[8*i..8*i+8].copy_from_slice(&n.to_le_bytes());
        }
        put(token,addr,&out)
    }

    fn by_fd(&mut self,t:usize,r:&Request,i:usize)->Result<Step,i64> {
        let [a,b,c,d,_,_]=r.args;
        let fd=a as u32 as usize;
        let f=self.files[i];
        let fs=f.backend;
        let result=match r.number {
            23|24|25 if r.number!=25 || b==0 || b==1030=>{
                let new=if r.number==24 {
                    if b>=FDS || b==fd || c & !0o2000000!=0 {return Err(-22)}
                    if matches!(self.tables[t].slots[b]&!CLOEXEC,1|2) {
                        // Python's descriptor at the target closes there.
                        self.files[i].refs+=1;
                        self.tables[t].slots[b]=i as u16|if c!=0{CLOEXEC}else{0};
                        let s=self.stage(r)?;
                        head(s)[0]|=STAGE_DUP;
                        return Ok(Step::Proxy(Backend::Host,Some(s)))
                    }
                    let _=self.close(t,b);
                    b
                }else{self.tables[t].free(if r.number==25{c}else{0})?};
                self.files[i].refs+=1;
                self.tables[t].slots[new]=i as u16|if (r.number==24&&c!=0)||(r.number==25&&b==1030){CLOEXEC}else{0};
                Ok(new as i64)
            }
            25=>match b {
                1=>Ok((self.tables[t].slots[fd]&CLOEXEC!=0) as i64),
                2=>{self.tables[t].slots[fd]=i as u16 | ((c&1) as u16)*CLOEXEC;Ok(0)}
                3=>Ok((f.flags&!0o2001700&!VIA_RO) as i64),
                4=>{self.files[i].flags=(f.flags&!0o6000)|(c&0o6000);Ok(0)}
                5|6|7|36|37|38=>return self.fcntl_lock(t,r,i),
                _=>Err(-22)
            },
            57=>self.close(t,fd),
            44=>self.statfs(fs,r.token,b,f.view.is_some(),f.flags&VIA_RO!=0),
            50=>{
                if !self.node(fs,f.ino)?.dir() || f.dir==0 { return Err(ENOTDIR) }
                store(cwd(self.fx(t)),stored(dir_path(f.dir)));
                Ok(0)
            }
            7|10|13|16=>Err(EOPNOTSUPP),
            32=>return self.flock(t,r,i),
            // An O_PATH descriptor still answers fstat, as on Linux.
            80=>self.stat(fs,f.ino,r.token,b),
            _ if f.flags&O_PATH!=0=>Err(EBADF),
            46 if f.flags&3==0=>Err(-22),
            46=>{
                let n=self.call(fs,RESIZE,f.ino,b as i64,0,0)?;
                self.truncated(fs,f.ino,b as u64);
                self.fd_event(i,IN_MODIFY);
                Ok(n)
            }
            52|55 if f.view.is_some_and(|v|v.lower())=>Err(EOPNOTSUPP),
            52|55=>{
                let n=if r.number==52 {self.call(fs,ATTR,f.ino,0,b as i64,0)} else {self.call(fs,ATTR,f.ino,1,b as u32 as i64,c as u32 as i64)}?;
                self.fd_event(i,IN_ATTRIB);
                Ok(n)
            }
            61 if f.handle<0=>self.list(r,i),
            62 if f.handle<0 && b==0 && c==0=>{self.files[i].cursor=0;Ok(0)}
            62=>self.call(fs,SEEK,f.handle,b as i64,c as i64,0),
            63..=70=>{
                let write=r.number%2==0;
                if f.handle<0{return Err(EISDIR)}
                if f.flags&3==if write{0}else{1} {return Err(EBADF)}
                let pos=if r.number>=67 {
                    if (d as i64) < 0 {return Err(-22)}
                    d as i64
                }else if write && f.flags&0o2000!=0 {-2} else {-1};
                if matches!(r.number,63|64|67|68){
                    let n=self.io(f,r.token,b,c,pos,write)?;
                    if n>0 { self.fd_event(i,if write {IN_MODIFY} else {IN_ACCESS}); }
                    if n>0 && write { self.write_through(f)?; }
                    return Ok(Step::Reply(n))
                }
                if c>1024{return Err(-22)}
                let mut done=0;
                for j in 0..c {
                    let mut v=[0;16];
                    if !r.token.read(b.wrapping_add(j*16),&mut v){return if done>0 {Ok(Step::Reply(done))}else{Err(EFAULT)}}
                    let len=word(&v,1) as usize;
                    let off=if pos<0 {pos}else{pos.checked_add(done).ok_or(-22)?};
                    match self.io(f,r.token,word(&v,0) as usize,len,off,write) {
                        Ok(n)=>{done+=n;if n as usize!=len {break}}
                        Err(_) if done>0=>break,
                        Err(e)=>return Err(e),
                    }
                }
                if done>0 { self.fd_event(i,if write {IN_MODIFY} else {IN_ACCESS}); }
                if done>0 && write { self.write_through(f)?; }
                Ok(done)
            }
            82|83=>{
                if let Some(e)=self.entry_for(fs,f.ino) { self.write_back(e); }
                if r.number==82 { self.sync(fs,SYNC_COMMIT,0) } else { self.sync(fs,SYNC_DATA,f.ino) }
            }
            223=>Ok(0),
            29=>Err(ENOTTY),
            _=>Err(EOPNOTSUPP)
        };
        Ok(Step::Reply(result?))
    }

    fn io(&mut self,f:Description,token:Token,addr:usize,len:usize,pos:i64,write:bool)->Reply{
        if let Some(e)=self.entry_for(f.backend,f.ino) { return self.cached_io(e,f,token,addr,len,pos,write) }
        let mut done=0;
        let len=len.min(0x7ffff000);
        while done<len {
            let size=(len-done).min(block::MAX);
            let off=if pos<0 {pos}else{pos.checked_add(done as i64).ok_or(-22)?};
            let part=(||{
                let p=addr.checked_add(done).ok_or(EFAULT)?;
                if write {copy(token,p,&mut self.buf.0[..size],false)?;}
                let n=self.call(f.backend,if write{WRITE}else{READ},f.handle,off,size as i64,0)?;
                if !write && copy(token,p,&mut self.buf.0[..n as usize],true).is_err(){
                    if off<0 {self.call(f.backend,SEEK,f.handle,-n,1,0)?;}
                    return Err(EFAULT)
                }
                Ok(n)
            })();
            match part {
                Ok(n)=>{done+=n as usize;if n as usize!=size{break}}
                Err(_) if done>0=>break,
                Err(e)=>return Err(e),
            }
        }
        Ok(done as i64)
    }

    // Reads and writes of a file with cached pages. The cache holds what
    // mappings see, so reads come from it and writes go through to both.
    fn cached_io(&mut self,e:usize,f:Description,token:Token,addr:usize,len:usize,pos:i64,write:bool)->Reply {
        let fs=f.backend;
        let start=match pos { -1=>self.call(fs,SEEK,f.handle,0,1,0)?, -2=>self.size(fs,f.ino)?, n=>n } as u64;
        let size=if write {0} else {self.size(fs,f.ino)? as u64};
        let len=len.min(0x7ffff000);
        let (mut off,mut done)=(start,0usize);
        let result=loop {
            if done==len { break Ok(()) }
            let within=(off%PAGE) as usize;
            let piece=(len-done).min(PAGE_SIZE-within);
            let Some(p)=addr.checked_add(done) else { break Err(EFAULT) };
            let cached=self.page_of(e,(off/PAGE) as u32);
            if write {
                if let Err(x)=copy(token,p,&mut self.buf.0[..piece],false) { break Err(x) }
                let n=match self.call(fs,WRITE,f.handle,off as i64,piece as i64,0) { Ok(n)=>n as usize, Err(x)=>break Err(x) };
                if let Some(page)=cached { page_bytes(page)[within..within+n].copy_from_slice(&self.buf.0[..n]); }
                done+=n; off+=n as u64;
                if n<piece { break Ok(()) }
            } else {
                if off>=size { break Ok(()) }
                let piece=piece.min((size-off) as usize);
                match cached {
                    Some(page)=>if let Err(x)=copy_out(token,p,&page_bytes(page)[within..within+piece]) { break Err(x) },
                    None=>{
                        let n=match self.call(fs,READ,f.handle,off as i64,piece as i64,0) { Ok(n)=>n as usize, Err(x)=>break Err(x) };
                        if let Err(x)=copy(token,p,&mut self.buf.0[..n],true) { break Err(x) }
                        if n<piece { done+=n; break Ok(()) }
                    }
                }
                done+=piece; off+=piece as u64;
            }
        };
        if write && done>0 { self.extend_cache(e,start,start+done as u64); }
        if pos<0 && done>0 { self.call(fs,SEEK,f.handle,(start+done as u64) as i64,0,0)?; }
        match result { Err(x) if done==0=>Err(x), _=>Ok(done as i64) }
    }

    fn list(&mut self,r:&Request,i:usize)->Reply {
        let f=self.files[i];
        let limit=r.args[2];
        let mut used=0;
        let mut index=0;
        let mut key=0;
        loop {
            let size=match f.view {
                Some(view)=>self.merged_list(view,key)?,
                None=>self.call(f.backend,LIST,f.ino,key,0,0)?,
            } as usize;
            if size==0 {break}
            let mut p=0;
            while p<size {
                let n=self.buf.0[p+9] as usize;
                if index>=f.cursor {
                    let len=(20+n).next_multiple_of(8);
                    if used+len>limit {
                        if used==0 {return Err(EINVAL)}
                        self.files[i].cursor=index;
                        return Ok(used as i64)
                    }
                    let mut entry=[0u8;280];
                    entry[..8].copy_from_slice(&self.buf.0[p..p+8]);
                    entry[8..16].copy_from_slice(&(index+1).to_le_bytes());
                    entry[16..18].copy_from_slice(&(len as u16).to_le_bytes());
                    entry[18]=self.buf.0[p+8];
                    entry[19..19+n].copy_from_slice(&self.buf.0[p+10..p+10+n]);
                    put(r.token,r.args[1].wrapping_add(used),&entry[..len])?;
                    used+=len;

                }
                p+=10+n;
                index+=1;
                key=n as i64;
            }
            self.buf.0.copy_within(size-key as usize..size,0);
        }
        self.files[i].cursor=index;
        Ok(used as i64)
    }
}

// Poll and select. Regular files and directories are always ready. A set
// with only guest descriptors is answered here, one with Python's too
// names the guest ones for Python, which treats them as ready.
impl Vfs {
    fn ready_set(&mut self,r:&Request,bits:&[u8;128],notifiers:&[(usize,usize)])->Result<Step,i64> {
        let s=self.stage(r)?;
        head(s)[0]|=STAGE_READY;
        area(slot_base(s)+HEAD,128).copy_from_slice(bits);
        if !notifiers.is_empty() { self.list_notifiers(s,notifiers); }
        Ok(Step::Proxy(Backend::Host,Some(s)))
    }

    fn poll(&mut self,t:usize,r:&Request)->Result<Step,i64> {
        let [a,b,..]=r.args;
        if b>FDS { return Err(-22) }
        let (mut guest,mut host,mut ready)=(false,false,0);
        let mut bits=[0u8;128];
        let mut entries=[[0u8;8];FDS];
        let (mut notifiers,mut nn)=([(0usize,0usize);64],0);
        for (i,entry) in entries.iter_mut().take(b).enumerate() {
            if !r.token.read(a.wrapping_add(i*8),entry) { return Err(EFAULT) }
            let fd=i32::from_le_bytes(entry[..4].try_into().unwrap());
            if fd<0 { continue }
            if let Some(k)=self.notifier_of(t,fd as usize) {
                // Python waits on inotify instances with its own descriptors.
                if nn<64 { notifiers[nn]=(fd as usize,k); nn+=1; }
                host=true;
                continue
            }
            if self.guest_fd(t,fd as usize).is_some() {
                guest=true;
                bits[fd as usize/8]|=1<<(fd%8);
                let events=u16::from_le_bytes([entry[4],entry[5]]);
                let revents=events&(0x1|0x4|0x40|0x100);
                entry[6..8].copy_from_slice(&revents.to_le_bytes());
                if revents!=0 { ready+=1; }
            } else { host=true; }
        }
        if !guest && nn==0 { return Ok(Step::Proxy(Backend::Host,None)) }
        if host || ready==0 { return self.ready_set(r,&bits,&notifiers[..nn]) }
        for (i,entry) in entries.iter().take(b).enumerate() { put(r.token,a+i*8,entry)?; }
        Ok(Step::Reply(ready))
    }

    fn select(&mut self,t:usize,r:&Request)->Result<Step,i64> {
        let [n,reads,writes,excepts,..]=r.args;
        let n=(n as u32 as i32).clamp(0,FDS as i32) as usize;
        let size=n.div_ceil(64)*8;
        let mut sets=[[0u8;128];3];
        for (set,&addr) in sets.iter_mut().zip(&[reads,writes,excepts]) {
            if addr!=0 && size>0 { copy(r.token,addr,&mut set[..size],false)?; }
        }
        let (mut guest,mut host,mut ready)=(false,false,0);
        let mut bits=[0u8;128];
        let (mut notifiers,mut nn)=([(0usize,0usize);64],0);
        for fd in 0..n {
            let wanted=sets.iter().any(|s| s[fd/8]&1<<(fd%8)!=0);
            if !wanted { continue }
            if let Some(k)=self.notifier_of(t,fd) {
                if nn<64 { notifiers[nn]=(fd,k); nn+=1; }
                host=true;
                continue
            }
            if self.guest_fd(t,fd).is_some() {
                guest=true;
                bits[fd/8]|=1<<(fd%8);
                sets[2][fd/8]&=!(1<<(fd%8));
                ready+=sets[..2].iter().filter(|s| s[fd/8]&1<<(fd%8)!=0).count();
            } else { host=true; }
        }
        if !guest && nn==0 { return Ok(Step::Proxy(Backend::Host,None)) }
        if host || ready==0 { return self.ready_set(r,&bits,&notifiers[..nn]) }
        for (set,&addr) in sets.iter_mut().zip(&[reads,writes,excepts]) {
            if addr!=0 && size>0 { copy(r.token,addr,&mut set[..size],true)?; }
        }
        Ok(Step::Reply(ready as i64))
    }
}

// The page cache of mapped and executed guest files. Python maps these
// pages for MAP_SHARED and copies them for private mappings and exec.
// Each forwarded mapping or exec holds the entry until Python releases it.
impl Vfs {
    fn entry_for(&self,fs:Backend,ino:i64)->Option<usize> {
        self.entries.iter().position(|e| e.used && e.fs==fs && e.ino==ino)
    }

    fn page_of(&self,e:usize,index:u32)->Option<u32> {
        let en=&self.entries[e];
        en.ext[..en.n].iter().find(|x| (x.index..x.index+x.count).contains(&index)).map(|x| x.page+index-x.index)
    }

    fn taken(&self,p:usize)->bool { self.pages[p/64]>>(p%64)&1!=0 }
    fn mark(&mut self,p:usize,on:bool) { if on {self.pages[p/64]|=1<<(p%64)} else {self.pages[p/64]&=!(1<<(p%64))} }

    // The longest free run up to want pages, preferring one that fits.
    fn take(&mut self,want:u32)->Option<(u32,u32)> {
        let mut best=(0,0);
        let mut p=0;
        while p<CACHE_PAGES {
            if self.taken(p) { p+=1; continue }
            let start=p;
            while p<CACHE_PAGES && !self.taken(p) && p-start<want as usize { p+=1 }
            if p-start>best.1 { best=(start,p-start); }
            if best.1==want as usize { break }
            while p<CACHE_PAGES && !self.taken(p) { p+=1 }
        }
        if best.1==0 { return None }
        for q in best.0..best.0+best.1 { self.mark(q,true); }
        Some((best.0 as u32,best.1 as u32))
    }

    fn cache(&mut self,fs:Backend,ino:i64,first:u32,count:u32)->Result<usize,i64> {
        let result=self.cache_pages(fs,ino,first,count);
        if let Some(e)=self.entry_for(fs,ino) { self.publish(e); }
        result
    }

    fn publish(&self,e:usize) {
        let en=&self.entries[e];
        let rec=area(MAP_TABLE+e*MAP_RECORD,MAP_RECORD);
        let n=en.n.min((MAP_RECORD-16)/16);
        for (k,x) in en.ext[..n].iter().enumerate() {
            let at=16+k*16;
            rec[at..at+4].copy_from_slice(&x.index.to_le_bytes());
            rec[at+4..at+8].copy_from_slice(&x.page.to_le_bytes());
            rec[at+8..at+12].copy_from_slice(&x.count.to_le_bytes());
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
        rec[8..16].copy_from_slice(&(n as u64).to_le_bytes());
        rec[..8].copy_from_slice(&(en.generation as u64|(en.used as u64)<<32).to_le_bytes());
    }

    // A write within a lazy shared mapping's reach caches the pages up to
    // the one written, so the mapping sees what the file gained.
    fn extend_cache(&mut self,e:usize,from:u64,to:u64) {
        let en=self.entries[e];
        if en.reach==0 || to<=from { return }
        let last=((to-1)/PAGE).min(en.reach as u64-1) as u32;
        let end=en.ext[..en.n].iter().map(|x| x.index+x.count).max().unwrap_or(0);
        let start=((from/PAGE) as u32).min(end);
        if start>last { return }
        let _=self.cache(en.fs,en.ino,start,last+1-start);
    }

    fn cache_pages(&mut self,fs:Backend,ino:i64,first:u32,count:u32)->Result<usize,i64> {
        if count as usize>CACHE_PAGES { return Err(ENOMEM) }
        let e=match self.entry_for(fs,ino) {
            Some(e)=>e,
            None=>{
                let e=self.entries.iter().position(|e| !e.used).ok_or(ENOMEM)?;
                let handle=self.call(fs,OPEN,ino,0,0,0)?;
                self.generation=self.generation.wrapping_add(1);
                self.entries[e]=Entry{used:true,fs,ino,handle,generation:self.generation,..NO_ENTRY};
                e
            }
        };
        let mut i=first;
        while i<first+count {
            if self.page_of(e,i).is_some() { i+=1; continue }
            let mut run=1;
            while i+run<first+count && self.page_of(e,i+run).is_none() { run+=1 }
            let Some((page,k))=self.take(run) else { self.settle(e); return Err(ENOMEM) };
            let en=&mut self.entries[e];
            if en.n>0 && { let x=en.ext[en.n-1]; x.index+x.count==i && x.page+x.count==page } {
                en.ext[en.n-1].count+=k;
            } else if en.n<EXTENTS {
                en.ext[en.n]=Extent{index:i,page,count:k};
                en.n+=1;
            } else {
                for q in page..page+k { self.mark(q as usize,false); }
                self.settle(e);
                return Err(ENOMEM)
            }
            if let Err(x)=self.fill(e,i,page,k) { self.settle(e); return Err(x) }
            i+=k;
        }
        Ok(e)
    }

    fn fill(&mut self,e:usize,index:u32,page:u32,count:u32)->Result<(),i64> {
        let (fs,handle)=(self.entries[e].fs,self.entries[e].handle);
        let step=(block::MAX/PAGE_SIZE) as u32;
        let mut j=0;
        while j<count {
            let k=step.min(count-j);
            let len=k as usize*PAGE_SIZE;
            let n=self.call(fs,READ,handle,(index+j) as i64*PAGE as i64,len as i64,0)? as usize;
            for q in 0..k as usize {
                let dst=page_bytes(page+j+q as u32);
                let from=(q*PAGE_SIZE).min(n);
                let to=((q+1)*PAGE_SIZE).min(n);
                dst[..to-from].copy_from_slice(&self.buf.0[from..to]);
                dst[to-from..].fill(0);
            }
            j+=k;
        }
        Ok(())
    }

    // Pages past the end of the file read as zero after truncation.
    fn truncated(&mut self,fs:Backend,ino:i64,size:u64) {
        let Some(e)=self.entry_for(fs,ino) else { return };
        let en=self.entries[e];
        for x in &en.ext[..en.n] {
            for q in 0..x.count {
                let off=(x.index+q) as u64*PAGE;
                if off+PAGE<=size { continue }
                page_bytes(x.page+q)[size.saturating_sub(off) as usize..].fill(0);
            }
        }
    }

    fn write_back(&mut self,e:usize) {
        let en=self.entries[e];
        if !en.writable { return }
        let Ok(size)=self.size(en.fs,en.ino) else { return };
        for x in &en.ext[..en.n] {
            for q in 0..x.count {
                let off=(x.index+q) as i64*PAGE as i64;
                if off>=size { continue }
                let n=((size-off) as usize).min(PAGE_SIZE);
                let page=&page_bytes(x.page+q)[..n];
                if self.call(en.fs,READ,en.handle,off,n as i64,0).is_ok_and(|got| got as usize==n && &self.buf.0[..n]==page) { continue }
                self.buf.0[..n].copy_from_slice(page);
                let _=self.call(en.fs,WRITE,en.handle,off,n as i64,0);
            }
        }
    }

    fn flush_maps(&mut self) {
        for e in 0..ENTRIES { if self.entries[e].used { self.write_back(e); } }
    }

    // An entry nothing holds goes away, its pages written back first.
    fn settle(&mut self,e:usize) {
        let en=self.entries[e];
        if !en.used || en.maps>0 { return }
        self.write_back(e);
        for x in &en.ext[..en.n] { for q in x.page..x.page+x.count { self.mark(q as usize,false); } }
        let _=self.call(en.fs,CLOSE,en.handle,0,0,0);
        self.entries[e]=NO_ENTRY;
        self.publish(e);
        self.check_detached(en.fs);
    }

    fn release_entry(&mut self,key:usize,count:u32) {
        let (e,generation)=(key&0xffff_ffff,(key>>32) as u32);
        if e>=ENTRIES || !self.entries[e].used || self.entries[e].generation!=generation { return }
        self.entries[e].maps=self.entries[e].maps.saturating_sub(count);
        self.settle(e);
    }

    // Stage pages [first, first + count) of an entry for Python.
    fn stage_pages(&mut self,s:usize,e:usize,first:u32,count:u32,size:u64)->Result<(),i64> {
        let en=&mut self.entries[e];
        en.maps+=1;
        let h=head(s);
        h[6]=e as i64|(en.generation as i64)<<32;
        h[7]=size as i64;
        let runs=area(slot_base(s)+HEAD,RUNS*16);
        let mut n=0;
        let mut i=first;
        while i<first+count {
            let x=en.ext[..en.n].iter().find(|x| (x.index..x.index+x.count).contains(&i)).unwrap();
            let k=(x.index+x.count-i).min(first+count-i);
            if n==RUNS { return Err(ENOMEM) }
            let offset=(CACHE_OFFSET+(x.page+i-x.index) as usize*PAGE_SIZE) as u64;
            runs[n*16..n*16+8].copy_from_slice(&offset.to_le_bytes());
            runs[n*16+8..n*16+16].copy_from_slice(&(k as u64).to_le_bytes());
            n+=1;
            i+=k;
        }
        h[8]=n as i64;
        Ok(())
    }

    fn mmap(&mut self,t:usize,r:&Request)->Result<Step,i64> {
        let [_,len,prot,flags,fd,offset]=r.args;
        if flags&0x20!=0 { return Ok(Step::Proxy(Backend::Host,None)) }
        let Ok(i)=self.tables[t].index(fd) else { return Ok(Step::Proxy(Backend::Host,None)) };
        let f=self.files[i];
        if f.backend.proxy() { return Ok(Step::Proxy(f.backend,None)) }
        if f.flags&O_PATH!=0 { return Err(EBADF) }
        if f.handle<0 { return Err(-19) }
        let shared=matches!(flags&3,1|3);
        let access=f.flags&3;
        if access==1 || shared && prot&2!=0 && access!=2 { return Err(EACCES) }
        if len==0 || offset%PAGE_SIZE!=0 { return Err(-22) }
        let size=self.size(f.backend,f.ino)? as u64;
        let first=(offset/PAGE_SIZE) as u32;
        let pages=len.div_ceil(PAGE_SIZE) as u64;
        let data=if shared && pages<=EAGER { pages*PAGE }
            else if shared { (pages*PAGE).min(size.div_ceil(PAGE)*PAGE).saturating_sub(offset as u64) }
            else { (len as u64).min(size.saturating_sub(offset as u64)) };
        let count=data.div_ceil(PAGE) as u32;
        if count as usize>CACHE_PAGES || first as u64+pages>u32::MAX as u64 { return Err(ENOMEM) }
        let s=self.stage(r)?;
        let e=self.cache(f.backend,f.ino,first,count)?;
        if shared && access==2 { self.entries[e].writable=true; }
        if shared { let en=&mut self.entries[e]; en.reach=en.reach.max(first+pages as u32); }
        head(s)[0]|=STAGE_MAP;
        head(s)[14]=(shared && access==2) as i64;
        if let Err(x)=self.stage_pages(s,e,first,count,data) {
            self.entries[e].maps-=1;
            self.settle(e);
            return Err(x)
        }
        Ok(Step::Proxy(Backend::Host,Some(s)))
    }

    // execveat(fd, "", AT_EMPTY_PATH), as fexecve and runc's self-clone use:
    // the descriptor's file, named by the path it was opened at.
    fn exec_fd(&mut self,t:usize,r:&Request,i:usize,f:Description)->Result<Step,i64> {
        let node=self.node(f.backend,f.ino)?;
        let mut out=[0u8;PATH];
        let name=stored(fd_path(i));
        let name:&[u8]=if name.first()==Some(&b'/') {name} else {b"/"};
        out[..name.len()].copy_from_slice(name);
        if matches!(f.backend,Backend::Remote(_)) { self.prepare_source(f.backend,f.ino)?; }
        let res=Resolved{fs:f.backend,view:f.view,node:Some(node),ro:f.flags&VIA_RO!=0,len:name.len(),trusted:name.len(),raw:false,..NOWHERE};
        let len=name.len();
        self.exec(t,r,&res,&out[..len],1,Some(0))
    }

    fn exec(&mut self,t:usize,r:&Request,res:&Resolved,name:&[u8],arg:usize,dirfd:Option<usize>)->Result<Step,i64> {
        let node=res.node.ok_or(ENOENT)?;
        // A restart for the program's loader or interpreter keeps the program.
        if self.redirect_lengths==[0,0] { self.next_exe[t]=(res.fs,node.ino,res.ro); }
        if node.dir() || node.mode&TYPE!=REG { return Err(EACCES) }
        if self.node_mode(res.fs,node.ino)?&0o111==0 { return Err(EACCES) }
        let size=self.size(res.fs,node.ino)? as u64;
        let count=size.div_ceil(PAGE) as u32;
        let e=self.cache(res.fs,node.ino,0,count)?;
        let s=match self.stage(r) {
            Ok(s)=>s,
            Err(err)=>{self.entries[e].maps-=1;self.settle(e);return Err(err)}
        };
        self.stage_path(s,0,arg,dirfd,name,res);
        head(s)[0]|=STAGE_EXEC;
        if let Err(x)=self.stage_pages(s,e,0,count,size) {
            self.entries[e].maps-=1;
            self.settle(e);
            return Err(x)
        }
        Ok(Step::Proxy(Backend::Host,Some(s)))
    }
}

// Record locks and flock on guest files, as Linux keeps them: POSIX locks
// belong to the process and go with any close of the file, OFD and flock
// locks to the open description and go with its last close. flock locks
// never conflict with the others.
impl Vfs {
    fn conflicts(&self,l:&Lock)->Option<usize> {
        self.locks[..self.nlocks].iter().position(|h| {
            h.fs==l.fs && h.ino==l.ino && (h.kind==FLOCK)==(l.kind==FLOCK)
                && !(h.owner==l.owner && h.kind==l.kind) && (h.write || l.write)
                && h.start<l.end && l.start<h.end
        })
    }

    // Replaces the owner's locks over the range with l, or removes them.
    fn apply(&mut self,l:Lock,unlock:bool)->Result<(),i64> {
        let mut kept=[NO_LOCK;LOCKS];
        let mut n=0;
        for h in &self.locks[..self.nlocks] {
            let mine=h.fs==l.fs && h.ino==l.ino && h.owner==l.owner && h.kind==l.kind;
            if !mine || h.end<=l.start || l.end<=h.start { kept[n]=*h; n+=1; continue }
            for (a,b) in [(h.start,l.start),(l.end,h.end)] {
                if a<b {
                    if n==LOCKS { return Err(ENOLCK) }
                    kept[n]=Lock{start:a,end:b,..*h};
                    n+=1;
                }
            }
        }
        if !unlock {
            if n==LOCKS { return Err(ENOLCK) }
            kept[n]=l;
            n+=1;
        }
        self.locks=kept;
        self.nlocks=n;
        Ok(())
    }

    fn grant_waiters(&mut self) {
        let mut i=0;
        while i<self.nwaits {
            let w=self.waits[i];
            if self.conflicts(&w.lock).is_none() {
                let result=self.apply(w.lock,false).map_or_else(|e|e,|_|0);
                w.token.reply(result as usize,&[]);
                self.waits.copy_within(i+1..self.nwaits,i);
                self.nwaits-=1;
                i=0;
                continue
            }
            i+=1;
        }
    }

    fn unlock_owner(&mut self,kind:u8,owner:usize,file:Option<(Backend,i64)>) {
        let before=self.nlocks;
        let mut n=0;
        for i in 0..before {
            let h=self.locks[i];
            let gone=h.kind==kind && h.owner==owner && file.is_none_or(|(fs,ino)| h.fs==fs && h.ino==ino);
            if !gone { self.locks[n]=h; n+=1; }
        }
        self.nlocks=n;
        if n!=before { self.grant_waiters(); }
    }

    // A wait for one of the owner's blockers, which itself waits for the owner.
    fn deadlock(&self,owner:usize,l:&Lock)->bool {
        let mut blockers=[0usize;16];
        let mut n=0;
        for h in &self.locks[..self.nlocks] {
            if h.kind==POSIX && h.fs==l.fs && h.ino==l.ino && h.owner!=owner && (h.write||l.write)
                && h.start<l.end && l.start<h.end && n<16 { blockers[n]=h.owner; n+=1; }
        }
        let mut depth=0;
        while n>0 && depth<8 {
            let mut next=[0usize;16];
            let mut m=0;
            for w in &self.waits[..self.nwaits] {
                if w.lock.kind!=POSIX || !blockers[..n].contains(&w.lock.owner) { continue }
                for h in &self.locks[..self.nlocks] {
                    if h.kind==POSIX && h.fs==w.lock.fs && h.ino==w.lock.ino && h.owner!=w.lock.owner
                        && (h.write||w.lock.write) && h.start<w.lock.end && w.lock.start<h.end {
                        if h.owner==owner { return true }
                        if m<16 { next[m]=h.owner; m+=1; }
                    }
                }
            }
            blockers=next;
            n=m;
            depth+=1;
        }
        false
    }

    fn lock_or_wait(&mut self,r:&Request,l:Lock,unlock:bool,wait:bool)->Result<Step,i64> {
        if unlock {
            self.apply(l,true)?;
            self.grant_waiters();
            return Ok(Step::Reply(0))
        }
        if self.conflicts(&l).is_none() {
            self.apply(l,false)?;
            self.grant_waiters();
            return Ok(Step::Reply(0))
        }
        if !wait { return Err(EAGAIN) }
        if l.kind==POSIX && self.deadlock(l.owner,&l) { return Err(EDEADLK) }
        if self.nwaits==WAITS { return Err(ENOLCK) }
        self.waits[self.nwaits]=Wait{token:r.token,lock:l};
        self.nwaits+=1;
        Ok(Step::Wait)
    }

    fn fcntl_lock(&mut self,t:usize,r:&Request,i:usize)->Result<Step,i64> {
        let [_,cmd,addr,..]=r.args;
        let f=self.files[i];
        let mut raw=[0u8;32];
        if !r.token.read(addr,&mut raw) { return Err(EFAULT) }
        let kind_=i16::from_le_bytes([raw[0],raw[1]]);
        let whence=i16::from_le_bytes([raw[2],raw[3]]);
        let (mut start,length)=(word(&raw,1),word(&raw,2));
        let pid=i32::from_le_bytes(raw[24..28].try_into().unwrap());
        let ofd=matches!(cmd,36|37|38);
        if !matches!(kind_,0|1|2) || ofd && pid!=0 { return Err(-22) }
        if f.flags&O_PATH!=0 || f.handle<0 { return Err(EBADF) }
        start=start.checked_add(match whence {
            0=>0,
            1=>self.call(f.backend,SEEK,f.handle,0,1,0)?,
            2=>self.size(f.backend,f.ino)?,
            _=>return Err(-22),
        }).ok_or(-75)?;
        let (s,e)=if length<0 { (start+length,start) } else { (start,if length==0 {i64::MAX} else {start.saturating_add(length)}) };
        if s<0 { return Err(-22) }
        let end=if e==i64::MAX {END} else {e as u64};
        let group=self.tables[t].group;
        let owner=if ofd {i<<32|f.serial as usize} else {group};
        let l=Lock{fs:f.backend,ino:f.ino,start:s as u64,end,write:kind_==1,owner,kind:if ofd{OFD}else{POSIX},pid:group};
        if matches!(cmd,5|36) {
            if kind_==2 { return Err(-22) }
            let mut out=raw;
            match self.conflicts(&l) {
                Some(h)=>{
                    let h=self.locks[h];
                    out[..2].copy_from_slice(&(h.write as i16).to_le_bytes());
                    out[2..4].copy_from_slice(&0i16.to_le_bytes());
                    out[8..16].copy_from_slice(&(h.start as i64).to_le_bytes());
                    let len=if h.end==END {0} else {(h.end-h.start) as i64};
                    out[16..24].copy_from_slice(&len.to_le_bytes());
                    let pid=if h.kind==POSIX {h.pid as i32} else {-1};
                    out[24..28].copy_from_slice(&pid.to_le_bytes());
                }
                None=>out[..2].copy_from_slice(&2i16.to_le_bytes()),
            }
            put(r.token,addr,&out)?;
            return Ok(Step::Reply(0))
        }
        let access=f.flags&3;
        if kind_==0 && access==1 || kind_==1 && access==0 { return Err(EBADF) }
        self.lock_or_wait(r,l,kind_==2,matches!(cmd,7|38))
    }

    fn flock(&mut self,t:usize,r:&Request,i:usize)->Result<Step,i64> {
        let op=r.args[1] as u32 as usize;
        let f=self.files[i];
        let shape=op&!4;
        if !matches!(shape,1|2|8) { return Err(-22) }
        if f.flags&O_PATH!=0 { return Err(EBADF) }
        let owner=i<<32|f.serial as usize;
        let l=Lock{fs:f.backend,ino:f.ino,start:0,end:END,write:shape==2,owner,kind:FLOCK,pid:self.tables[t].group};
        if shape!=8 {
            // Converting drops the old lock first, as on Linux.
            let held=self.locks[..self.nlocks].iter().any(|h| h.kind==FLOCK && h.owner==owner && h.write!=l.write);
            if held { self.apply(l,true)?; self.grant_waiters(); }
        }
        self.lock_or_wait(r,l,shape==8,op&4==0)
    }

    // A waiting caller's check: Python decides whether a signal ends the
    // wait or the call simply starts again.
    fn woken(&mut self,t:usize,r:Request)->Message {
        if let Some(i)=self.waits[..self.nwaits].iter().position(|w| w.token==r.token) {
            self.waits.copy_within(i+1..self.nwaits,i);
            self.nwaits-=1;
        }
        if let Some(i)=self.readers[..self.nreaders].iter().position(|w| w.token==r.token) {
            self.readers.copy_within(i+1..self.nreaders,i);
            self.nreaders-=1;
        }
        match self.stage(&r) {
            Ok(s)=>{ head(s)[0]|=STAGE_RESTART; self.proxy(t,&r,Backend::Host,Some(s)) }
            Err(e)=>r.token.reply_and_receive(e as usize,&[]),
        }
    }

    fn revoke(&mut self) {
        let mut kept=0;
        for i in 0..self.nwaits {
            if self.waits[i].token.live() { self.waits[kept]=self.waits[i]; kept+=1; }
        }
        self.nwaits=kept;
        let mut kept=0;
        for i in 0..self.nreaders {
            if self.readers[i].token.live() { self.readers[kept]=self.readers[i]; kept+=1; }
        }
        self.nreaders=kept;
    }
}

// inotify. An instance is a descriptor whose events queue in the grant.
// Watches on guest mounts name an inode, and the VFS raises their events as
// it changes files. Python keeps watches on host paths and appends their
// events to a ring; a NOTE_EVENTS notice says there is more to read. A
// read waits here; Python's poll and epoll read the queued count from the
// grant and hear about new events by host message.
const IN_ACCESS: u32 = 0x1;
const IN_MODIFY: u32 = 0x2;
const IN_ATTRIB: u32 = 0x4;
const IN_CLOSE_WRITE: u32 = 0x8;
const IN_CLOSE_NOWRITE: u32 = 0x10;
const IN_OPEN: u32 = 0x20;
const IN_MOVED_FROM: u32 = 0x40;
const IN_MOVED_TO: u32 = 0x80;
const IN_CREATE: u32 = 0x100;
const IN_DELETE: u32 = 0x200;
const IN_DELETE_SELF: u32 = 0x400;
const IN_MOVE_SELF: u32 = 0x800;
const IN_ALL_EVENTS: u32 = 0xfff;
const IN_Q_OVERFLOW: u32 = 0x4000;
const IN_IGNORED: u32 = 0x8000;
const IN_ONLYDIR: u32 = 0x0100_0000;
const IN_MASK_CREATE: u32 = 0x1000_0000;
const IN_MASK_ADD: u32 = 0x2000_0000;
const IN_ISDIR: u32 = 0x4000_0000;
const IN_ONESHOT: u32 = 0x8000_0000;
const WAKE: i64 = 0x4e57 << 48;   // Host message: an instance has new events
const GONE: i64 = 0x4e43 << 48;   // Host message: an instance closed

fn info(k:usize)->&'static mut [u32;4] { unsafe { &mut *((NOTIFY_INFO+64+k*16) as *mut [u32;4]) } }
fn ring()->&'static mut [u64;3] { unsafe { &mut *(NOTIFY_INFO as *mut [u64;3]) } }
fn queue(k:usize)->&'static mut [u8] { area(NOTIFY_QUEUES+k*QUEUE,QUEUE) }
fn name_of(i:usize)->&'static mut [u8] { area(NAMES+i*256,256) }

impl Vfs {
    fn inotify_init(&mut self,t:usize,flags:usize)->Result<Step,i64> {
        if flags & !(0o4000|0o2000000)!=0 { return Err(-22) }
        let k=(0..NOTIFIERS).find(|&k| !self.notifiers[k].used).ok_or(-24)?;
        let fd=self.tables[t].free(0)?;
        let i=self.describe(Description{backend:Backend::Notify,ino:k as i64,handle:-1,flags:flags&0o4000,refs:1,..EMPTY})?;
        self.nserial=self.nserial.wrapping_add(1).max(1);
        self.notifiers[k]=Notifier{used:true,serial:self.nserial,..NO_NOTIFIER};
        *info(k)=[self.nserial,0,0,0];
        self.tables[t].slots[fd]=i as u16 | if flags&0o2000000!=0 {CLOEXEC} else {0};
        Ok(Step::Reply(fd as i64))
    }

    fn notifier_of(&self,t:usize,fd:usize)->Option<usize> {
        let i=self.tables[t].index(fd).ok()?;
        (self.files[i].backend==Backend::Notify).then_some(self.files[i].ino as usize)
    }

    fn instance(&self,t:usize,fd:usize)->Result<usize,i64> {
        self.tables[t].index(fd)?;
        self.notifier_of(t,fd).ok_or(-22)
    }

    // Instances in a poll set or an epoll_ctl, for Python to wait on.
    fn list_notifiers(&mut self,s:usize,list:&[(usize,usize)]) {
        head(s)[0]|=STAGE_NOTIFY;
        let at=slot_base(s)+HEAD+128;
        let n=list.len().min(64);
        area(at,4).copy_from_slice(&(n as u32).to_le_bytes());
        for (j,&(fd,k)) in list[..n].iter().enumerate() {
            let e=area(at+8+j*16,16);
            e[..4].copy_from_slice(&(fd as u32).to_le_bytes());
            e[4..8].copy_from_slice(&(k as u32).to_le_bytes());
            e[8..12].copy_from_slice(&self.notifiers[k].serial.to_le_bytes());
        }
    }

    fn add_watch(&mut self,t:usize,r:&Request,res:&Resolved,out:&[u8;PATH],arg:usize)->Result<Step,i64> {
        let [a,_,c,..]=r.args;
        let mask=c as u32;
        let k=self.instance(t,a)?;
        if mask&IN_ALL_EVENTS==0 || mask&IN_MASK_ADD!=0 && mask&IN_MASK_CREATE!=0 { return Err(-22) }
        if res.fs.proxy() {
            // Python watches host paths, numbered from the instance's count.
            let s=self.stage(r)?;
            if !res.raw { self.stage_path(s,0,arg,None,&out[..],res); }
            let n=&mut self.notifiers[k];
            n.host=true;
            let h=head(s);
            h[0]|=STAGE_NOTIFY;
            h[23]=n.serial as i64; h[24]=n.wd as i64; h[25]=k as i64;
            n.wd+=1;
            return Ok(Step::Proxy(res.fs,Some(s)))
        }
        let node=res.node.ok_or(ENOENT)?;
        if (mask&IN_ONLYDIR!=0 || res.slash) && !node.dir() { return Err(ENOTDIR) }
        let keep=mask&(IN_ALL_EVENTS|IN_ONESHOT);
        let inst=k as u8+1;
        if let Some(w)=self.watches.iter_mut().find(|w| w.inst==inst && w.fs==res.fs && w.ino==node.ino) {
            if mask&IN_MASK_CREATE!=0 { return Err(EEXIST) }
            w.mask=if mask&IN_MASK_ADD!=0 {w.mask|keep} else {keep};
            return Ok(Step::Reply(w.wd as i64))
        }
        let free=self.watches.iter().position(|w| w.inst==0).ok_or(-28)?;
        let wd=self.notifiers[k].wd;
        self.notifiers[k].wd+=1;
        self.watches[free]=Watch{inst,wd,mask:keep,fs:res.fs,ino:node.ino};
        self.nwatch+=1;
        Ok(Step::Reply(wd as i64))
    }

    fn rm_watch(&mut self,t:usize,r:&Request)->Result<Step,i64> {
        let [a,b,..]=r.args;
        let k=self.instance(t,a)?;
        let inst=k as u8+1;
        if let Some(j)=self.watches.iter().position(|w| w.inst==inst && w.wd==b as i32) {
            self.watches[j].inst=0;
            self.nwatch-=1;
            self.enqueue(k,b as i32,IN_IGNORED,0,&[]);
            self.delivered(k);
            return Ok(Step::Reply(0))
        }
        if !self.notifiers[k].host { return Err(-22) }
        let s=self.stage(r)?;
        let h=head(s);
        h[0]|=STAGE_NOTIFY;
        h[23]=self.notifiers[k].serial as i64; h[25]=k as i64;
        Ok(Step::Proxy(Backend::Host,Some(s)))
    }

    fn free_notifier(&mut self,k:usize) {
        let inst=k as u8+1;
        for w in self.watches.iter_mut().filter(|w| w.inst==inst) { w.inst=0; self.nwatch-=1; }
        let mut kept=0;
        for j in 0..self.nreaders {
            let w=self.readers[j];
            if w.k==k { w.token.reply(EBADF as usize,&[]); } else { self.readers[kept]=w; kept+=1; }
        }
        self.nreaders=kept;
        let serial=self.notifiers[k].serial;
        if info(k)[2]!=0 { try_send_host(GONE|serial as i64); }
        self.notifiers[k]=NO_NOTIFIER;
        *info(k)=[0;4];
    }

    // Calls on an instance's descriptor.
    fn notify_fd(&mut self,t:usize,r:&Request,i:usize)->Result<Step,i64> {
        let [_,b,c,..]=r.args;
        let f=self.files[i];
        let k=f.ino as usize;
        let result=match r.number {
            63=>{
                if self.notifiers[k].len>0 { return Ok(Step::Reply(self.deliver(k,r.token,b,c)?)) }
                if f.flags&0o4000!=0 { return Err(EAGAIN) }
                if self.nreaders==READERS { return Err(ENOMEM) }
                let _=t;
                self.readers[self.nreaders]=Reader{token:r.token,k,addr:b,count:c};
                self.nreaders+=1;
                return Ok(Step::Wait)
            }
            29 if b==0x541b=>put(r.token,c,&(self.notifiers[k].len as u32).to_le_bytes()),
            29=>Err(ENOTTY),
            80=>self.anon_stat(f,r.token,b),
            62|223=>Err(-29),
            50|61=>Err(ENOTDIR),
            7|10|13|16=>Err(EOPNOTSUPP),
            _=>Err(-22),
        };
        Ok(Step::Reply(result?))
    }

    fn anon_stat(&mut self,f:Description,token:Token,addr:usize)->Reply {
        let mut out=[0u8;128];
        out[..8].copy_from_slice(&13u64.to_le_bytes());
        out[8..16].copy_from_slice(&(self.notifiers[f.ino as usize].serial as u64|1<<32).to_le_bytes());
        out[16..24].copy_from_slice(&(0o600u64|1<<32).to_le_bytes());
        out[56..64].copy_from_slice(&PAGE.to_le_bytes());
        put(token,addr,&out)
    }

    // Whole events, as many as fit in count.
    fn deliver(&mut self,k:usize,token:Token,addr:usize,count:usize)->Reply {
        let n=self.notifiers[k];
        let q=queue(k);
        let mut total=0;
        while total<n.len {
            let size=16+u32::from_le_bytes(q[total+12..total+16].try_into().unwrap()) as usize;
            if total+size>count { break }
            total+=size;
        }
        if total==0 { return Err(-22) }
        copy_out(token,addr,&q[..total])?;
        q.copy_within(total..n.len,0);
        let n=&mut self.notifiers[k];
        n.len-=total;
        n.last=if n.last!=usize::MAX && n.last>=total {n.last-total} else {usize::MAX};
        info(k)[1]=n.len as u32;
        Ok(total as i64)
    }

    fn enqueue(&mut self,k:usize,wd:i32,mask:u32,cookie:u32,name:&[u8]) {
        let pad=if name.is_empty() {0} else {(name.len()+16)&!15};
        let mut event=[0u8;16+272];
        event[..4].copy_from_slice(&wd.to_le_bytes());
        event[4..8].copy_from_slice(&mask.to_le_bytes());
        event[8..12].copy_from_slice(&cookie.to_le_bytes());
        event[12..16].copy_from_slice(&(pad as u32).to_le_bytes());
        event[16..16+name.len()].copy_from_slice(name);
        let event=&event[..16+pad];
        let n=self.notifiers[k];
        let q=queue(k);
        // A repeat of the last unread event merges with it.
        if n.last!=usize::MAX && n.last+event.len()==n.len && &q[n.last..n.len]==event { return }
        let (event,size)=if n.len+event.len()+16>QUEUE {
            if n.last!=usize::MAX && u32::from_le_bytes(q[n.last+4..n.last+8].try_into().unwrap())==IN_Q_OVERFLOW { return }
            let mut o=[0u8;16];
            o[..4].copy_from_slice(&(-1i32).to_le_bytes());
            o[4..8].copy_from_slice(&IN_Q_OVERFLOW.to_le_bytes());
            (o,16)
        } else {
            let mut e=[0u8;16]; e.copy_from_slice(&event[..16]);
            q[n.len+16..n.len+event.len()].copy_from_slice(&event[16..]);
            (e,event.len())
        };
        q[n.len..n.len+16].copy_from_slice(&event);
        let n=&mut self.notifiers[k];
        n.last=n.len;
        n.len+=size;
        info(k)[1]=n.len as u32;
    }

    // Waiting readers take what arrived; Python hears of it if it waits.
    fn delivered(&mut self,k:usize) {
        let mut j=0;
        while j<self.nreaders && self.notifiers[k].len>0 {
            let w=self.readers[j];
            if w.k!=k { j+=1; continue }
            let result=self.deliver(k,w.token,w.addr,w.count);
            w.token.reply(result.unwrap_or_else(|e|e) as usize,&[]);
            self.readers.copy_within(j+1..self.nreaders,j);
            self.nreaders-=1;
        }
        if info(k)[2]!=0 && self.notifiers[k].len>0 { try_send_host(WAKE|self.notifiers[k].serial as i64); }
    }

    // An event on a guest inode: `own` for watches on it, `up` for watches
    // on the directory that names it. A gone inode's watches end.
    fn notify(&mut self,fs:Backend,ino:i64,own:u32,parent:i64,name:&[u8],up:u32,cookie:u32,dir:bool,gone:bool) {
        if self.nwatch==0 { return }
        let isdir=if dir {IN_ISDIR} else {0};
        let mut touched=0u128;
        // The inode's own watches first, then its directory's.
        for (second,j) in (0..2*WATCHES).map(|n| (n>=WATCHES,n%WATCHES)) {
            let w=self.watches[j];
            if w.inst==0 || w.fs!=fs { continue }
            let k=w.inst as usize-1;
            let (mask,named)=if !second && w.ino==ino && own&w.mask!=0 {(own&w.mask,&[][..])}
                else if second && parent!=0 && w.ino==parent && up&w.mask!=0 {(up&w.mask,name)}
                else if !second && w.ino==ino && gone {(0,&[][..])}
                else { continue };
            if mask!=0 { self.enqueue(k,w.wd,mask|isdir,cookie,named); }
            if w.mask&IN_ONESHOT!=0 && mask!=0 || w.ino==ino && gone {
                self.enqueue(k,w.wd,IN_IGNORED,0,&[]);
                self.watches[j].inst=0;
                self.nwatch-=1;
            }
            touched|=1<<k;
        }
        for k in 0..NOTIFIERS { if touched&1<<k!=0 { self.delivered(k); } }
    }

    // An event on an open guest file, for it and the directory it was opened in.
    fn fd_event(&mut self,i:usize,mask:u32) {
        if self.nwatch==0 { return }
        let f=self.files[i];
        if f.backend.proxy() || f.backend==Backend::Notify { return }
        let n=name_of(i);
        let len=n[0] as usize;
        let mut name=[0u8;255];
        name[..len].copy_from_slice(&n[1..1+len]);
        let dir=f.handle<0;
        self.notify(f.backend,f.ino,mask,if len>0 {f.parent} else {0},&name[..len],mask,0,dir,false);
    }

    fn named(&mut self,i:usize,parent:i64,name:&[u8]) {
        self.files[i].parent=parent;
        let n=name_of(i);
        let len=if name.len()<256 {name.len()} else {0};
        n[0]=len as u8;
        n[1..1+len].copy_from_slice(&name[..len]);
    }

    // Whether an inode is gone after a name for it went away.
    // An open file stays until its last close.
    fn unlinked(&mut self,fs:Backend,ino:i64,dir:bool)->bool {
        if dir { return true }
        if self.files[3..].iter().any(|f| f.refs>0 && f.backend==fs && f.ino==ino) { return false }
        self.call(fs,INFO,ino,0,0,0).is_err() || word(&self.buf.0,4)==0
    }

    fn host_events(&mut self) {
        let r=ring();
        let (head_,mut tail)=(r[0],r[1]);
        let mut touched=0u128;
        while tail<head_ {
            let rec=area(EVENT_RING+(tail%EVENT_RECS) as usize*512,512);
            let get=|i:usize| u32::from_le_bytes(rec[i*4..i*4+4].try_into().unwrap());
            let (serial,k,mask,wd,cookie,len)=(get(0),get(1) as usize,get(2),get(3) as i32,get(4),(get(5) as usize).min(255));
            if k<NOTIFIERS && self.notifiers[k].used && self.notifiers[k].serial==serial {
                let mut name=[0u8;255];
                name[..len].copy_from_slice(&rec[24..24+len]);
                self.enqueue(k,wd,mask,cookie,&name[..len]);
                touched|=1<<k;
            }
            tail+=1;
        }
        r[1]=tail;
        if r[2]!=0 {
            r[2]=0;
            for k in 0..NOTIFIERS {
                if self.notifiers[k].used && self.notifiers[k].host { self.enqueue(k,-1,IN_Q_OVERFLOW,0,&[]); touched|=1<<k; }
            }
        }
        for k in 0..NOTIFIERS { if touched&1<<k!=0 { self.delivered(k); } }
    }
}
