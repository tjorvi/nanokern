// Linux VFS endpoint. Every file call enters here. A mount selects a
// backend. Guest volumes use local storage or the directory device.
// Legacy mounts and /proc can go through a Python proxy. Descriptors carry that choice across dup,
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
use crate::limits::files::{DESCRIPTIONS, DESCRIPTORS as FDS, DIRECTORIES as DIR_SLOTS, LOCKS, LOCK_WAITS as WAITS, MOUNTS,
    MOUNT_NAMESPACES as NSES, NOTIFIERS, NOTIFIER_BYTES as QUEUE, NOTIFIER_READERS as READERS, STAGING_SLOTS as SLOTS, WATCHES};
use crate::limits::processes::PROCESSES as GROUPS;
use crate::limits::memory::FILE_EXTENTS as EXTENTS;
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
// The VFS writes these and Python reads them. Shared with linux/service/fs/proxy.py.
const GROUP_INFO: usize = GRANT + 0x1000_0000;  // Per table: group, mount namespace
const NS_INFO: usize = GRANT + 0x1001_0000;     // Per namespace: Python's id, generation
const MOUNT_TABLE: usize = GRANT + 0x1002_0000; // MOUNTS records of 512 bytes
const INIT: usize = GRANT + 0x1030_0000;        // Python's initial mounts, read once
const CWDS: usize = GRANT + 0x1040_0000;        // A working directory per table
const ROOTS: usize = GRANT + 0x1080_0000;       // A root directory per table
const DIR_PATHS: usize = GRANT + 0x10c0_0000;   // A path per directory description
// inotify. Python appends its host paths' events to a ring; each instance
// queues events in the grant and reports how many bytes wait there.
const NOTIFY_INFO: usize = GRANT + 0x1031_0000;  // Ring head, tail, lost; per instance: serial, queued, Python waits
const EVENT_RING: usize = GRANT + 0x1031_1000;   // EVENT_RECS records of 512 bytes
const EVENT_RECS: u64 = 256;
const NOTIFY_QUEUES: usize = GRANT + 0x1020_0000; // NOTIFIERS queues of QUEUE bytes
const NAMES: usize = GRANT + 0x1038_0000;        // Per description: the length of its name, then the name
const SLOT_OFFSET: usize = 0x1100_0000;         // A staging page per calling thread
const SLOT_SIZE: usize = 16384;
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
use crate::limits::files::MOUNT_PATH;
const MOUNT_RO: u32 = 1;      // Mounted read-only
const BACKEND_RO: u32 = 2;    // The backend itself cannot write
const STACKED: u32 = 1;       // pivot_root(".", ".") left the old root beneath
const DETACHED: u32 = 2;
const CACHE_PAGES: usize = (0x1e70_0000 - CACHE_OFFSET) / PAGE_SIZE;
// Without the host service the cache is the window past its first 768 MiB
// instead, at an address of its own (runner/FileServer.swift).
const LARGE_CACHE: usize = 0xb000_0000;
const LARGE_OFFSET: usize = 0x3000_0000;
// Open descriptions: with the service, as many as Python has room for, and
// without it more, whose paths and names take the smaller cache's place.
const LARGE_PATHS: usize = GRANT + CACHE_OFFSET;
const LARGE_NAMES: usize = LARGE_PATHS + DESCRIPTIONS*PATH;
#[cfg(feature = "internet")]
const _: () = assert!(LARGE_NAMES + DESCRIPTIONS*256 <= GRANT + net::MEMORY);
#[cfg(not(feature = "internet"))]
const _: () = assert!(LARGE_NAMES + DESCRIPTIONS*256 <= 0x9a00_0000);
// Each table in the grant ends before the next begins, and the numbers
// stored elsewhere fit their fields.
const _: () = {
    assert!(GROUP_INFO + GROUPS*16 <= NS_INFO && NS_INFO + NSES*64 <= MOUNT_TABLE);
    assert!(MOUNT_TABLE + MOUNTS*512 <= NOTIFY_QUEUES);
    assert!(NOTIFY_QUEUES + NOTIFIERS*QUEUE <= INIT);
    assert!(EVENT_RING + EVENT_RECS as usize*512 <= NAMES && NAMES + (FDS+3)*256 <= CWDS);
    assert!(CWDS + GROUPS*PATH <= ROOTS && ROOTS + GROUPS*PATH <= DIR_PATHS);
    assert!(DIR_PATHS + DIR_SLOTS*PATH <= GRANT + SLOT_OFFSET && GRANT + SLOT_OFFSET + SLOTS*SLOT_SIZE <= FD_TABLES);
    assert!(FD_TABLES + GROUPS*FDS*2 <= FD_PATHS && FD_PATHS + (FDS+3)*PATH <= MAP_TABLE);
    assert!(MAP_TABLE + ENTRIES*MAP_RECORD <= GRANT + crate::handoff::OBJECTS);
    assert!(DESCRIPTIONS < 1<<15 && SLOTS <= 1<<12 && MOUNTS < 1<<16);
};
const LARGE_HEAP: usize = 0xfc00_0000;
const LARGE_HEAP_SIZE: usize = 0x400_0000;
const LARGE_PAGES: usize = 0x4c00_0000 / PAGE_SIZE;
const ENTRIES: usize = crate::handoff::MAX_OBJECTS;
const RUNS: usize = 240;
const HEAD: usize = 256;
// Shared mappings up to this many pages get a cache page each. Longer
// ones get pages up to the end of the file and more as writes extend it.
const EAGER: u64 = 2048;

// What a staging page holds for Python (word 0), shared with linux/service/fs/proxy.py.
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

// Notices from Python, shared with linux/service/fs/proxy.py.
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
const FAULTED: usize = 0x1001; // A fault, as the kernel numbers it
const NOTE_EVENTS: usize = 11; // Python appended host events to the ring(2) to the staged canonical path
const FD_DIR: usize = 1 << 14;

#[repr(u8)]
#[derive(Clone,Copy,PartialEq,Eq)]
enum Backend { None, Tmp(u16), Host, Proc, Notify, Remote(u32), Directory(u16), Ipc, Memory, NanoFs(u16) }

// A backend-local object. Inode zero is reserved for unused slots.
#[derive(Clone,Copy)]
struct Location { fs:Backend, ino:i64 }
const EMPTY_ROOT:Location=Location{fs:Backend::None,ino:0};

// Backends served in this process, and the parts of the VFS. Each part
// adds methods to Vfs and keeps the state it owns in the fields above.
#[path = "tmpfs.rs"] mod tmpfs;          // Runtime tmpfs on the shared heap
#[path = "trust.rs"] mod trust;
#[path = "overlay.rs"] mod overlay;      // Overlay layers in the mount table
#[path = "directory.rs"] mod directory;  // Runner directory exports
#[path = "hostfs.rs"] mod hostfs;        // Host and image mounts served by Python
#[path = "synthetic.rs"] mod synthetic;
#[path = "credentials.rs"] mod credentials;
#[path = "state.rs"] mod state;          // Backend calls, tables, staging, notices
#[path = "namespaces.rs"] mod namespaces; // Mount namespaces and their records
#[path = "resolve.rs"] mod resolve;      // Path resolution
#[path = "mount.rs"] mod mount;          // mount, umount2, pivot_root, chroot
#[path = "route.rs"] mod route;          // Request dispatch
#[path = "at_path.rs"] mod at_path;      // Calls on a path
#[path = "by_fd.rs"] mod by_fd;          // Calls on a descriptor
#[path = "poll.rs"] mod poll;            // poll and select
#[path = "cache.rs"] mod cache;          // Page cache for mappings and exec
#[path = "shared.rs"] mod shared;        // Shared mappings without the service, memfd
#[path = "locks.rs"] mod locks;          // Record locks and flock
#[path = "inotify.rs"] mod inotify;      // inotify
#[path = "kmsg.rs"] mod kmsg;            // /dev/kmsg and syslog(2)
#[path = "pty.rs"] mod pty;              // Pseudoterminals
#[path = "timer.rs"] mod timer;          // timerfd and the cgroup device programs of bpf(2)
#[path = "ipc.rs"] mod ipc;              // Pipes, socketpairs, poll and epoll without the service
#[path = "unix.rs"] mod unix;            // Unix sockets without the service
#[cfg(feature = "internet")]
#[path = "net.rs"] mod net;              // The TCP/IP stack, smoltcp over loopback
#[cfg(feature = "internet")]
#[path = "inet.rs"] mod inet;            // Internet sockets without the service
#[cfg(feature = "internet")]
#[path = "topology.rs"] mod topology;    // Which namespace a packet goes to
#[path = "network_context.rs"] mod network_context;
use network_context::NetworkContext;
#[path = "provenance.rs"] mod provenance;
#[path = "management.rs"] mod management;
#[path = "networks.rs"] mod networks;    // Network namespaces and netlink sockets
use {mount::*, inotify::*};

impl Backend {
    fn proxy(self) -> bool { matches!(self, Self::Host | Self::Proc) }
    fn continuation(self) -> usize { if self == Self::Proc { 2 } else { 1 } }
}

#[derive(Clone,Copy)]
struct Description {
    // A provider ID and its opaque key. For these descriptions the
    // otherwise unused cursor stores readiness and its generation.
    route: (usize,usize),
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
const EMPTY: Description = Description { route:(0,0), view:None, backend:Backend::None, ino:0, handle:0, flags:0, refs:0, cursor:0, dir:0, serial:0, parent:0 };

#[derive(Clone,Copy)]
struct Table {
    group: usize,
    dispatcher: usize,
    job: usize, // session in high half, process group in low half
    detached: bool, // It gave up its session's terminal (TIOCNOTTY)
    creds: credentials::Credentials,
    slots: [u16; FDS],
    mask: usize,
    net: NetworkContext,
}
const UNUSED: Table = Table {group:0,dispatcher:0,job:0,detached:false,creds:credentials::ROOT,slots:[0;FDS],mask:0,net:NetworkContext::INITIAL};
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
struct Entry {
    used: bool, fs: Backend, ino: i64, handle: i64, generation: u32, maps: u32, writable: bool, reach: u32,
    copied: bool,      // The file changed or may be stored to: no DIRECT pages
    direct: (u32,u32), // What image pages it has had since the last recall
    recalled: bool,    // A mapping under way when it was recalled may still name them
    n: usize, ext: [Extent; EXTENTS] }
const NO_ENTRY: Entry = Entry { used:false, fs:Backend::None, ino:0, handle:-1, generation:0, maps:0, writable:false, reach:0, copied:false, direct:(0,0), recalled:false, n:0, ext:[Extent{index:0,page:0,count:0};EXTENTS] };

const POSIX: u8 = 0;
const OFD: u8 = 1;
const FLOCK: u8 = 2;
const END: u64 = u64::MAX;
#[derive(Clone,Copy)]
struct Lock { fs: Backend, ino: i64, start: u64, end: u64, write: bool, owner: usize, kind: u8, pid: usize }
const NO_LOCK: Lock = Lock { fs:Backend::None, ino:0, start:0, end:0, write:false, owner:0, kind:0, pid:0 };
#[derive(Clone,Copy)]
struct Wait { token: Token, lock: Lock }

#[derive(Clone,Copy)]
struct Notifier { used:bool, serial:u32, generation:u32, len:usize, last:usize, wd:i32, host:bool }
const NO_NOTIFIER: Notifier = Notifier { used:false, serial:0, generation:0, len:0, last:usize::MAX, wd:1, host:false };
#[derive(Clone,Copy)]
struct Watch { inst:u8, wd:i32, mask:u32, fs:Backend, ino:i64 }
#[derive(Clone,Copy)]
struct Reader { token:Token, k:usize, addr:usize, count:usize }

#[repr(align(8))]
struct Buffer([u8;BUF_MAX]);
struct Vfs {
    tables:[Table;GROUPS],
    table_end:usize,      // One past the highest table ever assigned
    files:[Description;DESCRIPTIONS],
    tmpfs:nanofs::NanoFs,
    nanofs:[nanofs::NanoFs;crate::limits::nanofs::VOLUMES],
    tmp:[tmpfs::Instance;MOUNTS],
    trust:u16, // Zero until the launcher advertises a trust tree.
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
    entry_used:[bool;ENTRIES],
    entry_ino:[i64;ENTRIES],
    max_entry:usize,
    direct:usize,         // How many entries have image pages
    max_file:usize,
    pages:[u64;LARGE_PAGES/64],
    memory_fs:u16,        // The tmpfs of memfd_create's files
    asked:([u8;88],bool), // An absolute path a call named, and whether only our volumes held it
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
    real_access:bool,
    nets:network_context::Networks,
    origins:provenance::Provenance,
    checked:usize, // The thread whose mount target the dispatcher just found fit
    caller:(usize,usize), // The request's descriptor table and filesystem table
    mount_id:u32,
    init_group:usize,     // The initial process, whose exit ends the VM
    alone:bool,           // No host service: local IPC is served here
    ipc:ipc::State,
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
// Where the descriptions' paths and names are, set at startup.
static mut PATHS: (usize,usize) = (FD_PATHS,NAMES);
fn fd_path(i:usize)->usize { unsafe { PATHS.0+i*PATH } }
fn dir_path(d:u16)->usize { DIR_PATHS+(d as usize-1)*PATH }
fn slot_base(s:usize)->usize { GRANT+SLOT_OFFSET+s*SLOT_SIZE }
fn head(s:usize)->&'static mut [i64;32] { unsafe { &mut *(slot_base(s) as *mut [i64;32]) } }
fn pending(s:usize)->usize { slot_base(s)+3*PATH }
// Where the cache is, set at startup.
static mut CACHE: usize = GRANT+CACHE_OFFSET;
fn cache_bytes(page:u32,len:usize)->&'static mut [u8] { area(unsafe { CACHE }+page as usize*PAGE_SIZE, len) }
// An extent whose page has this bit lies in the NanoFS image itself, 16 KiB
// pages from its start, where nothing can write to it (cache.rs).
const DIRECT: u32 = 1<<31;
const PROGRAMS: usize = 0xc_0000_0000; // NanoFsImage.programs in the runner
fn page_address(page:u32)->usize {
    if page&DIRECT!=0 { return PROGRAMS+(page&!DIRECT) as usize*PAGE_SIZE }
    (unsafe { CACHE })+page as usize*PAGE_SIZE
}
fn page_bytes(page:u32)->&'static mut [u8] { area(page_address(page), PAGE_SIZE) }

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
        0=>Backend::NanoFs((kind>>8) as u16), 1=>Backend::Tmp((kind>>8) as u16),
        7=>Backend::Directory((kind>>8) as u16), 3=>Backend::Proc, _=>Backend::Host
    }
}
// `path` is `inside` or below it.
fn under(path:&[u8],inside:&[u8])->bool { inside==b"/" || matches_path(path,inside) }
fn barrier() { unsafe { asm!("dmb ish",options(nostack)); } }

fn last_name(path:&[u8])->&[u8] {
    &path[path.iter().rposition(|&b| b==b'/').map_or(0,|i| i+1)..]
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

pub fn run()->! {
    // All-zero is valid for the integers, bools and first enum variant.
    let fs=unsafe {
        let ptr=(&raw mut STATE).cast::<Vfs>();
        &mut *ptr
    };
    unsafe {
        nanofs::RENAMED=abi::forget;
        nanofs::CHANGED=|page| abi::changed(PROGRAMS+page*PAGE_SIZE);
    }
    let ready=fs.mount();
    send_host(if ready {0} else {-5});
    let mut msg=abi::receive();
    loop {
        msg=match msg {
            // These operations address a ticket, so even a service with
            // no Linux fd table of its own can answer a Linux caller.
            Message::Request(r) if fs.alone && r.number == crate::routes::REPORT => fs.report(r),
            Message::Request(r) if fs.alone && matches!(r.number, 3911 | 3913 | 3914) => {
                let result = if r.number == 3911 { fs.reply_file(&r) } else { fs.descriptor_service(&r) };
                let status = result.unwrap_or_else(|e| e);
                r.token.reply_and_receive(status as usize, &[])
            }
            Message::Request(r) if r.context!=0 => fs.dispatch(r),
            Message::Request(r)=>r.token.forward_and_receive(),
            Message::Notice(words)=>{
                fs.notice(words);
                // An exit or exec may have closed a channel's last end.
                fs.ipc_settle();
                abi::receive()
            }
            Message::Revoked=>{ fs.revoke(); abi::receive() }
            Message::Lost=>panic!("VFS lifecycle notice lost"),
            Message::Exited(_)=>abi::receive(),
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
use crate::limits::native::TRANSFER_BYTES as TRANSFER;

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
// was a proxy directory whose path the VFS does not know. A pipe or socket
// that a /proc/self/fd link leads to has no name: `mount` is its description.
#[derive(Clone,Copy)]
struct Resolved { fs:Backend, view:Option<overlay::View>, mount:Option<usize>, len:usize, trusted:usize, parent:i64, node:Option<Node>, raw:bool, slash:bool, ro:bool, mode:i64 }
const NOWHERE: Resolved = Resolved{fs:Backend::Host,view:None,mount:None,len:0,trusted:0,parent:0,node:None,raw:true,slash:false,ro:false,mode:0};

enum Step { Reply(i64), Snapshot(usize), Proxy(Backend,Option<usize>), Wait, Until(usize) }

#[path="bridge.rs"] mod bridge;
#[cfg(feature="internet")] #[path="worker.rs"] mod worker;
#[cfg(feature="internet")] pub fn network_run()->! { worker::run() }
