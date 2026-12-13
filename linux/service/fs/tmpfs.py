"""In-memory POSIX filesystem (tmpfs) backed by 16 KiB pages.

When running inside the Linux service (linux_shared.window is initialized),
regular file data lives directly in 16 KiB pages from linux_shared.pool via
TmpObject(linux_shared.Object). That gives zero-copy MAP_SHARED coherence
between read/write syscalls and shared memory mappings, and returns freed
pages directly to the pool.

Outside the VM (e.g. unit tests where linux_shared.window is None), regular
files fall back to sparse 16 KiB bytearrays with identical semantics.
"""
import atexit
import os
import shutil
import stat
import tempfile
import threading
import time
import weakref

from mm import shared as linux_shared

PAGE = linux_shared.PAGE  # 16384
DEFAULT_MAX_BYTES = 256 << 20  # 256 MiB default cap per tmpfs mount.
TMPFS_MAGIC = 0x01021994
CGROUP2_SUPER_MAGIC = 0x63677270
SYSFS_MAGIC = 0x62656572
MQUEUE_MAGIC = 0x19800202

EPERM, ENOENT, EIO, EACCES, EBUSY, EEXIST, EXDEV = 1, 2, 5, 13, 16, 17, 18
ENOTDIR, EISDIR, EINVAL, ENOSPC, EROFS, ENOTEMPTY, EOPNOTSUPP, ENOMEM = 20, 21, 22, 28, 30, 39, 95, 12
EADDRINUSE, ECONNREFUSED = 98, 111

O_ACCMODE, O_RDONLY, O_WRONLY, O_RDWR = 3, 0, 1, 2
O_CREAT, O_EXCL, O_TRUNC, O_APPEND, O_NONBLOCK = 0o100, 0o200, 0o1000, 0o2000, 0o4000
O_DIRECTORY, O_NOFOLLOW, O_PATH = 0o40000, 0o100000, 0o10000000

UTIME_NOW, UTIME_OMIT = (1 << 30) - 1, (1 << 30) - 2
S_IFMT, S_IFIFO, S_IFREG, S_IFDIR, S_IFLNK, S_IFSOCK = 0o170000, 0o010000, 0o100000, 0o040000, 0o120000, 0o140000

_dev_lock = threading.Lock()
_next_dev = 0x7F000001


def _alloc_dev():
    global _next_dev
    with _dev_lock:
        dev = _next_dev
        _next_dev += 1
        return dev


def parse_size(spec):
    """Parses a size string like '', '64M', '1G', '512K', '20%', '1048576' into bytes."""
    if not spec:
        return DEFAULT_MAX_BYTES
    s = spec.strip()
    if s.startswith("size="):
        s = s[5:]
    if not s:
        return DEFAULT_MAX_BYTES
    if s.endswith("%"):
        pct = int(s[:-1])
        if pct < 0 or pct > 100:
            raise ValueError(f"invalid tmpfs percentage: {spec}")
        return max(PAGE, (DEFAULT_MAX_BYTES * 2 * pct) // 100) if pct else 0
    suffixes = {"k": 1 << 10, "m": 1 << 20, "g": 1 << 30}
    mult = 1
    if s[-1].lower() in suffixes:
        mult = suffixes[s[-1].lower()]
        s = s[:-1]
    val = int(s)
    if val < 0:
        raise ValueError(f"negative tmpfs size: {spec}")
    return val * mult


class TmpStat:
    """stat_result-compatible object for tmpfs nodes."""
    __slots__ = (
        "st_mode", "st_ino", "st_dev", "st_nlink", "st_uid", "st_gid",
        "st_size", "st_atime", "st_mtime", "st_ctime",
        "st_atime_ns", "st_mtime_ns", "st_ctime_ns", "st_birthtime_ns",
        "st_blocks", "st_blksize", "st_rdev", "linux_rdev", "guest_uid", "guest_gid",
    )

    def __init__(self, node, dev):
        self.st_mode = node.mode
        self.st_ino = node.ino
        self.st_dev = dev
        self.st_nlink = node.nlink
        self.st_uid = node.uid
        self.st_gid = node.gid
        self.guest_uid = node.uid
        self.guest_gid = node.gid
        self.st_size = node.size
        self.st_atime_ns = node.atime_ns
        self.st_mtime_ns = node.mtime_ns
        self.st_ctime_ns = node.ctime_ns
        self.st_birthtime_ns = node.birthtime_ns
        self.st_atime = node.atime_ns // 1_000_000_000
        self.st_mtime = node.mtime_ns // 1_000_000_000
        self.st_ctime = node.ctime_ns // 1_000_000_000
        self.st_blocks = (node.allocated_pages() * PAGE) // 512
        self.st_blksize = PAGE
        self.st_rdev = node.rdev
        self.linux_rdev = True


class TmpStatVFS:
    """statvfs-compatible object for tmpfs mounts (carrying TMPFS_MAGIC)."""
    __slots__ = ("f_type", "f_frsize", "f_blocks", "f_bfree", "f_bavail", "f_files", "f_ffree")

    def __init__(self, total_pages, free_pages, total_inodes, free_inodes, magic=TMPFS_MAGIC):
        self.f_type = magic
        self.f_frsize = PAGE
        self.f_blocks = total_pages
        self.f_bfree = free_pages
        self.f_bavail = free_pages
        self.f_files = total_inodes
        self.f_ffree = free_inodes


class TmpObject(linux_shared.Object):
    """16 KiB page backing for a tmpfs regular file, integrated with linux_shared.pool."""

    def __init__(self, fs, name=""):
        super().__init__()
        self.fs = fs
        self.name = name
        self.held = True
        self._mem_pages = {}  # Fallback when linux_shared.window is None.

    @property
    def _use_window(self):
        return linux_shared.window is not None and not self.fs.heap_pages

    def page_count(self):
        return len(self.pages) if self._use_window else len(self._mem_pages)

    def ensure(self, first, count):
        """Called by space.mmap for MAP_SHARED and by write paths. Must hold linux_shared.LOCK."""
        missing = [i for i in range(first, first + count) if i not in self.pages]
        if not missing:
            return True
        if not self.fs._reserve_pages(len(missing)):
            return False
        pages = linux_shared.pool.take(len(missing))
        if pages is None:
            self.fs._release_pages(len(missing))
            return False
        for index, page in zip(missing, pages):
            self.pages[index] = page
        return True

    def ensure_page(self, index):
        """Ensures a single 16 KiB page is allocated; returns True or False on ENOSPC."""
        if self._use_window:
            with linux_shared.LOCK:
                if index in self.pages:
                    return True
                return self.ensure(index, 1)
        if index in self._mem_pages:
            return True
        if not self.fs._reserve_pages(1):
            return False
        self._mem_pages[index] = bytearray(PAGE)
        return True

    def read_range(self, offset, length):
        if length <= 0:
            return b""
        out = bytearray(length)
        pos = 0
        while pos < length:
            cur = offset + pos
            pidx = cur // PAGE
            poff = cur % PAGE
            take = min(length - pos, PAGE - poff)
            if self._use_window:
                with linux_shared.LOCK:
                    phys = self.pages.get(pidx)
                    if phys is not None:
                        base = phys - linux_shared.HOST_BASE + poff
                        out[pos:pos + take] = linux_shared.window[base:base + take]
            else:
                buf = self._mem_pages.get(pidx)
                if buf is not None:
                    out[pos:pos + take] = buf[poff:poff + take]
            pos += take
        return bytes(out)

    def write_range(self, offset, data):
        """Writes data at offset; returns bytes written or -ENOSPC."""
        length = len(data)
        if length == 0:
            return 0
        view = memoryview(data)
        pos = 0
        while pos < length:
            cur = offset + pos
            pidx = cur // PAGE
            poff = cur % PAGE
            take = min(length - pos, PAGE - poff)
            if not self.ensure_page(pidx):
                return pos if pos > 0 else -ENOSPC
            if self._use_window:
                with linux_shared.LOCK:
                    phys = self.pages[pidx]
                    base = phys - linux_shared.HOST_BASE + poff
                    linux_shared.window[base:base + take] = view[pos:pos + take]
            else:
                self._mem_pages[pidx][poff:poff + take] = view[pos:pos + take]
            pos += take
        return length

    def truncate(self, new_size):
        """Zeroes partial tail and frees pages strictly beyond new_size when unmapped."""
        keep_pages = (new_size + PAGE - 1) // PAGE
        tail = new_size % PAGE
        if self._use_window:
            with linux_shared.LOCK:
                if tail:
                    last_idx = keep_pages - 1
                    phys = self.pages.get(last_idx)
                    if phys is not None:
                        base = phys - linux_shared.HOST_BASE + tail
                        linux_shared.window[base:base + (PAGE - tail)] = bytes(PAGE - tail)
                # Only return pages beyond EOF to the pool if no MAP_SHARED area maps this object.
                if self.refs == 0:
                    drop = [idx for idx in self.pages if idx >= keep_pages]
                    if drop:
                        freed = [self.pages.pop(idx) for idx in drop]
                        linux_shared.pool.give(freed)
                        self.fs._release_pages(len(freed))
                else:
                    for idx, phys in self.pages.items():
                        if idx >= keep_pages:
                            base = phys - linux_shared.HOST_BASE
                            linux_shared.window[base:base + PAGE] = bytes(PAGE)
        else:
            if tail:
                last_idx = keep_pages - 1
                buf = self._mem_pages.get(last_idx)
                if buf is not None:
                    buf[tail:] = bytes(PAGE - tail)
            drop = [idx for idx in self._mem_pages if idx >= keep_pages]
            for idx in drop:
                del self._mem_pages[idx]
            if drop:
                self.fs._release_pages(len(drop))

    def release_inode(self):
        """Called when the owning inode has nlink == 0 and open_refs == 0."""
        if self._use_window:
            with linux_shared.LOCK:
                self.held = False
                if self.refs == 0:
                    self.dispose()
                else:
                    linux_shared.pending.add(self)
        else:
            count = len(self._mem_pages)
            self._mem_pages.clear()
            if count:
                self.fs._release_pages(count)

    def dispose(self):
        count = len(self.pages)
        super().dispose()
        if count:
            self.fs._release_pages(count)


# Memfd seal flags (Linux uapi/linux/fcntl.h).
F_SEAL_SEAL, F_SEAL_SHRINK, F_SEAL_GROW, F_SEAL_WRITE, F_SEAL_FUTURE_WRITE, F_SEAL_EXEC = 1, 2, 4, 8, 16, 32
ALL_SEALS = F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_FUTURE_WRITE | F_SEAL_EXEC


class TmpNode:
    __slots__ = (
        "fs", "ino", "mode", "uid", "gid", "nlink", "size",
        "atime_ns", "mtime_ns", "ctime_ns", "birthtime_ns",
        "entries", "target", "obj", "open_refs", "seals", "rdev", "sock_path", "fifo_path",
    )

    def __init__(self, fs, ino, mode, uid=0, gid=0, target=None, name="", seals=None, rdev=0):
        now = time.time_ns()
        self.fs = fs
        self.ino = ino
        self.mode = mode
        self.uid = uid
        self.gid = gid
        self.nlink = 2 if stat.S_ISDIR(mode) else 1
        self.size = len(os.fsencode(target)) if target is not None else 0
        self.atime_ns = now
        self.mtime_ns = now
        self.ctime_ns = now
        self.birthtime_ns = now
        self.entries = {} if stat.S_ISDIR(mode) else None
        self.target = target
        self.obj = TmpObject(fs, name=name) if stat.S_ISREG(mode) else None
        self.open_refs = 0
        self.seals = seals
        self.rdev = rdev
        self.sock_path = None
        self.fifo_path = None

    def allocated_pages(self):
        return self.obj.page_count() if self.obj is not None else 0

    def stat(self):
        return TmpStat(self, self.fs.dev)

    def maybe_dispose(self):
        if self.nlink == 0 and self.open_refs == 0:
            if self.obj is not None:
                self.obj.release_inode()
                self.obj = None
            for p in (self.sock_path, self.fifo_path):
                if p is not None:
                    try:
                        os.unlink(p)
                    except OSError:
                        pass
            self.sock_path = None
            self.fifo_path = None
            self.fs._inode_disposed()


class TmpFile:
    """Open file handle backed directly by a TmpNode (supports read/write/mmap/unlinked fds)."""

    is_dir = False

    def __init__(self, fs, node):
        self.fs = fs
        self.node = node
        self.position = 0
        self._lock = threading.Lock()
        self._closed = False
        with fs._lock:
            node.open_refs += 1

    def read(self, count, offset=None):
        with self.fs._lock:
            if offset is not None:
                pos = offset
            else:
                with self._lock:
                    pos = self.position
            avail = max(0, self.node.size - pos)
            take = min(count, avail)
            data = self.node.obj.read_range(pos, take) if take > 0 else b""
            if offset is None:
                with self._lock:
                    self.position = pos + len(data)
            return data

    def read_all(self, offset, length):
        with self.fs._lock:
            avail = max(0, self.node.size - offset)
            take = min(length, avail)
            return self.node.obj.read_range(offset, take) if take > 0 else b""

    def write(self, data, offset=None, append=False):
        with self.fs._lock:
            if self.fs.read_only:
                return -EROFS
            seals = self.node.seals or 0
            if seals & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE):
                return -EPERM
            if offset is not None:
                if offset < 0:
                    return -EINVAL
                pos = offset
            else:
                with self._lock:
                    pos = self.node.size if append else self.position
            if (seals & F_SEAL_GROW) and pos + len(data) > self.node.size:
                return -EPERM
            written = self.node.obj.write_range(pos, data)
            if written < 0:
                return written
            end = pos + written
            if end > self.node.size:
                self.node.size = end
            now = time.time_ns()
            self.node.mtime_ns = now
            self.node.ctime_ns = now
            if offset is None:
                with self._lock:
                    self.position = end
            return written

    def lseek(self, offset, whence):
        with self._lock:
            if whence == 0:
                target = offset
            elif whence == 1:
                target = self.position + offset
            elif whence == 2:
                with self.fs._lock:
                    target = self.node.size + offset
            else:
                return -EINVAL
            if target < 0:
                return -EINVAL
            self.position = target
            return target

    def truncate(self, length):
        if length < 0:
            return -EINVAL
        with self.fs._lock:
            if self.fs.read_only:
                return -EROFS
            if not stat.S_ISREG(self.node.mode):
                return -EINVAL
            seals = self.node.seals or 0
            if (seals & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE)):
                return -EPERM
            if (seals & F_SEAL_SHRINK) and length < self.node.size:
                return -EPERM
            if (seals & F_SEAL_GROW) and length > self.node.size:
                return -EPERM
            if length < self.node.size:
                self.node.obj.truncate(length)
            self.node.size = length
            now = time.time_ns()
            self.node.mtime_ns = now
            self.node.ctime_ns = now
            return 0

    def fallocate(self, mode, offset, length):
        with self.fs._lock:
            if self.fs.read_only:
                return -EROFS
            if not stat.S_ISREG(self.node.mode):
                return -EOPNOTSUPP
            seals = self.node.seals or 0
            if seals & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE):
                return -EPERM
            end = offset + length
            if mode == 0 and (seals & F_SEAL_GROW) and end > self.node.size:
                return -EPERM
            first_page = offset // PAGE
            last_page = (end - 1) // PAGE
            for pidx in range(first_page, last_page + 1):
                if not self.node.obj.ensure_page(pidx):
                    return -ENOSPC
            if mode == 0 and end > self.node.size:
                self.node.size = end
            now = time.time_ns()
            self.node.mtime_ns = now
            self.node.ctime_ns = now
            return 0

    def chmod(self, mode):
        with self.fs._lock:
            if self.fs.read_only:
                return -EROFS
            self.node.mode = (self.node.mode & S_IFMT) | (mode & 0o7777)
            self.node.ctime_ns = time.time_ns()
            return 0

    def chown(self, uid, gid):
        with self.fs._lock:
            if self.fs.read_only:
                return -EROFS
            if uid != 0xFFFFFFFF:
                self.node.uid = uid & 0xFFFFFFFF
            if gid != 0xFFFFFFFF:
                self.node.gid = gid & 0xFFFFFFFF
            self.node.ctime_ns = time.time_ns()
            return 0

    def utimens(self, pairs):
        with self.fs._lock:
            if self.fs.read_only:
                return -EROFS
            self.fs._apply_utimens_node(self.node, pairs)
            return 0

    def stat(self):
        with self.fs._lock:
            return self.node.stat()

    def shared_object(self):
        if linux_shared.window is None:
            return None
        return self.node.obj

    def dup_handle(self):
        return TmpFile(self.fs, self.node)

    def reopen_fifo(self, flags):
        if self.node.fifo_path is None:
            return None
        return _open_host_fifo(self.node.fifo_path, flags)

    def close(self):
        with self._lock:
            if self._closed:
                return
            self._closed = True
        with self.fs._lock:
            self.node.open_refs -= 1
            self.node.maybe_dispose()


def _open_host_fifo(path, flags):
    acc = flags & O_ACCMODE
    hflags = (os.O_RDONLY if acc == O_RDONLY else os.O_WRONLY if acc == O_WRONLY else os.O_RDWR)
    if flags & O_NONBLOCK:
        hflags |= os.O_NONBLOCK
    hflags |= getattr(os, "O_CLOEXEC", 0)
    try:
        return os.open(path, hflags)
    except OSError as e:
        return -(e.errno or EIO)


class TmpFS:
    """In-memory POSIX tmpfs implementing the linux_fs.FS interface."""

    # Whether files keep their pages in the service's heap rather than in
    # the guest memory pool (linux_shared.window).
    heap_pages = False

    def __init__(self, max_bytes=DEFAULT_MAX_BYTES, read_only=False, magic=TMPFS_MAGIC):
        self.dev = _alloc_dev()
        self.magic = magic
        self.max_bytes = DEFAULT_MAX_BYTES if not max_bytes else max(PAGE, int(max_bytes))
        self.max_pages = self.max_bytes // PAGE
        self.read_only = bool(read_only)
        self._lock = threading.RLock()
        self._page_lock = threading.Lock()
        self._used_pages = 0
        self._next_ino = 1
        self._inode_count = 0
        self._sock_dir = None
        self.root = self._new_node(S_IFDIR | 0o1777)

    def _ensure_sock_dir(self):
        if self._sock_dir is None:
            d = tempfile.mkdtemp(prefix="nano-sock-")
            self._sock_dir = d
            atexit.register(shutil.rmtree, d, True)
        return self._sock_dir

    def _new_node(self, mode, uid=0, gid=0, target=None, name=""):
        ino = self._next_ino
        self._next_ino += 1
        self._inode_count += 1
        return TmpNode(self, ino, mode, uid=uid, gid=gid, target=target, name=name)

    def create_memfd(self, name, seals, uid=0, gid=0):
        """Creates an unlinked regular TmpNode wrapped in a TmpFile for memfd_create."""
        with self._lock:
            node = self._new_node(stat.S_IFREG | 0o777, uid=uid, gid=gid, name=f"/memfd:{name}")
            node.seals = seals
            node.nlink = 0
        return TmpFile(self, node)

    def _inode_disposed(self):
        self._inode_count = max(0, self._inode_count - 1)

    def _reserve_pages(self, count):
        with self._page_lock:
            if self._used_pages + count > self.max_pages:
                return False
            self._used_pages += count
            return True

    def _release_pages(self, count):
        with self._page_lock:
            self._used_pages = max(0, self._used_pages - count)

    def close(self):
        with self._lock:
            def drop(node):
                if node.entries is not None:
                    for child in list(node.entries.values()):
                        child.nlink = 0
                        drop(child)
                    node.entries.clear()
                node.nlink = 0
                node.maybe_dispose()
            drop(self.root)

    def _walk(self, parts):
        node = self.root
        for part in parts:
            if node.entries is None:
                return None, -ENOTDIR
            nxt = node.entries.get(part)
            if nxt is None:
                return None, -ENOENT
            node = nxt
        return node, 0

    def _parent(self, parts):
        if not parts:
            return None, None, -EINVAL
        parent, err = self._walk(parts[:-1])
        if err:
            return None, None, err
        if parent.entries is None:
            return None, None, -ENOTDIR
        return parent, parts[-1], 0

    def lstat(self, parts):
        with self._lock:
            node, err = self._walk(parts)
            return None if err else node.stat()

    def readlink(self, parts):
        with self._lock:
            node, err = self._walk(parts)
            if err:
                return err
            if not stat.S_ISLNK(node.mode):
                return -EINVAL
            return node.target

    def open(self, parts, flags, mode, must_dir):
        writing = not (flags & O_PATH) and ((flags & O_ACCMODE) != O_RDONLY or bool(flags & (O_CREAT | O_TRUNC)))
        with self._lock:
            if writing and self.read_only:
                return -EROFS
            if not parts:
                if not (flags & O_PATH) and ((flags & O_ACCMODE) != O_RDONLY or (flags & O_TRUNC)):
                    return -EISDIR
                return (None, True)
            parent, name, err = self._parent(parts)
            if err:
                return err
            node = parent.entries.get(name)
            if node is not None:
                if stat.S_ISDIR(node.mode):
                    if not (flags & O_PATH) and (flags & O_CREAT) and (flags & O_EXCL):
                        return -EEXIST
                    if not (flags & O_PATH) and ((flags & O_ACCMODE) != O_RDONLY or (flags & O_TRUNC)):
                        return -EISDIR
                    return (None, True)
                if must_dir or (flags & O_DIRECTORY):
                    return -ENOTDIR
                if stat.S_ISLNK(node.mode):
                    if flags & O_PATH:
                        return (None, False)
                    return -40  # ELOOP
                if not (flags & O_PATH) and (flags & O_CREAT) and (flags & O_EXCL):
                    return -EEXIST
                if not (flags & O_PATH) and (flags & O_TRUNC) and stat.S_ISREG(node.mode):
                    node.obj.truncate(0)
                    node.size = 0
                    now = time.time_ns()
                    node.mtime_ns = now
                    node.ctime_ns = now
                if flags & O_PATH:
                    return (TmpFile(self, node), False)
                if stat.S_ISFIFO(node.mode):
                    if node.fifo_path is None:
                        node.fifo_path = os.path.join(self._ensure_sock_dir(), f"f{node.ino}")
                        os.mkfifo(node.fifo_path, 0o600)
                    fifo_path = node.fifo_path
                elif not stat.S_ISREG(node.mode):
                    return -EOPNOTSUPP
                else:
                    return (TmpFile(self, node), False)
            else:
                fifo_path = None
            if fifo_path is None:
                # File does not exist yet
                if must_dir or (flags & O_DIRECTORY):
                    return -EISDIR if (flags & O_CREAT) and not (flags & O_PATH) else -ENOENT
                if not (flags & O_CREAT) or (flags & O_PATH):
                    return -ENOENT
                if self.read_only:
                    return -EROFS
                node = self._new_node(S_IFREG | (mode & 0o7777), name="/" + "/".join(parts))
                parent.entries[name] = node
                now = time.time_ns()
                parent.mtime_ns = now
                parent.ctime_ns = now
                return (TmpFile(self, node), False)
        # Open host FIFO outside self._lock so blocking opens don't stall TmpFS.
        fd = _open_host_fifo(fifo_path, flags)
        return fd if fd < 0 else (fd, False)

    def copy_to_fd(self, parts, dst_fd):
        with self._lock:
            node, err = self._walk(parts)
            if err:
                return err
            if stat.S_ISDIR(node.mode):
                return -EISDIR
            if not stat.S_ISREG(node.mode):
                return -EINVAL
            data = node.obj.read_range(0, node.size)
        view = memoryview(data)
        try:
            while view:
                view = view[os.write(dst_fd, view):]
            return 0
        except OSError:
            return -EIO

    def read_program(self, parts, limit):
        with self._lock:
            node, err = self._walk(parts)
            if err:
                return err
            if not stat.S_ISREG(node.mode) or not (node.mode & 0o111):
                return -EACCES
            if node.size > limit:
                return -ENOMEM
            return node.obj.read_range(0, node.size)

    def listing(self, parts):
        with self._lock:
            node, err = self._walk(parts)
            if err:
                return err
            if node.entries is None:
                return -ENOTDIR
            return {name: (child.ino, (child.mode & S_IFMT) >> 12) for name, child in node.entries.items()}

    def access(self, parts, mode, must_dir):
        with self._lock:
            node, err = self._walk(parts)
            if err:
                return err
            if must_dir and not stat.S_ISDIR(node.mode):
                return -ENOTDIR
            if (mode & os.W_OK) and self.read_only:
                return -EROFS
            if (mode & os.X_OK) and not stat.S_ISDIR(node.mode) and not (node.mode & 0o111):
                return -EACCES
            return 0

    def mkdir(self, parts, mode):
        with self._lock:
            if not parts:
                return -EEXIST
            parent, name, err = self._parent(parts)
            if err:
                return err
            if name in parent.entries:
                return -EEXIST
            if self.read_only:
                return -EROFS
            child = self._new_node(S_IFDIR | (mode & 0o7777))
            parent.entries[name] = child
            parent.nlink += 1
            now = time.time_ns()
            parent.mtime_ns = now
            parent.ctime_ns = now
            return 0

    def symlink(self, target, parts):
        with self._lock:
            if self.read_only:
                return -EROFS
            if not parts:
                return -EEXIST
            parent, name, err = self._parent(parts)
            if err:
                return err
            if name in parent.entries:
                return -EEXIST
            child = self._new_node(S_IFLNK | 0o777, target=target)
            parent.entries[name] = child
            now = time.time_ns()
            parent.mtime_ns = now
            parent.ctime_ns = now
            return 0

    def link(self, old_parts, new_parts):
        with self._lock:
            if self.read_only:
                return -EROFS
            old_node, err = self._walk(old_parts)
            if err:
                return err
            if stat.S_ISDIR(old_node.mode):
                return -EPERM
            parent, name, err = self._parent(new_parts)
            if err:
                return err
            if name in parent.entries:
                return -EEXIST
            parent.entries[name] = old_node
            old_node.nlink += 1
            now = time.time_ns()
            old_node.ctime_ns = now
            parent.mtime_ns = now
            parent.ctime_ns = now
            return 0

    def mknod(self, parts, kind, permissions, rdev=0):
        with self._lock:
            if self.read_only:
                return -EROFS
            if kind not in (0, S_IFREG, S_IFIFO, stat.S_IFCHR):
                return -EPERM
            parent, name, err = self._parent(parts)
            if err:
                return err
            if name in parent.entries:
                return -EEXIST
            file_type = S_IFREG if kind in (0, S_IFREG) else kind
            child = self._new_node(file_type | (permissions & 0o7777), name="/" + "/".join(parts))
            child.rdev = rdev
            if file_type == S_IFIFO:
                child.fifo_path = os.path.join(self._ensure_sock_dir(), f"f{child.ino}")
                os.mkfifo(child.fifo_path, 0o600)
            parent.entries[name] = child
            now = time.time_ns()
            parent.mtime_ns = now
            parent.ctime_ns = now
            return 0

    def unlink(self, parts, rmdir):
        with self._lock:
            if self.read_only:
                return -EROFS
            if not parts:
                return -EBUSY
            parent, name, err = self._parent(parts)
            if err:
                return err
            node = parent.entries.get(name)
            if node is None:
                return -ENOENT
            if rmdir:
                if not stat.S_ISDIR(node.mode):
                    return -ENOTDIR
                if node.entries:
                    return -ENOTEMPTY
                del parent.entries[name]
                parent.nlink = max(2, parent.nlink - 1)
                node.nlink = 0
                node.maybe_dispose()
            else:
                if stat.S_ISDIR(node.mode):
                    return -EISDIR
                del parent.entries[name]
                node.nlink = max(0, node.nlink - 1)
                node.ctime_ns = time.time_ns()
                node.maybe_dispose()
            now = time.time_ns()
            parent.mtime_ns = now
            parent.ctime_ns = now
            return 0

    def rename(self, old_parts, new_parts):
        with self._lock:
            if self.read_only:
                return -EROFS
            if not old_parts or not new_parts:
                return -EBUSY
            if old_parts == new_parts:
                _, err = self._walk(old_parts)
                return err
            old_parent, old_name, err = self._parent(old_parts)
            if err:
                return err
            src = old_parent.entries.get(old_name)
            if src is None:
                return -ENOENT
            # Cannot move a directory into its own subtree.
            if stat.S_ISDIR(src.mode) and len(new_parts) > len(old_parts) and new_parts[:len(old_parts)] == old_parts:
                return -EINVAL
            new_parent, new_name, err = self._parent(new_parts)
            if err:
                return err
            dst = new_parent.entries.get(new_name)
            if dst is src:
                return 0
            if dst is not None:
                if stat.S_ISDIR(src.mode) and not stat.S_ISDIR(dst.mode):
                    return -ENOTDIR
                if not stat.S_ISDIR(src.mode) and stat.S_ISDIR(dst.mode):
                    return -EISDIR
                if stat.S_ISDIR(dst.mode) and dst.entries:
                    return -ENOTEMPTY
            del old_parent.entries[old_name]
            if stat.S_ISDIR(src.mode):
                old_parent.nlink = max(2, old_parent.nlink - 1)
            if dst is not None:
                if stat.S_ISDIR(dst.mode):
                    new_parent.nlink = max(2, new_parent.nlink - 1)
                    dst.nlink = 0
                else:
                    dst.nlink = max(0, dst.nlink - 1)
                dst.maybe_dispose()
            new_parent.entries[new_name] = src
            if stat.S_ISDIR(src.mode):
                new_parent.nlink += 1
            now = time.time_ns()
            src.ctime_ns = now
            old_parent.mtime_ns = now
            old_parent.ctime_ns = now
            new_parent.mtime_ns = now
            new_parent.ctime_ns = now
            return 0

    def chmod(self, parts, mode):
        with self._lock:
            if self.read_only:
                return -EROFS
            node, err = self._walk(parts)
            if err:
                return err
            if stat.S_ISLNK(node.mode):
                return -EOPNOTSUPP
            node.mode = (node.mode & S_IFMT) | (mode & 0o7777)
            node.ctime_ns = time.time_ns()
            return 0

    def chown(self, parts, uid, gid):
        with self._lock:
            if self.read_only:
                return -EROFS
            node, err = self._walk(parts)
            if err:
                return err
            if uid != 0xFFFFFFFF:
                node.uid = uid & 0xFFFFFFFF
            if gid != 0xFFFFFFFF:
                node.gid = gid & 0xFFFFFFFF
            node.ctime_ns = time.time_ns()
            return 0

    def _apply_utimens_node(self, node, pairs):
        now_ns = time.time_ns()
        if all(ns == UTIME_OMIT for _, ns in pairs):
            return
        (asec, ansec), (msec, mnsec) = pairs
        if ansec == UTIME_NOW:
            node.atime_ns = now_ns
        elif ansec != UTIME_OMIT:
            node.atime_ns = asec * 1_000_000_000 + ansec
        if mnsec == UTIME_NOW:
            node.mtime_ns = now_ns
        elif mnsec != UTIME_OMIT:
            node.mtime_ns = msec * 1_000_000_000 + mnsec
        node.ctime_ns = now_ns

    def utimens(self, parts, pairs):
        with self._lock:
            if self.read_only:
                return -EROFS
            node, err = self._walk(parts)
            if err:
                return err
            self._apply_utimens_node(node, pairs)
            return 0

    def statfs(self, parts):
        with self._page_lock:
            used = self._used_pages
        free = max(0, self.max_pages - used)
        max_inodes = max(65536, self.max_pages)
        with self._lock:
            inodes = self._inode_count
        return TmpStatVFS(self.max_pages, free, max_inodes, max(0, max_inodes - inodes), magic=self.magic)

    def unix_path(self, parts, binding=False):
        with self._lock:
            if binding:
                if self.read_only:
                    return -EROFS
                parent, name, err = self._parent(parts)
                if err:
                    return err
                if name in parent.entries:
                    return -EADDRINUSE
                node = self._new_node(S_IFSOCK | 0o777)
                node.sock_path = os.path.join(self._ensure_sock_dir(), f"s{node.ino}")
                parent.entries[name] = node
                now = time.time_ns()
                parent.mtime_ns = now
                parent.ctime_ns = now
                return node.sock_path
            node, err = self._walk(parts)
            if err:
                return err
            if not stat.S_ISSOCK(node.mode) or not node.sock_path:
                return -ECONNREFUSED
            return node.sock_path

    def host_root(self):
        return None


_cg2_lock = threading.Lock()
_cg2_mounts = weakref.WeakSet()
cgroup2_resolve_pid = None  # callback(val: int) -> (global_tgid, pid_ns) or (None, None)
cgroup2_notify = None       # callback(path_str: str, mask: int)


def cgroup2_process_fork(parent_tgid, child_tgid):
    with _cg2_lock:
        mounts = list(_cg2_mounts)
    for cg in mounts:
        cg._on_fork(parent_tgid, child_tgid)


def cgroup2_process_exit(tgid):
    with _cg2_lock:
        mounts = list(_cg2_mounts)
    for cg in mounts:
        cg._on_exit(tgid)


class _CgroupProcsFile(TmpFile):
    """TmpFile wrapper for cgroup.procs / cgroup.threads that tracks live PIDs."""

    def __init__(self, fs, node, dir_ino):
        super().__init__(fs, node)
        self._dir_ino = dir_ino

    def dup_handle(self):
        return _CgroupProcsFile(self.fs, self.node, self._dir_ino)

    def write(self, data, offset=None, append=False):
        if self.fs.read_only:
            return -EROFS
        text = data.decode("ascii", errors="ignore").strip()
        if text:
            for tok in text.split():
                try:
                    val = int(tok)
                except ValueError:
                    continue
                if cgroup2_resolve_pid is not None:
                    tgid, pid_ns = cgroup2_resolve_pid(val)
                    if tgid is not None:
                        self.fs._move_tgid(tgid, self._dir_ino, pid_ns)
                        continue
                # Fallback if callback not wired (e.g. unit tests)
                return super().write(data, offset, append=append)
        return len(data)


class _CgroupControlFile(TmpFile):
    """TmpFile wrapper for cgroup v2 control files (kernfs replaces value on write)."""

    def dup_handle(self):
        return _CgroupControlFile(self.fs, self.node)

    def write(self, data, offset=None, append=False):
        if self.fs.read_only:
            return -EROFS
        with self.fs._lock:
            Cgroup2FS._set_file_bytes(self.node, bytes(data))
        return len(data)


class Cgroup2FS(TmpFS):
    """Synthetic cgroup v2 filesystem with live PID tracking and cgroup.events inotify."""

    # Hundreds of cgroups of ~40 small files mustn't eat guest memory.
    heap_pages = True

    CONTROL_FILES = {
        "cgroup.controllers": b"cpuset cpu io memory pids\n",
        "cgroup.subtree_control": b"",
        "cgroup.procs": b"",
        "cgroup.threads": b"",
        "cgroup.events": b"populated 0\nfrozen 0\n",
        "cgroup.stat": b"nr_descendants 0\nnr_dying_descendants 0\n",
        "cgroup.type": b"domain\n",
        "cgroup.freeze": b"0\n",
        "cgroup.kill": b"",
        "cgroup.max.depth": b"max\n",
        "cgroup.max.descendants": b"max\n",
        "cpuset.cpus": b"0\n",
        "cpuset.cpus.effective": b"0\n",
        "cpuset.cpus.partition": b"member\n",
        "cpuset.mems": b"0\n",
        "cpuset.mems.effective": b"0\n",
        "cpu.weight": b"100\n",
        "cpu.weight.nice": b"0\n",
        "cpu.max": b"max 100000\n",
        "cpu.stat": b"usage_usec 0\nuser_usec 0\nsystem_usec 0\n",
        "memory.current": b"0\n",
        "memory.min": b"0\n",
        "memory.low": b"0\n",
        "memory.high": b"max\n",
        "memory.max": b"max\n",
        "memory.oom.group": b"0\n",
        "memory.swap.current": b"0\n",
        "memory.swap.max": b"max\n",
        "memory.events": b"low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\n",
        "memory.stat": b"anon 0\nfile 0\n",
        "pids.current": b"0\n",
        "pids.max": b"max\n",
        "io.weight": b"default 100\n",
        "io.max": b"",
        "io.stat": b"",
    }

    def __init__(self, read_only=False):
        # Control files take no space on Linux, and kind's node creates
        # hundreds of cgroups of ~40 files each, a heap page apiece here. A
        # cap would leave new cgroups' files reading as NULs.
        super().__init__(max_bytes=1 << 40, read_only=read_only, magic=CGROUP2_SUPER_MAGIC)
        self._dir_pids = {}       # dir_ino -> set[global_tgid]
        self._dir_meta = {}       # dir_ino -> (dir_node, rel_parts_tuple, parent_ino_or_None)
        self._dir_populated = {}  # dir_ino -> int (0 or 1)
        self._tgid_dir = {}       # global_tgid -> dir_ino
        self._pid_ns = None
        self._register_dir(self.root, (), None)
        self._populate_dir(self.root, [])
        with _cg2_lock:
            _cg2_mounts.add(self)

    def _register_dir(self, node, rel_parts, parent_ino):
        self._dir_pids[node.ino] = set()
        self._dir_meta[node.ino] = (node, tuple(rel_parts), parent_ino)
        self._dir_populated[node.ino] = 0

    def _populate_dir(self, node, parts):
        for fname, content in self.CONTROL_FILES.items():
            if fname in node.entries:
                continue
            child = self._new_node(stat.S_IFREG | 0o644, name="/" + "/".join(parts + [fname]))
            if content and child.obj.write_range(0, content) == len(content):
                child.size = len(content)
            node.entries[fname] = child

    @staticmethod
    def _set_file_bytes(node, data):
        node.obj.truncate(0)
        written = node.obj.write_range(0, data) if data else 0
        node.size = max(0, written)
        now = time.time_ns()
        node.mtime_ns = now
        node.ctime_ns = now

    def _subtree_has_pids_locked(self, dir_ino):
        if self._dir_pids.get(dir_ino):
            return True
        meta = self._dir_meta.get(dir_ino)
        if meta is None:
            return False
        dnode = meta[0]
        for child in dnode.entries.values():
            if stat.S_ISDIR(child.mode) and self._subtree_has_pids_locked(child.ino):
                return True
        return False

    def _refresh_dir_locked(self, dir_ino, events_to_notify):
        meta = self._dir_meta.get(dir_ino)
        if meta is None:
            return
        dnode, rel_parts, _ = meta
        pids = self._dir_pids.get(dir_ino, set())
        pns = self._pid_ns
        local_pids = []
        for tgid in sorted(pids):
            lp = pns.to_local(tgid) if pns is not None else tgid
            if lp is not None and lp > 0:
                local_pids.append(lp)
        procs_bytes = ("\n".join(str(p) for p in local_pids) + "\n").encode() if local_pids else b""
        procs_node = dnode.entries.get("cgroup.procs")
        if procs_node is not None:
            self._set_file_bytes(procs_node, procs_bytes)
        threads_node = dnode.entries.get("cgroup.threads")
        if threads_node is not None:
            self._set_file_bytes(threads_node, procs_bytes)
        pids_cur = dnode.entries.get("pids.current")
        if pids_cur is not None:
            self._set_file_bytes(pids_cur, f"{len(local_pids)}\n".encode())
        # Refresh populated state for this dir and all ancestors
        cur_ino = dir_ino
        while cur_ino is not None:
            cmeta = self._dir_meta.get(cur_ino)
            if cmeta is None:
                break
            cdnode, crel, parent_ino = cmeta
            pop = 1 if self._subtree_has_pids_locked(cur_ino) else 0
            old_pop = self._dir_populated.get(cur_ino, 0)
            if pop != old_pop:
                self._dir_populated[cur_ino] = pop
                ev_node = cdnode.entries.get("cgroup.events")
                if ev_node is not None:
                    self._set_file_bytes(ev_node, f"populated {pop}\nfrozen 0\n".encode())
                ev_path = "/sys/fs/cgroup" + ("/" + "/".join(crel) if crel else "") + "/cgroup.events"
                events_to_notify.append(ev_path)
            cur_ino = parent_ino

    def _move_tgid(self, tgid, new_dir_ino, pid_ns=None):
        notify = []
        with self._lock:
            if pid_ns is not None:
                self._pid_ns = pid_ns
            if new_dir_ino not in self._dir_meta:
                return
            old_dir_ino = self._tgid_dir.get(tgid)
            if old_dir_ino == new_dir_ino:
                return
            if old_dir_ino is not None and old_dir_ino in self._dir_pids:
                self._dir_pids[old_dir_ino].discard(tgid)
            self._dir_pids.setdefault(new_dir_ino, set()).add(tgid)
            self._tgid_dir[tgid] = new_dir_ino
            if old_dir_ino is not None:
                self._refresh_dir_locked(old_dir_ino, notify)
            self._refresh_dir_locked(new_dir_ino, notify)
        if cgroup2_notify is not None:
            for ev_path in notify:
                cgroup2_notify(ev_path, 0x2)  # IN_MODIFY

    def _on_fork(self, parent_tgid, child_tgid):
        notify = []
        with self._lock:
            dir_ino = self._tgid_dir.get(parent_tgid)
            if dir_ino is None or dir_ino not in self._dir_meta:
                return
            self._dir_pids.setdefault(dir_ino, set()).add(child_tgid)
            self._tgid_dir[child_tgid] = dir_ino
            self._refresh_dir_locked(dir_ino, notify)
        if cgroup2_notify is not None:
            for ev_path in notify:
                cgroup2_notify(ev_path, 0x2)

    def _on_exit(self, tgid):
        notify = []
        with self._lock:
            dir_ino = self._tgid_dir.pop(tgid, None)
            if dir_ino is None:
                return
            if dir_ino in self._dir_pids:
                self._dir_pids[dir_ino].discard(tgid)
            self._refresh_dir_locked(dir_ino, notify)
        if cgroup2_notify is not None:
            for ev_path in notify:
                cgroup2_notify(ev_path, 0x2)

    def open(self, parts, flags, mode, must_dir):
        res = super().open(parts, flags, mode, must_dir)
        if isinstance(res, tuple) and isinstance(res[0], TmpFile) and parts:
            tf = res[0]
            if parts[-1] in ("cgroup.procs", "cgroup.threads"):
                with self._lock:
                    parent, _, err = self._parent(parts)
                    if not err and parent is not None and parent.ino in self._dir_meta:
                        cf = _CgroupProcsFile(self, tf.node, parent.ino)
                        tf.close()
                        return (cf, False)
            elif parts[-1] in self.CONTROL_FILES:
                cf = _CgroupControlFile(self, tf.node)
                tf.close()
                return (cf, False)
        return res

    def mkdir(self, parts, mode):
        res = super().mkdir(parts, mode)
        if res == 0:
            with self._lock:
                node, err = self._walk(parts)
                if not err and node is not None and stat.S_ISDIR(node.mode):
                    parent, _, perr = self._parent(parts)
                    p_ino = parent.ino if (not perr and parent is not None) else None
                    self._register_dir(node, parts, p_ino)
                    self._populate_dir(node, parts)
        return res

    def unlink(self, parts, rmdir):
        if rmdir:
            with self._lock:
                if self.read_only:
                    return -EROFS
                if not parts:
                    return -EBUSY
                parent, name, err = self._parent(parts)
                if err:
                    return err
                node = parent.entries.get(name)
                if node is None:
                    return -ENOENT
                if not stat.S_ISDIR(node.mode):
                    return -ENOTDIR
                # Reject rmdir if there are child cgroup subdirectories or live PIDs.
                for child in node.entries.values():
                    if stat.S_ISDIR(child.mode):
                        return -EBUSY
                if self._dir_pids.get(node.ino):
                    return -EBUSY
                self._dir_pids.pop(node.ino, None)
                self._dir_meta.pop(node.ino, None)
                self._dir_populated.pop(node.ino, None)
                for cname, child in list(node.entries.items()):
                    child.nlink = 0
                    child.maybe_dispose()
                    del node.entries[cname]
        return super().unlink(parts, rmdir)

    def host_root(self):
        return None


def make_sysfs(read_only=False):
    """Creates a synthetic sysfs populated with /sys/devices/system/cpu and node topology."""
    sysfs = TmpFS(max_bytes=16 << 20, read_only=False, magic=SYSFS_MAGIC)
    for subdir in (
        ["fs"], ["fs", "cgroup"], ["kernel"], ["class"], ["class", "net"], ["block"],
        ["devices"], ["devices", "system"], ["devices", "system", "cpu"],
        ["devices", "system", "cpu", "cpu0"],
        ["devices", "system", "cpu", "cpu0", "topology"],
        ["devices", "system", "node"], ["devices", "system", "node", "node0"],
    ):
        sysfs.mkdir(subdir, 0o755)
    sysfs.symlink("../../cpu/cpu0", ["devices", "system", "node", "node0", "cpu0"])
    files = {
        ("devices", "system", "cpu", "online"): b"0\n",
        ("devices", "system", "cpu", "possible"): b"0\n",
        ("devices", "system", "cpu", "present"): b"0\n",
        ("devices", "system", "cpu", "cpu0", "online"): b"1\n",
        ("devices", "system", "cpu", "cpu0", "topology", "physical_package_id"): b"0\n",
        ("devices", "system", "cpu", "cpu0", "topology", "core_id"): b"0\n",
        ("devices", "system", "cpu", "cpu0", "topology", "core_siblings_list"): b"0\n",
        ("devices", "system", "cpu", "cpu0", "topology", "thread_siblings_list"): b"0\n",
        ("devices", "system", "node", "online"): b"0\n",
        ("devices", "system", "node", "possible"): b"0\n",
        ("devices", "system", "node", "node0", "cpulist"): b"0\n",
    }
    for path_tuple, data in files.items():
        res = sysfs.open(list(path_tuple), O_CREAT | O_WRONLY, 0o444, False)
        if isinstance(res, tuple) and hasattr(res[0], "write"):
            res[0].write(data)
            res[0].close()
    if read_only:
        sysfs.read_only = True
    return sysfs
