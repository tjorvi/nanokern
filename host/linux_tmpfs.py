"""In-memory POSIX filesystem (tmpfs) backed by 16 KiB pages.

When running inside the Linux service (linux_shared.window is initialized),
regular file data lives directly in 16 KiB pages from linux_shared.pool via
TmpObject(linux_shared.Object). That gives zero-copy MAP_SHARED coherence
between read/write syscalls and shared memory mappings, and returns freed
pages directly to the pool.

Outside the VM (e.g. unit tests where linux_shared.window is None), regular
files fall back to sparse 16 KiB bytearrays with identical semantics.
"""
import os
import stat
import threading
import time

import linux_shared

PAGE = linux_shared.PAGE  # 16384
DEFAULT_MAX_BYTES = 256 << 20  # 256 MiB default cap per tmpfs mount.
TMPFS_MAGIC = 0x01021994
CGROUP2_SUPER_MAGIC = 0x63677270
SYSFS_MAGIC = 0x62656572
MQUEUE_MAGIC = 0x19800202

EPERM, ENOENT, EIO, EACCES, EBUSY, EEXIST, EXDEV = 1, 2, 5, 13, 16, 17, 18
ENOTDIR, EISDIR, EINVAL, ENOSPC, EROFS, ENOTEMPTY, EOPNOTSUPP, ENOMEM = 20, 21, 22, 28, 30, 39, 95, 12

O_ACCMODE, O_RDONLY, O_WRONLY, O_RDWR = 3, 0, 1, 2
O_CREAT, O_EXCL, O_TRUNC, O_APPEND = 0o100, 0o200, 0o1000, 0o2000
O_DIRECTORY, O_NOFOLLOW, O_PATH = 0o40000, 0o100000, 0o10000000

UTIME_NOW, UTIME_OMIT = (1 << 30) - 1, (1 << 30) - 2
S_IFMT, S_IFIFO, S_IFREG, S_IFDIR, S_IFLNK = 0o170000, 0o010000, 0o100000, 0o040000, 0o120000

_dev_lock = threading.Lock()
_next_dev = 0x7F000001


def _alloc_dev():
    global _next_dev
    with _dev_lock:
        dev = _next_dev
        _next_dev += 1
        return dev


def parse_size(spec):
    """Parses a size string like '', '64M', '1G', '512K', '1048576' into bytes."""
    if not spec:
        return DEFAULT_MAX_BYTES
    s = spec.strip()
    if s.startswith("size="):
        s = s[5:]
    if not s:
        return DEFAULT_MAX_BYTES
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
        return linux_shared.window is not None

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
        "entries", "target", "obj", "open_refs", "seals", "rdev",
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

    def allocated_pages(self):
        return self.obj.page_count() if self.obj is not None else 0

    def stat(self):
        return TmpStat(self, self.fs.dev)

    def maybe_dispose(self):
        if self.nlink == 0 and self.open_refs == 0:
            if self.obj is not None:
                self.obj.release_inode()
                self.obj = None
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

    def close(self):
        with self._lock:
            if self._closed:
                return
            self._closed = True
        with self.fs._lock:
            self.node.open_refs -= 1
            self.node.maybe_dispose()


class TmpFS:
    """In-memory POSIX tmpfs implementing the linux_fs.FS interface."""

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
        self.root = self._new_node(S_IFDIR | 0o1777)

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
                if not stat.S_ISREG(node.mode):
                    return -EOPNOTSUPP
                return (TmpFile(self, node), False)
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
        return -EOPNOTSUPP if binding else -ENOENT

    def host_root(self):
        return None


class Cgroup2FS(TmpFS):
    """Minimal synthetic cgroup v2 filesystem for container runtimes."""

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
        super().__init__(max_bytes=16 << 20, read_only=read_only, magic=CGROUP2_SUPER_MAGIC)
        self._populate_dir(self.root, [])

    def _populate_dir(self, node, parts):
        for fname, content in self.CONTROL_FILES.items():
            if fname in node.entries:
                continue
            child = self._new_node(stat.S_IFREG | 0o644, name="/" + "/".join(parts + [fname]))
            if content:
                child.obj.write_range(0, content)
                child.size = len(content)
            node.entries[fname] = child

    def mkdir(self, parts, mode):
        res = super().mkdir(parts, mode)
        if res == 0:
            with self._lock:
                node, err = self._walk(parts)
                if not err and node is not None and stat.S_ISDIR(node.mode):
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
                # Only reject rmdir if there are child cgroup subdirectories.
                for child in node.entries.values():
                    if stat.S_ISDIR(child.mode):
                        return -EBUSY
                for cname, child in list(node.entries.items()):
                    child.nlink = 0
                    child.maybe_dispose()
                    del node.entries[cname]
        return super().unlink(parts, rmdir)

    def unix_path(self, parts, binding=False):
        return -EOPNOTSUPP if binding else -ENOENT

    def host_root(self):
        return None
