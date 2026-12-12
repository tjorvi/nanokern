"""Persistent POSIX filesystem backed by SQLite metadata and a 16 KiB-page sparse data file.

A volume lives in a host directory containing:
  - meta.sqlite: SQLite database (WAL mode, exclusive locking) storing inodes,
    directory entries, per-page file extents, and the free page list.
  - data.img: raw sparse file of 16 KiB pages. Freed pages are returned to the
    host filesystem via fcntl(F_PUNCHHOLE) on APFS so disk usage shrinks as
    files are truncated or deleted.

When running inside the Linux service (linux_shared.window is initialized),
MAP_SHARED mappings use DiskObject(linux_shared.Object) backed by 16 KiB pages
in linux_shared.pool, staying coherent with read/write/ftruncate and flushing
back to data.img on fsync, msync, unmap, and clean VM shutdown.
"""
import atexit
import fcntl
import heapq
import os
import shutil
import sqlite3
import stat
import struct
import tempfile
import threading
import time

import linux_shared

PAGE = linux_shared.PAGE  # 16384
VOLUME_VERSION = 1
EXT4_SUPER_MAGIC = 0xEF53

F_FULLFSYNC = getattr(fcntl, "F_FULLFSYNC", 51)
F_PUNCHHOLE = 99
PUNCHHOLE_STRUCT = struct.Struct("<IIqq")  # fp_flags, reserved, fp_offset, fp_length

EPERM, ENOENT, EIO, EACCES, EBUSY, EEXIST, EXDEV = 1, 2, 5, 13, 16, 17, 18
ENOTDIR, EISDIR, EINVAL, ENOSPC, EROFS, ENOTEMPTY, EOPNOTSUPP, ENOMEM = 20, 21, 22, 28, 30, 39, 95, 12
EADDRINUSE, ECONNREFUSED = 98, 111

O_ACCMODE, O_RDONLY, O_WRONLY, O_RDWR = 3, 0, 1, 2
O_CREAT, O_EXCL, O_TRUNC, O_APPEND, O_NONBLOCK = 0o100, 0o200, 0o1000, 0o2000, 0o4000
O_DIRECTORY, O_NOFOLLOW, O_PATH = 0o40000, 0o100000, 0o10000000

UTIME_NOW, UTIME_OMIT = (1 << 30) - 1, (1 << 30) - 2
S_IFMT, S_IFIFO, S_IFREG, S_IFDIR, S_IFLNK, S_IFSOCK = 0o170000, 0o010000, 0o100000, 0o040000, 0o120000, 0o140000

_dev_lock = threading.Lock()
_next_dev = 0x7E000001


def _alloc_dev():
    global _next_dev
    with _dev_lock:
        dev = _next_dev
        _next_dev += 1
        return dev


def _full_fsync(fd):
    """Flushes file data to stable storage (F_FULLFSYNC on macOS, os.fsync fallback)."""
    try:
        fcntl.fcntl(fd, F_FULLFSYNC)
    except OSError:
        try:
            os.fsync(fd)
        except OSError:
            pass


def _punch_pages(fd, dev_pages):
    """Returns freed 16 KiB dev_pages to the host OS via F_PUNCHHOLE."""
    if not dev_pages:
        return
    sorted_pages = sorted(set(dev_pages))
    start = sorted_pages[0]
    count = 1
    runs = []
    for p in sorted_pages[1:]:
        if p == start + count:
            count += 1
        else:
            runs.append((start, count))
            start = p
            count = 1
    runs.append((start, count))
    for rstart, rcount in runs:
        try:
            fcntl.fcntl(fd, F_PUNCHHOLE, PUNCHHOLE_STRUCT.pack(0, 0, rstart * PAGE, rcount * PAGE))
        except OSError:
            # Underlying host FS may not support F_PUNCHHOLE; ignore gracefully.
            return


class DiskStat:
    """stat_result-compatible object for DiskFS nodes."""
    __slots__ = (
        "st_mode", "st_ino", "st_dev", "st_nlink", "st_uid", "st_gid",
        "st_size", "st_atime", "st_mtime", "st_ctime",
        "st_atime_ns", "st_mtime_ns", "st_ctime_ns", "st_birthtime_ns",
        "st_blocks", "st_blksize", "st_rdev", "guest_uid", "guest_gid",
    )

    def __init__(self, node, dev, block_pages):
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
        self.st_blocks = (block_pages * PAGE) // 512
        self.st_blksize = PAGE
        self.st_rdev = 0


class DiskStatVFS:
    """statvfs-compatible object for DiskFS mounts."""
    __slots__ = ("f_type", "f_frsize", "f_blocks", "f_bfree", "f_bavail", "f_files", "f_ffree")

    def __init__(self, total_pages, free_pages, total_inodes, free_inodes):
        self.f_type = EXT4_SUPER_MAGIC
        self.f_frsize = PAGE
        self.f_blocks = total_pages
        self.f_bfree = free_pages
        self.f_bavail = free_pages
        self.f_files = total_inodes
        self.f_ffree = free_inodes


class DiskObject(linux_shared.Object):
    """Shared-window page backing for a MAP_SHARED DiskFS regular file.

    Locking invariant: every method that acquires DiskFS._lock is called with
    linux_shared.LOCK already held (or acquires linux_shared.LOCK first).
    """

    def __init__(self, fs, node, name=""):
        super().__init__()
        self.fs = fs
        self.node = node
        self.name = name

    def fill(self, index):
        """Loads file page `index` from data.img into the freshly allocated window page.
        Called under linux_shared.LOCK from Object.ensure()."""
        with self.fs._lock:
            extents = self.fs._ensure_extents(self.node)
            dev_page = extents.get(index)
            if dev_page is None:
                return  # Sparse hole: fresh pool page is already zeroed.
            data = os.pread(self.fs._data_fd, PAGE, dev_page * PAGE)
        if data:
            offset = self.pages[index] - linux_shared.HOST_BASE
            linux_shared.window[offset:offset + len(data)] = data

    def flush(self):
        """Writes back mapped window pages up to node.size into data.img and commits
        any newly allocated extents. Called under linux_shared.LOCK."""
        with self.fs._lock:
            if self.fs.read_only or self.fs._closed:
                return
            size = self.node.size
            if size <= 0 or not self.pages:
                return
            extents = self.fs._ensure_extents(self.node)
            new_extents = []
            for file_page, phys in sorted(self.pages.items()):
                length = min(PAGE, size - file_page * PAGE)
                if length <= 0:
                    break
                base = phys - linux_shared.HOST_BASE
                data = linux_shared.window[base:base + length]
                dev_page = extents.get(file_page)
                if dev_page is not None:
                    existing = os.pread(self.fs._data_fd, length, dev_page * PAGE)
                    if existing != data:
                        os.pwrite(self.fs._data_fd, data, dev_page * PAGE)
                elif any(data):
                    dev_page = self.fs._alloc_page_locked()
                    if dev_page is None:
                        continue  # Out of space; keep data in window pages.
                    page_bytes = data if length == PAGE else data + bytes(PAGE - length)
                    os.pwrite(self.fs._data_fd, page_bytes, dev_page * PAGE)
                    extents[file_page] = dev_page
                    new_extents.append((self.node.ino, file_page, dev_page))
            if new_extents:
                self.fs._begin()
                try:
                    self.fs._cur.executemany(
                        "INSERT OR REPLACE INTO extents (ino, file_page, dev_page) VALUES (?, ?, ?)",
                        new_extents,
                    )
                    self.fs._persist_alloc_state_locked()
                    self.fs._commit()
                except Exception:
                    self.fs._rollback()
                    raise

    def dispose(self):
        """Called under linux_shared.LOCK when refs == 0 and not held."""
        self.flush()
        with self.fs._lock:
            if self.node.obj is self:
                self.node.obj = None
            self.fs._active_objects.pop(self.node.ino, None)
            self.node.maybe_dispose_locked()
        super().dispose()


class DiskNode:
    """In-memory handle for a live/cached inode."""
    __slots__ = (
        "fs", "ino", "mode", "uid", "gid", "nlink", "size",
        "atime_ns", "mtime_ns", "ctime_ns", "birthtime_ns",
        "target", "extents", "open_refs", "obj",
    )

    def __init__(self, fs, row):
        (self.ino, self.mode, self.uid, self.gid, self.nlink, self.size,
         self.atime_ns, self.mtime_ns, self.ctime_ns, self.birthtime_ns,
         target_blob) = row
        self.fs = fs
        self.target = os.fsdecode(target_blob) if target_blob is not None else None
        self.extents = None  # Lazily loaded dict[file_page -> dev_page] for S_ISREG.
        self.open_refs = 0
        self.obj = None

    def maybe_dispose_locked(self):
        """Must be called with self.fs._lock held."""
        if self.nlink == 0 and self.open_refs == 0 and self.obj is None:
            self.fs._destroy_inode_locked(self)


class DiskFile:
    """Open regular-file handle backed by a DiskNode."""

    is_dir = False

    def __init__(self, fs, node, path=""):
        self.fs = fs
        self.node = node
        self.path = path
        self.position = 0
        self._lock = threading.Lock()
        self._closed = False
        with fs._lock:
            node.open_refs += 1

    def read(self, count, offset=None):
        with linux_shared.LOCK, self.fs._lock:
            if offset is not None:
                pos = offset
            else:
                with self._lock:
                    pos = self.position
            avail = max(0, self.node.size - pos)
            take = min(count, avail)
            data = self.fs._read_range_locked(self.node, pos, take) if take > 0 else b""
            if offset is None:
                with self._lock:
                    self.position = pos + len(data)
            return data

    def read_all(self, offset, length):
        with linux_shared.LOCK, self.fs._lock:
            avail = max(0, self.node.size - offset)
            take = min(length, avail)
            return self.fs._read_range_locked(self.node, offset, take) if take > 0 else b""

    def write(self, data, offset=None, append=False):
        with linux_shared.LOCK, self.fs._lock:
            if self.fs.read_only:
                return -EROFS
            if offset is not None:
                if offset < 0:
                    return -EINVAL
                pos = offset
            else:
                with self._lock:
                    pos = self.node.size if append else self.position
            written, new_extents = self.fs._write_range_data_locked(self.node, pos, data)
            if written < 0:
                return written
            end = pos + written
            now = time.time_ns()
            if end > self.node.size:
                self.node.size = end
            self.node.mtime_ns = now
            self.node.ctime_ns = now
            self.fs._begin()
            try:
                if new_extents:
                    self.fs._cur.executemany(
                        "INSERT OR REPLACE INTO extents (ino, file_page, dev_page) VALUES (?, ?, ?)",
                        new_extents,
                    )
                    self.fs._persist_alloc_state_locked()
                self.fs._persist_inode_locked(self.node)
                self.fs._commit()
            except Exception:
                self.fs._rollback()
                raise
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
        with linux_shared.LOCK, self.fs._lock:
            if self.fs.read_only:
                return -EROFS
            if not stat.S_ISREG(self.node.mode):
                return -EINVAL
            return self.fs._truncate_node_locked(self.node, length)

    def fallocate(self, mode, offset, length):
        with linux_shared.LOCK, self.fs._lock:
            if self.fs.read_only:
                return -EROFS
            if not stat.S_ISREG(self.node.mode):
                return -EOPNOTSUPP
            end = offset + length
            first_page = offset // PAGE
            last_page = (end - 1) // PAGE
            extents = self.fs._ensure_extents(self.node)
            # Check capacity under the allocation lock before changing any
            # extents. Existing pages in a sparse range cost no extra space.
            if self.fs.max_pages is not None:
                available = self.fs.max_pages - self.fs._used_pages
                count = last_page - first_page + 1
                if count > available:
                    present = sum(first_page <= index <= last_page for index in extents)
                    if count - present > available:
                        return -ENOSPC
            new_extents = []
            for pidx in range(first_page, last_page + 1):
                if pidx not in extents:
                    dev_page = self.fs._alloc_page_locked()
                    assert dev_page is not None  # Capacity checked above.
                    os.pwrite(self.fs._data_fd, bytes(PAGE), dev_page * PAGE)
                    extents[pidx] = dev_page
                    new_extents.append((self.node.ino, pidx, dev_page))
            if mode == 0 and end > self.node.size:
                self.node.size = end
            now = time.time_ns()
            self.node.mtime_ns = now
            self.node.ctime_ns = now
            self.fs._begin()
            try:
                if new_extents:
                    self.fs._cur.executemany(
                        "INSERT OR REPLACE INTO extents (ino, file_page, dev_page) VALUES (?, ?, ?)",
                        new_extents,
                    )
                    self.fs._persist_alloc_state_locked()
                self.fs._persist_inode_locked(self.node)
                self.fs._commit()
            except Exception:
                self.fs._rollback()
                raise
            return 0

    def fsync(self):
        with linux_shared.LOCK, self.fs._lock:
            if self.fs.read_only or self.fs._closed:
                return 0
            if self.node.obj is not None:
                self.node.obj.flush()
            self.fs._sync_storage_locked()
            return 0

    def chmod(self, mode):
        with self.fs._lock:
            if self.fs.read_only:
                return -EROFS
            self.node.mode = (self.node.mode & S_IFMT) | (mode & 0o7777)
            self.node.ctime_ns = time.time_ns()
            self.fs._begin()
            try:
                self.fs._persist_inode_locked(self.node)
                self.fs._commit()
            except Exception:
                self.fs._rollback()
                raise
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
            self.fs._begin()
            try:
                self.fs._persist_inode_locked(self.node)
                self.fs._commit()
            except Exception:
                self.fs._rollback()
                raise
            return 0

    def utimens(self, pairs):
        with self.fs._lock:
            if self.fs.read_only:
                return -EROFS
            self.fs._apply_utimens_node_locked(self.node, pairs)
            return 0

    def stat(self):
        with self.fs._lock:
            return self.fs._stat_node_locked(self.node)

    def shared_object(self):
        if linux_shared.window is None:
            return None
        with linux_shared.LOCK, self.fs._lock:
            obj = self.node.obj
            if obj is None:
                obj = DiskObject(self.fs, self.node, name=self.path)
                self.node.obj = obj
                self.fs._active_objects[self.node.ino] = obj
                linux_shared.pending.add(obj)
            return obj

    def dup_handle(self):
        return DiskFile(self.fs, self.node, path=self.path)

    def reopen_fifo(self, flags):
        if not stat.S_ISFIFO(self.node.mode):
            return None
        path = self.fs._ensure_fifo_path(self.node.ino)
        return _open_host_fifo(path, flags)

    def close(self):
        with self._lock:
            if self._closed:
                return
            self._closed = True
        with linux_shared.LOCK, self.fs._lock:
            if self.fs._closed:
                return
            self.node.open_refs -= 1
            self.node.maybe_dispose_locked()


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


class DiskFS:
    """Persistent POSIX filesystem backed by SQLite metadata + sparse 16 KiB data.img."""

    def __init__(self, vol_dir, read_only=False, max_bytes=None):
        self.vol_dir = os.path.abspath(vol_dir)
        self.read_only = bool(read_only)
        self.max_pages = (max(PAGE, int(max_bytes)) // PAGE) if max_bytes is not None else None
        self.dev = _alloc_dev()
        self._lock = threading.RLock()
        self._closed = False
        self._nodes = {}          # ino -> DiskNode
        self._active_objects = {} # ino -> DiskObject
        self._alloc_since_commit = []
        self._next_ino = 2
        self._sock_dir = None
        self._sock_paths = {}     # ino -> host socket path
        self._fifo_paths = {}     # ino -> host fifo path

        self._db_path = os.path.join(self.vol_dir, "meta.sqlite")
        self._data_path = os.path.join(self.vol_dir, "data.img")

        if self.read_only:
            if not os.path.isdir(self.vol_dir) or not os.path.isfile(self._db_path) or not os.path.isfile(self._data_path):
                raise FileNotFoundError(f"disk volume not found: {self.vol_dir}")
            self._data_fd = os.open(self._data_path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
            uri = f"file:{self._db_path}?mode=ro"
            self._conn = sqlite3.connect(uri, uri=True, isolation_level=None, check_same_thread=False)
        else:
            os.makedirs(self.vol_dir, exist_ok=True)
            self._data_fd = os.open(self._data_path, os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0), 0o644)
            self._conn = sqlite3.connect(self._db_path, isolation_level=None, check_same_thread=False)
            self._conn.execute("PRAGMA journal_mode = WAL")
            self._conn.execute("PRAGMA synchronous = NORMAL")
            self._conn.execute("PRAGMA locking_mode = EXCLUSIVE")
            self._conn.execute("PRAGMA cache_size = -16384")

        self._cur = self._conn.cursor()
        self._init_schema()

    def _begin(self):
        self._cur.execute("BEGIN IMMEDIATE")

    def _commit(self):
        self._cur.execute("COMMIT")

    def _rollback(self):
        try:
            self._cur.execute("ROLLBACK")
        except sqlite3.Error:
            pass

    def _init_schema(self):
        has_meta = self._cur.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='meta'"
        ).fetchone()
        if not has_meta:
            if self.read_only:
                raise ValueError(f"uninitialized read-only disk volume: {self.vol_dir}")
            now = time.time_ns()
            self._begin()
            try:
                self._cur.execute("""
                    CREATE TABLE meta (
                        key   TEXT PRIMARY KEY,
                        value INTEGER NOT NULL
                    ) WITHOUT ROWID
                """)
                self._cur.execute("""
                    CREATE TABLE inodes (
                        ino          INTEGER PRIMARY KEY,
                        mode         INTEGER NOT NULL,
                        uid          INTEGER NOT NULL DEFAULT 0,
                        gid          INTEGER NOT NULL DEFAULT 0,
                        nlink        INTEGER NOT NULL,
                        size         INTEGER NOT NULL DEFAULT 0,
                        atime_ns     INTEGER NOT NULL,
                        mtime_ns     INTEGER NOT NULL,
                        ctime_ns     INTEGER NOT NULL,
                        birthtime_ns INTEGER NOT NULL,
                        target       BLOB
                    )
                """)
                self._cur.execute("""
                    CREATE TABLE dirents (
                        parent INTEGER NOT NULL,
                        name   BLOB    NOT NULL,
                        ino    INTEGER NOT NULL,
                        PRIMARY KEY (parent, name)
                    ) WITHOUT ROWID
                """)
                self._cur.execute("""
                    CREATE TABLE extents (
                        ino       INTEGER NOT NULL,
                        file_page INTEGER NOT NULL,
                        dev_page  INTEGER NOT NULL,
                        PRIMARY KEY (ino, file_page)
                    ) WITHOUT ROWID
                """)
                self._cur.execute("""
                    CREATE TABLE free_pages (
                        dev_page INTEGER PRIMARY KEY
                    )
                """)
                self._cur.executemany(
                    "INSERT INTO meta (key, value) VALUES (?, ?)",
                    [("version", VOLUME_VERSION), ("page_size", PAGE), ("next_ino", 2), ("next_page", 0)],
                )
                self._cur.execute(
                    """INSERT INTO inodes
                       (ino, mode, uid, gid, nlink, size, atime_ns, mtime_ns, ctime_ns, birthtime_ns, target)
                       VALUES (1, ?, 0, 0, 2, 0, ?, ?, ?, ?, NULL)""",
                    (S_IFDIR | 0o755, now, now, now, now),
                )
                self._commit()
            except Exception:
                self._rollback()
                raise

        meta = dict(self._cur.execute("SELECT key, value FROM meta").fetchall())
        if meta.get("version") != VOLUME_VERSION or meta.get("page_size") != PAGE:
            raise ValueError(f"unsupported disk volume format: {meta}")
        self._next_ino = meta.get("next_ino", 2)
        self._next_page = meta.get("next_page", 0)
        # Reuse low page numbers first without scanning the entire volume
        # for every 16 KiB allocation. SQLite remains the durable free list.
        self._free_pages = [row[0] for row in self._cur.execute("SELECT dev_page FROM free_pages")]
        heapq.heapify(self._free_pages)

        if not self.read_only:
            self._recover_orphans()

    def _recover_orphans(self):
        """Reclaims inodes left with nlink == 0 after an unclean shutdown."""
        orphans = [row[0] for row in self._cur.execute("SELECT ino FROM inodes WHERE nlink = 0").fetchall()]
        if not orphans:
            return
        freed = []
        self._begin()
        try:
            for ino in orphans:
                pages = [r[0] for r in self._cur.execute("SELECT dev_page FROM extents WHERE ino = ?", (ino,)).fetchall()]
                if pages:
                    self._cur.executemany("INSERT OR IGNORE INTO free_pages (dev_page) VALUES (?)", [(p,) for p in pages])
                    freed.extend(pages)
                self._cur.execute("DELETE FROM extents WHERE ino = ?", (ino,))
                self._cur.execute("DELETE FROM inodes WHERE ino = ?", (ino,))
            self._commit()
        except Exception:
            self._rollback()
            raise
        self._reclaim_pages_locked(freed)

    @property
    def _used_pages(self):
        return self._next_page - len(self._free_pages)

    def _reclaim_pages_locked(self, pages):
        """Return pages after the transaction removing their extents commits."""
        for page in pages:
            heapq.heappush(self._free_pages, page)
        _punch_pages(self._data_fd, pages)

    def _alloc_page_locked(self):
        if self.max_pages is not None and self._used_pages >= self.max_pages:
            return None
        if self._free_pages:
            dev_page = heapq.heappop(self._free_pages)
            self._alloc_since_commit.append(dev_page)
        else:
            dev_page = self._next_page
            self._next_page += 1
        return dev_page

    def _persist_alloc_state_locked(self):
        if self._alloc_since_commit:
            self._cur.executemany("DELETE FROM free_pages WHERE dev_page = ?", [(p,) for p in self._alloc_since_commit])
            self._alloc_since_commit.clear()
        self._cur.execute("UPDATE meta SET value = ? WHERE key = 'next_page'", (self._next_page,))

    def _sync_storage_locked(self):
        """Data-ordered durability barrier: flush data.img first, then checkpoint/sync SQLite."""
        _full_fsync(self._data_fd)
        try:
            self._cur.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchall()
        except sqlite3.Error:
            pass
        for path in (self._db_path + "-wal", self._db_path):
            if os.path.exists(path):
                try:
                    fd = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
                    try:
                        _full_fsync(fd)
                    finally:
                        os.close(fd)
                except OSError:
                    pass

    def close(self):
        with linux_shared.LOCK, self._lock:
            if self._closed:
                return
            for obj in list(self._active_objects.values()):
                obj.flush()
            self._closed = True
            if not self.read_only:
                _full_fsync(self._data_fd)
                try:
                    self._cur.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
                except sqlite3.Error:
                    pass
            try:
                self._cur.close()
            except sqlite3.Error:
                pass
            try:
                self._conn.close()
            except sqlite3.Error:
                pass
            try:
                os.close(self._data_fd)
            except OSError:
                pass

    def _get_node_locked(self, ino):
        node = self._nodes.get(ino)
        if node is not None:
            return node
        row = self._cur.execute(
            """SELECT ino, mode, uid, gid, nlink, size,
                      atime_ns, mtime_ns, ctime_ns, birthtime_ns, target
               FROM inodes WHERE ino = ?""",
            (ino,),
        ).fetchone()
        if row is None:
            return None
        node = DiskNode(self, row)
        self._nodes[ino] = node
        if len(self._nodes) > 4096:
            # Evict cold unreferenced nodes to keep memory bounded.
            for k in list(self._nodes):
                cand = self._nodes[k]
                if k != 1 and cand.open_refs == 0 and cand.obj is None and cand is not node:
                    del self._nodes[k]
                    if len(self._nodes) <= 2048:
                        break
        return node

    def _ensure_extents(self, node):
        if node.extents is None:
            rows = self._cur.execute("SELECT file_page, dev_page FROM extents WHERE ino = ?", (node.ino,)).fetchall()
            node.extents = dict(rows)
        return node.extents

    def _persist_inode_locked(self, node):
        self._cur.execute(
            """UPDATE inodes
               SET mode = ?, uid = ?, gid = ?, nlink = ?, size = ?,
                   atime_ns = ?, mtime_ns = ?, ctime_ns = ?, birthtime_ns = ?
               WHERE ino = ?""",
            (node.mode, node.uid, node.gid, node.nlink, node.size,
             node.atime_ns, node.mtime_ns, node.ctime_ns, node.birthtime_ns, node.ino),
        )

    def _create_inode_locked(self, mode, uid=0, gid=0, target=None):
        now = time.time_ns()
        ino = self._next_ino
        self._next_ino += 1
        nlink = 2 if stat.S_ISDIR(mode) else 1
        target_blob = os.fsencode(target) if target is not None else None
        size = len(target_blob) if target_blob is not None else 0
        self._cur.execute(
            """INSERT INTO inodes
               (ino, mode, uid, gid, nlink, size, atime_ns, mtime_ns, ctime_ns, birthtime_ns, target)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (ino, mode, uid, gid, nlink, size, now, now, now, now, target_blob),
        )
        self._cur.execute("UPDATE meta SET value = ? WHERE key = 'next_ino'", (self._next_ino,))
        node = DiskNode(self, (ino, mode, uid, gid, nlink, size, now, now, now, now, target_blob))
        if stat.S_ISREG(mode):
            node.extents = {}
        self._nodes[ino] = node
        return node

    def _destroy_inode_locked(self, node):
        if self.read_only or self._closed:
            return
        extents = self._ensure_extents(node) if stat.S_ISREG(node.mode) else {}
        freed = list(extents.values())
        self._begin()
        try:
            if freed:
                self._cur.executemany("INSERT OR IGNORE INTO free_pages (dev_page) VALUES (?)", [(p,) for p in freed])
            self._cur.execute("DELETE FROM extents WHERE ino = ?", (node.ino,))
            self._cur.execute("DELETE FROM inodes WHERE ino = ?", (node.ino,))
            self._commit()
        except Exception:
            self._rollback()
            raise
        self._reclaim_pages_locked(freed)
        self._nodes.pop(node.ino, None)
        for d in (self._sock_paths, self._fifo_paths):
            p = d.pop(node.ino, None)
            if p is not None:
                try:
                    os.unlink(p)
                except OSError:
                    pass

    def _stat_node_locked(self, node):
        if stat.S_ISREG(node.mode):
            if node.extents is not None:
                pages = len(node.extents)
            else:
                pages = self._cur.execute("SELECT COUNT(*) FROM extents WHERE ino = ?", (node.ino,)).fetchone()[0]
        else:
            pages = 0
        return DiskStat(node, self.dev, pages)

    def _walk_locked(self, parts):
        node = self._get_node_locked(1)
        if node is None:
            return None, -ENOENT
        for part in parts:
            if not stat.S_ISDIR(node.mode):
                return None, -ENOTDIR
            row = self._cur.execute(
                "SELECT ino FROM dirents WHERE parent = ? AND name = ?",
                (node.ino, os.fsencode(part)),
            ).fetchone()
            if row is None:
                return None, -ENOENT
            node = self._get_node_locked(row[0])
            if node is None:
                return None, -ENOENT
        return node, 0

    def _parent_locked(self, parts):
        if not parts:
            return None, None, -EINVAL
        parent, err = self._walk_locked(parts[:-1])
        if err:
            return None, None, err
        if not stat.S_ISDIR(parent.mode):
            return None, None, -ENOTDIR
        return parent, parts[-1], 0

    def _lookup_child_locked(self, parent_ino, name):
        row = self._cur.execute(
            "SELECT ino FROM dirents WHERE parent = ? AND name = ?",
            (parent_ino, os.fsencode(name)),
        ).fetchone()
        return self._get_node_locked(row[0]) if row is not None else None

    def _read_range_locked(self, node, offset, length):
        """Called with linux_shared.LOCK and self._lock held."""
        if length <= 0:
            return b""
        extents = self._ensure_extents(node)
        obj = node.obj
        out = bytearray(length)
        pos = 0
        while pos < length:
            cur = offset + pos
            pidx = cur // PAGE
            poff = cur % PAGE
            take = min(length - pos, PAGE - poff)
            if obj is not None and pidx in obj.pages:
                base = obj.pages[pidx] - linux_shared.HOST_BASE + poff
                out[pos:pos + take] = linux_shared.window[base:base + take]
            else:
                dev_page = extents.get(pidx)
                if dev_page is not None:
                    chunk = os.pread(self._data_fd, take, dev_page * PAGE + poff)
                    if chunk:
                        out[pos:pos + len(chunk)] = chunk
            pos += take
        return bytes(out)

    def _write_range_data_locked(self, node, offset, data):
        """Writes data to data.img (and active MAP_SHARED window pages) and returns
        (bytes_written_or_neg_errno, new_extents). Caller commits new_extents + inode
        in a single SQLite transaction. Called with linux_shared.LOCK and self._lock held."""
        length = len(data)
        if length == 0:
            return 0, []
        extents = self._ensure_extents(node)
        obj = node.obj
        view = memoryview(data)
        pos = 0
        new_extents = []
        while pos < length:
            cur = offset + pos
            pidx = cur // PAGE
            poff = cur % PAGE
            take = min(length - pos, PAGE - poff)
            chunk = view[pos:pos + take]
            dev_page = extents.get(pidx)
            if dev_page is None:
                dev_page = self._alloc_page_locked()
                if dev_page is None:
                    break
                # Ensure a fresh page is zero-filled outside the written slice.
                if take < PAGE:
                    buf = bytearray(PAGE)
                    buf[poff:poff + take] = chunk
                    os.pwrite(self._data_fd, buf, dev_page * PAGE)
                else:
                    os.pwrite(self._data_fd, chunk, dev_page * PAGE)
                extents[pidx] = dev_page
                new_extents.append((node.ino, pidx, dev_page))
            else:
                os.pwrite(self._data_fd, chunk, dev_page * PAGE + poff)
            if obj is not None and pidx in obj.pages:
                base = obj.pages[pidx] - linux_shared.HOST_BASE + poff
                linux_shared.window[base:base + take] = chunk
            pos += take

        return (pos if pos > 0 else -ENOSPC), new_extents

    def _truncate_node_locked(self, node, new_size):
        """Called with linux_shared.LOCK and self._lock held."""
        extents = self._ensure_extents(node)
        obj = node.obj
        freed_dev_pages = []
        drop_file_pages = []
        if new_size < node.size:
            keep_pages = (new_size + PAGE - 1) // PAGE
            tail = new_size % PAGE
            if tail:
                last_idx = keep_pages - 1
                dev_page = extents.get(last_idx)
                if dev_page is not None:
                    os.pwrite(self._data_fd, bytes(PAGE - tail), dev_page * PAGE + tail)
                if obj is not None and last_idx in obj.pages:
                    base = obj.pages[last_idx] - linux_shared.HOST_BASE + tail
                    linux_shared.window[base:base + (PAGE - tail)] = bytes(PAGE - tail)
            for pidx in list(extents):
                if pidx >= keep_pages:
                    drop_file_pages.append(pidx)
                    freed_dev_pages.append(extents.pop(pidx))
            if obj is not None:
                if obj.refs == 0:
                    drop_w = [idx for idx in obj.pages if idx >= keep_pages]
                    if drop_w:
                        linux_shared.pool.give([obj.pages.pop(idx) for idx in drop_w])
                else:
                    for idx, phys in obj.pages.items():
                        if idx >= keep_pages:
                            base = phys - linux_shared.HOST_BASE
                            linux_shared.window[base:base + PAGE] = bytes(PAGE)

        node.size = new_size
        now = time.time_ns()
        node.mtime_ns = now
        node.ctime_ns = now
        self._begin()
        try:
            if drop_file_pages:
                self._cur.executemany(
                    "DELETE FROM extents WHERE ino = ? AND file_page = ?",
                    [(node.ino, fp) for fp in drop_file_pages],
                )
                self._cur.executemany(
                    "INSERT OR IGNORE INTO free_pages (dev_page) VALUES (?)",
                    [(dp,) for dp in freed_dev_pages],
                )
            self._persist_inode_locked(node)
            self._commit()
        except Exception:
            self._rollback()
            raise
        self._reclaim_pages_locked(freed_dev_pages)
        return 0

    def _apply_utimens_node_locked(self, node, pairs):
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
        self._begin()
        try:
            self._persist_inode_locked(node)
            self._commit()
        except Exception:
            self._rollback()
            raise

    # --- Public linux_fs.FS interface ---

    def walk_link(self, parts, cursor):
        """Reuse only the immediate parent from this walk. A mount change,
        symlink, .. or intervening database change can invalidate the prefix."""
        with self._lock:
            version = self._conn.total_changes
            if (cursor is not None and cursor[0] is self and cursor[1] == version
                    and parts and cursor[2] == parts[:-1]):
                node = self._lookup_child_locked(cursor[3], parts[-1])
            else:
                node, _ = self._walk_locked(parts)
            if node is None:
                return None, None
            if stat.S_ISDIR(node.mode):
                return None, (self, version, parts, node.ino)
            return (node.target if stat.S_ISLNK(node.mode) else None), None

    def lstat(self, parts):
        with self._lock:
            node, err = self._walk_locked(parts)
            return None if err else self._stat_node_locked(node)

    def readlink(self, parts):
        with self._lock:
            node, err = self._walk_locked(parts)
            if err:
                return err
            if not stat.S_ISLNK(node.mode):
                return -EINVAL
            return node.target

    def open(self, parts, flags, mode, must_dir):
        access = flags & O_ACCMODE
        writing = access in (O_WRONLY, O_RDWR) or bool(flags & (O_CREAT | O_TRUNC))
        with linux_shared.LOCK, self._lock:
            if not parts:
                if flags & O_CREAT and flags & O_EXCL:
                    return -EEXIST
                if writing and not (flags & O_PATH):
                    return -EISDIR
                return (None, True)
            parent, name, err = self._parent_locked(parts)
            if err:
                return err
            node = self._lookup_child_locked(parent.ino, name)
            if node is None:
                if not (flags & O_CREAT) or must_dir:
                    return -ENOENT
                if self.read_only:
                    return -EROFS
                self._begin()
                try:
                    node = self._create_inode_locked(S_IFREG | (mode & 0o7777))
                    self._cur.execute(
                        "INSERT INTO dirents (parent, name, ino) VALUES (?, ?, ?)",
                        (parent.ino, os.fsencode(name), node.ino),
                    )
                    now = time.time_ns()
                    parent.mtime_ns = now
                    parent.ctime_ns = now
                    self._persist_inode_locked(parent)
                    self._commit()
                except Exception:
                    self._rollback()
                    raise
                return (DiskFile(self, node, path="/" + "/".join(parts)), False)
            if (flags & O_CREAT) and (flags & O_EXCL):
                return -EEXIST
            if stat.S_ISLNK(node.mode):
                if flags & O_PATH:
                    return (None, False)
                return -40  # ELOOP
            if stat.S_ISDIR(node.mode):
                if writing and not (flags & O_PATH):
                    return -EISDIR
                return (None, True)
            if must_dir or (flags & O_DIRECTORY):
                return -ENOTDIR
            if stat.S_ISFIFO(node.mode):
                if flags & O_PATH:
                    return (DiskFile(self, node, path="/" + "/".join(parts)), False)
                fifo_path = self._ensure_fifo_path(node.ino)
            else:
                if writing and not (flags & O_PATH) and self.read_only:
                    return -EROFS
                if (flags & O_TRUNC) and not (flags & O_PATH):
                    self._truncate_node_locked(node, 0)
                return (DiskFile(self, node, path="/" + "/".join(parts)), False)
        fd = _open_host_fifo(fifo_path, flags)
        return fd if fd < 0 else (fd, False)

    def listing(self, parts):
        res = self.listdir(parts)
        if isinstance(res, int):
            return res
        return {name: (ino, dtype) for ino, dtype, name in res}

    def listdir(self, parts):
        with self._lock:
            node, err = self._walk_locked(parts)
            if err:
                return err
            if not stat.S_ISDIR(node.mode):
                return -ENOTDIR
            rows = self._cur.execute(
                """SELECT d.ino, i.mode, d.name
                   FROM dirents d JOIN inodes i ON d.ino = i.ino
                   WHERE d.parent = ?
                   ORDER BY d.name""",
                (node.ino,),
            ).fetchall()
            return [(ino, (mode & S_IFMT) >> 12, os.fsdecode(name_blob)) for ino, mode, name_blob in rows]

    def access(self, parts, mode, must_dir):
        with self._lock:
            node, err = self._walk_locked(parts)
            if err:
                return err
            if must_dir and not stat.S_ISDIR(node.mode):
                return -ENOTDIR
            if (mode & os.W_OK) and self.read_only:
                return -EROFS
            return 0

    def read_program(self, parts, limit=None):
        with linux_shared.LOCK, self._lock:
            node, err = self._walk_locked(parts)
            if err:
                return err
            if stat.S_ISDIR(node.mode):
                return -EISDIR
            if not stat.S_ISREG(node.mode):
                return -EACCES
            if limit is not None and node.size > limit:
                return -ENOMEM
            return self._read_range_locked(node, 0, node.size)

    def mkdir(self, parts, mode):
        with self._lock:
            if self.read_only:
                return -EROFS
            parent, name, err = self._parent_locked(parts)
            if err:
                return -EEXIST if not parts else err
            if self._lookup_child_locked(parent.ino, name) is not None:
                return -EEXIST
            self._begin()
            try:
                node = self._create_inode_locked(S_IFDIR | (mode & 0o7777))
                self._cur.execute(
                    "INSERT INTO dirents (parent, name, ino) VALUES (?, ?, ?)",
                    (parent.ino, os.fsencode(name), node.ino),
                )
                now = time.time_ns()
                parent.nlink += 1
                parent.mtime_ns = now
                parent.ctime_ns = now
                self._persist_inode_locked(parent)
                self._commit()
            except Exception:
                self._rollback()
                raise
            return 0

    def symlink(self, target, parts):
        with self._lock:
            if self.read_only:
                return -EROFS
            parent, name, err = self._parent_locked(parts)
            if err:
                return -EEXIST if not parts else err
            if self._lookup_child_locked(parent.ino, name) is not None:
                return -EEXIST
            self._begin()
            try:
                node = self._create_inode_locked(S_IFLNK | 0o777, target=target)
                self._cur.execute(
                    "INSERT INTO dirents (parent, name, ino) VALUES (?, ?, ?)",
                    (parent.ino, os.fsencode(name), node.ino),
                )
                now = time.time_ns()
                parent.mtime_ns = now
                parent.ctime_ns = now
                self._persist_inode_locked(parent)
                self._commit()
            except Exception:
                self._rollback()
                raise
            return 0

    def link(self, old_parts, new_parts):
        with self._lock:
            if self.read_only:
                return -EROFS
            src, err = self._walk_locked(old_parts)
            if err:
                return err
            if stat.S_ISDIR(src.mode):
                return -EPERM
            parent, name, err = self._parent_locked(new_parts)
            if err:
                return err
            if self._lookup_child_locked(parent.ino, name) is not None:
                return -EEXIST
            self._begin()
            try:
                self._cur.execute(
                    "INSERT INTO dirents (parent, name, ino) VALUES (?, ?, ?)",
                    (parent.ino, os.fsencode(name), src.ino),
                )
                now = time.time_ns()
                src.nlink += 1
                src.ctime_ns = now
                parent.mtime_ns = now
                parent.ctime_ns = now
                self._persist_inode_locked(src)
                self._persist_inode_locked(parent)
                self._commit()
            except Exception:
                self._rollback()
                raise
            return 0

    def mknod(self, parts, kind, permissions, rdev=0):
        if kind == stat.S_IFCHR:
            return -EPERM
        with self._lock:
            if self.read_only:
                return -EROFS
            parent, name, err = self._parent_locked(parts)
            if err:
                return -EEXIST if not parts else err
            if self._lookup_child_locked(parent.ino, name) is not None:
                return -EEXIST
            file_kind = kind if kind in (S_IFREG, S_IFIFO) else S_IFREG
            self._begin()
            try:
                node = self._create_inode_locked(file_kind | (permissions & 0o7777))
                self._cur.execute(
                    "INSERT INTO dirents (parent, name, ino) VALUES (?, ?, ?)",
                    (parent.ino, os.fsencode(name), node.ino),
                )
                now = time.time_ns()
                parent.mtime_ns = now
                parent.ctime_ns = now
                self._persist_inode_locked(parent)
                self._commit()
            except Exception:
                self._rollback()
                raise
            return 0

    def unlink(self, parts, rmdir):
        with linux_shared.LOCK, self._lock:
            if self.read_only:
                return -EROFS
            if not parts:
                return -EBUSY
            parent, name, err = self._parent_locked(parts)
            if err:
                return err
            node = self._lookup_child_locked(parent.ino, name)
            if node is None:
                return -ENOENT
            is_dir = stat.S_ISDIR(node.mode)
            if rmdir:
                if not is_dir:
                    return -ENOTDIR
                has_child = self._cur.execute(
                    "SELECT 1 FROM dirents WHERE parent = ? LIMIT 1", (node.ino,)
                ).fetchone()
                if has_child is not None:
                    return -ENOTEMPTY
            elif is_dir:
                return -EISDIR

            now = time.time_ns()
            self._begin()
            try:
                self._cur.execute(
                    "DELETE FROM dirents WHERE parent = ? AND name = ?",
                    (parent.ino, os.fsencode(name)),
                )
                if is_dir:
                    parent.nlink = max(2, parent.nlink - 1)
                    node.nlink = 0
                else:
                    node.nlink = max(0, node.nlink - 1)
                node.ctime_ns = now
                parent.mtime_ns = now
                parent.ctime_ns = now
                self._persist_inode_locked(parent)
                self._persist_inode_locked(node)
                self._commit()
            except Exception:
                self._rollback()
                raise
            node.maybe_dispose_locked()
            return 0

    def rename(self, old_parts, new_parts):
        with linux_shared.LOCK, self._lock:
            if self.read_only:
                return -EROFS
            if not old_parts or not new_parts:
                return -EBUSY
            old_parent, old_name, err = self._parent_locked(old_parts)
            if err:
                return err
            src = self._lookup_child_locked(old_parent.ino, old_name)
            if src is None:
                return -ENOENT
            new_parent, new_name, err = self._parent_locked(new_parts)
            if err:
                return err
            dst = self._lookup_child_locked(new_parent.ino, new_name)
            if dst is src:
                return 0
            if stat.S_ISDIR(src.mode) and len(new_parts) >= len(old_parts) and new_parts[:len(old_parts)] == old_parts:
                return -EINVAL
            if dst is not None:
                if stat.S_ISDIR(src.mode) and not stat.S_ISDIR(dst.mode):
                    return -ENOTDIR
                if not stat.S_ISDIR(src.mode) and stat.S_ISDIR(dst.mode):
                    return -EISDIR
                if stat.S_ISDIR(dst.mode):
                    has_child = self._cur.execute(
                        "SELECT 1 FROM dirents WHERE parent = ? LIMIT 1", (dst.ino,)
                    ).fetchone()
                    if has_child is not None:
                        return -ENOTEMPTY

            now = time.time_ns()
            self._begin()
            try:
                self._cur.execute(
                    "DELETE FROM dirents WHERE parent = ? AND name = ?",
                    (old_parent.ino, os.fsencode(old_name)),
                )
                if stat.S_ISDIR(src.mode):
                    old_parent.nlink = max(2, old_parent.nlink - 1)
                if dst is not None:
                    self._cur.execute(
                        "DELETE FROM dirents WHERE parent = ? AND name = ?",
                        (new_parent.ino, os.fsencode(new_name)),
                    )
                    if stat.S_ISDIR(dst.mode):
                        new_parent.nlink = max(2, new_parent.nlink - 1)
                        dst.nlink = 0
                    else:
                        dst.nlink = max(0, dst.nlink - 1)
                    dst.ctime_ns = now
                    self._persist_inode_locked(dst)
                self._cur.execute(
                    "INSERT INTO dirents (parent, name, ino) VALUES (?, ?, ?)",
                    (new_parent.ino, os.fsencode(new_name), src.ino),
                )
                if stat.S_ISDIR(src.mode):
                    new_parent.nlink += 1
                src.ctime_ns = now
                old_parent.mtime_ns = now
                old_parent.ctime_ns = now
                new_parent.mtime_ns = now
                new_parent.ctime_ns = now
                self._persist_inode_locked(src)
                self._persist_inode_locked(old_parent)
                if new_parent is not old_parent:
                    self._persist_inode_locked(new_parent)
                self._commit()
            except Exception:
                self._rollback()
                raise
            if dst is not None:
                dst.maybe_dispose_locked()
            return 0

    def chmod(self, parts, mode):
        with self._lock:
            if self.read_only:
                return -EROFS
            node, err = self._walk_locked(parts)
            if err:
                return err
            if stat.S_ISLNK(node.mode):
                return -EOPNOTSUPP
            node.mode = (node.mode & S_IFMT) | (mode & 0o7777)
            node.ctime_ns = time.time_ns()
            self._begin()
            try:
                self._persist_inode_locked(node)
                self._commit()
            except Exception:
                self._rollback()
                raise
            return 0

    def chown(self, parts, uid, gid):
        with self._lock:
            if self.read_only:
                return -EROFS
            node, err = self._walk_locked(parts)
            if err:
                return err
            if uid != 0xFFFFFFFF:
                node.uid = uid & 0xFFFFFFFF
            if gid != 0xFFFFFFFF:
                node.gid = gid & 0xFFFFFFFF
            node.ctime_ns = time.time_ns()
            self._begin()
            try:
                self._persist_inode_locked(node)
                self._commit()
            except Exception:
                self._rollback()
                raise
            return 0

    def utimens(self, parts, pairs):
        with self._lock:
            if self.read_only:
                return -EROFS
            node, err = self._walk_locked(parts)
            if err:
                return err
            self._apply_utimens_node_locked(node, pairs)
            return 0

    def sync(self):
        """Flushes all active shared mappings and syncs data.img + meta.sqlite."""
        with linux_shared.LOCK, self._lock:
            if self.read_only or self._closed:
                return 0
            for obj in list(self._active_objects.values()):
                obj.flush()
            self._sync_storage_locked()
            return 0

    def statfs(self, parts):
        with self._lock:
            used = self._used_pages
            inodes = self._cur.execute("SELECT COUNT(*) FROM inodes").fetchone()[0]
        try:
            st = os.statvfs(self.vol_dir)
            host_total = (st.f_blocks * st.f_frsize) // PAGE
            host_free = (st.f_bavail * st.f_frsize) // PAGE
        except OSError:
            host_total = max(used + 65536, 1 << 20)
            host_free = 65536
        if self.max_pages is not None:
            total = self.max_pages
            free = min(max(0, self.max_pages - used), host_free)
        else:
            total = max(host_total, used + host_free)
            free = host_free
        max_inodes = max(1 << 20, inodes + 65536)
        return DiskStatVFS(total, free, max_inodes, max(0, max_inodes - inodes))

    def _ensure_sock_dir(self):
        if self._sock_dir is None:
            d = tempfile.mkdtemp(prefix="nano-dsock-")
            self._sock_dir = d
            atexit.register(shutil.rmtree, d, True)
        return self._sock_dir

    def _ensure_fifo_path(self, ino):
        with self._lock:
            p = self._fifo_paths.get(ino)
            if p is None:
                p = os.path.join(self._ensure_sock_dir(), f"f{ino}")
                os.mkfifo(p, 0o600)
                self._fifo_paths[ino] = p
            return p

    def unix_path(self, parts, binding=False):
        with self._lock:
            if binding:
                if self.read_only:
                    return -EROFS
                parent, name, err = self._parent_locked(parts)
                if err:
                    return err
                if self._lookup_child_locked(parent.ino, name) is not None:
                    return -EADDRINUSE
                self._begin()
                try:
                    node = self._create_inode_locked(S_IFSOCK | 0o777)
                    self._cur.execute(
                        "INSERT INTO dirents (parent, name, ino) VALUES (?, ?, ?)",
                        (parent.ino, os.fsencode(name), node.ino),
                    )
                    now = time.time_ns()
                    parent.mtime_ns = now
                    parent.ctime_ns = now
                    self._persist_inode_locked(parent)
                    self._persist_alloc_state_locked()
                    self._commit()
                except Exception:
                    self._rollback()
                    raise
                path = os.path.join(self._ensure_sock_dir(), f"s{node.ino}")
                self._sock_paths[node.ino] = path
                return path
            node, err = self._walk_locked(parts)
            if err:
                return err
            if not stat.S_ISSOCK(node.mode):
                return -ECONNREFUSED
            path = self._sock_paths.get(node.ino)
            if not path:
                return -ECONNREFUSED
            return path

    def host_root(self):
        return None
