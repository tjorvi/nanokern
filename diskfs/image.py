"""One locked sparse image. See diskfs/image.h for the shared on-disk layout."""
import fcntl
import os
from pathlib import Path
import sqlite3
import stat
import struct
import threading

HEADER = struct.Struct("<8sQQQ")
MAGIC = b"NANODSK1"
PAGE = 16384
VOLUME_VERSION = 1  # The metadata schema inside an image.
STRIPE = 256 * 1024
DATA_PAGES = 13 * STRIPE // PAGE
_register_lock = threading.Lock()
_registered = False


def data_offset(page):
    if page < 0:
        raise ValueError("negative DiskFS page")
    group, index = divmod(page, DATA_PAGES)
    return PAGE + group * 16 * STRIPE + 3 * STRIPE + index * PAGE


def _register():
    global _registered
    with _register_lock:
        if _registered:
            return
        build = Path(os.environ.get("BUILD_DIR", Path(__file__).resolve().parents[1] / "build"))
        conn = sqlite3.connect(":memory:")
        try:
            conn.enable_load_extension(True)
            conn.load_extension(str((build / "disk_vfs.dylib").resolve()))
            _registered = True
        finally:
            conn.close()


def connect(path, read_only):
    _register()
    if os.path.isdir(path):
        raise IsADirectoryError(f"DiskFS needs an image file. Convert {path} with diskfs/convert")
    if not read_only:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_RDONLY if read_only else os.O_RDWR | os.O_CREAT
    fd = os.open(path, flags | os.O_NONBLOCK, 0o644)
    conn = None
    try:
        fcntl.flock(fd, (fcntl.LOCK_SH if read_only else fcntl.LOCK_EX) | fcntl.LOCK_NB)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"DiskFS requires a regular image file: {path}")
        size = info.st_size
        if size == 0 and not read_only:
            if os.pwrite(fd, HEADER.pack(MAGIC, 0, 0, 0), 0) != HEADER.size:
                raise OSError("short DiskFS header write")
        else:
            header = os.pread(fd, HEADER.size, 0)
            if len(header) != HEADER.size or not header.startswith(MAGIC):
                raise ValueError(f"invalid DiskFS image: {path}")
            _, db, wal, journal = HEADER.unpack(header)
            for stream, length in enumerate((db, wal, journal)):
                if length:
                    group, offset = divmod(length - 1, STRIPE)
                    if PAGE + group * 16 * STRIPE + stream * STRIPE + offset >= size:
                        raise ValueError(f"truncated DiskFS image: {path}")
            if read_only and (wal or journal):
                raise ValueError("open DiskFS read-write for recovery before mounting read-only")
        mode = "ro&immutable=1" if read_only else "rwc"
        conn = sqlite3.connect(f"file:/nano/{fd}?vfs=nanodisk&mode={mode}", uri=True,
                               isolation_level=None, check_same_thread=False)
        conn.execute("PRAGMA temp_store=MEMORY")
        if not read_only:
            conn.execute("PRAGMA locking_mode=EXCLUSIVE")
            if conn.execute("PRAGMA journal_mode=WAL").fetchone() != ("wal",):
                raise RuntimeError("DiskFS requires exclusive WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA cache_size=-16384")
        return fd, conn
    except BaseException:
        if conn is not None:
            conn.close()
        os.close(fd)
        raise
