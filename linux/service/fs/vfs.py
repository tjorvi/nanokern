"""Composable guest filesystems and mount table.

Every mount point holds an FS implementing the same small set of path
operations over path components relative to its root:
  - HostFS(dir, read_only=False): plain host directory (O_NOFOLLOW_ANY).
  - ImageFS(image_path): read-only OCI/Docker image.
  - OverlayFS(lower, upper_dir, read_only=False): host-directory overlay with
    .wh.<name> / .wh..wh..opq whiteouts over any lower FS.
  - ImageOverlayFS(lower, image_path): read-only OCI/Docker image layered over
    any lower FS.
  - SubtreeFS(fs, prefix): view of a subdirectory within an outer FS, used when
    stacking an overlay onto a subdirectory of an existing mount.

The overlays live in fs/overlay.py, imported when a mount needs one.

MountTable maps guest mount points to FS instances with longest-prefix
resolution and injects virtual /proc, /dev, and synthetic mountpoint parents.
"""
import ctypes
import errno
import os
import stat
import struct
import threading
import time

from fs import diskfs as linux_diskfs
from fs import image as linux_image
from process import namespaces as linux_ns
from fs import proc as linux_proc
from fs import tmpfs as linux_tmpfs

DiskFS = linux_diskfs.DiskFS
TmpFS = linux_tmpfs.TmpFS

WHITEOUT_PREFIX = linux_image.WHITEOUT_PREFIX
OPAQUE_MARKER = linux_image.OPAQUE_MARKER
# Reversible fallback: when a guest image has an empty /etc/resolv.conf,
# read-only opens fall back to the host's /etc/resolv.conf (set to None to disable).
HOST_RESOLV_CONF = "/etc/resolv.conf"

EPERM, ENOENT, EIO, EACCES, EBUSY, EEXIST, EXDEV = 1, 2, 5, 13, 16, 17, 18
ENOTDIR, EISDIR, EINVAL, EROFS, ENOTEMPTY, ELOOP, EOPNOTSUPP, ENOMEM = 20, 21, 22, 30, 39, 40, 95, 12
O_ACCMODE, O_RDONLY, O_WRONLY, O_RDWR = 3, 0, 1, 2
O_CREAT, O_EXCL, O_TRUNC, O_APPEND = 0o100, 0o200, 0o1000, 0o2000
O_NONBLOCK, O_DIRECTORY, O_NOFOLLOW, O_PATH = 0o4000, 0o40000, 0o100000, 0o10000000
NOFOLLOW_ANY = getattr(os, "O_NOFOLLOW_ANY", 0x20000000)
UTIME_NOW, UTIME_OMIT = (1 << 30) - 1, (1 << 30) - 2
S_IFMT, S_IFIFO, S_IFCHR, S_IFBLK, S_IFREG = 0o170000, 0o010000, 0o020000, 0o060000, 0o100000

LINUX_ERRNO = {
    "EAGAIN": 11, "EDEADLK": 35, "ENAMETOOLONG": 36, "ENOLCK": 37, "ENOSYS": 38,
    "ENOTEMPTY": 39, "ELOOP": 40, "ENOTSUP": 95, "EOPNOTSUPP": 95,
    "ETIMEDOUT": 110, "EDQUOT": 122, "EILSEQ": 84, "EOVERFLOW": 75,
}


def linux_errno(error):
    code = error.errno or 0
    if 0 < code <= 34 and code != errno.EDEADLK:
        return code
    return LINUX_ERRNO.get(errno.errorcode.get(code, ""), EIO)


def dtype_from_mode(mode):
    return (mode & S_IFMT) >> 12


def _host_open_flags(flags):
    host = flags & O_ACCMODE
    for bit, name in ((O_CREAT, "O_CREAT"), (O_EXCL, "O_EXCL"), (O_TRUNC, "O_TRUNC"),
                      (O_APPEND, "O_APPEND"), (O_NONBLOCK, "O_NONBLOCK"),
                      (O_DIRECTORY, "O_DIRECTORY"), (O_NOFOLLOW, "O_NOFOLLOW")):
        if flags & bit:
            host |= getattr(os, name, 0)
    return host | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)


OWNER_XATTR = b"user.nano.owner"
OWNER_PACK = struct.Struct("<II")
MODE_XATTR = b"user.nano.mode"
MODE_PACK = struct.Struct("<I")
XATTR_NOFOLLOW = 0x0001
NO_OWNER = 0xFFFFFFFF
_libc = ctypes.CDLL(None, use_errno=True)
_libc.getxattr.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_int]
_libc.getxattr.restype = ctypes.c_ssize_t
_libc.setxattr.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_int]
_libc.setxattr.restype = ctypes.c_int
_libc.removexattr.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int]
_libc.removexattr.restype = ctypes.c_int
_libc.fgetxattr.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_int]
_libc.fgetxattr.restype = ctypes.c_ssize_t
_libc.fsetxattr.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_int]
_libc.fsetxattr.restype = ctypes.c_int
_libc.fremovexattr.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int]
_libc.fremovexattr.restype = ctypes.c_int


class StatWithOwner:
    __slots__ = ("_st", "guest_uid", "guest_gid", "_mode")

    def __init__(self, st, uid, gid, mode=None):
        self._st = st
        self.guest_uid = uid
        self.guest_gid = gid
        self._mode = mode

    @property
    def st_mode(self):
        if self._mode is not None:
            return (self._st.st_mode & ~0o7777) | self._mode
        return self._st.st_mode

    def __getattr__(self, name):
        return getattr(self._st, name)


def with_owner(st, uid, gid, mode=None):
    return StatWithOwner(st, uid, gid, mode=mode)


def get_mode_path(path):
    buf = ctypes.create_string_buffer(4)
    n = _libc.getxattr(os.fsencode(path), MODE_XATTR, buf, 4, 0, XATTR_NOFOLLOW)
    return MODE_PACK.unpack(buf.raw)[0] if n == 4 else None


def get_mode_fd(fd):
    buf = ctypes.create_string_buffer(4)
    n = _libc.fgetxattr(fd, MODE_XATTR, buf, 4, 0, 0)
    return MODE_PACK.unpack(buf.raw)[0] if n == 4 else None


def host_dir_mode(mode):
    """Host macOS directories must remain owner-rwx (0700) so the non-root
    service can traverse and bind sockets inside guest-root 0600 dirs."""
    return (mode & 0o7777) | 0o700


def set_dir_mode_path(path, mode):
    raw = os.fsencode(path)
    mode = mode & 0o7777
    if (mode & 0o700) != 0o700:
        data = MODE_PACK.pack(mode)
        _libc.setxattr(raw, MODE_XATTR, data, 4, 0, XATTR_NOFOLLOW)
    else:
        _libc.removexattr(raw, MODE_XATTR, XATTR_NOFOLLOW)


def set_dir_mode_fd(fd, mode):
    mode = mode & 0o7777
    if (mode & 0o700) != 0o700:
        data = MODE_PACK.pack(mode)
        _libc.fsetxattr(fd, MODE_XATTR, data, 4, 0, 0)
    else:
        _libc.fremovexattr(fd, MODE_XATTR, 0)


def apply_host_stat(st, path=None, fd=None):
    owner = get_owner_path(path) if path is not None else get_owner_fd(fd)
    mode = None
    if stat.S_ISDIR(st.st_mode):
        mode = get_mode_path(path) if path is not None else get_mode_fd(fd)
    if owner is None and mode is None:
        return st
    uid, gid = owner if owner is not None else (0, 0)
    return StatWithOwner(st, uid, gid, mode=mode)


def get_owner_path(path):
    buf = ctypes.create_string_buffer(8)
    n = _libc.getxattr(os.fsencode(path), OWNER_XATTR, buf, 8, 0, XATTR_NOFOLLOW)
    return OWNER_PACK.unpack(buf.raw) if n == 8 else None


def _write_owner(setter, chmod, mode, data):
    """Stores the owner xattr; 0 or a negative Linux errno. macOS refuses
    xattr writes to a file without write permission, even for its owner,
    where Linux lets chown ignore the mode, so lend the owner write bit."""
    if setter(data) == 0:
        return 0
    error = ctypes.get_errno()
    if error == errno.EACCES and not stat.S_ISLNK(mode) and not mode & stat.S_IWUSR:
        try:
            chmod(stat.S_IMODE(mode) | stat.S_IWUSR)
        except OSError as failure:
            return -linux_errno(failure)
        try:
            if setter(data) == 0:
                return 0
            error = ctypes.get_errno()
        finally:
            chmod(stat.S_IMODE(mode))
    return -linux_errno(OSError(error, os.strerror(error)))


def _owner_data(cur, uid, gid):
    cur = cur or (0, 0)
    new_uid = cur[0] if uid == NO_OWNER else (uid & NO_OWNER)
    new_gid = cur[1] if gid == NO_OWNER else (gid & NO_OWNER)
    return OWNER_PACK.pack(new_uid, new_gid)


def set_owner_path(path, uid, gid):
    """0, or a negative Linux errno."""
    raw = os.fsencode(path)
    data = _owner_data(get_owner_path(path), uid, gid)
    return _write_owner(lambda d: _libc.setxattr(raw, OWNER_XATTR, d, 8, 0, XATTR_NOFOLLOW),
                        lambda m: os.chmod(path, m), os.lstat(path).st_mode, data)


def get_owner_fd(fd):
    buf = ctypes.create_string_buffer(8)
    n = _libc.fgetxattr(fd, OWNER_XATTR, buf, 8, 0, 0)
    return OWNER_PACK.unpack(buf.raw) if n == 8 else None


def set_owner_fd(fd, uid, gid):
    """0, or a negative Linux errno."""
    try:
        mode = os.fstat(fd).st_mode
    except OSError as error:
        return -linux_errno(error)
    if stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode) or stat.S_ISCHR(mode):
        return 0
    data = _owner_data(get_owner_fd(fd), uid, gid)
    return _write_owner(lambda d: _libc.fsetxattr(fd, OWNER_XATTR, d, 8, 0, 0),
                        lambda m: os.fchmod(fd, m), mode, data)


def _apply_utimens(path, pairs, follow_symlinks=True):
    now_ns = time.time_ns()
    if all(ns == UTIME_OMIT for _, ns in pairs):
        return 0
    current = os.stat(path, follow_symlinks=follow_symlinks)
    vals = []
    for (sec, nsec), cur in zip(pairs, (current.st_atime_ns, current.st_mtime_ns)):
        if nsec == UTIME_NOW:
            vals.append(now_ns)
        elif nsec == UTIME_OMIT:
            vals.append(cur)
        else:
            vals.append(sec * 1_000_000_000 + nsec)
    os.utime(path, ns=tuple(vals), follow_symlinks=follow_symlinks)
    return 0


class ImageFile:
    """Read-only open file backed directly by an ImageNode."""

    is_dir = False

    def __init__(self, image, node):
        self.image = image
        self.node = node
        self.position = 0
        self._lock = threading.Lock()

    def read(self, count, offset=None):
        if offset is not None:
            return self.image.read(self.node, offset, count)
        with self._lock:
            data = self.image.read(self.node, self.position, count)
            self.position += len(data)
            return data

    def lseek(self, offset, whence):
        with self._lock:
            if whence == 0:
                target = offset
            elif whence == 1:
                target = self.position + offset
            elif whence == 2:
                target = self.node.size + offset
            else:
                return -EINVAL
            if target < 0:
                return -EINVAL
            self.position = target
            return target

    def stat(self):
        return self.node.stat()

    def dup_handle(self):
        return ImageFile(self.image, self.node)


class DirHandle:
    """Open directory handle backed by the MountTable."""

    is_dir = True

    def __init__(self, table, parts, backed_fs=None, backed_rel=None, generation=None):
        self.table = table
        self.parts = list(parts)
        self.generation = table.generation if generation is None else generation
        if backed_fs is None:
            _, self.backed_fs, self.backed_rel = table.resolve(parts)
        else:
            self.backed_fs = backed_fs
            self.backed_rel = list(backed_rel)

    @property
    def detached(self):
        return self.backed_fs is not None and self.generation != self.table.generation

    def stat(self):
        if self.detached:
            info = self.backed_fs.lstat(self.backed_rel)
        else:
            info = self.table.lstat(self.parts)
        return info if info is not None else -ENOENT

    def listing(self, tty_mod=None):
        if self.detached:
            return self.backed_fs.listing(self.backed_rel)
        return self.table.listing(self.parts, tty_mod=tty_mod)

    def dup_handle(self):
        return DirHandle(self.table, self.parts, self.backed_fs, self.backed_rel, self.generation)


class HostPathHandle:
    """O_PATH handle to a host-backed FIFO without opening a real host read end."""

    def __init__(self, host_path):
        self.host_path = host_path

    def stat(self):
        try:
            return apply_host_stat(os.lstat(self.host_path), path=self.host_path)
        except OSError as error:
            return -linux_errno(error)

    def dup_handle(self):
        return HostPathHandle(self.host_path)

    def reopen(self, flags):
        try:
            return os.open(self.host_path, _host_open_flags(flags))
        except OSError as error:
            return -linux_errno(error)


class FS:
    """Base interface for composable guest filesystems."""

    read_only = False

    def close(self):
        pass

    def lstat(self, parts):
        return None

    def readlink(self, parts):
        return -ENOENT

    def open(self, parts, flags, mode, must_dir):
        return -ENOENT

    def copy_to_fd(self, parts, dst_fd):
        return -ENOENT

    def read_program(self, parts, limit):
        return -ENOENT

    def listing(self, parts):
        return -ENOENT

    def access(self, parts, mode, must_dir):
        info = self.lstat(parts)
        if info is None:
            return -ENOENT
        if must_dir and not stat.S_ISDIR(info.st_mode):
            return -ENOTDIR
        if (mode & os.W_OK) and self.read_only:
            return -EROFS
        if (mode & os.X_OK) and not stat.S_ISDIR(info.st_mode) and not (info.st_mode & 0o111):
            return -EACCES
        return 0

    def mkdir(self, parts, mode):
        return -EROFS

    def symlink(self, target, parts):
        return -EROFS

    def link(self, old_parts, new_parts):
        return -EROFS

    def mknod(self, parts, kind, permissions, rdev=0):
        return -EROFS

    def unlink(self, parts, rmdir):
        return -EROFS

    def rename(self, old_parts, new_parts):
        return -EROFS

    def chmod(self, parts, mode):
        return -EROFS

    def chown(self, parts, uid, gid):
        return -EROFS

    def utimens(self, parts, pairs):
        return -EROFS

    def statfs(self, parts):
        return None

    def unix_path(self, parts, binding=False):
        return -EROFS if binding else -ENOENT

    def host_root(self):
        return None


class HostFS(FS):
    """Plain host directory mounted as a guest filesystem."""

    def __init__(self, root_dir, read_only=False):
        if not os.path.isdir(root_dir):
            raise FileNotFoundError(f"not a directory: {root_dir}")
        self.root = os.path.realpath(root_dir)
        self.read_only = bool(read_only)

    def _path(self, parts):
        return self.root + "".join("/" + part for part in parts)

    def _open_parent(self, parts):
        fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            for part in parts:
                next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | NOFOLLOW_ANY, dir_fd=fd)
                os.close(fd)
                fd = next_fd
            return fd
        except OSError:
            os.close(fd)
            raise

    def lstat(self, parts):
        path = self._path(parts)
        try:
            st = os.lstat(path)
        except OSError:
            return None
        return apply_host_stat(st, path=path)

    def readlink(self, parts):
        if not parts:
            return -EINVAL
        try:
            parent = self._open_parent(parts[:-1])
            try:
                return os.readlink(parts[-1], dir_fd=parent)
            finally:
                os.close(parent)
        except OSError as error:
            return -linux_errno(error)

    def open(self, parts, flags, mode, must_dir):
        writing = not (flags & O_PATH) and ((flags & O_ACCMODE) != O_RDONLY or bool(flags & (O_CREAT | O_TRUNC)))
        if writing and self.read_only:
            return -EROFS
        if not parts:
            if not (flags & O_PATH) and (flags & O_ACCMODE) != O_RDONLY:
                return -EISDIR
            return (None, True)
        try:
            parent = self._open_parent(parts[:-1])
        except OSError as error:
            return -linux_errno(error)
        try:
            name = parts[-1]
            try:
                st = os.lstat(name, dir_fd=parent)
            except FileNotFoundError:
                st = None
            if st is not None and stat.S_ISDIR(st.st_mode):
                if not (flags & O_PATH) and (flags & O_CREAT) and (flags & O_EXCL):
                    return -EEXIST
                if not (flags & O_PATH) and ((flags & O_ACCMODE) != O_RDONLY or (flags & O_TRUNC)):
                    return -EISDIR
                return (None, True)
            if st is not None and (must_dir or (flags & O_DIRECTORY)):
                return -ENOTDIR
            if st is not None and stat.S_ISLNK(st.st_mode) and (flags & O_PATH):
                return (None, False)
            if st is not None and stat.S_ISFIFO(st.st_mode) and (flags & O_PATH):
                return (HostPathHandle(self._path(parts)), False)
            if st is None and (must_dir or (flags & O_DIRECTORY)):
                return -EISDIR if (flags & O_CREAT) and not (flags & O_PATH) else -ENOENT
            if flags & O_PATH:
                host_flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
            else:
                host_flags = _host_open_flags(flags)
            fd = os.open(name, host_flags, mode, dir_fd=parent)
            return (fd, False)
        except OSError as error:
            return -linux_errno(error)
        finally:
            os.close(parent)

    def copy_to_fd(self, parts, dst_fd):
        if not parts:
            return -EISDIR
        try:
            parent = self._open_parent(parts[:-1])
        except OSError as error:
            return -linux_errno(error)
        try:
            src_fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent)
        except OSError as error:
            return -linux_errno(error)
        finally:
            os.close(parent)
        try:
            while True:
                chunk = os.read(src_fd, 262144)
                if not chunk:
                    break
                view = memoryview(chunk)
                while view:
                    view = view[os.write(dst_fd, view):]
            return 0
        except OSError as error:
            return -linux_errno(error)
        finally:
            os.close(src_fd)

    def read_program(self, parts, limit):
        if not parts:
            return -EACCES
        try:
            parent = self._open_parent(parts[:-1])
        except OSError as error:
            return -linux_errno(error)
        try:
            fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent)
        except OSError as error:
            return -linux_errno(error)
        finally:
            os.close(parent)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or not (info.st_mode & 0o111):
                return -EACCES
            if info.st_size > limit:
                return -ENOMEM
            chunks = []
            while True:
                part = os.read(fd, 65536)
                if not part:
                    break
                chunks.append(part)
            return b"".join(chunks)
        except OSError as error:
            return -linux_errno(error)
        finally:
            os.close(fd)

    def listing(self, parts):
        try:
            fd = self._open_parent(parts)
        except OSError as error:
            return -linux_errno(error)
        try:
            entries = {}
            with os.scandir(fd) as it:
                for entry in it:
                    try:
                        st = entry.stat(follow_symlinks=False)
                        entries[entry.name] = (st.st_ino, dtype_from_mode(st.st_mode))
                    except OSError:
                        pass
            return entries
        except OSError as error:
            return -linux_errno(error)
        finally:
            os.close(fd)

    def access(self, parts, mode, must_dir):
        if not parts:
            if (mode & os.W_OK) and self.read_only:
                return -EROFS
            return 0 if (not mode or os.access(self.root, mode)) else -EACCES
        try:
            parent = self._open_parent(parts[:-1])
        except OSError as error:
            return -linux_errno(error)
        try:
            info = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
            if must_dir and not stat.S_ISDIR(info.st_mode):
                return -ENOTDIR
            if (mode & os.W_OK) and self.read_only:
                return -EROFS
            if mode and not os.access(parts[-1], mode, dir_fd=parent, follow_symlinks=False):
                return -EACCES
            return 0
        except OSError as error:
            return -linux_errno(error)
        finally:
            os.close(parent)

    def mkdir(self, parts, mode):
        if self.read_only:
            return -EROFS
        if not parts:
            return -EEXIST
        try:
            parent = self._open_parent(parts[:-1])
            try:
                os.mkdir(parts[-1], host_dir_mode(mode), dir_fd=parent)
                if (mode & 0o700) != 0o700:
                    set_dir_mode_path(self._path(parts), mode)
                return 0
            finally:
                os.close(parent)
        except OSError as error:
            return -linux_errno(error)

    def symlink(self, target, parts):
        if self.read_only:
            return -EROFS
        if not parts:
            return -EEXIST
        try:
            parent = self._open_parent(parts[:-1])
            try:
                os.symlink(target, parts[-1], dir_fd=parent)
                return 0
            finally:
                os.close(parent)
        except OSError as error:
            return -linux_errno(error)

    def link(self, old_parts, new_parts):
        if self.read_only:
            return -EROFS
        if not old_parts or not new_parts:
            return -EPERM
        try:
            src_parent = self._open_parent(old_parts[:-1])
            try:
                if stat.S_ISDIR(os.lstat(old_parts[-1], dir_fd=src_parent).st_mode):
                    return -EPERM
                dst_parent = self._open_parent(new_parts[:-1])
                try:
                    os.link(old_parts[-1], new_parts[-1],
                            src_dir_fd=src_parent, dst_dir_fd=dst_parent, follow_symlinks=False)
                    return 0
                finally:
                    os.close(dst_parent)
            finally:
                os.close(src_parent)
        except OSError as error:
            return -linux_errno(error)

    def mknod(self, parts, kind, permissions, rdev=0):
        if self.read_only:
            return -EROFS
        if kind == stat.S_IFCHR:
            return -EPERM
        if not parts:
            return -EEXIST
        try:
            parent = self._open_parent(parts[:-1])
            try:
                if kind == S_IFIFO:
                    os.mkfifo(parts[-1], permissions, dir_fd=parent)
                else:
                    fd = os.open(parts[-1], os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
                                 permissions, dir_fd=parent)
                    os.close(fd)
                return 0
            finally:
                os.close(parent)
        except OSError as error:
            return -linux_errno(error)

    def unlink(self, parts, rmdir):
        if self.read_only:
            return -EROFS
        if not parts:
            return -EBUSY
        try:
            parent = self._open_parent(parts[:-1])
            try:
                if rmdir:
                    os.rmdir(parts[-1], dir_fd=parent)
                else:
                    if stat.S_ISDIR(os.lstat(parts[-1], dir_fd=parent).st_mode):
                        return -EISDIR  # macOS reports EPERM.
                    os.unlink(parts[-1], dir_fd=parent)
                return 0
            finally:
                os.close(parent)
        except OSError as error:
            return -linux_errno(error)

    def rename(self, old_parts, new_parts):
        if self.read_only:
            return -EROFS
        if not old_parts or not new_parts:
            return -EBUSY
        try:
            src_parent = self._open_parent(old_parts[:-1])
            try:
                dst_parent = self._open_parent(new_parts[:-1])
                try:
                    os.rename(old_parts[-1], new_parts[-1], src_dir_fd=src_parent, dst_dir_fd=dst_parent)
                    return 0
                finally:
                    os.close(dst_parent)
            finally:
                os.close(src_parent)
        except OSError as error:
            return -linux_errno(error)

    def chmod(self, parts, mode):
        if self.read_only:
            return -EROFS
        try:
            if not parts:
                os.chmod(self.root, host_dir_mode(mode))
                set_dir_mode_path(self.root, mode)
                return 0
            path = self._path(parts)
            is_dir = stat.S_ISDIR(os.lstat(path).st_mode)
            parent = self._open_parent(parts[:-1])
            try:
                os.chmod(parts[-1], host_dir_mode(mode) if is_dir else mode, dir_fd=parent)
                if is_dir:
                    set_dir_mode_path(path, mode)
                return 0
            finally:
                os.close(parent)
        except OSError as error:
            return -linux_errno(error)

    def chown(self, parts, uid, gid):
        if self.read_only:
            return -EROFS
        path = self._path(parts)
        try:
            os.lstat(path)
        except OSError as error:
            return -linux_errno(error)
        return set_owner_path(path, uid, gid)

    def utimens(self, parts, pairs):
        if self.read_only:
            return -EROFS
        try:
            if not parts:
                return _apply_utimens(self.root, pairs, follow_symlinks=True)
            parent = self._open_parent(parts[:-1])
            try:
                now_ns = time.time_ns()
                if all(ns == UTIME_OMIT for _, ns in pairs):
                    return 0
                current = os.lstat(parts[-1], dir_fd=parent)
                vals = []
                for (sec, nsec), cur in zip(pairs, (current.st_atime_ns, current.st_mtime_ns)):
                    if nsec == UTIME_NOW:
                        vals.append(now_ns)
                    elif nsec == UTIME_OMIT:
                        vals.append(cur)
                    else:
                        vals.append(sec * 1_000_000_000 + nsec)
                os.utime(parts[-1], ns=tuple(vals), dir_fd=parent, follow_symlinks=False)
                return 0
            finally:
                os.close(parent)
        except OSError as error:
            return -linux_errno(error)

    def statfs(self, parts):
        try:
            return os.statvfs(self.root)
        except OSError:
            return None

    def unix_path(self, parts, binding=False):
        if binding and self.read_only:
            return -EROFS
        return self._path(parts)

    def host_root(self):
        return self.root


class ImageFS(FS):
    """Read-only OCI/Docker image filesystem."""

    read_only = True

    def __init__(self, image_path):
        self.image = linux_image.Image(image_path)

    def close(self):
        self.image.close()

    def lstat(self, parts):
        node = self.image.lookup(parts)
        return node.stat() if node is not None else None

    def readlink(self, parts):
        node = self.image.lookup(parts)
        if node is None:
            return -ENOENT
        if not stat.S_ISLNK(node.mode):
            return -EINVAL
        return node.target

    def open(self, parts, flags, mode, must_dir):
        writing = not (flags & O_PATH) and ((flags & O_ACCMODE) != O_RDONLY or bool(flags & (O_CREAT | O_TRUNC)))
        if writing:
            return -EROFS
        node = self.image.lookup(parts)
        if node is None:
            return -ENOENT
        if stat.S_ISLNK(node.mode):
            if not (flags & O_PATH):
                return -ELOOP
            if must_dir or (flags & O_DIRECTORY):
                return -ENOTDIR
            return (None, False)
        if stat.S_ISDIR(node.mode):
            return (None, True)
        if must_dir or (flags & O_DIRECTORY):
            return -ENOTDIR
        if stat.S_ISREG(node.mode):
            return (ImageFile(self.image, node), False)
        return -EOPNOTSUPP

    def copy_to_fd(self, parts, dst_fd):
        node = self.image.lookup(parts)
        if node is None:
            return -ENOENT
        if not stat.S_ISREG(node.mode):
            return -EINVAL
        offset = 0
        remaining = node.size
        try:
            while remaining > 0:
                chunk = self.image.read(node, offset, min(262144, remaining))
                if not chunk:
                    break
                view = memoryview(chunk)
                while view:
                    view = view[os.write(dst_fd, view):]
                offset += len(chunk)
                remaining -= len(chunk)
            return 0
        except OSError as error:
            return -linux_errno(error)

    def read_program(self, parts, limit):
        node = self.image.lookup(parts)
        if node is None:
            return -ENOENT
        if not stat.S_ISREG(node.mode) or not (node.mode & 0o111):
            return -EACCES
        if node.size > limit:
            return -ENOMEM
        return self.image.read(node, 0, node.size)

    def listing(self, parts):
        node = self.image.lookup(parts)
        if node is None:
            return -ENOENT
        if not stat.S_ISDIR(node.mode):
            return -ENOTDIR
        return {name: (child.ino, dtype_from_mode(child.mode))
                for name, child in node.children.items()}


class SubtreeFS(FS):
    """View of a subdirectory inside another FS (used for submount overlays)."""

    def __init__(self, fs, prefix):
        self.fs = fs
        self.prefix = list(prefix)

    @property
    def read_only(self):
        return self.fs.read_only

    def _p(self, parts):
        return self.prefix + list(parts)

    def lstat(self, parts):
        return self.fs.lstat(self._p(parts))

    def readlink(self, parts):
        return self.fs.readlink(self._p(parts))

    def open(self, parts, flags, mode, must_dir):
        return self.fs.open(self._p(parts), flags, mode, must_dir)

    def copy_to_fd(self, parts, dst_fd):
        return self.fs.copy_to_fd(self._p(parts), dst_fd)

    def read_program(self, parts, limit):
        return self.fs.read_program(self._p(parts), limit)

    def listing(self, parts):
        return self.fs.listing(self._p(parts))

    def access(self, parts, mode, must_dir):
        return self.fs.access(self._p(parts), mode, must_dir)

    def mkdir(self, parts, mode):
        return self.fs.mkdir(self._p(parts), mode)

    def symlink(self, target, parts):
        return self.fs.symlink(target, self._p(parts))

    def link(self, old_parts, new_parts):
        return self.fs.link(self._p(old_parts), self._p(new_parts))

    def mknod(self, parts, kind, permissions, rdev=0):
        return self.fs.mknod(self._p(parts), kind, permissions, rdev=rdev)

    def unlink(self, parts, rmdir):
        return self.fs.unlink(self._p(parts), rmdir)

    def rename(self, old_parts, new_parts):
        return self.fs.rename(self._p(old_parts), self._p(new_parts))

    def chmod(self, parts, mode):
        return self.fs.chmod(self._p(parts), mode)

    def chown(self, parts, uid, gid):
        return self.fs.chown(self._p(parts), uid, gid)

    def utimens(self, parts, pairs):
        return self.fs.utimens(self._p(parts), pairs)

    def statfs(self, parts):
        return self.fs.statfs(self._p(parts))

    def unix_path(self, parts, binding=False):
        return self.fs.unix_path(self._p(parts), binding=binding)

    def sync(self):
        return self.fs.sync() if hasattr(self.fs, "sync") else 0

    def host_root(self):
        hroot = self.fs.host_root()
        if not hroot:
            return None
        return hroot + "".join("/" + part for part in self.prefix)


class ReadOnlyFS(FS):
    """Read-only wrapper over any FS (used for MS_RDONLY bind/remount)."""

    read_only = True

    def __init__(self, fs):
        self.fs = fs

    def lstat(self, parts):
        return self.fs.lstat(parts)

    def readlink(self, parts):
        return self.fs.readlink(parts)

    def open(self, parts, flags, mode, must_dir):
        writing = not (flags & O_PATH) and ((flags & O_ACCMODE) != O_RDONLY or bool(flags & (O_CREAT | O_TRUNC)))
        if writing:
            return -EROFS
        return self.fs.open(parts, flags, mode, must_dir)

    def copy_to_fd(self, parts, dst_fd):
        return self.fs.copy_to_fd(parts, dst_fd)

    def read_program(self, parts, limit):
        return self.fs.read_program(parts, limit)

    def listing(self, parts):
        return self.fs.listing(parts)

    def statfs(self, parts):
        return self.fs.statfs(parts)

    def mkdir(self, parts, mode):
        return -EEXIST if self.lstat(parts) is not None else -EROFS

    def symlink(self, target, parts):
        return -EEXIST if self.lstat(parts) is not None else -EROFS

    def mknod(self, parts, kind, mode, rdev=0):
        return -EEXIST if self.lstat(parts) is not None else -EROFS

    def unix_path(self, parts, binding=False):
        if binding:
            return -EROFS
        return self.fs.unix_path(parts, binding=False)

    def host_root(self):
        return self.fs.host_root()


def normalize_target(target):
    if not target or not target.startswith("/"):
        raise ValueError(f"mount target must be an absolute path: {target!r}")
    parts = []
    for part in target.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if parts:
                parts.pop()
            continue
        parts.append(part)
    return tuple(parts)


class StorageRegistry:
    """Owns the lifetime of mounted FS storage backends across MountTables.

    Multiple mount namespaces (cloned MountTables) share the same underlying
    FS instances (DiskFS, TmpFS, HostFS, etc.); closing one MountTable does
    not close shared backends. Closing the registry at VM shutdown closes
    every registered backend once.
    """

    def __init__(self):
        self._lock = threading.RLock()
        self._backends = []
        self._seen = set()

    def register(self, fs):
        with self._lock:
            ident = id(fs)
            if ident not in self._seen:
                self._seen.add(ident)
                self._backends.append(fs)
        return fs

    def close(self):
        with self._lock:
            backends = list(self._backends)
            self._backends.clear()
            self._seen.clear()
        for fs in backends:
            try:
                fs.close()
            except Exception:
                pass


class NsFileFS(FS):
    """Single-file filesystem representing a bind-mounted /proc/<pid>/ns/<kind>."""
    NSFS_MAGIC = 0x6E736673

    def __init__(self, ns_handle):
        self.kind = ns_handle.kind
        self.ns = ns_handle.ns
        self.read_only = True

    def lstat(self, parts):
        if parts:
            return None
        return linux_ns.NsHandle(self.kind, self.ns).stat()

    def open(self, parts, flags, mode, must_dir):
        if parts:
            return -ENOENT
        if must_dir or (flags & O_DIRECTORY):
            return -ENOTDIR
        return (linux_ns.NsHandle(self.kind, self.ns), False)

    def access(self, parts, mode, must_dir):
        if parts:
            return -ENOENT
        if must_dir:
            return -ENOTDIR
        return -EROFS if (mode & os.W_OK) else 0

    def statfs(self, parts):
        return type("NsStatVFS", (), {
            "f_type": self.NSFS_MAGIC, "f_frsize": 4096,
            "f_blocks": 0, "f_bfree": 0, "f_bavail": 0, "f_files": 0, "f_ffree": 0,
        })()


class PtyBindFS(FS):
    """Single-file filesystem representing a bind-mounted /dev/pts/<N> (e.g. /dev/console)."""

    def __init__(self, pty_number, read_only=False):
        self.pty_number = pty_number
        self.read_only = bool(read_only)

    def lstat(self, parts):
        return None

    def access(self, parts, mode, must_dir):
        if parts:
            return -ENOENT
        if must_dir:
            return -ENOTDIR
        return 0


class LayerDirectory(HostFS):
    """Host directory with reserved .wh. entries. An otherwise empty
    directory must shed its private markers before rmdir."""
    def unlink(self, parts, rmdir):
        if rmdir and parts and not self.read_only:
            try:
                fd = self._open_parent(parts)
                try:
                    names = os.listdir(fd)
                    if any(not n.startswith(WHITEOUT_PREFIX) for n in names):
                        return -ENOTEMPTY
                    for name in names:
                        os.unlink(name, dir_fd=fd)
                finally:
                    os.close(fd)
            except OSError as error:
                return -linux_errno(error)
        return super().unlink(parts, rmdir)


class LaunchStack(FS):
    """Ordered layer specs. Before the first EL0 dispatch the launcher
    only needs to locate the initial program and its interpreter."""
    def __init__(self, lower, upper):
        self.lower, self.upper = lower, upper
        self.read_only = upper.read_only

    def layers(self, prefix=()):
        fs = self
        while True:
            if isinstance(fs, SubtreeFS):
                prefix = tuple(fs.prefix) + prefix
                fs = fs.fs
            elif isinstance(fs, LaunchStack):
                yield fs.upper, prefix, isinstance(fs.upper, HostFS)
                fs = fs.lower
            else:
                yield fs, prefix, False
                break

    def _find(self, parts):
        for fs, prefix, markers in self.layers():
            path = list(prefix) + parts
            if markers and any(p.startswith(WHITEOUT_PREFIX) for p in path):
                return None
            info = fs.lstat(path)
            if info is not None:
                return fs, path, info
            if markers:
                for i, part in enumerate(path):
                    if (fs.lstat(path[:i] + [OPAQUE_MARKER]) is not None or
                            fs.lstat(path[:i] + [WHITEOUT_PREFIX + part]) is not None):
                        return None

    def lstat(self, parts):
        found = self._find(parts)
        return found[2] if found else None

    def readlink(self, parts):
        found = self._find(parts)
        return found[0].readlink(found[1]) if found else -ENOENT

    def read_program(self, parts, limit):
        found = self._find(parts)
        return found[0].read_program(found[1], limit) if found else -ENOENT

    def host_root(self):
        return self.upper.host_root()


class MountTable:
    """Routes guest paths to mounted FS instances via longest-prefix matching.

    A MountTable represents one mount namespace's view of paths -> FS backends.
    Storage backend ownership lives in `registry`, so cloned MountTables share
    the same underlying DiskFS/TmpFS/HostFS instances without duplicating them.
    """

    def __init__(self, registry=None, owns_registry=None):
        self.id = linux_ns._alloc_id()
        self.registry = registry if registry is not None else StorageRegistry()
        self._owns_registry = (registry is None) if owns_registry is None else owns_registry
        self.mounts = {}  # tuple[str, ...] -> FS
        self._under = {}  # tuple[str, ...] -> underlying FS directly beneath this mountpoint
        self.proc_mounts = {("proc",)}
        self.old_root = None
        self._stacked_old_root = False
        self._detached_old_root = False
        self.generation = 0

    def clone(self):
        """Returns an independent MountTable sharing the same storage backends."""
        copy = MountTable(registry=self.registry, owns_registry=False)
        copy.mounts = dict(self.mounts)
        copy._under = dict(self._under)
        copy.proc_mounts = set(self.proc_mounts)
        copy.old_root = self.old_root
        copy._stacked_old_root = self._stacked_old_root
        copy._detached_old_root = self._detached_old_root
        copy.generation = self.generation
        return copy

    def has_proc(self):
        return ("proc",) in self.proc_mounts

    def mount_proc(self, target_parts):
        self.proc_mounts.add(tuple(target_parts))

    def close(self):
        self.mounts.clear()
        self._under.clear()
        if self._owns_registry:
            self.registry.close()

    def _register(self, fs):
        return self.registry.register(fs)

    def mount(self, target, fs):
        """Replaces the directory branch at `target` with `fs`."""
        mp = normalize_target(target) if isinstance(target, str) else tuple(target)
        _, prev_fs, prev_rel = self.resolve(list(mp))
        under = None if prev_fs is None else (prev_fs if not prev_rel else SubtreeFS(prev_fs, prev_rel))
        # Drop any existing mounts at or beneath `mp` since this mount replaces the branch.
        for existing in list(self.mounts):
            if existing[:len(mp)] == mp:
                del self.mounts[existing]
                self._under.pop(existing, None)
        self.mounts[mp] = self._register(fs)
        if under is not None:
            self._under[mp] = under

    def overlay(self, target, upper_dir, read_only=False):
        """Stacks an OverlayFS on top of whatever is currently mounted at `target`."""
        from fs.overlay import OverlayFS
        mp = normalize_target(target) if isinstance(target, str) else tuple(target)
        _, base_fs, rel = self.resolve(list(mp))
        if base_fs is None:
            raise ValueError(f"cannot overlay {'/' + '/'.join(mp)}: no filesystem mounted beneath it")
        lower = base_fs if not rel else SubtreeFS(base_fs, rel)
        self.mounts[mp] = self._register(OverlayFS(lower, upper_dir, read_only=read_only))
        self._under[mp] = lower

    def overlay_image(self, target, image_path):
        """Stacks a read-only ImageOverlayFS on top of whatever is currently mounted at `target`."""
        from fs.overlay import ImageOverlayFS
        mp = normalize_target(target) if isinstance(target, str) else tuple(target)
        _, base_fs, rel = self.resolve(list(mp))
        if base_fs is None:
            raise ValueError(f"cannot overlay image at {'/' + '/'.join(mp)}: no filesystem mounted beneath it")
        lower = base_fs if not rel else SubtreeFS(base_fs, rel)
        self.mounts[mp] = self._register(ImageOverlayFS(lower, image_path))
        self._under[mp] = lower

    def hole(self, target):
        """Punches a pass-through hole at `target` through its enclosing mount or
        overlay, routing reads and writes under `target` straight to the
        underlying filesystem."""
        from fs.overlay import ImageOverlayFS, OverlayFS
        mp = normalize_target(target) if isinstance(target, str) else tuple(target)
        enc_mp, enc_fs, rel = self.resolve(list(mp))
        if enc_fs is None:
            raise ValueError(f"cannot punch hole at {'/' + '/'.join(mp)}: no filesystem mounted there")
        under = self._under.get(enc_mp)
        if under is None:
            raise ValueError(
                f"cannot punch hole at {'/' + '/'.join(mp)}: no underlying filesystem beneath {'/' + '/'.join(enc_mp)}"
            )
        target_fs = under if not rel else SubtreeFS(under, rel)
        self.mounts[mp] = target_fs
        if isinstance(under, (OverlayFS, ImageOverlayFS, LaunchStack)):
            self._under[mp] = under.lower if not rel else SubtreeFS(under.lower, rel)
        elif enc_mp in self._under and isinstance(under, SubtreeFS):
            self._under.pop(mp, None)
        else:
            self._under.pop(mp, None)

    def umount(self, target, detach=False):
        """Unmounts `target`. Returns 0 or negative Linux errno."""
        mp = normalize_target(target) if isinstance(target, str) else tuple(target)
        if mp == ():
            if detach and self._stacked_old_root:
                self._stacked_old_root = False
                self._detached_old_root = True
                return 0
            if detach and self._detached_old_root:
                self._detached_old_root = False
                return -EINVAL
            return -EBUSY
        if self.old_root == mp:
            self.old_root = None
        children = [other for other in self.mounts if len(other) > len(mp) and other[:len(mp)] == mp]
        proc_matches = [pm for pm in self.proc_mounts if len(pm) >= len(mp) and pm[:len(mp)] == mp]
        if mp not in self.mounts:
            if mp in self.proc_mounts:
                for pm in proc_matches:
                    self.proc_mounts.discard(pm)
                return 0
            if detach and (children or proc_matches):
                for child in children:
                    self.mounts.pop(child, None)
                    self._under.pop(child, None)
                for pm in proc_matches:
                    self.proc_mounts.discard(pm)
                return 0
            return -EINVAL if self.lstat(list(mp)) is not None else -ENOENT
        if children and not detach:
            return -EBUSY
        del self.mounts[mp]
        self._under.pop(mp, None)
        for child in children:
            self.mounts.pop(child, None)
            self._under.pop(child, None)
        for pm in proc_matches:
            self.proc_mounts.discard(pm)
        return 0

    def remount(self, target, read_only):
        """Toggles read-only flag on an existing mount point."""
        mp = normalize_target(target) if isinstance(target, str) else tuple(target)
        cur = self.mounts.get(mp)
        if cur is None:
            return -EINVAL
        if read_only:
            if not isinstance(cur, ReadOnlyFS):
                self.mounts[mp] = ReadOnlyFS(cur)
        else:
            if isinstance(cur, ReadOnlyFS):
                cur = cur.fs
            if cur.read_only:
                return -EACCES
            self.mounts[mp] = cur
        return 0

    def bind_mount(self, source_parts, target_parts, recursive=False, read_only=False):
        """Bind-mounts `source_parts` onto `target_parts`."""
        src_mp = tuple(source_parts)
        tgt_mp = tuple(target_parts)
        _, base_fs, rel = self.resolve(list(src_mp))
        if base_fs is None:
            return -ENOENT
        if self._fallback_resolv_conf(list(src_mp), base_fs, rel, base_fs.lstat(rel)):
            real = os.path.realpath(HOST_RESOLV_CONF)
            parent, base = os.path.split(real)
            src_fs = SubtreeFS(HostFS(parent, read_only=True), [base])
        else:
            src_fs = base_fs if not rel else SubtreeFS(base_fs, rel)
        if read_only and not isinstance(src_fs, ReadOnlyFS):
            src_fs = ReadOnlyFS(src_fs)
        # Snapshot submounts before modifying self.mounts (in case target == source).
        submounts = []
        if recursive:
            for existing_mp, existing_fs in list(self.mounts.items()):
                if len(existing_mp) > len(src_mp) and existing_mp[:len(src_mp)] == src_mp:
                    suffix = existing_mp[len(src_mp):]
                    sub_fs = ReadOnlyFS(existing_fs) if (read_only and not isinstance(existing_fs, ReadOnlyFS)) else existing_fs
                    submounts.append((tgt_mp + suffix, sub_fs))
        self.mount(tgt_mp, src_fs)
        for sub_mp, sub_fs in submounts:
            self.mounts[sub_mp] = self._register(sub_fs)
        return 0

    def move_mount(self, source_parts, target_parts):
        """Moves an existing mount (and its submounts) from `source_parts` to `target_parts`."""
        src_mp = tuple(source_parts)
        tgt_mp = tuple(target_parts)
        if src_mp not in self.mounts:
            return -EINVAL
        if src_mp == () or tgt_mp[:len(src_mp)] == src_mp:
            return -EINVAL
        moved = {}
        for mp in list(self.mounts):
            if mp[:len(src_mp)] == src_mp:
                moved[tgt_mp + mp[len(src_mp):]] = self.mounts.pop(mp)
                self._under.pop(mp, None)
        for mp in list(self.mounts):
            if mp[:len(tgt_mp)] == tgt_mp:
                self.mounts.pop(mp)
                self._under.pop(mp, None)
        self.mounts.update(moved)
        moved_proc = set()
        for pm in list(self.proc_mounts):
            if pm[:len(src_mp)] == src_mp:
                self.proc_mounts.discard(pm)
                moved_proc.add(tgt_mp + pm[len(src_mp):])
            elif pm[:len(tgt_mp)] == tgt_mp:
                self.proc_mounts.discard(pm)
        self.proc_mounts.update(moved_proc)
        return 0

    def pivot_root(self, new_root_parts, put_old_parts):
        """Pivots the root mount to `new_root_parts`, placing the old root at `put_old_parts`."""
        new_mp = tuple(new_root_parts)
        old_mp = tuple(put_old_parts)
        if new_mp == ():
            return -EBUSY
        if new_mp not in self.mounts:
            return -EINVAL
        if len(old_mp) < len(new_mp) or old_mp[:len(new_mp)] != new_mp:
            return -EINVAL
        put_old_rel = old_mp[len(new_mp):]
        old_mounts = dict(self.mounts)
        old_under = dict(self._under)
        new_mounts = {}
        new_under = {}
        if put_old_rel == ():
            # pivot_root(".", ".") stacks the new root over the old root;
            # a subsequent umount2(".", MNT_DETACH) drops the stacked old root.
            for mp, fs in old_mounts.items():
                if len(mp) >= len(new_mp) and mp[:len(new_mp)] == new_mp:
                    dst = mp[len(new_mp):]
                    new_mounts[dst] = fs
                    if mp in old_under:
                        new_under[dst] = old_under[mp]
            self.mounts = new_mounts
            self._under = new_under
            self.proc_mounts = {pm[len(new_mp):] for pm in self.proc_mounts
                                if len(pm) >= len(new_mp) and pm[:len(new_mp)] == new_mp}
            self.old_root = None
            self._stacked_old_root = True
            self._detached_old_root = False
            self.generation += 1
            return 0
        for mp, fs in old_mounts.items():
            if len(mp) >= len(new_mp) and mp[:len(new_mp)] == new_mp:
                dst = mp[len(new_mp):]
            else:
                dst = put_old_rel + mp
            new_mounts[dst] = fs
            if mp in old_under:
                new_under[dst] = old_under[mp]
        self.mounts = new_mounts
        self._under = new_under
        self.proc_mounts = {
            pm[len(new_mp):] if len(pm) >= len(new_mp) and pm[:len(new_mp)] == new_mp else put_old_rel + pm
            for pm in self.proc_mounts
        }
        self.old_root = put_old_rel
        self._stacked_old_root = False
        self.generation += 1
        return 0

    def apply_guest_spec(self, spec):
        """Preserve the ordered layers for the EL0 mount table."""
        if spec["op"] not in ("overlay", "overlay-image"):
            return self.apply_spec(spec)
        mp = normalize_target(spec["target"])
        _, base, rel = self.resolve(list(mp))
        if base is None:
            raise ValueError("no filesystem mounted beneath overlay")
        if spec["op"] == "overlay-image":
            upper = ImageFS(spec["source"])
        else:
            if not spec["ro"]:
                os.makedirs(spec["source"], exist_ok=True)
            upper = LayerDirectory(spec["source"], read_only=spec["ro"])
        lower = SubtreeFS(base, rel) if rel else base
        self.mounts[mp] = LaunchStack(lower, self._register(upper))
        self._under[mp] = lower

    def apply_spec(self, spec):
        op = spec["op"]
        source = spec["source"]
        target = spec["target"]
        ro = bool(spec.get("ro", False))
        if op == "mount":
            self.mount(target, HostFS(source, read_only=ro))
        elif op == "image":
            self.mount(target, ImageFS(source))
        elif op == "overlay":
            self.overlay(target, source, read_only=ro)
        elif op == "overlay-image":
            self.overlay_image(target, source)
        elif op == "tmpfs":
            self.mount(target, TmpFS(max_bytes=linux_tmpfs.parse_size(source), read_only=ro))
        elif op == "disk":
            self.mount(target, DiskFS(source, read_only=ro))
        elif op == "hole":
            self.hole(target)
        else:
            raise ValueError(f"unknown mount operation: {op}")

    def resolve(self, parts):
        """Returns (mountpoint_tuple, fs, rel_parts) or (None, None, parts)."""
        for i in range(len(parts), -1, -1):
            mp = tuple(parts[:i])
            fs = self.mounts.get(mp)
            if fs is not None:
                return mp, fs, list(parts[i:])
        return None, None, list(parts)

    def _is_mount_ancestor(self, parts):
        key = tuple(parts)
        n = len(key)
        return any(len(mp) > n and mp[:n] == key for mp in self.mounts)

    def _child_mounts(self, parts):
        key = tuple(parts)
        n = len(key)
        names = set()
        for mp in self.mounts:
            if len(mp) > n and mp[:n] == key:
                names.add(mp[n])
        return names

    def _synthetic_dir_stat(self, parts):
        ino = 0x70000000 + (hash(tuple(parts)) & 0x0FFFFFFF)
        return linux_image.ImageStat(ino=ino, mode=stat.S_IFDIR | 0o755, nlink=2, size=0, mtime_ns=0)

    def _fallback_resolv_conf(self, parts, fs, rel, info):
        if HOST_RESOLV_CONF is None or parts != ["etc", "resolv.conf"]:
            return False
        if info is None:
            parent = fs.lstat(rel[:-1])
            return parent is not None and stat.S_ISDIR(parent.st_mode)
        return stat.S_ISREG(info.st_mode) and info.st_size == 0

    def walk_link(self, parts, cursor):
        """Check one prefix for a symlink, resolving nested mounts at each step."""
        _, fs, rel = self.resolve(parts)
        if fs is None:
            return None, None
        if self._is_mount_ancestor(parts):
            return None, None
        advance = getattr(fs, "walk_link", None)
        if advance is not None:
            return advance(rel, cursor)
        info = fs.lstat(rel)
        if info and stat.S_ISLNK(info.st_mode):
            return fs.readlink(rel), None
        return None, None

    def lstat(self, parts):
        _, fs, rel = self.resolve(parts)
        if fs is not None:
            info = fs.lstat(rel)
            if self._fallback_resolv_conf(parts, fs, rel, info):
                try:
                    host_info = os.stat(HOST_RESOLV_CONF)
                    if host_info.st_size > 0:
                        return host_info
                except OSError:
                    pass
            if info is not None:
                return info
        if self._is_mount_ancestor(parts):
            return self._synthetic_dir_stat(parts)
        return None

    def readlink(self, parts):
        _, fs, rel = self.resolve(parts)
        if fs is None:
            return -ENOENT
        return fs.readlink(rel)

    def open(self, parts, flags, mode, must_dir):
        _, fs, rel = self.resolve(parts)
        if fs is None:
            if self._is_mount_ancestor(parts):
                if (flags & O_ACCMODE) != O_RDONLY or (flags & (O_CREAT | O_TRUNC)):
                    return -EROFS
                return (None, True)
            return -ENOENT
        if (HOST_RESOLV_CONF is not None and parts == ["etc", "resolv.conf"] and not must_dir
                and (flags & O_ACCMODE) == O_RDONLY and not (flags & (O_CREAT | O_TRUNC | O_DIRECTORY))):
            info = fs.lstat(rel)
            if self._fallback_resolv_conf(parts, fs, rel, info):
                try:
                    if os.stat(HOST_RESOLV_CONF).st_size > 0:
                        return (os.open(HOST_RESOLV_CONF, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)), False)
                except OSError:
                    pass
        res = fs.open(rel, flags, mode, must_dir)
        if res == -ENOENT and self._is_mount_ancestor(parts):
            if (flags & O_ACCMODE) != O_RDONLY or (flags & (O_CREAT | O_TRUNC)):
                return -EROFS
            return (None, True)
        return res

    def read_program(self, parts, limit):
        _, fs, rel = self.resolve(parts)
        if fs is None:
            return -ENOENT
        return fs.read_program(rel, limit)

    def listing(self, parts, tty_mod=None):
        _, fs, rel = self.resolve(parts)
        entries = {}
        if fs is not None:
            res = fs.listing(rel)
            if isinstance(res, int):
                if not self._is_mount_ancestor(parts):
                    return res
            else:
                entries.update(res)
        elif not self._is_mount_ancestor(parts):
            return -ENOENT

        for name in self._child_mounts(parts):
            if name not in entries:
                entries[name] = (self._synthetic_dir_stat(list(parts) + [name]).st_ino, 4)

        if not parts and self.has_proc():
            entries.setdefault("proc", (linux_proc.lookup(["proc"]).ino(), 4))
        elif parts == ["dev"]:
            entries.setdefault("ptmx", (0xD002, 2))
            entries.setdefault("pts", (0xD001, 4))
            entries.setdefault("tty", (0xD003, 2))
            # The service's fake devices (linux_files.DEVICES), by minor.
            for name, minor in (("null", 3), ("zero", 5), ("full", 7), ("random", 8), ("urandom", 9), ("kmsg", 11)):
                entries.setdefault(name, (minor, 2))

        self_info = self.lstat(parts)
        parent_info = self.lstat(parts[:-1]) if parts else self_info
        self_ino = self_info.st_ino if self_info is not None else 1
        parent_ino = parent_info.st_ino if parent_info is not None else self_ino
        result = [(self_ino, 4, b"."), (parent_ino, 4, b"..")]
        for name in sorted(entries):
            ino, dtype = entries[name]
            result.append((ino, dtype, os.fsencode(name)))
        return result

    def access(self, parts, mode, must_dir):
        _, fs, rel = self.resolve(parts)
        if fs is None:
            if self._is_mount_ancestor(parts):
                return -EROFS if (mode & os.W_OK) else 0
            return -ENOENT
        res = fs.access(rel, mode, must_dir)
        if res == -ENOENT and self._is_mount_ancestor(parts):
            return -EROFS if (mode & os.W_OK) else 0
        return res

    def mkdir(self, parts, mode):
        if tuple(parts) in self.mounts or self._is_mount_ancestor(parts):
            return -EEXIST
        _, fs, rel = self.resolve(parts)
        if fs is None:
            return -ENOENT
        return fs.mkdir(rel, mode)

    def symlink(self, target, parts):
        if tuple(parts) in self.mounts or self._is_mount_ancestor(parts):
            return -EEXIST
        _, fs, rel = self.resolve(parts)
        if fs is None:
            return -ENOENT
        return fs.symlink(target, rel)

    def link(self, old_parts, new_parts):
        mp1, fs1, rel1 = self.resolve(old_parts)
        mp2, fs2, rel2 = self.resolve(new_parts)
        if fs1 is None or fs2 is None:
            return -ENOENT
        if mp1 != mp2:
            return -EXDEV
        if not rel1 or not rel2:
            return -EPERM
        return fs1.link(rel1, rel2)

    def mknod(self, parts, kind, permissions, rdev=0):
        if tuple(parts) in self.mounts or self._is_mount_ancestor(parts):
            return -EEXIST
        _, fs, rel = self.resolve(parts)
        if fs is None:
            return -ENOENT
        return fs.mknod(rel, kind, permissions, rdev=rdev)

    def unlink(self, parts, rmdir):
        if tuple(parts) in self.mounts or (rmdir and self._is_mount_ancestor(parts)):
            return -EBUSY
        _, fs, rel = self.resolve(parts)
        if fs is None:
            return -ENOENT
        return fs.unlink(rel, rmdir)

    def rename(self, old_parts, new_parts):
        if tuple(old_parts) in self.mounts or tuple(new_parts) in self.mounts:
            return -EBUSY
        mp1, fs1, rel1 = self.resolve(old_parts)
        mp2, fs2, rel2 = self.resolve(new_parts)
        if fs1 is None or fs2 is None:
            return -ENOENT
        if mp1 != mp2:
            return -EXDEV
        if not rel1 or not rel2:
            return -EBUSY
        return fs1.rename(rel1, rel2)

    def chmod(self, parts, mode):
        _, fs, rel = self.resolve(parts)
        if fs is None:
            return -EROFS if self._is_mount_ancestor(parts) else -ENOENT
        return fs.chmod(rel, mode)

    def chown(self, parts, uid, gid):
        _, fs, rel = self.resolve(parts)
        if fs is None:
            return -EROFS if self._is_mount_ancestor(parts) else -ENOENT
        return fs.chown(rel, uid, gid)

    def utimens(self, parts, pairs):
        _, fs, rel = self.resolve(parts)
        if fs is None:
            return -EROFS if self._is_mount_ancestor(parts) else -ENOENT
        return fs.utimens(rel, pairs)

    def statfs(self, parts):
        _, fs, rel = self.resolve(parts)
        if fs is None:
            return None
        return fs.statfs(rel)

    def is_readonly(self, parts):
        _, fs, _ = self.resolve(parts)
        if fs is None:
            return False
        return isinstance(fs, ReadOnlyFS) or bool(getattr(fs, "read_only", False))

    def sync(self, parts):
        _, fs, _ = self.resolve(parts)
        if fs is not None and hasattr(fs, "sync"):
            return fs.sync()
        return 0

    def unix_path(self, parts, binding=False):
        _, fs, rel = self.resolve(parts)
        if fs is None:
            return -ENOENT
        return fs.unix_path(rel, binding=binding)

    def guest_path_for_host(self, host_path):
        """Maps a real host path back to a guest path if it sits under a HostFS/OverlayFS mount."""
        best = None
        for mp, fs in self.mounts.items():
            hroot = fs.host_root()
            if not hroot:
                continue
            prefix = hroot.rstrip("/")
            if host_path == prefix:
                cand = "/" + "/".join(mp)
            elif host_path.startswith(prefix + "/"):
                rel = host_path[len(prefix):]
                cand = ("/" + "/".join(mp) if mp else "") + rel
            else:
                continue
            if best is None or len(prefix) > best[0]:
                best = (len(prefix), cand)
        return best[1] if best is not None else None
