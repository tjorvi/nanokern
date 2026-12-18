"""Overlay filesystems served by Python: host-directory overlays with .wh.
whiteouts, read-only image overlays, and the stacked overlays the mount(2)
call builds (.ovlwh. whiteouts). Imported lazily: the guest VFS composes
overlays in EL0, and TODO.md plans to retire these."""
import errno
import os
import stat
from fs.vfs import (
    EACCES, EBUSY, EEXIST, EINVAL, EISDIR, ELOOP, ENOENT, ENOMEM, ENOTDIR, ENOTEMPTY,
    EOPNOTSUPP, EPERM, EROFS, FS, HostPathHandle, ImageFS, OPAQUE_MARKER, O_ACCMODE,
    O_CREAT, O_DIRECTORY, O_EXCL, O_PATH, O_RDONLY, O_TRUNC, O_WRONLY, S_IFIFO,
    WHITEOUT_PREFIX, _apply_utimens, _host_open_flags, apply_host_stat, dtype_from_mode,
    host_dir_mode, linux_errno, set_dir_mode_path, set_owner_path)


class OverlayFS(FS):
    """Host-directory overlay (with whiteouts) stacked over any lower FS."""

    def __init__(self, lower, upper_dir, read_only=False):
        self.lower = lower
        self.read_only = bool(read_only)
        if self.read_only:
            if not os.path.isdir(upper_dir):
                raise FileNotFoundError(f"not a directory: {upper_dir}")
        else:
            os.makedirs(upper_dir, exist_ok=True)
        self.upper = os.path.realpath(upper_dir)

    def upper_path(self, parts):
        return self.upper + "".join("/" + part for part in parts)

    def _whiteout_path(self, parent_parts, name):
        return self.upper_path(list(parent_parts) + [WHITEOUT_PREFIX + name])

    def _opaque_path(self, dir_parts):
        return self.upper_path(list(dir_parts) + [OPAQUE_MARKER])

    def _is_whiteout_name(self, name):
        return name.startswith(WHITEOUT_PREFIX)

    def _is_hidden(self, parts):
        for i in range(1, len(parts) + 1):
            name = parts[i - 1]
            if self._is_whiteout_name(name):
                return True
            if os.path.lexists(self._whiteout_path(parts[:i - 1], name)):
                return True
            if i < len(parts):
                upath = self.upper_path(parts[:i])
                try:
                    st = os.lstat(upath)
                except OSError:
                    st = None
                if st is not None:
                    if not stat.S_ISDIR(st.st_mode):
                        return True
                    if os.path.lexists(self._opaque_path(parts[:i])):
                        return True
        if os.path.lexists(self._opaque_path([])) and parts:
            return True
        return False

    def _lookup(self, parts):
        """Returns ('upper', stat), ('lower', stat), or (None, None)."""
        if any(self._is_whiteout_name(part) for part in parts):
            return None, None
        upath = self.upper_path(parts)
        try:
            st = os.lstat(upath)
            return "upper", apply_host_stat(st, path=upath)
        except OSError:
            pass
        if self._is_hidden(parts):
            return None, None
        info = self.lower.lstat(parts)
        if info is not None:
            return "lower", info
        return None, None

    def _lower_visible(self, parts):
        if not parts:
            return self.lower.lstat([]) is not None
        if self._is_hidden(parts[:-1]):
            return False
        if os.path.lexists(self._opaque_path(parts[:-1])):
            return False
        return self.lower.lstat(parts) is not None

    def _ensure_upper_dir(self, parts):
        for i in range(1, len(parts) + 1):
            sub = parts[:i]
            upath = self.upper_path(sub)
            try:
                st = os.lstat(upath)
                if not stat.S_ISDIR(st.st_mode):
                    raise OSError(errno.ENOTDIR, "not a directory")
                continue
            except FileNotFoundError:
                pass
            info = self.lower.lstat(sub)
            if info is None or not stat.S_ISDIR(info.st_mode):
                raise OSError(errno.ENOENT, "missing parent directory")
            mode = (stat.S_IMODE(info.st_mode) & 0o7777) | 0o700
            os.mkdir(upath, mode)

    def _clear_whiteout(self, parts):
        if not parts:
            return
        wh = self._whiteout_path(parts[:-1], parts[-1])
        try:
            os.unlink(wh)
        except FileNotFoundError:
            pass

    def _create_whiteout(self, parts):
        if not parts:
            return
        self._ensure_upper_dir(parts[:-1])
        wh = self._whiteout_path(parts[:-1], parts[-1])
        fd = os.open(wh, os.O_CREAT | os.O_WRONLY, 0o644)
        os.close(fd)

    def _copy_up(self, parts, for_write=False):
        """Ensures `parts` exists in `upper`, copying from `lower` if needed."""
        upath = self.upper_path(parts)
        if os.path.lexists(upath):
            return upath
        if self._is_hidden(parts):
            return -ENOENT
        info = self.lower.lstat(parts)
        if info is None:
            return -ENOENT
        try:
            self._ensure_upper_dir(parts[:-1])
            self._clear_whiteout(parts)
            mode = stat.S_IMODE(info.st_mode)
            if stat.S_ISDIR(info.st_mode):
                os.mkdir(upath, (mode & 0o7777) | 0o700)
                return upath
            if stat.S_ISLNK(info.st_mode):
                target = self.lower.readlink(parts)
                if isinstance(target, int):
                    return target
                os.symlink(target, upath)
                return upath
            if stat.S_ISREG(info.st_mode):
                create_mode = (mode & 0o7777) | 0o600
                fd = os.open(upath, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, create_mode)
                try:
                    rc = self.lower.copy_to_fd(parts, fd)
                    if rc < 0:
                        os.unlink(upath)
                        return rc
                finally:
                    os.close(fd)
                if not for_write:
                    try:
                        os.chmod(upath, mode & 0o7777)
                    except OSError:
                        pass
                try:
                    os.utime(upath, ns=(info.st_atime_ns, info.st_mtime_ns))
                except OSError:
                    pass
                return upath
            if stat.S_ISFIFO(info.st_mode):
                os.mkfifo(upath, mode & 0o7777)
                return upath
            return -EOPNOTSUPP
        except OSError as error:
            return -linux_errno(error)

    def _copy_up_tree(self, parts):
        """Materializes an entire directory subtree into `upper` (for directory rename)."""
        rc = self._copy_up(parts)
        if isinstance(rc, int):
            return rc
        entries = self.listing(parts)
        if isinstance(entries, int):
            return entries
        for name, (_, dtype) in entries.items():
            child = list(parts) + [name]
            if dtype == 4:  # DT_DIR
                sub = self._copy_up_tree(child)
            else:
                sub = self._copy_up(child)
            if isinstance(sub, int):
                return sub
        return 0

    def _remove_upper_tree(self, upath):
        st = os.lstat(upath)
        if stat.S_ISDIR(st.st_mode):
            for entry in os.listdir(upath):
                self._remove_upper_tree(os.path.join(upath, entry))
            os.rmdir(upath)
        else:
            os.unlink(upath)

    def lstat(self, parts):
        _, info = self._lookup(parts)
        return info

    def readlink(self, parts):
        source, info = self._lookup(parts)
        if source is None:
            return -ENOENT
        if not stat.S_ISLNK(info.st_mode):
            return -EINVAL
        if source == "upper":
            try:
                return os.readlink(self.upper_path(parts))
            except OSError as error:
                return -linux_errno(error)
        return self.lower.readlink(parts)

    def open(self, parts, flags, mode, must_dir):
        writing = not (flags & O_PATH) and ((flags & O_ACCMODE) != O_RDONLY or bool(flags & (O_CREAT | O_TRUNC)))
        if writing and self.read_only:
            return -EROFS
        if any(self._is_whiteout_name(part) for part in parts):
            return -ENOENT
        source, info = self._lookup(parts)
        if source is None:
            if not (flags & O_CREAT) or (flags & O_PATH):
                return -ENOENT
            if must_dir or (flags & O_DIRECTORY):
                return -EISDIR
            parent_src, parent_info = self._lookup(parts[:-1])
            if parent_src is None:
                return -ENOENT
            if not stat.S_ISDIR(parent_info.st_mode):
                return -ENOTDIR
            try:
                self._ensure_upper_dir(parts[:-1])
                self._clear_whiteout(parts)
                fd = os.open(self.upper_path(parts), _host_open_flags(flags), mode)
                return (fd, False)
            except OSError as error:
                return -linux_errno(error)

        if not (flags & O_PATH) and (flags & O_CREAT) and (flags & O_EXCL):
            return -EEXIST
        if stat.S_ISLNK(info.st_mode):
            if not (flags & O_PATH):
                return -ELOOP
            if must_dir or (flags & O_DIRECTORY):
                return -ENOTDIR
            return (None, False)
        if stat.S_ISDIR(info.st_mode):
            if not (flags & O_PATH) and ((flags & O_ACCMODE) != O_RDONLY or (flags & O_TRUNC)):
                return -EISDIR
            return (None, True)
        if must_dir or (flags & O_DIRECTORY):
            return -ENOTDIR
        if source == "upper":
            upath = self.upper_path(parts)
            if stat.S_ISFIFO(info.st_mode) and (flags & O_PATH):
                return (HostPathHandle(upath), False)
            try:
                if flags & O_PATH:
                    host_flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
                else:
                    host_flags = _host_open_flags(flags)
                fd = os.open(upath, host_flags, mode)
                return (fd, False)
            except OSError as error:
                return -linux_errno(error)
        if not writing:
            return self.lower.open(parts, flags, mode, must_dir)
        upath = self._copy_up(parts, for_write=True)
        if isinstance(upath, int):
            return upath
        try:
            fd = os.open(upath, _host_open_flags(flags), mode)
            return (fd, False)
        except OSError as error:
            return -linux_errno(error)

    def copy_to_fd(self, parts, dst_fd):
        source, info = self._lookup(parts)
        if source is None:
            return -ENOENT
        if source == "lower":
            return self.lower.copy_to_fd(parts, dst_fd)
        try:
            src_fd = os.open(self.upper_path(parts), os.O_RDONLY | os.O_NOFOLLOW)
        except OSError as error:
            return -linux_errno(error)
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
        source, info = self._lookup(parts)
        if source is None:
            return -ENOENT
        if source == "lower":
            return self.lower.read_program(parts, limit)
        if not stat.S_ISREG(info.st_mode) or not (info.st_mode & 0o111):
            return -EACCES
        if info.st_size > limit:
            return -ENOMEM
        try:
            with open(self.upper_path(parts), "rb") as f:
                return f.read(limit + 1)
        except OSError as error:
            return -linux_errno(error)

    def listing(self, parts):
        source, info = self._lookup(parts)
        if source is None:
            return -ENOENT
        if not stat.S_ISDIR(info.st_mode):
            return -ENOTDIR
        entries = {}
        opaque = os.path.lexists(self._opaque_path(parts))
        if not opaque and not self._is_hidden(parts):
            lower_entries = self.lower.listing(parts)
            if isinstance(lower_entries, dict):
                entries.update(lower_entries)
        upath = self.upper_path(parts)
        if os.path.isdir(upath):
            try:
                with os.scandir(upath) as it:
                    for entry in it:
                        name = entry.name
                        if name == OPAQUE_MARKER:
                            continue
                        if name.startswith(WHITEOUT_PREFIX):
                            entries.pop(name[len(WHITEOUT_PREFIX):], None)
                            continue
                        try:
                            st = entry.stat(follow_symlinks=False)
                            entries[name] = (st.st_ino, dtype_from_mode(st.st_mode))
                        except OSError:
                            pass
            except OSError as error:
                return -linux_errno(error)
        return entries

    def mkdir(self, parts, mode):
        if self.read_only:
            return -EROFS
        if not parts:
            return -EEXIST
        if any(self._is_whiteout_name(part) for part in parts):
            return -EINVAL
        source, _ = self._lookup(parts)
        if source is not None:
            return -EEXIST
        parent_src, parent_info = self._lookup(parts[:-1])
        if parent_src is None:
            return -ENOENT
        if not stat.S_ISDIR(parent_info.st_mode):
            return -ENOTDIR
        try:
            self._ensure_upper_dir(parts[:-1])
            had_whiteout = os.path.lexists(self._whiteout_path(parts[:-1], parts[-1]))
            self._clear_whiteout(parts)
            upath = self.upper_path(parts)
            os.mkdir(upath, host_dir_mode(mode))
            if (mode & 0o700) != 0o700:
                set_dir_mode_path(upath, mode)
            if had_whiteout and self.lower.lstat(parts) is not None:
                fd = os.open(self._opaque_path(parts), os.O_CREAT | os.O_WRONLY, 0o644)
                os.close(fd)
            return 0
        except OSError as error:
            return -linux_errno(error)

    def symlink(self, target, parts):
        if self.read_only:
            return -EROFS
        if not parts:
            return -EEXIST
        if any(self._is_whiteout_name(part) for part in parts):
            return -EINVAL
        source, _ = self._lookup(parts)
        if source is not None:
            return -EEXIST
        parent_src, parent_info = self._lookup(parts[:-1])
        if parent_src is None:
            return -ENOENT
        if not stat.S_ISDIR(parent_info.st_mode):
            return -ENOTDIR
        try:
            self._ensure_upper_dir(parts[:-1])
            self._clear_whiteout(parts)
            os.symlink(target, self.upper_path(parts))
            return 0
        except OSError as error:
            return -linux_errno(error)

    def link(self, old_parts, new_parts):
        if self.read_only:
            return -EROFS
        if not old_parts or not new_parts:
            return -EPERM
        if any(self._is_whiteout_name(part) for part in new_parts):
            return -EINVAL
        src, info = self._lookup(old_parts)
        if src is None:
            return -ENOENT
        if stat.S_ISDIR(info.st_mode):
            return -EPERM
        dst, _ = self._lookup(new_parts)
        if dst is not None:
            return -EEXIST
        parent_src, parent_info = self._lookup(new_parts[:-1])
        if parent_src is None:
            return -ENOENT
        if not stat.S_ISDIR(parent_info.st_mode):
            return -ENOTDIR
        up_old = self._copy_up(old_parts)
        if isinstance(up_old, int):
            return up_old
        try:
            self._ensure_upper_dir(new_parts[:-1])
            self._clear_whiteout(new_parts)
            os.link(up_old, self.upper_path(new_parts), follow_symlinks=False)
            return 0
        except OSError as error:
            return -linux_errno(error)

    def mknod(self, parts, kind, permissions, rdev=0):
        if self.read_only:
            return -EROFS
        if kind == stat.S_IFCHR:
            return -EPERM
        if not parts:
            return -EEXIST
        if any(self._is_whiteout_name(part) for part in parts):
            return -EINVAL
        source, _ = self._lookup(parts)
        if source is not None:
            return -EEXIST
        parent_src, parent_info = self._lookup(parts[:-1])
        if parent_src is None:
            return -ENOENT
        if not stat.S_ISDIR(parent_info.st_mode):
            return -ENOTDIR
        try:
            self._ensure_upper_dir(parts[:-1])
            self._clear_whiteout(parts)
            upath = self.upper_path(parts)
            if kind == S_IFIFO:
                os.mkfifo(upath, permissions)
            else:
                fd = os.open(upath, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, permissions)
                os.close(fd)
            return 0
        except OSError as error:
            return -linux_errno(error)

    def unlink(self, parts, rmdir):
        if self.read_only:
            return -EROFS
        if not parts:
            return -EBUSY
        source, info = self._lookup(parts)
        if source is None:
            return -ENOENT
        is_dir = stat.S_ISDIR(info.st_mode)
        if rmdir and not is_dir:
            return -ENOTDIR
        if not rmdir and is_dir:
            return -EISDIR
        if rmdir:
            entries = self.listing(parts)
            if isinstance(entries, int):
                return entries
            if entries:
                return -ENOTEMPTY
        try:
            upath = self.upper_path(parts)
            if os.path.lexists(upath):
                if is_dir:
                    self._remove_upper_tree(upath)
                else:
                    os.unlink(upath)
            if self._lower_visible(parts):
                self._create_whiteout(parts)
            return 0
        except OSError as error:
            return -linux_errno(error)

    def rename(self, old_parts, new_parts):
        if self.read_only:
            return -EROFS
        if not old_parts or not new_parts:
            return -EBUSY
        if any(self._is_whiteout_name(part) for part in new_parts):
            return -EINVAL
        if old_parts == new_parts:
            return 0
        src, src_info = self._lookup(old_parts)
        if src is None:
            return -ENOENT
        parent_src, parent_info = self._lookup(new_parts[:-1])
        if parent_src is None:
            return -ENOENT
        if not stat.S_ISDIR(parent_info.st_mode):
            return -ENOTDIR
        dst, dst_info = self._lookup(new_parts)
        src_is_dir = stat.S_ISDIR(src_info.st_mode)
        if dst is not None:
            dst_is_dir = stat.S_ISDIR(dst_info.st_mode)
            if src_is_dir and not dst_is_dir:
                return -ENOTDIR
            if not src_is_dir and dst_is_dir:
                return -EISDIR
            if dst_is_dir:
                entries = self.listing(new_parts)
                if isinstance(entries, int):
                    return entries
                if entries:
                    return -ENOTEMPTY
        if src_is_dir:
            rc = self._copy_up_tree(old_parts)
            if isinstance(rc, int) and rc < 0:
                return rc
        else:
            rc = self._copy_up(old_parts)
            if isinstance(rc, int):
                return rc
        try:
            self._ensure_upper_dir(new_parts[:-1])
            self._clear_whiteout(new_parts)
            dst_upath = self.upper_path(new_parts)
            if os.path.lexists(dst_upath) and src_is_dir:
                self._remove_upper_tree(dst_upath)
            os.rename(self.upper_path(old_parts), dst_upath)
            if src_is_dir and self.lower.lstat(new_parts) is not None:
                fd = os.open(self._opaque_path(new_parts), os.O_CREAT | os.O_WRONLY, 0o644)
                os.close(fd)
            if self._lower_visible(old_parts):
                self._create_whiteout(old_parts)
            return 0
        except OSError as error:
            return -linux_errno(error)

    def chmod(self, parts, mode):
        if self.read_only:
            return -EROFS
        upath = self._copy_up(parts)
        if isinstance(upath, int):
            return upath
        try:
            is_dir = stat.S_ISDIR(os.lstat(upath).st_mode)
            os.chmod(upath, host_dir_mode(mode) if is_dir else mode)
            if is_dir:
                set_dir_mode_path(upath, mode)
            return 0
        except OSError as error:
            return -linux_errno(error)

    def chown(self, parts, uid, gid):
        if self.read_only:
            return -EROFS
        upath = self._copy_up(parts)
        if isinstance(upath, int):
            return upath
        return set_owner_path(upath, uid, gid)

    def utimens(self, parts, pairs):
        if self.read_only:
            return -EROFS
        upath = self._copy_up(parts)
        if isinstance(upath, int):
            return upath
        try:
            return _apply_utimens(upath, pairs, follow_symlinks=False)
        except OSError as error:
            return -linux_errno(error)

    def statfs(self, parts):
        try:
            return os.statvfs(self.upper)
        except OSError:
            return self.lower.statfs(parts)

    def unix_path(self, parts, binding=False):
        if binding:
            if self.read_only:
                return -EROFS
            parent_src, parent_info = self._lookup(parts[:-1])
            if parent_src is None:
                return -ENOENT
            if not stat.S_ISDIR(parent_info.st_mode):
                return -ENOTDIR
            try:
                self._ensure_upper_dir(parts[:-1])
                self._clear_whiteout(parts)
                return self.upper_path(parts)
            except OSError as error:
                return -linux_errno(error)
        upath = self.upper_path(parts)
        if os.path.lexists(upath):
            return upath
        if self._is_hidden(parts):
            return -ENOENT
        return self.lower.unix_path(parts, binding=False)

    def host_root(self):
        return self.upper


OVERLAYFS_SUPER_MAGIC = 0x794c7630
VFS_WHITEOUT_PREFIX = ".ovlwh."
VFS_OPAQUE_MARKER = ".ovlwh..opq"


class _OverlayStatVFS:
    __slots__ = ("f_type", "f_frsize", "f_blocks", "f_bfree", "f_bavail", "f_files", "f_ffree")

    def __init__(self, base):
        self.f_type = OVERLAYFS_SUPER_MAGIC
        self.f_frsize = getattr(base, "f_frsize", 4096)
        self.f_blocks = getattr(base, "f_blocks", 0)
        self.f_bfree = getattr(base, "f_bfree", 0)
        self.f_bavail = getattr(base, "f_bavail", 0)
        self.f_files = getattr(base, "f_files", 0)
        self.f_ffree = getattr(base, "f_ffree", 0)


def _close_opened(fd):
    if isinstance(fd, int):
        try:
            os.close(fd)
        except OSError:
            pass
    elif fd is not None and hasattr(fd, "close"):
        try:
            fd.close()
        except Exception:
            pass


def _copy_between_fs(src_fs, src_parts, dst_fd):
    """Copies regular file contents from `src_fs` at `src_parts` into `dst_fd`
    (which may be a host int fd or a file-like object with `.write`)."""
    if isinstance(dst_fd, int):
        return src_fs.copy_to_fd(src_parts, dst_fd)
    sres = src_fs.open(src_parts, O_RDONLY, 0, False)
    if isinstance(sres, int):
        return sres
    src_fd, _ = sres
    try:
        while True:
            if isinstance(src_fd, int):
                chunk = os.read(src_fd, 262144)
            else:
                chunk = src_fd.read(262144, None)
            if isinstance(chunk, int):
                return chunk
            if not chunk:
                break
            written = dst_fd.write(chunk, None, append=False)
            if isinstance(written, int) and written < 0:
                return written
        return 0
    except OSError as error:
        return -linux_errno(error)
    finally:
        _close_opened(src_fd)


class VfsOverlayFS(FS):
    """Guest-level overlayfs stacking any upper FS over any lower FS.

    Uses distinct whiteout/opaque markers (`.ovlwh.*`) so it can safely sit on
    top of an outer host `OverlayFS` as well as `TmpFS`, `DiskFS`, or `HostFS`.
    """

    def __init__(self, lower, upper, read_only=False):
        self.lower = lower
        self.upper = upper
        self.read_only = bool(read_only) or bool(getattr(upper, "read_only", False))

    def _is_whiteout_name(self, name):
        return name.startswith(VFS_WHITEOUT_PREFIX)

    def _whiteout_parts(self, parent_parts, name):
        return list(parent_parts) + [VFS_WHITEOUT_PREFIX + name]

    def _opaque_parts(self, dir_parts):
        return list(dir_parts) + [VFS_OPAQUE_MARKER]

    def _is_hidden(self, parts):
        for i in range(1, len(parts) + 1):
            name = parts[i - 1]
            if self._is_whiteout_name(name):
                return True
            if self.upper.lstat(self._whiteout_parts(parts[:i - 1], name)) is not None:
                return True
            if i < len(parts):
                st = self.upper.lstat(parts[:i])
                if st is not None:
                    if not stat.S_ISDIR(st.st_mode):
                        return True
                    if self.upper.lstat(self._opaque_parts(parts[:i])) is not None:
                        return True
        if parts and self.upper.lstat(self._opaque_parts([])) is not None:
            return True
        return False

    def _lookup(self, parts):
        if any(self._is_whiteout_name(part) for part in parts):
            return None, None
        st = self.upper.lstat(parts)
        if st is not None:
            return "upper", st
        if self._is_hidden(parts):
            return None, None
        info = self.lower.lstat(parts)
        if info is not None:
            return "lower", info
        return None, None

    def _lower_visible(self, parts):
        if not parts:
            return self.lower.lstat([]) is not None
        if self._is_hidden(parts[:-1]):
            return False
        if self.upper.lstat(self._opaque_parts(parts[:-1])) is not None:
            return False
        return self.lower.lstat(parts) is not None

    def _ensure_upper_dir(self, parts):
        for i in range(1, len(parts) + 1):
            sub = parts[:i]
            st = self.upper.lstat(sub)
            if st is not None:
                if not stat.S_ISDIR(st.st_mode):
                    return -ENOTDIR
                continue
            info = self.lower.lstat(sub)
            if info is None or not stat.S_ISDIR(info.st_mode):
                return -ENOENT
            mode = (stat.S_IMODE(info.st_mode) & 0o7777) | 0o700
            rc = self.upper.mkdir(sub, mode)
            if rc < 0 and rc != -EEXIST:
                return rc
        return 0

    def _create_marker(self, marker_parts):
        res = self.upper.open(marker_parts, O_CREAT | O_WRONLY, 0o644, False)
        if isinstance(res, int):
            return res
        _close_opened(res[0])
        return 0

    def _clear_whiteout(self, parts):
        if not parts:
            return
        self.upper.unlink(self._whiteout_parts(parts[:-1], parts[-1]), False)

    def _create_whiteout(self, parts):
        if not parts:
            return 0
        rc = self._ensure_upper_dir(parts[:-1])
        if rc < 0:
            return rc
        return self._create_marker(self._whiteout_parts(parts[:-1], parts[-1]))

    def _copy_up(self, parts, for_write=False):
        if self.upper.lstat(parts) is not None:
            return 0
        if self._is_hidden(parts):
            return -ENOENT
        info = self.lower.lstat(parts)
        if info is None:
            return -ENOENT
        rc = self._ensure_upper_dir(parts[:-1])
        if rc < 0:
            return rc
        self._clear_whiteout(parts)
        mode = stat.S_IMODE(info.st_mode)
        if stat.S_ISDIR(info.st_mode):
            rc = self.upper.mkdir(parts, (mode & 0o7777) | 0o700)
            return 0 if rc == -EEXIST else rc
        if stat.S_ISLNK(info.st_mode):
            target = self.lower.readlink(parts)
            if isinstance(target, int):
                return target
            return self.upper.symlink(target, parts)
        if stat.S_ISREG(info.st_mode):
            create_mode = (mode & 0o7777) | 0o600
            dres = self.upper.open(parts, O_CREAT | O_EXCL | O_WRONLY, create_mode, False)
            if isinstance(dres, int):
                return dres
            dst_fd, _ = dres
            try:
                rc = _copy_between_fs(self.lower, parts, dst_fd)
            finally:
                _close_opened(dst_fd)
            if rc < 0:
                self.upper.unlink(parts, False)
                return rc
            if not for_write:
                self.upper.chmod(parts, mode & 0o7777)
            if info.st_uid or info.st_gid:
                self.upper.chown(parts, info.st_uid, info.st_gid)
            atime_ns = getattr(info, "st_atime_ns", 0)
            mtime_ns = getattr(info, "st_mtime_ns", 0)
            if atime_ns or mtime_ns:
                self.upper.utimens(parts, (
                    (atime_ns // 1_000_000_000, atime_ns % 1_000_000_000),
                    (mtime_ns // 1_000_000_000, mtime_ns % 1_000_000_000),
                ))
            return 0
        if stat.S_ISFIFO(info.st_mode):
            return self.upper.mknod(parts, S_IFIFO, mode & 0o7777)
        return -EOPNOTSUPP

    def _copy_up_tree(self, parts):
        rc = self._copy_up(parts)
        if rc < 0:
            return rc
        entries = self.listing(parts)
        if isinstance(entries, int):
            return entries
        for name, (_, dtype) in entries.items():
            child = list(parts) + [name]
            sub = self._copy_up_tree(child) if dtype == 4 else self._copy_up(child)
            if sub < 0:
                return sub
        return 0

    def _remove_upper_tree(self, parts):
        st = self.upper.lstat(parts)
        if st is None:
            return 0
        if stat.S_ISDIR(st.st_mode):
            entries = self.upper.listing(parts)
            if isinstance(entries, dict):
                for name in list(entries):
                    rc = self._remove_upper_tree(list(parts) + [name])
                    if rc < 0:
                        return rc
            return self.upper.unlink(parts, True)
        return self.upper.unlink(parts, False)

    def lstat(self, parts):
        _, info = self._lookup(parts)
        return info

    def readlink(self, parts):
        source, info = self._lookup(parts)
        if source is None:
            return -ENOENT
        if not stat.S_ISLNK(info.st_mode):
            return -EINVAL
        return self.upper.readlink(parts) if source == "upper" else self.lower.readlink(parts)

    def open(self, parts, flags, mode, must_dir):
        writing = not (flags & O_PATH) and ((flags & O_ACCMODE) != O_RDONLY or bool(flags & (O_CREAT | O_TRUNC)))
        if writing and self.read_only:
            return -EROFS
        if any(self._is_whiteout_name(part) for part in parts):
            return -ENOENT
        source, info = self._lookup(parts)
        if source is None:
            if not (flags & O_CREAT) or (flags & O_PATH):
                return -ENOENT
            if must_dir or (flags & O_DIRECTORY):
                return -EISDIR
            parent_src, parent_info = self._lookup(parts[:-1])
            if parent_src is None:
                return -ENOENT
            if not stat.S_ISDIR(parent_info.st_mode):
                return -ENOTDIR
            rc = self._ensure_upper_dir(parts[:-1])
            if rc < 0:
                return rc
            self._clear_whiteout(parts)
            return self.upper.open(parts, flags, mode, must_dir)

        if not (flags & O_PATH) and (flags & O_CREAT) and (flags & O_EXCL):
            return -EEXIST
        if stat.S_ISLNK(info.st_mode):
            if not (flags & O_PATH):
                return -ELOOP
            if must_dir or (flags & O_DIRECTORY):
                return -ENOTDIR
            return (None, False)
        if stat.S_ISDIR(info.st_mode):
            if not (flags & O_PATH) and ((flags & O_ACCMODE) != O_RDONLY or (flags & O_TRUNC)):
                return -EISDIR
            return (None, True)
        if must_dir or (flags & O_DIRECTORY):
            return -ENOTDIR
        if source == "upper":
            return self.upper.open(parts, flags, mode, must_dir)
        if not writing:
            return self.lower.open(parts, flags, mode, must_dir)
        rc = self._copy_up(parts, for_write=True)
        if rc < 0:
            return rc
        return self.upper.open(parts, flags, mode, must_dir)

    def copy_to_fd(self, parts, dst_fd):
        source, _ = self._lookup(parts)
        if source is None:
            return -ENOENT
        return self.upper.copy_to_fd(parts, dst_fd) if source == "upper" else self.lower.copy_to_fd(parts, dst_fd)

    def read_program(self, parts, limit):
        source, _ = self._lookup(parts)
        if source is None:
            return -ENOENT
        return self.upper.read_program(parts, limit) if source == "upper" else self.lower.read_program(parts, limit)

    def listing(self, parts):
        source, info = self._lookup(parts)
        if source is None:
            return -ENOENT
        if not stat.S_ISDIR(info.st_mode):
            return -ENOTDIR
        entries = {}
        opaque = self.upper.lstat(self._opaque_parts(parts)) is not None
        if not opaque and not self._is_hidden(parts):
            lower_entries = self.lower.listing(parts)
            if isinstance(lower_entries, dict):
                entries.update(lower_entries)
        upper_entries = self.upper.listing(parts)
        if isinstance(upper_entries, dict):
            for name, meta in upper_entries.items():
                if name == VFS_OPAQUE_MARKER:
                    continue
                if name.startswith(VFS_WHITEOUT_PREFIX):
                    entries.pop(name[len(VFS_WHITEOUT_PREFIX):], None)
                    continue
                entries[name] = meta
        return entries

    def mkdir(self, parts, mode):
        if self.read_only:
            return -EROFS
        if not parts:
            return -EEXIST
        if any(self._is_whiteout_name(part) for part in parts):
            return -EINVAL
        source, _ = self._lookup(parts)
        if source is not None:
            return -EEXIST
        parent_src, parent_info = self._lookup(parts[:-1])
        if parent_src is None:
            return -ENOENT
        if not stat.S_ISDIR(parent_info.st_mode):
            return -ENOTDIR
        rc = self._ensure_upper_dir(parts[:-1])
        if rc < 0:
            return rc
        had_whiteout = self.upper.lstat(self._whiteout_parts(parts[:-1], parts[-1])) is not None
        self._clear_whiteout(parts)
        rc = self.upper.mkdir(parts, mode)
        if rc < 0:
            return rc
        if had_whiteout and self.lower.lstat(parts) is not None:
            self._create_marker(self._opaque_parts(parts))
        return 0

    def symlink(self, target, parts):
        if self.read_only:
            return -EROFS
        if not parts:
            return -EEXIST
        if any(self._is_whiteout_name(part) for part in parts):
            return -EINVAL
        source, _ = self._lookup(parts)
        if source is not None:
            return -EEXIST
        parent_src, parent_info = self._lookup(parts[:-1])
        if parent_src is None:
            return -ENOENT
        if not stat.S_ISDIR(parent_info.st_mode):
            return -ENOTDIR
        rc = self._ensure_upper_dir(parts[:-1])
        if rc < 0:
            return rc
        self._clear_whiteout(parts)
        return self.upper.symlink(target, parts)

    def link(self, old_parts, new_parts):
        if self.read_only:
            return -EROFS
        if not old_parts or not new_parts:
            return -EPERM
        if any(self._is_whiteout_name(part) for part in new_parts):
            return -EINVAL
        src, info = self._lookup(old_parts)
        if src is None:
            return -ENOENT
        if stat.S_ISDIR(info.st_mode):
            return -EPERM
        dst, _ = self._lookup(new_parts)
        if dst is not None:
            return -EEXIST
        parent_src, parent_info = self._lookup(new_parts[:-1])
        if parent_src is None:
            return -ENOENT
        if not stat.S_ISDIR(parent_info.st_mode):
            return -ENOTDIR
        rc = self._copy_up(old_parts)
        if rc < 0:
            return rc
        rc = self._ensure_upper_dir(new_parts[:-1])
        if rc < 0:
            return rc
        self._clear_whiteout(new_parts)
        return self.upper.link(old_parts, new_parts)

    def mknod(self, parts, kind, permissions, rdev=0):
        if self.read_only:
            return -EROFS
        if not parts:
            return -EEXIST
        if any(self._is_whiteout_name(part) for part in parts):
            return -EINVAL
        source, _ = self._lookup(parts)
        if source is not None:
            return -EEXIST
        parent_src, parent_info = self._lookup(parts[:-1])
        if parent_src is None:
            return -ENOENT
        if not stat.S_ISDIR(parent_info.st_mode):
            return -ENOTDIR
        rc = self._ensure_upper_dir(parts[:-1])
        if rc < 0:
            return rc
        self._clear_whiteout(parts)
        return self.upper.mknod(parts, kind, permissions, rdev=rdev)

    def unlink(self, parts, rmdir):
        if self.read_only:
            return -EROFS
        if not parts:
            return -EBUSY
        source, info = self._lookup(parts)
        if source is None:
            return -ENOENT
        is_dir = stat.S_ISDIR(info.st_mode)
        if rmdir and not is_dir:
            return -ENOTDIR
        if not rmdir and is_dir:
            return -EISDIR
        if rmdir:
            entries = self.listing(parts)
            if isinstance(entries, int):
                return entries
            if entries:
                return -ENOTEMPTY
        if self.upper.lstat(parts) is not None:
            rc = self._remove_upper_tree(parts) if is_dir else self.upper.unlink(parts, False)
            if rc < 0:
                return rc
        if self._lower_visible(parts):
            rc = self._create_whiteout(parts)
            if rc < 0:
                return rc
        return 0

    def rename(self, old_parts, new_parts):
        if self.read_only:
            return -EROFS
        if not old_parts or not new_parts:
            return -EBUSY
        if any(self._is_whiteout_name(part) for part in new_parts):
            return -EINVAL
        if old_parts == new_parts:
            return 0
        src, src_info = self._lookup(old_parts)
        if src is None:
            return -ENOENT
        parent_src, parent_info = self._lookup(new_parts[:-1])
        if parent_src is None:
            return -ENOENT
        if not stat.S_ISDIR(parent_info.st_mode):
            return -ENOTDIR
        dst, dst_info = self._lookup(new_parts)
        src_is_dir = stat.S_ISDIR(src_info.st_mode)
        if dst is not None:
            dst_is_dir = stat.S_ISDIR(dst_info.st_mode)
            if src_is_dir and not dst_is_dir:
                return -ENOTDIR
            if not src_is_dir and dst_is_dir:
                return -EISDIR
            if dst_is_dir:
                entries = self.listing(new_parts)
                if isinstance(entries, int):
                    return entries
                if entries:
                    return -ENOTEMPTY
        rc = self._copy_up_tree(old_parts) if src_is_dir else self._copy_up(old_parts)
        if rc < 0:
            return rc
        rc = self._ensure_upper_dir(new_parts[:-1])
        if rc < 0:
            return rc
        self._clear_whiteout(new_parts)
        if src_is_dir and self.upper.lstat(new_parts) is not None:
            rc = self._remove_upper_tree(new_parts)
            if rc < 0:
                return rc
        rc = self.upper.rename(old_parts, new_parts)
        if rc < 0:
            return rc
        if src_is_dir and self.lower.lstat(new_parts) is not None:
            self._create_marker(self._opaque_parts(new_parts))
        if self._lower_visible(old_parts):
            self._create_whiteout(old_parts)
        return 0

    def chmod(self, parts, mode):
        if self.read_only:
            return -EROFS
        rc = self._copy_up(parts)
        if rc < 0:
            return rc
        return self.upper.chmod(parts, mode)

    def chown(self, parts, uid, gid):
        if self.read_only:
            return -EROFS
        rc = self._copy_up(parts)
        if rc < 0:
            return rc
        return self.upper.chown(parts, uid, gid)

    def utimens(self, parts, pairs):
        if self.read_only:
            return -EROFS
        rc = self._copy_up(parts)
        if rc < 0:
            return rc
        return self.upper.utimens(parts, pairs)

    def statfs(self, parts):
        base = self.upper.statfs(parts)
        if base is None:
            base = self.lower.statfs(parts)
        return _OverlayStatVFS(base)

    def unix_path(self, parts, binding=False):
        if binding:
            if self.read_only:
                return -EROFS
            parent_src, parent_info = self._lookup(parts[:-1])
            if parent_src is None:
                return -ENOENT
            if not stat.S_ISDIR(parent_info.st_mode):
                return -ENOTDIR
            rc = self._ensure_upper_dir(parts[:-1])
            if rc < 0:
                return rc
            self._clear_whiteout(parts)
            return self.upper.unix_path(parts, binding=True)
        if self.upper.lstat(parts) is not None:
            return self.upper.unix_path(parts, binding=False)
        if self._is_hidden(parts):
            return -ENOENT
        return self.lower.unix_path(parts, binding=False)

    def sync(self):
        return self.upper.sync() if hasattr(self.upper, "sync") else 0

    def host_root(self):
        return None


class ImageOverlayFS(FS):
    """Read-only OCI/Docker image layered on top of any lower FS."""

    read_only = True

    def __init__(self, lower, image_path):
        self.lower = lower
        self.upper = ImageFS(image_path)

    def close(self):
        self.upper.close()

    def _shadowed(self, parts):
        for i in range(1, len(parts)):
            info = self.upper.lstat(parts[:i])
            if info is not None and not stat.S_ISDIR(info.st_mode):
                return True
        return False

    def lstat(self, parts):
        info = self.upper.lstat(parts)
        if info is not None:
            return info
        if self._shadowed(parts):
            return None
        return self.lower.lstat(parts)

    def readlink(self, parts):
        if self.upper.lstat(parts) is not None:
            return self.upper.readlink(parts)
        if self._shadowed(parts):
            return -ENOENT
        return self.lower.readlink(parts)

    def open(self, parts, flags, mode, must_dir):
        writing = not (flags & O_PATH) and ((flags & O_ACCMODE) != O_RDONLY or bool(flags & (O_CREAT | O_TRUNC)))
        if writing:
            return -EROFS
        if self.upper.lstat(parts) is not None:
            return self.upper.open(parts, flags, mode, must_dir)
        if self._shadowed(parts):
            return -ENOENT
        return self.lower.open(parts, flags, mode, must_dir)

    def copy_to_fd(self, parts, dst_fd):
        if self.upper.lstat(parts) is not None:
            return self.upper.copy_to_fd(parts, dst_fd)
        if self._shadowed(parts):
            return -ENOENT
        return self.lower.copy_to_fd(parts, dst_fd)

    def read_program(self, parts, limit):
        if self.upper.lstat(parts) is not None:
            return self.upper.read_program(parts, limit)
        if self._shadowed(parts):
            return -ENOENT
        return self.lower.read_program(parts, limit)

    def listing(self, parts):
        upper_info = self.upper.lstat(parts)
        if upper_info is not None and not stat.S_ISDIR(upper_info.st_mode):
            return -ENOTDIR
        lower_entries = None
        if not self._shadowed(parts):
            le = self.lower.listing(parts)
            if isinstance(le, dict):
                lower_entries = le
        upper_entries = self.upper.listing(parts) if upper_info is not None else None
        if upper_entries is None and lower_entries is None:
            if not self._shadowed(parts) and self.lower.lstat(parts) is not None:
                return -ENOTDIR
            return -ENOENT
        entries = {}
        if lower_entries:
            entries.update(lower_entries)
        if isinstance(upper_entries, dict):
            entries.update(upper_entries)
        return entries

    def statfs(self, parts):
        return self.lower.statfs(parts)

    def unix_path(self, parts, binding=False):
        if binding:
            return -EROFS
        if self.upper.lstat(parts) is not None or self._shadowed(parts):
            return -ENOENT
        return self.lower.unix_path(parts, binding=False)


from fs import vfs as _vfs
_vfs.register_overlays(OverlayFS, ImageOverlayFS)
