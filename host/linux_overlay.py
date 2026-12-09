"""Writable host-directory overlay mounted over a read-only OCI/Docker image.

All guest mutations (creates, writes, metadata updates, renames, unlinks) land
in the plain host directory `upper`. Deleting an entry that exists in the lower
image records a `.wh.<name>` whiteout file in `upper`; replacing an image
directory records `.wh..wh..opq`. Read-only opens of unmodified image files
read directly from the image's spooled backing file without copying up.
"""
import errno
import os
import stat
import threading
import time

import linux_image
import linux_proc

WHITEOUT_PREFIX = linux_image.WHITEOUT_PREFIX
OPAQUE_MARKER = linux_image.OPAQUE_MARKER

ENOENT, EIO, EACCES, EEXIST, ENOTDIR, EISDIR, EINVAL = 2, 5, 13, 17, 20, 21, 22
EPERM, ELOOP, ENOTEMPTY, EOPNOTSUPP, ENOMEM = 1, 40, 39, 95, 12
UTIME_NOW, UTIME_OMIT = (1 << 30) - 1, (1 << 30) - 2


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


class ImageDir:
    """Open directory handle for any directory in an Overlay mount."""

    is_dir = True

    def __init__(self, overlay, parts):
        self.overlay = overlay
        self.parts = list(parts)

    def stat(self):
        info = self.overlay.lstat(self.parts)
        return info if info is not None else -ENOENT

    def listing(self, tty_mod=None):
        return self.overlay.listing(self.parts, tty_mod=tty_mod)

    def dup_handle(self):
        return ImageDir(self.overlay, self.parts)


class Overlay:
    """Merged filesystem: host directory `upper` over read-only `image`."""

    def __init__(self, image_path, overlay_dir):
        self.image = linux_image.Image(image_path)
        os.makedirs(overlay_dir, exist_ok=True)
        self.upper = os.path.realpath(overlay_dir)

    def close(self):
        self.image.close()

    def upper_path(self, parts):
        return self.upper + "".join("/" + part for part in parts)

    def _whiteout_path(self, parent_parts, name):
        return self.upper_path(list(parent_parts) + [WHITEOUT_PREFIX + name])

    def _opaque_path(self, dir_parts):
        return self.upper_path(list(dir_parts) + [OPAQUE_MARKER])

    def _is_whiteout_name(self, name):
        return name.startswith(WHITEOUT_PREFIX)

    def is_hidden(self, parts):
        """Whether `parts` from the lower image is hidden by upper whiteouts or shadowing."""
        for i in range(1, len(parts) + 1):
            name = parts[i - 1]
            if self._is_whiteout_name(name):
                return True
            if os.path.lexists(self._whiteout_path(parts[:i - 1], name)):
                return True
            if i < len(parts):
                upath = self.upper_path(parts[:i])
                try:
                    info = os.lstat(upath)
                except OSError:
                    continue
                if not stat.S_ISDIR(info.st_mode):
                    return True
                if os.path.lexists(self._opaque_path(parts[:i])):
                    return True
        return False

    def lookup(self, parts):
        """Returns ('upper', host_path, stat_result), ('image', ImageNode), or None."""
        if any(self._is_whiteout_name(p) for p in parts):
            return None
        if not parts:
            return ("upper", self.upper, os.lstat(self.upper))
        upath = self.upper_path(parts)
        try:
            info = os.lstat(upath)
            return ("upper", upath, info)
        except OSError:
            pass
        if self.is_hidden(parts):
            return None
        node = self.image.lookup(parts)
        if node is not None:
            return ("image", node)
        return None

    def lstat(self, parts):
        found = self.lookup(parts)
        if found is None:
            return None
        return found[2] if found[0] == "upper" else found[1].stat()

    def readlink(self, parts):
        found = self.lookup(parts)
        if found is None:
            raise FileNotFoundError(errno.ENOENT, "no such file")
        if found[0] == "upper":
            return os.readlink(found[1])
        node = found[1]
        if not stat.S_ISLNK(node.mode):
            raise OSError(errno.EINVAL, "not a symlink")
        return node.target

    def _ensure_upper_dir(self, parts):
        """Ensures directory `parts` exists in `upper`, creating parents from the image."""
        for i in range(1, len(parts) + 1):
            prefix = parts[:i]
            upath = self.upper_path(prefix)
            try:
                info = os.lstat(upath)
                if stat.S_ISDIR(info.st_mode):
                    continue
                raise OSError(errno.ENOTDIR, "not a directory")
            except FileNotFoundError:
                pass
            if self.is_hidden(prefix):
                raise FileNotFoundError(errno.ENOENT, "no such directory")
            node = self.image.lookup(prefix)
            if node is None:
                raise FileNotFoundError(errno.ENOENT, "no such directory")
            if not stat.S_ISDIR(node.mode):
                raise OSError(errno.ENOTDIR, "not a directory")
            os.mkdir(upath, (node.mode & 0o7777) | 0o700)

    def _clear_whiteout(self, parts):
        if not parts:
            return
        wpath = self._whiteout_path(parts[:-1], parts[-1])
        try:
            os.unlink(wpath)
        except FileNotFoundError:
            pass

    def _mark_whiteout(self, parts):
        if not parts:
            return
        # Only need a whiteout if the lower image actually has this entry and
        # no ancestor is already opaque or hiding it.
        if self.image.lookup(parts) is None:
            return
        if self.is_hidden(parts[:-1]):
            return
        if os.path.lexists(self._opaque_path(parts[:-1])):
            return
        self._ensure_upper_dir(parts[:-1])
        wpath = self._whiteout_path(parts[:-1], parts[-1])
        fd = os.open(wpath, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_CLOEXEC, 0o600)
        os.close(fd)

    def _mark_opaque(self, parts):
        opath = self._opaque_path(parts)
        fd = os.open(opath, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_CLOEXEC, 0o600)
        os.close(fd)

    def copy_up(self, parts, for_write=False):
        """Ensures `parts` exists in `upper` and returns its host path."""
        if not parts:
            return self.upper
        upath = self.upper_path(parts)
        try:
            info = os.lstat(upath)
            if for_write and stat.S_ISREG(info.st_mode) and not (info.st_mode & 0o200):
                os.chmod(upath, (info.st_mode & 0o7777) | 0o200)
            return upath
        except FileNotFoundError:
            pass
        if self.is_hidden(parts):
            raise FileNotFoundError(errno.ENOENT, "no such file")
        node = self.image.lookup(parts)
        if node is None:
            raise FileNotFoundError(errno.ENOENT, "no such file")
        self._ensure_upper_dir(parts[:-1])
        mode = node.mode & 0o7777
        if stat.S_ISDIR(node.mode):
            os.mkdir(upath, mode | 0o700)
        elif stat.S_ISLNK(node.mode):
            os.symlink(node.target, upath)
        elif stat.S_ISREG(node.mode):
            create_mode = mode | 0o200 if for_write else mode
            fd = os.open(upath, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, create_mode | 0o200)
            try:
                offset = 0
                while offset < node.size:
                    chunk = self.image.read(node, offset, 1 << 18)
                    if not chunk:
                        break
                    view = memoryview(chunk)
                    while view:
                        view = view[os.write(fd, view):]
                    offset += len(chunk)
                os.fchmod(fd, create_mode)
            finally:
                os.close(fd)
            os.utime(upath, ns=(node.mtime_ns, node.mtime_ns))
        elif stat.S_ISFIFO(node.mode):
            os.mkfifo(upath, mode)
        else:
            raise PermissionError(errno.EPERM, "cannot copy up special file")
        return upath

    def _copy_up_tree(self, parts):
        """Materializes directory `parts` and all visible descendants into `upper`."""
        self.copy_up(parts)
        for name, (source, meta) in self.visible_names(parts).items():
            child = parts + [name]
            is_dir = stat.S_ISDIR(meta.st_mode if source == "upper" else meta.mode)
            if is_dir:
                self._copy_up_tree(child)
            elif source == "image":
                self.copy_up(child)

    def visible_names(self, parts):
        """Returns {name: ('upper', stat_result) | ('image', ImageNode)} for directory `parts`."""
        result = {}
        whiteouts = set()
        opaque = False
        upath = self.upper_path(parts)
        try:
            names = os.listdir(upath)
        except OSError:
            names = None
        if names is not None:
            for name in names:
                if name == OPAQUE_MARKER:
                    opaque = True
                elif name.startswith(WHITEOUT_PREFIX):
                    whiteouts.add(name[len(WHITEOUT_PREFIX):])
                else:
                    try:
                        result[name] = ("upper", os.lstat(os.path.join(upath, name)))
                    except OSError:
                        pass
        if not opaque and not self.is_hidden(parts):
            img_dir = self.image.lookup(parts)
            if img_dir is not None and img_dir.children is not None:
                for name, child in img_dir.children.items():
                    if name not in result and name not in whiteouts:
                        result[name] = ("image", child)
        return result

    def listing(self, parts, tty_mod=None):
        """Merged directory listing [(ino, d_type, name_bytes), ...]."""
        here = self.lstat(parts)
        if here is None:
            raise FileNotFoundError(errno.ENOENT, "no such directory")
        entries = [(here.st_ino, 4, b"."), (here.st_ino, 4, b"..")]
        visible = self.visible_names(parts)
        top = len(parts) == 0
        if top and "proc" not in visible:
            entries.append((linux_proc.lookup(["proc"]).ino(), 4, b"proc"))
        if parts == ["dev"] and tty_mod:
            for name, kind, ino in (("ptmx", 2, 2), ("pts", 4, 1), ("tty", 2, 3)):
                if name not in visible:
                    entries.append((ino, kind, name.encode()))
        for name in sorted(visible):
            if top and name == "proc":
                entries.append((linux_proc.lookup(["proc"]).ino(), 4, b"proc"))
                continue
            source, meta = visible[name]
            if source == "upper":
                entries.append((meta.st_ino, stat.S_IFMT(meta.st_mode) >> 12, os.fsencode(name)))
            else:
                entries.append((meta.ino, stat.S_IFMT(meta.mode) >> 12, os.fsencode(name)))
        return entries

    def _remove_upper_dir(self, upath):
        """Removes an upper directory that only contains hidden .wh.* markers."""
        for name in os.listdir(upath):
            if name.startswith(WHITEOUT_PREFIX):
                os.unlink(os.path.join(upath, name))
        os.rmdir(upath)

    def mkdir(self, parts, mode):
        if self.lookup(parts) is not None:
            return -EEXIST
        self._ensure_upper_dir(parts[:-1])
        self._clear_whiteout(parts)
        os.mkdir(self.upper_path(parts), mode)
        # If an image directory existed here before being deleted, make the new
        # directory opaque so old lower entries do not reappear.
        lower = self.image.lookup(parts)
        if lower is not None and stat.S_ISDIR(lower.mode):
            self._mark_opaque(parts)
        return 0

    def symlink(self, target, parts):
        if self.lookup(parts) is not None:
            return -EEXIST
        self._ensure_upper_dir(parts[:-1])
        self._clear_whiteout(parts)
        os.symlink(target, self.upper_path(parts))
        return 0

    def mknod(self, parts, kind, permissions):
        if self.lookup(parts) is not None:
            return -EEXIST
        self._ensure_upper_dir(parts[:-1])
        self._clear_whiteout(parts)
        upath = self.upper_path(parts)
        if kind == stat.S_IFIFO:
            os.mkfifo(upath, permissions)
        else:
            os.close(os.open(upath, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, permissions))
        return 0

    def link(self, src_parts, dst_parts):
        if self.lookup(dst_parts) is not None:
            return -EEXIST
        src = self.lookup(src_parts)
        if src is None:
            return -ENOENT
        is_dir = stat.S_ISDIR(src[2].st_mode if src[0] == "upper" else src[1].mode)
        if is_dir:
            return -EPERM
        src_upath = self.copy_up(src_parts)
        self._ensure_upper_dir(dst_parts[:-1])
        self._clear_whiteout(dst_parts)
        os.link(src_upath, self.upper_path(dst_parts), follow_symlinks=False)
        return 0

    def unlink(self, parts, removedir):
        found = self.lookup(parts)
        if found is None:
            return -ENOENT
        is_dir = stat.S_ISDIR(found[2].st_mode if found[0] == "upper" else found[1].mode)
        if removedir:
            if not is_dir:
                return -ENOTDIR
            if self.visible_names(parts):
                return -ENOTEMPTY
            if found[0] == "upper":
                self._remove_upper_dir(found[1])
            self._mark_whiteout(parts)
        else:
            if is_dir:
                return -EISDIR
            if found[0] == "upper":
                os.unlink(found[1])
            self._mark_whiteout(parts)
        return 0

    def rename(self, src_parts, dst_parts):
        src = self.lookup(src_parts)
        if src is None:
            return -ENOENT
        if src_parts == dst_parts:
            return 0
        src_is_dir = stat.S_ISDIR(src[2].st_mode if src[0] == "upper" else src[1].mode)
        dst = self.lookup(dst_parts)
        if dst is not None:
            dst_is_dir = stat.S_ISDIR(dst[2].st_mode if dst[0] == "upper" else dst[1].mode)
            if src_is_dir and not dst_is_dir:
                return -ENOTDIR
            if not src_is_dir and dst_is_dir:
                return -EISDIR
            if dst_is_dir and self.visible_names(dst_parts):
                return -ENOTEMPTY
        if src_is_dir:
            self._copy_up_tree(src_parts)
        else:
            self.copy_up(src_parts)
        self._ensure_upper_dir(dst_parts[:-1])
        if dst is not None and dst[0] == "upper" and stat.S_ISDIR(dst[2].st_mode):
            self._remove_upper_dir(dst[1])
        self._clear_whiteout(dst_parts)
        os.rename(self.upper_path(src_parts), self.upper_path(dst_parts))
        if src_is_dir:
            lower_dst = self.image.lookup(dst_parts)
            if lower_dst is not None and stat.S_ISDIR(lower_dst.mode):
                self._mark_opaque(dst_parts)
        self._mark_whiteout(src_parts)
        return 0

    def chmod(self, parts, mode):
        found = self.lookup(parts)
        if found is None:
            return -ENOENT
        is_lnk = stat.S_ISLNK(found[2].st_mode if found[0] == "upper" else found[1].mode)
        if is_lnk:
            return -EOPNOTSUPP
        upath = self.copy_up(parts)
        os.chmod(upath, mode & 0o7777, follow_symlinks=False)
        return 0

    def utimens(self, parts, pairs):
        upath = self.copy_up(parts)
        info = os.lstat(upath)
        current = (info.st_atime_ns, info.st_mtime_ns)
        stamp = time.time_ns()
        chosen = tuple(
            old if ns == UTIME_OMIT else stamp if ns == UTIME_NOW else seconds * 1_000_000_000 + ns
            for (seconds, ns), old in zip(pairs, current)
        )
        if chosen != current:
            os.utime(upath, ns=chosen, follow_symlinks=False)
        return 0

    def access(self, parts, mode, must_dir):
        found = self.lookup(parts)
        if found is None:
            return -ENOENT
        info = found[2] if found[0] == "upper" else found[1].stat()
        if must_dir and not stat.S_ISDIR(info.st_mode):
            return -ENOTDIR
        if found[0] == "upper":
            return 0 if os.access(found[1], mode, follow_symlinks=False) else -EACCES
        # Guests run as uid 0: read/write are allowed; execute needs an x bit or a dir.
        if (mode & os.X_OK) and not stat.S_ISDIR(info.st_mode) and not (info.st_mode & 0o111):
            return -EACCES
        return 0

    def read_program(self, parts, file_limit):
        """Reads an executable regular file from the merged tree, or returns -errno."""
        found = self.lookup(parts)
        if found is None:
            return -ENOENT
        if found[0] == "upper":
            upath, info = found[1], found[2]
            if not stat.S_ISREG(info.st_mode) or not (info.st_mode & 0o111):
                return -EACCES
            if info.st_size > file_limit:
                return -ENOMEM
            fd = os.open(upath, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                chunks, offset = [], 0
                while chunk := os.pread(fd, 1 << 20, offset):
                    chunks.append(chunk)
                    offset += len(chunk)
                return b"".join(chunks)
            finally:
                os.close(fd)
        node = found[1]
        if not stat.S_ISREG(node.mode) or not (node.mode & 0o111):
            return -EACCES
        if node.size > file_limit:
            return -ENOMEM
        return self.image.read(node, 0, node.size)

    def unix_path(self, parts, binding=False):
        """Returns the host path in `upper` for an AF_UNIX socket."""
        if binding:
            self._ensure_upper_dir(parts[:-1])
            self._clear_whiteout(parts)
        return self.upper_path(parts)
