"""One mounted filesystem. No Linux syscall arguments or mount-table walk."""
import os
import stat
import struct
import threading

from fs import vfs as linux_fs

# linux/vfs/hostfs.rs
OPERATIONS = ("", "open", "stat", "access", "readlink", "mkdir", "remove", "symlink",
              "link", "rename", "read", "write", "seek", "close", "fstat", "resize",
              "sync", "chmod", "chown", "list", "statfs", "fstatfs", "fchmod",
              "fchown", "times", "directory", "mknod", "check")


class Link(Exception):
    """Resume in the VFS at this component. The target may cross mounts."""

    def __init__(self, index, target):
        self.index, self.target = index, target


def lookup(fs, parts, follow):
    """Batch component lookups within this mount, stopping at a symlink."""
    if not parts:
        return fs.lstat([])
    for i, name in enumerate(parts):
        if name == "..":
            # The caller owns the parent at a mount boundary.
            raise Link(i, "..")
        if name in ("", ".") or "/" in name:
            return -22
        prefix = parts[:i+1]
        info = fs.lstat(prefix)
        if info is None:
            return None if i+1 == len(parts) else -2
        if i+1 == len(parts) and not follow:
            return info
        if stat.S_ISLNK(info.st_mode):
            target = fs.readlink(prefix)
            if isinstance(target, int):
                return target
            raise Link(i, target)
        if i+1 < len(parts) and not stat.S_ISDIR(info.st_mode):
            return -20
    return info


def operate(fs, op, parts, info, a, b, other, slash):
    if slash and info is not None and not stat.S_ISDIR(info.st_mode):
        return -20
    if op == "open":
        return fs.open(parts, a, b, slash)
    if op == "stat":
        return info if info is not None else -2
    if op in ("statfs", "directory", "check") and info is None:
        return -2
    if op == "directory":
        return 0 if stat.S_ISDIR(info.st_mode) else -20
    if op == "statfs":
        return fs.statfs(parts)
    if op == "times":
        return fs.utimens(parts, other)
    if op == "mknod":
        return fs.mknod(parts, a, b)
    if op == "check":
        return a
    if op == "access":
        return fs.access(parts, a, slash)
    if op == "readlink":
        return fs.readlink(parts)
    if op == "mkdir":
        return fs.mkdir(parts, a)
    if op == "remove":
        if not parts:
            return -16
        if slash and not a:
            return -21
        return fs.unlink(parts, bool(a))
    if op == "symlink":
        return fs.symlink(other, parts)
    if op == "link":
        return fs.link(parts, other)
    if op == "rename":
        return fs.rename(parts, other)
    if op == "chmod":
        if info is not None and stat.S_ISLNK(info.st_mode):
            return -95
        return fs.chmod(parts, a)
    if op == "chown":
        return fs.chown(parts, a, b)
    return -95


class Nodes:
    """Backend-local path handles for component operations. No guest paths."""

    def __init__(self, fs):
        self.fs = fs
        self.paths = {0: ()}
        self.ids = {}
        self.whiteouts = False
        self.lock = threading.Lock()

    def remember(self, parts):
        with self.lock:
            if parts not in self.ids:
                node = len(self.paths)
                self.ids[parts] = node
                self.paths[node] = parts
            return self.ids[parts]

    def resolve(self, key):
        parts = list(self.paths[key])
        info = lookup(self.fs, parts, False)
        if isinstance(info, int):
            return info
        if info is None:
            return -2
        return parts, info

    def query(self, op, key, name, bulk):
        # A negative directory handle names the .wh. marker namespace.
        # The VFS decides when to consult it, and how to merge the results.
        markers = key < 0 and self.whiteouts
        if markers:
            key = -key
            if op == 1:
                name = b".wh." + name
            elif op == 2:
                name = name[:8] + b".wh." + name[8:]
        if op == 1:  # LOOKUP
            if self.whiteouts and not markers and name.startswith(b".wh."):
                return -2, b""
            parts = self.paths[key] + tuple(p for p in os.fsdecode(name).split("/") if p)
            info = lookup(self.fs, list(parts), False)
            if isinstance(info, int) or info is None:
                return info if isinstance(info, int) else -2, b""
            return self.remember(parts), self.metadata(info)
        found = self.resolve(key)
        if isinstance(found, int):
            return found, b""
        parts, info = found
        if op in (2, 9):  # ADD or a populated exclusive create
            if not stat.S_ISDIR(info.st_mode):
                return -20, b""
            mode, = struct.unpack_from("<q", name)
            child = os.fsdecode(name[24 if op == 9 else 8:])
            if self.whiteouts and not markers and child.startswith(".wh."):
                return -1, b""
            if child in ("", ".", "..") or "/" in child:
                return -22, b""
            target = parts + [child]
            if stat.S_ISDIR(mode):
                result = self.fs.mkdir(target, mode & 0o7777)
                if result < 0:
                    return result, b""
            else:
                flags = linux_fs.O_WRONLY | linux_fs.O_CREAT | linux_fs.O_EXCL
                opened = self.fs.open(target, flags, mode & 0o7777, False)
                if isinstance(opened, int):
                    return opened, b""
                fd, _ = opened
                try:
                    if op == 9:
                        uid, gid = struct.unpack_from("<qq", name, 8)
                        if uid or gid:
                            err = linux_fs.set_owner_fd(fd, uid, gid)
                            if err < 0:
                                self.fs.unlink(target, False)
                                return err, b""
                        done = 0
                        while done < len(bulk):
                            n = os.write(fd, bulk[done:]) if isinstance(fd, int) else fd.write(bytes(bulk[done:]))
                            if n == 0:
                                raise OSError(5, "short write")
                            done += n
                except OSError:
                    self.fs.unlink(target, False)
                    raise
                finally:
                    if isinstance(fd, int):
                        os.close(fd)
                    else:
                        fd.close()
            return self.remember(tuple(target)), b""
        if op == 4:  # INFO
            target = self.fs.readlink(parts) if stat.S_ISLNK(info.st_mode) else ""
            if isinstance(target, int):
                return target, b""
            data = os.fsencode(target)
            return len(data), self.metadata(info) + data
        if op == 5:  # LIST
            entries = self.fs.listing(parts)
            if isinstance(entries, int):
                return entries, b""
            out = bytearray()
            for entry, (ino, kind) in sorted((os.fsencode(k), v) for k, v in entries.items()):
                if self.whiteouts:
                    if markers != entry.startswith(b".wh."):
                        continue
                    if markers:
                        entry = entry[4:]
                if entry <= name:
                    continue
                if len(out) + 10 + len(entry) > 1024:
                    break
                out += struct.pack("<QBB", ino, kind, len(entry)) + entry
            return len(out), out
        if op == 8:  # READ
            if not stat.S_ISREG(info.st_mode):
                return -22, b""
            opened = self.fs.open(parts, linux_fs.O_NONBLOCK, 0, False)
            if isinstance(opened, int):
                return opened, b""
            fd, directory = opened
            if directory:
                return -21, b""
            try:
                done = 0
                while done < len(bulk):
                    count = min(131072, len(bulk) - done)
                    data = os.read(fd, count) if isinstance(fd, int) else fd.read(count)
                    if isinstance(data, int):
                        return data, b""
                    if not data:
                        break
                    bulk[done:done+len(data)] = data
                    done += len(data)
                return done, b""
            finally:
                if isinstance(fd, int):
                    os.close(fd)
                elif hasattr(fd, "close"):
                    fd.close()
        return -95, b""

    @staticmethod
    def metadata(info):
        fields = (info.st_ino, info.st_mode, getattr(info, "guest_uid", 0),
                  getattr(info, "guest_gid", 0), info.st_nlink, info.st_size,
                  info.st_atime_ns, info.st_mtime_ns, info.st_ctime_ns,
                  int(getattr(info, "st_birthtime", 0) * 1e9), (info.st_blocks + 31) // 32)
        return struct.pack("<11Q", *(v & 0xffffffffffffffff for v in fields))
