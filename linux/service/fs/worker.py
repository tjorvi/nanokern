"""Mount a private native filesystem worker through Linux's existing VFS.

The host owns mount traversal, Linux fd numbers and shared memory mappings.
Only the driver opens the volume. Inode numbers survive path changes and a
worker handle follows a Description across dup, fork and descriptor passing.
"""
import mmap
import os
import socket
import stat
import struct
import threading
import time

from fs import diskfs as disk
from fs import vfs as vfs
from mm import shared as shared

LOOKUP, ADD, REMOVE, INFO, LIST, OPEN, CLOSE, READ, WRITE, SEEK, SYNC, USED, RESIZE, ATTR, RENAME = range(1, 16)
BULK = 128 * 1024
PAGE = shared.PAGE
INODE = struct.Struct("<11q")


class Port:
    def __init__(self, control, window):
        self.socket = socket.socket(fileno=control)
        self.socket.settimeout(10)
        self.data = mmap.mmap(window, BULK)
        os.close(window)
        self.pid, self.capacity = struct.unpack("<QQ", self.socket.recv(264))
        if not self.capacity:
            raise ValueError("worker could not mount the image")
        self.lock = threading.RLock()

    def call(self, op, key=0, a=0, b=0, c=0, data=b""):
        # Serialize the payload and the control datagram as one transfer.
        # Callers consuming output keep the lock until they've copied it.
        with self.lock:
            if len(data) > BULK:
                return -36
            if any(not -(1 << 63) <= arg < (1 << 63) for arg in (key, a, b, c)):
                return -vfs.EINVAL
            self.data[:len(data)] = data
            self.socket.send(struct.pack("<Q6q", self.pid, op, key, a, b, c, time.time_ns()))
            sender, result = struct.unpack("<Qq", self.socket.recv(264))
            if sender != self.pid:
                raise RuntimeError("unexpected driver reply")
            return result


class WorkerFS(vfs.FS):
    def __init__(self, control, window, read_only):
        self.port = Port(control, window)
        self.lock = self.port.lock
        self.call = self.port.call
        self.read_only = read_only
        self.dev = disk._alloc_dev()
        self.objects = {}
        self.generation = 0

    def info(self, ino):
        with self.lock:
            n = self.call(INFO, ino)
            if n < 0:
                return n
            *fields, pages = INODE.unpack_from(self.port.data)
            target = self.port.data[INODE.size:INODE.size+n] if n else None
            node = disk.DiskNode(self, (*fields, target))
            return disk.DiskStat(node, self.dev, pages), node.target

    def walk(self, parts, parent=1):
        for part in parts:
            name = os.fsencode(part)
            parent = self.call(LOOKUP, parent, len(name), data=name)
            if parent < 0:
                return parent
        return self.info(parent)

    def walk_link(self, parts, cursor):
        with self.lock:
            if cursor and cursor[:3] == (self, self.generation, parts[:-1]) and parts:
                found = self.walk(parts[-1:], cursor[3])
            else:
                found = self.walk(parts)
            if isinstance(found, int):
                return None, None
            info, target = found
            if stat.S_ISDIR(info.st_mode):
                return None, (self, self.generation, parts, info.st_ino)
            return target, None

    def lstat(self, parts):
        with self.lock:
            found = self.walk(parts)
            return None if isinstance(found, int) else found[0]

    def readlink(self, parts):
        with self.lock:
            found = self.walk(parts)
            return found if isinstance(found, int) else found[1] or -vfs.EINVAL

    def add(self, parts, mode, target=b"", source=0):
        if not parts:
            return -vfs.EEXIST
        parent = self.walk(parts[:-1])
        if isinstance(parent, int):
            return parent
        if not stat.S_ISDIR(parent[0].st_mode):
            return -vfs.ENOTDIR
        name = os.fsencode(parts[-1])
        self.generation += 1
        return self.call(ADD, parent[0].st_ino, len(name), mode, source or len(target), name + target)

    def mkdir(self, parts, mode):
        with self.lock:
            return min(0, self.add(parts, stat.S_IFDIR | (mode & 0o7777)))

    def symlink(self, target, parts):
        with self.lock:
            return min(0, self.add(parts, stat.S_IFLNK | 0o777, os.fsencode(target)))

    def link(self, old_parts, new_parts):
        with self.lock:
            old = self.walk(old_parts)
            if isinstance(old, int):
                return old
            if stat.S_ISDIR(old[0].st_mode):
                return -vfs.EPERM
            return min(0, self.add(new_parts, 0, source=old[0].st_ino))

    def unlink(self, parts, rmdir):
        with self.lock:
            if not parts:
                return -vfs.EBUSY
            found = self.walk(parts)
            if isinstance(found, int):
                return found
            if bool(rmdir) != stat.S_ISDIR(found[0].st_mode):
                return -vfs.ENOTDIR if rmdir else -vfs.EISDIR
            name = os.fsencode(parts[-1])
            parent = self.walk(parts[:-1])
            if isinstance(parent, int):
                return parent
            self.generation += 1
            return self.call(REMOVE, parent[0].st_ino, len(name), int(bool(rmdir)), data=name)

    def rename(self, old_parts, new_parts):
        with self.lock:
            if self.read_only:
                return -vfs.EROFS
            old = self.walk(old_parts)
            if isinstance(old, int):
                return old
            directory = stat.S_ISDIR(old[0].st_mode)
            if directory and new_parts[:len(old_parts)] == old_parts and len(new_parts) > len(old_parts):
                return -vfs.EINVAL
            parent = self.walk(new_parts[:-1])
            if isinstance(parent, int):
                return parent
            if not stat.S_ISDIR(parent[0].st_mode):
                return -vfs.ENOTDIR
            target = self.walk(new_parts)
            if isinstance(target, int):
                if target != -vfs.ENOENT:
                    return target
            elif directory != stat.S_ISDIR(target[0].st_mode):
                return -vfs.ENOTDIR if directory else -vfs.EISDIR
            source = self.walk(old_parts[:-1])
            if isinstance(source, int):
                return source
            self.generation += 1
            a, b = os.fsencode(old_parts[-1]), os.fsencode(new_parts[-1])
            return self.call(RENAME, source[0].st_ino, parent[0].st_ino, len(a),
                             -len(b) if directory else len(b), a+b)

    def listing(self, parts):
        with self.lock:
            found = self.walk(parts)
            if isinstance(found, int):
                return found
            if not stat.S_ISDIR(found[0].st_mode):
                return -vfs.ENOTDIR
            result, key = {}, b""
            while True:
                size = self.call(LIST, found[0].st_ino, len(key), data=key)
                if size <= 0:
                    return result if not size else size
                pos = 0
                while pos < size:
                    ino, dtype, n = struct.unpack_from("<qBB", self.port.data, pos)
                    key = self.port.data[pos+10:pos+10+n]
                    result[os.fsdecode(key)] = (ino, dtype)
                    pos += 10 + n

    def open(self, parts, flags, mode, must_dir):
        with self.lock:
            path = flags & vfs.O_PATH
            create = flags & vfs.O_CREAT and not path
            writing = not path and (flags & (vfs.O_ACCMODE | vfs.O_TRUNC))
            found = self.walk(parts)
            if isinstance(found, int):
                if found != -vfs.ENOENT or not create or must_dir or flags & vfs.O_DIRECTORY:
                    return found
                ino = self.add(parts, stat.S_IFREG | (mode & 0o7777))
                if ino < 0:
                    return ino
            else:
                info, target = found
                if create and flags & vfs.O_EXCL:
                    return -vfs.EEXIST
                if stat.S_ISDIR(info.st_mode):
                    return -vfs.EISDIR if writing or create else (None, True)
                if must_dir or flags & vfs.O_DIRECTORY:
                    return -vfs.ENOTDIR
                if target is not None:
                    return (None, False) if path else -vfs.ELOOP
                if not stat.S_ISREG(info.st_mode):
                    return -vfs.EOPNOTSUPP
                if writing and self.read_only:
                    return -vfs.EROFS
                ino = info.st_ino
                if flags & vfs.O_TRUNC and not path:
                    err = self.resize(ino, 0)
                    if err:
                        return err
            handle = self.call(OPEN, ino)
            return handle if handle < 0 else (WorkerFile(self, ino, handle), False)

    def copy_to_fd(self, parts, dst_fd):
        opened = self.open(parts, 0, 0, False)
        if isinstance(opened, int):
            return opened
        f, directory = opened
        if directory:
            return -vfs.EISDIR
        try:
            while True:
                data = f.read(BULK)
                if isinstance(data, int):
                    return data
                if not data:
                    return 0
                while data:
                    n = os.write(dst_fd, data)
                    if not n:
                        return -vfs.EIO
                    data = data[n:]
        except OSError as error:
            return -vfs.linux_errno(error)
        finally:
            f.close()

    def read_program(self, parts, limit=None):
        result = self.open(parts, 0, 0, False)
        if isinstance(result, int):
            return result
        f, directory = result
        if directory:
            return -vfs.EISDIR
        try:
            info = f.stat()
            if isinstance(info, int):
                return info
            size = info.st_size
            if limit is not None and size > limit:
                return -vfs.ENOMEM
            return f.read(size)
        finally:
            f.close()

    def resize(self, ino, size):
        obj = self.objects.get(ino)
        if obj and obj.flush():
            return -vfs.EIO
        result = self.call(RESIZE, ino, size)
        if obj and result == 0:
            obj.clear_tail(size)
        return result

    def chmod(self, parts, mode):
        return self.change(parts, 0, mode, 0)

    def chown(self, parts, uid, gid):
        return self.change(parts, 1, uid, gid)

    def utimens(self, parts, pairs):
        with self.lock:
            found = self.walk(parts)
            return found if isinstance(found, int) else self.times(found[0], pairs)

    def times(self, info, pairs):
        now = time.time_ns()
        values = [old if ns == vfs.UTIME_OMIT else now if ns == vfs.UTIME_NOW else sec*10**9 + ns
                  for (sec, ns), old in zip(pairs, (info.st_atime_ns, info.st_mtime_ns))]
        if any(not -(1 << 63) <= value < (1 << 63) for value in values):
            return -vfs.EINVAL
        return self.call(ATTR, info.st_ino, 2, *values)

    def change(self, parts, field, a, b):
        with self.lock:
            found = self.walk(parts)
            return found if isinstance(found, int) else self.call(ATTR, found[0].st_ino, field, a, b)

    def sync(self):
        with self.lock:
            for obj in self.objects.values():
                if obj.flush():
                    return -vfs.EIO
            return self.call(SYNC)

    def statfs(self, parts):
        groups, tail = divmod(self.port.capacity - PAGE, 4 << 20)
        total = groups * 208 + max(0, tail - 3 * 262144) // PAGE
        used = self.call(USED)
        return disk.DiskStatVFS(total, max(0, total - used), 0, 0)


class WorkerFile:
    is_dir = False

    def __init__(self, fs, ino, handle):
        self.fs, self.ino, self.handle = fs, ino, handle

    def dup_handle(self):
        # /proc/self/fd reopen. Actual dup and fork share this object.
        handle = self.fs.call(OPEN, self.ino)
        return handle if handle < 0 else WorkerFile(self.fs, self.ino, handle)

    def close(self):
        with self.fs.lock:
            if self.handle >= 0:
                self.fs.call(CLOSE, self.handle)
                self.handle = -1

    def stat(self):
        result = self.fs.info(self.ino)
        return result if isinstance(result, int) else result[0]

    def lseek(self, offset, whence):
        return self.fs.call(SEEK, self.handle, offset, whence)

    def read(self, count, offset=None):
        with self.fs.lock:
            obj = self.fs.objects.get(self.ino)
            data = self.transfer(READ, count, offset)
            if not obj or isinstance(data, int) or not data:
                return data
            start = offset if offset is not None else self.lseek(0, 1) - len(data)
            result = bytearray(data)
            for i, base, size in obj.overlap(start, len(data)):
                result[i:i+size] = shared.window[base:base+size]
            return bytes(result)

    def read_all(self, offset, length):
        return self.read(length, offset)

    def write(self, data, offset=None, append=False):
        with self.fs.lock:
            obj = self.fs.objects.get(self.ino)
            result = self.transfer(WRITE, len(data), offset, data, append)
            if obj and result > 0:
                start = offset if offset is not None else self.lseek(0, 1) - result
                for i, base, size in obj.overlap(start, result):
                    shared.window[base:base+size] = data[i:i+size]
            return result

    def transfer(self, op, count, offset, data=b"", append=False):
        if offset is not None and not 0 <= offset < 1 << 63:
            return -vfs.EINVAL
        done, chunks = 0, []
        while done < count:
            pos = offset + done if offset is not None else (-2 if append else -1)
            size = min(BULK, count - done)
            n = self.fs.call(op, self.handle, pos, size, data=data[done:done+size])
            if n < 0:
                if not done:
                    return n
                break
            if op == READ:
                chunks.append(self.fs.port.data[:n])
            done += n
            if n < size:
                break
        return b"".join(chunks) if op == READ else done

    def truncate(self, length):
        with self.fs.lock:
            return self.fs.resize(self.ino, length)

    def fsync(self):
        return self.fs.sync()

    def chmod(self, mode):
        return self.fs.call(ATTR, self.ino, 0, mode)

    def chown(self, uid, gid):
        return self.fs.call(ATTR, self.ino, 1, uid, gid)

    def utimens(self, pairs):
        with self.fs.lock:
            return self.fs.times(self.stat(), pairs)

    def shared_object(self):
        with shared.LOCK, self.fs.lock:
            obj = self.fs.objects.get(self.ino)
            if obj is None:
                pin = self.dup_handle()
                if isinstance(pin, int):
                    return pin
                obj = WorkerObject(pin)
                self.fs.objects[self.ino] = obj
                shared.pending.add(obj)
            return obj


class WorkerObject(shared.Object):
    """Pin an independent description until the last mapping disappears."""
    def __init__(self, file):
        super().__init__()
        self.file = file

    def ensure(self, first, count):
        with self.file.fs.lock:
            return super().ensure(first, count)

    def fill(self, index):
        data = self.file.transfer(READ, PAGE, index * PAGE)
        if isinstance(data, int):
            raise OSError("worker failed to read a mapped page")
        base = self.pages[index] - shared.HOST_BASE
        shared.window[base:base+PAGE] = data.ljust(PAGE, b"\0")

    def overlap(self, start, length):
        # Touch only the caller's bytes. An unrelated page can be dirty in
        # another process while this syscall is running.
        for index in range(start // PAGE, (start + length + PAGE - 1) // PAGE):
            if index in self.pages:
                page = index * PAGE
                lo, hi = max(page, start), min(page + PAGE, start + length)
                yield lo - start, self.pages[index] - shared.HOST_BASE + lo - page, hi - lo

    def clear_tail(self, size):
        for index, phys in self.pages.items():
            n = min(PAGE, (index + 1) * PAGE - size)
            if n > 0:
                end = phys - shared.HOST_BASE + PAGE
                shared.window[end-n:end] = bytes(n)

    def flush(self):
        with self.file.fs.lock:
            if self.file.fs.read_only:
                return 0
            info = self.file.stat()
            if isinstance(info, int):
                return info
            size = info.st_size
            for index, phys in self.pages.items():
                offset = index * PAGE
                n = min(PAGE, size - offset)
                if n <= 0:
                    continue
                base = phys - shared.HOST_BASE
                data = shared.window[base:base+n]
                old = self.file.transfer(READ, n, offset)
                if isinstance(old, int):
                    return old
                if old != data:
                    if self.file.transfer(WRITE, n, offset, data) != n:
                        return -vfs.EIO
            return 0

    def dispose(self):
        with self.file.fs.lock:
            self.flush()
            del self.file.fs.objects[self.file.ino]
            self.file.close()
            super().dispose()
