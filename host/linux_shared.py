"""Memory that thread groups share: MAP_SHARED mappings and System V segments.

The service owns the top of the host memory window, SERVICE_BASE up to its
end. The runner never hands out pages there, maps them where a SHARE reply
operation names them, and gives a forked child the same page instead of a
copy. An object is a set of those pages by page index; each mmap area that
shares it names the object and the index of its first page.

Objects count the pages their areas map, across every thread group. An
object whose count falls to zero, and that no System V segment holds, is
disposed of: its pages return to the pool. Areas change under the group's
lock and LOCK together, and settle() runs before LOCK is released, so an
mprotect that removes and reinserts an area never frees the pages under it.

A file's object is shared by every MAP_SHARED mapping of that host file, and
it is the file's contents while it lives. Calls that read the file through a
descriptor write the object's pages back first, calls that write the file
reload the pages afterwards, and the last unmap writes them back. Pages past
the end of the file read as zero and are never written back.
"""

import bisect
import errno
import mmap
import os
import stat
import struct
import threading

PAGE = 16384
HOST_BASE = 0x1_0000_0000
SERVICE_BASE = 0x2_8000_0000  # The service's part of the host window...
SERVICE_END = 0x3_0000_0000   # ...through the window's end.

LOCK = threading.RLock()
window = None    # The service's mapping of the host window (GuestMemory.host).
pending = set()  # Objects whose count reached zero under the current LOCK.
files = {}       # (st_dev, st_ino) -> FileObject


class Pool:
    """Pages of the service's part of the window, as sorted, coalesced free
    extents [first physical address, pages], so an allocation takes few runs
    and a reply few SHARE operations. Pages above the high mark were never
    used and are zero; others are zeroed when reused and returned to macOS
    when freed."""

    def __init__(self):
        self.extents = [[SERVICE_BASE, (SERVICE_END - SERVICE_BASE) // PAGE]]
        self.free = self.extents[0][1]
        self.high = SERVICE_BASE

    def take(self, count):
        """Physical addresses of count pages, or None if too few are free.
        One extent that fits is preferred, else the largest ones."""
        if count > self.free:
            return None
        fitting = [e for e in self.extents if e[1] >= count]
        chosen = [min(fitting, key=lambda e: e[1])] if fitting else sorted(
            self.extents, key=lambda e: -e[1])
        pages, needed = [], count
        for extent in chosen:
            if needed == 0:
                break
            first, taken = extent[0], min(extent[1], needed)
            dirty = min(self.high, first + taken * PAGE) - first
            if dirty > 0:
                window[first - HOST_BASE:first - HOST_BASE + dirty] = bytes(dirty)
            self.high = max(self.high, first + taken * PAGE)
            pages.extend(range(first, first + taken * PAGE, PAGE))
            extent[0] += taken * PAGE
            extent[1] -= taken
            needed -= taken
        self.extents = [e for e in self.extents if e[1]]
        self.free -= count
        return pages

    def give(self, pages):
        for page in sorted(pages):
            if hasattr(mmap, "MADV_FREE"):
                window.madvise(mmap.MADV_FREE, page - HOST_BASE, PAGE)
            index = bisect.bisect(self.extents, [page, 0])
            before = self.extents[index - 1] if index else None
            if before and before[0] + before[1] * PAGE == page:
                before[1] += 1
                after = self.extents[index] if index < len(self.extents) else None
                if after and after[0] == page + PAGE:
                    before[1] += after[1]
                    del self.extents[index]
            elif index < len(self.extents) and self.extents[index][0] == page + PAGE:
                self.extents[index][0] = page
                self.extents[index][1] += 1
            else:
                self.extents.insert(index, [page, 1])
        self.free += len(pages)


pool = Pool()


class Object:
    """Window pages by page index, and how many area pages map them."""
    name = ""

    def __init__(self):
        self.pages = {}
        self.refs = 0
        self.held = False  # A System V segment keeps it alive.

    def ensure(self, first, count):
        """Backs indexes [first, first + count). False if the pool is short."""
        missing = [i for i in range(first, first + count) if i not in self.pages]
        pages = pool.take(len(missing))
        if pages is None:
            return False
        for index, page in zip(missing, pages):
            self.pages[index] = page
            self.fill(index)
        return True

    def fill(self, index):
        pass  # Fresh pages are already zero.

    def runs(self, first, count):
        """(index, physical, pages) runs of consecutive window pages."""
        result = []
        for index in range(first, first + count):
            page = self.pages[index]
            if result and result[-1][1] + result[-1][2] * PAGE == page:
                result[-1][2] += 1
            else:
                result.append([index, page, 1])
        return result

    def adjust(self, pages):
        self.refs += pages
        if self.refs == 0:
            pending.add(self)

    def dispose(self):
        pool.give(list(self.pages.values()))
        self.pages = {}


class FileObject(Object):
    """A host file's pages, read from the file and written back to it."""

    def __init__(self, key, fd, writer, path):
        super().__init__()
        self.key, self.fd, self.writer, self.name = key, fd, writer, path

    def bytes_at(self, page):
        offset = page - HOST_BASE
        return window[offset:offset + PAGE]

    def fill(self, index):
        data = os.pread(self.fd, PAGE, index * PAGE)
        offset = self.pages[index] - HOST_BASE
        window[offset:offset + len(data)] = data

    def flush(self):
        """Writes changed pages back, up to the end of the file."""
        if not self.writer:
            return
        try:
            size = os.fstat(self.fd).st_size
            for index, page in sorted(self.pages.items()):
                length = min(PAGE, size - index * PAGE)
                if length <= 0:
                    break
                data = self.bytes_at(page)[:length]
                if os.pread(self.fd, length, index * PAGE) != data:
                    os.pwrite(self.fd, data, index * PAGE)
        except OSError:
            pass  # As a failed writeback would: the pages keep their data.

    def reload(self):
        """Rereads every page after a write through a descriptor."""
        try:
            for index, page in self.pages.items():
                data = os.pread(self.fd, PAGE, index * PAGE)
                offset = page - HOST_BASE
                window[offset:offset + PAGE] = data + bytes(PAGE - len(data))
        except OSError:
            pass

    def dispose(self):
        self.flush()
        files.pop(self.key, None)
        os.close(self.fd)
        super().dispose()


def file_object(host, writable, path):
    """The object for the regular file open as host, made if need be.
    writable says host may write, so the object can write back through it."""
    info = os.fstat(host)
    key = (info.st_dev, info.st_ino)
    found = files.get(key)
    if found is None:
        found = files[key] = FileObject(key, os.dup(host), writable, path)
        pending.add(found)  # Until an area maps it.
    elif writable and not found.writer:
        os.close(found.fd)
        found.fd, found.writer = os.dup(host), True
    return found


def flush_file(info):
    """Writes back the object of the file whose stat result is info, if any."""
    with LOCK:
        found = files.get((info.st_dev, info.st_ino))
        if found:
            found.flush()


def anonymous():
    found = Object()
    found.name = "/dev/zero (deleted)"
    pending.add(found)
    return found


def settle():
    """Disposes of objects nothing maps or holds any more. Call under LOCK."""
    for found in list(pending):
        if found.refs == 0 and not found.held:
            found.dispose()
    pending.clear()


def flush_all():
    """Writes every file object back, as the service stops."""
    with LOCK:
        for found in list(files.values()):
            found.flush()


# Descriptor calls that read or write file data -> (argument indexes they
# read through, indexes they write through).
FILE_DATA = {63: ((0,), ()), 64: ((), (0,)), 65: ((0,), ()), 66: ((), (0,)),
             67: ((0,), ()), 68: ((), (0,)), 71: ((1,), (0,)), 46: ((), (0,)),
             82: ((0,), ()), 83: ((0,), ())}


def before(call, table):
    """Makes the files a descriptor call reads or writes current with their
    objects. Returns the objects to reload once the call has written."""
    uses = FILE_DATA.get(call.number)
    if not uses or not files:
        return ()
    reads, writes = uses
    reload = []
    for index in reads + writes:
        description = table.get(call.args[index])
        if description is None:
            continue
        try:
            host = description.host
            info = os.fstat(host) if isinstance(host, int) and host >= 0 else None
        except OSError:
            info = None
        finally:
            description.put()
        if info is None or not stat.S_ISREG(info.st_mode):
            continue
        with LOCK:
            found = files.get((info.st_dev, info.st_ino))
            if found:
                found.flush()
                if index in writes:
                    reload.append(found)
    return reload


def after(objects):
    with LOCK:
        for found in objects:
            if files.get(found.key) is found:
                found.reload()


# System V shared memory.
IPC_PRIVATE, IPC_CREAT, IPC_EXCL = 0, 0o1000, 0o2000
IPC_RMID, IPC_SET, IPC_STAT, IPC_INFO, IPC_64 = 0, 1, 2, 3, 0x100
SHM_LOCK, SHM_UNLOCK, SHM_STAT, SHM_INFO, SHM_STAT_ANY = 11, 12, 13, 14, 15
SHM_RDONLY, SHM_RND, SHM_REMAP, SHM_EXEC = 0o10000, 0o20000, 0o40000, 0o100000
SHM_DEST = 0o1000  # In shm_perm.mode: removed, alive until the last detach.
# struct shmid64_ds: ipc64_perm (key, uid, gid, cuid, cgid, mode, seq), then
# segsz, atime, dtime, ctime, cpid, lpid, nattch.
SHMID_DS = struct.Struct("<i5IH6x16xQ3q2iQ16x")
SHMINFO = struct.Struct("<9Q")
SHM_INFO_STRUCT = struct.Struct("<i4x5Q")


class Segment(Object):
    def __init__(self, key, size, mode, pid, now):
        super().__init__()
        self.key, self.size, self.mode = key, size, mode & 0o777
        self.uid = self.gid = 0
        self.cpid, self.lpid = pid, 0
        self.atime = self.dtime = 0
        self.ctime = now
        self.held = True
        self.name = f"/SYSV{key & 0xFFFFFFFF:08x} (deleted)"

    def pages_count(self):
        return (self.size + PAGE - 1) // PAGE

    def attached(self):
        return self.refs // self.pages_count()


def shmget(ipc, key, size, flags, pid, now):
    key = struct.unpack("<i", struct.pack("<I", key & 0xFFFFFFFF))[0]
    with LOCK:
        segments = ipc.shm_segments
        if key != IPC_PRIVATE:
            for shmid, segment in segments.items():
                if segment.key == key and not segment.mode & SHM_DEST:
                    if flags & IPC_CREAT and flags & IPC_EXCL:
                        return -errno.EEXIST
                    if size > segment.size:
                        return -errno.EINVAL
                    return shmid
            if not flags & IPC_CREAT:
                return -errno.ENOENT
        if not 1 <= size <= (SERVICE_END - SERVICE_BASE):
            return -errno.EINVAL
        segment = Segment(key, size, flags, pid, now)
        if not segment.ensure(0, segment.pages_count()):
            segment.dispose()
            return -errno.ENOSPC
        shmid = ipc.next_shmid
        ipc.next_shmid += 1
        segments[shmid] = segment
        return shmid


def shmctl(ipc, memory, root, shmid, command, buffer, now):
    command &= ~IPC_64
    with LOCK:
        segments = ipc.shm_segments
        if command == IPC_INFO:
            if not buffer:
                return -errno.EFAULT
            span = SERVICE_END - SERVICE_BASE
            data = SHMINFO.pack(span, 1, 4096, 4096, span // PAGE, 0, 0, 0, 0)
            if not memory.write(root, buffer, data):
                return -errno.EFAULT
            return max(segments, default=0)
        if command == SHM_INFO:
            if not buffer:
                return -errno.EFAULT
            total_pages = sum(seg.pages_count() for seg in segments.values())
            data = SHM_INFO_STRUCT.pack(len(segments), total_pages, total_pages, 0, 0, 0)
            if not memory.write(root, buffer, data):
                return -errno.EFAULT
            return max(segments, default=0)
        segment = segments.get(shmid)
        if segment is None:
            return -errno.EINVAL
        if command in (IPC_STAT, SHM_STAT, SHM_STAT_ANY):
            data = SHMID_DS.pack(segment.key, segment.uid, segment.gid, 0, 0, segment.mode, 0,
                                 segment.size, segment.atime, segment.dtime, segment.ctime,
                                 segment.cpid, segment.lpid, segment.attached())
            if not memory.write(root, buffer, data):
                return -errno.EFAULT
            return shmid if command in (SHM_STAT, SHM_STAT_ANY) else 0
        if command == IPC_SET:
            data = memory.read(root, buffer, SHMID_DS.size)
            if data is None:
                return -errno.EFAULT
            fields = SHMID_DS.unpack(data)
            segment.uid, segment.gid = fields[1], fields[2]
            segment.mode = segment.mode & ~0o777 | fields[5] & 0o777
            segment.ctime = now
            return 0
        if command == IPC_RMID:
            segment.mode |= SHM_DEST
            segment.key = IPC_PRIVATE
            segment.held = False
            del segments[shmid]
            if segment.refs == 0:
                segment.dispose()
            return 0
        if command in (SHM_LOCK, SHM_UNLOCK):
            return 0
        return -errno.EINVAL
