"""Calls the guest VFS forwards for host mounts and /proc.

The guest VFS owns Linux descriptor numbers, mount namespaces, root and
working directories, guest mounts and their record locks. It reserves
descriptor slots before it forwards a call, and the ordinary completion
confirms or releases them. With a staging page (one per calling thread, in
the VFS's grant) a call also carries resolved paths, guest pages to map or
execute, the guest descriptors of a poll set, or a request to close a
descriptor of ours, restart, canonicalize paths or build a mount's backend.

Python reads the VFS's mount table from the grant and walks host paths
through it. A walk that reaches a guest mount leaves the VFS a redirect in
the staging page and restarts the call, so the VFS resolves the rest.
"""
import os
import socket
import stat
import struct
import threading

import limits
from fs import backend as linux_backend
from fs import files as linux_files
from fs import vfs as linux_fs
from fs import image as linux_image
from fs import proc as linux_proc
from core import shared as linux_shared
from fs import tmpfs as linux_tmpfs

TAG = 0x5646
NOTIFY_SECOND = 12
NOTE_FD, NOTE_CWD, NOTE_RELEASE, NOTE_INIT, NOTE_NS, NOTE_MOUNT, NOTE_ROOT = 4, 5, 6, 7, 8, 9, 10
NOTE_FS = 12
SOCKET_ARG = 6
# A thread that unshared CLONE_FS has its own cwd, root and mount namespace
# in the VFS, under this key. Its descriptors stay its group's.
THREAD_FS = 1 << 40
NOTE_EVENTS = 11
FD_FILE = 1 << 13
FD_DIR = 1 << 14
# Shared with linux/vfs/vfs.rs.
GROUP_INFO, NS_INFO, MOUNT_TABLE, INIT = 0x1000_0000, 0x1001_0000, 0x1002_0000, 0x1030_0000
CWDS, ROOTS = 0x1040_0000, 0x1080_0000
FD_TABLES, FD_PATHS, FDS, CLOEXEC = 0x1500_0000, 0x1520_0000, limits.DESCRIPTORS, 1 << 15
# Per VFS cache entry: generation and whether used, extent count, extents.
MAP_TABLE, MAP_RECORD, CACHE_OFFSET = 0x1570_0000, 1024, 0x1780_0000
GROUPS, NSES, MOUNTS, MOUNT_PATH = limits.PROCESSES, limits.MOUNT_NAMESPACES, limits.MOUNTS, 480
SLOT_BASE = linux_shared.SERVICE_BASE + 0x1100_0000
SLOT_SIZE = 16384
PATH = 4096
PATH0, PATH1, EXEC, MAP, READY, DUP, RESTART, CHDIR = 1, 2, 4, 8, 16, 32, 64, 128
CANON, MOUNT, CHROOT, GUEST_TARGET, NOTIFY = 256, 512, 1024, 2048, 4096
# inotify: the ring of host events, each instance's serial, queued bytes
# and whether Python waits on it; host messages name instances by serial.
NOTIFY_INFO, EVENT_RING, EVENT_RECS = 0x1031_0000, 0x1031_1000, 256
WAKE, GONE = 0x4E57, 0x4E43
FS_REQUEST = 8192
REMOTE_EXEC = 1 << 19
REDIRECT0 = 1 << 16
MOUNT_RO, BACKEND_RO = 1, 2
KIND_DISK, KIND_TMP, KIND_HOST, KIND_PROC, KIND_OVERLAY, KIND_DIRECTORY, INIT_LAYER = range(7)
HEAD = struct.Struct("<32q")
HEAD_SIZE = 256
RUN = struct.Struct("<QQ")
RECORD = struct.Struct("<IIQIIII")
PAGE = linux_shared.PAGE
READY_EVENTS = 0x1 | 0x4 | 0x40 | 0x100  # POLLIN, POLLOUT, POLLRDNORM, POLLWRNORM
MS_REC = 16384

objects = {}   # Cache entry key -> GuestObject
releases = []  # (entry key, holds) to return with the next reply
releases_lock = threading.Lock()


def start(fd):
    channel = socket.socket(fileno=fd)
    channel.settimeout(15)
    _, status = struct.unpack("<Qq", channel.recv(264))
    if status:
        channel.close()
        return "guest VFS mount failed"
    channel.settimeout(None)
    threading.Thread(target=listen, args=(channel,), daemon=True).start()
    return ""


def listen(channel):
    """Host messages from the VFS: new events on, or the end of, an inotify
    instance Python waits on."""
    while True:
        try:
            data = channel.recv(264)
        except OSError:
            return
        if len(data) < 16:
            continue
        (value,) = struct.unpack_from("<q", data, 8)
        tag, serial = value >> 48, value & 0xFFFFFFFF
        with notifiers_lock:
            notifier = notifiers.get(serial)
            if tag == GONE:
                notifiers.pop(serial, None)
        if notifier is None:
            continue
        if tag == GONE:
            notifier.description.closed = True
        notifier.description.rearm()
        if tag == GONE:
            notifier.description.put()


def grant(offset, length):
    at = linux_shared.SERVICE_BASE + offset - linux_shared.HOST_BASE
    return linux_shared.window[at:at + length]


def window_at(offset):
    return linux_shared.SERVICE_BASE + offset - linux_shared.HOST_BASE


def cstring(at):
    start = at - linux_shared.HOST_BASE
    end = linux_shared.window.find(b"\0", start, start + PATH)
    return bytes(linux_shared.window[start:end])


def slot_at(slot):
    return SLOT_BASE + slot * SLOT_SIZE - linux_shared.HOST_BASE


def put_string(at, data):
    """A NUL-terminated string at a window offset."""
    linux_shared.window[at:at + len(data) + 1] = data + b"\0"


def split(path):
    return [p for p in os.fsdecode(path).split("/") if p]


def joined(parts):
    return os.fsencode("/" + "/".join(parts))


def release(key, holds):
    with releases_lock:
        releases.append((key, holds))


class GuestObject(linux_shared.Object):
    """Pages of a guest file that the VFS caches while anything maps them.
    The VFS reads and writes the file through the same pages."""

    def __init__(self, key):
        super().__init__()
        self.key, self.holds = key, 0

    def ensure(self, first, count):
        for index in range(first, first + count):
            if index not in self.pages:
                page = cached_page(self.key, index)
                if page is None:
                    return False
                self.pages[index] = page
        return True

    def flush(self):
        return 0  # The VFS writes back before it forwards msync.

    def dispose(self):
        objects.pop(self.key, None)
        self.pages = {}
        release(self.key, self.holds)


def cached_page(key, index):
    """The VFS cache page holding a file page, which it may have cached
    since the file was mapped, or None."""
    e, generation = key & 0xFFFFFFFF, key >> 32
    at = linux_shared.SERVICE_BASE + MAP_TABLE + e * MAP_RECORD - linux_shared.HOST_BASE
    tag, n = struct.unpack_from("<QQ", linux_shared.window, at)
    if tag != generation | 1 << 32:
        return None
    for k in range(min(n, MAP_RECORD // 16 - 1)):
        first, page, count, _ = struct.unpack_from("<IIII", linux_shared.window, at + 16 + 16 * k)
        if first <= index < first + count:
            return linux_shared.SERVICE_BASE + CACHE_OFFSET + (page + index - first) * PAGE
    return None


def prepare(call):
    c = call.continuation
    if c >> 48 != TAG:
        return
    call.installed_fds = {}
    if not c >> 47 & 1:
        call.reserved_fds = [(c >> shift & 2047) - 1
                             for shift in (0, 11, 22, 33) if c >> shift & 2047]
        return
    slot = c & 4095
    base = SLOT_BASE + slot * SLOT_SIZE
    head = HEAD.unpack_from(linux_shared.window, base - linux_shared.HOST_BASE)
    call.slot, call.stage, call.head = slot, head[0], head
    if head[0] == QUERY:
        call.backend_query = True
    if head[0] & FS_REQUEST:
        call.filesystem_request = True
    call.stale = head[15] & 0xFFFFFFFF != c >> 12 & 0xFFFFFFFF
    call.reserved_fds = [] if call.stale or head[0] == QUERY else [n - 1 for n in head[2:6] if n]
    if call.stale:
        return
    staged = {}
    for which, bit in ((0, PATH0), (1, PATH1)):
        if head[0] & bit:
            # A canonical base, then the rest to walk from it.
            at = base + (1 + which) * PATH
            trusted = cstring(at)
            rest = cstring(at + len(trusted) + 1)
            index = head[1] >> 8 * which & 0xFF
            # Index 6 names a Unix socket address, which a msghdr may hold.
            key = "socket" if index == SOCKET_ARG else call.args[index]
            staged[key] = (os.fsdecode(trusted), os.fsdecode(rest))
    call.staged = staged
    if head[0] & (EXEC | MAP):
        key, size, count = head[6], head[7], head[8]
        runs = [RUN.unpack_from(linux_shared.window, base + HEAD_SIZE + 16 * i - linux_shared.HOST_BASE)
                for i in range(count)]
        pages = [linux_shared.SERVICE_BASE + offset + k * PAGE for offset, n in runs for k in range(n)]
        if head[0] & MAP and head[14] >= 0 and call.args[3] & 3 != 2:  # MAP_SHARED
            call.guest_map = (key, pages, bool(head[14]))
        else:
            data = b"".join(grant(offset, n * PAGE) for offset, n in runs)[:size]
            release(key, 1)
            if head[0] & EXEC and head[28]:
                release(head[26], 1)  # The interpreter, which Python reads itself.
            if head[0] & EXEC:
                call.guest_program = data
            else:
                call.guest_map = (key, None, data)
    if head[0] & READY:
        bits = int.from_bytes(grant(SLOT_BASE - linux_shared.SERVICE_BASE + slot * SLOT_SIZE + HEAD_SIZE, 128), "little")
        call.ready_fds = {fd for fd in range(1024) if bits >> fd & 1}
    if head[0] & NOTIFY:
        if call.number in (27, 28):
            call.notify_instance = head[23], head[24], head[25]  # serial, proposed wd, index
        else:
            at = base + HEAD_SIZE + 128 - linux_shared.HOST_BASE
            (count,) = struct.unpack_from("<I", linux_shared.window, at)
            entries = [struct.unpack_from("<III", linux_shared.window, at + 8 + 16 * i) for i in range(min(count, 64))]
            call.notify_fds = {fd: (k, serial) for fd, k, serial in entries}


def intercept(call, thread):
    """A result for calls the staging page answers, else None."""
    if getattr(call, "stale", False):
        call.intercepted = True
        return -4  # EINTR
    stage = getattr(call, "stage", 0)
    if stage & RESTART:
        call.intercepted = True
        return -linux_files.ERESTARTSYS
    if stage & DUP:
        # The VFS put a guest description at the target: ours there closes.
        call.intercepted = True
        target = call.args[1] & 0xFFFFFFFF
        thread.files.close(target)
        return target
    if stage & CANON:
        call.backend_op = "fs.resolve"
        call.intercepted = True
        return canonicalize(call, thread)
    return None


class Redirect(Exception):
    """A walk reached a guest mount: the VFS resolves `rest` from `base`."""

    def __init__(self, base, rest, slash=False):
        super().__init__("guest mount")
        self.base, self.rest, self.slash = list(base), list(rest), slash


def write_redirect(call, address, base, rest, mode=0, slash=False):
    """Leaves the VFS a path to resume from and restarts the call."""
    at = slot_at(call.slot)
    which = 0 if not getattr(call, "redirected", 0) else 1
    call.redirected = getattr(call, "redirected", 0) + 1
    tail = os.fsencode("/".join(rest)) + (b"/" if slash and rest else b"")
    area = at + (1 + which) * PATH
    trusted = joined(base)
    put_string(area, trusted)
    put_string(area + len(trusted) + 1, tail)
    head = list(HEAD.unpack_from(linux_shared.window, at))
    head[0] |= REDIRECT0 << which
    head[9] = call.number
    head[10 + which] = address
    head[13 if which == 0 else 16] = mode
    HEAD.pack_into(linux_shared.window, at, *head)


def redirect(call, error):
    """The answer to a call whose walk raised Redirect."""
    if not hasattr(call, "slot") or getattr(call, "stale", False):
        return -linux_files.ENOENT
    target = error.base + error.rest
    address = None
    for addr, parts in reversed(getattr(call, "resolved", [])):
        if parts is None or list(parts)[:len(target)] == target or target[:len(parts)] == list(parts):
            address = addr
            break
    if address is None:
        return -linux_files.ENOENT
    write_redirect(call, address, error.base, error.rest, slash=error.slash)
    return -linux_files.ERESTARTSYS


def canonicalize(call, thread):
    """Walks the requested path arguments and restarts the call with their
    canonical paths, or a redirect where a walk reached a guest mount."""
    head = call.head
    calls = linux_files.Calls(call, thread.files, ns=thread.ns)
    for k in (0, 1):
        if not head[12] >> k & 1:
            continue
        address = call.args[head[19 + k]]
        follow = bool(head[12] >> (4 + k) & 1)
        dirfd = call.args[head[21 + k]] if head[21 + k] >= 0 else linux_files.AT_FDCWD
        try:
            found = calls.resolve(dirfd, address, follow)
            if isinstance(found, int):
                return found
            parts = found[0]
            mode = calls.mode_of(parts)
        except Redirect as error:
            write_redirect(call, address, error.base, error.rest, slash=error.slash)
            continue
        write_redirect(call, address, parts, [], mode)
    return -linux_files.ERESTARTSYS


def map_guest(call, space, addr, length, prot, flags, offset):
    key, pages, rest = call.guest_map
    if pages is None:
        return space.mmap(addr, length, prot, flags, rest, file_offset=offset)
    found = objects.get(key)
    if found is None:
        found = objects[key] = GuestObject(key)
        linux_shared.pending.add(found)  # Until an area maps it.
    found.holds += 1
    call.guest_map = None
    first = offset // PAGE
    for index, page in enumerate(pages):
        found.pages[first + index] = page
    return space.mmap(addr, length, prot, flags, shared=(found, first, rest), file_offset=offset)


def staged_path(call, address):
    staged = getattr(call, "staged", None)
    return staged.get(address) if staged else None


def program(path, limit):
    """The guest program the VFS staged for this execve, read once."""
    call = getattr(linux_proc.caller, "call", None)
    if getattr(call, "stage", 0) & REMOTE_EXEC:
        call.stage &= ~REMOTE_EXEC
        backend, key = call.head[6:8]
        table = node_tables[backend]
        data = table.fs.read_program(list(table.paths[key]), limit)
        return data if isinstance(data, int) else (data, os.fsdecode(path))
    data = getattr(call, "guest_program", None)
    if data is None:
        return None
    call.guest_program = None
    return data, os.fsdecode(path)


def claim(lowest, cloexec, description):
    call = linux_proc.caller.call
    for fd in getattr(call, "reserved_fds", ()):
        if fd >= lowest and fd not in call.installed_fds:
            backend = 2 if description.virtual is not None else 1
            kind = backend | (int(bool(cloexec)) << 15)
            if getattr(description, "backend_file", False):
                kind |= FD_FILE
            if description.directory and hasattr(call, "slot") and description.path:
                # The VFS keeps the directory's canonical path for *at calls.
                put_string(slot_at(call.slot) + 3 * PATH, os.fsencode(description.path))
                kind |= FD_DIR | (call.slot + 1) << 16
            call.installed_fds[fd] = kind
            return fd
    return -24


def complete(call, result):
    with releases_lock:
        held, releases[:] = releases[:], []
        starting, init_notices[:] = init_notices[:], []
    call.notices[:0] = starting
    global events_posted
    if events_posted:
        events_posted = False
        call.notices.append((NOTIFY_SECOND, 0, NOTE_EVENTS, 0))
    for key, holds in held:
        call.notices.append((NOTIFY_SECOND, holds, NOTE_RELEASE, key))
    if call.continuation >> 48 != TAG:
        return
    map_hold = getattr(call, "guest_map", None)
    if map_hold and map_hold[1] is not None:
        call.notices.append((NOTIFY_SECOND, 1, NOTE_RELEASE, map_hold[0]))  # Never mapped
    # An open may be rejected before dispatch (for example stack growth).
    for fd in getattr(call, "reserved_fds", ()):
        slot = call.installed_fds.get(fd, 0) if result >= 0 else 0
        call.notices.append((NOTIFY_SECOND, slot, NOTE_FD, fd))
    if getattr(call, "intercepted", False) or result < 0:
        return
    stage = getattr(call, "stage", 0)
    if stage & (CHDIR | CHROOT):
        changed = getattr(call, "new_cwd" if stage & CHDIR else "new_root", None)
        if changed is not None:
            put_string(slot_at(call.slot) + 3 * PATH, os.fsencode(changed))
            call.notices.append((NOTIFY_SECOND, 0, NOTE_CWD if stage & CHDIR else NOTE_ROOT, call.slot))
    elif stage & MOUNT and getattr(call, "mount_records", 0):
        call.notices.append((NOTIFY_SECOND, 0, NOTE_MOUNT, call.slot))
    elif call.number == 57:
        call.notices.append((NOTIFY_SECOND, 0, NOTE_FD, call.args[0] & 0xffffffff))
    elif call.number == 24:
        slot = 1 | (int(bool(call.args[2] & 0o2000000)) << 15)
        call.notices.append((NOTIFY_SECOND, slot, NOTE_FD, call.args[1] & 0xffffffff))
    elif call.number == 25 and call.args[1] == 2:
        slot = 1 | ((call.args[2] & 1) << 15)
        call.notices.append((NOTIFY_SECOND, slot, NOTE_FD, call.args[0] & 0xffffffff))


# The VFS's mount namespaces, as MountTables Python walks.
init_notices = []
registry = linux_fs.StorageRegistry()
backends = {}      # Backend id -> FS
backend_ids = {}   # id(FS) -> backend id
views = {}         # Namespace index -> (generation, MountTable)
tables = {}        # Group -> table index
views_lock = threading.Lock()


def register(fs):
    with views_lock:
        found = backend_ids.get(id(fs))
        if found is None:
            found = backend_ids[id(fs)] = len(backends) + 1
            backends[found] = fs
            registry.register(fs)
        return found


class GuestStub(linux_fs.FS):
    """A guest mount seen from Python. The VFS serves it, so a walk that
    reaches below its root redirects there."""
    NAMES = {KIND_DISK: ("ext4", "/dev/vda"), KIND_TMP: ("tmpfs", "tmpfs"), KIND_OVERLAY: ("overlay", "overlay")}

    def __init__(self, kind, ino, read_only, mountpoint):
        self.kind, self.ino, self.read_only, self.mountpoint = kind, ino, read_only, list(mountpoint)
        self.mount_type = self.NAMES[kind & 255]  # upper bits identify a TmpFS instance

    def away(self, parts):
        raise Redirect(self.mountpoint, parts)

    def walk_link(self, parts, cursor):
        self.away(parts)

    def lstat(self, parts):
        if parts:
            self.away(parts)
        info = linux_image.ImageStat(ino=self.ino, mode=stat.S_IFDIR | 0o755, nlink=2, size=0, mtime_ns=0)
        # The device the VFS reports for this volume (tmpfs.rs, dev), so a
        # root reached through /proc/<pid>/root is the same file as "/".
        if self.kind & 255 == KIND_DISK:
            info.st_dev = 0x7d000001
        elif self.kind & 255 == KIND_TMP:
            info.st_dev = 0x7d000002 + (self.kind >> 8)
        return info

    def statfs(self, parts):
        magic = {KIND_TMP: linux_tmpfs.TMPFS_MAGIC, KIND_OVERLAY: 0x794C7630}.get(self.kind & 255, 0xEF53)
        return type("GuestStatVFS", (), {"f_type": magic, "f_frsize": 4096, "f_bsize": 4096, "f_blocks": 0,
                                          "f_bfree": 0, "f_bavail": 0, "f_files": 0, "f_ffree": 0,
                                          "f_namemax": 255})()

    def readlink(self, parts): self.away(parts)
    def open(self, parts, flags, mode, must_dir): self.away(parts)
    def copy_to_fd(self, parts, dst_fd): self.away(parts)
    def read_program(self, parts, limit): self.away(parts)
    def listing(self, parts, tty_mod=None): self.away(parts)
    def access(self, parts, mode, must_dir): self.away(parts)
    def mkdir(self, parts, mode): self.away(parts)
    def symlink(self, target, parts): self.away(parts)
    def link(self, old_parts, new_parts): self.away(old_parts)
    def mknod(self, parts, kind, permissions, rdev=0): self.away(parts)
    def unlink(self, parts, rmdir): self.away(parts)
    def rename(self, old_parts, new_parts): self.away(old_parts)
    def chmod(self, parts, mode): self.away(parts)
    def chown(self, parts, uid, gid): self.away(parts)
    def utimens(self, parts, pairs): self.away(parts)
    def unix_path(self, parts, binding=False): self.away(parts)


class Placeholder(linux_fs.FS):
    """A guest directory the VFS verified as a mount target."""

    def lstat(self, parts):
        if parts:
            return None
        return linux_image.ImageStat(ino=1, mode=stat.S_IFDIR | 0o755, nlink=2, size=0, mtime_ns=0)


def table_of(group):
    t = tables.get(group)
    if t is not None and struct.unpack_from("<Q", linux_shared.window, window_at(GROUP_INFO + 16 * t))[0] == group:
        return t
    data = bytes(grant(GROUP_INFO, GROUPS * 16))
    for t in range(GROUPS):
        if struct.unpack_from("<Q", data, 16 * t)[0] == group:
            tables[group] = t
            return t
    return None


def cwd_of(group):
    t = table_of(group)
    if t is None:
        return None
    return os.fsdecode(cstring(linux_shared.SERVICE_BASE + CWDS + t * PATH)) or "/"


def root_of(group):
    t = table_of(group)
    if t is None:
        return None
    return tuple(split(cstring(linux_shared.SERVICE_BASE + ROOTS + t * PATH)))


def guest_fds(group):
    """The guest VFS's descriptors of a thread group, as fd: what /proc shows.

    The VFS refreshed the tables before it passed this call on. Slots 1 and
    2 name Python's own descriptors.
    """
    t = table_of(group)
    if t is None:
        return {}
    slots = struct.unpack_from(f"<{FDS}H", linux_shared.window, window_at(FD_TABLES + t * FDS * 2))
    found = {}
    for fd, slot in enumerate(slots):
        if slot & ~CLOEXEC > 2:
            target = cstring(linux_shared.SERVICE_BASE + FD_PATHS + (slot & ~CLOEXEC) * PATH)
            if target:
                found[fd] = os.fsdecode(target)
    return found


def ns_of(group):
    t = table_of(group)
    return 0 if t is None else struct.unpack_from("<Q", linux_shared.window, window_at(GROUP_INFO + 16 * t + 8))[0]


def view_for(group):
    return view(ns_of(group))


def view(ns):
    """Namespace `ns` as a MountTable, rebuilt when its generation moves."""
    at = window_at(NS_INFO + 64 * ns)
    while True:
        ident, generation = struct.unpack_from("<QQ", linux_shared.window, at)
        cached = views.get(ns)
        if cached and cached[0] == generation:
            return cached[1]
        if generation & 1:
            continue
        data = bytes(grant(MOUNT_TABLE, MOUNTS * 512))
        if struct.unpack_from("<Q", linux_shared.window, at + 8)[0] == generation:
            break
    entries = []
    for i in range(MOUNTS):
        number, flags, backend, mount_id, _, length, kind = RECORD.unpack_from(data, 512 * i)
        if number == ns + 1:
            entries.append((mount_id, kind, flags, backend, tuple(split(data[512 * i + 32:512 * i + 32 + length]))))
    table = linux_fs.MountTable(registry=registry, owns_registry=False)
    table.proc_mounts = set()
    # The VFS's mount IDs, which /proc reports as mnt_id and in mountinfo.
    table.mount_ids = {mp: mount_id for mount_id, _, _, _, mp in entries}
    for _, kind, flags, backend, mp in sorted(entries):
        if kind == KIND_PROC:
            table.proc_mounts.add(mp)
            continue
        if kind in (KIND_HOST, KIND_DIRECTORY):
            fs = backends.get(backend)
            if fs is None:
                continue
            if flags & MOUNT_RO and not fs.read_only:
                fs = linux_fs.ReadOnlyFS(fs)
        else:
            fs = GuestStub(kind, backend, bool(flags & (MOUNT_RO | BACKEND_RO)), mp)
        table.mounts[mp] = fs
    table.generation = generation
    table.id = ident
    with views_lock:
        views[ns] = (generation, table)
    return table


def record_for(mp, fs):
    """(kind, flags, backend, path) of a Python mount, for the VFS."""
    flags = 0
    if isinstance(fs, linux_fs.ReadOnlyFS):
        flags |= MOUNT_RO
        fs = fs.fs
    if isinstance(fs, GuestStub):
        return fs.kind, flags | (MOUNT_RO if fs.read_only else 0), fs.ino, mp
    if fs.read_only:
        flags |= MOUNT_RO | BACKEND_RO
    kind = KIND_DIRECTORY if isinstance(fs, (linux_fs.HostFS, linux_fs.ImageFS)) else KIND_HOST
    return kind, flags, register(fs), mp


def pack_records(records):
    out = bytearray(struct.pack("<Q", len(records)))
    for kind, flags, backend, mp in records:
        path = joined(mp)
        out += struct.pack("<QQQ", kind | flags << 32, backend, len(path)) + path
        out += bytes(-len(out) % 8)
    return bytes(out)


def initial_records(mp, fs):
    """Layer records precede their mount. Only backend-local handles cross
    the boundary, including for a hole into a stack at a subdirectory."""
    prefix = ()
    while isinstance(fs, linux_fs.SubtreeFS):
        prefix = tuple(fs.prefix) + prefix
        fs = fs.fs
    if not isinstance(fs, linux_fs.LaunchStack):
        yield record_for(mp, linux_fs.SubtreeFS(fs, prefix) if prefix else fs)
        return
    flags = MOUNT_RO | BACKEND_RO if fs.read_only else 0
    have_root = False
    for layer, path, markers in fs.layers(prefix):
        if path:
            info = layer.lstat(list(path))
            if info is None:
                if not have_root and not flags:
                    # A writable hole through an upper must retain the
                    # underlying writable directory, never write to a lower.
                    for i in range(1, len(path)+1):
                        parent = list(path[:i])
                        if layer.lstat(parent) is None and layer.mkdir(parent, 0o755) < 0:
                            raise ValueError("cannot create overlay subtree")
                    info = layer.lstat(list(path))
                else:
                    continue
            if not info or not stat.S_ISDIR(info.st_mode):
                break
        have_root = True
        backend = register(layer)
        nodes = node_tables.setdefault(backend, linux_backend.Nodes(layer))
        nodes.whiteouts = markers
        root = nodes.remember(path)
        yield INIT_LAYER, int(markers), backend | root << 32, ()
    if not have_root:
        raise ValueError("overlay requires a directory beneath the mount")
    yield KIND_OVERLAY, flags, 0, mp


def initialize(table, ns_id):
    """Python's initial mounts become the VFS's first namespace."""
    records = []
    if table is not None:
        for mp, fs in table.mounts.items():
            records.extend(initial_records(mp, fs))
        records += [(KIND_PROC, 0, 0, mp) for mp in sorted(table.proc_mounts)]
    if any(len(joined(mp)) > 480 for _, _, _, mp in records):
        raise ValueError("mount path exceeds 480 bytes")
    data = struct.pack("<Q", ns_id) + pack_records(records)
    if len(data) > 65536:
        raise ValueError("initial mount records exceed 64 KiB")
    at = window_at(INIT)
    linux_shared.window[at:at + len(data)] = data
    with releases_lock:
        init_notices.append((NOTIFY_SECOND, 0, NOTE_INIT, 0))


def note_ns(call, group, mnt):
    """Tells the VFS which mount namespace a group, or fs_key, uses now."""
    if mnt is not None:
        call.notices.append((NOTIFY_SECOND, mnt.id, NOTE_NS, group))


def fs_key(files):
    """Which VFS table holds the cwd, root and namespace paths resolve in."""
    return getattr(files, "fs_key", None) or files.group


def detach_fs(call, files, tid):
    """files is now thread tid's own view: the VFS copies its group's state."""
    files.fs_key = THREAD_FS | tid
    call.notices.append((NOTIFY_SECOND, 1, NOTE_FS, tid))


def drop_fs(call, files, tid):
    if getattr(files, "fs_key", None) == THREAD_FS | tid:
        call.notices.append((NOTIFY_SECOND, 0, NOTE_FS, tid))


def mount(calls, source, target, fstype, flags, data):
    """mount(2) the VFS passed on to build a backend: it runs on a copy of
    the namespace, and the mounts it adds go back to the VFS."""
    call = calls.call
    scratch = linux_fs.MountTable(registry=registry, owns_registry=False)
    base = calls.fs
    scratch.mounts, scratch._under = dict(base.mounts), dict(base._under)
    scratch.proc_mounts = set(base.proc_mounts)
    if call.stage & GUEST_TARGET:
        trusted, _ = call.staged[target]
        scratch.mounts[tuple(split(trusted))] = Placeholder()
    before = dict(scratch.mounts)
    calls.fs = scratch
    try:
        result = calls.mount_into(source, target, fstype, flags & ~MS_REC, data)
    finally:
        calls.fs = base
    if result:
        return result
    records = [record_for(mp, fs) for mp, fs in scratch.mounts.items()
               if before.get(mp) is not fs and not isinstance(fs, Placeholder)]
    packed = pack_records(records)
    if len(packed) > PATH:
        return -linux_files.ENOMEM
    at = slot_at(call.slot) + 3 * PATH
    linux_shared.window[at:at + len(packed)] = packed
    call.mount_records = len(records)
    return 0


# inotify instances belong to the VFS. Python waits on one in poll, select
# and epoll through a description whose readiness is the instance's queued
# count, and watches host paths for it, appending their events to the ring.
notifiers = {}  # serial -> GuestNotify
notifiers_lock = threading.Lock()
events_lock = threading.Lock()
events_posted = False


def notify_info(k):
    return struct.unpack_from("<III", linux_shared.window, window_at(NOTIFY_INFO + 64 + 16 * k))


class GuestNotify:
    """The VFS's inotify instance k, as Python's poll sees it."""
    kind = "anon_inode:inotify"

    def __init__(self, k, serial):
        self.k, self.serial, self.ino = k, serial, serial
        self.lock = threading.Lock()
        self.description = None

    def ready(self):
        serial, queued, _ = notify_info(self.k)
        return 0x1 if serial == self.serial and queued else 0  # EPOLLIN

    def read(self, calls, description, count):
        return -22

    def write(self, calls, description, data):
        return -22

    def close(self):
        pass

    def stat(self):
        return None


def guest_notify(k, serial):
    """The description for instance k, with a reference for the caller."""
    with notifiers_lock:
        notifier = notifiers.get(serial)
        if notifier is None:
            if notify_info(k)[0] != serial:
                return None
            notifier = notifiers[serial] = GuestNotify(k, serial)
            host = os.open("/dev/null", os.O_RDONLY)
            notifier.description = linux_files.Description(host, linux_files.O_RDONLY, None, False, anon=notifier)
            # From now on the VFS sends a host message when events arrive.
            struct.pack_into("<I", linux_shared.window, window_at(NOTIFY_INFO + 64 + 16 * k + 8), 1)
        return notifier.description.get()


def instance_alive(k, serial):
    return notify_info(k)[0] == serial


def post_event(serial, k, wd, mask, cookie=0, name=b""):
    """Appends a host path's event for instance k; the call's reply tells the VFS."""
    global events_posted
    name = name[:255]
    with events_lock:
        head, tail = struct.unpack_from("<QQ", linux_shared.window, window_at(NOTIFY_INFO))
        if head - tail >= EVENT_RECS:
            struct.pack_into("<Q", linux_shared.window, window_at(NOTIFY_INFO + 16), 1)  # Lost
        else:
            at = window_at(EVENT_RING + (head % EVENT_RECS) * 512)
            struct.pack_into("<IIIiII", linux_shared.window, at, serial, k, mask, wd, cookie, len(name))
            linux_shared.window[at + 24:at + 24 + len(name)] = name
            struct.pack_into("<Q", linux_shared.window, window_at(NOTIFY_INFO), head + 1)
        events_posted = True


def filesystem_request(call, thread):
    """Transport for EL0 filesystem requests. Descriptor operations share the
    same open objects as mmap, readiness, and descriptor passing."""
    h = call.head
    op = linux_backend.OPERATIONS[h[6]]
    call.backend_op = "fs." + op
    key, a, b, _ = h[7:11]
    calls = linux_files.Calls(call, thread.files, ns=thread.ns)
    if op in ("fchmod", "fchown"):
        with linux_files.described(thread.files, key) as desc:
            if desc and desc.mount_readonly:
                return -30
    if op in ("read", "write"):
        at = slot_at(call.slot) + HEAD_SIZE
        if b < 0:
            pieces = calls.iovecs(h[10], -b)
            if isinstance(pieces, int):
                return pieces
        else:
            pieces = [RUN.unpack_from(linux_shared.window, at + i*16) for i in range(b)]
        transfer = calls.input if op == "read" else calls.output
        return transfer(key, pieces, None if a == -1 else a)
    if op == "close":
        return calls.close(key)
    if op == "fstat":
        if b:
            info = calls.stat_fd(key)
            return info if isinstance(info, int) else calls.put_statx(info, a)
        return calls.fstat(key, a)
    if op == "fstatfs":
        return calls.fstatfs(key, a)
    if op == "fchmod":
        return calls.fchmod(key, a)
    if op == "fchown":
        return calls.fchown(key, a, b)
    if op == "resize":
        return calls.ftruncate(key, a)
    if op == "sync":
        return calls.fsync(key)
    if op == "seek":
        return calls.lseek(key, a, b)
    if op == "list":
        return calls.getdents64(key, a, b)
    fs = backends.get(key)
    if fs is None:
        return -2
    base = SLOT_BASE + call.slot * SLOT_SIZE
    raw = cstring(base + PATH)
    mount = split(raw[:h[11]])
    parts = split(raw[h[11]:])
    if h[18]:
        parts = list(node_tables[key].paths[h[18]])
        if h[19]:
            parts.append(split(raw)[-1])
    slash = bool(h[12] & 2)
    other = None
    if op in ("link", "rename"):
        other = split(cstring(base + 2*PATH)[h[11]:])
        if h[23]:
            other = list(node_tables[key].paths[h[23]]) + other[-1:]
    elif op == "symlink":
        other = os.fsdecode(cstring(base + 2*PATH))
    elif op == "times":
        other = [h[20:22], h[22:24]]
    paths = [(parts, h[13], bool(h[12] & 1) or slash)]
    if op in ("link", "rename"):
        paths.append((other, h[16], False))
    for rel, addr, follow in paths:
        try:
            found = linux_backend.lookup(fs, rel, follow)
        except linux_backend.Link as link:
            if h[18]:
                return -40
            prefix = list(thread.files.chroot) if link.target.startswith("/") else mount + rel[:link.index]
            tail = split(link.target) + rel[link.index+1:]
            if len(joined(prefix)) + len(joined(tail)) + 3 >= PATH:
                return -36
            write_redirect(call, addr, prefix, tail, slash=slash)
            return -linux_files.ERESTARTSYS
        if isinstance(found, int):
            return found
        if rel is parts:
            info = found
    if h[17]:
        return h[17]
    result = linux_backend.operate(fs, op, parts, info, a, b, other, slash)
    if isinstance(result, int) and result < 0:
        return result
    path = os.fsdecode(raw)
    notify = linux_files.inotify_notify

    def event(name, mask, directory=False, cookie=0):
        if notify:
            notify(name, mask, is_dir=directory, cookie=cookie, mnt_ns=thread.ns.mnt)

    if op == "directory":
        if call.stage & CHDIR:
            call.new_cwd = path
        else:
            call.new_root = path
        return 0
    if op == "statfs":
        return calls.put_volume(a, result, bool(h[14] & (MOUNT_RO | BACKEND_RO)))
    if op == "stat":
        if b:
            return calls.put_statx(result, a)
        return 0 if linux_files.memory.write(call.root, a, linux_files.pack_stat(result)) else -14
    if op == "readlink":
        data = os.fsencode(result)[:b]
        return len(data) if linux_files.memory.write(call.root, a, data) else -14
    if op == "open":
        handle, directory = result
        status = a & linux_files.STATUS_FLAGS
        if info is None and a & linux_files.O_CREAT:
            calls._stamp_owner(mount + parts, handle if isinstance(handle, int) else None)
            event(path, 0x100, directory)
        if directory:
            handle = linux_fs.DirHandle(calls.fs, mount + parts, backed_fs=fs, backed_rel=parts)
        fd = handle if isinstance(handle, int) else -1
        desc = linux_files.Description(fd, status, path, directory, image_file=None if fd >= 0 else handle)
        desc.backend_file = True
        desc.mount_readonly = bool(h[14] & (MOUNT_RO | BACKEND_RO))
        desc.mount_gen = calls.fs.generation
        return thread.files.install(desc, bool(a & linux_files.O_CLOEXEC))
    if op in ("mkdir", "symlink", "mknod"):
        calls._stamp_owner(mount + parts)
        event(path, 0x100, op == "mkdir")
    elif op == "remove":
        event(path, 0x600, bool(a))
    elif op == "rename":
        cookie = linux_files.inotify_cookie() if linux_files.inotify_cookie else 0
        event(path, 0x840, cookie=cookie)
        event(os.fsdecode(joined(mount + other)), 0x80, cookie=cookie)
    elif op == "link":
        event(os.fsdecode(joined(mount + other)), 0x100)
    return result


node_tables = {}
QUERY = 1 << 18
QUERY_RECORD = struct.Struct("<6q")


def socket_target(call, leaf, binding):
    backend, key = call.head[6:8]
    table = node_tables[backend]
    parts = list(table.paths[key])
    if binding:
        parts.append(leaf)
    path = table.fs.unix_path(parts, binding=binding)
    return path if isinstance(path, int) else (path, None)


def backend_query(call):
    at = slot_at(call.slot)
    used = call.head[18]
    offset, capacity = call.head[29:31]
    journal = window_at(offset) if capacity else at + HEAD_SIZE
    row = journal + used
    backend, op, key, size, _, _ = QUERY_RECORD.unpack_from(linux_shared.window, row)
    call.backend_op = "fs." + {1: "lookup", 2: "create", 4: "info", 5: "list", 8: "read", 9: "publish"}[op]
    start = row + QUERY_RECORD.size
    name = bytes(linux_shared.window[start:start+size])
    table = node_tables.get(backend)
    if table is None:
        table = node_tables.setdefault(backend, linux_backend.Nodes(backends[backend]))
    page, length = call.head[27:29]
    bulk = memoryview(linux_shared.window)[window_at(page):window_at(page)+length]
    try:
        result, data = table.query(op, key, name, bulk)
    except linux_backend.Link:
        result, data = -40, b""
    except OSError as error:
        result, data = -linux_fs.linux_errno(error), b""
    end = start + size + len(data)
    if end > journal + (capacity or SLOT_SIZE - HEAD_SIZE):
        return -12
    QUERY_RECORD.pack_into(linux_shared.window, row, backend, op, key, size, result, len(data))
    linux_shared.window[start+size:end] = data
    struct.pack_into("<q", linux_shared.window, at + 18*8, end-journal)
    call.redirected = 1
    call.intercepted = True
    return -linux_files.ERESTARTSYS
