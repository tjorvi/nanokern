"""Calls the guest VFS forwards for host mounts and /proc.

The guest VFS owns Linux descriptor numbers, working directories, guest
mounts and their record locks. It reserves descriptor slots before it
forwards a call, and the ordinary completion confirms or releases them. With
a staging page (one per calling thread, in the VFS's grant) a call also
carries resolved paths, guest pages to map or execute, the guest descriptors
of a poll set, or a request to close a descriptor of ours or restart.
"""
import socket
import struct
import threading

import linux_files
import linux_proc
import linux_shared

TAG = 0x5646
NOTIFY_SECOND = 12
NOTE_FD, NOTE_CWD, NOTE_RELEASE = 4, 5, 6
FD_DIR = 1 << 14
# Shared with diskfs/linux.rs.
SLOT_BASE = linux_shared.SERVICE_BASE + 0x1080_0000
SLOT_SIZE = 16384
PATH = 4096
PATH0, PATH1, EXEC, MAP, READY, DUP, RESTART, CHDIR = 1, 2, 4, 8, 16, 32, 64, 128
HEAD = struct.Struct("<16q")
RUN = struct.Struct("<QQ")
PAGE = linux_shared.PAGE
READY_EVENTS = 0x1 | 0x4 | 0x40 | 0x100  # POLLIN, POLLOUT, POLLRDNORM, POLLWRNORM

objects = {}   # Cache entry key -> GuestObject
releases = []  # (entry key, holds) to return with the next reply
releases_lock = threading.Lock()


def start(fd):
    with socket.socket(fileno=fd) as channel:
        channel.settimeout(15)
        _, status = struct.unpack("<Qq", channel.recv(264))
        return "guest VFS mount failed" if status else ""


def grant(offset, length):
    at = linux_shared.SERVICE_BASE + offset - linux_shared.HOST_BASE
    return linux_shared.window[at:at + length]


def cstring(at):
    start = at - linux_shared.HOST_BASE
    end = linux_shared.window.find(b"\0", start, start + PATH)
    return bytes(linux_shared.window[start:end])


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
        return all(index in self.pages for index in range(first, first + count))

    def flush(self):
        return 0  # The VFS writes back before it forwards msync.

    def dispose(self):
        objects.pop(self.key, None)
        self.pages = {}
        release(self.key, self.holds)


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
    call.slot, call.stage = slot, head[0]
    call.stale = head[15] & 0xFFFFFFFF != c >> 12 & 0xFFFFFFFF
    call.reserved_fds = [n - 1 for n in head[2:6] if n]
    if call.stale:
        return
    staged = {}
    for which, bit in ((0, PATH0), (1, PATH1)):
        if head[0] & bit:
            staged[call.args[head[1] >> 8 * which & 0xFF]] = cstring(base + (1 + which) * PATH)
    call.staged = staged
    if head[0] & (EXEC | MAP):
        key, size, count = head[6], head[7], head[8]
        runs = [RUN.unpack_from(linux_shared.window, base + 128 + 16 * i - linux_shared.HOST_BASE)
                for i in range(count)]
        pages = [linux_shared.SERVICE_BASE + offset + k * PAGE for offset, n in runs for k in range(n)]
        if head[0] & MAP and head[14] >= 0 and call.args[3] & 3 != 2:  # MAP_SHARED
            call.guest_map = (key, pages, bool(head[14]))
        else:
            data = b"".join(grant(offset, n * PAGE) for offset, n in runs)[:size]
            release(key, 1)
            if head[0] & EXEC:
                call.guest_program = (cstring(base + PATH), data)
            else:
                call.guest_map = (key, None, data)
    if head[0] & READY:
        bits = int.from_bytes(grant(SLOT_BASE - linux_shared.SERVICE_BASE + slot * SLOT_SIZE + 128, 128), "little")
        call.ready_fds = {fd for fd in range(1024) if bits >> fd & 1}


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
    return None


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


def program(path):
    call = getattr(linux_proc.caller, "call", None)
    found = getattr(call, "guest_program", None)
    if found and found[0] == path:
        return found[1], path.decode() if isinstance(path, bytes) else path
    return None


def claim(lowest, cloexec, description):
    call = linux_proc.caller.call
    for fd in getattr(call, "reserved_fds", ()):
        if fd >= lowest and fd not in call.installed_fds:
            backend = 2 if description.virtual is not None else 1
            kind = backend | (int(bool(cloexec)) << 15)
            if description.directory and hasattr(call, "slot"):
                kind |= FD_DIR | (call.slot + 1) << 16
            call.installed_fds[fd] = kind
            return fd
    return -24


def complete(call, result):
    with releases_lock:
        held, releases[:] = releases[:], []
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
    if getattr(call, "stage", 0) & CHDIR:
        call.notices.append((NOTIFY_SECOND, 0, NOTE_CWD, call.slot))
    elif call.number == 57:
        call.notices.append((NOTIFY_SECOND, 0, NOTE_FD, call.args[0] & 0xffffffff))
    elif call.number == 24:
        slot = 1 | (int(bool(call.args[2] & 0o2000000)) << 15)
        call.notices.append((NOTIFY_SECOND, slot, NOTE_FD, call.args[1] & 0xffffffff))
    elif call.number == 25 and call.args[1] == 2:
        slot = 1 | ((call.args[2] & 1) << 15)
        call.notices.append((NOTIFY_SECOND, slot, NOTE_FD, call.args[0] & 0xffffffff))
