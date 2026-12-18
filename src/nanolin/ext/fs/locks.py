"""File locks: fcntl record locks (process-owned and OFD) and flock.

Every guest process is one host process to macOS, so host locks would never
conflict between guests. The service keeps the lock table itself, keyed by
the host file's device and inode.

A POSIX record lock belongs to the process, here its descriptor table, and
goes when the process closes any descriptor for the file or exits. An OFD
lock and a flock belong to the open file description and go when its last
descriptor closes. Record locks of both kinds conflict with each other;
flock locks only with flock locks. A lock conflicts with another owner's
overlapping lock when either is a write lock.

A waiting F_SETLKW or flock keeps its call pending. Every change to a file's
locks retries its waiters in order.
"""

import errno
import os
import struct
import threading

from fs.vfs import linux_errno

# Bound by fs.files at import time so locks does not depend back on files.
stat_description = None
get_memory = lambda: None

block = None  # The service's block(call, cancel), set at startup.

F_GETLK, F_SETLK, F_SETLKW = 5, 6, 7
F_OFD_GETLK, F_OFD_SETLK, F_OFD_SETLKW = 36, 37, 38
COMMANDS = (F_GETLK, F_SETLK, F_SETLKW, F_OFD_GETLK, F_OFD_SETLK, F_OFD_SETLKW)
F_RDLCK, F_WRLCK, F_UNLCK = 0, 1, 2
LOCK_SH, LOCK_EX, LOCK_NB, LOCK_UN = 1, 2, 4, 8
POSIX, OFD, FLOCK = 0, 1, 2  # Kinds of lock.
O_ACCMODE, O_WRONLY, O_RDONLY, O_PATH = 3, 1, 0, 0o10000000
# Linux errno values, which differ from the host's.
EBADF, EAGAIN, EFAULT, EINVAL, EDEADLK, ERESTARTSYS = 9, 11, 14, 22, 35, 512
END = 1 << 64  # The end of a lock that runs to the end of the file, and on.
FLOCK_T = struct.Struct("<hh4xqqi4x")  # type, whence, start, len, pid

lock = threading.Lock()
table = {}    # file key -> [Lock]
waiting = []  # Waiters, oldest first
owners = set()  # Descriptor tables holding POSIX locks, by id


class Lock:
    __slots__ = ("start", "end", "type", "owner", "kind", "pid")

    def __init__(self, start, end, type_, owner, kind, pid):
        self.start, self.end, self.type, self.owner, self.kind, self.pid = start, end, type_, owner, kind, pid


class Waiter:
    """A pending F_SETLKW or flock. It holds a reference to its description,
    so the description outlives the wait."""

    def __init__(self, call, key, request, description):
        self.call, self.key, self.request, self.description = call, key, request, description


def key_of(description):
    """The locked file's identity. A file with no host descriptor, such as an
    image or merged overlay directory, goes by the device and inode the
    guest sees."""
    if description.host >= 0:
        info = os.fstat(description.host)
    else:
        info = stat_description(description)
        if isinstance(info, int):
            raise OSError(errno.EBADF, os.strerror(errno.EBADF))
    return (info.st_dev, info.st_ino)


def conflicts(key, owner, kind, type_, start, end):
    flock = kind == FLOCK
    return [held for held in table.get(key, ())
            if (held.kind == FLOCK) == flock and held.owner is not owner
            and held.start < end and start < held.end
            and (type_ == F_WRLCK or held.type == F_WRLCK)]


def apply(key, owner, kind, type_, start, end, pid):
    """Sets the owner's locks of this kind over [start, end) to type_,
    F_UNLCK removing them, and merges touching locks of one type."""
    others, mine = [], []
    for held in table.get(key, ()):
        (mine if held.owner is owner and held.kind == kind else others).append(held)
    pieces = []
    for held in mine:
        if held.end <= start or held.start >= end:
            pieces.append(held)
            continue
        if held.start < start:
            pieces.append(Lock(held.start, start, held.type, owner, kind, held.pid))
        if held.end > end:
            pieces.append(Lock(end, held.end, held.type, owner, kind, held.pid))
    if type_ != F_UNLCK:
        pieces.append(Lock(start, end, type_, owner, kind, pid))
    pieces.sort(key=lambda held: held.start)
    merged = []
    for held in pieces:
        last = merged[-1] if merged else None
        if last and last.type == held.type and last.end >= held.start:
            last.end = max(last.end, held.end)
        else:
            merged.append(held)
    if others or merged:
        table[key] = others + merged
    else:
        table.pop(key, None)
    if kind == POSIX:
        if any(held.owner is owner for locks in table.values() for held in locks):
            owners.add(id(owner))
        else:
            owners.discard(id(owner))


def deadlocks(owner, blockers):
    """Whether waiting on blockers would close a cycle of POSIX waiters."""
    seen, pending = set(), list(blockers)
    while pending:
        current = pending.pop()
        if current is owner:
            return True
        if id(current) in seen:
            continue
        seen.add(id(current))
        for waiter in waiting:
            request = waiter.request
            if request[0] is current and request[1] == POSIX:
                pending.extend(held.owner for held in conflicts(waiter.key, *request[:5])
                               if held.kind == POSIX)
    return False


def retry(key):
    """Grants the waiters on key that no longer conflict. Call under lock,
    and pass the result to finish once it is released."""
    granted = []
    for waiter in list(waiting):
        if waiter.key == key and not conflicts(key, *waiter.request[:5]):
            apply(key, *waiter.request)
            waiting.remove(waiter)
            granted.append(waiter)
    return granted


def finish(granted):
    for waiter in granted:
        waiter.call.reply(0)
        waiter.description.put()


def set_lock(call, description, key, request, wait):
    """request is (owner, kind, type, start, end, pid). Returns the result,
    or None once the call waits."""
    with lock:
        found = conflicts(key, *request[:5]) if request[2] != F_UNLCK else []
        if not found:
            apply(key, *request)
            granted = retry(key)
        elif not wait:
            return -EAGAIN
        elif request[1] == POSIX and deadlocks(
                request[0], [held.owner for held in found if held.kind == POSIX]):
            return -EDEADLK
        else:
            waiter = Waiter(call, key, request, description.get())
            waiting.append(waiter)
    if not found:
        finish(granted)
        return 0

    def cancel():
        with lock:
            if waiter not in waiting:
                return
            waiting.remove(waiter)
        call.reply(-ERESTARTSYS)  # Restarted after a handler with SA_RESTART.
        description.put()
    block(call, cancel)
    return None


def fcntl(calls, description, command, argument):
    """F_GETLK, F_SETLK, F_SETLKW, and their OFD forms."""
    memory = get_memory()
    data = memory.read(calls.root, argument, FLOCK_T.size)
    if data is None:
        return -EFAULT
    type_, whence, start, length, pid = FLOCK_T.unpack(data)
    ofd = command in (F_OFD_GETLK, F_OFD_SETLK, F_OFD_SETLKW)
    if type_ not in (F_RDLCK, F_WRLCK, F_UNLCK) or (ofd and pid != 0):
        return -EINVAL
    if description.flags & O_PATH:
        return -EBADF
    try:
        if whence == os.SEEK_CUR:
            start += os.lseek(description.host, 0, os.SEEK_CUR)
        elif whence == os.SEEK_END:
            start += os.fstat(description.host).st_size
        elif whence != os.SEEK_SET:
            return -EINVAL
        key = key_of(description)
    except OSError as error:
        return -EINVAL if error.errno == errno.ESPIPE else -linux_errno(error)
    if length < 0:
        start, end = start + length, start
    else:
        end = start + length if length else END
    if start < 0:
        return -EINVAL
    owner, kind = (description, OFD) if ofd else (getattr(calls.files, "_owner", calls.files), POSIX)
    if command in (F_GETLK, F_OFD_GETLK):
        if type_ == F_UNLCK:
            return -EINVAL
        with lock:
            found = conflicts(key, owner, kind, type_, start, end)
            held = found[0] if found else None
            if held:
                reply = FLOCK_T.pack(held.type, os.SEEK_SET, held.start,
                                     0 if held.end == END else held.end - held.start,
                                     held.pid if held.kind == POSIX else -1)
            else:
                reply = FLOCK_T.pack(F_UNLCK, whence, *FLOCK_T.unpack(data)[2:])
        return 0 if memory.write(calls.root, argument, reply) else -EFAULT
    access = description.flags & O_ACCMODE
    if type_ == F_RDLCK and access == O_WRONLY or type_ == F_WRLCK and access == O_RDONLY:
        return -EBADF
    if ofd:
        description.locked = True
    request = (owner, kind, type_, start, end, calls.call.tgid)
    return set_lock(calls.call, description, key, request, command in (F_SETLKW, F_OFD_SETLKW))


def flock(calls, description, operation):
    """flock (32). Converting a lock drops the old one first, as on Linux."""
    shape = operation & ~LOCK_NB
    if shape not in (LOCK_SH, LOCK_EX, LOCK_UN):
        return -EINVAL
    if description.flags & O_PATH:
        return -EBADF
    try:
        key = key_of(description)
    except OSError as error:
        return -linux_errno(error)
    description.locked = True
    if shape != LOCK_UN:
        with lock:
            held = [h for h in table.get(key, ()) if h.owner is description and h.kind == FLOCK]
            if held and held[0].type != (F_WRLCK if shape == LOCK_EX else F_RDLCK):
                apply(key, description, FLOCK, F_UNLCK, 0, END, 0)
                granted = retry(key)
            else:
                granted = []
        finish(granted)
    type_ = {LOCK_SH: F_RDLCK, LOCK_EX: F_WRLCK, LOCK_UN: F_UNLCK}[shape]
    request = (description, FLOCK, type_, 0, END, calls.call.tgid)
    return set_lock(calls.call, description, key, request, not operation & LOCK_NB)


def closed(files, description):
    """A process closed a descriptor: its POSIX locks on the file go."""
    files = getattr(files, "_owner", files)
    if id(files) not in owners:
        return
    try:
        key = key_of(description)
    except OSError:
        return
    with lock:
        apply(key, files, POSIX, F_UNLCK, 0, END, 0)
        granted = retry(key)
    finish(granted)


def released(description):
    """An open file description's last descriptor closed: its OFD and flock locks go."""
    with lock:
        keys = [key for key, locks in table.items() if any(h.owner is description for h in locks)]
        granted = []
        for key in keys:
            apply(key, description, OFD, F_UNLCK, 0, END, 0)
            apply(key, description, FLOCK, F_UNLCK, 0, END, 0)
            granted += retry(key)
    finish(granted)


def format_proc_locks():
    """Formats the active lock table for /proc/locks."""
    kind_names = {POSIX: "POSIX ", OFD: "OFDLCK", FLOCK: "FLOCK "}
    lines = []
    idx = 1
    with lock:
        for (dev, ino), held_list in sorted(table.items()):
            major, minor = (dev >> 8) & 0xFF, dev & 0xFF
            for held in held_list:
                kname = kind_names.get(held.kind, "POSIX ")
                tname = "WRITE" if held.type == F_WRLCK else "READ "
                pid = -1 if held.kind == OFD else held.pid
                end_str = "EOF" if held.end >= END else str(held.end - 1)
                lines.append(f"{idx}: {kname} ADVISORY  {tname} {pid} {major:02x}:{minor:02x}:{ino} {held.start} {end_str}\n")
                idx += 1
    return "".join(lines)


def forget(tgid):
    """Drops the waiters of a process that has gone."""
    with lock:
        gone = [w for w in waiting if w.call.tgid == tgid]
        waiting[:] = [w for w in waiting if w.call.tgid != tgid]
    for waiter in gone:
        waiter.description.put()
