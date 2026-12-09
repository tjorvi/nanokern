"""Linux file syscalls over a host directory, which the guest sees as /.

NANO_ROOT names the directory. Without it, no path resolves, but the
standard descriptors still work. Paths are resolved here, one component at a
time, with symlink targets read in the guest's namespace, so neither ".." nor
a link leads out of the root. The final host call then works relative to a
parent directory opened with O_NOFOLLOW_ANY, so a symlink swapped into the
resolved path fails rather than escaping.

Guests run as uid 0 and see every file owned by 0; host permissions still
decide what succeeds.
"""
import contextlib
import errno
import fcntl
import os
import select
import stat
import struct
import tempfile
import termios
import threading
import time

import linux_locks
import linux_proc
import linux_shared

EPERM, ENOENT, EIO, EBADF, EAGAIN, EFAULT, EBUSY, EEXIST = 1, 2, 5, 9, 11, 14, 16, 17
ENOTDIR, EISDIR, EINVAL, EMFILE, ENOTTY, ESPIPE, ERANGE = 20, 21, 22, 24, 25, 29, 34
ENAMETOOLONG, ENOSYS, ELOOP, EOPNOTSUPP, ENODEV, ENOMEM, EACCES = 36, 38, 40, 95, 19, 12, 13
# Kernel-internal: a signal interrupted the call. The service turns these
# into a restart or EINTR, depending on the handler.
ERESTARTSYS, ERESTARTNOHAND = 512, 514

# Errno values 1-34 agree between macOS and Linux except 11 (EDEADLK on
# macOS, EAGAIN on Linux). Others go by name.
LINUX_ERRNO = {"EAGAIN": 11, "EDEADLK": 35, "ENAMETOOLONG": 36, "ENOLCK": 37, "ENOSYS": 38,
               "ENOTEMPTY": 39, "ELOOP": 40, "ENOTSUP": 95, "EOPNOTSUPP": 95,
               "ETIMEDOUT": 110, "EDQUOT": 122, "EILSEQ": 84, "EOVERFLOW": 75,
               "ENOTSOCK": 88, "EMSGSIZE": 90, "ENOPROTOOPT": 92, "ENOBUFS": 105, "EISCONN": 106,
               "ENOTCONN": 107, "ECONNRESET": 104, "ECONNREFUSED": 111, "EADDRINUSE": 98,
               "EDESTADDRREQ": 89, "EPROTOTYPE": 91, "EPROTONOSUPPORT": 93, "ESOCKTNOSUPPORT": 94,
               "EPFNOSUPPORT": 96, "EAFNOSUPPORT": 97, "EADDRNOTAVAIL": 99, "ENETDOWN": 100,
               "ENETUNREACH": 101, "ENETRESET": 102, "ECONNABORTED": 103, "ESHUTDOWN": 108,
               "ETOOMANYREFS": 109, "EHOSTDOWN": 112, "EHOSTUNREACH": 113, "EALREADY": 114,
               "EINPROGRESS": 115}


def linux_errno(error):
    code = error.errno or 0
    if 0 < code <= 34 and code != errno.EDEADLK:
        return code
    return LINUX_ERRNO.get(errno.errorcode.get(code, ""), EIO)


O_ACCMODE, O_RDONLY, O_WRONLY, O_RDWR = 3, 0, 1, 2
O_CREAT, O_EXCL, O_NOCTTY, O_TRUNC, O_APPEND = 0o100, 0o200, 0o400, 0o1000, 0o2000
O_NONBLOCK, O_DSYNC, O_DIRECTORY, O_NOFOLLOW = 0o4000, 0o10000, 0o40000, 0o100000
O_DIRECT, O_LARGEFILE, O_NOATIME, O_CLOEXEC = 0o200000, 0o400000, 0o1000000, 0o2000000
O_SYNC, O_PATH, O_TMPFILE = 0o4010000, 0o10000000, 0o20000000
# Flags F_GETFL reports. O_LARGEFILE is implied on 64-bit Linux.
STATUS_FLAGS = O_ACCMODE | O_APPEND | O_NONBLOCK | O_DSYNC | O_SYNC | O_DIRECT | O_NOATIME | O_PATH
SETFL_FLAGS = O_APPEND | O_NONBLOCK
NOFOLLOW_ANY = getattr(os, "O_NOFOLLOW_ANY", 0x20000000)

AT_FDCWD = -100
AT_SYMLINK_NOFOLLOW, AT_REMOVEDIR, AT_EACCESS = 0x100, 0x200, 0x200
AT_SYMLINK_FOLLOW, AT_NO_AUTOMOUNT, AT_EMPTY_PATH = 0x400, 0x800, 0x1000
F_DUPFD, F_GETFD, F_SETFD, F_GETFL, F_SETFL, F_DUPFD_CLOEXEC = 0, 1, 2, 3, 4, 1030
FD_CLOEXEC = 1
FIONREAD, FIONBIO, FIONCLEX, FIOCLEX = 0x541B, 0x5421, 0x5450, 0x5451

PATH_MAX, NAME_MAX, MAX_LINKS = 4096, 255, 40
MAX_FDS = 1024
IO_LIMIT = 1 << 20  # Longer reads and writes return a short count.
MAP_LIMIT = 256 << 20  # File bytes one mmap may copy.
IOV_MAX = 1024
IOVEC = struct.Struct("<QQ")
# struct stat on arm64 (asm-generic layout).
STAT = struct.Struct("<QQIIIIQQqiiqqQqQqQII")
POLLFD = struct.Struct("<ihh")  # fd, events, revents
POLLERR, POLLHUP, POLLNVAL = 0x8, 0x10, 0x20
DIRENT = struct.Struct("<QqHB")  # d_ino, d_off, d_reclen, d_type; name follows
# struct statx up to stx_mnt_id; the rest of its 256 bytes are zero.
STATX = struct.Struct("<IIQIIIHxxQQQQ" + "qIxxxx" * 4 + "IIIIQ")
STATX_SIZE = 256
STATX_BASIC_STATS, STATX_BTIME = 0x7FF, 0x800
TIMESPEC = struct.Struct("<qq")
STATFS = struct.Struct("<qqQQQQQiiqqq32x")  # type, bsize, blocks to ffree, fsid, namelen, frsize, flags
EXT4_SUPER_MAGIC, ST_VALID = 0xEF53, 0x20
UTIME_NOW, UTIME_OMIT = (1 << 30) - 1, (1 << 30) - 2
AT_STATX_SYNC_TYPE = 0x6000
S_IFMT, S_IFIFO, S_IFCHR, S_IFBLK, S_IFREG = 0o170000, 0o010000, 0o020000, 0o060000, 0o100000

memory = None  # GuestMemory, set by the service
root = None    # Real path of the host directory, or None
overlay = None  # linux_overlay.Overlay, or None
# The service's interruptible poll: block(call, poller, milliseconds) returns
# poll results, or None once a signal should end the call.
block = None


def signed(value, bits=64):
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


tty = None  # linux_tty module, set by the service.


class Description:
    """An open file description, shared by dup'd descriptors.

    refs counts descriptors and calls in progress, so a close never pulls the
    host descriptor out from under another thread's read.
    """
    lock = threading.Lock()

    def __init__(self, host, flags, path, directory, refs=1, virtual=None, anon=None, image_file=None):
        self.host, self.flags, self.path, self.directory = host, flags, path, directory
        self.virtual = virtual  # The /proc node it was opened from, if any.
        self.anon = anon  # An eventfd or epoll the service implements, if any.
        self.image_file = image_file  # Overlay ImageFile or ImageDir, if any.
        self.net = None  # A socket's linux_net.Socket, if any.
        self.locked = False  # Whether it ever held an OFD lock or flock.
        self.refs = refs
        self.closed = False
        self.watchers = set()  # Wakes of threads waiting for a change.
        self.again = 0  # Counts rearm calls.
        self.entries = None  # Directory listing, taken by the first getdents64.
        self.position = 0
        self.listing = threading.Lock()
        self._special = None

    @property
    def special(self):
        """Whether reads or writes can wait: pipes, sockets, and devices."""
        if self._special is None:
            if self.image_file is not None or self.host < 0:
                self._special = False
            else:
                try:
                    self._special = not stat.S_ISREG(os.fstat(self.host).st_mode) and not self.directory
                except OSError:
                    self._special = False
        return self._special

    def get(self):
        with Description.lock:
            self.refs += 1
        return self

    def put(self):
        with Description.lock:
            self.refs -= 1
            last = self.refs == 0
            if last:
                self.closed = True
        if last:
            if self.locked:
                linux_locks.released(self)
            if self.anon:
                self.anon.close()
            if self.net:
                self.net.close()
            if self.host >= 0:
                os.close(self.host)

    def watch(self, wake):
        with Description.lock:
            self.watchers.add(wake)

    def unwatch(self, wake):
        with Description.lock:
            self.watchers.discard(wake)

    def notify(self):
        """Wakes threads waiting in poll or epoll for this description to change."""
        with Description.lock:
            waiting = list(self.watchers)
        for wake in waiting:
            wake.ring()

    def rearm(self):
        """Records an event that edge-triggered epoll interests report afresh:
        an EAGAIN, which says the guest has drained the descriptor, or a
        change to an eventfd. Also wakes waiters."""
        with Description.lock:
            self.again += 1
        self.notify()


def standard_descriptions(stdin):
    """The runner's stdin, stdout, and stderr. An extra reference keeps them open."""
    return [Description(stdin, O_RDONLY, None, False, 2),
            Description(1, O_WRONLY, None, False, 2),
            Description(2, O_WRONLY, None, False, 2)]


class Files:
    """A thread group's descriptor table, working directory, and umask."""

    def __init__(self, standard):
        self.lock = threading.Lock()
        self.table = {fd: [description.get(), False] for fd, description in enumerate(standard)}
        self.cwd = "/"
        self.umask = 0o022

    def get(self, fd):
        """The description behind fd with a reference the caller must put, or None."""
        with self.lock:
            entry = self.table.get(signed(fd, 32))
            return entry[0].get() if entry else None

    def install(self, description, cloexec, lowest=0):
        """Takes over the caller's reference to description."""
        with self.lock:
            fd = lowest
            while fd in self.table:
                fd += 1
            if fd >= MAX_FDS:
                description.put()
                return -EMFILE
            self.table[fd] = [description, cloexec]
            return fd

    def replace(self, fd, description, cloexec):
        with self.lock:
            old = self.table.get(fd)
            self.table[fd] = [description, cloexec]
        if old:
            linux_locks.closed(self, old[0])
            old[0].put()
        return fd

    def close(self, fd):
        with self.lock:
            entry = self.table.pop(signed(fd, 32), None)
        if entry is None:
            return -EBADF
        linux_locks.closed(self, entry[0])
        entry[0].put()
        return 0

    def fork(self):
        """A copy for a forked child, sharing every open description."""
        copy = Files(())
        with self.lock:
            copy.table = {fd: [description.get(), cloexec] for fd, (description, cloexec) in self.table.items()}
            copy.cwd, copy.umask = self.cwd, self.umask
        return copy

    def exec(self):
        """Closes the descriptors marked close-on-exec."""
        with self.lock:
            closing = [fd for fd, (_, cloexec) in self.table.items() if cloexec]
            entries = [self.table.pop(fd) for fd in closing]
        for description, _ in entries:
            linux_locks.closed(self, description)
            description.put()

    def close_all(self):
        with self.lock:
            entries, self.table = list(self.table.values()), {}
        for description, _ in entries:
            linux_locks.closed(self, description)
            description.put()


@contextlib.contextmanager
def described(files, fd):
    description = files.get(fd)
    try:
        yield description
    finally:
        if description:
            description.put()


def snapshot(data):
    """A host descriptor for an unlinked file holding data, at offset 0."""
    fd, name = tempfile.mkstemp(prefix="nano-proc-")
    os.unlink(name)
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]
    os.lseek(fd, 0, os.SEEK_SET)
    return fd


def host_path(parts):
    return root + "".join("/" + part for part in parts)


def guest_path(parts):
    return "/" + "/".join(parts)


def walk(base, path, follow):
    """(components, must be a directory) for a guest path, or a negative errno.

    base is the absolute guest directory a relative path starts from.
    """
    if not path:
        return -ENOENT
    if root is None and overlay is None:
        return -ENOENT
    parts = [] if path.startswith("/") else [p for p in base.split("/") if p]
    pending = path.split("/")[::-1]
    links = 0
    must_dir = path.endswith("/")
    while pending:
        name = pending.pop()
        if name in ("", "."):
            continue
        if name == "..":
            if parts:
                parts.pop()
            continue
        if len(name.encode(errors="surrogateescape")) > NAME_MAX:
            return -ENAMETOOLONG
        last = all(p in ("", ".") for p in pending)
        candidate = parts + [name]
        if linux_proc.inside(candidate):
            node = linux_proc.lookup(candidate) if not last or follow or must_dir else None
            if node is not None and node.kind == "link":
                if node.path is None:
                    # A descriptor's link to an unnamed file: opening it
                    # reopens the descriptor's file.
                    if not last:
                        return -ENOTDIR
                else:
                    links += 1
                    if links > MAX_LINKS:
                        return -ELOOP
                    if node.path.startswith("/"):
                        parts = []
                    pending.extend(node.path.split("/")[::-1])
                    continue
            parts = candidate
            continue
        if not last or follow or must_dir:
            if overlay is not None and not device(candidate):
                info = overlay.lstat(candidate)
                if info and stat.S_ISLNK(info.st_mode):
                    links += 1
                    if links > MAX_LINKS:
                        return -ELOOP
                    try:
                        target = overlay.readlink(candidate)
                    except OSError as error:
                        return -linux_errno(error)
                    if target.startswith("/"):
                        parts = []
                    pending.extend(target.split("/")[::-1])
                    continue
            else:
                try:
                    info = os.lstat(host_path(candidate))
                except OSError:
                    info = None
                if info and stat.S_ISLNK(info.st_mode):
                    links += 1
                    if links > MAX_LINKS:
                        return -ELOOP
                    try:
                        target = os.readlink(host_path(candidate))
                    except OSError as error:
                        return -linux_errno(error)
                    if target.startswith("/"):
                        parts = []
                    pending.extend(target.split("/")[::-1])
                    continue
        parts = candidate
    return parts, must_dir


# Character devices every guest sees in /dev, whatever the root holds: the
# host's own, and their Linux device numbers.
DEVICES = {"null": (1, 3), "zero": (1, 5), "random": (1, 8), "urandom": (1, 9)}
HOST_DEVICES = {name: os.stat("/dev/" + name).st_rdev for name in DEVICES}


def device(parts):
    """The device name if parts is one of /dev's DEVICES, else None."""
    return parts[1] if len(parts) == 2 and parts[0] == "dev" and parts[1] in DEVICES else None


@contextlib.contextmanager
def at(parts, change=False):
    """(parent directory descriptor, name) for host calls on parts. A device
    is the host's, which calls that change the namespace or the file's
    metadata (change) may not touch."""
    parent, name = (parts[:-1], parts[-1]) if parts else ([], ".")
    if linux_proc.inside(parts):
        raise PermissionError(errno.EACCES, "proc")  # Callers read /proc through its nodes.
    if device(parts):
        if change:
            raise PermissionError(errno.EPERM, "device")
        directory = "/dev"
    else:
        directory = host_path(parent)
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | NOFOLLOW_ANY)
    try:
        yield fd, name
    finally:
        os.close(fd)


def device_number(rdev):
    """(major, minor) of a device the guest may see: Linux's numbers for the
    DEVICES, the host's for anything else."""
    for name, numbers in DEVICES.items():
        if HOST_DEVICES.get(name) == rdev:
            return numbers
    return os.major(rdev), os.minor(rdev)


def linux_dev(rdev):
    major, minor = device_number(rdev)
    return (major & 0xFFF) << 8 | minor & 0xFF | (minor & ~0xFF) << 12 | (major & ~0xFFF) << 32


def pack_stat(info):
    def split(ns):
        return ns // 1_000_000_000, ns % 1_000_000_000
    return STAT.pack(info.st_dev & (2**64 - 1), info.st_ino, info.st_mode, info.st_nlink, 0, 0,
                     linux_dev(info.st_rdev) if info.st_rdev else 0, 0, info.st_size, info.st_blksize or 4096, 0,
                     info.st_blocks, *split(info.st_atime_ns), *split(info.st_mtime_ns),
                     *split(info.st_ctime_ns), 0, 0)


def poll_now(items):
    """The ready events of each (description, events) pair, without waiting.
    The service answers for eventfd and epoll; the host for the rest."""
    revents, wanted = [0] * len(items), {}
    for i, (description, events) in enumerate(items):
        if description.closed:
            revents[i] = POLLNVAL
        elif description.anon:
            revents[i] = description.anon.ready() & (events | POLLERR | POLLHUP)
        elif description.image_file is not None or description.host < 0:
            revents[i] = events & (select.POLLIN | select.POLLOUT)
        else:
            wanted.setdefault(description.host, []).append(i)
    if wanted:
        poller = select.poll()
        for host, indexes in wanted.items():
            events = 0
            for i in indexes:
                events |= items[i][1]
            poller.register(host, events | POLLERR | POLLHUP)
        for host, result in poller.poll(0):
            for i in wanted[host]:
                revents[i] = result & (items[i][1] | POLLERR | POLLHUP | POLLNVAL)
    return revents


def wait_ready(call, items, milliseconds, now=False):
    """poll_now's answer once any pair is ready, the timeout passes, or now
    is set; None when a signal ends the wait. Host descriptors wait in the
    host's poll; eventfd and epoll ring the waiter when they change."""
    deadline = None if milliseconds is None else time.monotonic() + milliseconds / 1000
    watched = [(description, events) for description, events in items if description.anon]
    while True:
        revents = poll_now(items)
        remaining = None if deadline is None else max(0, (deadline - time.monotonic()) * 1000)
        if now or any(revents) or remaining == 0:
            return revents
        poller = select.poll()
        for description, events in items:
            if not description.anon and not description.closed and description.host >= 0:
                poller.register(description.host, events | POLLERR | POLLHUP)
        changed = lambda: any(poll_now(watched))
        if block(call, poller, remaining, [d for d, _ in watched], changed) is None:
            return None


class Calls:
    """File syscalls for one call. Each method returns a result or a negative errno."""

    def __init__(self, call, files):
        self.call, self.files, self.root = call, files, call.root

    def path(self, address):
        data = memory.string(self.root, address, PATH_MAX)
        if data is None:
            return -EFAULT
        if isinstance(data, int):
            return data
        return os.fsdecode(data)

    def resolve(self, dirfd, address, follow, empty_ok=False):
        """(components, must_dir), or a negative errno, for a *at path argument."""
        path = self.path(address)
        if isinstance(path, int):
            return path
        if path == "" and empty_ok:
            return path
        dirfd = signed(dirfd, 32)
        if path.startswith("/") or dirfd == AT_FDCWD:
            return walk(self.files.cwd, path, follow)
        with described(self.files, dirfd) as description:
            if description is None:
                return -EBADF
            if not description.directory:
                return -ENOTDIR
            return walk(description.path, path, follow)

    def openat(self, dirfd, address, flags, mode):
        flags &= 0xFFFFFFFF
        if flags & O_TMPFILE == O_TMPFILE:
            return -EOPNOTSUPP
        access = flags & O_ACCMODE
        if access == 3 and not flags & O_PATH:
            return -EINVAL
        found = self.resolve(dirfd, address, not flags & O_NOFOLLOW)
        if isinstance(found, int):
            return found
        parts, must_dir = found
        if tty and tty.handles(parts):
            return tty.open_path(self, parts, flags, must_dir)
        if linux_proc.inside(parts):
            return self.open_proc(parts, flags, must_dir)
        if overlay is not None and not device(parts):
            return self.open_overlay(parts, flags, mode, must_dir)
        host = (os.O_RDONLY if flags & O_PATH else (os.O_RDONLY, os.O_WRONLY, os.O_RDWR)[access])
        host |= os.O_NOFOLLOW | os.O_CLOEXEC
        if not flags & O_PATH:
            for linux, native in ((O_CREAT, os.O_CREAT), (O_EXCL, os.O_EXCL), (O_TRUNC, os.O_TRUNC),
                                  (O_APPEND, os.O_APPEND), (O_NONBLOCK, os.O_NONBLOCK)):
                if flags & linux:
                    host |= native
        if flags & O_DIRECTORY or must_dir:
            host |= os.O_DIRECTORY
        try:
            with at(parts) as (parent, name):
                fd = os.open(name, host, mode & 0o7777 & ~self.files.umask, dir_fd=parent)
        except OSError as error:
            return -linux_errno(error)
        directory = stat.S_ISDIR(os.fstat(fd).st_mode)
        description = Description(fd, flags & STATUS_FLAGS, guest_path(parts), directory)
        return self.files.install(description, bool(flags & O_CLOEXEC))

    def open_overlay(self, parts, flags, mode, must_dir):
        import linux_overlay
        access = flags & O_ACCMODE
        writing = access != O_RDONLY and not (flags & O_PATH)
        status, cloexec = flags & STATUS_FLAGS, bool(flags & O_CLOEXEC)
        found = overlay.lookup(parts)
        if (flags & O_CREAT) and (flags & O_EXCL) and not (flags & O_PATH):
            if found is not None:
                return -EEXIST
        try:
            if found is None:
                if not (flags & O_CREAT) or (flags & O_PATH):
                    return -ENOENT
                if must_dir or (flags & O_DIRECTORY):
                    return -EISDIR
                overlay._ensure_upper_dir(parts[:-1])
                overlay._clear_whiteout(parts)
                host_flags = (os.O_RDONLY, os.O_WRONLY, os.O_RDWR)[access] | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
                for linux, native in ((O_EXCL, os.O_EXCL), (O_TRUNC, os.O_TRUNC),
                                      (O_APPEND, os.O_APPEND), (O_NONBLOCK, os.O_NONBLOCK)):
                    if flags & linux:
                        host_flags |= native
                fd = os.open(overlay.upper_path(parts), host_flags, mode & 0o7777 & ~self.files.umask)
                description = Description(fd, status, guest_path(parts), False)
                return self.files.install(description, cloexec)
            if found[0] == "upper":
                upath, info = found[1], found[2]
                if stat.S_ISLNK(info.st_mode) and not (flags & O_PATH):
                    return -ELOOP
                if stat.S_ISDIR(info.st_mode):
                    if writing:
                        return -EISDIR
                    description = Description(-1, status, guest_path(parts), True,
                                              image_file=linux_overlay.ImageDir(overlay, parts))
                    return self.files.install(description, cloexec)
                if must_dir or (flags & O_DIRECTORY):
                    return -ENOTDIR
                host_flags = (os.O_RDONLY if flags & O_PATH else (os.O_RDONLY, os.O_WRONLY, os.O_RDWR)[access])
                host_flags |= os.O_NOFOLLOW | os.O_CLOEXEC
                if not (flags & O_PATH):
                    for linux, native in ((O_TRUNC, os.O_TRUNC), (O_APPEND, os.O_APPEND), (O_NONBLOCK, os.O_NONBLOCK)):
                        if flags & linux:
                            host_flags |= native
                fd = os.open(upath, host_flags)
                description = Description(fd, status, guest_path(parts), False)
                return self.files.install(description, cloexec)
            node = found[1]
            if stat.S_ISLNK(node.mode) and not (flags & O_PATH):
                return -ELOOP
            if stat.S_ISDIR(node.mode):
                if writing:
                    return -EISDIR
                description = Description(-1, status, guest_path(parts), True,
                                          image_file=linux_overlay.ImageDir(overlay, parts))
                return self.files.install(description, cloexec)
            if must_dir or (flags & O_DIRECTORY):
                return -ENOTDIR
            if writing or ((flags & O_TRUNC) and not (flags & O_PATH)):
                upath = overlay.copy_up(parts, for_write=True)
                host_flags = (os.O_RDONLY, os.O_WRONLY, os.O_RDWR)[access] | os.O_NOFOLLOW | os.O_CLOEXEC
                for linux, native in ((O_TRUNC, os.O_TRUNC), (O_APPEND, os.O_APPEND), (O_NONBLOCK, os.O_NONBLOCK)):
                    if flags & linux:
                        host_flags |= native
                fd = os.open(upath, host_flags)
                description = Description(fd, status, guest_path(parts), False)
                return self.files.install(description, cloexec)
            description = Description(-1, status, guest_path(parts), False,
                                      image_file=linux_overlay.ImageFile(overlay.image, node))
            return self.files.install(description, cloexec)
        except OSError as error:
            return -linux_errno(error)

    def open_proc(self, parts, flags, must_dir):
        node = linux_proc.lookup(parts)
        if node is None:
            return -EACCES if flags & O_CREAT else -ENOENT
        if flags & O_CREAT and flags & O_EXCL:
            return -EEXIST
        writing = flags & O_ACCMODE != O_RDONLY and not flags & O_PATH
        status, cloexec = flags & STATUS_FLAGS, bool(flags & O_CLOEXEC)
        try:
            if node.kind == "link" and not flags & O_NOFOLLOW:
                # Only a descriptor's link to an unnamed file gets here
                # unfollowed. It opens the same file again.
                source = node.description
                if source.image_file is not None:
                    description = Description(-1, status, source.path, source.directory,
                                              virtual=source.virtual, image_file=source.image_file.dup_handle())
                else:
                    description = Description(os.dup(source.host), status, source.path, source.directory,
                                              virtual=source.virtual)
            elif node.kind == "link" and not flags & O_PATH:
                return -ELOOP
            elif node.kind == "dir":
                if writing:
                    return -EISDIR
                host = os.open("/var/empty", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
                description = Description(host, status, guest_path(parts), True, virtual=node)
            else:
                if flags & O_DIRECTORY or must_dir:
                    return -ENOTDIR
                if writing:
                    return -EACCES
                content = node.content() if node.kind == "file" else b""
                description = Description(snapshot(content), status, guest_path(parts), False, virtual=node)
        except OSError as error:
            return -linux_errno(error)
        return self.files.install(description, cloexec)

    def proc_node(self, parts, must_dir, follow):
        """The /proc node at parts, or a negative errno. Following a
        descriptor's link gives its description instead."""
        node = linux_proc.lookup(parts)
        if node is None:
            return -ENOENT
        if follow and node.description is not None:
            return node.description
        if must_dir and node.kind != "dir":
            return -ENOTDIR
        return node

    def close(self, fd):
        return self.files.close(fd)

    def readable(self, description):
        if description is None or description.flags & O_PATH:
            return -EBADF
        if description.flags & O_ACCMODE == O_WRONLY:
            return -EBADF
        if description.directory:
            return -EISDIR
        return 0

    def writable(self, description):
        if description is None or description.flags & O_PATH:
            return -EBADF
        if description.flags & O_ACCMODE == O_RDONLY:
            return -EBADF
        return 0

    def gather(self, pieces):
        """The readable prefix of (address, length) pieces, as a short write takes."""
        data = b""
        for address, length in pieces:
            if len(data) == IO_LIMIT:
                break
            wanted = min(length, IO_LIMIT - len(data))
            if wanted == 0:
                continue  # musl's stdio often leads with an empty iovec.
            chunk = memory.read(self.root, address, wanted, partial=True)
            data += chunk
            if len(chunk) < wanted:
                if not data:
                    return -EFAULT
                break
        return data

    def iovecs(self, address, count):
        if count > IOV_MAX:
            return -EINVAL
        table = memory.read(self.root, address, IOVEC.size * count)
        if table is None:
            return -EFAULT
        return [IOVEC.unpack_from(table, IOVEC.size * i) for i in range(count)]

    def output(self, fd, pieces, offset=None):
        with described(self.files, fd) as description:
            denied = self.writable(description)
            if denied:
                return denied
            data = self.gather(pieces)
            if isinstance(data, int) or not data:
                return data or 0
            if description.anon:
                return -ESPIPE if offset is not None else description.anon.write(self, description, data)
            if offset is None:
                return self.transfer(description, select.POLLOUT, lambda: os.write(description.host, data))
            try:
                return os.pwrite(description.host, data, offset)
            except OSError as error:
                return -linux_errno(error)

    def transfer(self, description, events, operation, nonblocking=False):
        """Runs a read or write, waiting for the descriptor while the guest's
        description is blocking. Pipes the service creates are nonblocking on
        the host; inherited ones are polled first. A signal ends the wait, and
        so does a socket's SO_RCVTIMEO or SO_SNDTIMEO, with EAGAIN."""
        nonblocking = nonblocking or description.flags & O_NONBLOCK
        timeout = description.net.timeout(events) if description.net else None
        deadline = None if timeout is None else time.monotonic() + timeout

        def wait(poller):
            remaining = None if deadline is None else max(0, (deadline - time.monotonic()) * 1000)
            results = block(self.call, poller, remaining)
            if results is None:
                return -ERESTARTSYS
            if not results and deadline is not None and time.monotonic() >= deadline:
                return -EAGAIN
            return 0
        while True:
            if description.special:
                poller = select.poll()
                poller.register(description.host, events)
                if os.get_blocking(description.host) and not poller.poll(0):
                    if nonblocking:
                        description.rearm()
                        return -EAGAIN
                    ended = wait(poller)
                    if ended:
                        return ended
                    continue
            try:
                return operation()
            except BlockingIOError:
                if nonblocking:
                    description.rearm()
                    return -EAGAIN
                poller = select.poll()
                poller.register(description.host, events)
                ended = wait(poller)
                if ended:
                    return ended
            except OSError as error:
                return -linux_errno(error)

    def input(self, fd, pieces, offset=None):
        """Reads into (address, length) pieces, all of which must be writable."""
        with described(self.files, fd) as description:
            denied = self.readable(description)
            if denied:
                return denied
            total = min(sum(length for _, length in pieces), IO_LIMIT)
            if total == 0:
                return 0
            if not memory.writable(self.root, pieces, total):
                return -EFAULT
            if description.anon:
                if offset is not None:
                    return -ESPIPE
                data = description.anon.read(self, description, total)
                if isinstance(data, int):
                    return data
            elif description.image_file is not None:
                data = description.image_file.read(total, offset)
            elif offset is None:
                data = self.transfer(description, select.POLLIN, lambda: os.read(description.host, total))
                if isinstance(data, int):
                    return data
            else:
                try:
                    data = os.pread(description.host, total, offset)
                except OSError as error:
                    return -linux_errno(error)
        done = 0
        for address, length in pieces:
            if done == len(data):
                break
            chunk = data[done:done + length]
            if not memory.write(self.root, address, chunk):
                return -EFAULT  # The pages went away mid-call.
            done += len(chunk)
        return len(data)

    def write(self, fd, address, count):
        return self.output(fd, [(address, count)])

    def writev(self, fd, address, count):
        pieces = self.iovecs(address, count)
        return pieces if isinstance(pieces, int) else self.output(fd, pieces)

    def pwrite64(self, fd, address, count, offset):
        if signed(offset) < 0:
            return -EINVAL
        return self.output(fd, [(address, count)], offset)

    def read(self, fd, address, count):
        return self.input(fd, [(address, count)])

    def readv(self, fd, address, count):
        pieces = self.iovecs(address, count)
        return pieces if isinstance(pieces, int) else self.input(fd, pieces)

    def pread64(self, fd, address, count, offset):
        if signed(offset) < 0:
            return -EINVAL
        return self.input(fd, [(address, count)], offset)

    def lseek(self, fd, offset, whence):
        offset = signed(offset)
        with described(self.files, fd) as description:
            if description is None or description.flags & O_PATH:
                return -EBADF
            if description.anon:
                return -ESPIPE
            if description.directory:
                if whence != os.SEEK_SET or offset < 0:
                    return -EINVAL
                with description.listing:
                    description.position = offset
                    if offset == 0:
                        description.entries = None  # Rewinding reads the directory afresh.
                return offset
            if description.image_file is not None:
                return description.image_file.lseek(offset, whence)
            # SEEK_DATA and SEEK_HOLE are 3 and 4 on Linux, swapped on macOS.
            native = {0: os.SEEK_SET, 1: os.SEEK_CUR, 2: os.SEEK_END,
                      3: getattr(os, "SEEK_DATA", -1), 4: getattr(os, "SEEK_HOLE", -1)}.get(whence, -1)
            if native < 0:
                return -EINVAL
            try:
                return os.lseek(description.host, offset, native)
            except OSError as error:
                return -linux_errno(error)

    def getdents64(self, fd, address, count):
        with described(self.files, fd) as description:
            if description is None or description.flags & O_PATH:
                return -EBADF
            if not description.directory:
                return -ENOTDIR
            with description.listing:
                if description.entries is None:
                    try:
                        if description.virtual:
                            description.entries = description.virtual.listing()
                        elif description.image_file is not None:
                            description.entries = description.image_file.listing(tty_mod=tty)
                        else:
                            description.entries = self.listing(description.host, description.path)
                    except OSError as error:
                        return -linux_errno(error)
                entries, index, out = description.entries, description.position, b""
                while index < len(entries):
                    inode, kind, name = entries[index]
                    size = (DIRENT.size + len(name) + 1 + 7) & ~7
                    if len(out) + size > count:
                        break
                    record = DIRENT.pack(inode, index + 1, size, kind) + name
                    out += record + bytes(size - len(record))
                    index += 1
                if not out:
                    return -EINVAL if index < len(entries) else 0
                if not memory.write(self.root, address, out):
                    return -EFAULT
                description.position = index
                return len(out)

    @staticmethod
    def listing(fd, path=""):
        """(inode, d_type, name) for ".", "..", and each entry. d_type is
        S_IFMT >> 12. The top directory lists proc whatever the root holds,
        and /dev lists ptmx, pts, and tty."""
        here = os.fstat(fd)
        entries = [(here.st_ino, 4, b"."), (here.st_ino, 4, b"..")]
        names = set(os.listdir(fd))
        top = path == "/"
        if top and "proc" not in names:
            entries.append((linux_proc.lookup(["proc"]).ino(), 4, b"proc"))
        if path == "/dev" and tty:
            for name, kind, ino in (("ptmx", 2, 2), ("pts", 4, 1), ("tty", 2, 3)):
                if name not in names:
                    entries.append((ino, kind, name.encode()))
        for name in sorted(names):
            if top and name == "proc":
                entries.append((linux_proc.lookup(["proc"]).ino(), 4, b"proc"))
                continue
            try:
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                entries.append((info.st_ino, stat.S_IFMT(info.st_mode) >> 12, os.fsencode(name)))
            except OSError:
                pass  # Removed since the listing.
        return entries

    def stat_at(self, dirfd, address, flags):
        """os.stat_result for a *at path with stat flags, or a negative errno."""
        follow = not flags & AT_SYMLINK_NOFOLLOW
        found = self.resolve(dirfd, address, follow, flags & AT_EMPTY_PATH)
        if isinstance(found, int):
            return found
        try:
            if found == "":
                if signed(dirfd, 32) != AT_FDCWD:
                    return self.stat_fd(dirfd)
                found = walk("/", self.files.cwd, True)
                if isinstance(found, int):
                    return found
            parts, must_dir = found
            if tty and tty.handles(parts):
                return tty.stat_path(parts, must_dir)
            if linux_proc.inside(parts):
                node = self.proc_node(parts, must_dir, follow)
                if isinstance(node, Description):
                    return self.description_stat(node)
                return node if isinstance(node, int) else node.stat()
            if overlay is not None and not device(parts):
                info = overlay.lstat(parts)
                if info is None:
                    return -ENOENT
            else:
                with at(parts) as (parent, name):
                    info = os.stat(name, dir_fd=parent, follow_symlinks=False)
        except OSError as error:
            return -linux_errno(error)
        if must_dir and not stat.S_ISDIR(info.st_mode):
            return -ENOTDIR
        return info

    @staticmethod
    def description_stat(description):
        if description.virtual:
            return description.virtual.stat()
        if description.anon:
            return description.anon.stat()
        if description.image_file is not None:
            return description.image_file.stat()
        try:
            return os.fstat(description.host)
        except OSError as error:
            return -linux_errno(error)

    def stat_fd(self, fd):
        with described(self.files, fd) as description:
            if description is None:
                return -EBADF
            return self.description_stat(description)

    def newfstatat(self, dirfd, address, buffer, flags):
        if flags & ~(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH | AT_NO_AUTOMOUNT):
            return -EINVAL
        info = self.stat_at(dirfd, address, flags)
        if isinstance(info, int):
            return info
        return 0 if memory.write(self.root, buffer, pack_stat(info)) else -EFAULT

    def fstat(self, fd, buffer):
        info = self.stat_fd(fd)
        if isinstance(info, int):
            return info
        return 0 if memory.write(self.root, buffer, pack_stat(info)) else -EFAULT

    def statx(self, dirfd, address, flags, mask, buffer):
        flags &= 0xFFFFFFFF
        if flags & ~(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH | AT_NO_AUTOMOUNT | AT_STATX_SYNC_TYPE) \
                or flags & AT_STATX_SYNC_TYPE == AT_STATX_SYNC_TYPE or mask & 0x80000000:
            return -EINVAL
        info = self.stat_at(dirfd, address, flags)
        if isinstance(info, int):
            return info

        def time(ns):
            return divmod(ns, 1_000_000_000)
        birth = getattr(info, "st_birthtime_ns", None)
        if birth is None and hasattr(info, "st_birthtime"):
            birth = int(info.st_birthtime * 1_000_000_000)
        out = STATX.pack(STATX_BASIC_STATS | (STATX_BTIME if birth is not None else 0),
                         info.st_blksize or 4096, 0, info.st_nlink, 0, 0, info.st_mode, info.st_ino,
                         info.st_size, info.st_blocks, 0, *time(info.st_atime_ns), *time(birth or 0),
                         *time(info.st_ctime_ns), *time(info.st_mtime_ns),
                         *(device_number(info.st_rdev) if info.st_rdev else (0, 0)),
                         os.major(info.st_dev), os.minor(info.st_dev), 0)
        return 0 if memory.write(self.root, buffer, out.ljust(STATX_SIZE, b"\0")) else -EFAULT

    def faccessat2(self, dirfd, address, mode, flags=0):
        if mode & ~7 or flags & ~(AT_EACCESS | AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH):
            return -EINVAL
        found = self.resolve(dirfd, address, not flags & AT_SYMLINK_NOFOLLOW)
        if isinstance(found, int):
            return found
        parts, must_dir = found
        if tty and tty.handles(parts):
            info = tty.stat_path(parts, must_dir)
            if isinstance(info, int):
                return info
            permitted = 5 if stat.S_ISDIR(info.st_mode) else 6
            return -EACCES if mode & ~permitted else 0
        if linux_proc.inside(parts):
            node = self.proc_node(parts, must_dir, not flags & AT_SYMLINK_NOFOLLOW)
            if isinstance(node, int):
                return node
            permitted = 6 if isinstance(node, Description) else 5 if node.kind == "dir" else 4
            return -EACCES if mode & ~permitted else 0
        if overlay is not None and not device(parts):
            return overlay.access(parts, mode, must_dir)
        try:
            with at(parts) as (parent, name):
                info = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if must_dir and not stat.S_ISDIR(info.st_mode):
                    return -ENOTDIR
                allowed = os.access(name, mode, dir_fd=parent, follow_symlinks=False)
        except OSError as error:
            return -linux_errno(error)
        return 0 if allowed else -EACCES

    def faccessat(self, dirfd, address, mode):
        return self.faccessat2(dirfd, address, mode)

    def readlinkat(self, dirfd, address, buffer, size):
        if signed(size) <= 0:
            return -EINVAL
        found = self.resolve(dirfd, address, False)
        if isinstance(found, int):
            return found
        if linux_proc.inside(found[0]):
            node = linux_proc.lookup(found[0])
            if node is None:
                return -ENOENT
            if node.kind != "link":
                return -EINVAL
            target = os.fsencode(node.target)
        elif overlay is not None and not device(found[0]):
            try:
                target = os.fsencode(overlay.readlink(found[0]))
            except OSError as error:
                return -linux_errno(error)
        else:
            try:
                with at(found[0]) as (parent, name):
                    target = os.fsencode(os.readlink(name, dir_fd=parent))
            except OSError as error:
                return -linux_errno(error)
        target = target[:size]
        return len(target) if memory.write(self.root, buffer, target) else -EFAULT

    def getcwd(self, buffer, size):
        path = os.fsencode(self.files.cwd) + b"\0"
        if len(path) > size:
            return -ERANGE
        return len(path) if memory.write(self.root, buffer, path) else -EFAULT

    def chdir(self, address):
        found = self.resolve(AT_FDCWD, address, True)
        if isinstance(found, int):
            return found
        if linux_proc.inside(found[0]):
            node = self.proc_node(found[0], True, True)
            if isinstance(node, Description):
                return -ENOTDIR
            if isinstance(node, int):
                return node
        elif overlay is not None:
            info = overlay.lstat(found[0])
            if info is None:
                return -ENOENT
            if not stat.S_ISDIR(info.st_mode):
                return -ENOTDIR
        else:
            try:
                with at(found[0]) as (parent, name):
                    info = os.stat(name, dir_fd=parent, follow_symlinks=False)
            except OSError as error:
                return -linux_errno(error)
            if not stat.S_ISDIR(info.st_mode):
                return -ENOTDIR
        self.files.cwd = guest_path(found[0])
        return 0

    def fchdir(self, fd):
        with described(self.files, fd) as description:
            if description is None:
                return -EBADF
            if not description.directory:
                return -ENOTDIR
            self.files.cwd = description.path
        return 0

    def mkdirat(self, dirfd, address, mode):
        found = self.resolve(dirfd, address, False)
        if isinstance(found, int):
            return found
        if not found[0]:
            return -EEXIST
        try:
            if overlay is not None:
                if linux_proc.inside(found[0]):
                    return -EACCES
                if device(found[0]):
                    return -EPERM
                return overlay.mkdir(found[0], mode & 0o7777 & ~self.files.umask)
            with at(found[0], True) as (parent, name):
                os.mkdir(name, mode & 0o7777 & ~self.files.umask, dir_fd=parent)
        except OSError as error:
            return -linux_errno(error)
        return 0

    def symlinkat(self, target, newdirfd, address):
        """The target is stored as given and read in the guest's namespace
        when followed, so an absolute target names a path under the root."""
        text = memory.string(self.root, target, PATH_MAX)
        if text is None:
            return -EFAULT
        if isinstance(text, int):
            return text
        if not text:
            return -ENOENT
        found = self.resolve(newdirfd, address, False)
        if isinstance(found, int):
            return found
        if not found[0]:
            return -EEXIST
        try:
            if overlay is not None:
                if linux_proc.inside(found[0]):
                    return -EACCES
                if device(found[0]):
                    return -EPERM
                return overlay.symlink(os.fsdecode(text), found[0])
            with at(found[0], True) as (parent, name):
                os.symlink(os.fsdecode(text), name, dir_fd=parent)
        except OSError as error:
            return -linux_errno(error)
        return 0

    def linkat(self, olddirfd, old, newdirfd, new, flags):
        if flags & ~(AT_SYMLINK_FOLLOW | AT_EMPTY_PATH):
            return -EINVAL
        if flags & AT_EMPTY_PATH:
            return -ENOENT  # Linking a descriptor is not supported.
        source = self.resolve(olddirfd, old, flags & AT_SYMLINK_FOLLOW)
        if isinstance(source, int):
            return source
        target = self.resolve(newdirfd, new, False)
        if isinstance(target, int):
            return target
        if not source[0]:
            return -EPERM
        if not target[0]:
            return -EEXIST
        try:
            if overlay is not None:
                if linux_proc.inside(source[0]) or linux_proc.inside(target[0]):
                    return -EACCES
                if device(source[0]) or device(target[0]):
                    return -EPERM
                return overlay.link(source[0], target[0])
            with at(source[0], True) as (source_dir, source_name), at(target[0], True) as (target_dir, target_name):
                if stat.S_ISDIR(os.stat(source_name, dir_fd=source_dir, follow_symlinks=False).st_mode):
                    return -EPERM
                os.link(source_name, target_name, src_dir_fd=source_dir, dst_dir_fd=target_dir,
                        follow_symlinks=False)
        except OSError as error:
            return -linux_errno(error)
        return 0

    def mknodat(self, dirfd, address, mode, dev):
        """Regular files and FIFOs. Devices need the host's privileges."""
        kind = mode & S_IFMT
        if kind in (S_IFCHR, S_IFBLK):
            return -EPERM
        if kind not in (0, S_IFREG, S_IFIFO):
            return -EINVAL
        found = self.resolve(dirfd, address, False)
        if isinstance(found, int):
            return found
        if not found[0] or found[1]:
            return -EEXIST if not found[0] else -ENOENT
        permissions = mode & 0o7777 & ~self.files.umask
        try:
            if overlay is not None:
                if linux_proc.inside(found[0]):
                    return -EACCES
                if device(found[0]):
                    return -EPERM
                return overlay.mknod(found[0], kind, permissions)
            with at(found[0], True) as (parent, name):
                if kind == S_IFIFO:
                    os.mkfifo(name, permissions, dir_fd=parent)
                else:
                    os.close(os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                                     permissions, dir_fd=parent))
        except OSError as error:
            return -linux_errno(error)
        return 0

    def unlinkat(self, dirfd, address, flags):
        if flags & ~AT_REMOVEDIR:
            return -EINVAL
        found = self.resolve(dirfd, address, False)
        if isinstance(found, int):
            return found
        parts, must_dir = found
        if not parts:
            return -EBUSY
        if must_dir and not flags & AT_REMOVEDIR:
            return -EISDIR
        try:
            if overlay is not None:
                if linux_proc.inside(parts):
                    return -EACCES
                if device(parts):
                    return -EPERM
                return overlay.unlink(parts, bool(flags & AT_REMOVEDIR))
            with at(parts, True) as (parent, name):
                if flags & AT_REMOVEDIR:
                    os.rmdir(name, dir_fd=parent)
                else:
                    if stat.S_ISDIR(os.stat(name, dir_fd=parent, follow_symlinks=False).st_mode):
                        return -EISDIR  # macOS reports EPERM.
                    os.unlink(name, dir_fd=parent)
        except OSError as error:
            return -linux_errno(error)
        return 0

    def renameat2(self, olddirfd, old, newdirfd, new, flags=0):
        if flags:
            return -EINVAL
        source = self.resolve(olddirfd, old, False)
        if isinstance(source, int):
            return source
        target = self.resolve(newdirfd, new, False)
        if isinstance(target, int):
            return target
        if not source[0] or not target[0]:
            return -EBUSY
        try:
            if overlay is not None:
                if linux_proc.inside(source[0]) or linux_proc.inside(target[0]):
                    return -EACCES
                if device(source[0]) or device(target[0]):
                    return -EPERM
                return overlay.rename(source[0], target[0])
            with at(source[0], True) as (source_dir, source_name), at(target[0], True) as (target_dir, target_name):
                os.rename(source_name, target_name, src_dir_fd=source_dir, dst_dir_fd=target_dir)
        except OSError as error:
            return -linux_errno(error)
        return 0

    def renameat(self, olddirfd, old, newdirfd, new):
        return self.renameat2(olddirfd, old, newdirfd, new)

    def ftruncate(self, fd, length):
        with described(self.files, fd) as description:
            if self.writable(description) or description.directory:
                return -EBADF if description is None else -EINVAL
            try:
                os.ftruncate(description.host, signed(length))
            except OSError as error:
                return -linux_errno(error)
        return 0

    def fallocate(self, fd, mode, offset, length):
        mode, offset, length = signed(mode, 32), signed(offset), signed(length)
        if offset < 0 or length <= 0:
            return -EINVAL
        if mode not in (0, 1):  # 0 or FALLOC_FL_KEEP_SIZE
            return -95  # EOPNOTSUPP
        with described(self.files, fd) as description:
            if description is None or self.writable(description):
                return -EBADF
            if description.directory or description.anon:
                return -ENODEV
            if description.image_file is not None:
                info = description.image_file.stat()
                if isinstance(info, int) or not stat.S_ISREG(info.st_mode):
                    return -ENODEV
                node = description.image_file.node
                if shared:
                    return snapshot(description.image_file.image.read(node, 0, node.size)), False
                length = max(0, min(length, node.size - offset))
                if length > MAP_LIMIT:
                    return -ENOMEM
                return description.image_file.image.read(node, offset, length)
            try:
                info = os.fstat(description.host)
                if stat.S_ISFIFO(info.st_mode):
                    return -ESPIPE
                if not stat.S_ISREG(info.st_mode):
                    return -ENODEV
                if mode == 0 and offset + length > info.st_size:
                    os.ftruncate(description.host, offset + length)
            except OSError as error:
                return -linux_errno(error)
        return 0

    def fsync(self, fd):
        with described(self.files, fd) as description:
            if description is None:
                return -EBADF
            if description.image_file is not None:
                return 0
            try:
                os.fsync(description.host)
            except OSError as error:
                return -linux_errno(error)
        return 0

    fdatasync = fsync

    def fchmod(self, fd, mode):
        with described(self.files, fd) as description:
            if description is None or description.flags & O_PATH:
                return -EBADF
            if description.virtual:
                return -EPERM
            if description.anon:
                return 0
            if description.image_file is not None and overlay is not None and description.path:
                try:
                    return overlay.chmod([p for p in description.path.split("/") if p], mode)
                except OSError as error:
                    return -linux_errno(error)
            try:
                os.fchmod(description.host, mode & 0o7777)
            except OSError as error:
                return -linux_errno(error)
        return 0

    def fchmodat2(self, dirfd, address, mode, flags=0):
        if flags & ~(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH):
            return -EINVAL
        found = self.resolve(dirfd, address, not flags & AT_SYMLINK_NOFOLLOW, flags & AT_EMPTY_PATH)
        if isinstance(found, int):
            return found
        if found == "":
            return self.fchmod(dirfd, mode)
        if tty and tty.handles(found[0]):
            info = tty.stat_path(found[0], found[1])
            return info if isinstance(info, int) else 0
        try:
            if overlay is not None:
                if linux_proc.inside(found[0]):
                    return -EACCES
                if device(found[0]):
                    return -EPERM
                return overlay.chmod(found[0], mode)
            with at(found[0], True) as (parent, name):
                if stat.S_ISLNK(os.stat(name, dir_fd=parent, follow_symlinks=False).st_mode):
                    return -EOPNOTSUPP  # As Linux: a symlink's mode cannot change.
                os.chmod(name, mode & 0o7777, dir_fd=parent, follow_symlinks=False)
        except OSError as error:
            return -linux_errno(error)
        return 0

    def fchmodat(self, dirfd, address, mode):
        return self.fchmodat2(dirfd, address, mode)

    def fchown(self, fd, owner, group):
        """Every file belongs to uid and gid 0, and ownership is not stored,
        so changing it succeeds without effect."""
        with described(self.files, fd) as description:
            return -EBADF if description is None else 0

    def fchownat(self, dirfd, address, owner, group, flags):
        if flags & ~(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH):
            return -EINVAL
        found = self.stat_at(dirfd, address, flags)
        return found if isinstance(found, int) else 0

    def utimensat(self, dirfd, address, times, flags):
        """Access and modification times; a null path names dirfd itself."""
        if flags & ~AT_SYMLINK_NOFOLLOW:
            return -EINVAL
        now = None
        if times:
            data = memory.read(self.root, times, 2 * TIMESPEC.size)
            if data is None:
                return -EFAULT
            pairs = [TIMESPEC.unpack_from(data, i * TIMESPEC.size) for i in range(2)]
            if any(ns not in (UTIME_NOW, UTIME_OMIT) and not 0 <= ns < 1_000_000_000 for _, ns in pairs):
                return -EINVAL
        else:
            pairs = [(0, UTIME_NOW)] * 2

        def apply(target, **where):
            info = os.stat(target, **where)
            current = (info.st_atime_ns, info.st_mtime_ns)
            stamp = time.time_ns()
            chosen = tuple(old if ns == UTIME_OMIT else stamp if ns == UTIME_NOW else seconds * 1_000_000_000 + ns
                           for (seconds, ns), old in zip(pairs, current))
            if chosen != current:
                os.utime(target, ns=chosen, **where)
        try:
            if address == 0:
                with described(self.files, dirfd) as description:
                    if description is None:
                        return -EBADF
                    if description.virtual:
                        return -EPERM
                    if description.image_file is not None and overlay is not None and description.path:
                        return overlay.utimens([p for p in description.path.split("/") if p], pairs)
                    apply(description.host)
                return 0
            found = self.resolve(dirfd, address, not flags & AT_SYMLINK_NOFOLLOW)
            if isinstance(found, int):
                return found
            if overlay is not None:
                if linux_proc.inside(found[0]):
                    return -EACCES
                if device(found[0]):
                    return -EPERM
                return overlay.utimens(found[0], pairs)
            with at(found[0], True) as (parent, name):
                apply(name, dir_fd=parent, follow_symlinks=False)
        except OSError as error:
            return -linux_errno(error)
        return 0

    def fadvise64(self, fd, offset, length, advice):
        """Advice is accepted and ignored."""
        with described(self.files, fd) as description:
            if description is None:
                return -EBADF
            if description.special:
                return -ESPIPE
        return 0 if advice <= 5 else -EINVAL

    def dup(self, fd):
        description = self.files.get(fd)
        return -EBADF if description is None else self.files.install(description, False)

    def dup3(self, old, new, flags):
        new = signed(new, 32)
        if flags & ~O_CLOEXEC or signed(old, 32) == new:
            return -EINVAL
        if not 0 <= new < MAX_FDS:
            return -EBADF
        description = self.files.get(old)
        if description is None:
            return -EBADF
        return self.files.replace(new, description, bool(flags & O_CLOEXEC))

    def fcntl(self, fd, command, argument):
        fd = signed(fd, 32)
        if command in (F_DUPFD, F_DUPFD_CLOEXEC):
            if not 0 <= argument < MAX_FDS:
                return -EINVAL
            description = self.files.get(fd)
            if description is None:
                return -EBADF
            return self.files.install(description, command == F_DUPFD_CLOEXEC, argument)
        if command in linux_locks.COMMANDS:
            with described(self.files, fd) as description:
                if description is None:
                    return -EBADF
                return linux_locks.fcntl(self, description, command, argument)
        with self.files.lock:
            entry = self.files.table.get(fd)
            if entry is None:
                return -EBADF
            description = entry[0]
            if command == F_GETFD:
                return FD_CLOEXEC if entry[1] else 0
            if command == F_SETFD:
                entry[1] = bool(argument & FD_CLOEXEC)
                return 0
            if command == F_GETFL:
                return description.flags
            if command == F_SETFL:
                # O_NONBLOCK stays the guest's: transfer emulates it.
                if description.host >= 0:
                    native = os.O_APPEND if argument & O_APPEND else 0
                    try:
                        current = fcntl.fcntl(description.host, fcntl.F_GETFL)
                        fcntl.fcntl(description.host, fcntl.F_SETFL, current & ~os.O_APPEND | native)
                    except OSError as error:
                        return -linux_errno(error)
                description.flags = description.flags & ~SETFL_FLAGS | argument & SETFL_FLAGS
                return 0
        return -EINVAL

    def flock(self, fd, operation):
        with described(self.files, fd) as description:
            if description is None:
                return -EBADF
            return linux_locks.flock(self, description, operation & 0xFFFFFFFF)

    def ioctl(self, fd, request, argument):
        """Generic file ioctls and the interactive console."""
        request &= 0xFFFFFFFF
        if request in (FIOCLEX, FIONCLEX):
            with self.files.lock:
                entry = self.files.table.get(signed(fd, 32))
                if entry is None:
                    return -EBADF
                entry[1] = request == FIOCLEX
                return 0
        with described(self.files, fd) as description:
            if description is None:
                return -EBADF
            if request == FIONBIO:
                data = memory.read(self.root, argument, 4)
                if data is None:
                    return -EFAULT
                on = struct.unpack("<i", data)[0]
                description.flags = description.flags & ~O_NONBLOCK | (O_NONBLOCK if on else 0)
                return 0
            if request == FIONREAD and description.special and not description.anon:
                try:
                    count = struct.unpack("<i", fcntl.ioctl(description.host, termios.FIONREAD, b"\0" * 4))[0]
                except OSError as error:
                    return -linux_errno(error)
                return 0 if memory.write(self.root, argument, struct.pack("<i", count)) else -EFAULT
            if description.anon and hasattr(description.anon, "ioctl"):
                return description.anon.ioctl(self.call, request, argument)
            return -ENOTTY

    def pipe2(self, address, flags):
        if flags & ~(O_CLOEXEC | O_NONBLOCK):
            return -EINVAL
        # Blocking is the guest's flag; the host ends never block, so a
        # waiting call can be interrupted (see transfer).
        reader, writer = os.pipe()
        os.set_blocking(reader, False)
        os.set_blocking(writer, False)
        status = flags & O_NONBLOCK
        first = self.files.install(Description(reader, O_RDONLY | status, None, False), bool(flags & O_CLOEXEC))
        if first < 0:
            os.close(writer)
            return first
        second = self.files.install(Description(writer, O_WRONLY | status, None, False), bool(flags & O_CLOEXEC))
        if second < 0:
            self.files.close(first)
            return second
        if not memory.write(self.root, address, struct.pack("<ii", first, second)):
            self.files.close(first)
            self.files.close(second)
            return -EFAULT
        return 0

    def sendfile(self, out_fd, in_fd, offset_address, count):
        """Copies through Python, up to 1 MiB per call."""
        count = min(count, IO_LIMIT)
        with described(self.files, in_fd) as source, described(self.files, out_fd) as target:
            denied = self.readable(source) or self.writable(target)
            if denied:
                return denied
            if source.anon:
                return -EINVAL  # sendfile needs a seekable input.
            offset = None
            if offset_address:
                data = memory.read(self.root, offset_address, 8)
                if data is None:
                    return -EFAULT
                offset = struct.unpack("<q", data)[0]
                if offset < 0:
                    return -EINVAL
            try:
                if source.image_file is not None:
                    data = source.image_file.read(count, offset)
                else:
                    data = os.read(source.host, count) if offset is None else os.pread(source.host, count, offset)
            except OSError as error:
                return -linux_errno(error)
            if not data:
                written = 0
            elif target.anon:
                written = target.anon.write(self, target, data)
                if written < 0:
                    if offset is None:
                        if source.image_file is not None:
                            source.image_file.lseek(-len(data), 1)
                        else:
                            os.lseek(source.host, -len(data), os.SEEK_CUR)
                    return written
            else:
                try:
                    written = os.write(target.host, data)
                except OSError as error:
                    return -linux_errno(error)
            if offset is None:
                if written < len(data):
                    if source.image_file is not None:
                        source.image_file.lseek(written - len(data), 1)
                    else:
                        os.lseek(source.host, written - len(data), os.SEEK_CUR)
            elif not memory.write(self.root, offset_address, struct.pack("<q", offset + written)):
                return -EFAULT
            return written

    def poll_timeout(self, timeout):
        milliseconds = None
        if timeout:
            data = memory.read(self.root, timeout, 16)
            if data is None:
                return -EFAULT
            seconds, nanoseconds = struct.unpack("<qq", data)
            if seconds < 0 or not 0 <= nanoseconds < 1_000_000_000:
                return -EINVAL
            milliseconds = seconds * 1000 + (nanoseconds + 999_999) // 1_000_000
        return milliseconds

    def pselect6(self, count, reads, writes, exceptions, timeout, mask):
        count = signed(count, 32)
        if count < 0:
            return -EINVAL
        count = min(count, MAX_FDS)
        size = (count + 63) // 64 * 8
        addresses = reads, writes, exceptions
        sets = []
        for address in addresses:
            data = memory.read(self.root, address, size) if address else b""
            if data is None:
                return -EFAULT
            sets.append(int.from_bytes(data, "little"))
        milliseconds = self.poll_timeout(timeout)
        if milliseconds is not None and milliseconds < 0:
            return milliseconds
        events = select.POLLIN, select.POLLOUT, select.POLLPRI
        ready = events[0] | POLLERR | POLLHUP, events[1] | POLLERR, events[2]
        with contextlib.ExitStack() as stack:
            items, bits = [], []
            for fd in range(count):
                bit = 1 << fd
                wanted = sum(event for event, mask in zip(events, sets) if mask & bit)
                if wanted:
                    description = stack.enter_context(described(self.files, fd))
                    if description is None:
                        return -EBADF
                    items.append((description, wanted))
                    bits.append(bit)
            results = wait_ready(self.call, items, milliseconds)
            if results is None:
                return -ERESTARTNOHAND
            total = 0
            for address, mask, event in zip(addresses, sets, ready):
                if address:
                    value = sum(bit for bit, result in zip(bits, results) if result & event) & mask
                    if not memory.write(self.root, address, value.to_bytes(size, "little")):
                        return -EFAULT
                    total += value.bit_count()
            return total

    def ppoll(self, address, count, timeout, sigmask, sigsetsize):
        """Polls the host descriptors behind the guest's. POLLIN, POLLOUT, and
        the other event bits have the same values on macOS. The service
        applies the signal mask around the call."""
        if count > MAX_FDS:
            return -EINVAL
        table = memory.read(self.root, address, POLLFD.size * count)
        if table is None:
            return -EFAULT
        entries = [list(POLLFD.unpack_from(table, POLLFD.size * i)) for i in range(count)]
        milliseconds = self.poll_timeout(timeout)
        if milliseconds is not None and milliseconds < 0:
            return milliseconds
        held, items = [], []
        try:
            for entry in entries:
                description = self.files.get(entry[0]) if entry[0] >= 0 else None
                if description is not None:
                    held.append(description)
                    items.append((description, entry[1]))
                entry[2] = POLLNVAL if entry[0] >= 0 and description is None else 0
            revents = wait_ready(self.call, items, milliseconds, any(entry[2] for entry in entries))
            if revents is None:
                return -ERESTARTNOHAND
            revents.reverse()
            for entry in entries:
                if entry[0] >= 0 and not entry[2]:
                    entry[2] = revents.pop()
        finally:
            for description in held:
                description.put()
        out = b"".join(POLLFD.pack(*entry) for entry in entries)
        ready = sum(bool(entry[2]) for entry in entries)
        return ready if memory.write(self.root, address, out) else -EFAULT

    def map_source(self, fd, offset, length, prot, shared):
        """A private file mapping's bytes from offset, up to length and the
        end of the file, or a negative errno. For a shared mapping, the host
        descriptor and whether it may write instead, since the mapping uses
        the file's own pages (see linux_shared)."""
        with described(self.files, fd) as description:
            if description is None or description.flags & O_PATH:
                return -EBADF
            access = description.flags & O_ACCMODE
            if access == O_WRONLY:
                return -EACCES
            if shared and prot & 2 and access != O_RDWR:  # PROT_WRITE
                return -EACCES
            if description.image_file is not None:
                info = description.image_file.stat()
                if isinstance(info, int) or not stat.S_ISREG(info.st_mode):
                    return -ENODEV
                node = description.image_file.node
                if shared:
                    return snapshot(description.image_file.image.read(node, 0, node.size)), False
                length = max(0, min(length, node.size - offset))
                if length > MAP_LIMIT:
                    return -ENOMEM
                return description.image_file.image.read(node, offset, length)
            try:
                info = os.fstat(description.host)
                if not stat.S_ISREG(info.st_mode):
                    return -ENODEV
                if shared:
                    return os.dup(description.host), access == O_RDWR
                linux_shared.flush_file(info)  # The copy sees writes through shared mappings.
                length = max(0, min(length, info.st_size - offset))
                if length > MAP_LIMIT:
                    return -ENOMEM
                chunks = []
                while length:
                    chunk = os.pread(description.host, min(length, 1 << 24), offset)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    offset += len(chunk)
                    length -= len(chunk)
                return b"".join(chunks)
            except OSError as error:
                return -linux_errno(error)

    def statfs(self, address, buffer):
        found = self.resolve(AT_FDCWD, address, True)
        if isinstance(found, int):
            return found
        parts, must_dir = found
        if tty and tty.handles(parts):
            info = tty.stat_path(parts, must_dir)
            if isinstance(info, int):
                return info
            return self.put_statfs(buffer, "devpts" if parts[:2] == ["dev", "pts"] else None)
        if linux_proc.inside(parts):
            node = self.proc_node(parts, must_dir, True)
            if isinstance(node, int):
                return node
            kind = "proc" if (not isinstance(node, Description) or node.virtual) else None
        elif overlay is not None and not device(parts):
            info = overlay.lstat(parts)
            if info is None:
                return -ENOENT
            if must_dir and not stat.S_ISDIR(info.st_mode):
                return -ENOTDIR
            kind = None
        else:
            try:
                with at(parts) as (parent, name):
                    info = os.stat(name, dir_fd=parent)
            except OSError as error:
                return -linux_errno(error)
            if must_dir and not stat.S_ISDIR(info.st_mode):
                return -ENOTDIR
            kind = None
        return self.put_statfs(buffer, kind)

    def fstatfs(self, fd, buffer):
        with described(self.files, fd) as description:
            if description is None:
                return -EBADF
            if tty and tty.is_devpts(description):
                kind = "devpts"
            elif description.virtual is not None:
                kind = "proc"
            else:
                kind = None
            return self.put_statfs(buffer, kind)

    def put_statfs(self, buffer, kind):
        """/proc's or /dev/pts's statfs, or the root's: every other file lives
        on the root's host file system, which reports as ext4."""
        if kind == "proc":
            values = linux_proc.PROC_STATFS
        elif kind == "devpts":
            values = tty.DEVPTS_STATFS
        else:
            try:
                info = os.statvfs(overlay.upper if overlay is not None else root)
            except OSError as error:
                return -linux_errno(error)
            values = (EXT4_SUPER_MAGIC, info.f_frsize, info.f_blocks, info.f_bfree, info.f_bavail,
                      info.f_files, info.f_ffree, 0, 0, NAME_MAX, info.f_frsize, ST_VALID)
        return 0 if memory.write(self.root, buffer, STATFS.pack(*values)) else -EFAULT

    def umask(self, mask):
        old, self.files.umask = self.files.umask, mask & 0o777
        return old


# Syscall number -> (name, Calls method, argument count).
SYSCALLS = {
    17: ("getcwd", 2), 23: ("dup", 1), 32: ("flock", 2), 24: ("dup3", 3), 25: ("fcntl", 3), 29: ("ioctl", 3),
    33: ("mknodat", 4), 34: ("mkdirat", 3), 35: ("unlinkat", 3), 36: ("symlinkat", 3),
    37: ("linkat", 5), 38: ("renameat", 4), 46: ("ftruncate", 2), 47: ("fallocate", 4),
    48: ("faccessat", 3), 49: ("chdir", 1), 50: ("fchdir", 1), 56: ("openat", 4),
    57: ("close", 1), 59: ("pipe2", 2), 61: ("getdents64", 3), 62: ("lseek", 3), 63: ("read", 3),
    64: ("write", 3), 65: ("readv", 3), 66: ("writev", 3), 67: ("pread64", 4),
    68: ("pwrite64", 4), 71: ("sendfile", 4), 72: ("pselect6", 6), 73: ("ppoll", 5), 78: ("readlinkat", 4), 79: ("newfstatat", 4), 80: ("fstat", 2),
    52: ("fchmod", 2), 53: ("fchmodat", 3), 54: ("fchownat", 5), 55: ("fchown", 3),
    82: ("fsync", 1), 83: ("fdatasync", 1), 88: ("utimensat", 4), 223: ("fadvise64", 4), 166: ("umask", 1), 276: ("renameat2", 5),
    291: ("statx", 5), 43: ("statfs", 2), 44: ("fstatfs", 2), 439: ("faccessat2", 4), 452: ("fchmodat2", 4),
}


def handle(call, files):
    name, count = SYSCALLS[call.number]
    return getattr(Calls(call, files), name)(*call.args[:count])
