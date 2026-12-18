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
import types

import limits
from fs import vfs as linux_fs
from fs import locks as linux_locks
from core import namespaces as linux_ns
from fs import proc as linux_proc
from core import shared as linux_shared
from fs import tmpfs as linux_tmpfs
from fs import overlay as linux_overlay

import sys as _sys

linux_proc.linux_files = _sys.modules[__name__]
linux_locks.get_memory = lambda: memory

EPERM, ENOENT, EIO, EBADF, EAGAIN, EFAULT, EBUSY, EEXIST = 1, 2, 5, 9, 11, 14, 16, 17
ENOTDIR, EISDIR, EINVAL, EMFILE, ENOTTY, ESPIPE, ERANGE = 20, 21, 22, 24, 25, 29, 34
ENAMETOOLONG, ENOSYS, ELOOP, EOPNOTSUPP, ENODEV, ENOMEM, EACCES = 36, 38, 40, 95, 19, 12, 13
ENOSPC = 28
ENODATA = 61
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
F_ADD_SEALS, F_GET_SEALS = 1033, 1034
MFD_CLOEXEC, MFD_ALLOW_SEALING, MFD_NOEXEC_SEAL, MFD_EXEC = 1, 2, 8, 16
FD_CLOEXEC = 1
memfd_fs = linux_tmpfs.TmpFS(max_bytes=0)
FIONREAD, FIONBIO, FIONCLEX, FIOCLEX = 0x541B, 0x5421, 0x5450, 0x5451

PATH_MAX, NAME_MAX, MAX_LINKS = 4096, 255, 40
MAX_FDS = limits.DESCRIPTORS
IO_LIMIT = limits.TRANSFER_BYTES  # Longer reads and writes return a short count.
MAP_LIMIT = limits.MAPPED_FILE_BYTES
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
EXT4_SUPER_MAGIC, ST_RDONLY, ST_VALID = 0xEF53, 1, 0x20
UTIME_NOW, UTIME_OMIT = (1 << 30) - 1, (1 << 30) - 2
AT_STATX_SYNC_TYPE = 0x6000
S_IFMT, S_IFIFO, S_IFCHR, S_IFBLK, S_IFREG = 0o170000, 0o010000, 0o020000, 0o060000, 0o100000

memory = None  # GuestMemory, set by the service
fs = None      # linux_fs.MountTable, or None
creds = None   # callable(call) -> (fsuid, fsgid), set by the service
net_ioctl = None
inotify_notify = None
inotify_cookie = None  # callable(calls, description, request, argument), set by the service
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
        self.mount_readonly = False  # Whether the mount was read-only when opened.
        self.mount_gen = None  # MountTable.generation when opened (for /proc/self/fd across pivot_root).
        self.locked = False  # Whether it ever held an OFD lock or flock.
        self.refs = refs
        self.closed = False
        self.watchers = set()  # Wakes of threads waiting for a change.
        self.again = 0  # Counts rearm calls.
        self.entries = None  # Directory listing, taken by the first getdents64.
        self.position = 0
        self.listing = threading.Lock()
        self._special = None
        self._is_fifo = None

    @property
    def is_fifo(self):
        """Whether this description wraps a host named FIFO (cached)."""
        if self._is_fifo is None:
            if self.path is None or self.host < 0 or self.image_file is not None or self.directory:
                self._is_fifo = False
            else:
                try:
                    self._is_fifo = stat.S_ISFIFO(os.fstat(self.host).st_mode)
                except OSError:
                    self._is_fifo = False
        return self._is_fifo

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
            if self.image_file is not None and hasattr(self.image_file, "close"):
                self.image_file.close()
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


descriptor_client = None  # Optional guest VFS owns Linux descriptor numbers.


class Files:
    """A thread group's descriptor table, working directory, and umask."""

    def __init__(self, standard, group=0):
        self.group = group
        self.lock = threading.Lock()
        self.table = {fd: [description.get(), False] for fd, description in enumerate(standard)}
        self._owner = self
        self._cwd = "/"
        self._chroot = ()
        self.umask = 0o022

    # With the guest VFS these are its directories: setting one tells it.
    @property
    def cwd(self):
        if descriptor_client and self.group:
            found = descriptor_client.cwd_of(self.group)
            if found is not None:
                return found
        return self._cwd

    @cwd.setter
    def cwd(self, value):
        self._cwd = value
        call = getattr(linux_proc.caller, "call", None)
        if descriptor_client and call is not None:
            call.new_cwd = value

    @property
    def chroot(self):
        if descriptor_client and self.group:
            found = descriptor_client.root_of(self.group)
            if found is not None:
                return found
        return self._chroot

    @chroot.setter
    def chroot(self, value):
        self._chroot = tuple(value)
        call = getattr(linux_proc.caller, "call", None)
        if descriptor_client and call is not None:
            call.new_root = guest_path(list(value))

    def detach_fs(self):
        """Returns a view sharing lock and fd table with independent cwd/chroot/umask."""
        view = Files.__new__(Files)
        view.group = self.group
        view.lock = self.lock
        view.table = self.table
        view._owner = self._owner
        view._cwd = self.cwd
        view._chroot = self.chroot
        view.umask = self.umask
        return view

    def chroot_path(self):
        return "/" + "/".join(self.chroot)

    def get(self, fd):
        """The description behind fd with a reference the caller must put, or None."""
        if descriptor_client:
            # An inotify instance of the guest VFS the call names.
            notify = getattr(getattr(linux_proc.caller, "call", None), "notify_fds", None)
            if notify and signed(fd, 32) in notify:
                return descriptor_client.guest_notify(*notify[signed(fd, 32)])
        with self.lock:
            entry = self.table.get(signed(fd, 32))
            return entry[0].get() if entry else None

    def install(self, description, cloexec, lowest=0):
        """Takes over the caller's reference to description."""
        with self.lock:
            if descriptor_client and self.group:
                fd = descriptor_client.claim(lowest, cloexec, description)
                if fd < 0:
                    description.put()
                    return fd
            else:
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

    def fork(self, group=0):
        """A copy for a forked child, sharing every open description."""
        copy = Files((), group)
        with self.lock:
            copy.table = {fd: [description.get(), cloexec] for fd, (description, cloexec) in self.table.items()}
            copy._cwd, copy._chroot, copy.umask = self.cwd, self.chroot, self.umask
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


def guest_path(parts):
    return "/" + "/".join(parts)


def walk(base, path, follow, mounts=None, chroot=()):
    """(components, must be a directory) for a guest path, or a negative errno.

    base is the absolute guest directory a relative path starts from.
    """
    if not path:
        return -ENOENT
    table = mounts if mounts is not None else fs
    if table is None:
        return -ENOENT
    root_prefix = list(chroot) if chroot else []
    parts = list(root_prefix) if path.startswith("/") else [p for p in base.split("/") if p]
    pending = path.split("/")[::-1]
    cursor = None
    links = 0
    must_dir = path.endswith("/")
    while pending:
        name = pending.pop()
        if name in ("", "."):
            continue
        if name == "..":
            if root_prefix and parts[:len(root_prefix)] == root_prefix:
                if len(parts) > len(root_prefix):
                    parts.pop()
            elif parts:
                parts.pop()
            continue
        if len(name.encode(errors="surrogateescape")) > NAME_MAX:
            return -ENAMETOOLONG
        last = all(p in ("", ".") for p in pending)
        candidate = parts + [name]
        if linux_proc.inside(candidate, table):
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
                        parts = list(root_prefix)
                    pending.extend(node.path.split("/")[::-1])
                    continue
            parts = candidate
            continue
        if not last or follow or must_dir:
            if not device(candidate, table):
                try:
                    target, cursor = table.walk_link(candidate, cursor)
                except Exception as error:
                    if not hasattr(error, "rest"):
                        raise
                    error.rest += [p for p in reversed(pending) if p not in ("", ".")]
                    error.slash = must_dir
                    raise
                if target is not None:
                    links += 1
                    if links > MAX_LINKS:
                        return -ELOOP
                    if isinstance(target, int):
                        return target
                    if target.startswith("/"):
                        parts = list(root_prefix)
                    pending.extend(target.split("/")[::-1])
                    continue
        parts = candidate
    return parts, must_dir


# Character devices every guest sees in /dev, whatever the root holds, and
# their Linux device numbers. The service fakes them all: no guest open
# reaches a host device.
DEVICES = {"null": (1, 3), "zero": (1, 5), "full": (1, 7), "random": (1, 8), "urandom": (1, 9), "kmsg": (1, 11)}
DEVICE_NAMES = {numbers: name for name, numbers in DEVICES.items()}


class DeviceFd:
    """An open fake device. null reads nothing and swallows writes; zero
    reads zeros; full reads zeros and fails writes with ENOSPC; random and
    urandom read the host's entropy (os.urandom, not its /dev). kmsg is for
    kubelet/cadvisor OOM watchers: it swallows writes, and a read returns
    EAGAIN when nonblocking and otherwise sleeps until a signal."""

    def __init__(self, name):
        self.name = name
        self.kind = self.label = "/dev/" + name
        self.positional = name != "kmsg"
        self.description = None

    def ready(self):
        return 0 if self.name == "kmsg" else select.POLLIN | select.POLLOUT

    def read(self, calls, description, count):
        if self.name == "null":
            return b""
        if self.name in ("zero", "full"):
            return bytes(count)
        if self.name in ("random", "urandom"):
            return os.urandom(count)
        if description.flags & O_NONBLOCK:
            return -EAGAIN
        while True:
            if block(calls.call, select.poll(), None, [description], lambda: False) is None:
                return -ERESTARTSYS

    def write(self, calls, description, data):
        return -ENOSPC if self.name == "full" else len(data)

    def close(self):
        pass

    def stat(self):
        return device_stat(self.name)


def device_stat(name):
    now = time.time_ns()
    major, minor = DEVICES[name]
    return types.SimpleNamespace(
        st_dev=0, st_ino=minor, st_mode=stat.S_IFCHR | (0o644 if name == "kmsg" else 0o666), st_nlink=1,
        st_uid=0, st_gid=0, st_rdev=major << 8 | minor, linux_rdev=True, st_size=0,
        st_blksize=4096, st_blocks=0, st_atime_ns=now, st_mtime_ns=now, st_ctime_ns=now)


guest_nodes_lock = threading.Lock()
guest_nodes = None


def guest_node(kind, identity):
    """The host path standing for a socket or FIFO on a guest volume, by
    kind ("s" or "f") and the inode identity ("<dev>-<ino>") the VFS staged.
    The VFS owns the name; the host node only carries the data."""
    global guest_nodes
    with guest_nodes_lock:
        if guest_nodes is None:
            guest_nodes = tempfile.mkdtemp(prefix=f"nk-{os.getpid()}-g", dir="/tmp")
    return os.path.join(guest_nodes, kind + identity)


def open_guest_fifo(identity, flags):
    """A host descriptor on the FIFO standing for a guest volume's FIFO,
    opened as Linux would: blocking until the other end opens, unless
    O_NONBLOCK."""
    host = guest_node("f", identity)
    try:
        os.mkfifo(host, 0o600)
    except FileExistsError:
        pass
    except OSError as error:
        return -linux_errno(error)
    access = flags & O_ACCMODE
    how = (os.O_RDONLY, os.O_WRONLY, os.O_RDWR)[access if access < 3 else 0] | os.O_CLOEXEC
    if flags & O_NONBLOCK:
        how |= os.O_NONBLOCK
    try:
        return os.open(host, how)
    except OSError as error:
        return -linux_errno(error)


def device(parts, mounts=None):
    """The device name if parts is one of /dev's DEVICES (or under old_root after
    pivot_root), else None."""
    if len(parts) == 2 and parts[0] == "dev" and parts[1] in DEVICES:
        return parts[1]
    old = getattr(mounts, "old_root", None) if mounts is not None else None
    if old and len(parts) == len(old) + 2 and tuple(parts[:len(old)]) == old:
        if parts[-2] == "dev" and parts[-1] in DEVICES:
            return parts[-1]
    return None


def device_number(rdev):
    """(major, minor) of a host device number."""
    return os.major(rdev), os.minor(rdev)


def linux_dev(rdev):
    major, minor = device_number(rdev)
    return (major & 0xFFF) << 8 | minor & 0xFF | (minor & ~0xFF) << 12 | (major & ~0xFFF) << 32


def linux_major_minor(dev):
    major = ((dev >> 8) & 0xFFF) | ((dev >> 32) & ~0xFFF)
    minor = (dev & 0xFF) | ((dev >> 12) & ~0xFF)
    return major, minor


def pack_stat(info):
    def split(ns):
        return ns // 1_000_000_000, ns % 1_000_000_000
    uid, gid = getattr(info, "guest_uid", 0), getattr(info, "guest_gid", 0)
    rdev = info.st_rdev if getattr(info, "linux_rdev", False) else (linux_dev(info.st_rdev) if info.st_rdev else 0)
    return STAT.pack(info.st_dev & (2**64 - 1), info.st_ino, info.st_mode, info.st_nlink, uid, gid,
                     rdev, 0, info.st_size, info.st_blksize or 4096, 0,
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
        elif description.virtual is not None or description.image_file is not None or description.host < 0:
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
        # macOS poll() fails to report POLLHUP/POLLIN on a named FIFO at EOF,
        # whereas select() reports it readable. Check idle named FIFOs.
        fifo_check = []
        for host, indexes in wanted.items():
            if host < 1024 and all(not (revents[i] & (select.POLLIN | POLLHUP)) for i in indexes):
                desc = items[indexes[0]][0]
                if (desc.flags & O_ACCMODE) != O_WRONLY and desc.is_fifo:
                    fifo_check.append(host)
        if fifo_check:
            try:
                readable, _, _ = select.select(fifo_check, [], [], 0)
            except (OSError, ValueError):
                readable = ()
            for host in readable:
                for i in wanted[host]:
                    revents[i] |= POLLHUP | (items[i][1] & select.POLLIN)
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
        poller, host_events, watch_list = select.poll(), {}, []
        has_fifo = False
        for description, events in items:
            if description.anon:
                if hasattr(description.anon, "collect_watches"):
                    description.anon.collect_watches(host_events, watch_list)
                else:
                    watch_list.append(description)
            elif not description.closed and description.host >= 0:
                host_events[description.host] = host_events.get(description.host, 0) | events | POLLERR | POLLHUP
                if not has_fifo and description.path is not None and (description.flags & O_ACCMODE) != O_WRONLY:
                    try:
                        if stat.S_ISFIFO(os.fstat(description.host).st_mode):
                            has_fifo = True
                    except OSError:
                        pass
        for host_fd, events in host_events.items():
            poller.register(host_fd, events)
        changed = lambda: any(poll_now(watched))
        slice_ms = remaining if not has_fifo else (10 if remaining is None else min(remaining, 10))
        if block(call, poller, slice_ms, watch_list, changed) is None:
            return None


def mounts_of(files, ns):
    """The mount table a thread group's paths resolve through."""
    if descriptor_client and files is not None and files.group:
        return descriptor_client.view_for(descriptor_client.fs_key(files))  # The guest VFS owns it.
    return ns.mnt if ns is not None else fs


class Calls:
    """File syscalls for one call. Each method returns a result or a negative errno."""

    def __init__(self, call, files, ns=None):
        self.call, self.files, self.root = call, files, call.root
        self.ns = ns
        self.fs = mounts_of(files, ns)

    def path(self, address):
        """The path argument at address. A path the guest VFS resolved part
        of comes back as its canonical base joined with the rest."""
        data = descriptor_client and descriptor_client.staged_path(self.call, address)
        if isinstance(data, tuple):
            # As the caller's root sees it, so callers can walk it as usual.
            base, rest = data
            parts, root = [p for p in base.split("/") if p], list(self.files.chroot)
            if parts[:len(root)] == root:
                parts = parts[len(root):]
            return "/" + "/".join(parts + ([rest] if rest else []))
        if data is None:
            data = memory.string(self.root, address, PATH_MAX)
        if data is None:
            return -EFAULT
        if isinstance(data, int):
            return data
        return os.fsdecode(data)

    def open_device(self, name, flags, must_dir, path):
        if must_dir or (flags & O_DIRECTORY):
            return -ENOTDIR
        fake = DeviceFd(name)
        fake.description = Description(-1, flags & STATUS_FLAGS, path, False, anon=fake)
        return self.files.install(fake.description, bool(flags & O_CLOEXEC))

    def resolve(self, dirfd, address, follow, empty_ok=False):
        """(components, must_dir), or a negative errno, for a *at path argument."""
        staged = descriptor_client and descriptor_client.staged_path(self.call, address)
        if isinstance(staged, tuple):
            # Walk the rest from the canonical base the guest VFS found.
            base, rest = staged
            return self._walk_for(address, base, rest or ".", follow)
        path = self.path(address)
        if isinstance(path, int):
            return path
        if path == "" and empty_ok:
            return path
        dirfd = signed(dirfd, 32)
        if path.startswith("/") or dirfd == AT_FDCWD:
            return self._walk_for(address, self.files.cwd, path, follow)
        with described(self.files, dirfd) as description:
            if description is None:
                return -EBADF
            if not description.directory:
                return -ENOTDIR
            return self._walk_for(address, description.path, path, follow)

    def _walk_for(self, address, base, path, follow):
        resolved = getattr(self.call, "resolved", None)
        if resolved is None:
            resolved = self.call.resolved = []
        resolved.append((address, None))
        found = walk(base, path, follow, mounts=self.fs, chroot=self.files.chroot)
        resolved[-1] = (address, found[0] if isinstance(found, tuple) else ())
        return found

    def mode_of(self, parts):
        """A canonical path's file type for the guest VFS, or a negative errno."""
        err = self._check_dir(parts)
        if err == 0:
            return stat.S_IFDIR
        return stat.S_IFREG if err == -ENOTDIR else err

    def _detached_dir(self, dirfd, address):
        """If dirfd is a directory opened before pivot_root and address is a
        relative path, return (backed_fs, backed_parts, guest_path, must_dir)."""
        dirfd = signed(dirfd, 32)
        if dirfd == AT_FDCWD:
            return None
        text = self.path(address)
        if isinstance(text, int) or not text or text.startswith("/"):
            return None
        with described(self.files, dirfd) as description:
            if description is None or not description.directory:
                return None
            handle = description.image_file
            if not isinstance(handle, linux_fs.DirHandle) or not handle.detached:
                return None
            must_dir = text.endswith("/")
            rel = [p for p in text.split("/") if p and p != "."]
            if any(p == ".." for p in rel):
                return None
            return handle.backed_fs, list(handle.backed_rel) + rel, guest_path(list(handle.parts) + rel), must_dir

    def openat(self, dirfd, address, flags, mode):
        flags &= 0xFFFFFFFF
        if flags & O_TMPFILE == O_TMPFILE:
            return -EOPNOTSUPP
        access = flags & O_ACCMODE
        if access == 3 and not flags & O_PATH:
            return -EINVAL
        staged = descriptor_client and descriptor_client.staged_path(self.call, address)
        if isinstance(staged, tuple) and staged[0] == "/.nano-device":
            # A device node on a guest volume, named by its number.
            path = self.path(address)
            return self.open_device(staged[1], flags, False, path if isinstance(path, str) else None)
        if isinstance(staged, tuple) and staged[0] == "/.nano-fifo":
            # A FIFO on a guest volume, named by its inode.
            if flags & O_DIRECTORY:
                return -ENOTDIR
            fd = open_guest_fifo(staged[1], flags)
            if fd < 0:
                return fd
            path = self.path(address)
            description = Description(fd, flags & STATUS_FLAGS, path if isinstance(path, str) else None, False)
            return self.files.install(description, bool(flags & O_CLOEXEC))
        detached = self._detached_dir(dirfd, address)
        if detached is not None:
            backed_fs, bparts, gpath, must_dir = detached
            status, cloexec = flags & STATUS_FLAGS, bool(flags & O_CLOEXEC)
            res = backed_fs.open(bparts, flags, mode & 0o7777 & ~self.files.umask, must_dir)
            if isinstance(res, int):
                return res
            handle, is_dir = res
            if is_dir:
                description = Description(-1, status, gpath, True,
                                          image_file=linux_fs.DirHandle(self.fs, [p for p in gpath.split("/") if p],
                                                                        backed_fs=backed_fs, backed_rel=bparts,
                                                                        generation=self.fs.generation - 1))
            elif isinstance(handle, int):
                description = Description(handle, status, gpath, False)
            else:
                description = Description(-1, status, gpath, False, image_file=handle)
            description.mount_readonly = isinstance(backed_fs, linux_fs.ReadOnlyFS) or bool(getattr(backed_fs, "read_only", False))
            return self.files.install(description, cloexec)
        found = self.resolve(dirfd, address, not flags & O_NOFOLLOW)
        if isinstance(found, int):
            return found
        parts, must_dir = found
        if tty and tty.handles(parts, self.fs):
            return tty.open_path(self, parts, flags, must_dir)
        if linux_proc.inside(parts, self.fs):
            return self.open_proc(parts, flags, must_dir)
        status, cloexec = flags & STATUS_FLAGS, bool(flags & O_CLOEXEC)
        dev = device(parts, self.fs)
        if dev:
            return self.open_device(dev, flags, must_dir, guest_path(parts))
        existed = bool((flags & O_CREAT) and not (flags & O_PATH) and self.fs.lstat(parts) is not None)
        res = self.fs.open(parts, flags, mode & 0o7777 & ~self.files.umask, must_dir)
        if isinstance(res, int):
            return res
        handle, is_dir = res
        if (flags & O_CREAT) and not (flags & O_PATH) and not existed:
            self._stamp_owner(parts, handle if isinstance(handle, int) else None)
            if inotify_notify is not None:
                inotify_notify(guest_path(parts), 0x100, is_dir=is_dir, mnt_ns=self.ns.mnt if self.ns else None)
        if is_dir:
            description = Description(-1, status, guest_path(parts), True,
                                      image_file=linux_fs.DirHandle(self.fs, parts))
        elif isinstance(handle, int):
            description = Description(handle, status, guest_path(parts), False)
        elif isinstance(handle, linux_ns.NsHandle):
            description = Description(-1, status, guest_path(parts), False, anon=handle)
        else:
            description = Description(-1, status, guest_path(parts), False, image_file=handle)
        description.mount_readonly = self.fs.is_readonly(parts)
        description.mount_gen = self.fs.generation
        return self.files.install(description, cloexec)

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
                if node.ns_handle is not None:
                    if flags & O_DIRECTORY or must_dir:
                        return -ENOTDIR
                    if writing:
                        return -EACCES
                    description = Description(-1, status, None, False, anon=node.ns_handle)
                else:
                    # Only a descriptor's link to an unnamed file gets here
                    # unfollowed. It opens the same file again.
                    source = node.description
                    if source.anon is not None:
                        description = Description(-1, status, source.path, source.directory,
                                                  virtual=source.virtual, anon=source.anon)
                    elif isinstance(source.image_file, linux_fs.HostPathHandle):
                        if flags & O_PATH:
                            description = Description(-1, status, source.path, source.directory,
                                                      virtual=source.virtual,
                                                      image_file=source.image_file.dup_handle())
                        else:
                            reopened = source.image_file.reopen(flags)
                            if reopened < 0:
                                return reopened
                            description = Description(reopened, status, source.path, source.directory,
                                                      virtual=source.virtual)
                    elif source.image_file is not None:
                        reopened = (source.image_file.reopen_fifo(flags)
                                    if not (flags & O_PATH) and hasattr(source.image_file, "reopen_fifo") else None)
                        if reopened is not None:
                            if reopened < 0:
                                return reopened
                            description = Description(reopened, status, source.path, source.directory,
                                                      virtual=source.virtual)
                        else:
                            handle = source.image_file.dup_handle()
                            if isinstance(handle, int):
                                return handle
                            description = Description(-1, status, source.path, source.directory,
                                                      virtual=source.virtual, image_file=handle)
                    else:
                        if source.virtual is not None and source.virtual.kind == "file":
                            content = source.virtual.content()
                            description = Description(snapshot(content), status, source.path, False,
                                                      virtual=source.virtual)
                        elif (source.flags & O_PATH) and not (flags & O_PATH) and source.host >= 0:
                            host_path = fcntl.fcntl(source.host, 50, b"\0" * 1024).split(b"\0", 1)[0]
                            reopened = os.open(host_path, linux_fs._host_open_flags(flags))
                            description = Description(reopened, status, source.path, source.directory,
                                                      virtual=source.virtual)
                        else:
                            description = Description(os.dup(source.host), status, source.path, source.directory,
                                                      virtual=source.virtual)
                    description.mount_readonly = source.mount_readonly
                    description.mount_gen = source.mount_gen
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
                if node.writer is not None:
                    description = Description(-1, status, guest_path(parts), False,
                                              virtual=node, image_file=linux_proc.ProcWritableFile(node))
                else:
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
        if follow and node.ns_handle is not None:
            return -ENOTDIR if must_dir else node.ns_handle
        if follow and node.description is not None:
            return node.description
        if must_dir and node.kind != "dir":
            return -ENOTDIR
        return node

    def close(self, fd):
        path = None
        writable = False
        if inotify_notify is not None:
            with self.files.lock:
                entry = self.files.table.get(signed(fd, 32))
                if entry is not None:
                    d = entry[0]
                    if d.path and not d.anon and not d.net and not d.directory and (d.flags & O_ACCMODE) in (O_WRONLY, O_RDWR):
                        path = d.path
                        writable = True
        res = self.files.close(fd)
        if res == 0 and writable and path and inotify_notify is not None:
            inotify_notify(path, 0x8, mnt_ns=self.ns.mnt if self.ns else None)
        return res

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
                if offset is not None and not getattr(description.anon, "positional", False):
                    return -ESPIPE
                return description.anon.write(self, description, data)
            if description.image_file is not None:
                if not hasattr(description.image_file, "write"):
                    return -EBADF
                res = description.image_file.write(data, offset, append=bool(description.flags & O_APPEND))
                if res > 0 and description.path and inotify_notify is not None:
                    inotify_notify(description.path, 0x2, mnt_ns=self.ns.mnt if self.ns else None)
                return res
            if offset is None:
                res = self.transfer(description, select.POLLOUT, lambda: os.write(description.host, data))
            else:
                try:
                    res = os.pwrite(description.host, data, offset)
                except OSError as error:
                    return -linux_errno(error)
            if res > 0 and description.path and not description.net and inotify_notify is not None:
                inotify_notify(description.path, 0x2, mnt_ns=self.ns.mnt if self.ns else None)
            return res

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
                    # macOS poll() returns [] for a named FIFO at EOF; select() reports it readable.
                    fifo_eof = False
                    if (events & select.POLLIN) and description.path is not None and description.host < 1024:
                        try:
                            if stat.S_ISFIFO(os.fstat(description.host).st_mode):
                                r, _, _ = select.select([description.host], [], [], 0)
                                fifo_eof = bool(r)
                        except (OSError, ValueError):
                            pass
                    if not fifo_eof:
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
                if offset is not None and not getattr(description.anon, "positional", False):
                    return -ESPIPE
                data = description.anon.read(self, description, total)
                if isinstance(data, int):
                    return data
            elif description.image_file is not None:
                data = description.image_file.read(total, offset)
                if isinstance(data, int):
                    return data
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

    def pwritev(self, fd, address, count, offset, _high):
        if signed(offset) < 0:
            return -EINVAL
        pieces = self.iovecs(address, count)
        return pieces if isinstance(pieces, int) else self.output(fd, pieces, offset)

    def read(self, fd, address, count):
        return self.input(fd, [(address, count)])

    def readv(self, fd, address, count):
        pieces = self.iovecs(address, count)
        return pieces if isinstance(pieces, int) else self.input(fd, pieces)

    def pread64(self, fd, address, count, offset):
        if signed(offset) < 0:
            return -EINVAL
        return self.input(fd, [(address, count)], offset)

    def preadv(self, fd, address, count, offset, _high):
        if signed(offset) < 0:
            return -EINVAL
        pieces = self.iovecs(address, count)
        return pieces if isinstance(pieces, int) else self.input(fd, pieces, offset)

    def lseek(self, fd, offset, whence):
        offset = signed(offset)
        with described(self.files, fd) as description:
            if description is None or description.flags & O_PATH:
                return -EBADF
            if description.anon:
                if isinstance(description.anon, DeviceFd):
                    return 0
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
                            entries = description.image_file.listing(tty_mod=tty)
                            if isinstance(entries, int):
                                return entries
                            description.entries = entries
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
        and /dev lists ptmx, pts, tty and the fake DEVICES."""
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
        if path == "/dev":
            for name, (_, minor) in DEVICES.items():
                if name not in names:
                    entries.append((minor, 2, name.encode()))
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
                found = walk("/", self.files.cwd, True, mounts=self.fs)
                if isinstance(found, int):
                    return found
            parts, must_dir = found
            if tty and tty.handles(parts, self.fs):
                return tty.stat_path(parts, must_dir, self.fs)
            if linux_proc.inside(parts, self.fs):
                node = self.proc_node(parts, must_dir, follow)
                if isinstance(node, Description):
                    return self.description_stat(node)
                return node if isinstance(node, int) else node.stat()
            dev = device(parts, self.fs)
            if dev:
                info = device_stat(dev)
            else:
                info = self.fs.lstat(parts)
                if info is None:
                    return -ENOENT
        except OSError as error:
            return -linux_errno(error)
        if must_dir and not stat.S_ISDIR(info.st_mode):
            return -ENOTDIR
        return info

    @staticmethod
    def description_stat(description, mounts=None):
        if description.virtual:
            return description.virtual.stat()
        if description.anon:
            return description.anon.stat()
        if description.image_file is not None:
            return description.image_file.stat()
        table = mounts if mounts is not None else fs
        if description.host < 0 and table is not None and description.path:
            info = table.lstat([p for p in description.path.split("/") if p])
            return info if info is not None else -ENOENT
        try:
            st = os.fstat(description.host)
        except OSError as error:
            return -linux_errno(error)
        return linux_fs.apply_host_stat(st, fd=description.host)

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

        return self.put_statx(info, buffer)

    def put_statx(self, info, buffer):
        def time(ns):
            return divmod(ns, 1_000_000_000)
        birth = getattr(info, "st_birthtime_ns", None)
        if birth is None and hasattr(info, "st_birthtime"):
            birth = int(info.st_birthtime * 1_000_000_000)
        uid, gid = getattr(info, "guest_uid", 0), getattr(info, "guest_gid", 0)
        out = STATX.pack(STATX_BASIC_STATS | (STATX_BTIME if birth is not None else 0),
                         info.st_blksize or 4096, 0, info.st_nlink, uid, gid, info.st_mode, info.st_ino,
                         info.st_size, info.st_blocks, 0, *time(info.st_atime_ns), *time(birth or 0),
                         *time(info.st_ctime_ns), *time(info.st_mtime_ns),
                         *(linux_major_minor(info.st_rdev) if getattr(info, "linux_rdev", False) else (device_number(info.st_rdev) if info.st_rdev else (0, 0))),
                         os.major(info.st_dev), os.minor(info.st_dev), 0)
        return 0 if memory.write(self.root, buffer, out.ljust(STATX_SIZE, b"\0")) else -EFAULT

    # Extended attributes: guest files have none, and none can be added, as on
    # a file system mounted without user_xattr. Each call still checks that
    # its file exists, so a missing path fails the way it would on Linux.
    def xattr_target(self, number, target):
        if number % 3 == 1:  # fsetxattr, fgetxattr, flistxattr, fremovexattr
            info = self.stat_fd(signed(target, 32))
        else:  # The l* calls do not follow a final symlink.
            info = self.stat_at(AT_FDCWD, target, AT_SYMLINK_NOFOLLOW if number % 3 == 0 else 0)
        return info if isinstance(info, int) else 0

    def setxattr(self, target, name, value, size, flags):
        return self.xattr_target(self.call.number, target) or -EOPNOTSUPP

    def getxattr(self, target, name, value, size):
        return self.xattr_target(self.call.number, target) or -ENODATA

    def listxattr(self, target, names, size):
        return self.xattr_target(self.call.number, target) or 0

    def removexattr(self, target, name):
        return self.xattr_target(self.call.number, target) or -ENODATA

    def faccessat2(self, dirfd, address, mode, flags=0):
        if mode & ~7 or flags & ~(AT_EACCESS | AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH):
            return -EINVAL
        found = self.resolve(dirfd, address, not flags & AT_SYMLINK_NOFOLLOW)
        if isinstance(found, int):
            return found
        parts, must_dir = found
        if tty and tty.handles(parts, self.fs):
            info = tty.stat_path(parts, must_dir, self.fs)
            if isinstance(info, int):
                return info
            permitted = 5 if stat.S_ISDIR(info.st_mode) else 6
            return -EACCES if mode & ~permitted else 0
        if linux_proc.inside(parts, self.fs):
            node = self.proc_node(parts, must_dir, not flags & AT_SYMLINK_NOFOLLOW)
            if isinstance(node, int):
                return node
            permitted = 6 if isinstance(node, Description) else 5 if node.kind == "dir" else 4
            return -EACCES if mode & ~permitted else 0
        dev = device(parts, self.fs)
        if dev:
            if must_dir:
                return -ENOTDIR
            return -EACCES if (mode & 1) else 0
        return self.fs.access(parts, mode, must_dir)

    def faccessat(self, dirfd, address, mode):
        return self.faccessat2(dirfd, address, mode)

    def readlinkat(self, dirfd, address, buffer, size):
        if signed(size) <= 0:
            return -EINVAL
        text = self.path(address)
        if isinstance(text, int):
            return text
        if text == "":
            with described(self.files, dirfd) as description:
                if description is None:
                    return -EBADF
                if description.virtual is not None:
                    if description.virtual.kind != "link":
                        return -EINVAL
                    target = os.fsencode(description.virtual.target)
                elif description.path:
                    parts = [p for p in description.path.split("/") if p]
                    if linux_proc.inside(parts, self.fs):
                        node = linux_proc.lookup(parts)
                        if node is None or node.kind != "link":
                            return -EINVAL
                        target = os.fsencode(node.target)
                    else:
                        res = self.fs.readlink(parts)
                        if isinstance(res, int):
                            return res
                        target = os.fsencode(res)
                else:
                    return -EINVAL
            piece = target[:size]
            return len(piece) if memory.write(self.root, buffer, piece) else -EFAULT
        found = self.resolve(dirfd, address, False)
        if isinstance(found, int):
            return found
        if linux_proc.inside(found[0], self.fs):
            node = linux_proc.lookup(found[0])
            if node is None:
                return -ENOENT
            if node.kind != "link":
                return -EINVAL
            target = os.fsencode(node.target)
        elif device(found[0]):
            return -EINVAL
        else:
            res = self.fs.readlink(found[0])
            if isinstance(res, int):
                return res
            target = os.fsencode(res)
        target = target[:size]
        return len(target) if memory.write(self.root, buffer, target) else -EFAULT

    def getcwd(self, buffer, size):
        cwd = self.files.cwd
        if self.files.chroot:
            cwd_parts = [p for p in cwd.split("/") if p]
            root_parts = list(self.files.chroot)
            if cwd_parts[:len(root_parts)] == root_parts:
                cwd = guest_path(cwd_parts[len(root_parts):])
            else:
                cwd = "(unreachable)" + cwd
        path = os.fsencode(cwd) + b"\0"
        if len(path) > size:
            return -ERANGE
        return len(path) if memory.write(self.root, buffer, path) else -EFAULT

    def chdir(self, address):
        found = self.resolve(AT_FDCWD, address, True)
        if isinstance(found, int):
            return found
        if linux_proc.inside(found[0], self.fs):
            node = self.proc_node(found[0], True, True)
            if isinstance(node, Description):
                return -ENOTDIR
            if isinstance(node, int):
                return node
        elif device(found[0]):
            return -ENOTDIR
        else:
            info = self.fs.lstat(found[0])
            if info is None:
                return -ENOENT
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

    def _check_dir(self, parts):
        if linux_proc.inside(parts, self.fs):
            node = self.proc_node(parts, True, True)
            if isinstance(node, Description):
                return -ENOTDIR
            return node if isinstance(node, int) else 0
        if tty and tty.handles(parts, self.fs):
            info = tty.stat_path(parts, True, self.fs)
            return info if isinstance(info, int) else 0
        if device(parts):
            return -ENOTDIR
        info = self.fs.lstat(parts)
        if info is None:
            return -ENOENT
        if not stat.S_ISDIR(info.st_mode):
            return -ENOTDIR
        return 0

    def chroot(self, address):
        found = self.resolve(AT_FDCWD, address, True)
        if isinstance(found, int):
            return found
        err = self._check_dir(found[0])
        if err:
            return err
        self.files.chroot = tuple(found[0])
        return 0

    def mount(self, source_addr, target_addr, fstype_addr, flags, data_addr):
        if descriptor_client and getattr(self.call, "stage", 0) & descriptor_client.MOUNT:
            return descriptor_client.mount(self, source_addr, target_addr, fstype_addr, flags, data_addr)
        return self.mount_into(source_addr, target_addr, fstype_addr, flags, data_addr)

    def mount_into(self, source_addr, target_addr, fstype_addr, flags, data_addr):
        MS_RDONLY, MS_REMOUNT, MS_BIND, MS_MOVE, MS_REC = 1, 32, 4096, 8192, 16384
        MS_PROPAGATION = (1 << 17) | (1 << 18) | (1 << 19) | (1 << 20)
        flags &= 0xFFFFFFFF
        found = self.resolve(AT_FDCWD, target_addr, True)
        if isinstance(found, int):
            return found
        target_parts, _ = found
        if flags & MS_PROPAGATION:
            return 0
        if flags & MS_REMOUNT:
            if not (flags & MS_BIND):
                err = self._check_dir(target_parts)
                if err:
                    return err
            return self.fs.remount(target_parts, bool(flags & MS_RDONLY))
        if flags & MS_BIND:
            if not source_addr:
                return -EINVAL
            src_found = self.resolve(AT_FDCWD, source_addr, True)
            if isinstance(src_found, int):
                return src_found
            src_parts, _ = src_found
            if linux_proc.inside(src_parts, self.fs):
                node = linux_proc.lookup(src_parts)
                if node is None or getattr(node, "ns_handle", None) is None:
                    return -ENOENT
                if self.fs.lstat(target_parts) is None:
                    return -ENOENT
                self.fs.mount(target_parts, linux_fs.NsFileFS(node.ns_handle))
                return 0
            if device(src_parts, self.fs) or (tty is not None and tty.handles(src_parts, self.fs)):
                if self.fs.lstat(target_parts) is None:
                    return -ENOENT
                if tty is not None:
                    pty_num = tty.slave_number(src_parts, self.fs)
                    if pty_num is not None:
                        self.fs.mount(target_parts, linux_fs.PtyBindFS(pty_num, read_only=bool(flags & MS_RDONLY)))
                        return 0
                return self.fs.bind_mount(target_parts, target_parts,
                                          read_only=bool(flags & MS_RDONLY))
            if self.fs.lstat(src_parts) is None:
                return -ENOENT
            if self.fs.lstat(target_parts) is None:
                return -ENOENT
            return self.fs.bind_mount(src_parts, target_parts, recursive=bool(flags & MS_REC),
                                      read_only=bool(flags & MS_RDONLY))
        err = self._check_dir(target_parts)
        if err:
            return err
        if flags & MS_MOVE:
            if not source_addr:
                return -EINVAL
            src_found = self.resolve(AT_FDCWD, source_addr, True)
            if isinstance(src_found, int):
                return src_found
            return self.fs.move_mount(src_found[0], target_parts)
        if not fstype_addr:
            return -EINVAL
        fstype = self.path(fstype_addr)
        if isinstance(fstype, int):
            return fstype
        if fstype == "proc":
            self.fs.mount_proc(target_parts)
            return 0
        if fstype == "sysfs":
            self.fs.mount(target_parts, linux_tmpfs.make_sysfs(read_only=bool(flags & MS_RDONLY)))
            return 0
        if fstype in ("cgroup2", "cgroup"):
            self.fs.mount(target_parts, linux_tmpfs.Cgroup2FS(read_only=bool(flags & MS_RDONLY)))
            return 0
        if fstype == "mqueue":
            self.fs.mount(target_parts, linux_tmpfs.TmpFS(max_bytes=16 << 20, read_only=bool(flags & MS_RDONLY),
                                                          magic=linux_tmpfs.MQUEUE_MAGIC))
            return 0
        if fstype == "devpts":
            if target_parts != ["dev", "pts"]:
                magic = tty.DEVPTS_SUPER_MAGIC if tty else 0x1CD1
                fs = linux_fs.TmpFS(max_bytes=65536, read_only=bool(flags & MS_RDONLY), magic=magic)
                fd = fs.open(["ptmx"], O_CREAT | O_RDWR, 0o666, False)
                if isinstance(fd, int) and fd >= 0:
                    os.close(fd)
                elif hasattr(fd, "close"):
                    fd.close()
                self.fs.mount(target_parts, fs)
            return 0
        if fstype == "devtmpfs":
            mp, _, _ = self.fs.resolve(target_parts)
            if mp != tuple(target_parts):
                self.fs.mount(target_parts, linux_fs.TmpFS(max_bytes=0, read_only=bool(flags & MS_RDONLY)))
            return 0
        if fstype in ("tmpfs", "ramfs"):
            max_bytes = 0
            if data_addr:
                opts = self.path(data_addr)
                if isinstance(opts, int):
                    return opts
                for item in opts.split(","):
                    if item.startswith("size="):
                        try:
                            max_bytes = linux_tmpfs.parse_size(item[5:])
                        except ValueError:
                            return -EINVAL
            self.fs.mount(target_parts, linux_fs.TmpFS(max_bytes=max_bytes, read_only=bool(flags & MS_RDONLY)))
            return 0
        if fstype == "overlay":
            return self._mount_overlay(target_parts, flags, data_addr)
        return -ENODEV

    @staticmethod
    def _split_escaped(text, sep, unescape=True):
        parts, cur = [], []
        i, n = 0, len(text)
        while i < n:
            ch = text[i]
            if ch == "\\" and i + 1 < n:
                nxt = text[i + 1]
                if unescape or nxt == sep:
                    cur.append(nxt)
                else:
                    cur.append("\\")
                    cur.append(nxt)
                i += 2
            elif ch == sep:
                parts.append("".join(cur))
                cur = []
                i += 1
            else:
                cur.append(ch)
                i += 1
        parts.append("".join(cur))
        return parts

    def _resolve_dir_fs(self, guest_dir):
        if not guest_dir:
            return -EINVAL
        found = walk(self.files.cwd, guest_dir, True, mounts=self.fs, chroot=self.files.chroot)
        if isinstance(found, int):
            return found
        parts, _ = found
        err = self._check_dir(parts)
        if err:
            return err
        _, base_fs, rel = self.fs.resolve(parts)
        if base_fs is None:
            return -ENOENT
        return base_fs if not rel else linux_fs.SubtreeFS(base_fs, rel)

    def _mount_overlay(self, target_parts, flags, data_addr):
        # OverlayFS mount: lowerdir=a:b,upperdir=u,workdir=w
        MS_RDONLY = 1
        if not data_addr:
            return -EINVAL
        opts_str = self.path(data_addr)
        if isinstance(opts_str, int):
            return opts_str
        lower_raw = None
        upper_path = None
        work_path = None
        opt_ro = False
        for item in self._split_escaped(opts_str, ",", unescape=False):
            if not item:
                continue
            if item == "ro":
                opt_ro = True
            elif item == "rw":
                opt_ro = False
            elif item.startswith("lowerdir="):
                lower_raw = item[9:]
            elif item.startswith("upperdir="):
                upper_path = self._split_escaped(item[9:], "\0", unescape=True)[0]
            elif item.startswith("workdir="):
                work_path = self._split_escaped(item[8:], "\0", unescape=True)[0]
        if not lower_raw:
            return -EINVAL
        if (upper_path is None) != (work_path is None):
            return -EINVAL
        lower_paths = [p for p in self._split_escaped(lower_raw, ":") if p]
        if not lower_paths:
            return -EINVAL
        lower_fss = []
        for lp in lower_paths:
            sub = self._resolve_dir_fs(lp)
            if isinstance(sub, int):
                return sub
            lower_fss.append(sub)
        # Linux stacks lowerdir right-to-left: leftmost is highest priority.
        if len(lower_fss) == 1:
            stacked = linux_fs.ReadOnlyFS(lower_fss[0]) if not isinstance(lower_fss[0], linux_fs.ReadOnlyFS) else lower_fss[0]
        else:
            stacked = linux_fs.ReadOnlyFS(lower_fss[-1]) if not isinstance(lower_fss[-1], linux_fs.ReadOnlyFS) else lower_fss[-1]
            for layer in reversed(lower_fss[:-1]):
                stacked = linux_overlay.VfsOverlayFS(stacked, layer, read_only=True)
        read_only = bool(flags & MS_RDONLY) or opt_ro
        if upper_path is None:
            if not isinstance(stacked, linux_overlay.VfsOverlayFS):
                stacked = linux_overlay.VfsOverlayFS(linux_fs.FS(), stacked, read_only=True)
            self.fs.mount(target_parts, stacked)
            return 0
        work_sub = self._resolve_dir_fs(work_path)
        if isinstance(work_sub, int):
            return work_sub
        if not work_sub.read_only:
            work_sub.mkdir(["work"], 0o000)
        upper_sub = self._resolve_dir_fs(upper_path)
        if isinstance(upper_sub, int):
            return upper_sub
        if not read_only and upper_sub.read_only:
            return -linux_fs.EROFS
        ovl = linux_overlay.VfsOverlayFS(stacked, upper_sub, read_only=read_only)
        self.fs.mount(target_parts, ovl)
        return 0

    def umount2(self, target_addr, flags):
        MNT_FORCE, MNT_DETACH, MNT_EXPIRE, UMOUNT_NOFOLLOW = 1, 2, 4, 8
        flags &= 0xFFFFFFFF
        if flags & ~(MNT_FORCE | MNT_DETACH | MNT_EXPIRE | UMOUNT_NOFOLLOW):
            return -EINVAL
        found = self.resolve(AT_FDCWD, target_addr, not (flags & UMOUNT_NOFOLLOW))
        if isinstance(found, int):
            return found
        parts, _ = found
        if parts == ["dev", "pts"]:
            return 0
        return self.fs.umount(parts, detach=bool(flags & MNT_DETACH))

    def pivot_root(self, new_root_addr, put_old_addr):
        new_found = self.resolve(AT_FDCWD, new_root_addr, True)
        if isinstance(new_found, int):
            return new_found
        old_found = self.resolve(AT_FDCWD, put_old_addr, True)
        if isinstance(old_found, int):
            return old_found
        for parts in (new_found[0], old_found[0]):
            err = self._check_dir(parts)
            if err:
                return err
        rc = self.fs.pivot_root(new_found[0], old_found[0])
        if rc == 0:
            self.files.chroot = ()
            self.files.cwd = "/"
        return rc

    def _stamp_owner(self, parts, fd=None):
        if creds is None:
            return
        uid, gid = creds(self.call)
        if uid or gid:
            if fd is not None and fd >= 0:
                linux_fs.set_owner_fd(fd, uid, gid)
            elif self.fs is not None:
                self.fs.chown(parts, uid, gid)

    def mkdirat(self, dirfd, address, mode):
        found = self.resolve(dirfd, address, False)
        if isinstance(found, int):
            return found
        if not found[0]:
            return -EEXIST
        if linux_proc.inside(found[0], self.fs) and len(found[0]) > 1:
            return -EEXIST if linux_proc.lookup(found[0]) is not None else -EACCES
        if device(found[0]):
            return -EPERM
        res = self.fs.mkdir(found[0], mode & 0o7777 & ~self.files.umask)
        if res == 0:
            self._stamp_owner(found[0])
            if inotify_notify is not None:
                inotify_notify("/" + "/".join(found[0]), 0x100, is_dir=True, mnt_ns=self.ns.mnt if self.ns else None)
        return res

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
        if linux_proc.inside(found[0], self.fs) and len(found[0]) > 1:
            return -EEXIST if linux_proc.lookup(found[0]) is not None else -EACCES
        if device(found[0]):
            return -EPERM
        res = self.fs.symlink(os.fsdecode(text), found[0])
        if res == 0:
            self._stamp_owner(found[0])
            if inotify_notify is not None:
                inotify_notify("/" + "/".join(found[0]), 0x100, mnt_ns=self.ns.mnt if self.ns else None)
        return res

    def linkat(self, olddirfd, old, newdirfd, new, flags):
        if flags & ~(AT_SYMLINK_FOLLOW | AT_EMPTY_PATH):
            return -EINVAL
        if flags & AT_EMPTY_PATH:
            old_str = self.path(old)
            if isinstance(old_str, int):
                return old_str
            if old_str == "":
                with described(self.files, olddirfd) as description:
                    if description is None:
                        return -EBADF
                    if (description.path is None or description.anon or description.net
                            or description.path.endswith(" (deleted)")):
                        return -ENOENT
                    source_parts = [p for p in description.path.split("/") if p]
                source = (source_parts, False)
            else:
                source = self.resolve(olddirfd, old, flags & AT_SYMLINK_FOLLOW)
        else:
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
        if linux_proc.inside(source[0], self.fs) or linux_proc.inside(target[0], self.fs):
            return -EACCES
        if device(source[0]) or device(target[0]):
            return -EPERM
        res = self.fs.link(source[0], target[0])
        if res == 0 and inotify_notify is not None:
            inotify_notify("/" + "/".join(target[0]), 0x100, mnt_ns=self.ns.mnt if self.ns else None)
        return res

    def mknodat(self, dirfd, address, mode, dev):
        """Regular files, FIFOs, and char devices on tmpfs in the root userns."""
        kind = mode & S_IFMT
        if kind == S_IFBLK:
            return -EPERM
        if kind == S_IFCHR:
            if self.ns is not None and self.ns.user.parent is not None:
                return -EPERM
        elif kind not in (0, S_IFREG, S_IFIFO):
            return -EINVAL
        found = self.resolve(dirfd, address, False)
        if isinstance(found, int):
            return found
        if not found[0] or found[1]:
            return -EEXIST if not found[0] else -ENOENT
        permissions = mode & 0o7777 & ~self.files.umask
        if linux_proc.inside(found[0], self.fs):
            return -EEXIST if linux_proc.lookup(found[0]) is not None else -EACCES
        if device(found[0]):
            return -EPERM
        res = self.fs.mknod(found[0], kind, permissions, rdev=dev & 0xFFFFFFFF)
        if res == 0:
            self._stamp_owner(found[0])
        return res

    def unlinkat(self, dirfd, address, flags):
        if flags & ~AT_REMOVEDIR:
            return -EINVAL
        detached = self._detached_dir(dirfd, address)
        if detached is not None:
            backed_fs, bparts, _, must_dir = detached
            if must_dir and not flags & AT_REMOVEDIR:
                return -EISDIR
            return backed_fs.unlink(bparts, bool(flags & AT_REMOVEDIR))
        found = self.resolve(dirfd, address, False)
        if isinstance(found, int):
            return found
        parts, must_dir = found
        if not parts:
            return -EBUSY
        if must_dir and not flags & AT_REMOVEDIR:
            return -EISDIR
        if linux_proc.inside(parts, self.fs):
            return -EACCES
        if device(parts):
            return -EPERM
        res = self.fs.unlink(parts, bool(flags & AT_REMOVEDIR))
        if res == 0 and inotify_notify is not None:
            p = "/" + "/".join(parts)
            is_d = bool(flags & AT_REMOVEDIR)
            mns = self.ns.mnt if self.ns else None
            inotify_notify(p, 0x200 | 0x400, is_dir=is_d, mnt_ns=mns)
        return res

    def renameat2(self, olddirfd, old, newdirfd, new, flags=0):
        if flags:
            return -EINVAL
        d_old = self._detached_dir(olddirfd, old)
        d_new = self._detached_dir(newdirfd, new)
        if d_old is not None and d_new is not None and d_old[0] is d_new[0]:
            return d_old[0].rename(d_old[1], d_new[1])
        source = self.resolve(olddirfd, old, False)
        if isinstance(source, int):
            return source
        target = self.resolve(newdirfd, new, False)
        if isinstance(target, int):
            return target
        if not source[0] or not target[0]:
            return -EBUSY
        if linux_proc.inside(source[0], self.fs) or linux_proc.inside(target[0], self.fs):
            return -EACCES
        if device(source[0]) or device(target[0]):
            return -EPERM
        res = self.fs.rename(source[0], target[0])
        if res == 0 and inotify_notify is not None:
            ck = inotify_cookie() if inotify_cookie is not None else 0
            mns = self.ns.mnt if self.ns else None
            inotify_notify("/" + "/".join(source[0]), 0x40 | 0x800, cookie=ck, mnt_ns=mns)
            inotify_notify("/" + "/".join(target[0]), 0x80, cookie=ck, mnt_ns=mns)
        return res

    def renameat(self, olddirfd, old, newdirfd, new):
        return self.renameat2(olddirfd, old, newdirfd, new)

    def ftruncate(self, fd, length):
        with described(self.files, fd) as description:
            if self.writable(description) or description.directory:
                return -EBADF if description is None else -EINVAL
            if description.image_file is not None:
                if not hasattr(description.image_file, "truncate"):
                    return -EINVAL
                return description.image_file.truncate(signed(length))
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
                if not hasattr(description.image_file, "fallocate"):
                    return -EOPNOTSUPP
                return description.image_file.fallocate(mode, offset, length)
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
                if hasattr(description.image_file, "fsync"):
                    return description.image_file.fsync()
                return 0
            if description.host < 0:
                if self.fs is not None and description.path:
                    return self.fs.sync([p for p in description.path.split("/") if p])
                return 0
            try:
                os.fsync(description.host)
            except OSError as error:
                return -linux_errno(error)
        return 0

    fdatasync = fsync

    def _fchmod_fd(self, fd, mode, allow_opath=False):
        with described(self.files, fd) as description:
            if description is None or (not allow_opath and description.flags & O_PATH):
                return -EBADF
            if description.virtual:
                return -EPERM
            if description.anon:
                return 0
            if description.image_file is not None and hasattr(description.image_file, "chmod"):
                return description.image_file.chmod(mode & 0o7777)
            if (description.image_file is not None or description.host < 0) and self.fs is not None and description.path:
                parts = [p for p in description.path.split("/") if p]
                info = self.fs.lstat(parts)
                if info is not None and stat.S_ISLNK(info.st_mode):
                    return -EOPNOTSUPP
                return self.fs.chmod(parts, mode & 0o7777)
            try:
                is_dir = stat.S_ISDIR(os.fstat(description.host).st_mode)
                os.fchmod(description.host, linux_fs.host_dir_mode(mode) if is_dir else (mode & 0o7777))
                if is_dir:
                    linux_fs.set_dir_mode_fd(description.host, mode & 0o7777)
            except OSError as error:
                return -linux_errno(error)
        return 0

    def fchmod(self, fd, mode):
        return self._fchmod_fd(fd, mode, allow_opath=False)

    def fchmodat2(self, dirfd, address, mode, flags=0):
        if flags & ~(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH):
            return -EINVAL
        found = self.resolve(dirfd, address, not flags & AT_SYMLINK_NOFOLLOW, flags & AT_EMPTY_PATH)
        if isinstance(found, int):
            return found
        if found == "":
            return self._fchmod_fd(dirfd, mode, allow_opath=True)
        if tty and tty.handles(found[0]):
            info = tty.stat_path(found[0], found[1])
            return info if isinstance(info, int) else 0
        if linux_proc.inside(found[0], self.fs):
            return -EACCES
        if device(found[0]):
            return -EPERM
        info = self.fs.lstat(found[0])
        if info is None:
            return -ENOENT
        if stat.S_ISLNK(info.st_mode):
            return -EOPNOTSUPP  # As Linux: a symlink's mode cannot change.
        return self.fs.chmod(found[0], mode & 0o7777)

    def fchmodat(self, dirfd, address, mode):
        return self.fchmodat2(dirfd, address, mode)

    def fchown(self, fd, owner, group):
        uid, gid = owner & 0xFFFFFFFF, group & 0xFFFFFFFF
        with described(self.files, fd) as description:
            if description is None:
                return -EBADF
            if description.virtual or description.anon:
                return 0
            if description.image_file is not None and hasattr(description.image_file, "chown"):
                return description.image_file.chown(uid, gid)
            if (description.image_file is not None or description.host < 0) and self.fs is not None and description.path:
                return self.fs.chown([p for p in description.path.split("/") if p], uid, gid)
            if description.host >= 0:
                return linux_fs.set_owner_fd(description.host, uid, gid)
        return 0

    def fchownat(self, dirfd, address, owner, group, flags):
        if flags & ~(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH):
            return -EINVAL
        found = self.resolve(dirfd, address, not flags & AT_SYMLINK_NOFOLLOW, flags & AT_EMPTY_PATH)
        if isinstance(found, int):
            return found
        if found == "":
            return self.fchown(dirfd, owner, group)
        if tty and tty.handles(found[0]):
            info = tty.stat_path(found[0], found[1])
            return info if isinstance(info, int) else 0
        if linux_proc.inside(found[0], self.fs):
            return -EACCES
        if device(found[0]):
            return 0
        return self.fs.chown(found[0], owner & 0xFFFFFFFF, group & 0xFFFFFFFF)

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
                    if description.image_file is not None and hasattr(description.image_file, "utimens"):
                        return description.image_file.utimens(pairs)
                    if description.image_file is not None and self.fs is not None and description.path:
                        return self.fs.utimens([p for p in description.path.split("/") if p], pairs)
                    apply(description.host)
                return 0
            found = self.resolve(dirfd, address, not flags & AT_SYMLINK_NOFOLLOW)
            if isinstance(found, int):
                return found
            if linux_proc.inside(found[0], self.fs):
                return -EACCES
            if device(found[0]):
                return -EPERM
            return self.fs.utimens(found[0], pairs)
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

    def memfd_create(self, name_addr, flags):
        flags &= 0xFFFFFFFF
        if flags & ~(MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL | MFD_EXEC):
            return -EINVAL
        if (flags & MFD_NOEXEC_SEAL) and (flags & MFD_EXEC):
            return -EINVAL
        raw = memory.string(self.root, name_addr, 250)
        if raw is None:
            return -EFAULT
        if isinstance(raw, int):
            return -EINVAL if raw == -ENAMETOOLONG else raw
        if len(raw) > 249:
            return -EINVAL
        name = raw.decode("utf-8", errors="surrogateescape")
        seals = 0 if (flags & MFD_ALLOW_SEALING) else linux_tmpfs.F_SEAL_SEAL
        if flags & MFD_NOEXEC_SEAL:
            seals |= linux_tmpfs.F_SEAL_EXEC
        euid, egid = creds(self.call) if creds else (0, 0)
        tmpfile = memfd_fs.create_memfd(name, seals, uid=euid, gid=egid)
        description = Description(-1, O_RDWR, f"/memfd:{name} (deleted)", False, image_file=tmpfile)
        fd = self.files.install(description, bool(flags & MFD_CLOEXEC))
        if fd < 0:
            tmpfile.close()
        return fd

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
            if command == F_GET_SEALS:
                img = description.image_file
                if not isinstance(img, linux_tmpfs.TmpFile) or img.node.seals is None:
                    return -EINVAL
                return img.node.seals
            if command == F_ADD_SEALS:
                img = description.image_file
                if not isinstance(img, linux_tmpfs.TmpFile) or img.node.seals is None:
                    return -EINVAL
                seals = argument & 0xFFFFFFFF
                if seals & ~linux_tmpfs.ALL_SEALS:
                    return -EINVAL
                with img.fs._lock:
                    if img.node.seals & linux_tmpfs.F_SEAL_SEAL:
                        return -EPERM
                    img.node.seals |= seals
                return 0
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
            if description.net is not None and net_ioctl is not None:
                return net_ioctl(self, description, request, argument)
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
                    if isinstance(data, int):
                        return data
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
            elif target.image_file is not None:
                if not hasattr(target.image_file, "write"):
                    return -EBADF
                written = target.image_file.write(data, None, append=bool(target.flags & O_APPEND))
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

    def splice(self, fd_in, off_in_addr, fd_out, off_out_addr, length, flags):
        """Copies up to length bytes between two descriptors (at least one a pipe
        on Linux; here any readable/writable pair works). Honors SPLICE_F_NONBLOCK."""
        SPLICE_F_NONBLOCK = 2
        count = min(length, IO_LIMIT)
        if count == 0:
            return 0
        nonblock = bool(flags & SPLICE_F_NONBLOCK)
        with described(self.files, fd_in) as source, described(self.files, fd_out) as target:
            denied = self.readable(source) or self.writable(target)
            if denied:
                return denied
            if source.anon or target.anon or source.image_file is not None or target.image_file is not None:
                return -EINVAL
            in_off = None
            if off_in_addr:
                raw = memory.read(self.root, off_in_addr, 8)
                if raw is None:
                    return -EFAULT
                in_off = struct.unpack("<q", raw)[0]
                if in_off < 0:
                    return -EINVAL
            out_off = None
            if off_out_addr:
                raw = memory.read(self.root, off_out_addr, 8)
                if raw is None:
                    return -EFAULT
                out_off = struct.unpack("<q", raw)[0]
                if out_off < 0:
                    return -EINVAL
            if in_off is not None:
                try:
                    data = os.pread(source.host, count, in_off)
                except OSError as error:
                    return -linux_errno(error)
            else:
                data = self.transfer(source, select.POLLIN, lambda: os.read(source.host, count), nonblock)
                if isinstance(data, int):
                    return data
            if not data:
                return 0
            if out_off is not None:
                try:
                    written = os.pwrite(target.host, data, out_off)
                except OSError as error:
                    return -linux_errno(error)
            else:
                written = self.transfer(target, select.POLLOUT, lambda: os.write(target.host, data), nonblock)
                if isinstance(written, int) and written < 0:
                    return written
            if in_off is not None and not memory.write(self.root, off_in_addr, struct.pack("<q", in_off + written)):
                return -EFAULT
            if out_off is not None and not memory.write(self.root, off_out_addr, struct.pack("<q", out_off + written)):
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
        guest = getattr(self.call, "ready_fds", ())  # Guest files, always ready
        with contextlib.ExitStack() as stack:
            items, bits, ready_now = [], [], 0
            for fd in range(count):
                bit = 1 << fd
                wanted = sum(event for event, mask in zip(events, sets) if mask & bit)
                if wanted and fd in guest:
                    ready_now |= bit
                elif wanted:
                    description = stack.enter_context(described(self.files, fd))
                    if description is None:
                        return -EBADF
                    items.append((description, wanted))
                    bits.append(bit)
            results = wait_ready(self.call, items, milliseconds, bool(ready_now))
            if results is None:
                return -ERESTARTNOHAND
            total = 0
            for address, mask, event, always in zip(addresses, sets, ready, (ready_now, ready_now, 0)):
                if address:
                    value = (sum(bit for bit, result in zip(bits, results) if result & event) | always) & mask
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
        held, items, polled = [], [], []
        guest = getattr(self.call, "ready_fds", ())  # Guest files, always ready
        try:
            for entry in entries:
                if entry[0] in guest:
                    entry[2] = entry[1] & 0x145  # POLLIN, POLLOUT, POLLRDNORM, POLLWRNORM
                    continue
                description = self.files.get(entry[0]) if entry[0] >= 0 else None
                if description is not None:
                    held.append(description)
                    items.append((description, entry[1]))
                    polled.append(entry)
                entry[2] = POLLNVAL if entry[0] >= 0 and description is None else 0
            revents = wait_ready(self.call, items, milliseconds, any(entry[2] for entry in entries))
            if revents is None:
                return -ERESTARTNOHAND
            for entry, result in zip(polled, revents):
                entry[2] = result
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
                if hasattr(description.image_file, "shared_object"):
                    if shared:
                        obj = description.image_file.shared_object()
                        if isinstance(obj, int):
                            return obj
                        if obj is not None:
                            return obj, access == O_RDWR
                        return snapshot(description.image_file.read_all(0, info.st_size)), False
                    length = max(0, min(length, info.st_size - offset))
                    if length > MAP_LIMIT:
                        return -ENOMEM
                    return description.image_file.read_all(offset, length)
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
        if tty and tty.handles(parts, self.fs):
            info = tty.stat_path(parts, must_dir, self.fs)
            if isinstance(info, int):
                return info
            return self.put_statfs(buffer, "devpts" if parts[:2] == ["dev", "pts"] else None)
        if linux_proc.inside(parts, self.fs):
            node = self.proc_node(parts, must_dir, True)
            if isinstance(node, int):
                return node
            kind = "proc" if (not isinstance(node, Description) or node.virtual) else None
        elif device(parts):
            if must_dir:
                return -ENOTDIR
            kind = None
        else:
            info = self.fs.lstat(parts)
            if info is None:
                return -ENOENT
            if must_dir and not stat.S_ISDIR(info.st_mode):
                return -ENOTDIR
            kind = None
        return self.put_statfs(buffer, kind, parts)

    def fstatfs(self, fd, buffer):
        with described(self.files, fd) as description:
            if description is None:
                return -EBADF
            parts = [p for p in (description.path or "").split("/") if p]
            if tty and (tty.is_devpts(description) or parts[:2] == ["dev", "pts"]):
                kind = "devpts"
            elif description.virtual is not None:
                kind = "proc"
            else:
                kind = None
            return self.put_statfs(buffer, kind, parts, readonly=description.mount_readonly)

    def put_statfs(self, buffer, kind, parts=(), readonly=False):
        """/proc's or /dev/pts's statfs, or the mount's statvfs (reporting as ext4)."""
        if kind == "proc":
            values = linux_proc.PROC_STATFS
        elif kind == "devpts":
            values = tty.DEVPTS_STATFS
        else:
            info = self.fs.statfs(list(parts)) if self.fs is not None else None
            readonly = readonly or (self.fs is not None and self.fs.is_readonly(list(parts)))
            return self.put_volume(buffer, info, readonly)
        return 0 if memory.write(self.root, buffer, STATFS.pack(*values)) else -EFAULT

    def put_volume(self, buffer, info, readonly):
        flags = ST_VALID | (ST_RDONLY if readonly else 0)
        if info is not None:
            magic = getattr(info, "f_type", EXT4_SUPER_MAGIC)
            values = (magic, info.f_frsize, info.f_blocks, info.f_bfree, info.f_bavail,
                      info.f_files, info.f_ffree, 0, 0, NAME_MAX, info.f_frsize, flags)
        else:
            values = (EXT4_SUPER_MAGIC, 4096, 0, 0, 0, 0, 0, 0, 0, NAME_MAX, 4096, flags)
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
    68: ("pwrite64", 4), 69: ("preadv", 5), 70: ("pwritev", 5), 71: ("sendfile", 4), 72: ("pselect6", 6), 73: ("ppoll", 5), 76: ("splice", 6), 78: ("readlinkat", 4), 79: ("newfstatat", 4), 80: ("fstat", 2),
    52: ("fchmod", 2), 53: ("fchmodat", 3), 54: ("fchownat", 5), 55: ("fchown", 3),
    82: ("fsync", 1), 83: ("fdatasync", 1), 88: ("utimensat", 4), 223: ("fadvise64", 4), 166: ("umask", 1), 276: ("renameat2", 5),
    5: ("setxattr", 5), 6: ("setxattr", 5), 7: ("setxattr", 5), 8: ("getxattr", 4), 9: ("getxattr", 4),
    10: ("getxattr", 4), 11: ("listxattr", 3), 12: ("listxattr", 3), 13: ("listxattr", 3),
    14: ("removexattr", 2), 15: ("removexattr", 2), 16: ("removexattr", 2),
    291: ("statx", 5), 43: ("statfs", 2), 44: ("fstatfs", 2), 279: ("memfd_create", 2),
    439: ("faccessat2", 4), 452: ("fchmodat2", 4),
}


def handle(call, files, ns=None):
    name, count = SYSCALLS[call.number]
    return getattr(Calls(call, files, ns=ns), name)(*call.args[:count])


linux_locks.stat_description = Calls.description_stat
