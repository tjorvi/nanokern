"""Guest-side adapter for the shared proc tree and character devices."""
import ctypes
import errno
import os
import stat
import struct
import types

from fs import files, guest_cgroups, proc

# Registered by process.guest_namespaces and net.{guest_netlink,guest_nat}
# so fs/ stays strictly below process/ and net/.
ns_hooks = None       # (name_fn, named_fn)
netlink_number = None # fn(netns) -> int
node_handlers = {}    # path -> fn(call, group, key)

SYNTHETIC = 1 << 46
SLASH = 1 << 45
FOLLOW = 1 << 44
CONTROL = 0x4e505243
DEVICES = ("null", "zero", "full", "random", "urandom", "kmsg")
TERMINALS = {"tty": 0x500, "console": 0x501, "ptmx": 0x502}
DEVPTS_DEV, DEVPTS_MAGIC = 14, 0x1CD1
# Calls the VFS passes on by a node's name: those on a path, then reads
# and writes of an open node or a netlink socket.
CALLS = (27, 29, 34, 35, 40, 43, 44, 48, 49, 53, 54, 56, 78, 79, 291, 439, 452, *range(61, 71), 203, 206, 211, 269)
console = None  # The dispatcher's Console, set when it starts serving.

ALIASES = {"fd": "/proc/self/fd", "stdin": "/proc/self/fd/0",
           "stdout": "/proc/self/fd/1", "stderr": "/proc/self/fd/2"}


class DeviceDirectory(proc.Node):
    def stat(self):
        info = super().stat()
        info.st_dev = 0
        return info


class Device(proc.Node):
    def __init__(self, parts):
        super().__init__(parts, stat.S_IFCHR | (0o644 if parts[-1] == "kmsg" else 0o666))

    def ino(self):
        name = self.parts[-1]
        return files.DEVICES[name][1] if name in DEVICES else TERMINALS[name]

    def stat(self):
        name = self.parts[-1]
        if name in DEVICES:
            return files.device_stat(name)
        info = super().stat()
        info.st_dev, info.linux_rdev, info.st_rdev = 0, True, TERMINALS[name]
        return info


class NamespaceNode(proc.Node):
    """What a /proc/<pid>/ns link leads to, under a name of its own."""

    def __init__(self, handle):
        super().__init__(ns_hooks[0](handle), stat.S_IFREG | 0o444)
        self.handle = handle

    def stat(self):
        info = super().stat()
        info.st_dev, info.st_ino, info.st_mode = guest_cgroups.NSFS_DEV, self.handle.ns.id, self.mode
        return info


class TerminalNode(proc.Node):
    """/dev/pts itself, or a node in it, with the inodes Linux gives them."""

    def __init__(self, parts, mode, ino, rdev=0, owner=(0, 0), children=None):
        super().__init__(parts, mode, children=children)
        self.inode, self.rdev, self.owner = ino, rdev, owner

    def ino(self, parts=None):
        return self.inode

    def stat(self):
        info = super().stat()
        info.st_dev, info.linux_rdev, info.st_rdev = DEVPTS_DEV, True, self.rdev
        info.guest_uid, info.guest_gid = self.owner
        return info


def records(op, layout, key=0):
    """Fixed-size records the VFS keeps, of the caller's dispatcher."""
    size = 32768
    while True:
        buffer = ctypes.create_string_buffer(size)
        try:
            length = control(proc.caller.call.tgid, op, key, buffer, size)
        except OSError as error:
            if error.errno != errno.ERANGE:
                raise
            size *= 2
            continue
        return list(layout.iter_unpack(buffer.raw[:length]))


def sockets(netns):
    """(inode, type, references, state, flags, name) of each Unix socket of
    a network namespace with a descriptor. The state and flags are
    /proc/net/unix's, and the name is as in a socket address."""
    return [(ino, kind, refs, state, flags, name[:length])
            for ino, kind, refs, state, flags, length, name
            in records(10, struct.Struct("<Q5I109s7x"), netlink_number(netns))]


def internet_sockets(netns):
    """(inode, flags, state, owner, receive queue, send queue, port, peer's
    port, address, peer's address) of each TCP and UDP socket of a
    network namespace. The flags are 1 for UDP and 2 for IPv6."""
    return records(13, struct.Struct("<Q5I2H16s16s"), netlink_number(netns))


def terminals():
    """(number, owner, group, mode, session, foreground group) of each pty."""
    return records(11, struct.Struct("<6I"))


def terminal(group):
    """A process's controlling terminal, as proc.stat_line takes it."""
    for number, _, _, _, session, foreground in terminals():
        if session and session == group.sid:
            return types.SimpleNamespace(number=number, sid=session, foreground=foreground)
    if console is not None and console.active and console.sid == group.sid:
        return types.SimpleNamespace(sid=console.sid, foreground=console.foreground, device=0x501)
    return None


def terminal_directory(parts):
    def children():
        found = {"ptmx": lambda p: TerminalNode(p, stat.S_IFCHR | 0o666, 2, 0x502)}
        for number, uid, gid, mode, _, _ in terminals():
            found[str(number)] = lambda p, n=number, owner=(uid, gid), mode=mode: TerminalNode(
                p, stat.S_IFCHR | mode, n + 3, 136 << 8 | n, owner)
        return found
    return TerminalNode(parts, proc.DIR, 1, children=children)


def device(parts):
    children = {name: Device for name in (*DEVICES, *TERMINALS)}
    children.update({name: proc.link(target) for name, target in ALIASES.items()})
    children["pts"] = terminal_directory
    children["shm"] = lambda p: DeviceDirectory(p, proc.DIR, children=lambda: {})
    children["mqueue"] = lambda p: DeviceDirectory(p, proc.DIR, children=lambda: {})
    if parts[1:2] == ["fd"] and len(parts) > 2:
        return lookup(["proc", "self", *parts[1:]], False)
    node = DeviceDirectory(["dev"], proc.DIR, children=lambda: children)
    for name in parts[1:]:
        if node is None or node.mode != proc.DIR:
            return None
        node = proc.child(node, name)
    return node


# The file systems that are nodes here, as the VFS numbers them, and the
# options they show.
MOUNTED = (("proc", ",nosuid,nodev,noexec"), ("devtmpfs", ",nosuid"),
           ("devpts", ",nosuid,noexec,mode=620,ptmxmode=000"), ("sysfs", ",nosuid,nodev,noexec"),
           ("cgroup2", ",nosuid,nodev,noexec"), ("mqueue", ",nosuid,nodev,noexec"), ("nsfs", ""))
# What stat says for those.
NUMBERS = {"proc": proc.PROC_DEV, "devpts": DEVPTS_DEV, "sysfs": guest_cgroups.SYSFS_DEV,
           "cgroup2": guest_cgroups.CGROUP_DEV, "mqueue": guest_cgroups.MQUEUE_DEV}


def mounts(group, detailed):
    buffer = ctypes.create_string_buffer(32768)
    length = control(group, 6, 0, buffer, len(buffer))
    data = buffer.raw
    found = []
    at = 0
    while at < length:
        mid, parent, kind, flags, dev, size = struct.unpack_from("<6I", data, at)
        at += 24
        target = os.fsdecode(data[at:at + size])
        at += size
        opts = "ro" if flags else "rw"
        if kind & 255 == 3:
            fs, more = MOUNTED[kind >> 8]
            opts += more
        else:
            fs = {0: "ext4", 1: "tmpfs", 4: "overlay", 5: "ext4", 7: "hostfs"}.get(kind, "none")
        dev = dev or NUMBERS.get(fs)
        number = "{}:{}".format(*files.linux_major_minor(dev)) if dev else f"0:{mid}"
        found.append((mid, parent, number, target, "/dev/root" if fs == "ext4" else fs, fs, opts))
    ids = {tuple(p for p in target.split("/") if p): mid for mid, _, _, target, _, _, _ in found}
    lines = []
    for mid, parent, number, target, source, fs, opts in found:
        if not parent:
            mp = tuple(p for p in target.split("/") if p)
            parent = next((ids[mp[:i]] for i in range(len(mp) - 1, -1, -1) if mp[:i] in ids), mid)
        target = target.replace("\\", r"\134").replace(" ", r"\040").replace("\t", r"\011").replace("\n", r"\012")
        if detailed:
            lines.append(f"{mid} {parent} {number} / {target} {opts} - {fs} {source} {opts}\n")
        else:
            lines.append(f"{source} {target} {fs} {opts} 0 0\n")
    return os.fsencode("".join(lines))


def listing(node):
    data = bytearray()
    for ino, kind, name in node.listing():
        size = (20 + len(name) + 7) & ~7
        entry = struct.pack("<QqHB", ino, len(data) + size, size, kind) + name
        data.extend(entry.ljust(size, b"\0"))
    return data


def control(group, op, key, buffer, length=0):
    result = proc.service.memory.syscall(25, group, CONTROL, op, ctypes.c_ulong(key),
                                          ctypes.byref(buffer), length)
    if result == -1:
        raise OSError(ctypes.get_errno(), "synthetic filesystem")
    return result


def path(group, op, key):
    data = ctypes.create_string_buffer(4096)
    length = control(group, op, key, data)
    return os.fsdecode(data.raw[:length])


def shown(name):
    """What the link to a descriptor says, given the VFS's name for it."""
    handle = ns_hooks[1](name.split("/")[1:]) if ns_hooks and name.startswith("/proc/.ns/") else None
    return handle.label if handle else name


def guest_fds(group):
    # One lookup may enumerate the same fd directory several times.
    cache = proc.caller.call.fd_cache
    if group not in cache:
        bits = ctypes.create_string_buffer(128)
        control(group, 2, 0, bits)
        bits = bits.raw
        cache[group] = {fd: shown(path(group, 3, fd)) for fd in range(1024)
                        if bits[fd // 8] & (1 << (fd % 8))}
    return cache[group]


FILE_SYSTEMS = {"sys": guest_cgroups.sysfs, "cgroup2": guest_cgroups.lookup, "mqueue": guest_cgroups.queues}


def notify(ino, parent, own, up, name, gone, directory):
    data = struct.pack("<2Q4I", ino, parent, own, up, gone, directory) + name.encode()
    # Any process the dispatcher serves will do for a message about none.
    control(next(iter(proc.service.groups)), 16, 0, ctypes.create_string_buffer(data, len(data)), len(data))


def lookup(parts, follow):
    if parts[0] == "dev":
        return device(parts)
    if parts[0] == "sys":
        return guest_cgroups.sysfs(parts, follow)
    if parts[0] in FILE_SYSTEMS:
        return FILE_SYSTEMS[parts[0]](parts)
    if parts[0] != "proc":
        return None
    if parts[1:2] == [".ns"]:
        handle = ns_hooks[1](parts) if ns_hooks else None
        return NamespaceNode(handle) if handle else None
    if len(parts) > 2 or follow:
        pid, tid = proc.caller_ids()
        if parts[1:2] in (["mounts"], ["net"]):
            parts.insert(1, "self")
        if parts[1:2] == ["self"]:
            parts[1] = str(pid)
        elif parts[1:2] == ["thread-self"]:
            parts[1:2] = [str(pid), "task", str(tid)]
    if len(parts) >= 3 and parts[1].isascii() and parts[1].isdigit():
        found = proc.process(int(parts[1]))
        if not found:
            return None
        target = found[0]
        caller = proc.service.groups[proc.caller.call.tgid]
        private = ("cwd", "root", "exe", "fd", "fdinfo", "environ", "maps", "smaps", "ns")
        if caller is not target and caller.fsuid != 0 and any(part in private for part in parts[2:]):
            if not target.dumpable or any(uid != caller.fsuid for uid in (target.ruid, target.euid, target.suid)):
                raise PermissionError(errno.EACCES, "private process information")
        if parts[-1] == "cwd":
            target.files.cwd = path(target.tgid, 4, 0)
        if parts[-1] == "cgroup" and parts[-2] != "ns":
            node = proc.lookup(parts)
            if node:
                home = guest_cgroups.shown(guest_cgroups.of(target.tgid), caller.ns.cgroup)
                node.content = lambda: f"0::{home}\n".encode()
            return node
        if parts[-1] in ("mounts", "mountinfo"):
            node = proc.lookup(parts)
            if node:
                node.content = lambda: mounts(target.tgid, parts[-1] == "mountinfo")
            return node
    node = proc.lookup(parts)
    if follow and node is not None and node.ns_handle is not None:
        return NamespaceNode(node.ns_handle)
    return node


def handle(call, group):
    proc.caller.call = call
    call.fd_cache = {}
    try:
        return dispatch(call, group)
    except OSError as error:
        return -error.errno
    finally:
        proc.caller.call = None


def allowed(group, info, want, real=False):
    """Whether a process may use a node, as its owner, group or anyone."""
    uid, gid = (group.ruid, group.rgid) if real else (group.fsuid, group.fsgid)
    if uid == 0:
        # Not even root writes a file that takes no writes.
        return not want & os.W_OK or bool(info.st_mode & 0o222)
    if uid == getattr(info, "guest_uid", 0):
        mode = info.st_mode >> 6
    elif getattr(info, "guest_gid", 0) in (gid, *group.groups):
        mode = info.st_mode >> 3
    else:
        mode = info.st_mode
    return mode & want == want


def node_stat(node):
    """A node's stat. A process's files belong to the user it runs as."""
    info = node.stat()
    parts = node.parts
    if parts[0] == "proc" and len(parts) > 1 and parts[1].isascii() and parts[1].isdigit():
        found = proc.process(int(parts[1]))
        if found and found[0].dumpable:
            info.guest_uid, info.guest_gid = found[0].euid, found[0].egid
    return info


def contents(node):
    if node.mode == proc.DIR:
        return bytes(listing(node))
    return node.content() if node.content else b""


def send(group, op, key, header, data):
    return control(group.tgid, op, key, ctypes.create_string_buffer(header + data, len(header) + len(data)), len(data))


def open_node(call, group, key):
    """A read from the start of an open node, which wants its contents as
    they are now, or a write."""
    name = path(group.tgid, 0, key)
    node = lookup(name.split("/")[1:], False)
    if node is None:
        return -errno.ESRCH  # Its process is gone.
    written = 0
    if call.number in (64, 66, 68, 70):
        buffer = ctypes.create_string_buffer(8192)
        length = control(group.tgid, 7, key, buffer, len(buffer))
        if node.writer is None:
            return -errno.EINVAL
        written = node.writer(buffer.raw[:length])
        if written < 0:
            return written
    send(group, 8, key, struct.pack("<Q", 0 if call.number in (68, 70) else written), contents(node))
    # The VFS has the contents now, so the read goes there again.
    return written if call.number in (64, 66, 68, 70) else -proc.service.ERESTARTSYS


def change(call, group, node, info):
    """chmod and chown of a terminal, as login programs do. Nothing else
    here keeps a mode or an owner."""
    if not isinstance(node, TerminalNode) or not node.rdev >> 8 == 136:
        return -errno.EPERM
    uid = gid = mode = keep = 0xffffffff
    if call.number == 54:
        uid, gid = (value & 0xffffffff for value in call.args[2:4])
    else:
        mode = call.args[2] & 0o7777
    if group.fsuid and (group.fsuid != info.guest_uid or uid not in (keep, group.fsuid)
                        or gid not in (keep, group.fsgid, *group.groups)):
        return -errno.EPERM
    return control(group.tgid, 12, node.rdev & 255, ctypes.create_string_buffer(struct.pack("<3I", uid, gid, mode)))


def dispatch(call, group):
    number = call.number
    _, address, arg, size, buf, key = call.args
    if number in (29, 64, 66, 203, 206, 211, 269):
        name = path(group.tgid, 0, key)
        handler = node_handlers.get(name)
        if handler is not None:
            return handler(call, group, key)
    if 61 <= number <= 70:
        return open_node(call, group, key)
    if number == 44:
        dev = key & 255
    else:
        name = path(group.tgid, 0, key)
        node = lookup(name.split("/")[1:], key & (FOLLOW | SLASH))
        if number == 34:
            if node is not None:
                return -errno.EEXIST
            if not name.startswith("/cgroup2/"):
                return -errno.EPERM
            return guest_cgroups.make(name.split("/")[1:]) if group.fsuid == 0 else -errno.EACCES
        if node is None:
            return -errno.ENOENT
        if number == 35:
            if bool(arg & 0x200) != (node.mode == proc.DIR):
                return -errno.ENOTDIR if arg & 0x200 else -errno.EISDIR
            if not isinstance(node, guest_cgroups.CgroupNode):
                return -errno.EPERM
            return guest_cgroups.remove(node) if group.fsuid == 0 else -errno.EACCES
        if number == 27:
            if key & SLASH and node.mode != proc.DIR:
                return -errno.ENOTDIR
            return control(group.tgid, 15, key, ctypes.create_string_buffer(
                struct.pack("<2Q", node_stat(node).st_ino, node.mode == proc.DIR)))
        if key & SLASH and node.mode != proc.DIR:
            return -errno.ENOTDIR
        if number == 78:
            if not size or node.mode != proc.LINK:
                return -errno.EINVAL
            data = os.fsencode(node.target)[:size]
            return len(data) if files.memory.write(call.root, arg, data) else -errno.EFAULT
        if number in (49, 56):
            # Descriptors and directories outlive this call, so they need a
            # name that does not depend on who asks.
            canonical = os.fsencode("/" + "/".join(node.parts))
            control(group.tgid, 9, key, ctypes.create_string_buffer(canonical), len(canonical))
        if number == 40:
            canonical = os.fsencode("/" + "/".join(node.parts))
            # 1 if this was what to mount on, and the mount itself comes now.
            target = control(group.tgid, 14, key, ctypes.create_string_buffer(canonical), len(canonical))
            return -proc.service.ERESTARTSYS if target else 0
        info = node_stat(node)
        if number == 49:
            if node.mode != proc.DIR:
                return -errno.ENOTDIR
            return control(group.tgid, 5, key, ctypes.c_int())
        if node.mode == proc.LINK and key & FOLLOW:
            return -errno.ENOENT
        dev = info.st_dev
    if number in (53, 54, 452):
        return change(call, group, node, info)
    if number in (43, 44):
        ro = control(group.tgid, 24, key, ctypes.c_int()) if number == 43 else (key & 256)
        magic = DEVPTS_MAGIC if dev == DEVPTS_DEV else guest_cgroups.MAGIC.get(dev, 0x1021994)
        values = proc.PROC_STATFS if dev == proc.PROC_DEV else (
            magic, 4096, 0, 0, 0, 0, 0, 0, 0, 255, 4096, 0x22 | (1 if ro else 0))
        return 0 if files.memory.write(call.root, address, files.STATFS.pack(*values)) else -errno.EFAULT
    if number == 79:
        return 0 if files.memory.write(call.root, arg, files.pack_stat(info)) else -errno.EFAULT
    if number == 291:
        return files.Calls(call, group.files, ns=group.ns).put_statx(info, buf)
    if number in (48, 439):
        if arg & ~7 or number == 439 and size & ~0x1300:
            return -errno.EINVAL
        if arg & os.W_OK and control(group.tgid, 24, key, ctypes.c_int()):
            return -errno.EROFS
        effective = number == 439 and size & 0x200  # AT_EACCESS
        return 0 if allowed(group, info, arg, real=not effective) else -errno.EACCES
    if number != 56:
        return -errno.ENOSYS
    if node.mode == proc.LINK and not arg & os.O_PATH:
        return -errno.ELOOP
    if not arg & os.O_PATH:
        access = {os.O_RDONLY: os.R_OK, os.O_WRONLY: os.W_OK}.get(arg & os.O_ACCMODE, os.R_OK | os.W_OK)
        if node.mode != proc.DIR and not allowed(group, info, access):
            return -errno.EACCES
    metadata = struct.pack("<13Q", dev, info.st_rdev, info.st_blksize, info.st_ino, info.st_mode,
                           getattr(info, "guest_uid", 0), getattr(info, "guest_gid", 0), info.st_nlink,
                           info.st_size, info.st_atime_ns, info.st_mtime_ns, info.st_ctime_ns, 0)
    # The first read asks for the contents, which are then of that moment.
    return send(group, 1, key, metadata, b"")
