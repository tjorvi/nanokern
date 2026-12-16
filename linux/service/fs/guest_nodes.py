"""Guest-side adapter for the shared proc tree and character devices."""
import ctypes
import errno
import os
import stat
import struct
import types

from fs import files, proc

SYNTHETIC = 1 << 46
SLASH = 1 << 45
FOLLOW = 1 << 44
CONTROL = 0x4e505243
DEVICES = ("null", "zero", "full", "random", "urandom", "kmsg")
TERMINALS = {"tty": 0x500, "console": 0x501, "ptmx": 0x502}
DEVPTS_DEV, DEVPTS_MAGIC = 14, 0x1CD1
# Calls the VFS passes on by a node's name: those on a path, then reads
# and writes of an open node.
CALLS = (43, 44, 48, 49, 53, 54, 56, 78, 79, 291, 439, 452, *range(61, 71))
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


def records(op, layout):
    """Fixed-size records the VFS keeps, of the caller's dispatcher."""
    size = 32768
    while True:
        buffer = ctypes.create_string_buffer(size)
        try:
            length = control(proc.caller.call.tgid, op, 0, buffer, size)
        except OSError as error:
            if error.errno != errno.ERANGE:
                raise
            size *= 2
            continue
        return list(layout.iter_unpack(buffer.raw[:length]))


def sockets():
    """(inode, type, references, state, flags, name) of each Unix socket with
    a descriptor. The state and flags are /proc/net/unix's, and the name is
    as in a socket address."""
    return [(ino, kind, refs, state, flags, name[:length])
            for ino, kind, refs, state, flags, length, name in records(10, struct.Struct("<Q5I109s7x"))]


def internet_sockets():
    """(inode, flags, state, owner, receive queue, send queue, port, peer's
    port, address, peer's address) of each TCP and UDP socket. The flags
    are 1 for UDP and 2 for IPv6."""
    return records(13, struct.Struct("<Q5I2H16s16s"))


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
        found = {"ptmx": lambda p: TerminalNode(p, stat.S_IFCHR, 2, 0x502)}
        for number, uid, gid, mode, _, _ in terminals():
            found[str(number)] = lambda p, n=number, owner=(uid, gid), mode=mode: TerminalNode(
                p, stat.S_IFCHR | mode, n + 3, 136 << 8 | n, owner)
        return found
    return TerminalNode(parts, proc.DIR, 1, children=children)


def device(parts):
    children = {name: Device for name in (*DEVICES, *TERMINALS)}
    children.update({name: proc.link(target) for name, target in ALIASES.items()})
    children["pts"] = terminal_directory
    if parts[1:2] == ["fd"] and len(parts) > 2:
        return lookup(["proc", "self", *parts[1:]], False)
    node = DeviceDirectory(["dev"], proc.DIR, children=lambda: children)
    for name in parts[1:]:
        if node is None or node.mode != proc.DIR:
            return None
        node = proc.child(node, name)
    return node


def mounts(group, detailed):
    buffer = ctypes.create_string_buffer(32768)
    length = control(group, 6, 0, buffer, len(buffer))
    data = buffer.raw
    found = []
    at = 0
    while at < length:
        mid, parent, kind, flags, size = struct.unpack_from("<5I", data, at)
        at += 20
        target = os.fsdecode(data[at:at + size])
        at += size
        fs = {0: "diskfs", 1: "tmpfs", 4: "overlay"}.get(kind, "none")
        found.append((mid, parent, target, fs, "ro" if flags else "rw"))
    root = next((mid for mid, _, target, _, _ in found if target == "/"), 0)
    found.extend([(65536, root, "/proc", "proc", "rw,nosuid,nodev,noexec"),
                  (65537, root, "/dev", "devtmpfs", "rw,nosuid"),
                  (65538, 65537, "/dev/pts", "devpts", "rw,nosuid,noexec,mode=620,ptmxmode=000")])
    lines = []
    for mid, parent, target, fs, opts in found:
        target = target.replace("\\", r"\134").replace(" ", r"\040").replace("\t", r"\011").replace("\n", r"\012")
        if detailed:
            lines.append(f"{mid} {parent} 0:{mid} / {target} {opts} - {fs} {fs} {opts}\n")
        else:
            lines.append(f"{fs} {target} {fs} {opts} 0 0\n")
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


def guest_fds(group):
    # One lookup may enumerate the same fd directory several times.
    cache = proc.caller.call.fd_cache
    if group not in cache:
        bits = ctypes.create_string_buffer(128)
        control(group, 2, 0, bits)
        bits = bits.raw
        cache[group] = {fd: path(group, 3, fd) for fd in range(1024)
                        if bits[fd // 8] & (1 << (fd % 8))}
    return cache[group]


def lookup(parts, follow):
    if parts[0] == "dev":
        return device(parts)
    if parts[0] != "proc":
        return None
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
        if parts[-1] in ("mounts", "mountinfo"):
            node = proc.lookup(parts)
            if node:
                node.content = lambda: mounts(target.tgid, parts[-1] == "mountinfo")
            return node
    return proc.lookup(parts)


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
    if 61 <= number <= 70:
        return open_node(call, group, key)
    if number == 44:
        dev = key & 255
    else:
        name = path(group.tgid, 0, key)
        node = lookup(name.split("/")[1:], key & (FOLLOW | SLASH))
        if node is None:
            return -errno.ENOENT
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
        values = proc.PROC_STATFS if dev == proc.PROC_DEV else (
            DEVPTS_MAGIC if dev == DEVPTS_DEV else 0x1021994, 4096, 0, 0, 0, 0, 0, 0, 0, 255, 4096, 0x22)
        return 0 if files.memory.write(call.root, address, files.STATFS.pack(*values)) else -errno.EFAULT
    if number == 79:
        return 0 if files.memory.write(call.root, arg, files.pack_stat(info)) else -errno.EFAULT
    if number == 291:
        return files.Calls(call, group.files, ns=group.ns).put_statx(info, buf)
    if number in (48, 439):
        if arg & ~7 or number == 439 and size & ~0x1300:
            return -errno.EINVAL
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
