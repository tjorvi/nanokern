"""Guest-side adapter for the shared proc tree and character devices."""
import ctypes
import errno
import os
import stat
import struct

from fs import files, proc

SYNTHETIC = 1 << 46
SLASH = 1 << 45
FOLLOW = 1 << 44
CONTROL = 0x4e505243
DEVICES = ("null", "zero", "full", "random", "urandom")

ALIASES = {"fd": "/proc/self/fd", "stdin": "/proc/self/fd/0",
           "stdout": "/proc/self/fd/1", "stderr": "/proc/self/fd/2"}


class DeviceDirectory(proc.Node):
    def stat(self):
        info = super().stat()
        info.st_dev = 0
        return info


class Device(proc.Node):
    def __init__(self, parts):
        super().__init__(parts, stat.S_IFCHR | 0o666)

    def ino(self):
        return files.DEVICES[self.parts[-1]][1] if self.parts[-1] in DEVICES else super().ino()

    def stat(self):
        name = self.parts[-1]
        if name in DEVICES:
            return files.device_stat(name)
        info = super().stat()
        info.st_dev, info.linux_rdev = 0, True
        info.st_rdev = 0x500 if name == "tty" else 0x501
        return info


def device(parts):
    children = {name: Device for name in (*DEVICES, "tty", "console")}
    children.update({name: proc.link(target) for name, target in ALIASES.items()})
    root = DeviceDirectory(["dev"], proc.DIR, children=lambda: children)
    if len(parts) == 1:
        return root
    if len(parts) == 2:
        return proc.child(root, parts[1])
    if parts[1] == "fd":
        return lookup(["proc", "self", *parts[1:]], False)
    return None


def mounts(group, detailed):
    buffer = ctypes.create_string_buffer(32768)
    length = control(group, 6, 0, buffer, len(buffer))
    data = buffer.raw
    records = []
    at = 0
    while at < length:
        mid, parent, kind, flags, size = struct.unpack_from("<5I", data, at)
        at += 20
        target = os.fsdecode(data[at:at + size])
        at += size
        fs = {0: "diskfs", 1: "tmpfs", 4: "overlay"}.get(kind, "none")
        records.append((mid, parent, target, fs, "ro" if flags else "rw"))
    root = next((mid for mid, _, target, _, _ in records if target == "/"), 0)
    records.extend([(65536, root, "/proc", "proc", "ro,nosuid,nodev,noexec"),
                    (65537, root, "/dev", "devtmpfs", "rw,nosuid")])
    lines = []
    for mid, parent, target, fs, opts in records:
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
    if parts[0] != "proc" or parts[1:2] == ["net"]:
        return None
    if len(parts) > 2 or follow:
        pid, tid = proc.caller_ids()
        if parts[1:2] == ["mounts"]:
            parts[1] = "self"
            parts.insert(2, "mounts")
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


def dispatch(call, group):
    number = call.number
    _, address, arg, size, buf, key = call.args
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
        if number == 49:
            if node.mode != proc.DIR:
                return -errno.ENOTDIR
            return control(group.tgid, 5, key, ctypes.c_int())
        if node.mode == proc.LINK and key & FOLLOW:
            return -errno.ENOENT
        info = node.stat()
        dev = info.st_dev
    if number in (43, 44):
        values = proc.PROC_STATFS if dev == proc.PROC_DEV else (0x1021994, 4096, 0, 0, 0, 0, 0, 0, 0, 255, 4096, 0x22)
        return 0 if files.memory.write(call.root, address, files.STATFS.pack(*values)) else -errno.EFAULT
    if number == 79:
        return 0 if files.memory.write(call.root, arg, files.pack_stat(info)) else -errno.EFAULT
    if number == 291:
        return files.Calls(call, group.files, ns=group.ns).put_statx(info, buf)
    if number in (48, 439):
        if arg & ~7 or number == 439 and size & ~0x1300:
            return -errno.EINVAL
        return 0 if (node.mode & arg) == arg else -errno.EACCES
    if number != 56:
        return -errno.ENOSYS
    if node.mode == proc.LINK and not arg & os.O_PATH:
        return -errno.ELOOP
    data = b""
    if not arg & os.O_PATH:
        if node.mode == proc.DIR:
            data = listing(node)
        elif node.content:
            data = node.content()
    metadata = struct.pack("<13Q", dev, info.st_rdev, info.st_blksize, info.st_ino, info.st_mode,
                           0, 0, info.st_nlink, info.st_size, info.st_atime_ns, info.st_mtime_ns,
                           info.st_ctime_ns, 0)
    return control(group.tgid, 1, key, ctypes.create_string_buffer(metadata + data), len(data))
