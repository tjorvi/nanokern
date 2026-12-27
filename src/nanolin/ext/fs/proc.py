"""/proc: a tree the service generates from its own records.

Most files are read-only. The ones with a writer change those records, as
a process's name, oom_score_adj and ID maps, the host name and sysctls.

Nothing here touches the root directory. linux_files asks lookup() for any
path under /proc, opens a file as an unlinked host copy of its contents
taken at open, and lists or stats directories and links from the nodes.
Per-process files describe the service's thread groups. System-wide files
describe the VM: one CPU, the host memory window as memory, and uptime since
the service started. Times the service does not measure, such as CPU time,
read as zero.
"""
import os
import stat
import struct
import threading
import time
import types
import uuid
import zlib

from fs import locks as linux_locks
from core import namespaces as linux_ns
from fs import tmpfs as linux_tmpfs
from fs import vfs as linux_vfs

# Bound by fs.files and net.{vnet,netfilter} at import time so fs/ and net/ stay acyclic.
linux_files = None
linux_vnet = None
linux_netfilter = None

service = None  # The linux_service module, set when it starts serving.
caller = threading.local()  # .call: the call this worker thread is handling.

DIR, FILE, WRITABLE_FILE, LINK = stat.S_IFDIR | 0o555, stat.S_IFREG | 0o444, stat.S_IFREG | 0o644, stat.S_IFLNK | 0o777
PROC_DEV = 22  # Device 0:22, as an anonymous superblock.
HZ = 100
BOOT_WALL = time.time()
BOOT_ID = str(uuid.uuid4())
HOSTNAME, RELEASE, VERSION = "nano", "6.1.0-nano", "#1 Nano"

# Feature names for the HWCAP bits linux_exec reports, lowest bit first.
HWCAP_NAMES = ["fp", "asimd", "evtstrm", "aes", "pmull", "sha1", "sha2", "crc32", "atomics", "fphp",
               "asimdhp", "cpuid", "asimdrdm", "jscvt", "fcma", "lrcpc", "dcpop", "sha3", "sm3", "sm4",
               "asimddp", "sha512", "sve", "asimdfhm"]
LIMIT_NAMES = [("Max cpu time", "seconds"), ("Max file size", "bytes"), ("Max data size", "bytes"),
               ("Max stack size", "bytes"), ("Max core file size", "bytes"), ("Max resident set", "bytes"),
               ("Max processes", "processes"), ("Max open files", "files"), ("Max locked memory", "bytes"),
               ("Max address space", "bytes"), ("Max file locks", "locks"), ("Max pending signals", "signals"),
               ("Max msgqueue size", "bytes"), ("Max nice priority", ""), ("Max realtime priority", ""),
               ("Max realtime timeout", "us")]
MOUNTS = ("/dev/root / ext4 rw 0 0\n"
          "proc /proc proc rw,nosuid,nodev,noexec 0 0\n"
          "devpts /dev/pts devpts rw,nosuid,noexec,relatime,mode=620,ptmxmode=000 0 0\n")
MOUNTINFO = ("1 0 0:1 / / rw - ext4 /dev/root rw\n"
             "2 1 0:22 / /proc rw,nosuid,nodev,noexec - proc proc rw\n"
             "3 1 0:14 / /dev/pts rw,nosuid,noexec - devpts devpts rw,mode=620,ptmxmode=000\n")


class Node:
    """A directory (children: name -> factory), a file (content: bytes
    factory), or a link (target as readlink shows it, path to follow or None,
    and description for a descriptor's link, which reopens it)."""

    def __init__(self, parts, mode, children=None, content=None, target=None, path=None, description=None, writer=None, ns_handle=None):
        self.parts, self.mode = parts, mode
        self.children, self.content = children, content
        self.target, self.path, self.description = target, path, description
        self.writer = writer
        self.ns_handle = ns_handle

    @property
    def kind(self):
        return {DIR: "dir", FILE: "file", WRITABLE_FILE: "file", LINK: "link"}[self.mode]

    def ino(self, parts=None):
        p = parts or self.parts
        if p == ["proc"]:
            return 1  # PROC_ROOT_INO
        return zlib.crc32("/".join(p).encode()) | 1 << 32

    def stat(self):
        now = time.time_ns()
        size = len(os.fsencode(self.target)) if self.mode == LINK else 0
        return types.SimpleNamespace(
            st_dev=PROC_DEV, st_ino=self.ino(), st_mode=self.mode, st_nlink=2 if self.mode == DIR else 1,
            st_rdev=0, st_size=size, st_blksize=1024, st_blocks=0,
            st_atime_ns=now, st_mtime_ns=now, st_ctime_ns=now)

    def listing(self):
        """(inode, d_type, name) for ".", "..", and each child."""
        entries = [(self.ino(), 4, b"."), (self.ino(self.parts[:-1] or ["proc"]), 4, b"..")]
        # Take one snapshot. Rebuilding a process's fd table for every
        # descriptor makes directory traversal quadratic.
        for name, factory in self.children().items():
            node = factory(self.parts + [name])
            if node is not None:
                entries.append((node.ino(), stat.S_IFMT(node.mode) >> 12, name.encode()))
        return entries


def child(node, name):
    factory = node.children().get(name)
    return factory(node.parts + [name]) if factory else None


def lookup(parts):
    """The node at parts, which start with "proc" or name a proc mount elsewhere."""
    if parts and parts[0] != "proc":
        group = _caller_group()
        parts = in_mount(parts, linux_files.mounts_of(group.files, group.ns) if group else None)
        if parts is None:
            return None
    node = Node(["proc"], DIR, children=top)
    for name in parts[1:]:
        if node.mode != DIR:
            return None
        node = child(node, name)
        if node is None:
            return None
    return node


def text(function):
    """A file factory whose contents are function()'s text."""
    return lambda parts: Node(parts, FILE, content=lambda: os.fsencode(function()))


def link(target, path=None):
    return lambda parts: Node(parts, LINK, target=target, path=target if path is None else path)


def directory(children):
    return lambda parts: Node(parts, DIR, children=lambda: children)


# Process records, read under the service's locks.

def _caller_group():
    call = getattr(caller, "call", None)
    if call is not None and service is not None:
        with service.records_lock:
            return service.groups.get(call.tgid)
    return None


def _caller_pidns():
    group = _caller_group()
    return group.ns.pid if (group is not None and group.ns is not None) else None


def caller_ids():
    call = getattr(caller, "call", None)
    if not call:
        return (0, 0)
    with service.records_lock:
        group = service.groups.get(call.tgid)
        if group is not None and group.ns is not None:
            pns = group.ns.pid
            return pns.to_local(call.tgid), pns.to_local(call.tid)
    return (call.tgid, call.tid)


def process(pid):
    """(group, global thread ID) for a live PID, thread ID, or zombie child
    visible in the caller's PID namespace, or None."""
    with service.records_lock:
        call = getattr(caller, "call", None)
        caller_group = service.groups.get(call.tgid) if call else None
        pns = caller_group.ns.pid if (caller_group and caller_group.ns) else None
        global_pid = pns.to_global(pid) if pns is not None else pid
        if global_pid is None:
            return None
        group = service.groups.get(global_pid)
        if group is not None:
            return group, global_pid
        thread = service.threads.get(global_pid)
        if thread is not None and thread.group.status is None and thread.group.tgid in service.groups:
            return thread.group, global_pid
        for parent in service.groups.values():
            child = parent.children.get(global_pid)
            if child is not None and child.status is not None:
                return child, global_pid
    return None


def members(group):
    with service.records_lock:
        return sorted((tid, thread) for tid, thread in service.threads.items() if thread.group is group)


def thread_of(group, tid):
    with service.records_lock:
        thread = service.threads.get(tid)
        return thread if thread is not None and thread.group is group else None


def state(thread):
    """R while running or handling the caller's call, S while in another call."""
    if thread is None:
        return "Z", "zombie"
    if thread.group.stopped:
        return "T", "stopped"
    if service.memory.waiting_call(thread) is not None:
        return "S", "sleeping"
    call = thread.call
    if call is None or call.done or call is getattr(caller, "call", None):
        return "R", "running"
    return "S", "sleeping"


class Memory:
    """Sizes of a process's address space, in bytes, and its map lines."""

    def __init__(self, group):
        self.group = group
        if hasattr(service.memory, "areas"):
            return self.recorded(service.memory.areas(group.tgid))
        with group.lock:
            space = group.space
            areas = [tuple(area) for area in space.areas]
            file_offsets = dict(space.file_offsets)
            stack_low = space.stack_low
        page = service.PAGE
        rows = []
        self.size = self.rss = self.text = self.data = self.anon = 0

        def dev_ino_for(path, shared=None):
            if shared and hasattr(shared[0], "key") and isinstance(shared[0].key, tuple):
                return shared[0].key
            if path and path.startswith("/") and not path.endswith(" (deleted)") and linux_files.fs is not None:
                st = linux_files.fs.lstat([p for p in path.split("/") if p])
                if st is not None:
                    return st.st_dev, st.st_ino
            return 0, 0

        for start, end, flags, path in group.images:
            perms = ("r" if flags & 4 else "-") + ("w" if flags & 2 else "-") + ("x" if flags & 1 else "-") + "p"
            size = end - start
            dev, ino = dev_ino_for(path)
            rows.append((start, end, perms, path, size, False, 0, dev, ino))
            self.size += size
            self.rss += size
            if flags & 1:
                self.text += size
            else:
                self.data += size
        for start, end, prot, backed, kind, name, shared in areas:
            perms = ("r" if prot & 1 else "-") + ("w" if prot & 2 else "-") + ("x" if prot & 4 else "-")
            perms += "s" if kind in (service.FILE_SHARED, service.SHARED) else "p"
            size = end - start
            backed = backed is True  # A LAZY area's pages are not counted.
            rss = size if backed else 0
            is_anon = kind == service.ANONYMOUS
            offset = shared[1] * page if shared else file_offsets.get(start, 0)
            dev, ino = dev_ino_for(name, shared) if not is_anon else (0, 0)
            rows.append((start, end, perms, name, rss, is_anon, offset, dev, ino))
            self.size += size
            if backed:
                self.rss += size
                if is_anon:
                    self.anon += size
                    self.data += size
        rows.append((service.VDSO, service.VDSO + page, "r-xp", "[vdso]", page, False, 0, 0, 0))
        self.stack = service.STACK_TOP - stack_low
        rows.append((stack_low, service.STACK_TOP, "rw-p", "[stack]", self.stack, True, 0, 0, 0))
        self.size += page + self.stack
        self.rss += page + self.stack
        self.anon += self.stack
        self.rows = sorted(rows)

    def recorded(self, areas):
        """The same from the guest supervisor's records, which hold the
        program, heap, stack and vDSO too."""
        self.size = self.rss = self.text = self.data = self.anon = self.stack = 0
        self.rows = []
        live = {}
        root = getattr(self.group.files, "chroot", ())
        for start, end, offset, flags, dev, ino, rss, name in areas:
            perms = "".join(c if flags & bit else "-" for c, bit in (("r", 1), ("w", 2), ("x", 4)))
            perms += "s" if flags & 8 else "p"
            size = end - start
            is_anon = not name.startswith("/") and name != "[vdso]"
            if ino and name not in live:
                try:
                    info = os.stat(name)
                    live[name] = info.st_dev, info.st_ino
                except OSError:
                    live[name] = None
            shown = below_root(name, root) if ino else name
            if ino and live[name] != (dev, ino):
                shown += " (deleted)"
            device = os.major(dev), os.minor(dev)
            self.rows.append((start, end, perms, shown, rss, is_anon, offset, device, ino))
            self.size += size
            self.rss += rss
            if name == "[stack]":
                self.stack += size
            elif flags & 4:
                self.text += size
            elif flags & 2 and not flags & 8:
                self.data += size
            if is_anon:
                self.anon += rss

    def maps(self):
        lines = []
        for start, end, perms, name, _, _, offset, dev, ino in self.rows:
            major, minor = dev if isinstance(dev, tuple) else (dev >> 8 & 0xFFF, dev & 0xFF)
            head = f"{start:08x}-{end:08x} {perms} {offset:08x} {major:02x}:{minor:02x} {ino}"
            lines.append(f"{head:<72} {name}".rstrip() if name else head)
        return "".join(line + "\n" for line in lines)

    def smaps(self):
        page = service.PAGE
        page_kb = page // 1024
        root = None
        call = getattr(caller, "call", None)
        if call is not None and call.tgid == self.group.tgid:
            root = call.root
        else:
            for _, thread in members(self.group):
                if thread.call is not None:
                    root = thread.call.root
                    break
        out = []
        for start, end, perms, name, rss, is_anon, offset, dev, ino in self.rows:
            major, minor = dev if isinstance(dev, tuple) else (dev >> 8 & 0xFFF, dev & 0xFF)
            head = f"{start:08x}-{end:08x} {perms} {offset:08x} {major:02x}:{minor:02x} {ino}"
            out.append((f"{head:<72} {name}".rstrip() if name else head) + "\n")
            size_kb = (end - start) // 1024
            rss_kb = rss // 1024
            shared = perms.endswith("s")
            if root is not None and hasattr(service.memory, "leaf") and not shared and "w" in perms and rss_kb:
                priv_dirty = sh_dirty = 0
                for va in range(start, end, page):
                    entry = service.memory.leaf(root, va)
                    if entry & 3 != 3 or not entry & service.USER:
                        continue
                    if entry & service.COW_WRITE:
                        sh_dirty += page_kb
                    else:
                        priv_dirty += page_kb
                rss_kb = priv_dirty + sh_dirty
                priv_clean = sh_clean = 0
            else:
                priv_dirty = rss_kb if (not shared and "w" in perms) else 0
                priv_clean = rss_kb - priv_dirty if not shared else 0
                sh_dirty = rss_kb if (shared and "w" in perms) else 0
                sh_clean = rss_kb - sh_dirty if shared else 0
            anon_kb = rss_kb if is_anon else 0
            for label, val in (
                ("Size", size_kb), ("KernelPageSize", page_kb), ("MMUPageSize", page_kb),
                ("Rss", rss_kb), ("Pss", rss_kb), ("Shared_Clean", sh_clean), ("Shared_Dirty", sh_dirty),
                ("Private_Clean", priv_clean), ("Private_Dirty", priv_dirty), ("Referenced", rss_kb),
                ("Anonymous", anon_kb), ("LazyFree", 0), ("AnonHugePages", 0), ("Swap", 0), ("Locked", 0),
            ):
                out.append(f"{label + ':':<16}{val:>8} kB\n")
        return "".join(out)


def signal_sets(group, thread):
    """(pending, shared pending, blocked, ignored, caught) as bit masks."""
    if hasattr(service.memory, "signal_sets"):
        return service.memory.signal_sets(thread.tid if thread else group.tgid)
    with service.records_lock:
        ignored = caught = 0
        for sig, action in group.actions.items():
            handler = service.SIGACTION.unpack(action)[0]
            if handler == service.SIG_IGN:
                ignored |= service.bit(sig)
            elif handler != service.SIG_DFL:
                caught |= service.bit(sig)
        pending = thread.signals.pending if thread else 0
        blocked = thread.signals.mask if thread else 0
        return pending, group.pending, blocked, ignored, caught


def comm(group, tid):
    thread = thread_of(group, tid) or thread_of(group, group.tgid)
    if thread:
        return os.fsdecode(thread.name)
    return os.path.basename(group.exe)[:15] if group.exe else ""


def stat_line(group, tid):
    thread = thread_of(group, tid)
    used = Memory(group)
    pending, shared, blocked, ignored, caught = signal_sets(group, thread)
    started = (group.start - service.BOOT) // (1_000_000_000 // HZ)
    tty = service.memory.terminal(group) if hasattr(service.memory, "terminal") else group.ctty
    pns = _caller_pidns() or group.ns.pid
    with service.records_lock:
        local_tid = pns.to_local(tid)
        local_ppid = pns.to_local(group.parent) if group.parent in service.groups else 0
        local_pgid = pns.to_local(group.pgid)
        local_sid = pns.to_local(group.sid)
        fg = pns.to_local(tty.foreground) if (tty and tty.sid == group.sid and tty.foreground > 0) else -1
    device, foreground = (tty.device if hasattr(tty, "device") else 136 << 8 | tty.number, fg) if tty and tty.sid == group.sid else (0, -1)
    fields = [local_tid, f"({comm(group, tid)})", state(thread)[0], local_ppid, local_pgid, local_sid, device, foreground,
              0x400040, 0, 0, 0, 0, 0, 0, 0, 0, 20, 0, len(members(group)), 0, started, used.size,
              used.rss // service.PAGE, limits_of(group)[5][0], 0, 0, 0, 0, 0, pending | shared, blocked,
              ignored, caught, 0, 0, 0, 17, 0, 0, 0, 0, 0, 0, 0, 0, service.BRK_BASE, 0, 0, 0, 0, 0]
    return " ".join(map(str, fields)) + "\n"


def statm(group):
    used = Memory(group)
    pages = [used.size, used.rss, 0, used.text, 0, used.data + used.stack, 0]
    return " ".join(str(n // service.PAGE) for n in pages) + "\n"


def status(group, tid):
    thread = thread_of(group, tid)
    used = Memory(group)
    pending, shared, blocked, ignored, caught = signal_sets(group, thread)
    letter, word = state(thread)
    with group.files.lock:
        fds = max(group.files.table, default=0) + 1
        umask = group.files.umask
    pns = _caller_pidns() or group.ns.pid
    user = group.ns.user
    with service.records_lock:
        local_tgid = pns.to_local(group.tgid)
        local_tid = pns.to_local(tid)
        local_ppid = pns.to_local(group.parent) if group.parent in service.groups else 0
        uids = "\t".join(str(user.view_uid(u)) for u in (group.ruid, group.euid, group.suid, group.fsuid))
        gids = "\t".join(str(user.view_gid(g)) for g in (group.rgid, group.egid, group.sgid, group.fsgid))
        supp = " ".join(str(user.view_gid(g)) for g in group.groups)
        eff, perm, inh = thread.caps if thread is not None else (0, 0, 0)

    def kb(n):
        return f"{n // 1024:8d} kB"
    rows = [("Name", comm(group, tid)), ("Umask", f"{umask:04o}"), ("State", f"{letter} ({word})"),
            ("Tgid", local_tgid), ("Ngid", 0), ("Pid", local_tid), ("PPid", local_ppid), ("TracerPid", 0),
            ("Uid", uids), ("Gid", gids), ("FDSize", max(64, (fds + 63) // 64 * 64)),
            ("Groups", supp), ("VmPeak", kb(used.size)), ("VmSize", kb(used.size)), ("VmLck", kb(0)),
            ("VmPin", kb(0)), ("VmHWM", kb(used.rss)), ("VmRSS", kb(used.rss)), ("RssAnon", kb(used.anon)),
            ("RssFile", kb(used.rss - used.anon)), ("RssShmem", kb(0)), ("VmData", kb(used.data)),
            ("VmStk", kb(used.stack)), ("VmExe", kb(used.text)), ("VmLib", kb(0)), ("VmPTE", kb(0)),
            ("VmSwap", kb(0)), ("Threads", len(members(group))),
            ("SigQ", f"0/{limits_of(group)[11][0]}"), ("SigPnd", f"{pending:016x}"), ("ShdPnd", f"{shared:016x}"),
            ("SigBlk", f"{blocked:016x}"), ("SigIgn", f"{ignored:016x}"), ("SigCgt", f"{caught:016x}"),
            ("CapInh", f"{inh:016x}"), ("CapPrm", f"{perm:016x}"), ("CapEff", f"{eff:016x}"),
            ("CapBnd", f"{service.ALL_CAPS:016x}"), ("CapAmb", "0" * 16),
            ("NoNewPrivs", int(bool(thread and thread.no_new_privs))), ("Seccomp", thread.seccomp_mode if thread else 0),
            ("Seccomp_filters", len(thread.seccomp_filters) if thread else 0),
            ("Cpus_allowed", 1), ("Cpus_allowed_list", 0), ("Mems_allowed", 1), ("Mems_allowed_list", 0),
            ("voluntary_ctxt_switches", 0), ("nonvoluntary_ctxt_switches", 0)]
    return "".join(f"{name}:\t{value}\n" for name, value in rows)


def limits_of(group):
    """In the guest the supervisor keeps them."""
    if hasattr(service.memory, "limits"):
        return service.memory.limits(group.tgid)
    with service.records_lock:
        return dict(group.limits)


def limits(group):
    def shown(value):
        return "unlimited" if value == service.RLIM_INFINITY else str(value)
    values = limits_of(group)
    lines = [f"{'Limit':<25} {'Soft Limit':<20} {'Hard Limit':<20} {'Units':<10}"]
    for resource, (name, units) in enumerate(LIMIT_NAMES):
        soft, hard = values[resource]
        lines.append(f"{name:<25} {shown(soft):<20} {shown(hard):<20} {units:<10}")
    return "".join(line.rstrip() + "\n" for line in lines)


def fd_target(description, mount_gen=None):
    """(what readlink shows, guest path to follow or None)."""
    if description.path is not None:
        if description.virtual is not None:
            return description.path, description.path
        if description.path.endswith(" (deleted)"):
            return description.path, None
        deleted = False
        try:
            if description.image_file is not None:
                deleted = description.image_file.stat().st_nlink == 0
            elif description.host >= 0:
                deleted = os.fstat(description.host).st_nlink == 0
        except OSError:
            pass
        if deleted:
            return description.path + " (deleted)", None
        if description.mount_gen is not None and mount_gen is not None and description.mount_gen != mount_gen:
            return description.path, None
        return description.path, description.path
    if description.anon:
        if hasattr(description.anon, "label"):
            return description.anon.label, None
        return f"anon_inode:{description.anon.kind}", None
    try:
        info = os.fstat(description.host)
    except OSError:
        return "anon_inode:[file]", None
    if stat.S_ISFIFO(info.st_mode):
        return f"pipe:[{info.st_ino}]", None
    if stat.S_ISSOCK(info.st_mode):
        return f"socket:[{info.st_ino}]", None
    if stat.S_ISCHR(info.st_mode):
        return "/dev/console", None
    return "anon_inode:[file]", None


def descriptors(group):
    with group.files.lock:
        return {fd: description for fd, (description, _) in group.files.table.items()}


def guest_fds(group):
    """Descriptors the guest VFS holds for group: fd -> readlink target."""
    if hasattr(service.memory, "guest_fds"):
        return service.memory.guest_fds(group.tgid)
    client = linux_files.descriptor_client
    if not client or not group.files.group:
        return {}
    return client.guest_fds(group.files.group)


def fd_numbers(group):
    return sorted(set(descriptors(group)) | set(guest_fds(group)))


def fd_link(group, fd):
    def make(parts):
        description = descriptors(group).get(fd)
        if description is None:
            # A path follows to the file. Anonymous inodes do not.
            target = guest_fds(group).get(fd)
            if target is None:
                return None
            # Read and followed relative to the process's root.
            if target.startswith("/"):
                target = below_root(target, getattr(group.files, "chroot", ()))
            return Node(parts, LINK, target=target, path=target if target.startswith("/") else None)
        table = linux_files.mounts_of(group.files, group.ns)
        mount_gen = table.generation if table is not None else None
        target, path = fd_target(description, mount_gen=mount_gen)
        root = getattr(group.files, "chroot", ())
        if isinstance(target, str) and target.startswith("/"):
            target = below_root(target, root)
        if isinstance(path, str) and path.startswith("/"):
            path = below_root(path, root)
        return Node(parts, LINK, target=target, path=path, description=description)
    return make


def below_root(path, root):
    """path as a process chrooted to root (components) names it, as Linux
    shows /proc links to their reader."""
    if not root:
        return path
    prefix = "/" + "/".join(root)
    if path == prefix:
        return "/"
    return path[len(prefix):] if path.startswith(prefix + "/") else path


def mount_id(group, path):
    """The VFS's ID of the mount path lies on, as fdinfo's mnt_id gives it.
    systemd compares a directory's with its parent's to find mount points."""
    table = linux_files.mounts_of(group.files, group.ns)
    ids = getattr(table, "mount_ids", None)
    if not ids or not path or not path.startswith("/"):
        return 1
    parts = tuple(p for p in path.split("/") if p)
    for i in range(len(parts), -1, -1):
        if parts[:i] in ids:
            return ids[parts[:i]]
    return 0  # Below no mount: unlike every mount's ID


def fdinfo(group, fd):
    def contents():
        description = descriptors(group).get(fd)
        if description is None:
            # A descriptor the guest VFS holds.
            target = guest_fds(group).get(fd)
            if target is None:
                return ""
            return f"pos:\t0\nflags:\t0000000\nmnt_id:\t{mount_id(group, target)}\n"
        try:
            position = os.lseek(description.host, 0, os.SEEK_CUR)
        except OSError:
            position = 0
        with group.files.lock:
            cloexec = group.files.table.get(fd, [None, False])[1]
        flags = description.flags | (0o2000000 if cloexec else 0)
        out = f"pos:\t{position}\nflags:\t{flags:07o}\nmnt_id:\t{mount_id(group, description.path)}\n"
        if description.anon is not None and hasattr(description.anon, "interests"):
            with description.anon.lock:
                for (tfd, _), interest in description.anon.interests.items():
                    out += f"tfd:\t{tfd} events:\t{interest.events:x} data:\t{interest.data:x}\n"
        return out
    return text(contents)


def strings(items):
    return lambda parts: Node(parts, FILE, content=lambda: b"".join(item + b"\0" for item in items))


class ProcWritableFile:
    """Open handle for writable /proc files such as /proc/<pid>/oom_score_adj."""
    is_dir = False

    def __init__(self, node):
        self.node = node
        self.position = 0
        self._lock = threading.Lock()

    def read(self, count, offset=None):
        data = self.node.content()
        with self._lock:
            pos = self.position if offset is None else offset
            chunk = data[pos:pos + count]
            if offset is None:
                self.position = pos + len(chunk)
        return chunk

    def write(self, data, offset=None, append=False):
        return self.node.writer(data)

    def lseek(self, offset, whence):
        with self._lock:
            if whence == 0:
                target = offset
            elif whence == 1:
                target = self.position + offset
            elif whence == 2:
                target = len(self.node.content()) + offset
            else:
                return -22
            if target < 0:
                return -22
            self.position = target
            return target

    def stat(self):
        return self.node.stat()

    def truncate(self, length):
        return 0

    def dup_handle(self):
        return ProcWritableFile(self.node)

    def close(self):
        pass


def oom_score_adj_node(group):
    def write_oom(data):
        try:
            val = int(data.split(b"\0", 1)[0].decode("ascii").strip())
        except (UnicodeDecodeError, ValueError):
            return -22
        if not -1000 <= val <= 1000:
            return -22
        group.oom_score_adj = val
        return len(data)
    return lambda parts: Node(
        parts, WRITABLE_FILE,
        content=lambda: f"{group.oom_score_adj}\n".encode(),
        writer=write_oom,
    )


def comm_node(group, tid):
    """A thread's name, which its own process may set, as pthread_setname_np
    does for other threads."""
    def write_comm(data):
        thread = thread_of(group, tid)
        if thread is None:
            return -3
        if _caller_group() is not group:
            return -22
        thread.name = bytes(data[:15]).split(b"\0")[0]
        return len(data)
    return lambda parts: Node(parts, WRITABLE_FILE, content=lambda: os.fsencode(comm(group, tid) + "\n"),
                              writer=write_comm)


def id_map_node(group, is_gid=False):
    def write_map(data):
        target_user = group.ns.user
        parent_user = target_user.parent
        if parent_user is None:
            return -1  # EPERM: cannot remap root user namespace.
        call = getattr(caller, "call", None)
        if call is None:
            return -1
        with service.records_lock:
            writer_thread = service.threads.get(call.tid)
            if writer_thread is None:
                return -1
            writer_group = writer_thread.group
            cap = service.CAP_SETGID if is_gid else service.CAP_SETUID
            # Privileged if writer holds CAP_SETUID/CAP_SETGID in parent_user
            # (or an ancestor of parent_user), or is global root.
            writer_priv = (
                writer_group.euid == 0 or (
                    writer_group.ns.user.is_ancestor_of(parent_user)
                    and service.has_cap(writer_thread, cap)
                )
            )
            writer_id = (parent_user.from_global_gid(writer_group.egid) if is_gid
                         else parent_user.from_global_uid(writer_group.euid))
        if writer_id is None and not writer_priv:
            return -1
        return target_user.write_map(
            data, is_gid=is_gid, writer_privileged=writer_priv,
            writer_id=writer_id if writer_id is not None else 0,
        )
    return lambda parts: Node(
        parts, WRITABLE_FILE,
        content=lambda: group.ns.user.format_map(is_gid=is_gid).encode(),
        writer=write_map,
    )


def setgroups_node(group):
    return lambda parts: Node(
        parts, WRITABLE_FILE,
        content=lambda: (group.ns.user.setgroups + "\n").encode(),
        writer=lambda data: group.ns.user.write_setgroups(data),
    )


def ns_link(group, kind, tid=None):
    def make(parts):
        ns_proxy = group.ns
        if tid is not None:
            with service.records_lock:
                thread = service.threads.get(tid)
                if thread is not None and thread.ns is not None:
                    ns_proxy = thread.ns
        ns_obj = getattr(ns_proxy, kind, None) if ns_proxy is not None else None
        if ns_obj is None:
            return None
        handle = linux_ns.NsHandle(kind, ns_obj)
        return Node(parts, LINK, target=handle.label, path=None, ns_handle=handle)
    return make


def _mount_type_and_source(mp, fs_obj):
    raw_fs = fs_obj.fs if hasattr(fs_obj, "fs") and fs_obj.__class__.__name__ == "ReadOnlyFS" else fs_obj
    if getattr(raw_fs, "mount_type", None):
        return raw_fs.mount_type
    cls_name = raw_fs.__class__.__name__
    if cls_name == "VfsOverlayFS":
        return "overlay", "overlay"
    if cls_name == "NsFileFS":
        return "nsfs", "nsfs"
    if isinstance(raw_fs, linux_tmpfs.Cgroup2FS):
        return "cgroup2", "cgroup2"
    if isinstance(raw_fs, linux_tmpfs.TmpFS):
        magic = getattr(raw_fs, "magic", linux_tmpfs.TMPFS_MAGIC)
        if magic == linux_tmpfs.SYSFS_MAGIC:
            return "sysfs", "sysfs"
        if magic == linux_tmpfs.MQUEUE_MAGIC:
            return "mqueue", "mqueue"
        return "tmpfs", "tmpfs"
    return "ext4", "/dev/root"


def format_mounts(group):
    table = linux_files.mounts_of(group.files, group.ns)
    if table is None or not table.mounts:
        return MOUNTS
    lines = []
    for mp, fs_obj in sorted(table.mounts.items()):
        target = "/" + "/".join(mp)
        fstype, src = _mount_type_and_source(mp, fs_obj)
        opts = "ro" if fs_obj.read_only else "rw"
        lines.append(f"{src} {target} {fstype} {opts} 0 0\n")
    lines.append("proc /proc proc rw,nosuid,nodev,noexec 0 0\n")
    lines.append("devpts /dev/pts devpts rw,nosuid,noexec,relatime,mode=620,ptmxmode=000 0 0\n")
    return "".join(lines)


def format_mountinfo(group):
    table = linux_files.mounts_of(group.files, group.ns)
    if table is None or not table.mounts:
        return MOUNTINFO
    ids = getattr(table, "mount_ids", None)
    if ids:
        return vfs_mountinfo(table, ids)
    lines = []
    mnt_id = 1
    for mp, fs_obj in sorted(table.mounts.items()):
        target = "/" + "/".join(mp)
        parent_id = 0 if not mp else 1
        fstype, src = _mount_type_and_source(mp, fs_obj)
        opts = "ro" if fs_obj.read_only else "rw"
        maj, minor = 0, mnt_id
        try:
            st = fs_obj.lstat([])
            if st is not None and getattr(st, "st_dev", None) is not None:
                maj, minor = linux_files.linux_major_minor(st.st_dev)
        except Exception:
            pass
        lines.append(f"{mnt_id} {parent_id} {maj}:{minor} / {target} {opts} - {fstype} {src} {opts}\n")
        mnt_id += 1
    lines.append(f"{mnt_id} 1 0:22 / /proc rw,nosuid,nodev,noexec - proc proc rw\n")
    mnt_id += 1
    lines.append(f"{mnt_id} 1 0:14 / /dev/pts rw,nosuid,noexec - devpts devpts rw,mode=620,ptmxmode=000\n")
    return "".join(lines)


def vfs_mountinfo(table, ids):
    """mountinfo for a namespace the guest VFS owns, with its mount IDs."""
    lines = []
    for mp in sorted(ids, key=lambda m: (len(m), m)):
        parent = next((ids[mp[:i]] for i in range(len(mp) - 1, -1, -1) if mp[:i] in ids), ids[mp])
        target = "/" + "/".join(mp)
        if mp in table.proc_mounts:
            lines.append(f"{ids[mp]} {parent} 0:22 / {target} rw,nosuid,nodev,noexec - proc proc rw\n")
            continue
        fs_obj = table.mounts.get(mp)
        if fs_obj is None:
            continue
        fstype, src = _mount_type_and_source(mp, fs_obj)
        opts = "ro" if fs_obj.read_only else "rw"
        maj, minor = 0, ids[mp]
        try:
            st = fs_obj.lstat([])
            if st is not None and getattr(st, "st_dev", None) is not None:
                maj, minor = linux_files.linux_major_minor(st.st_dev)
        except Exception:
            pass
        lines.append(f"{ids[mp]} {parent} {maj}:{minor} / {target} {opts} - {fstype} {src} {opts}\n")
    return "".join(lines)


def _wchan(tid):
    with service.records_lock:
        t = service.threads.get(tid)
        if t is None:
            return "0"
        number = t.call.number if t.call is not None else service.memory.waiting_call(t)
    return "0" if number is None else service.NAMES.get(number, f"sys_{number}")


def thread_files(group, tid, *, include_task=False):
    """A process's or thread's own directory."""
    def children():
        entries = {
            "cmdline": strings(group.argv), "environ": strings(group.envp),
            "auxv": lambda parts: Node(parts, FILE, content=lambda: group.auxv),
            "oom_score": text(lambda: "0\n"),
            "oom_score_adj": oom_score_adj_node(group),
            "uid_map": id_map_node(group, is_gid=False),
            "gid_map": id_map_node(group, is_gid=True),
            "setgroups": setgroups_node(group),
            "comm": comm_node(group, tid), "stat": text(lambda: stat_line(group, tid)),
            "wchan": text(lambda: _wchan(tid)),
            "statm": text(lambda: statm(group)), "status": text(lambda: status(group, tid)),
            **({"net": guest_net_dir(group, tid)} if hasattr(service.memory, "sockets") else {}),
            "limits": text(lambda: limits(group)), "maps": text(lambda: Memory(group).maps()),
            "smaps": text(lambda: Memory(group).smaps()),
            "mounts": text(lambda: format_mounts(group)), "mountinfo": text(lambda: format_mountinfo(group)),
            "cgroup": text(lambda: "0::/\n"),
            "exe": (lambda parts: Node(parts, LINK, target=group.exe, path=None, description=group.exe_desc)) if group.exe_desc is not None else link(group.exe),
            "cwd": link(group.files.cwd), "root": link(group.files.chroot_path()),
            "ns": lambda parts: Node(parts, DIR, children=lambda: {
                kind: ns_link(group, kind, tid)
                for kind in ("mnt", "uts", "ipc", "net", "user", "pid", "pid_for_children", "cgroup")
                if not linux_ns.NS_FLAGS[kind] & group.ns.fixed_flags}),
            "fd": lambda parts: Node(parts, DIR, children=lambda: {
                str(fd): fd_link(group, fd) for fd in fd_numbers(group)}),
            "fdinfo": lambda parts: Node(parts, DIR, children=lambda: {
                str(fd): fdinfo(group, fd) for fd in fd_numbers(group)}),
        }
        # /proc/<pid>/task/<tid> never contains another task directory,
        # including when the thread is the group leader.
        if include_task:
            pns = _caller_pidns() or group.ns.pid
            entries["task"] = lambda parts: Node(parts, DIR, children=lambda: {
                str(pns.to_local(t)): lambda p, t=t: Node(p, DIR, children=thread_files(group, t))
                for t, _ in members(group) if pns.to_local(t) > 0})
        return entries
    return children


def pid_dir(pid):
    def make(parts):
        found = process(pid)
        if found is None:
            return None
        group, tid = found
        return Node(parts, DIR, children=thread_files(group, tid, include_task=True))
    return make


# System-wide files.

def uptime_seconds():
    return (time.monotonic_ns() - service.BOOT) / 1e9


def used_memory():
    if hasattr(service.memory, "used_memory"):
        return service.memory.used_memory()
    with service.records_lock:
        groups = list(service.groups.values())
    return sum(Memory(group).rss for group in groups)


def meminfo():
    total = service.WINDOW_SIZE // 1024
    free = max(0, total - used_memory() // 1024)
    rows = [("MemTotal", total), ("MemFree", free), ("MemAvailable", free), ("Buffers", 0), ("Cached", 0),
            ("SwapCached", 0), ("Active", 0), ("Inactive", 0), ("SwapTotal", 0), ("SwapFree", 0),
            ("Dirty", 0), ("Shmem", 0), ("Slab", 0), ("CommitLimit", total), ("Committed_AS", total - free)]
    return "".join(f"{name + ':':<16}{value:>8} kB\n" for name, value in rows)


def loadavg():
    with service.records_lock:
        count, last = len(service.threads), max(service.threads, default=0)
    return f"0.00 0.00 0.00 1/{count} {last}\n"


def system_stat():
    idle = int(uptime_seconds() * HZ)
    cpu = f"0 0 0 {idle} 0 0 0 0 0 0"
    with service.records_lock:
        last = max(service.threads, default=0)
    ncpus = len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else 1
    per_cpu = "".join(f"cpu{i} {cpu}\n" for i in range(ncpus))
    return (f"cpu  {cpu}\n{per_cpu}intr 0\nctxt 0\nbtime {int(BOOT_WALL)}\n"
            f"processes {last}\nprocs_running 1\nprocs_blocked 0\nsoftirq 0 0 0 0 0 0 0 0 0 0 0\n")


def cpuinfo():
    features = " ".join(name for bit, name in enumerate(HWCAP_NAMES) if service.linux_exec.HWCAP >> bit & 1)
    ncpus = len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else 1
    return "".join(
        f"processor\t: {i}\nBogoMIPS\t: 48.00\nFeatures\t: {features}\nCPU implementer\t: 0x61\n"
        "CPU architecture: 8\nCPU variant\t: 0x0\nCPU part\t: 0x000\nCPU revision\t: 0\n\n"
        for i in range(ncpus)
    )


def _caller_netns():
    call = getattr(caller, "call", None)
    if call is not None and service is not None:
        with service.records_lock:
            thread = service.threads.get(getattr(call, "tid", None))
            group = service.groups.get(call.tgid)
        # Each thread may be in a network namespace of its own.
        owner = thread if thread is not None and getattr(thread, "ns", None) is not None else group
        if owner is not None and owner.ns is not None:
            return owner.ns.net
    return None


def net_dev():
    netns = _caller_netns()
    lines = [
        "Inter-|   Receive                                                |  Transmit\n",
        " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n",
    ]
    for item in service.linux_net._all_interfaces(loopback_only=bool(netns and netns.loopback_only), netns=netns):
        ifname = item[1].decode("ascii", errors="replace")
        lines.append(f"{ifname:>6}:       0       0    0    0    0     0          0         0        0       0    0    0    0     0       0          0\n")
    return "".join(lines)


def net_route(netns=None):
    netns = netns or _caller_netns()
    lines = ["Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"]
    ifaces = service.linux_net._all_interfaces(loopback_only=bool(netns and netns.loopback_only), netns=netns)
    by_idx = {item[0]: (item[1].decode("ascii", errors="replace"), item[3]) for item in ifaces}
    if netns is not None:
        for r in linux_vnet.list_routes(netns, family=linux_vnet.AF_INET):
            ifname, mtu = by_idx.get(r.oif, ("lo", 1500))
            mask_int = ((0xFFFFFFFF << (32 - r.dst_len)) & 0xFFFFFFFF) if r.dst_len else 0
            dst_le = struct.unpack("<I", r.dst[:4])[0]
            gw_le = struct.unpack("<I", r.gateway[:4])[0] if r.gateway else 0
            mask_le = struct.unpack("<I", struct.pack("!I", mask_int))[0]
            flags = 0x0003 if r.gateway else 0x0001  # RTF_UP | (RTF_GATEWAY)
            lines.append(f"{ifname}\t{dst_le:08X}\t{gw_le:08X}\t{flags:04X}\t0\t0\t{r.priority}\t{mask_le:08X}\t{mtu}\t0\t0\n")
    if netns is None or linux_vnet.is_root_netns(netns):
        host_ifaces = service.linux_net.host_interfaces()
        default_route = service.linux_net.host_default_route(host_ifaces)
        if default_route is not None:
            _, d_name, d_gw, _ = default_route
            d_ifname = d_name.decode("ascii", errors="replace")
            gw_le = struct.unpack("<I", d_gw)[0]
            lines.append(f"{d_ifname}\t00000000\t{gw_le:08X}\t0003\t0\t0\t0\t00000000\t1500\t0\t0\n")
        for index, name, addrs in host_ifaces:
            ifname = name.decode("ascii", errors="replace")
            for fam, ip4, prefix in addrs:
                if fam != linux_vnet.AF_INET:
                    continue
                ip_int = struct.unpack("!I", ip4)[0]
                mask_int = ((0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF) if prefix else 0
                dst_le = struct.unpack("<I", struct.pack("!I", ip_int & mask_int))[0]
                mask_le = struct.unpack("<I", struct.pack("!I", mask_int))[0]
                lines.append(f"{ifname}\t{dst_le:08X}\t00000000\t0001\t0\t0\t0\t{mask_le:08X}\t1500\t0\t0\n")
    return "".join(lines)


def _open_sockets():
    netns = _caller_netns()
    seen = set()
    found = []
    with service.records_lock:
        groups = list(service.groups.values())
    for group in groups:
        for desc in descriptors(group).values():
            if desc.net is not None and id(desc) not in seen:
                if netns is not None and desc.net.netns is not None and desc.net.netns is not netns:
                    continue
                seen.add(id(desc))
                found.append((desc, desc.net))
    return found


def net_unix():
    ln = service.linux_net
    lines = ["Num       RefCount Protocol Flags    Type St Inode Path\n"]
    for idx, (desc, net) in enumerate(_open_sockets()):
        if net.domain != ln.AF_UNIX:
            continue
        try:
            ino = os.fstat(desc.host).st_ino if desc.host >= 0 else 0
        except OSError:
            ino = 0
        st = 1 if net.listening else 3
        path = ""
        if net.name:
            path = ("@" + net.name[1:].decode("utf-8", errors="replace")) if net.name[:1] == b"\0" else net.name.decode("utf-8", errors="replace")
        lines.append(f"{idx:016x}: 00000002 00000000 {0x10000 if net.listening else 0:08x} {net.kind:04x} {st:02x} {ino} {path}\n")
    return "".join(lines)


def net_inet(family, kind):
    ln = service.linux_net
    header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
    lines = [header]
    import socket as _sock
    slot = 0
    for desc, net in _open_sockets():
        if net.domain != family or net.kind != kind or desc.host < 0:
            continue
        try:
            s = _sock.fromfd(desc.host, ln.HOST_FAMILIES[family], ln.HOST_TYPES[kind])
            try:
                laddr = s.getsockname()
                try:
                    raddr = s.getpeername()
                except OSError:
                    raddr = ("::" if family == ln.AF_INET6 else "0.0.0.0", 0)
            finally:
                s.close()
            ino = os.fstat(desc.host).st_ino
        except OSError:
            continue
        if family == ln.AF_INET:
            lip = struct.unpack("<I", _sock.inet_pton(_sock.AF_INET, laddr[0]))[0]
            rip = struct.unpack("<I", _sock.inet_pton(_sock.AF_INET, raddr[0]))[0]
            lstr = f"{lip:08X}:{laddr[1]:04X}"
            rstr = f"{rip:08X}:{raddr[1]:04X}"
        else:
            lw = struct.unpack("<4I", _sock.inet_pton(_sock.AF_INET6, laddr[0]))
            rw = struct.unpack("<4I", _sock.inet_pton(_sock.AF_INET6, raddr[0]))
            lstr = f"{lw[0]:08X}{lw[1]:08X}{lw[2]:08X}{lw[3]:08X}:{laddr[1]:04X}"
            rstr = f"{rw[0]:08X}{rw[1]:08X}{rw[2]:08X}{rw[3]:08X}:{raddr[1]:04X}"
        st = 0x0A if net.listening else (0x01 if raddr[1] else 0x07)
        lines.append(f"{slot:4d}: {lstr} {rstr} {st:02X} 00000000:00000000 00:00000000 00000000     0        0 {ino} 1 0\n")
        slot += 1
    return "".join(lines)


def net_dir():
    return directory({
        "dev": text(net_dev),
        "route": text(net_route),
        "unix": text(net_unix),
        "tcp": text(lambda: net_inet(service.linux_net.AF_INET, service.linux_net.SOCK_STREAM)),
        "tcp6": text(lambda: net_inet(service.linux_net.AF_INET6, service.linux_net.SOCK_STREAM)),
        "udp": text(lambda: net_inet(service.linux_net.AF_INET, service.linux_net.SOCK_DGRAM)),
        "udp6": text(lambda: net_inet(service.linux_net.AF_INET6, service.linux_net.SOCK_DGRAM)),
        # iptables-save and ip6tables-save list what to dump from these.
        "ip_tables_names": text(lambda: "".join(f"{name}\n" for name in linux_netfilter.TABLES)),
        "ip6_tables_names": text(lambda: "".join(f"{name}\n" for name in linux_netfilter.TABLES)),
    })


def guest_net_dir(group, tid):
    """/proc/net without the host service, of a thread's namespace: the
    interfaces are vnet's, and the guest VFS has the sockets."""
    def netns():
        thread = service.threads.get(tid)
        return (thread.ns if thread is not None else group.ns).net

    zeros = " ".join(f"{0:>{width}}" for width in (7, 7, 4, 4, 4, 5, 10, 9))
    sent = " ".join(f"{0:>{width}}" for width in (8, 7, 4, 4, 4, 5, 7, 10))
    tail = "st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"

    def inet(wide, datagram=None):
        local, remote = "local_address", "remote_address" if wide else "rem_address  "
        extra = "" if datagram is None else " ref pointer drops"

        def address(raw, port):
            return "".join(f"{word:08X}" for word in struct.unpack("<4I" if wide else "<I12x", raw)) + f":{port:04X}"

        def rows():
            found = service.memory.internet_sockets(netns()) if datagram is not False else []
            slot = 0
            for ino, flags, state, uid, rx, tx, port, peer_port, here, peer in found:
                if flags != bool(datagram) | wide << 1:
                    continue
                yield (f"{slot:4d}: {address(here, port)} {address(peer, peer_port)} {state:02X} {tx:08X}:{rx:08X}"
                       f" 00:00000000 00000000 {uid:5d}        0 {ino} 2 {0:016x}{' 0' if datagram else ''}\n")
                slot += 1

        return text(lambda: f"  sl  {local:<{38 if wide else 13}} {remote:<{38 if wide else 13}}{tail}{extra}\n"
                            + "".join(rows()))

    def unix():
        def path(name):
            # A path ends with a NUL. An abstract name's become at signs.
            shown = name.replace(b"\0", b"@") if name.startswith(b"\0") else name.rstrip(b"\0")
            return " " + os.fsdecode(shown) if shown else ""

        rows = (f"{0:016x}: {refs + 1:08X} 00000000 {flags:08X} {kind:04X} {state:02X} {ino:5d}{path(name)}\n"
                for ino, kind, refs, state, flags, name in service.memory.sockets(netns()))
        return "Num       RefCount Protocol Flags    Type St Inode Path\n" + "".join(rows)

    return directory({
        "dev": text(lambda: (
            "Inter-|   Receive                                                |  Transmit\n"
            " face |bytes    packets errs drop fifo frame compressed multicast"
            "|bytes    packets errs drop fifo colls carrier compressed\n"
            + "".join(f"{link.name:>6}: {zeros} {sent}\n" for link in linux_vnet.list_links(netns())))),
        "route": text(lambda: "".join(f"{line:<127}\n" for line in net_route(netns()).splitlines())),
        "arp": text(lambda: "IP address       HW type     Flags       HW address            Mask     Device\n"),
        "unix": text(unix),
        "tcp": inet(False), "tcp6": inet(True),
        "udp": inet(False, True), "udp6": inet(True, True),
        "raw": inet(False, False), "raw6": inet(True, False),
    })


_global_sysctls = {}


def _global_sysctl(key, default="0"):
    def make(parts):
        def read_val():
            return (_global_sysctls.get(key, default) + "\n").encode()

        def write_val(data):
            try:
                _global_sysctls[key] = data.decode("ascii").strip()
            except UnicodeDecodeError:
                return -22
            return len(data)
        return Node(parts, WRITABLE_FILE, content=read_val, writer=write_val)
    return make


def _sysctl_file(key, default="0"):
    def make(parts):
        def read_val():
            netns = _caller_netns()
            val = linux_vnet.get_sysctl(netns, key) if netns is not None else None
            return ((default if val is None else val) + "\n").encode()

        def write_val(data):
            netns = _caller_netns()
            if netns is not None:
                if not netns.managed:
                    return -1  # EPERM
                try:
                    text_val = data.decode("ascii").strip()
                except UnicodeDecodeError:
                    return -22  # EINVAL
                linux_vnet.set_sysctl(netns, key, text_val)
            return len(data)
        return Node(parts, WRITABLE_FILE, content=read_val, writer=write_val)
    return make


def _sysctl_iface_dir(prefix, ifname):
    def make(parts):
        fixed = {
            "forwarding": _sysctl_file(f"{prefix}/{ifname}/forwarding", "1"),
            "disable_ipv6": _sysctl_file(f"{prefix}/{ifname}/disable_ipv6", "0"),
            "route_localnet": _sysctl_file(f"{prefix}/{ifname}/route_localnet", "0"),
            "rp_filter": _sysctl_file(f"{prefix}/{ifname}/rp_filter", "0"),
            "accept_ra": _sysctl_file(f"{prefix}/{ifname}/accept_ra", "0"),
            "autoconf": _sysctl_file(f"{prefix}/{ifname}/autoconf", "0"),
        }
        return Node(parts, DIR, children=lambda: Children(fixed, lambda name: _sysctl_file(f"{prefix}/{ifname}/{name}", "0")))
    return make


def _sysctl_conf_dir(prefix):
    def make(parts):
        def get_children():
            netns = _caller_netns()
            names = ["all", "default", "lo"]
            if netns is not None:
                for lk in linux_vnet.list_links(netns):
                    if lk.name not in names:
                        names.append(lk.name)
            listed = {n: _sysctl_iface_dir(prefix, n) for n in names}
            return Children(listed, lambda n: _sysctl_iface_dir(prefix, n))
        return Node(parts, DIR, children=get_children)
    return make


def _sys_net_dir():
    return directory({
        "core": directory({
            "somaxconn": _sysctl_file("core/somaxconn", "4096"),
        }),
        "ipv4": directory({
            "ip_forward": _sysctl_file("ipv4/ip_forward", "1"),
            "ip_unprivileged_port_start": _sysctl_file("ipv4/ip_unprivileged_port_start", "1024"),
            "ping_group_range": _sysctl_file("ipv4/ping_group_range", "0\t2147483647"),
            "conf": _sysctl_conf_dir("ipv4/conf"),
        }),
        "ipv6": directory({
            "conf": _sysctl_conf_dir("ipv6/conf"),
        }),
        "bridge": directory({
            "bridge-nf-call-iptables": _sysctl_file("bridge/bridge-nf-call-iptables", "1"),
            "bridge-nf-call-ip6tables": _sysctl_file("bridge/bridge-nf-call-ip6tables", "1"),
        }),
        "netfilter": directory({
            "nf_conntrack_max": _sysctl_file("netfilter/nf_conntrack_max", "131072"),
            "nf_conntrack_tcp_timeout_established": _sysctl_file("netfilter/nf_conntrack_tcp_timeout_established", "86400"),
            "nf_conntrack_tcp_timeout_close_wait": _sysctl_file("netfilter/nf_conntrack_tcp_timeout_close_wait", "3600"),
        }),
    })


def _caller_uts():
    group = _caller_group()
    if group is None or group.ns is None:
        return None
    thread = service.threads.get(caller.call.tid)
    return (thread.ns if thread is not None else group.ns).uts


def _uts_file(field, default):
    """Resolve the calling thread's view even for an inherited descriptor."""
    def read_name():
        uts = _caller_uts()
        value = getattr(uts.read(), field) if uts is not None else None
        return ((value or default) + "\n").encode("utf-8", errors="surrogateescape")

    def write_name(data):
        uts = _caller_uts()
        thread = service.threads.get(caller.call.tid) if uts is not None else None
        if thread is None or not uts.managed or not service.has_sys_admin(thread):
            return -1
        value = bytes(data).split(b"\0")[0].split(b"\n")[0][:64]
        uts.set_name(field, value.decode("utf-8", errors="surrogateescape"))
        return len(data)
    return lambda parts: Node(parts, WRITABLE_FILE, writer=write_name, content=read_name)


def top():
    me, thread = caller_ids()
    with service.records_lock:
        call = getattr(caller, "call", None)
        caller_group = service.groups.get(call.tgid) if call else None
        pns = caller_group.ns.pid if (caller_group and caller_group.ns) else None
        raw_pids = set(service.groups)
        for parent in service.groups.values():
            for pid, child in parent.children.items():
                if child.status is not None:
                    raw_pids.add(pid)
        if pns is not None:
            pids = sorted(lp for gp in raw_pids if (lp := pns.to_local(gp)) > 0)
        else:
            pids = sorted(raw_pids)
    children = {str(pid): pid_dir(pid) for pid in pids}
    children.update({
        "self": link(str(me)), "thread-self": link(f"{me}/task/{thread}"),
        "meminfo": text(meminfo), "uptime": text(lambda: f"{uptime_seconds():.2f} 0.00\n"),
        "loadavg": text(loadavg), "stat": text(system_stat), "cpuinfo": text(cpuinfo),
        "locks": text(linux_locks.format_proc_locks),
        "net": link("self/net") if hasattr(service.memory, "sockets") else net_dir(),
        "version": text(lambda: f"Linux version {RELEASE} (nano@{HOSTNAME}) {VERSION}\n"),
        "devices": text(lambda: (
            "Character devices:\n"
            "  1 mem\n"
            "  4 /dev/vc/0\n"
            "  4 tty\n"
            "  5 /dev/tty\n"
            "  5 /dev/console\n"
            "  5 /dev/ptmx\n"
            " 10 misc\n"
            "128 ptm\n"
            "136 pts\n\n"
            "Block devices:\n"
            "  1 ramdisk\n"
            "  7 loop\n"
            "  8 sd\n"
        )),
        "filesystems": text(lambda: "\text4\nnodev\tproc\nnodev\ttmpfs\nnodev\toverlay\nnodev\tsysfs\nnodev\tcgroup2\nnodev\tdevpts\nnodev\tmqueue\n"), "mounts": link("self/mounts"),
        "sys": directory({
            "kernel": directory({
                "hostname": _uts_file("nodename", HOSTNAME),
                "domainname": _uts_file("domainname", "(none)"),
                "osrelease": text(lambda: RELEASE + "\n"),
                "ostype": text(lambda: "Linux\n"), "version": text(lambda: VERSION + "\n"),
                "pid_max": text(lambda: "32768\n"),
                "cap_last_cap": text(lambda: "40\n"),
                "overflowuid": text(lambda: f"{linux_ns.OVERFLOW_ID}\n"),
                "overflowgid": text(lambda: f"{linux_ns.OVERFLOW_ID}\n"),
                "panic": _global_sysctl("kernel/panic", "10"),
                "panic_on_oops": _global_sysctl("kernel/panic_on_oops", "1"),
                "keys": directory({
                    "root_maxkeys": _global_sysctl("kernel/keys/root_maxkeys", "1000000"),
                    "root_maxbytes": _global_sysctl("kernel/keys/root_maxbytes", "25000000"),
                }),
                "random": directory({"boot_id": text(lambda: BOOT_ID + "\n"),
                                     "uuid": text(lambda: str(uuid.uuid4()) + "\n")}),
            }),
            "fs": directory({
                "file-max": _global_sysctl("fs/file-max", "1048576"),
                "inotify": directory({
                    "max_user_instances": _global_sysctl("fs/inotify/max_user_instances", "8192"),
                    "max_user_watches": _global_sysctl("fs/inotify/max_user_watches", "524288"),
                }),
            }),
            "user": directory({"max_user_namespaces": text(lambda: "65536\n")}),
            "net": _sys_net_dir(),
            "vm": directory({
                "overcommit_memory": _global_sysctl("vm/overcommit_memory", "1"),
                "panic_on_oom": _global_sysctl("vm/panic_on_oom", "0"),
            }),
        }),
    })

    def lookup_any(name):
        # Threads have directories too, though only processes are listed.
        if name.isascii() and name.isdigit() and name not in children and process(int(name)):
            return pid_dir(int(name))
        return None
    return Children(children, lookup_any)


class Children(dict):
    """A directory's listed children, plus unlisted ones found by name."""

    def __init__(self, listed, extra):
        super().__init__(listed)
        self.extra = extra

    def get(self, name, default=None):
        found = super().get(name)
        return found if found is not None else self.extra(name) or default


def in_mount(parts, mounts):
    """parts as ["proc", ...] if they lie in a proc mount, else None.

    A proc mount can sit anywhere, such as a container's rootfs/proc before
    pivot_root. Descriptors keep the path the caller used.
    """
    for pm in sorted(getattr(mounts, "proc_mounts", ()), key=len, reverse=True):
        if pm and pm != ("proc",) and tuple(parts[:len(pm)]) == pm:
            return ["proc", *parts[len(pm):]]
    return None


def inside(parts, mounts=None):
    if not parts:
        return False
    if parts[0] != "proc":
        return in_mount(parts, mounts) is not None
    if mounts is not None and hasattr(mounts, "has_proc"):
        return mounts.has_proc()
    return True


# struct statfs for /proc: PROC_SUPER_MAGIC, ST_VALID | ST_NOSUID | ST_NODEV | ST_NOEXEC.
PROC_STATFS = (0x9FA0, 4096, 0, 0, 0, 0, 0, 0, 0, 255, 4096, 0x2E)

linux_vfs.proc_root_ino = lambda: lookup(["proc"]).ino()
