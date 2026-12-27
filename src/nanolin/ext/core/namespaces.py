"""Per-namespace state containers for the Linux service.

Each thread group (Group) holds a Namespaces bundle pointing at its current:
  - mnt: MountTable (routing paths to shared storage backends)
  - net: NetNamespace (abstract Unix sockets, peer creds, interface visibility)
  - ipc: IpcNamespace (SysV shm/sem/msg and POSIX mqueues)
  - uts: UtsNamespace (hostname and domainname)

Shared cross-namespace state (process tree, hierarchical PIDs, unified FD
table, epoll, memory pool, storage backend lifetime) stays in the Linux core.
"""
import hashlib
import os
import shutil
import stat
import tempfile
import threading
import time

from core.uts import ManagedNames

CLONE_NEWNS     = 0x00020000
CLONE_NEWCGROUP = 0x02000000
CLONE_NEWUTS    = 0x04000000
CLONE_NEWIPC    = 0x08000000
CLONE_NEWUSER   = 0x10000000
CLONE_NEWPID    = 0x20000000
CLONE_NEWNET    = 0x40000000

NS_FLAGS = {
    "mnt": CLONE_NEWNS,
    "cgroup": CLONE_NEWCGROUP,
    "uts": CLONE_NEWUTS,
    "ipc": CLONE_NEWIPC,
    "user": CLONE_NEWUSER,
    "pid": CLONE_NEWPID,
    "pid_for_children": CLONE_NEWPID,
    "net": CLONE_NEWNET,
}
NSFS_DEV = 4  # Synthetic device ID for namespace inodes.
OVERFLOW_ID = 65534  # nobody / nogroup for unmapped IDs in a user namespace.
MAX_ID_MAP_EXTENTS = 340
EPERM, EINVAL, ENOMEM = 1, 22, 12

_id_lock = threading.Lock()
_next_id = 0xF000_0001


def _alloc_id():
    global _next_id
    with _id_lock:
        ns_id = _next_id
        _next_id += 1
        return ns_id


class UtsNamespace(ManagedNames):
    """Linux adds a handle identity and copy-on-unshare to shared names."""

    def __init__(self, nodename="nano", domainname=""):
        super().__init__(nodename, domainname)
        self.id = _alloc_id()

    def copy(self):
        return UtsNamespace(*self.read())


class IpcNamespace:
    """System V IPC (shm, sem, msg) and POSIX message queues (IPC namespace)."""

    def __init__(self):
        self.id = _alloc_id()
        # SysV shared memory (protected by linux_shared.LOCK).
        self.shm_segments = {}  # shmid -> linux_shared.Segment
        self.next_shmid = 0
        # SysV semaphores and message queues (protected by sysv_lock).
        self.sysv_lock = threading.Lock()
        self.sem_sets = {}      # semid -> linux_sysv.SemSet
        self.next_semid = 0
        self.sem_undos = {}     # tgid -> {(semid, semnum): adj}
        self.msg_queues = {}    # msqid -> linux_sysv.MsgQueue
        self.next_msqid = 0
        # POSIX message queues.
        self.mqueues_lock = threading.Lock()
        self.mqueues = {}       # name -> linux_events.PosixMQueue


_net_registry_lock = threading.RLock()
_net_namespaces = []


def remove_stale_abstract_directories():
    """Removes abstract socket directories left by dead service processes."""
    try:
        entries = os.listdir("/tmp")
    except OSError:
        return
    for entry in entries:
        parts = entry.split("-")
        if entry.startswith("nano-abstract-") and len(parts) >= 4 and parts[2].isdigit():
            pid = int(parts[2])
        elif entry.startswith("nk-") and len(parts) >= 3 and parts[1].isdigit():
            pid = int(parts[1])
        else:
            continue
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            shutil.rmtree(os.path.join("/tmp", entry), True)
        except OSError:
            pass


class NetNamespace:
    """Network namespace state (abstract Unix sockets, Unix peer creds, interfaces)."""

    def __init__(self, loopback_only=False, *, private_id=None):
        self.managed = private_id is None
        self.id = _alloc_id() if self.managed else private_id
        self.loopback_only = loopback_only or not self.managed
        # Abstract Unix names live as sockets in a private host directory per netns.
        self.abstract_lock = threading.RLock()
        self.abstract_names = {}  # host_path -> Linux name (without leading NUL)
        self.abstract_directory = None
        # Unix socket peer credentials for SO_PEERCRED, keyed by bound host path.
        self.unix_peers_lock = threading.Lock()
        self.unix_listeners = {}  # host_path -> (pid, uid, gid)
        self.unix_pending = {}    # host_path -> deque of (pid, uid, gid)
        with _net_registry_lock:
            _net_namespaces.append(self)

    def ensure_abstract_dir(self):
        with self.abstract_lock:
            if self.abstract_directory is None:
                remove_stale_abstract_directories()
                # Short prefix in /tmp so both abstract sockets and symlinked
                # long Unix socket paths fit within macOS's 103-byte sun_path.
                self.abstract_directory = tempfile.mkdtemp(
                    prefix=f"nk-{os.getpid()}-", dir="/tmp"
                )
            return self.abstract_directory

    def abstract_path(self, name):
        return os.path.join(self.ensure_abstract_dir(), hashlib.sha256(name).hexdigest()[:24])

    def lookup_abstract(self, host_path):
        with self.abstract_lock:
            return self.abstract_names.get(host_path)

    def close(self):
        with self.abstract_lock:
            directory = self.abstract_directory
            self.abstract_directory = None
        if directory:
            shutil.rmtree(directory, True)


def cleanup_net_namespaces():
    """Removes all abstract socket directories created by this service."""
    with _net_registry_lock:
        items = list(_net_namespaces)
    for ns in items:
        ns.close()


class UserNamespace:
    """User and group ID mapping (user namespace)."""

    def __init__(self, parent=None, owner_uid=0, owner_gid=0):
        self.id = _alloc_id()
        self.parent = parent
        self.owner_uid = owner_uid
        self.owner_gid = owner_gid
        self.lock = threading.Lock()
        if parent is None:
            self.uid_map = [(0, 0, 0xFFFFFFFF)]
            self.gid_map = [(0, 0, 0xFFFFFFFF)]
        else:
            self.uid_map = None
            self.gid_map = None
        self.setgroups = "allow"

    def is_ancestor_of(self, other):
        cur = other
        while cur is not None:
            if cur is self:
                return True
            cur = cur.parent
        return False

    def _to_global(self, local_id, is_gid):
        if self.parent is None:
            return local_id
        with self.lock:
            entries = self.gid_map if is_gid else self.uid_map
        if entries is None:
            return None
        for inside, outside, length in entries:
            if inside <= local_id < inside + length:
                return self.parent._to_global(outside + (local_id - inside), is_gid)
        return None

    def _from_global(self, global_id, is_gid):
        if self.parent is None:
            return global_id
        parent_id = self.parent._from_global(global_id, is_gid)
        if parent_id is None:
            return None
        with self.lock:
            entries = self.gid_map if is_gid else self.uid_map
        if entries is None:
            return None
        for inside, outside, length in entries:
            if outside <= parent_id < outside + length:
                return inside + (parent_id - outside)
        return None

    def to_global_uid(self, uid):
        return self._to_global(uid, False)

    def to_global_gid(self, gid):
        return self._to_global(gid, True)

    def from_global_uid(self, kuid):
        return self._from_global(kuid, False)

    def from_global_gid(self, kgid):
        return self._from_global(kgid, True)

    def view_uid(self, kuid):
        mapped = self.from_global_uid(kuid)
        return OVERFLOW_ID if mapped is None else mapped

    def view_gid(self, kgid):
        mapped = self.from_global_gid(kgid)
        return OVERFLOW_ID if mapped is None else mapped

    def format_map(self, is_gid=False):
        with self.lock:
            entries = self.gid_map if is_gid else self.uid_map
        if entries is None:
            return ""
        return "".join(f"{i:10d} {o:10d} {l:10d}\n" for i, o, l in entries)

    def write_map(self, data, is_gid=False, writer_privileged=False, writer_id=0):
        try:
            text = data.decode("ascii")
        except UnicodeDecodeError:
            return -EINVAL
        entries = []
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) != 3:
                return -EINVAL
            try:
                inside, outside, length = int(parts[0]), int(parts[1]), int(parts[2])
            except ValueError:
                return -EINVAL
            if inside < 0 or outside < 0 or length <= 0:
                return -EINVAL
            if inside + length > 0xFFFFFFFF or outside + length > 0xFFFFFFFF:
                return -EINVAL
            entries.append((inside, outside, length))
        if not entries or len(entries) > MAX_ID_MAP_EXTENTS:
            return -EINVAL
        # Reject overlapping inside or outside ranges.
        for idx, (i1, o1, l1) in enumerate(entries):
            for i2, o2, l2 in entries[idx + 1:]:
                if i1 < i2 + l2 and i2 < i1 + l1:
                    return -EINVAL
                if o1 < o2 + l2 and o2 < o1 + l1:
                    return -EINVAL
        with self.lock:
            current = self.gid_map if is_gid else self.uid_map
            if current is not None:
                return -EPERM
            if is_gid and not writer_privileged and self.setgroups != "deny":
                return -EPERM
            if not writer_privileged:
                if len(entries) != 1 or entries[0][2] != 1 or entries[0][1] != writer_id:
                    return -EPERM
            if self.parent is not None:
                for _, outside, length in entries:
                    if self.parent._to_global(outside, is_gid) is None:
                        return -EPERM
                    if length > 1 and self.parent._to_global(outside + length - 1, is_gid) is None:
                        return -EPERM
            if is_gid:
                self.gid_map = entries
            else:
                self.uid_map = entries
        return len(data)

    def write_setgroups(self, data):
        try:
            text = data.decode("ascii").strip()
        except UnicodeDecodeError:
            return -EINVAL
        with self.lock:
            if text == "deny":
                if self.gid_map is not None:
                    return -EPERM
                self.setgroups = "deny"
                return len(data)
            if text == "allow":
                if self.setgroups == "deny":
                    return -EPERM
                return len(data)
        return -EINVAL


class PidNamespace:
    """Hierarchical PID namespace. Protected by linux_service.records_lock."""

    def __init__(self, parent=None):
        self.id = _alloc_id()
        self.parent = parent
        self.level = 0 if parent is None else parent.level + 1
        self.next_pid = 1
        self.dead = False
        self.init_tgid = 1 if parent is None else None
        self.global_to_local = {}  # global tid/tgid -> local pid in this ns
        self.local_to_global = {}  # local pid in this ns -> global tid/tgid

    def is_ancestor_of(self, other):
        cur = other
        while cur is not None:
            if cur is self:
                return True
            cur = cur.parent
        return False

    def register(self, global_id, is_leader=True):
        """Registers global_id in this namespace and every non-root ancestor.
        Returns False if any namespace in the chain is dead (init exited)."""
        chain = []
        ns = self
        while ns is not None and ns.parent is not None:
            if ns.dead:
                return False
            chain.append(ns)
            ns = ns.parent
        for ns in chain:
            local_pid = ns.next_pid
            while local_pid in ns.local_to_global:
                local_pid += 1
            ns.next_pid = local_pid + 1
            ns.global_to_local[global_id] = local_pid
            ns.local_to_global[local_pid] = global_id
            if is_leader and local_pid == 1:
                ns.init_tgid = global_id
        return True

    def unregister(self, global_id):
        ns = self
        while ns is not None and ns.parent is not None:
            local_pid = ns.global_to_local.pop(global_id, None)
            if local_pid is not None:
                ns.local_to_global.pop(local_pid, None)
            ns = ns.parent

    def to_local(self, global_id):
        if global_id <= 0:
            return 0
        if self.parent is None:
            return global_id
        return self.global_to_local.get(global_id, 0)

    def to_global(self, local_id):
        if local_id <= 0:
            return None
        if self.parent is None:
            return local_id
        return self.local_to_global.get(local_id)


class NsHandle:
    """Open file handle for /proc/<pid>/ns/<kind>, usable with setns(2)."""

    def __init__(self, kind, ns):
        self.kind = kind
        self.ns = ns
        self.flag = NS_FLAGS[kind]

    @property
    def label(self):
        return f"{self.kind}:[{self.ns.id}]"

    def ready(self):
        return 0

    def stat(self):
        now = time.time_ns()
        return type("Stat", (), dict(
            st_dev=NSFS_DEV, st_ino=self.ns.id, st_mode=stat.S_IFREG | 0o444, st_nlink=1,
            st_rdev=0, st_size=0, st_blksize=4096, st_blocks=0,
            st_atime_ns=now, st_mtime_ns=now, st_ctime_ns=now))()

    def close(self):
        pass


class CgroupNamespace:
    """Cgroup namespace (root cgroup path visibility)."""

    def __init__(self, root="/"):
        self.id = _alloc_id()
        self.root = root


class Namespaces:
    """Bundle of namespace references held by a Group (like Linux struct nsproxy)."""

    def __init__(self, mnt=None, net=None, ipc=None, uts=None, user=None, pid=None,
                 pid_for_children=None, cgroup=None):
        self.mnt = mnt
        self.net = net if net is not None else NetNamespace()
        self.ipc = ipc if ipc is not None else IpcNamespace()
        self.uts = uts if uts is not None else UtsNamespace()
        self.user = user if user is not None else UserNamespace()
        self.pid = pid if pid is not None else PidNamespace()
        self.pid_for_children = pid_for_children if pid_for_children is not None else self.pid
        self.cgroup = cgroup if cgroup is not None else CgroupNamespace()

    @property
    def fixed_flags(self):
        """Inherited views for which no Linux management API is installed."""
        return ((0 if self.uts.managed else CLONE_NEWUTS) |
                (0 if self.net.managed else CLONE_NEWNET))

    def clone(self, new_mnt=False, new_net=False, new_ipc=False, new_uts=False,
              new_user=False, owner_uid=0, owner_gid=0,
              new_pid=False, pid_for_children_only=False, for_child=False,
              new_cgroup=False):
        if new_pid:
            child_pid = PidNamespace(parent=self.pid_for_children)
            if pid_for_children_only:
                pid_ns, pid_children_ns = self.pid, child_pid
            else:
                pid_ns, pid_children_ns = child_pid, child_pid
        elif for_child:
            pid_ns = self.pid_for_children
            pid_children_ns = self.pid_for_children
        else:
            pid_ns = self.pid
            pid_children_ns = self.pid_for_children
        return Namespaces(
            mnt=self.mnt.clone() if (new_mnt and self.mnt is not None) else self.mnt,
            net=NetNamespace(loopback_only=True) if new_net else self.net,
            ipc=IpcNamespace() if new_ipc else self.ipc,
            uts=self.uts.copy() if new_uts else self.uts,
            user=UserNamespace(parent=self.user, owner_uid=owner_uid, owner_gid=owner_gid) if new_user else self.user,
            pid=pid_ns,
            pid_for_children=pid_children_ns,
            cgroup=CgroupNamespace(self.cgroup.root) if new_cgroup else self.cgroup,
        )

    def with_ns(self, kind, ns):
        """Returns a new Namespaces bundle with `kind` replaced by `ns`."""
        kwargs = {
            "mnt": self.mnt, "net": self.net, "ipc": self.ipc, "uts": self.uts,
            "user": self.user, "pid": self.pid, "pid_for_children": self.pid_for_children,
            "cgroup": self.cgroup,
        }
        if kind in ("pid", "pid_for_children"):
            kwargs["pid_for_children"] = ns
        else:
            kwargs[kind] = ns
        return Namespaces(**kwargs)
