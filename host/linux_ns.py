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

CLONE_NEWNS  = 0x00020000
CLONE_NEWUTS = 0x04000000
CLONE_NEWIPC = 0x08000000
CLONE_NEWNET = 0x40000000

NS_FLAGS = {
    "mnt": CLONE_NEWNS,
    "uts": CLONE_NEWUTS,
    "ipc": CLONE_NEWIPC,
    "net": CLONE_NEWNET,
}
NSFS_DEV = 4  # Synthetic device ID for namespace inodes.

_id_lock = threading.Lock()
_next_id = 0xF000_0001


def _alloc_id():
    global _next_id
    with _id_lock:
        ns_id = _next_id
        _next_id += 1
        return ns_id


class UtsNamespace:
    """Hostname and domainname (UTS namespace)."""

    def __init__(self, nodename="nano", domainname=""):
        self.id = _alloc_id()
        self.lock = threading.Lock()
        self.nodename = nodename
        self.domainname = domainname

    def copy(self):
        with self.lock:
            return UtsNamespace(self.nodename, self.domainname)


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
            try:
                os.kill(int(parts[2]), 0)
            except ProcessLookupError:
                shutil.rmtree(os.path.join("/tmp", entry), True)
            except OSError:
                pass


class NetNamespace:
    """Network namespace state (abstract Unix sockets, Unix peer creds, interfaces)."""

    def __init__(self, loopback_only=False):
        self.id = _alloc_id()
        self.loopback_only = loopback_only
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

    def abstract_path(self, name):
        with self.abstract_lock:
            if self.abstract_directory is None:
                remove_stale_abstract_directories()
                # In /tmp, as $TMPDIR is too long for a Unix socket path.
                self.abstract_directory = tempfile.mkdtemp(
                    prefix=f"nano-abstract-{os.getpid()}-", dir="/tmp"
                )
            directory = self.abstract_directory
        return os.path.join(directory, hashlib.sha256(name).hexdigest()[:24])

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


class Namespaces:
    """Bundle of namespace references held by a Group (like Linux struct nsproxy)."""

    def __init__(self, mnt=None, net=None, ipc=None, uts=None):
        self.mnt = mnt
        self.net = net if net is not None else NetNamespace()
        self.ipc = ipc if ipc is not None else IpcNamespace()
        self.uts = uts if uts is not None else UtsNamespace()

    def clone(self, new_mnt=False, new_net=False, new_ipc=False, new_uts=False):
        return Namespaces(
            mnt=self.mnt.clone() if (new_mnt and self.mnt is not None) else self.mnt,
            net=NetNamespace(loopback_only=True) if new_net else self.net,
            ipc=IpcNamespace() if new_ipc else self.ipc,
            uts=self.uts.copy() if new_uts else self.uts,
        )

    def with_ns(self, kind, ns):
        """Returns a new Namespaces bundle with `kind` replaced by `ns`."""
        kwargs = {"mnt": self.mnt, "net": self.net, "ipc": self.ipc, "uts": self.uts}
        kwargs[kind] = ns
        return Namespaces(**kwargs)
