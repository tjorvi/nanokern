"""Namespaces under the guest dispatcher (guest.py).

The VFS keeps mount namespaces and the Rust supervisor PID namespaces, with
the numbers of the tasks in them. The records here name both, for /proc and
setns, and hold the other kinds outright. The VFS keeps the sockets of
network namespaces apart; net/guest_netlink.py has the rest of those.
"""
import contextlib
import ctypes
import errno
import os

from fs import guest_cgroups
from types import SimpleNamespace

from core import namespaces

CONTROL = 0x4e534e53  # edit_ns in linux/vfs/namespaces.rs
DETACH, COPY, JOIN, GONE, NETWORK, PRIVATE_NETWORK = 1, 2, 3, 4, 5, 6
MOUNTS_OF = 0xC0000000  # linux/handoff.rs
NETS_OF = 0xD0000000  # linux/vfs/networks.rs
service = None
networks = None  # net/guest_netlink.py
network_scope = 0  # Disambiguates dispatcher-local IDs in VFS namespace handles.
control = None  # guest.py's control(op, pid, ...)

# Every namespace a link in /proc has named, by kind and number: a
# descriptor of one is only its name.
known = {}


class MountNamespace:
    """id is the VFS's number for it."""

    def __init__(self, number=None):
        self.id = number or namespaces._alloc_id()

    def clone(self):
        return MountNamespace()


def name(handle):
    """The path components a node for a namespace goes by."""
    known[handle.kind, handle.ns.id] = handle.ns
    value = handle.ns.id
    if handle.kind == "net":
        value |= network_scope << 32
    return ["proc", ".ns", handle.kind, str(value)]


def named(parts):
    """The handle for such components, or None."""
    if len(parts) != 4 or parts[:2] != ["proc", ".ns"] or not parts[3].isdigit():
        return None
    value = int(parts[3])
    if parts[2] == "net":
        if value >> 32 != network_scope:
            return None
        value &= 0xffffffff
    ns = known.get((parts[2], value))
    return namespaces.NsHandle(parts[2], ns) if ns is not None else None


def edit(group, op, tid, key=0):
    alone = len(service.members(group)) <= 1
    if service.memory.syscall(25, group.tgid, CONTROL, op, tid, ctypes.c_ulong(key), alone) == -1:
        return -ctypes.get_errno()
    return 0


def provision(syscall, pid, uts, private_network):
    """Choose the root views while the bound child is waiting to exec."""
    net = None
    if private_network:
        number = syscall(25, pid, CONTROL, PRIVATE_NETWORK, pid, 0, 1)
        if number == -1:
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error), "private loopback")
        net = namespaces.NetNamespace(private_id=number)
    return namespaces.Namespaces(uts=uts, net=net, mnt=MountNamespace(MOUNTS_OF + pid))


def number(pns, task, numbers):
    """Files the supervisor's numbers for a task, innermost namespace first."""
    for local in numbers:
        if pns is None or pns.parent is None or not local:
            break
        pns.global_to_local[task] = local
        pns.local_to_global[local] = task
        if pns.init_tgid is None:
            pns.init_tgid = task
        pns = pns.parent


def unpack(packet):
    return packet[6] & 0xFFFFFFFF, packet[6] >> 32, packet[7]


def forked(packet):
    """A process has started: (its group, the thread that forked it)."""
    pid, maker, creator, flags, space = packet[1:6]
    thread, parent = service.threads[creator], service.groups[maker]
    group = service.groups[pid] = service.Group(pid, parent, creator)
    new = {flag: bool(flags & getattr(namespaces, flag)) for flag in (
        "CLONE_NEWNS", "CLONE_NEWIPC", "CLONE_NEWUTS", "CLONE_NEWUSER", "CLONE_NEWPID", "CLONE_NEWCGROUP",
        "CLONE_NEWNET")}
    if any(new.values()) or thread.ns.pid is not thread.ns.pid_for_children:
        group.ns = thread.ns.clone(
            new_mnt=new["CLONE_NEWNS"], new_ipc=new["CLONE_NEWIPC"], new_uts=new["CLONE_NEWUTS"],
            new_user=new["CLONE_NEWUSER"], owner_uid=parent.euid, owner_gid=parent.egid,
            new_pid=new["CLONE_NEWPID"], for_child=True, new_cgroup=new["CLONE_NEWCGROUP"],
            new_net=new["CLONE_NEWNET"])
        if new["CLONE_NEWNS"]:
            # The VFS made its copy before the child ran.
            group.ns.mnt = MountNamespace(MOUNTS_OF + pid)
        if new["CLONE_NEWNET"]:
            group.ns.net.id = NETS_OF + pid
            networks.begin(group.ns.net)
        if new["CLONE_NEWPID"]:
            group.ns.pid.space = space
        if new["CLONE_NEWCGROUP"]:
            group.ns.cgroup.root = guest_cgroups.of(maker).path
    else:
        group.ns = thread.ns
    guest_cgroups.move(pid, guest_cgroups.of(maker), packet[8])
    number(group.ns.pid, pid, unpack(packet))
    family = service.groups.get(parent.parent) if flags & service.lifecycle.CLONE_PARENT else parent
    if family is not parent:
        group.parent = parent.parent
    if family is not None:
        family.children[pid] = group
    leader = service.threads[pid] = service.lifecycle.inherit_thread(thread, pid, group)
    if new["CLONE_NEWUSER"]:
        leader.caps = (service.ALL_CAPS, service.ALL_CAPS, 0)
        leader.cap_bset, leader.cap_ambient = service.ALL_CAPS, 0
    return group


def unshare(call, thread, backend):
    flags = call.args[0] & 0xFFFFFFFF
    group = thread.group
    if flags & service.lifecycle.CLONE_FILES and len(service.members(group)) > 1:
        return -errno.EINVAL  # A process has one descriptor table.
    before, bundle = thread.ns, group.ns
    result = service.dispatch(call, backend)
    if result < 0:
        return result
    after = thread.ns
    if after.cgroup is not before.cgroup:
        after.cgroup.root = guest_cgroups.of(group.tgid).path
    if after.mnt is not before.mnt:
        result = edit(group, COPY, call.tid, after.mnt.id)
    elif flags & service.lifecycle.CLONE_FS:
        result = edit(group, DETACH, call.tid)
    if result == 0 and after.pid_for_children is not before.pid_for_children:
        result = nest(group, after.pid_for_children, 0)
    if result == 0 and after.net is not before.net:
        networks.begin(after.net)
        result = networks.enter(thread, after.net)
    if result < 0:
        thread.ns, group.ns = before, bundle
        return result
    if after.ipc is not before.ipc:
        service.linux_sysv.forget(before.ipc, group.tgid)
    return 0


def nest(group, pns, space):
    try:
        pns.space = control(NEST, service.memory.pid, group.tgid, space)
    except OSError as error:
        return -error.errno
    return 0


NEST = 15


def setns(call, thread, backend, path):
    group = thread.group
    handle = named(path.split("/")[1:])

    @contextlib.contextmanager
    def described(files, fd):
        yield SimpleNamespace(anon=handle, flags=0)

    before, bundle = thread.ns, group.ns
    files, lifecycle = service.linux_files, service.lifecycle
    original, files.described = files.described, described
    try:
        result = lifecycle.setns_call(thread, call.args[0], call.args[1])
    finally:
        files.described = original
    if result == 0 and handle.kind == "mnt":
        result = edit(group, JOIN, call.tid, handle.ns.id)
    elif result == 0 and handle.kind == "net":
        result = networks.enter(thread, handle.ns)
    elif result == 0 and handle.kind in ("pid", "pid_for_children"):
        result = nest(group, handle.ns, getattr(handle.ns, "space", 0)) if handle.ns.parent else -errno.EINVAL
    if result < 0:
        thread.ns, group.ns = before, bundle
    return result


from fs import guest_nodes as _guest_nodes
_guest_nodes.ns_hooks = (name, named)
