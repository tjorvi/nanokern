"""Network namespaces and route netlink under the guest dispatcher.

The guest VFS (linux/vfs/networks.rs) has the sockets and hands over what is
sent on a netlink one. The interfaces, addresses and routes are vnet's, and
Netlink answers about them. Only a loopback carries anything so far.
"""
import ctypes
import errno
import struct
from types import SimpleNamespace

import limits
from fs import guest_nodes
from net import sockets, vnet
from process import credentials, guest_namespaces, namespaces

NODE = "/netlink"         # What the VFS calls the socket in place of a node
NETWORK, LOOPBACK = 5, 6  # edit_ns in linux/vfs/namespaces.rs
CAP_NET_ADMIN = 12
service = None


def serve(main):
    """There is no host whose interfaces the first namespace could show."""
    global service
    service = main
    sockets.host_interfaces = lambda: []
    sockets.host_default_route = lambda ifaces=None: None


def number(netns):
    """What the VFS calls a namespace."""
    return 0 if netns is service.root_ns.net else netns.id


def begin(netns):
    """A new namespace's loopback is down and has no addresses."""
    loopback = vnet.ensure_state(netns).links_by_idx[1]
    loopback.flags &= ~vnet.IFF_UP
    loopback.addrs.clear()


def enter(thread, netns):
    """Tells the VFS that a thread is in another namespace now."""
    return guest_namespaces.edit(thread.group, NETWORK, thread.tid, number(netns))


def settle(group, netns):
    """The VFS lets sockets use a loopback that is up."""
    loopback = vnet.ensure_state(netns).links_by_idx[1]
    if netns is service.root_ns.net or loopback.is_up() == getattr(netns, "loopback_up", False):
        return 0
    up = loopback.is_up()
    if service.memory.syscall(25, group.tgid, guest_namespaces.CONTROL, LOOPBACK, 0,
                              ctypes.c_ulong(netns.id), up) == -1:
        loopback.flags &= ~vnet.IFF_UP
        return -ctypes.get_errno()
    netns.loopback_up = up
    for family, address, prefix in ((vnet.AF_INET, bytes((127, 0, 0, 1)), 8), (vnet.AF_INET6, bytes(15) + b"\1", 128)):
        if up and not any(a.address == address for a in loopback.addrs):
            loopback.addrs.append(vnet.InterfaceAddr(family, address, prefix, "lo" if prefix == 8 else "",
                                                     vnet.RT_SCOPE_HOST, vnet.IFA_F_PERMANENT))
    return 0


class Descriptors:
    """The caller's descriptors, as far as naming a namespace by one goes."""

    def __init__(self, group):
        self.group = group

    def get(self, fd):
        try:
            name = guest_nodes.path(self.group.tgid, 18, fd & 0xffffffff)
        except OSError as error:
            if error.errno == errno.EBADF:
                return None
            name = ""
        return SimpleNamespace(anon=guest_namespaces.named(name.split("/")[1:]), put=lambda: None)


def messages(data):
    """(header fields, bytes) of each netlink message."""
    at = 0
    while at + 16 <= len(data):
        header = struct.unpack_from("<IHHII", data, at)
        if header[0] < 16 or at + header[0] > len(data):
            break
        yield header, data[at:at + header[0]]
        at += header[0] + 3 & ~3


def answer(thread, netns, port, header, message):
    """The messages that answer one request."""
    _, kind, flags, sequence, _ = header
    if kind < 16 or not flags & 1:  # NLM_F_REQUEST
        return []
    link = sockets.Netlink(netns)
    link.pid = port
    if kind & 3 != 2 and not credentials.has_cap(thread, CAP_NET_ADMIN):
        return [link._ack(-errno.EPERM, sequence, port, message[:16])]
    calls = SimpleNamespace(files=Descriptors(thread.group))
    length = link.handle_request(message, port, SimpleNamespace(notify=lambda: None), calls)
    if length < 0:
        return [link._ack(length, sequence, port, message[:16])]
    found = [bytes(m).ljust(len(m) + 3 & ~3, b"\0") for _, m in messages(link.queue.popleft())]
    failed = settle(thread.group, netns)
    if failed:
        return [link._ack(failed, sequence, port, message[:16])]
    # A success is only worth a message to those who asked for it.
    wanted = flags & sockets.NLM_F_ACK
    last = struct.unpack_from("<IHHIIi", found[-1]) if len(found[-1]) >= 20 else None
    if last and last[1] == sockets.NLMSG_ERROR:
        if last[5] == 0 and not wanted:
            found.pop()
    elif wanted and not (last and last[1] == sockets.NLMSG_DONE):
        found.append(link._ack(0, sequence, port, message[:16]))
    return found


def handle(call, group, key):
    """A message sent on a netlink socket."""
    thread = service.threads[call.tid]
    buffer = ctypes.create_string_buffer(8192)
    length = guest_nodes.control(group.tgid, 7, key, buffer, len(buffer))
    port, net = struct.unpack_from("<2I", buffer.raw)
    data = buffer.raw[16:length]
    netns = service.root_ns.net if net == 0 else next(
        (ns for ns in namespaces._net_namespaces if ns.id == net), None)
    if netns is None:
        return -errno.EINVAL
    packets = [b""]
    for header, message in messages(data):
        for reply in answer(thread, netns, port, header, message):
            if packets[-1] and len(packets[-1]) + len(reply) > limits.NETLINK_ANSWER_BYTES:
                packets.append(b"")
            packets[-1] += reply
    for packet in filter(None, packets):
        guest_nodes.control(group.tgid, 17, key, ctypes.create_string_buffer(packet, len(packet)), len(packet))
    return len(data)
