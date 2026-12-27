"""Network namespaces and route netlink under the guest dispatcher.

The guest VFS owns netlink sockets and forwards their messages here.
Netlink answers from vnet's interfaces, addresses and routes. The inherited
smoltcp worker forwards packets using the records we publish to topology.rs.
"""
import ctypes
import errno
import struct
from types import SimpleNamespace

import limits
from fs import files, guest_nodes
from net import sockets, vnet
from core import namespaces
from process import credentials, guest_namespaces

NODE = "/netlink"         # What the VFS calls the socket in place of a node
CAP_NET_ADMIN = 12
service = None
nat_hooks = None  # Registered by guest_nat: (is_active, changed, request)


def attach(syscall, pid, required):
    """Claim the inherited stack before the application can create sockets."""
    result = syscall(25, pid, guest_nodes.CONTROL, 27, int(required), 0, 0)
    if result < 0:
        error = ctypes.get_errno()
        raise OSError(error, "cannot manage inherited network", "withnetns")
    guest_namespaces.network_scope = result


def serve(main):
    """There is no host whose interfaces the first namespace could show."""
    global service
    service = main
    sockets.host_interfaces = lambda: []
    sockets.host_default_route = lambda ifaces=None: None
    vnet.set_sysctl = set_sysctl
    still(service.root_ns.net)


def number(netns):
    """What the VFS calls a namespace."""
    return 0 if netns is service.root_ns.net and netns.managed else netns.id


def still(netns):
    """As on Linux, nothing is forwarded until somebody asks for it."""
    state = vnet.ensure_state(netns)
    for family in "ipv4", "ipv6":
        for name in "all", "default":
            state.sysctls[f"{family}/conf/{name}/forwarding"] = "0"
    state.sysctls["ipv4/ip_forward"] = "0"


def begin(netns):
    """A new namespace's loopback is down and has no addresses."""
    loopback = vnet.ensure_state(netns).links_by_idx[1]
    loopback.flags &= ~vnet.IFF_UP
    loopback.addrs.clear()
    still(netns)


def enter(thread, netns):
    """Tells the VFS that a thread is in another namespace now."""
    return guest_namespaces.edit(thread.group, guest_namespaces.NETWORK, thread.tid, number(netns))


LOCAL = ((vnet.AF_INET, bytes((127, 0, 0, 1)), 8), (vnet.AF_INET6, bytes(15) + b"\1", 128))
FORWARDING = ("ipv4/ip_forward", "ipv6/conf/all/forwarding")


def settle(netns):
    """A loopback that comes up gets its addresses."""
    loopback = vnet.ensure_state(netns).links_by_idx[1]
    for family, address, prefix in LOCAL:
        if loopback.is_up() and not any(a.address == address for a in loopback.addrs):
            loopback.addrs.append(vnet.InterfaceAddr(family, address, prefix, "lo" if prefix == 8 else "",
                                                     vnet.RT_SCOPE_HOST, vnet.IFA_F_PERMANENT))


def wires(links):
    """A number for each link that is up, the same for those that share a
    wire. A bridge's ports have none: what is on them is on the bridge."""
    parent = {}

    def find(link):
        while parent.setdefault(link, link) is not link:
            link = parent[link]
        return link

    def end(link):
        """Where a frame that comes in on a link goes."""
        if link is None or not link.is_up():
            return None
        return end(link.master) if link.master is not None else link

    for link in links:
        here, there = end(link), end(link.peer)
        if here is not None:
            find(here)
            if link.peer is not None and there is not None:
                parent[find(here)] = find(there)
    numbers = {}
    return {link: numbers.setdefault(find(link), len(numbers) + 1) for link in parent}


def wide(family, address):
    return bytes(10) + b"\xff\xff" + address if family == vnet.AF_INET else address


def records():
    """What topology.rs wants: the addresses of links that are up, the
    routes over them, best first, and which namespaces forward."""
    states = [vnet.ensure_state(ns) for ns in namespaces._net_namespaces]
    up = [link for state in states for link in state.links_by_idx.values() if link.is_up()]
    wire = wires(up)
    layout = struct.Struct("<2B2x3I16s16s16s")
    found, routes = [], []
    for link in up:
        meta = struct.pack("<2I", link.mtu, link.flags)
        name = link.name.encode()[:15]
        for a in link.addrs:
            found.append(layout.pack(0, a.prefix, number(link.netns), 0 if link.kind == "loopback" else wire.get(link, 0), link.index,
                                     wide(a.family, a.address), meta, name))
    for state in states:
        net = number(state.netns)
        for r in state.routes:
            link = state.links_by_idx.get(r.oif)
            if r.family not in (vnet.AF_INET, vnet.AF_INET6) or link is None or link not in wire:
                continue
            others = [link, *state.links_by_idx.values()]
            own = [a for one in others if one.is_up() and one.kind != "loopback" for a in one.addrs if a.family == r.family]
            own.sort(key=lambda a: not vnet._ip_matches(r.family, r.gateway or r.dst, a.address, a.prefix))
            source = r.prefsrc or (own[0].address if own else None)
            routes.append(((net, -r.dst_len, r.priority), layout.pack(
                1, r.dst_len + (96 if r.family == vnet.AF_INET else 0), net, wire[link], 0, wide(r.family, r.dst),
                wide(r.family, r.gateway) if r.gateway else b"", wide(r.family, source) if source else b"")))
        forwards = sum(bit for bit, key in zip((1, 2), FORWARDING) if state.sysctls.get(key) != "0")
        if forwards:
            found.append(layout.pack(2, forwards, net, 0, 0, b"", b"", b""))
    return b"".join(found + [record for _, record in sorted(routes, key=lambda item: item[0])])


published = b""


def publish():
    """Update the worker when its view changes. Return zero or a negative errno."""
    global published
    # A dump under another launcher must leave its topology intact.
    if not guest_namespaces.network_scope:
        return 0
    data = records()
    if data == published:
        return 0
    try:
        tell(19, 0, data)
    except OSError as error:
        return -error.errno
    published = data
    return 0


def tell(op, key, data=b""):
    # Any process the dispatcher serves will do for a message about none.
    return guest_nodes.control(next(iter(service.groups)), op, key, ctypes.create_string_buffer(data, len(data) or 1), len(data))


def sweep():
    """Ends the namespaces nobody can reach any more, and with them their
    links and the other ends of those."""
    used = {thread.ns.net for thread in service.threads.values()} | {group.ns.net for group in service.groups.values()}
    for netns in [ns for ns in namespaces._net_namespaces if ns not in used and ns is not service.root_ns.net]:
        if not service.groups or tell(20, netns.id):
            continue
        for link in list(vnet.ensure_state(netns).links_by_idx.values()):
            if link.kind != "loopback":
                vnet.delete_link(netns, link.index)
        namespaces._net_namespaces.remove(netns)
        guest_namespaces.known.pop(("net", netns.id), None)
        if nat_hooks and nat_hooks[0]():
            nat_hooks[1]()  # its rules may have been the last


def set_sysctl(netns, path, value, original=vnet.set_sysctl):
    """Forwarding has two names, and the VFS wants to know."""
    original(netns, path, value)
    both = ("ipv4/ip_forward", "ipv4/conf/all/forwarding")
    if path in both:
        for name in both:
            original(netns, name, value)
    publish()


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


def can_configure(thread, netns):
    return bool(guest_namespaces.network_scope) and netns.managed and credentials.has_cap(thread, CAP_NET_ADMIN)


def answer(thread, netns, port, header, message):
    """The messages that answer one request."""
    _, kind, flags, sequence, _ = header
    if kind < 16 or not flags & 1:  # NLM_F_REQUEST
        return []
    link = sockets.Netlink(netns)
    link.pid = port
    if kind & 3 != 2 and not can_configure(thread, netns):
        return [link._ack(-errno.EPERM, sequence, port, message[:16])]
    calls = SimpleNamespace(files=Descriptors(thread.group))
    length = link.handle_request(message, port, SimpleNamespace(notify=lambda: None), calls)
    if length < 0:
        return [link._ack(length, sequence, port, message[:16])]
    found = [bytes(m).ljust(len(m) + 3 & ~3, b"\0") for _, m in messages(link.queue.popleft())]
    settle(netns)
    failed = publish()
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


class Record:
    """The caller's memory, for an ioctl: the supervisor lets us at the whole
    record the argument points to."""

    def __init__(self, start):
        self.start, self.held = start, None

    def read(self, root, address, length):
        self.held = service.memory.read(root, address, length)
        return self.held

    def write(self, root, address, data):
        at = address - self.start
        return service.memory.write(root, self.start, self.held[:at] + data + self.held[at + len(data):])


CHANGES = (sockets.SIOCSIFFLAGS, sockets.SIOCSIFADDR, sockets.SIOCSIFNETMASK, sockets.SIOCSIFMTU,
           sockets.SIOCSIFHWADDR, sockets.SIOCSIFNAME, sockets.SIOCBRADDBR, sockets.SIOCBRDELBR, sockets.SIOCBRADDIF, sockets.SIOCBRDELIF)


def ioctl(call, thread, netns):
    """Interfaces by ioctl, as C libraries still look up their names."""
    request, argument = call.args[1:3]
    if request in CHANGES and not can_configure(thread, netns):
        return -errno.EPERM
    # Addresses take netlink; a list of them does not fit in one record.
    if request in (sockets.SIOCSIFADDR, sockets.SIOCSIFNETMASK, sockets.SIOCGIFCONF):
        return -errno.EOPNOTSUPP
    files.memory = Record(argument)
    try:
        result = sockets.socket_ioctl(SimpleNamespace(root=call.root, ns=SimpleNamespace(net=netns)), None, request, argument)
    finally:
        files.memory = service.memory
    if result == 0 and request in CHANGES:
        settle(netns)
        return publish()
    return result


def find(net):
    if net == number(service.root_ns.net):
        return service.root_ns.net
    return next((ns for ns in namespaces._net_namespaces if ns.id == net), None)


def handle(call, group, key):
    """A message sent on a netlink socket, or an ioctl on any."""
    thread = service.threads[call.tid]
    sweep()
    buffer = ctypes.create_string_buffer(8192)
    length = guest_nodes.control(group.tgid, 7, key, buffer, len(buffer))
    if call.number == 29:
        netns = find(struct.unpack_from("<I", buffer.raw)[0])
        return ioctl(call, thread, netns) if netns is not None else -errno.EINVAL
    port, net, protocol, long = struct.unpack_from("<4I", buffer.raw)
    data = buffer.raw[16:length]
    if long:
        rest = ctypes.create_string_buffer(long)
        guest_nodes.control(group.tgid, 22, key, rest, long)
        data = rest.raw
    netns = find(net)
    if netns is None:
        return -errno.EINVAL
    if protocol == sockets.NETLINK_NETFILTER:
        if not can_configure(thread, netns):
            return -errno.EPERM
        packets = nat_hooks[2](netns, port, group, data) if nat_hooks else []
    else:
        packets = [b""]
        for header, message in messages(data):
            for reply in answer(thread, netns, port, header, message):
                if packets[-1] and len(packets[-1]) + len(reply) > limits.NETLINK_ANSWER_BYTES:
                    packets.append(b"")
                packets[-1] += reply
    for k, packet in enumerate(packets):
        if not packet:
            continue
        try:
            guest_nodes.control(group.tgid, 17, key, ctypes.create_string_buffer(packet, len(packet)), len(packet))
        except OSError as error:
            if error.errno != errno.ENOBUFS:
                raise
            # The VFS keeps the rest until there is room.
            rest = b"".join(struct.pack("<I", len(p)) + p for p in packets[k:])
            try:
                guest_nodes.control(group.tgid, 23, key, ctypes.create_string_buffer(rest, len(rest)), len(rest))
            except OSError as error:
                return -error.errno
            break
    return len(data)


guest_nodes.netlink_number = number
guest_nodes.node_handlers[NODE] = handle
