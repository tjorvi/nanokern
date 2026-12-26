"""nftables under the guest dispatcher: rules come over netlink, and decide
about connections and datagrams.

nfnetlink.py keeps each network namespace's rules and nftables.py runs its
chains. Once there are any, the guest VFS (linux/vfs/inet.rs) asks here about
each new connection, and about the first datagram between two addresses. The
answer is where it ends up and what both sides see of it, after the chains of
every namespace on the way. The VFS remembers that and translates the rest.
"""
import ctypes
import errno
import os
import struct
from collections import namedtuple
from types import SimpleNamespace

import limits
from fs import guest_nodes, proc
from net import guest_netlink, nfnetlink, nftables, vnet
from core import namespaces

NODE = "/nat"  # What the VFS calls the question in place of a node
PRE_ROUTING, LOCAL_IN, FORWARD, LOCAL_OUT, POST_ROUTING = range(5)
QUESTION = struct.Struct("<2I16sH2x16sH2x")  # network, UDP, from, to
ANSWER = struct.Struct("<iI16sH2x16sH2x")    # 1 if translated or an error, network, from, to as seen there
# A dropped connection fails at once rather than after Linux's two minutes.
STOPS = {"drop": -errno.ETIMEDOUT, "reject": -errno.ECONNREFUSED}
active = False


def request(netns, port, group, data):
    """The datagrams that answer a message to netfilter."""
    link = nfnetlink.Socket(netns)
    link.pid = port
    before = link.shared.ruleset
    calls = SimpleNamespace(call=group, name=os.fsencode(proc.comm(group, group.tgid)))
    link.handle_request(data, port, SimpleNamespace(notify=lambda: None), calls)
    if link.shared.ruleset is not before:
        changed()
    return list(link.queue)


def changed():
    """The VFS asks only while there are rules, and asks again about what it
    was told needs no translation."""
    global active
    active = any(chain.rules for netns in namespaces._net_namespaces
                 for table in nfnetlink.namespace(netns).ruleset.tables for chain in table.chains.values())
    guest_netlink.tell(24, int(active))


def wide(address):
    return guest_netlink.wide(vnet.AF_INET if len(address) == 4 else vnet.AF_INET6, address)


def narrow(address):
    return address[12:] if address.startswith(bytes(10) + b"\xff\xff") else address


Image = namedtuple("Image", "group generation device inode")
Provenance = namedtuple("Provenance", "creator connection caller")


def provenance(group, *, key=None, fd=None):
    """Use key during a /nat decision, fd for a live descriptor snapshot.

    Each tuple starts at the actor and runs back to its ancestors. During
    connect the initiator is caller. Connection is empty until TCP starts.
    """
    if (key is None) == (fd is None):
        raise ValueError("supply one pending key or descriptor")
    op, target = (25, fd) if key is None else (26, key)
    size = guest_nodes.control(group.tgid, op, target, ctypes.c_ulong())
    data = ctypes.create_string_buffer(size)
    used = guest_nodes.control(group.tgid, op, target, data, size)
    records = struct.iter_unpack("<QQQQ", data.raw[:used])

    def lineage():
        return tuple(Image(*row) for row in iter(lambda: next(records), (0, 0, 0, 0)))

    return Provenance(lineage(), lineage(), lineage())


def handle(call, group, key):
    """One question. The call that met it starts over when it has the answer."""
    buffer = ctypes.create_string_buffer(QUESTION.size)
    guest_nodes.control(group.tgid, 7, key, buffer, QUESTION.size)
    net, udp, source, sport, destination, port = QUESTION.unpack(buffer.raw)
    asked = narrow(source), sport, narrow(destination), port
    found = travel(guest_netlink.find(net), 17 if udp else 6, *asked)
    if isinstance(found, int):
        answer = ANSWER.pack(found, 0, b"", 0, b"", 0)
    else:
        at, *seen = found
        answer = ANSWER.pack(tuple(seen) != asked, guest_netlink.number(at),
                             wide(seen[0]), seen[1], wide(seen[2]), seen[3])
    guest_nodes.control(group.tgid, 21, key, ctypes.create_string_buffer(answer, len(answer)), len(answer))
    return -guest_netlink.service.ERESTARTSYS


guest_netlink.nat_hooks = (lambda: active, changed, request)
guest_nodes.node_handlers[NODE] = handle


def travel(netns, proto, source, sport, destination, port):
    """(namespace, source, port, destination, port) where a first packet
    arrives, or an error."""
    if netns is None:
        return -errno.ENETUNREACH
    family = vnet.AF_INET if len(destination) == 4 else vnet.AF_INET6
    interface = None

    def local(address):
        return vnet._is_loopback_bytes(family, address) or vnet._netns_owns_ip(netns, family, address) is not None

    for hop in range(limits.NETWORK_HOPS):
        packet = nftables.Packet(family, proto, destination, port, LOCAL_OUT if hop == 0 else PRE_ROUTING,
                                 local, source, sport)

        def chains(kind, hook):
            packet.hook = hook
            packet.interfaces = {nftables.META_IIFNAME: interface if hook != LOCAL_OUT and hook != POST_ROUTING else None,
                                 nftables.META_OIFNAME: out.name if hook in (LOCAL_OUT, FORWARD, POST_ROUTING) else None}
            return nftables.run(netns, kind, packet)

        def way():
            """The route, the interface and where that leads from here."""
            if local(packet.destination):
                return None, vnet.ensure_state(netns).links_by_idx[1]
            return vnet._find_best_route(netns, family, packet.destination)

        _, out = way()
        if out is None:
            return -errno.ENETUNREACH if hop == 0 else -errno.EHOSTUNREACH
        hook = packet.hook
        if hop > 0 and (verdict := chains(b"filter", hook)) in STOPS:
            return STOPS[verdict]
        result = chains(b"nat", hook)
        if result in STOPS:
            return STOPS[result]
        if result:
            packet.destination, packet.port = result[1]
            destination, port = result[1]
        route, out = way()
        if out is None:
            return -errno.ENETUNREACH if hop == 0 else -errno.EHOSTUNREACH
        if hop > 0 and route is not None:
            key = "ipv4/ip_forward" if family == vnet.AF_INET else "ipv6/conf/all/forwarding"
            if vnet.ensure_state(netns).sysctls.get(key) == "0":
                return -errno.EHOSTUNREACH
        # Packets to this host pass OUTPUT if they are from here, then INPUT.
        hooks = ([LOCAL_OUT] if hop == 0 else []) + ([LOCAL_IN] if route is None else [FORWARD] if hop > 0 else [])
        for hook in hooks:
            if hook == LOCAL_IN and hop == 0:
                interface = out.name
            if (verdict := chains(b"filter", hook)) in STOPS:
                return STOPS[verdict]
        if route is not None or hop == 0:
            result = chains(b"nat", POST_ROUTING)
            if result in STOPS:
                return STOPS[result]
            if result:
                address, sport = result[1]
                source = address or own(family, netns, out, route.gateway if route else None) or source
        if route is None:
            return netns, source, sport, destination, port
        target = route.gateway or destination
        for at, _ in vnet._l2_segment(out):
            link = vnet._netns_owns_ip(at, family, target)
            if link is not None and at is not netns:
                break
        else:
            return -errno.EHOSTUNREACH
        netns, interface = at, link.name
    return -errno.EHOSTUNREACH


def own(family, netns, link, gateway):
    """The address masquerading gives: the interface's, on the gateway's
    network if it has one there."""
    found = [a for a in link.addrs if a.family == family]
    found.sort(key=lambda a: gateway is None or not vnet._ip_matches(family, gateway, a.address, a.prefix))
    return found[0].address if found else None
