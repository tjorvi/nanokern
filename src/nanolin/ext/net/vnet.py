"""Virtual L2/L3 networking for nanokern network namespaces.

Implements per-namespace virtual network interfaces (lo, bridge, veth, dummy),
IPv4/IPv6 addresses, routing tables, cross-namespace L2 segments, L3 gateway
forwarding / NAT to the host, and virtual-to-host-loopback port mapping so
isolated network namespaces can bind arbitrary virtual IPs and ports without
colliding with the host or each other.
"""
import os
import socket
import struct
import threading

from net import netfilter as linux_netfilter
from net import nftables as linux_nftables

AF_UNSPEC, AF_INET, AF_INET6 = 0, 2, 10
IPPROTO_TCP, IPPROTO_UDP = 6, 17

IFF_UP = 0x1
IFF_BROADCAST = 0x2
IFF_LOOPBACK = 0x8
IFF_RUNNING = 0x40
IFF_NOARP = 0x80
IFF_MULTICAST = 0x1000
IFF_LOWER_UP = 0x10000

ARPHRD_ETHER = 1
ARPHRD_LOOPBACK = 772

IF_OPER_UNKNOWN = 0
IF_OPER_DOWN = 2
IF_OPER_UP = 6

RT_TABLE_MAIN = 254
RT_TABLE_LOCAL = 255
RTPROT_UNSPEC = 0
RTPROT_KERNEL = 2
RTPROT_BOOT = 3
RTPROT_STATIC = 4
RT_SCOPE_UNIVERSE = 0
RT_SCOPE_LINK = 253
RT_SCOPE_HOST = 254
RTN_UNICAST = 1
IFA_F_PERMANENT = 0x80

EEXIST, ENOENT, ENODEV, EINVAL = 17, 2, 19, 22
EADDRINUSE, EADDRNOTAVAIL, ENETUNREACH, ECONNREFUSED = 98, 99, 101, 111

# Single global lock protecting all virtual topology, routes, and port bindings
# (veth pairs and bridges span multiple NetNamespaces).
VNET_LOCK = threading.RLock()

# (proto, host_port) -> (virt_ip_str, virt_port) for translating accept()/recvfrom()
# peer addresses on virtual loopback connections back to the guest's virtual IP.
_peer_map = {}


def random_mac():
    """Generates a locally administered unicast MAC address (02:42:xx:xx:xx:xx)."""
    raw = os.urandom(4)
    return bytes((0x02, 0x42, raw[0], raw[1], raw[2], raw[3]))


def _mask_bytes(family, addr_bytes, prefix):
    """Applies a CIDR prefix mask to raw IPv4 (4B) or IPv6 (16B) bytes."""
    if family == AF_INET:
        if prefix <= 0:
            return b"\x00\x00\x00\x00"
        if prefix >= 32:
            return addr_bytes[:4]
        val = struct.unpack("!I", addr_bytes[:4])[0]
        mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
        return struct.pack("!I", val & mask)
    if prefix <= 0:
        return b"\x00" * 16
    if prefix >= 128:
        return addr_bytes[:16]
    hi, lo = struct.unpack("!QQ", addr_bytes[:16])
    val = (hi << 64) | lo
    mask = ((1 << 128) - 1) ^ ((1 << (128 - prefix)) - 1)
    masked = val & mask
    return struct.pack("!QQ", masked >> 64, masked & 0xFFFFFFFFFFFFFFFF)


def _ip_matches(family, ip_bytes, dst_bytes, prefix):
    if prefix <= 0:
        return True
    return _mask_bytes(family, ip_bytes, prefix) == _mask_bytes(family, dst_bytes, prefix)


def _canonical_ip(family, ip_str):
    host_fam = socket.AF_INET if family == AF_INET else socket.AF_INET6
    raw = socket.inet_pton(host_fam, ip_str)
    return socket.inet_ntop(host_fam, raw), raw


def _is_v4_mapped_v6(ip6_bytes):
    return len(ip6_bytes) == 16 and ip6_bytes[:12] == b"\x00" * 10 + b"\xff\xff"


def _is_loopback_bytes(family, ip_bytes):
    if family == AF_INET:
        return len(ip_bytes) == 4 and ip_bytes[0] == 127
    return ip_bytes == b"\x00" * 15 + b"\x01" or (_is_v4_mapped_v6(ip_bytes) and ip_bytes[12] == 127)


def _is_unspec_bytes(family, ip_bytes):
    if family == AF_INET:
        return ip_bytes == b"\x00\x00\x00\x00"
    return ip_bytes == b"\x00" * 16


def is_root_netns(netns):
    return netns is None or not netns.loopback_only


class InterfaceAddr:
    __slots__ = ("family", "address", "prefix", "label", "scope", "flags")

    def __init__(self, family, address, prefix, label="", scope=RT_SCOPE_UNIVERSE, flags=0):
        self.family = family
        self.address = address  # raw 4 or 16 bytes
        self.prefix = prefix
        self.label = label
        self.scope = scope
        self.flags = flags

    def ip_str(self):
        host_fam = socket.AF_INET if self.family == AF_INET else socket.AF_INET6
        return socket.inet_ntop(host_fam, self.address)


class VirtualRoute:
    __slots__ = ("family", "dst", "dst_len", "gateway", "oif", "prefsrc", "table", "protocol", "scope", "kind", "priority")

    def __init__(self, family, dst, dst_len, gateway=None, oif=0, prefsrc=None,
                 table=RT_TABLE_MAIN, protocol=RTPROT_BOOT, scope=RT_SCOPE_UNIVERSE,
                 kind=RTN_UNICAST, priority=0):
        self.family = family
        self.dst = _mask_bytes(family, dst, dst_len) if dst else (b"\x00" * (4 if family == AF_INET else 16))
        self.dst_len = dst_len
        self.gateway = gateway
        self.oif = oif
        self.prefsrc = prefsrc
        self.table = table
        self.protocol = protocol
        self.scope = scope
        self.kind = kind
        self.priority = priority


class VirtualLink:
    def __init__(self, netns, index, name, kind, flags, mtu=1500, mac=None):
        self.netns = netns
        self.index = index
        self.name = name
        self.kind = kind  # "loopback", "bridge", "veth", "dummy"
        self.flags = flags
        self.mtu = mtu
        self.mac = mac if mac is not None else (b"\x00" * 6 if kind == "loopback" else random_mac())
        self.arphrd = ARPHRD_LOOPBACK if kind == "loopback" else ARPHRD_ETHER
        self.master = None       # VirtualLink (bridge) in same netns
        self.peer = None         # VirtualLink (other veth end)
        self.bridge_ports = []   # list[VirtualLink] for bridges
        self.addrs = []          # list[InterfaceAddr]
        self.txqlen = 1000 if kind != "loopback" else 1000

    def is_up(self):
        return bool(self.flags & IFF_UP)

    def operstate(self):
        if self.kind == "loopback":
            return IF_OPER_UNKNOWN
        if not self.is_up():
            return IF_OPER_DOWN
        if self.kind == "veth" and self.peer is not None and not self.peer.is_up():
            return IF_OPER_DOWN
        return IF_OPER_UP

    def effective_flags(self):
        f = self.flags
        if self.is_up():
            if self.kind == "loopback":
                f |= IFF_RUNNING | IFF_LOWER_UP
            elif self.kind == "veth":
                if self.peer is not None and self.peer.is_up():
                    f |= IFF_RUNNING | IFF_LOWER_UP
                else:
                    f &= ~(IFF_RUNNING | IFF_LOWER_UP)
            else:
                f |= IFF_RUNNING | IFF_LOWER_UP
        else:
            f &= ~(IFF_RUNNING | IFF_LOWER_UP)
        return f


class PortBinding:
    __slots__ = (
        "netns", "proto", "family", "virt_ip", "virt_port",
        "backing_ip", "backing_port", "v6only", "reuseaddr", "reuseport",
        "is_virtual_backing", "sock_id",
    )

    def __init__(self, netns, proto, family, virt_ip, virt_port,
                 backing_ip, backing_port, v6only=False, reuseaddr=False,
                 reuseport=False, is_virtual_backing=True, sock_id=0):
        self.netns = netns
        self.proto = proto
        self.family = family
        self.virt_ip = virt_ip
        self.virt_port = virt_port
        self.backing_ip = backing_ip
        self.backing_port = backing_port
        self.v6only = v6only
        self.reuseaddr = reuseaddr
        self.reuseport = reuseport
        self.is_virtual_backing = is_virtual_backing
        self.sock_id = sock_id


class NetState:
    """Per-NetNamespace virtual network state."""

    def __init__(self, netns):
        self.netns = netns
        self.links_by_idx = {}
        self.links_by_name = {}
        # Root netns starts virtual indices at 100 so they never collide with macOS host ifindices.
        self.next_ifindex = 100 if is_root_netns(netns) else 2
        self.routes = []
        self.bindings = []
        self.next_ephemeral_port = 32768
        self.sysctls = {
            "core/somaxconn": "4096",
            "ipv4/ip_forward": "1",
            "ipv4/conf/all/forwarding": "1",
            "ipv4/conf/default/forwarding": "1",
            "ipv4/conf/all/route_localnet": "0",
            "ipv4/ip_unprivileged_port_start": "1024",
            "ipv4/ping_group_range": "0\t2147483647",
            "ipv6/conf/all/disable_ipv6": "0",
            "ipv6/conf/default/disable_ipv6": "0",
            "ipv6/conf/all/forwarding": "1",
            "ipv6/conf/default/forwarding": "1",
            "bridge/bridge-nf-call-iptables": "1",
            "bridge/bridge-nf-call-ip6tables": "1",
        }
        # Every network namespace has loopback (index 1).
        lo = VirtualLink(netns, 1, "lo", "loopback", IFF_UP | IFF_LOOPBACK | IFF_RUNNING, mtu=65536)
        lo.addrs.append(InterfaceAddr(AF_INET, socket.inet_pton(socket.AF_INET, "127.0.0.1"), 8, "lo", RT_SCOPE_HOST, IFA_F_PERMANENT))
        lo.addrs.append(InterfaceAddr(AF_INET6, socket.inet_pton(socket.AF_INET6, "::1"), 128, "", RT_SCOPE_HOST, IFA_F_PERMANENT))
        self.links_by_idx[1] = lo
        self.links_by_name["lo"] = lo

    def alloc_index(self):
        idx = self.next_ifindex
        while idx in self.links_by_idx:
            idx += 1
        self.next_ifindex = idx + 1
        return idx

    def alloc_ephemeral_port(self, proto, family, ip_str):
        used = {b.virt_port for b in self.bindings if b.proto == proto}
        start = self.next_ephemeral_port
        for offset in range(61000 - 32768):
            port = 32768 + ((start - 32768 + offset) % (61000 - 32768))
            if port not in used:
                self.next_ephemeral_port = 32768 + ((port - 32768 + 1) % (61000 - 32768))
                return port
        return 0


def ensure_state(netns):
    with VNET_LOCK:
        st = getattr(netns, "vnet", None)
        if st is None:
            st = NetState(netns)
            netns.vnet = st
        return st


def get_sysctl(netns, path):
    st = ensure_state(netns)
    with VNET_LOCK:
        return st.sysctls.get(path)


def set_sysctl(netns, path, value):
    st = ensure_state(netns)
    with VNET_LOCK:
        st.sysctls[path] = value.strip()


# --- Interface & topology management ---

def _alloc_auto_name(st, prefix):
    i = 0
    while f"{prefix}{i}" in st.links_by_name:
        i += 1
    return f"{prefix}{i}"


def create_bridge(netns, name=None, mac=None, mtu=1500, flags=0):
    with VNET_LOCK:
        st = ensure_state(netns)
        if not name:
            name = _alloc_auto_name(st, "br")
        if name in st.links_by_name:
            return -EEXIST
        idx = st.alloc_index()
        lflags = (flags & ~IFF_LOOPBACK) | IFF_BROADCAST | IFF_MULTICAST
        link = VirtualLink(netns, idx, name, "bridge", lflags, mtu=mtu or 1500, mac=mac)
        st.links_by_idx[idx] = link
        st.links_by_name[name] = link
        return link


def create_dummy(netns, name=None, mac=None, mtu=1500, flags=0):
    with VNET_LOCK:
        st = ensure_state(netns)
        if not name:
            name = _alloc_auto_name(st, "dummy")
        if name in st.links_by_name:
            return -EEXIST
        idx = st.alloc_index()
        lflags = (flags & ~IFF_LOOPBACK) | IFF_BROADCAST | IFF_NOARP
        link = VirtualLink(netns, idx, name, "dummy", lflags, mtu=mtu or 1500, mac=mac)
        st.links_by_idx[idx] = link
        st.links_by_name[name] = link
        return link


def create_veth(netns, name=None, peer_name=None, peer_netns=None, mac=None, peer_mac=None, mtu=1500, flags=0, peer_flags=0):
    with VNET_LOCK:
        st_a = ensure_state(netns)
        target_peer_ns = peer_netns if peer_netns is not None else netns
        st_b = ensure_state(target_peer_ns)
        if not name:
            name = _alloc_auto_name(st_a, "veth")
        if name in st_a.links_by_name:
            return -EEXIST
        if not peer_name:
            # Avoid colliding with `name` when both ends start in the same netns.
            i = 0
            while True:
                cand = f"veth{i}"
                if cand not in st_b.links_by_name and (target_peer_ns is not netns or cand != name):
                    peer_name = cand
                    break
                i += 1
        elif peer_name in st_b.links_by_name or (target_peer_ns is netns and peer_name == name):
            return -EEXIST
        idx_a = st_a.alloc_index()
        lflags_a = (flags & ~IFF_LOOPBACK) | IFF_BROADCAST | IFF_MULTICAST
        link_a = VirtualLink(netns, idx_a, name, "veth", lflags_a, mtu=mtu or 1500, mac=mac)
        st_a.links_by_idx[idx_a] = link_a
        st_a.links_by_name[name] = link_a

        idx_b = st_b.alloc_index()
        lflags_b = (peer_flags & ~IFF_LOOPBACK) | IFF_BROADCAST | IFF_MULTICAST
        link_b = VirtualLink(target_peer_ns, idx_b, peer_name, "veth", lflags_b, mtu=mtu or 1500, mac=peer_mac)
        st_b.links_by_idx[idx_b] = link_b
        st_b.links_by_name[peer_name] = link_b

        link_a.peer = link_b
        link_b.peer = link_a
        return link_a, link_b


def _detach_from_master(link):
    if link.master is not None:
        if link in link.master.bridge_ports:
            link.master.bridge_ports.remove(link)
        link.master = None


def _remove_link_single(link):
    st = ensure_state(link.netns)
    _detach_from_master(link)
    if link.kind == "bridge":
        for port in list(link.bridge_ports):
            port.master = None
        link.bridge_ports.clear()
    st.links_by_idx.pop(link.index, None)
    st.links_by_name.pop(link.name, None)
    st.routes = [r for r in st.routes if r.oif != link.index]


def delete_link(netns, index=0, name=None):
    with VNET_LOCK:
        st = ensure_state(netns)
        link = None
        if index:
            link = st.links_by_idx.get(index)
        elif name:
            link = st.links_by_name.get(name)
        if link is None:
            return -ENODEV
        if link.kind == "loopback":
            return -EINVAL
        peer = link.peer
        if peer is not None:
            peer.peer = None
            link.peer = None
            _remove_link_single(peer)
        _remove_link_single(link)
        return 0


def find_link(netns, index=0, name=None):
    with VNET_LOCK:
        st = ensure_state(netns)
        if index:
            return st.links_by_idx.get(index)
        if name:
            return st.links_by_name.get(name)
        return None


def list_links(netns):
    with VNET_LOCK:
        st = ensure_state(netns)
        return [st.links_by_idx[k] for k in sorted(st.links_by_idx)]


def set_link(netns, index=0, name=None, new_name=None, flags=None, change=0,
             mtu=None, mac=None, master_idx=None, target_netns=None):
    with VNET_LOCK:
        st = ensure_state(netns)
        link = st.links_by_idx.get(index) if index else (st.links_by_name.get(name) if name else None)
        if link is None:
            return -ENODEV
        # Move to another network namespace first if requested.
        if target_netns is not None and target_netns is not link.netns:
            if link.kind == "loopback":
                return -EINVAL
            dst_st = ensure_state(target_netns)
            dest_name = new_name or link.name
            if dest_name in dst_st.links_by_name:
                # Auto-rename if colliding on move (Linux does eth%d, etc., or EEXIST if explicit).
                if new_name:
                    return -EEXIST
                dest_name = _alloc_auto_name(dst_st, "eth")
            _detach_from_master(link)
            st.links_by_idx.pop(link.index, None)
            st.links_by_name.pop(link.name, None)
            st.routes = [r for r in st.routes if r.oif != link.index]
            link.addrs.clear()
            link.flags &= ~IFF_UP
            link.netns = target_netns
            link.index = dst_st.alloc_index()
            link.name = dest_name
            dst_st.links_by_idx[link.index] = link
            dst_st.links_by_name[link.name] = link
            st = dst_st
            new_name = None  # already applied
        if new_name and new_name != link.name:
            if new_name in st.links_by_name:
                return -EEXIST
            st.links_by_name.pop(link.name, None)
            link.name = new_name
            st.links_by_name[new_name] = link
        if flags is not None:
            if change:
                link.flags = (link.flags & ~change) | (flags & change)
            else:
                # When ifi_change is 0 (common in netlink), apply IFF_UP if present in flags.
                if flags & IFF_UP:
                    link.flags |= IFF_UP
        if mtu is not None and mtu > 0:
            link.mtu = mtu
        if mac is not None and len(mac) == 6:
            link.mac = bytes(mac)
        if master_idx is not None:
            if master_idx == 0:
                _detach_from_master(link)
            else:
                bridge = st.links_by_idx.get(master_idx)
                if bridge is None or bridge.kind != "bridge":
                    return -EINVAL
                _detach_from_master(link)
                link.master = bridge
                if link not in bridge.bridge_ports:
                    bridge.bridge_ports.append(link)
        return 0


def add_addr(netns, index, family, addr_bytes, prefix, label="", scope=None, flags=0):
    with VNET_LOCK:
        st = ensure_state(netns)
        link = st.links_by_idx.get(index)
        if link is None:
            return -ENODEV
        if scope is None:
            if _is_loopback_bytes(family, addr_bytes):
                scope = RT_SCOPE_HOST
            elif family == AF_INET6 and addr_bytes[0] == 0xFE and (addr_bytes[1] & 0xC0) == 0x80:
                scope = RT_SCOPE_LINK
            else:
                scope = RT_SCOPE_UNIVERSE
        for existing in link.addrs:
            if existing.family == family and existing.address == addr_bytes and existing.prefix == prefix:
                return -EEXIST
        link.addrs.append(InterfaceAddr(family, addr_bytes, prefix, label or link.name, scope, flags))
        # Auto-add connected subnet route (matching Linux kernel behavior).
        net_dst = _mask_bytes(family, addr_bytes, prefix)
        route_scope = RT_SCOPE_HOST if link.kind == "loopback" else RT_SCOPE_LINK
        if not any(r.family == family and r.dst == net_dst and r.dst_len == prefix and r.oif == index and r.gateway is None for r in st.routes):
            st.routes.append(VirtualRoute(
                family, net_dst, prefix, gateway=None, oif=index,
                prefsrc=addr_bytes, table=RT_TABLE_MAIN, protocol=RTPROT_KERNEL, scope=route_scope,
            ))
        return 0


def del_addr(netns, index, family, addr_bytes, prefix):
    with VNET_LOCK:
        st = ensure_state(netns)
        link = st.links_by_idx.get(index)
        if link is None:
            return -ENODEV
        before = len(link.addrs)
        link.addrs = [a for a in link.addrs if not (a.family == family and a.address == addr_bytes and a.prefix == prefix)]
        if len(link.addrs) == before:
            return -EADDRNOTAVAIL
        net_dst = _mask_bytes(family, addr_bytes, prefix)
        if not any(a.family == family and _mask_bytes(family, a.address, a.prefix) == net_dst and a.prefix == prefix for a in link.addrs):
            st.routes = [r for r in st.routes if not (r.family == family and r.dst == net_dst and r.dst_len == prefix and r.oif == index and r.protocol == RTPROT_KERNEL)]
        return 0


def add_route(netns, family, dst, dst_len, gateway=None, oif=0, prefsrc=None,
              table=RT_TABLE_MAIN, protocol=RTPROT_BOOT, scope=RT_SCOPE_UNIVERSE, priority=0):
    with VNET_LOCK:
        st = ensure_state(netns)
        # If oif is not given but gateway is, infer oif from connected subnets.
        if not oif and gateway is not None:
            for link in st.links_by_idx.values():
                if not link.is_up():
                    continue
                for a in link.addrs:
                    if a.family == family and _ip_matches(family, gateway, a.address, a.prefix):
                        oif = link.index
                        break
                if oif:
                    break
        if oif and oif not in st.links_by_idx:
            return -ENODEV
        masked_dst = _mask_bytes(family, dst, dst_len) if dst else (b"\x00" * (4 if family == AF_INET else 16))
        # Replace matching route or append.
        for r in st.routes:
            if r.family == family and r.dst == masked_dst and r.dst_len == dst_len and r.table == table and r.priority == priority:
                r.gateway = gateway
                r.oif = oif
                r.prefsrc = prefsrc
                r.protocol = protocol
                r.scope = scope
                return 0
        st.routes.append(VirtualRoute(
            family, masked_dst, dst_len, gateway=gateway, oif=oif, prefsrc=prefsrc,
            table=table, protocol=protocol, scope=scope, priority=priority,
        ))
        return 0


def del_route(netns, family, dst, dst_len, gateway=None, oif=0, table=RT_TABLE_MAIN):
    with VNET_LOCK:
        st = ensure_state(netns)
        masked_dst = _mask_bytes(family, dst, dst_len) if dst else (b"\x00" * (4 if family == AF_INET else 16))
        for i, r in enumerate(st.routes):
            if r.family != family or r.dst != masked_dst or r.dst_len != dst_len:
                continue
            if table and r.table != table:
                continue
            if gateway is not None and r.gateway != gateway:
                continue
            if oif and r.oif != oif:
                continue
            st.routes.pop(i)
            return 0
        return -ENOENT


def list_routes(netns, family=AF_UNSPEC):
    with VNET_LOCK:
        st = ensure_state(netns)
        result = []
        # Always include lo host routes.
        if family in (AF_UNSPEC, AF_INET):
            lo_net = socket.inet_pton(socket.AF_INET, "127.0.0.0")
            lo_src = socket.inet_pton(socket.AF_INET, "127.0.0.1")
            result.append(VirtualRoute(AF_INET, lo_net, 8, oif=1, prefsrc=lo_src, protocol=RTPROT_KERNEL, scope=RT_SCOPE_HOST))
        if family in (AF_UNSPEC, AF_INET6):
            v6 = socket.inet_pton(socket.AF_INET6, "::1")
            result.append(VirtualRoute(AF_INET6, v6, 128, oif=1, protocol=RTPROT_KERNEL, scope=RT_SCOPE_HOST))
        for r in st.routes:
            if family in (AF_UNSPEC, r.family):
                result.append(r)
        return result


# --- Virtual L2/L3 routing & port table ---

def _netns_owns_ip(netns, family, ip_bytes, require_up=True):
    st = ensure_state(netns)
    for link in st.links_by_idx.values():
        if require_up and not link.is_up():
            continue
        for a in link.addrs:
            if a.family == family and a.address == ip_bytes:
                return link
    return None


def _l2_segment(start_link):
    """Returns list of (netns, link) reachable at L2 from start_link (excluding start_link itself)."""
    reached = []
    seen = {id(start_link)}

    def _visit_bridge(br):
        if not br.is_up():
            return
        if id(br) not in seen:
            seen.add(id(br))
            reached.append((br.netns, br))
        for port in br.bridge_ports:
            if not port.is_up():
                continue
            if port.peer is not None and port.peer.is_up():
                p = port.peer
                if id(p) not in seen:
                    seen.add(id(p))
                    reached.append((p.netns, p))
                    if p.master is not None:
                        _visit_bridge(p.master)

    if start_link.kind == "bridge":
        _visit_bridge(start_link)
    elif start_link.kind == "veth":
        if start_link.peer is not None and start_link.peer.is_up():
            p = start_link.peer
            if id(p) not in seen:
                seen.add(id(p))
                reached.append((p.netns, p))
            if p.master is not None:
                _visit_bridge(p.master)
    return reached


def _find_best_route(netns, family, dst_bytes):
    st = ensure_state(netns)
    candidates = []
    # Explicit + kernel routes.
    for r in st.routes:
        if r.family != family:
            continue
        if _ip_matches(family, dst_bytes, r.dst, r.dst_len):
            link = st.links_by_idx.get(r.oif)
            if link is not None and link.is_up():
                candidates.append((r.dst_len, -r.priority, r, link))
    if not candidates:
        return None, None
    candidates.sort(key=lambda item: (item[0], item[1]), reverse=True)
    _, _, best_route, best_link = candidates[0]
    return best_route, best_link


def _pick_source_ip(netns, family, out_link):
    if out_link is not None:
        for a in out_link.addrs:
            if a.family == family:
                return a.ip_str()
    st = ensure_state(netns)
    for link in st.links_by_idx.values():
        if link.kind == "loopback" or not link.is_up():
            continue
        for a in link.addrs:
            if a.family == family:
                return a.ip_str()
    return "127.0.0.1" if family == AF_INET else "::1"


def _find_binding(netns, proto, family, dst_ip_str, dst_port):
    """Finds a matching PortBinding in netns for (proto, family, dst_ip_str, dst_port)."""
    st = ensure_state(netns)
    wildcard_match = None
    for b in st.bindings:
        if b.proto != proto or b.virt_port != dst_port:
            continue
        if b.family == family:
            if b.virt_ip == dst_ip_str:
                return b
            if (family == AF_INET and b.virt_ip == "0.0.0.0") or (family == AF_INET6 and b.virt_ip == "::"):
                wildcard_match = b
        elif family == AF_INET and b.family == AF_INET6 and not b.v6only and b.virt_ip == "::":
            # Dual-stack AF_INET6 [::] listener accepts IPv4 connections.
            wildcard_match = b
        elif family == AF_INET6 and b.family == AF_INET and b.virt_ip == "0.0.0.0":
            # Only matches if caller was v4-mapped, handled before calling _find_binding.
            pass
    return wildcard_match


def _binding_collides(existing, proto, family, ip_str, port, reuseport):
    if existing.proto != proto or existing.virt_port != port:
        return False
    if reuseport and existing.reuseport:
        return False
    if existing.family == family:
        if existing.virt_ip == ip_str:
            return True
        if family == AF_INET and ("0.0.0.0" in (existing.virt_ip, ip_str)):
            return True
        if family == AF_INET6 and ("::" in (existing.virt_ip, ip_str)):
            return True
    elif existing.family == AF_INET6 and family == AF_INET and not existing.v6only and existing.virt_ip == "::":
        return True
    elif family == AF_INET6 and existing.family == AF_INET and existing.virt_ip == "0.0.0.0":
        if ip_str == "::":
            return True
    return False


def needs_virtual_bind(netns, family, ip_bytes):
    """Returns True if binding this (netns, family, ip) should use an ephemeral
    host loopback socket registered in the virtual port table."""
    if not is_root_netns(netns):
        return True
    # In root netns, only virtual interface IPs (e.g. docker0 = 172.17.0.1) need virtual backing.
    with VNET_LOCK:
        link = _netns_owns_ip(netns, family, ip_bytes, require_up=False)
        return link is not None and link.kind != "loopback"


def prepare_bind(netns, proto, family, ip_str, port, v6only=False, reuseaddr=False, reuseport=False, sock_id=0):
    """Validates a bind and decides the host address to bind.

    Returns either a negative errno, or:
      (host_bind_addr, virt_ip_str, virt_port, is_virtual_backing)
    After the host socket successfully binds, call commit_bind(...) with the actual
    host port returned by getsockname().
    """
    ip_str, ip_bytes = _canonical_ip(family, ip_str)
    # Normalize IPv4-mapped IPv6 addresses for ownership checks.
    check_fam, check_bytes = family, ip_bytes
    if family == AF_INET6 and _is_v4_mapped_v6(ip_bytes):
        check_fam = AF_INET
        check_bytes = ip_bytes[12:16]

    with VNET_LOCK:
        st = ensure_state(netns)
        virtual_backing = needs_virtual_bind(netns, check_fam, check_bytes)
        if not is_root_netns(netns):
            if not _is_unspec_bytes(check_fam, check_bytes) and not _is_loopback_bytes(check_fam, check_bytes):
                if _netns_owns_ip(netns, check_fam, check_bytes, require_up=False) is None:
                    return -EADDRNOTAVAIL
        if virtual_backing:
            if port == 0:
                port = st.alloc_ephemeral_port(proto, family, ip_str)
                if port == 0:
                    return -EADDRINUSE
            else:
                for b in st.bindings:
                    if _binding_collides(b, proto, family, ip_str, port, reuseport):
                        return -EADDRINUSE
            if family == AF_INET:
                # Bind 0.0.0.0:0 for non-loopback virtual sockets so outbound NAT packets
                # (e.g. musl DNS after bind(0.0.0.0:0)) can route out through macOS.
                host_addr = ("127.0.0.1", 0) if _is_loopback_bytes(check_fam, check_bytes) else ("0.0.0.0", 0)
            else:
                # Dual-stack AF_INET6 wildcard binds ("::", 0) so AF_INET clients and NAT work.
                is_lo = _is_loopback_bytes(check_fam, check_bytes)
                host_addr = ("::1", 0, 0, 0) if (is_lo or v6only) else ("::", 0, 0, 0)
            return host_addr, ip_str, port, True
        # Real host bind in root netns.
        if family == AF_INET:
            return (ip_str, port), ip_str, port, False
        return (ip_str, port, 0, 0), ip_str, port, False


def commit_bind(netns, proto, family, virt_ip, virt_port, backing_ip, backing_port,
                v6only=False, reuseaddr=False, reuseport=False, is_virtual_backing=True, sock_id=0):
    with VNET_LOCK:
        st = ensure_state(netns)
        # Remove any previous binding for this socket.
        st.bindings = [b for b in st.bindings if b.sock_id != sock_id]
        binding = PortBinding(
            netns, proto, family, virt_ip, virt_port,
            backing_ip, backing_port, v6only=v6only, reuseaddr=reuseaddr,
            reuseport=reuseport, is_virtual_backing=is_virtual_backing, sock_id=sock_id,
        )
        st.bindings.append(binding)
        _peer_map[(proto, backing_port)] = (virt_ip, virt_port)
        return binding


def register_ephemeral_peer(proto, host_port, virt_ip, virt_port):
    with VNET_LOCK:
        _peer_map[(proto, host_port)] = (virt_ip, virt_port)


def unregister_socket(netns, proto, sock_id, backing_port=None):
    with VNET_LOCK:
        if netns is not None and getattr(netns, "vnet", None) is not None:
            st = netns.vnet
            kept = []
            for b in st.bindings:
                if b.sock_id == sock_id:
                    _peer_map.pop((b.proto, b.backing_port), None)
                else:
                    kept.append(b)
            st.bindings = kept
        if backing_port is not None:
            _peer_map.pop((proto, backing_port), None)


def lookup_peer_addr(proto, host_port):
    with VNET_LOCK:
        return _peer_map.get((proto, host_port))


def resolve_connect(src_netns, proto, family, dst_ip_str, dst_port, _visited=None):
    """_resolve_connect after the nat table of src_netns: its OUTPUT chain
    for the namespace a connection starts in, PREROUTING for one forwarding
    it. A translated connection still reports the address it asked for."""
    translated = _translate(src_netns, proto, family, dst_ip_str, dst_port,
                            linux_netfilter.LOCAL_OUT if _visited is None else linux_netfilter.PRE_ROUTING)
    if translated is None:
        return _resolve_connect(src_netns, proto, family, dst_ip_str, dst_port, _visited)
    routed = _resolve_connect(src_netns, proto, family, *translated, _visited)
    if isinstance(routed, int):
        return routed
    mode, host_addr, _, _, src_ip = routed
    return (mode, host_addr, dst_ip_str, dst_port, src_ip)


def translated(family, host_addr, ip_str, port):
    """Whether a direct connection goes elsewhere than the address asked for,
    after DNAT."""
    return (_canonical_ip(family, host_addr[0])[0], host_addr[1]) != (_canonical_ip(family, ip_str)[0], port)


def _translate(netns, proto, family, ip_str, port, hook):
    """(ip_str, port) from nat DNAT, in the legacy tables or nf_tables, or
    None."""
    if family not in (AF_INET, AF_INET6) or not (getattr(netns, "xtables", None)
                                                  or getattr(netns, "nfnetlink", None)):
        return None
    try:
        address = socket.inet_pton(socket.AF_INET if family == AF_INET else socket.AF_INET6, ip_str)
    except (OSError, ValueError):
        return None

    def is_local(candidate):
        with VNET_LOCK:
            return _is_loopback_bytes(family, candidate) or \
                _netns_owns_ip(netns, family, candidate, require_up=True) is not None

    level = linux_netfilter.SOL_IP if family == AF_INET else linux_netfilter.SOL_IPV6
    result = linux_netfilter.dnat(netns, level, proto, None, address, port, hook, is_local)
    if result is None:
        result = linux_nftables.dnat(netns, family, proto, address, port, hook, is_local)
    if result is None or result == (address, port):
        return None
    return socket.inet_ntop(socket.AF_INET if family == AF_INET else socket.AF_INET6, result[0]), result[1]


def _resolve_connect(src_netns, proto, family, dst_ip_str, dst_port, _visited=None):
    """Routes a connect() or sendto() from src_netns to (dst_ip_str, dst_port).

    Returns either a negative errno, or a tuple:
      (mode, target_host_addr, virt_dst_ip, virt_dst_port, src_virt_ip)
    where mode is:
      - "direct":  connect/send directly on host (root netns real network)
      - "virtual": connect/send to a virtual listener's backing loopback port
      - "nat":     NAT out from an isolated netns through root netns to real host network
      - "drop":    UDP packet to unreachable/closed local virtual port (no-op send)
    """
    dst_ip_str, dst_bytes = _canonical_ip(family, dst_ip_str)
    mapped_v6 = False
    eff_fam, eff_bytes, eff_ip_str = family, dst_bytes, dst_ip_str
    if family == AF_INET6 and _is_v4_mapped_v6(dst_bytes):
        mapped_v6 = True
        eff_fam = AF_INET
        eff_bytes = dst_bytes[12:16]
        eff_ip_str = socket.inet_ntop(socket.AF_INET, eff_bytes)

    def _make_backing_addr(binding):
        if family == AF_INET:
            return ("127.0.0.1", binding.backing_port)
        if mapped_v6 or binding.family == AF_INET:
            return ("::ffff:127.0.0.1", binding.backing_port, 0, 0)
        return ("::1", binding.backing_port, 0, 0)

    def _make_direct_addr():
        if family == AF_INET:
            return (dst_ip_str, dst_port)
        return (dst_ip_str, dst_port, 0, 0)

    with VNET_LOCK:
        if _visited is None:
            _visited = set()
        if src_netns is not None:
            if src_netns.id in _visited:
                return -ENETUNREACH
            _visited.add(src_netns.id)

        # 0.0.0.0 / :: as connect target: Linux connects to the namespace's
        # own loopback address instead (Go dials ":8080" this way).
        if _is_unspec_bytes(eff_fam, eff_bytes):
            if is_root_netns(src_netns):
                return ("direct", _make_direct_addr(), dst_ip_str, dst_port, None)
            if eff_fam == AF_INET:
                eff_ip_str = "127.0.0.1"
                dst_ip_str = "::ffff:127.0.0.1" if mapped_v6 else eff_ip_str
            else:
                eff_ip_str = dst_ip_str = "::1"
            eff_bytes = _canonical_ip(eff_fam, eff_ip_str)[1]

        # 1. Loopback in src_netns.
        if _is_loopback_bytes(eff_fam, eff_bytes):
            binding = _find_binding(src_netns, proto, eff_fam, eff_ip_str, dst_port)
            if binding is not None:
                if binding.is_virtual_backing or not is_root_netns(src_netns):
                    return ("virtual", _make_backing_addr(binding), dst_ip_str, dst_port, eff_ip_str)
                return ("direct", _make_direct_addr(), dst_ip_str, dst_port, None)
            if is_root_netns(src_netns):
                return ("direct", _make_direct_addr(), dst_ip_str, dst_port, None)
            return -ECONNREFUSED if proto == IPPROTO_TCP else ("drop", None, dst_ip_str, dst_port, eff_ip_str)

        # 2. Local virtual interface IP in src_netns.
        local_link = _netns_owns_ip(src_netns, eff_fam, eff_bytes, require_up=True)
        if local_link is not None:
            binding = _find_binding(src_netns, proto, eff_fam, eff_ip_str, dst_port)
            if binding is not None:
                return ("virtual", _make_backing_addr(binding), dst_ip_str, dst_port, eff_ip_str)
            return -ECONNREFUSED if proto == IPPROTO_TCP else ("drop", None, dst_ip_str, dst_port, eff_ip_str)

        # 3. Route lookup in src_netns.
        route, out_link = _find_best_route(src_netns, eff_fam, eff_bytes)
        if route is None or out_link is None:
            if is_root_netns(src_netns):
                return ("direct", _make_direct_addr(), dst_ip_str, dst_port, None)
            return -ENETUNREACH

        src_ip = _pick_source_ip(src_netns, eff_fam, out_link)
        segment = _l2_segment(out_link)

        # 3a. Direct delivery on L2 segment (same subnet / bridge / veth peer).
        if route.gateway is None:
            for peer_ns, _ in segment:
                if _netns_owns_ip(peer_ns, eff_fam, eff_bytes, require_up=True) is not None:
                    binding = _find_binding(peer_ns, proto, eff_fam, eff_ip_str, dst_port)
                    if binding is not None:
                        return ("virtual", _make_backing_addr(binding), dst_ip_str, dst_port, src_ip)
                    return -ECONNREFUSED if proto == IPPROTO_TCP else ("drop", None, dst_ip_str, dst_port, src_ip)
            return -ENETUNREACH

        # 3b. Next-hop gateway forwarding (e.g. default route via docker0 = 172.17.0.1).
        gw_ns = None
        for peer_ns, _ in segment:
            if _netns_owns_ip(peer_ns, eff_fam, route.gateway, require_up=True) is not None:
                gw_ns = peer_ns
                break
        if gw_ns is None:
            return -ENETUNREACH
        # Check if dst is owned by gw_ns itself (e.g. connecting to gateway IP via default route).
        if _netns_owns_ip(gw_ns, eff_fam, eff_bytes, require_up=True) is not None:
            binding = _find_binding(gw_ns, proto, eff_fam, eff_ip_str, dst_port)
            if binding is not None:
                return ("virtual", _make_backing_addr(binding), dst_ip_str, dst_port, src_ip)
            return -ECONNREFUSED if proto == IPPROTO_TCP else ("drop", None, dst_ip_str, dst_port, src_ip)
        # Forward through gw_ns.
        fwd = resolve_connect(gw_ns, proto, family, dst_ip_str, dst_port, _visited=_visited)
        if isinstance(fwd, int):
            return fwd
        mode, host_addr, vdst_ip, vdst_port, _ = fwd
        if mode == "direct":
            return ("nat", host_addr, vdst_ip, vdst_port, src_ip)
        return (mode, host_addr, vdst_ip, vdst_port, src_ip)


import sys as _sys
from fs import proc as _proc
_proc.linux_vnet = _sys.modules[__name__]
