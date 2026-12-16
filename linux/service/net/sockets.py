"""Sockets, backed by host sockets: AF_UNIX, AF_INET, and AF_INET6 streams
and datagrams. The service translates Linux socket addresses, flags, and
options to the host's and back, resolves Unix socket paths inside the root,
and passes descriptors over Unix sockets itself. Host sockets are
nonblocking, as pipes are, so a wait can be interrupted (see
linux_files.Calls.transfer)."""
import array
import collections
import contextlib
import ctypes
import errno
import hashlib
import os
import secrets
import select
import shutil
import socket
import stat
import struct
import tempfile
import threading
import time

from fs import files as linux_files
from net import netfilter as linux_netfilter
from net import nfnetlink as linux_nfnetlink
from process import namespaces as linux_ns
from fs import proc as linux_proc
from net import vnet as linux_vnet
from fs.files import (EBADF, EFAULT, EINVAL, EAGAIN, EACCES, ENAMETOOLONG, O_CLOEXEC, O_NONBLOCK, O_RDWR,
                         Description, described)

EINTR, EPIPE, ENOTSOCK, ENOPROTOOPT = 4, 32, 88, 92
EPROTONOSUPPORT, ESOCKTNOSUPPORT, EOPNOTSUPP, EAFNOSUPPORT = 93, 94, 95, 97
EADDRINUSE, EADDRNOTAVAIL, ENETUNREACH, ECONNREFUSED, EINPROGRESS = 98, 99, 101, 111, 115
AF_UNSPEC, AF_UNIX, AF_INET, AF_INET6, AF_NETLINK = 0, 1, 2, 10, 16
HOST_FAMILIES = {AF_UNIX: socket.AF_UNIX, AF_INET: socket.AF_INET, AF_INET6: socket.AF_INET6}
LINUX_FAMILIES = {host: linux for linux, host in HOST_FAMILIES.items()}
SOCK_STREAM, SOCK_DGRAM, SOCK_RAW, SOCK_SEQPACKET = 1, 2, 3, 5
HOST_TYPES = {SOCK_STREAM: socket.SOCK_STREAM, SOCK_DGRAM: socket.SOCK_DGRAM, SOCK_SEQPACKET: socket.SOCK_SEQPACKET}
SOCK_NONBLOCK, SOCK_CLOEXEC = O_NONBLOCK, O_CLOEXEC
IPPROTO_IP, IPPROTO_TCP, IPPROTO_UDP, IPPROTO_IPV6, IPPROTO_RAW = 0, 6, 17, 41, 255
NETLINK_ROUTE, NETLINK_NETFILTER = 0, 12
NLMSG_ERROR, NLMSG_DONE, NLM_F_MULTI, NLM_F_ACK, NLM_F_DUMP = 2, 3, 2, 4, 0x300
NLM_F_REPLACE, NLM_F_EXCL, NLM_F_CREATE = 0x100, 0x200, 0x400
RTM_NEWLINK, RTM_DELLINK, RTM_GETLINK, RTM_SETLINK = 16, 17, 18, 19
RTM_NEWADDR, RTM_DELADDR, RTM_GETADDR = 20, 21, 22
RTM_NEWROUTE, RTM_DELROUTE, RTM_GETROUTE = 24, 25, 26
RTM_NEWNEIGH, RTM_DELNEIGH, RTM_GETNEIGH = 28, 29, 30
RTM_NEWRULE, RTM_DELRULE, RTM_GETRULE = 32, 33, 34
RTA_DST, RTA_SRC, RTA_IIF, RTA_OIF, RTA_GATEWAY, RTA_PRIORITY, RTA_PREFSRC, RTA_TABLE = 1, 2, 3, 4, 5, 6, 7, 15
RT_TABLE_MAIN, RTPROT_KERNEL, RTPROT_BOOT, RTN_UNICAST = 254, 2, 3, 1
IFLA_ADDRESS, IFLA_BROADCAST, IFLA_IFNAME, IFLA_MTU, IFLA_LINK = 1, 2, 3, 4, 5
IFLA_MASTER, IFLA_TXQLEN, IFLA_OPERSTATE, IFLA_LINKINFO = 10, 13, 16, 18
IFLA_NET_NS_PID, IFLA_NET_NS_FD = 19, 28
IFLA_INFO_KIND, IFLA_INFO_DATA, VETH_INFO_PEER = 1, 2, 1
IFA_ADDRESS, IFA_LOCAL, IFA_LABEL, IFA_BROADCAST, IFA_FLAGS = 1, 2, 3, 4, 8
IFF_UP, IFF_LOOPBACK, IFF_RUNNING, ARPHRD_LOOPBACK = 1, 8, 0x40, 772
IFF_BROADCAST, IFF_MULTICAST, ARPHRD_ETHER = 2, 0x1000, 1
RT_SCOPE_UNIVERSE, RT_SCOPE_LINK, RT_SCOPE_HOST = 0, 253, 254


class _IfAddrs(ctypes.Structure):
    pass


_IfAddrs._fields_ = [("next", ctypes.POINTER(_IfAddrs)), ("name", ctypes.c_char_p),
                     ("flags", ctypes.c_uint), ("addr", ctypes.c_void_p), ("netmask", ctypes.c_void_p),
                     ("dstaddr", ctypes.c_void_p), ("data", ctypes.c_void_p)]
_libc = ctypes.CDLL(None, use_errno=True)
_libc.getifaddrs.argtypes = [ctypes.POINTER(ctypes.POINTER(_IfAddrs))]
_libc.freeifaddrs.argtypes = [ctypes.POINTER(_IfAddrs)]


def _sockaddr(pointer):
    """(Linux family, address bytes) from a macOS sockaddr, or None."""
    if not pointer:
        return None
    length, family = ctypes.string_at(pointer, 2)
    raw = ctypes.string_at(pointer, max(length, 2))
    if family == socket.AF_INET and len(raw) >= 8:
        return AF_INET, raw[4:8]
    if family == socket.AF_INET6 and len(raw) >= 24:
        address = bytearray(raw[8:24])
        if address[0] == 0xFE and address[1] & 0xC0 == 0x80:
            address[2:4] = b"\0\0"  # KAME's embedded scope ID, which Linux never shows.
        return AF_INET6, bytes(address)
    return None


def _prefix(pointer, family):
    """A netmask's prefix length. macOS may shorten a mask's sockaddr and
    leave its family zero, so read it as the address's family, zero-padded."""
    size, offset = (4, 4) if family == AF_INET else (16, 8)
    if not pointer:
        return size * 8
    length = ctypes.string_at(pointer, 1)[0]
    raw = ctypes.string_at(pointer, length)[offset:offset + size] if length > offset else b""
    return sum(bin(b).count("1") for b in raw)


def host_interfaces():
    """The host's interfaces that are up and have addresses, other than
    loopback, which the guest sees as its own lo. Guest sockets are host
    sockets, so these are the addresses they really use. Each entry is
    (index, name, [(family, address, prefix length)])."""
    head = ctypes.POINTER(_IfAddrs)()
    if _libc.getifaddrs(ctypes.byref(head)) != 0:
        return []
    found = {}
    try:
        entry = head
        while entry:
            item = entry.contents
            entry = item.next
            if item.flags & IFF_LOOPBACK or item.flags & (IFF_UP | IFF_RUNNING) != IFF_UP | IFF_RUNNING:
                continue
            address = _sockaddr(item.addr)
            if address is None:
                continue
            found.setdefault(item.name, []).append(address + (_prefix(item.netmask, address[0]),))
    finally:
        _libc.freeifaddrs(head)
    result = []
    for name, addresses in sorted(found.items()):
        try:
            index = socket.if_nametoindex(name.decode())
        except OSError:
            continue
        if index > 1:  # 1 is lo.
            result.append((index, name, addresses))
    return result


def host_default_route(ifaces=None):
    """Best-effort (index, name, gateway_bytes, src_bytes) for the host's
    primary IPv4 default route, or None if no IPv4 interface is up."""
    if ifaces is None:
        ifaces = host_interfaces()
    pref_ip = None
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.setblocking(False)
            probe.connect(("8.8.8.8", 80))
            pref_ip = socket.inet_aton(probe.getsockname()[0])
        finally:
            probe.close()
    except OSError:
        pref_ip = None
    fallback = None
    for index, name, addresses in ifaces:
        for afam, ip4, prefix in addresses:
            if afam != AF_INET:
                continue
            ip_int = struct.unpack("!I", ip4)[0]
            mask = ((0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF) if prefix else 0
            gw_int = (ip_int & mask) | 1
            if gw_int == ip_int:
                gw_int = (ip_int & mask) | 2
            gw = struct.pack("!I", gw_int)
            entry = (index, name, gw, ip4)
            if pref_ip is not None and ip4 == pref_ip:
                return entry
            if fallback is None and not (ip4[0] == 169 and ip4[1] == 254):
                fallback = entry
    return fallback
NLMSGHDR = struct.Struct("<IHHII")
IFINFOMSG = struct.Struct("<BxHIII")
IFADDRMSG = struct.Struct("<BBBBI")
RTMSG = struct.Struct("<BBBBBBBBI")
SOCKADDR_NL = struct.Struct("<HHII")
SOCKADDR_MAX = 128  # sizeof(struct sockaddr_storage)
UNIX_PATH_MAX = 108
HOST_UNIX_PATH_MAX = 103  # macOS's sun_path holds 104 bytes with the NUL.

# Linux MSG_ flags. MSG_OOB, MSG_PEEK, and MSG_DONTROUTE match macOS.
MSG_OOB, MSG_PEEK, MSG_DONTROUTE, MSG_CTRUNC, MSG_TRUNC = 1, 2, 4, 8, 0x20
MSG_DONTWAIT, MSG_EOR, MSG_WAITALL, MSG_CONFIRM = 0x40, 0x80, 0x100, 0x800
MSG_WAITFORONE = 0x10000
MSG_ERRQUEUE, MSG_NOSIGNAL, MSG_MORE, MSG_CMSG_CLOEXEC = 0x2000, 0x4000, 0x8000, 0x40000000
SENDS = MSG_OOB | MSG_DONTROUTE | MSG_DONTWAIT | MSG_EOR | MSG_CONFIRM | MSG_NOSIGNAL | MSG_MORE
RECEIVES = MSG_OOB | MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT | MSG_WAITALL | MSG_ERRQUEUE | MSG_CMSG_CLOEXEC
HOST_MSG_EOR, HOST_MSG_TRUNC, HOST_MSG_CTRUNC = 0x8, 0x10, 0x20

SOL_SOCKET, SCM_RIGHTS, SCM_CREDENTIALS = 1, 1, 2
SCM_MAX_FD = 253
SO_TYPE, SO_ERROR, SO_SNDBUF, SO_RCVBUF, SO_LINGER = 3, 4, 7, 8, 13
SO_PEERCRED = 17
SO_RCVTIMEO, SO_SNDTIMEO, SO_SNDBUFFORCE, SO_RCVBUFFORCE = 20, 21, 32, 33
SO_ACCEPTCONN, SO_PROTOCOL, SO_DOMAIN = 30, 38, 39
HOST_SO_NREAD, HOST_SO_LINGER_SEC = 0x1020, 0x1080
# (Linux level, option) -> (host level, option) for int options the host has.
HOST_OPTIONS = {
    (SOL_SOCKET, 1): (socket.SOL_SOCKET, socket.SO_DEBUG),
    (SOL_SOCKET, 2): (socket.SOL_SOCKET, socket.SO_REUSEADDR),
    (SOL_SOCKET, 5): (socket.SOL_SOCKET, socket.SO_DONTROUTE),
    (SOL_SOCKET, 6): (socket.SOL_SOCKET, socket.SO_BROADCAST),
    (SOL_SOCKET, SO_SNDBUF): (socket.SOL_SOCKET, socket.SO_SNDBUF),
    (SOL_SOCKET, SO_RCVBUF): (socket.SOL_SOCKET, socket.SO_RCVBUF),
    (SOL_SOCKET, SO_SNDBUFFORCE): (socket.SOL_SOCKET, socket.SO_SNDBUF),
    (SOL_SOCKET, SO_RCVBUFFORCE): (socket.SOL_SOCKET, socket.SO_RCVBUF),
    (SOL_SOCKET, 9): (socket.SOL_SOCKET, socket.SO_KEEPALIVE),
    (SOL_SOCKET, 10): (socket.SOL_SOCKET, socket.SO_OOBINLINE),
    (SOL_SOCKET, 15): (socket.SOL_SOCKET, socket.SO_REUSEPORT),
    (SOL_SOCKET, 18): (socket.SOL_SOCKET, socket.SO_RCVLOWAT),
    (SOL_SOCKET, 19): (socket.SOL_SOCKET, socket.SO_SNDLOWAT),
    (IPPROTO_TCP, 1): (IPPROTO_TCP, socket.TCP_NODELAY),
    (IPPROTO_TCP, 2): (IPPROTO_TCP, socket.TCP_MAXSEG),
    (IPPROTO_TCP, 4): (IPPROTO_TCP, socket.TCP_KEEPALIVE if hasattr(socket, "TCP_KEEPALIVE") else socket.TCP_KEEPIDLE),  # TCP_KEEPIDLE
    (IPPROTO_TCP, 5): (IPPROTO_TCP, socket.TCP_KEEPINTVL),
    (IPPROTO_TCP, 6): (IPPROTO_TCP, socket.TCP_KEEPCNT),
    (IPPROTO_IP, 1): (IPPROTO_IP, socket.IP_TOS),
    (IPPROTO_IP, 2): (IPPROTO_IP, socket.IP_TTL),
    (IPPROTO_IP, 33): (IPPROTO_IP, socket.IP_MULTICAST_TTL),
    (IPPROTO_IP, 34): (IPPROTO_IP, socket.IP_MULTICAST_LOOP),
    (IPPROTO_IPV6, 16): (IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS),
    (IPPROTO_IPV6, 18): (IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS),
    (IPPROTO_IPV6, 19): (IPPROTO_IPV6, socket.IPV6_MULTICAST_LOOP),
    (IPPROTO_IPV6, 26): (IPPROTO_IPV6, socket.IPV6_V6ONLY),
    (IPPROTO_IPV6, 67): (IPPROTO_IPV6, socket.IPV6_TCLASS),
}
# Int options the host lacks or that change nothing here. setsockopt keeps
# the value and getsockopt reads it back.
KEPT_OPTIONS = {
    (SOL_SOCKET, 12),  # SO_PRIORITY
    (SOL_SOCKET, 16),  # SO_PASSCRED
    (SOL_SOCKET, 29),  # SO_TIMESTAMP
    (SOL_SOCKET, 36),  # SO_MARK
    (IPPROTO_TCP, 3), (IPPROTO_TCP, 9), (IPPROTO_TCP, 12), (IPPROTO_TCP, 18),  # CORK, DEFER_ACCEPT, QUICKACK, USER_TIMEOUT
    (IPPROTO_IP, 8), (IPPROTO_IP, 10), (IPPROTO_IP, 11), (IPPROTO_IP, 13),  # PKTINFO, MTU_DISCOVER, RECVERR, RECVTOS
    (IPPROTO_IP, 15),  # IP_FREEBIND
    (IPPROTO_IPV6, 23), (IPPROTO_IPV6, 25), (IPPROTO_IPV6, 49),  # MTU_DISCOVER, RECVERR, RECVPKTINFO
}
TIMEVAL = struct.Struct("<qq")
LINGER = struct.Struct("<ii")
UCRED = struct.Struct("<iII")
MSGHDR = struct.Struct("<QI4xQQQQi4x")  # name, namelen, iov, iovlen, control, controllen, flags
CMSGHDR = struct.Struct("<Qii")  # len, level, type


class Socket:
    """What the service knows about a socket beyond its host descriptor."""

    def __init__(self, domain, kind, protocol, netns=None):
        self.domain, self.kind, self.protocol = domain, kind, protocol
        self.netns = netns  # Owning NetNamespace.
        self.name = None  # The Linux address a Unix socket was bound to.
        self.peer = None  # The Linux address a Unix socket connected to.
        self.bound_host = None  # Host path a Unix socket was bound to.
        self.peer_host = None   # Host path a Unix SOCK_DGRAM socket connected to.
        self.peercred = None  # (pid, uid, gid) for AF_UNIX SO_PEERCRED.
        self.abstract = None  # Host path behind an abstract name, removed on close.
        self.timeouts = {select.POLLIN: None, select.POLLOUT: None}  # Seconds, from SO_RCVTIMEO and SO_SNDTIMEO.
        self.kept = {}
        self.listening = False  # The host cannot say, for SO_ACCEPTCONN.
        self.virt_local = None  # (ip_str, port) when bound/auto-bound on virtual network.
        self.virt_peer = None   # (ip_str, port) when connected/accepted on virtual network.
        self.backing_port = None
        self.v6only = False
        self.reuseaddr = False
        self.reuseport = False

    def timeout(self, events):
        return self.timeouts[select.POLLIN if events & select.POLLIN else select.POLLOUT]

    def close(self):
        netns = self.netns
        if self.domain in (AF_INET, AF_INET6):
            linux_vnet.unregister_socket(netns, self.protocol, id(self), self.backing_port)
            self.backing_port = None
        if self.bound_host and netns is not None:
            with netns.unix_peers_lock:
                netns.unix_listeners.pop(self.bound_host, None)
                netns.unix_pending.pop(self.bound_host, None)
        if self.abstract:
            if netns is not None:
                with netns.abstract_lock:
                    netns.abstract_names.pop(self.abstract, None)
            try:
                os.unlink(self.abstract)
            except OSError:
                pass


class Netlink:
    """In-service AF_NETLINK (NETLINK_ROUTE) socket reporting loopback and
    the host's interfaces."""
    kind = "[netlink]"

    def __init__(self, netns=None):
        self.netns = netns
        self.lock = threading.Lock()
        self.pid = 0
        self.groups = 0
        self.queue = collections.deque()

    def ready(self):
        with self.lock:
            return select.POLLOUT | (select.POLLIN if self.queue else 0)

    def stat(self):
        now = time.time_ns()
        return type("Stat", (), dict(
            st_dev=0, st_ino=id(self) & 0xFFFFFFFF, st_mode=stat.S_IFSOCK | 0o777, st_nlink=1,
            st_rdev=0, st_size=0, st_blksize=4096, st_blocks=0,
            st_atime_ns=now, st_mtime_ns=now, st_ctime_ns=now))()

    def close(self):
        pass

    @staticmethod
    def _nla(kind, payload):
        length = 4 + len(payload)
        pad = (4 - length % 4) % 4
        return struct.pack("<HH", length, kind) + payload + bytes(pad)

    @staticmethod
    def _msg(kind, flags, seq, pid, body):
        length = NLMSGHDR.size + len(body)
        pad = (4 - length % 4) % 4
        return NLMSGHDR.pack(length, kind, flags, seq, pid) + body + bytes(pad)

    @staticmethod
    def _parse_nlas(buf, offset):
        attrs = {}
        while offset + 4 <= len(buf):
            nla_len, nla_type = struct.unpack_from("<HH", buf, offset)
            if nla_len < 4 or offset + nla_len > len(buf):
                break
            attrs[nla_type & 0x3FFF] = buf[offset + 4:offset + nla_len]
            offset += (nla_len + 3) & ~3
        return attrs

    def _link_msg(self, link, msg_flags, seq, reply_pid):
        body = IFINFOMSG.pack(AF_UNSPEC, link.arphrd, link.index, link.effective_flags(), 0)
        body += self._nla(IFLA_IFNAME, link.name.encode("ascii") + b"\0")
        body += self._nla(IFLA_MTU, struct.pack("<I", link.mtu))
        body += self._nla(IFLA_TXQLEN, struct.pack("<I", link.txqlen))
        body += self._nla(IFLA_OPERSTATE, struct.pack("<B", link.operstate()))
        body += self._nla(IFLA_ADDRESS, link.mac)
        bcast = b"\x00" * 6 if link.kind == "loopback" else b"\xff" * 6
        body += self._nla(IFLA_BROADCAST, bcast)
        if link.master is not None:
            body += self._nla(IFLA_MASTER, struct.pack("<I", link.master.index))
        if link.peer is not None:
            body += self._nla(IFLA_LINK, struct.pack("<I", link.peer.index))
        if link.kind in ("bridge", "veth", "dummy"):
            linfo = self._nla(IFLA_INFO_KIND, link.kind.encode("ascii") + b"\0")
            body += self._nla(IFLA_LINKINFO, linfo)
        return self._msg(RTM_NEWLINK, msg_flags, seq, reply_pid, body)

    def _host_link_msg(self, index, name, msg_flags, seq, reply_pid):
        lflags = IFF_UP | IFF_RUNNING | IFF_BROADCAST | IFF_MULTICAST
        body = IFINFOMSG.pack(AF_UNSPEC, ARPHRD_ETHER, index, lflags, 0)
        body += self._nla(IFLA_IFNAME, name + b"\0")
        body += self._nla(IFLA_MTU, struct.pack("<I", 1500))
        body += self._nla(IFLA_OPERSTATE, struct.pack("<B", linux_vnet.IF_OPER_UP))
        return self._msg(RTM_NEWLINK, msg_flags, seq, reply_pid, body)

    def _resolve_target_netns(self, attrs, calls):
        if IFLA_NET_NS_FD in attrs and len(attrs[IFLA_NET_NS_FD]) >= 4:
            if calls is None:
                return -EBADF
            ns_fd = struct.unpack_from("<i", attrs[IFLA_NET_NS_FD], 0)[0]
            desc = calls.files.get(ns_fd)
            if desc is None:
                return -EBADF
            try:
                if isinstance(desc.anon, linux_ns.NsHandle) and desc.anon.kind == "net":
                    return desc.anon.ns
                return -EINVAL
            finally:
                desc.put()
        if IFLA_NET_NS_PID in attrs and len(attrs[IFLA_NET_NS_PID]) >= 4:
            pid = struct.unpack_from("<i", attrs[IFLA_NET_NS_PID], 0)[0]
            found = linux_proc.process(pid)
            if found is None:
                return -3  # ESRCH
            group, _ = found
            return group.ns.net
        return None

    def _ack(self, err, seq, reply_pid, req_header):
        return self._msg(NLMSG_ERROR, 0, seq, reply_pid, struct.pack("<i", err) + req_header)

    def handle_request(self, data, default_pid, description, calls=None):
        if len(data) < NLMSGHDR.size:
            return -EINVAL
        _, kind, req_flags, seq, pid = NLMSGHDR.unpack_from(data, 0)
        reply_pid = self.pid or pid or default_pid
        req_hdr = data[:NLMSGHDR.size]
        replies = []
        netns = self.netns
        is_root = linux_vnet.is_root_netns(netns)
        extra_ifaces = host_interfaces() if is_root else ()

        if kind == RTM_GETLINK:
            vlinks = linux_vnet.list_links(netns) if netns is not None else []
            is_dump = bool(req_flags & NLM_F_DUMP)
            if not is_dump:
                req_idx = 0
                req_name = None
                if len(data) >= NLMSGHDR.size + IFINFOMSG.size:
                    _, _, req_idx, _, _ = IFINFOMSG.unpack_from(data, NLMSGHDR.size)
                    attrs = self._parse_nlas(data, NLMSGHDR.size + IFINFOMSG.size)
                    if IFLA_IFNAME in attrs:
                        req_name = attrs[IFLA_IFNAME].rstrip(b"\0").decode("ascii", errors="replace")
                matched_v = next((lk for lk in vlinks
                                  if (req_idx and lk.index == req_idx) or (req_name is not None and lk.name == req_name)), None)
                if matched_v is not None:
                    replies.append(self._link_msg(matched_v, 0, seq, reply_pid))
                else:
                    matched_h = next((h for h in extra_ifaces
                                      if (req_idx and h[0] == req_idx) or (req_name is not None and h[1].decode("ascii", errors="replace") == req_name)), None)
                    if matched_h is not None:
                        replies.append(self._host_link_msg(matched_h[0], matched_h[1], 0, seq, reply_pid))
                    else:
                        replies.append(self._ack(-linux_vnet.ENODEV, seq, reply_pid, req_hdr))
            else:
                for lk in vlinks:
                    replies.append(self._link_msg(lk, NLM_F_MULTI, seq, reply_pid))
                for index, name, _ in extra_ifaces:
                    replies.append(self._host_link_msg(index, name, NLM_F_MULTI, seq, reply_pid))
                replies.append(self._msg(NLMSG_DONE, NLM_F_MULTI, seq, reply_pid, struct.pack("<i", 0)))

        elif kind in (RTM_NEWLINK, RTM_SETLINK):
            if len(data) < NLMSGHDR.size + IFINFOMSG.size or netns is None:
                replies.append(self._ack(-EINVAL, seq, reply_pid, req_hdr))
            else:
                _, _, ifi_index, ifi_flags, ifi_change = IFINFOMSG.unpack_from(data, NLMSGHDR.size)
                attrs = self._parse_nlas(data, NLMSGHDR.size + IFINFOMSG.size)
                ifname = attrs[IFLA_IFNAME].rstrip(b"\0").decode("ascii", errors="replace") if IFLA_IFNAME in attrs else None
                mtu = struct.unpack_from("<I", attrs[IFLA_MTU], 0)[0] if IFLA_MTU in attrs and len(attrs[IFLA_MTU]) >= 4 else None
                mac = attrs[IFLA_ADDRESS][:6] if IFLA_ADDRESS in attrs and len(attrs[IFLA_ADDRESS]) >= 6 else None
                master = struct.unpack_from("<I", attrs[IFLA_MASTER], 0)[0] if IFLA_MASTER in attrs and len(attrs[IFLA_MASTER]) >= 4 else None
                target_ns = self._resolve_target_netns(attrs, calls)
                if isinstance(target_ns, int):
                    replies.append(self._ack(target_ns, seq, reply_pid, req_hdr))
                elif kind == RTM_NEWLINK and (req_flags & NLM_F_CREATE):
                    linfo = self._parse_nlas(attrs[IFLA_LINKINFO], 0) if IFLA_LINKINFO in attrs else {}
                    lkind = linfo.get(IFLA_INFO_KIND, b"").rstrip(b"\0").decode("ascii", errors="replace")
                    if lkind == "bridge":
                        res = linux_vnet.create_bridge(netns, name=ifname, mac=mac, mtu=mtu or 1500, flags=ifi_flags)
                        err = res if isinstance(res, int) else 0
                    elif lkind == "dummy":
                        res = linux_vnet.create_dummy(netns, name=ifname, mac=mac, mtu=mtu or 1500, flags=ifi_flags)
                        err = res if isinstance(res, int) else 0
                    elif lkind == "veth":
                        peer_name = None
                        peer_mac = None
                        peer_flags = 0
                        peer_ns = None
                        res = None
                        if IFLA_INFO_DATA in linfo:
                            idata = self._parse_nlas(linfo[IFLA_INFO_DATA], 0)
                            if VETH_INFO_PEER in idata and len(idata[VETH_INFO_PEER]) >= IFINFOMSG.size:
                                pbuf = idata[VETH_INFO_PEER]
                                _, _, _, peer_flags, _ = IFINFOMSG.unpack_from(pbuf, 0)
                                pattrs = self._parse_nlas(pbuf, IFINFOMSG.size)
                                if IFLA_IFNAME in pattrs:
                                    peer_name = pattrs[IFLA_IFNAME].rstrip(b"\0").decode("ascii", errors="replace")
                                if IFLA_ADDRESS in pattrs and len(pattrs[IFLA_ADDRESS]) >= 6:
                                    peer_mac = pattrs[IFLA_ADDRESS][:6]
                                pns = self._resolve_target_netns(pattrs, calls)
                                if isinstance(pns, int):
                                    err = pns
                                    res = pns
                                else:
                                    peer_ns = pns
                        if not isinstance(res, int):
                            res = linux_vnet.create_veth(
                                netns, name=ifname, peer_name=peer_name, peer_netns=peer_ns,
                                mac=mac, peer_mac=peer_mac, mtu=mtu or 1500,
                                flags=ifi_flags, peer_flags=peer_flags,
                            )
                            err = res if isinstance(res, int) else 0
                            if err == 0 and master is not None:
                                linux_vnet.set_link(netns, index=res[0].index, master_idx=master)
                    else:
                        err = -EOPNOTSUPP
                    replies.append(self._ack(err, seq, reply_pid, req_hdr))
                else:
                    # Modify existing link (up/down, rename, master, netns move, mtu, mac).
                    new_name = ifname if ifi_index else None
                    err = linux_vnet.set_link(
                        netns, index=ifi_index, name=None if ifi_index else ifname,
                        new_name=new_name, flags=ifi_flags, change=ifi_change,
                        mtu=mtu, mac=mac, master_idx=master, target_netns=target_ns,
                    )
                    # Allow no-op success on host interfaces in root netns.
                    if err == -linux_vnet.ENODEV and is_root and any(h[0] == ifi_index or (ifname and h[1].decode("ascii", errors="replace") == ifname) for h in extra_ifaces):
                        err = 0
                    replies.append(self._ack(err, seq, reply_pid, req_hdr))

        elif kind == RTM_DELLINK:
            if len(data) < NLMSGHDR.size + IFINFOMSG.size or netns is None:
                replies.append(self._ack(-EINVAL, seq, reply_pid, req_hdr))
            else:
                _, _, ifi_index, _, _ = IFINFOMSG.unpack_from(data, NLMSGHDR.size)
                attrs = self._parse_nlas(data, NLMSGHDR.size + IFINFOMSG.size)
                ifname = attrs[IFLA_IFNAME].rstrip(b"\0").decode("ascii", errors="replace") if IFLA_IFNAME in attrs else None
                err = linux_vnet.delete_link(netns, index=ifi_index, name=ifname)
                replies.append(self._ack(err, seq, reply_pid, req_hdr))

        elif kind == RTM_GETADDR:
            family = data[NLMSGHDR.size] if len(data) > NLMSGHDR.size else AF_UNSPEC
            filter_idx = 0
            if len(data) >= NLMSGHDR.size + IFADDRMSG.size:
                _, _, _, _, filter_idx = IFADDRMSG.unpack_from(data, NLMSGHDR.size)
            vlinks = linux_vnet.list_links(netns) if netns is not None else []
            for lk in vlinks:
                if filter_idx and lk.index != filter_idx:
                    continue
                for a in lk.addrs:
                    if family not in (AF_UNSPEC, a.family):
                        continue
                    body = IFADDRMSG.pack(a.family, a.prefix, a.flags & 0xFF, a.scope, lk.index)
                    body += self._nla(IFA_ADDRESS, a.address)
                    if a.family == AF_INET:
                        body += self._nla(IFA_LOCAL, a.address)
                        body += self._nla(IFA_LABEL, (a.label or lk.name).encode("ascii") + b"\0")
                    replies.append(self._msg(RTM_NEWADDR, NLM_F_MULTI, seq, reply_pid, body))
            for index, name, addresses in extra_ifaces:
                if filter_idx and index != filter_idx:
                    continue
                for afam, address, prefix in addresses:
                    if family not in (AF_UNSPEC, afam):
                        continue
                    link_local = afam == AF_INET6 and address[0] == 0xFE and address[1] & 0xC0 == 0x80
                    scope = RT_SCOPE_LINK if link_local else RT_SCOPE_UNIVERSE
                    body = IFADDRMSG.pack(afam, prefix, 0, scope, index) + self._nla(IFA_ADDRESS, address)
                    if afam == AF_INET:
                        body += self._nla(IFA_LOCAL, address) + self._nla(IFA_LABEL, name + b"\0")
                    replies.append(self._msg(RTM_NEWADDR, NLM_F_MULTI, seq, reply_pid, body))
            replies.append(self._msg(NLMSG_DONE, NLM_F_MULTI, seq, reply_pid, struct.pack("<i", 0)))

        elif kind in (RTM_NEWADDR, RTM_DELADDR):
            if len(data) < NLMSGHDR.size + IFADDRMSG.size or netns is None:
                replies.append(self._ack(-EINVAL, seq, reply_pid, req_hdr))
            else:
                afam, prefix, aflags, ascope, aindex = IFADDRMSG.unpack_from(data, NLMSGHDR.size)
                attrs = self._parse_nlas(data, NLMSGHDR.size + IFADDRMSG.size)
                raw_addr = attrs.get(IFA_LOCAL) or attrs.get(IFA_ADDRESS)
                label = attrs[IFA_LABEL].rstrip(b"\0").decode("ascii", errors="replace") if IFA_LABEL in attrs else ""
                expected_len = 4 if afam == AF_INET else (16 if afam == AF_INET6 else 0)
                if not raw_addr or len(raw_addr) < expected_len:
                    err = -EINVAL
                else:
                    addr_bytes = raw_addr[:expected_len]
                    if kind == RTM_NEWADDR:
                        err = linux_vnet.add_addr(netns, aindex, afam, addr_bytes, prefix, label=label, scope=ascope, flags=aflags)
                        if err == -linux_vnet.EEXIST and (req_flags & NLM_F_REPLACE or not (req_flags & NLM_F_EXCL)):
                            err = 0
                    else:
                        err = linux_vnet.del_addr(netns, aindex, afam, addr_bytes, prefix)
                replies.append(self._ack(err, seq, reply_pid, req_hdr))

        elif kind == RTM_GETROUTE:
            family = data[NLMSGHDR.size] if len(data) > NLMSGHDR.size else AF_UNSPEC
            is_dump = bool(req_flags & NLM_F_DUMP)
            if not is_dump and len(data) >= NLMSGHDR.size + RTMSG.size and netns is not None:
                # Single route lookup (e.g. `ip route get` / Go netlink RouteGet).
                rtm_fam = data[NLMSGHDR.size]
                attrs = self._parse_nlas(data, NLMSGHDR.size + RTMSG.size)
                dst = attrs.get(RTA_DST)
                if dst and rtm_fam in (AF_INET, AF_INET6):
                    route, out_link = linux_vnet._find_best_route(netns, rtm_fam, dst)
                    if route is not None and out_link is not None:
                        body = RTMSG.pack(rtm_fam, 32 if rtm_fam == AF_INET else 128, 0, 0,
                                          route.table, route.protocol, route.scope, route.kind, 0)
                        body += self._nla(RTA_DST, dst) + self._nla(RTA_OIF, struct.pack("<I", out_link.index))
                        if route.gateway is not None:
                            body += self._nla(RTA_GATEWAY, route.gateway)
                        if route.prefsrc is not None:
                            body += self._nla(RTA_PREFSRC, route.prefsrc)
                        replies.append(self._msg(RTM_NEWROUTE, 0, seq, reply_pid, body))
                    elif is_root and extra_ifaces:
                        idx0 = extra_ifaces[0][0]
                        body = RTMSG.pack(rtm_fam, 32 if rtm_fam == AF_INET else 128, 0, 0,
                                          RT_TABLE_MAIN, RTPROT_KERNEL, RT_SCOPE_UNIVERSE, RTN_UNICAST, 0)
                        body += self._nla(RTA_DST, dst) + self._nla(RTA_OIF, struct.pack("<I", idx0))
                        replies.append(self._msg(RTM_NEWROUTE, 0, seq, reply_pid, body))
                    else:
                        replies.append(self._ack(-ENETUNREACH, seq, reply_pid, req_hdr))
                else:
                    replies.append(self._ack(-EINVAL, seq, reply_pid, req_hdr))
            else:
                vroutes = linux_vnet.list_routes(netns, family=family) if netns is not None else []
                for r in vroutes:
                    body = RTMSG.pack(r.family, r.dst_len, 0, 0, r.table, r.protocol, r.scope, r.kind, 0)
                    if r.dst_len > 0:
                        body += self._nla(RTA_DST, r.dst)
                    if r.gateway is not None:
                        body += self._nla(RTA_GATEWAY, r.gateway)
                    if r.prefsrc is not None:
                        body += self._nla(RTA_PREFSRC, r.prefsrc)
                    if r.oif:
                        body += self._nla(RTA_OIF, struct.pack("<I", r.oif))
                    if r.priority:
                        body += self._nla(RTA_PRIORITY, struct.pack("<I", r.priority))
                    replies.append(self._msg(RTM_NEWROUTE, NLM_F_MULTI, seq, reply_pid, body))
                default_route = host_default_route(extra_ifaces) if family in (AF_UNSPEC, AF_INET) else None
                for index, _, addresses in extra_ifaces:
                    for addr_fam, address, prefix in addresses:
                        if family not in (AF_UNSPEC, addr_fam):
                            continue
                        if addr_fam == AF_INET:
                            ip_int = struct.unpack("!I", address)[0]
                            mask = ((0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF) if prefix else 0
                            dst = struct.pack("!I", ip_int & mask)
                            body = RTMSG.pack(AF_INET, prefix, 0, 0, RT_TABLE_MAIN, RTPROT_KERNEL, RT_SCOPE_LINK, RTN_UNICAST, 0)
                            body += self._nla(RTA_DST, dst) + self._nla(RTA_PREFSRC, address) + self._nla(RTA_OIF, struct.pack("<I", index))
                            replies.append(self._msg(RTM_NEWROUTE, NLM_F_MULTI, seq, reply_pid, body))
                        elif addr_fam == AF_INET6:
                            body = RTMSG.pack(AF_INET6, prefix, 0, 0, RT_TABLE_MAIN, RTPROT_KERNEL, RT_SCOPE_LINK, RTN_UNICAST, 0)
                            body += self._nla(RTA_DST, address) + self._nla(RTA_OIF, struct.pack("<I", index))
                            replies.append(self._msg(RTM_NEWROUTE, NLM_F_MULTI, seq, reply_pid, body))
                if default_route is not None:
                    d_idx, _, d_gw, d_src = default_route
                    dbody = RTMSG.pack(AF_INET, 0, 0, 0, RT_TABLE_MAIN, RTPROT_KERNEL, RT_SCOPE_UNIVERSE, RTN_UNICAST, 0)
                    dbody += self._nla(RTA_GATEWAY, d_gw) + self._nla(RTA_OIF, struct.pack("<I", d_idx)) + self._nla(RTA_PREFSRC, d_src)
                    replies.append(self._msg(RTM_NEWROUTE, NLM_F_MULTI, seq, reply_pid, dbody))
                replies.append(self._msg(NLMSG_DONE, NLM_F_MULTI, seq, reply_pid, struct.pack("<i", 0)))

        elif kind in (RTM_NEWROUTE, RTM_DELROUTE):
            if len(data) < NLMSGHDR.size + RTMSG.size or netns is None:
                replies.append(self._ack(-EINVAL, seq, reply_pid, req_hdr))
            else:
                rtm_fam, dst_len, _, _, table, proto, scope, _, _ = RTMSG.unpack_from(data, NLMSGHDR.size)
                attrs = self._parse_nlas(data, NLMSGHDR.size + RTMSG.size)
                if RTA_TABLE in attrs and len(attrs[RTA_TABLE]) >= 4:
                    table = struct.unpack_from("<I", attrs[RTA_TABLE], 0)[0]
                if not table:
                    table = RT_TABLE_MAIN
                dst = attrs.get(RTA_DST)
                gw = attrs.get(RTA_GATEWAY)
                oif = struct.unpack_from("<I", attrs[RTA_OIF], 0)[0] if RTA_OIF in attrs and len(attrs[RTA_OIF]) >= 4 else 0
                prefsrc = attrs.get(RTA_PREFSRC)
                prio = struct.unpack_from("<I", attrs[RTA_PRIORITY], 0)[0] if RTA_PRIORITY in attrs and len(attrs[RTA_PRIORITY]) >= 4 else 0
                if rtm_fam not in (AF_INET, AF_INET6):
                    err = -EAFNOSUPPORT
                elif kind == RTM_NEWROUTE:
                    err = linux_vnet.add_route(netns, rtm_fam, dst, dst_len, gateway=gw, oif=oif,
                                               prefsrc=prefsrc, table=table, protocol=proto or RTPROT_BOOT,
                                               scope=scope, priority=prio)
                else:
                    err = linux_vnet.del_route(netns, rtm_fam, dst, dst_len, gateway=gw, oif=oif, table=table)
                replies.append(self._ack(err, seq, reply_pid, req_hdr))

        elif kind in (RTM_GETNEIGH, RTM_GETRULE):
            replies.append(self._msg(NLMSG_DONE, NLM_F_MULTI, seq, reply_pid, struct.pack("<i", 0)))
        elif kind in (RTM_NEWNEIGH, RTM_DELNEIGH, RTM_NEWRULE, RTM_DELRULE):
            replies.append(self._ack(0, seq, reply_pid, req_hdr))
        else:
            replies.append(self._ack(-EOPNOTSUPP, seq, reply_pid, req_hdr))

        with self.lock:
            self.queue.append(b"".join(replies))
        description.notify()
        return len(data)

    def recv(self, description, total, flags):
        with self.lock:
            if not self.queue:
                return -EAGAIN
            packet = self.queue[0] if flags & MSG_PEEK else self.queue.popleft()
        return packet[:total], len(packet)

    def write(self, calls, description, data):
        return self.handle_request(data, calls.call.tgid, description, calls=calls)

    def read(self, calls, description, total):
        result = self.recv(description, total, 0)
        return result if isinstance(result, int) else result[0]


class SeqPacket:
    """In-service connected AF_UNIX SOCK_SEQPACKET endpoint (macOS lacks
    AF_UNIX SOCK_SEQPACKET). Preserves message boundaries, EOF/POLLHUP on peer
    close or shutdown, and SCM_RIGHTS fd passing."""
    kind = "[seqpacket]"

    def __init__(self, lock):
        self.lock = lock
        self.peer = None
        self.description = None
        self.queue = collections.deque()
        self.closed = False
        self.shut_rd = False
        self.shut_wr = False

    def ready(self):
        with self.lock:
            events = 0
            if self.queue or self.peer.closed or self.peer.shut_wr or self.shut_rd:
                events |= select.POLLIN
            if self.peer.closed:
                events |= select.POLLHUP
            if not self.closed and not self.shut_wr and not self.peer.closed and not self.peer.shut_rd:
                events |= select.POLLOUT
            return events

    def stat(self):
        now = time.time_ns()
        return type("Stat", (), dict(
            st_dev=0, st_ino=id(self) & 0xFFFFFFFF, st_mode=stat.S_IFSOCK | 0o777, st_nlink=1,
            st_rdev=0, st_size=0, st_blksize=4096, st_blocks=0,
            st_atime_ns=now, st_mtime_ns=now, st_ctime_ns=now))()

    def send(self, calls, description, data, flags=0, rights=()):
        with self.lock:
            if self.shut_wr or self.peer.closed or self.peer.shut_rd:
                return -EPIPE
            passed = [d.get() for d in rights]
            self.peer.queue.append((bytes(data), passed))
            peer_desc = self.peer.description
        if peer_desc is not None:
            peer_desc.rearm()
            peer_desc.notify()
        return len(data)

    def recv(self, calls, description, total, flags=0):
        nonblock = bool((description.flags & O_NONBLOCK) or (flags & MSG_DONTWAIT))
        timeout = description.net.timeout(select.POLLIN) if description.net else None
        timeout_ms = None if timeout is None else timeout * 1000
        while True:
            with self.lock:
                if self.queue:
                    if flags & MSG_PEEK:
                        payload, rights = self.queue[0]
                        rights = [d.get() for d in rights]
                    else:
                        payload, rights = self.queue.popleft()
                    real = len(payload)
                    mflags = HOST_MSG_TRUNC if real > total else 0
                    return payload[:total], real, mflags, rights
                if self.peer.closed or self.peer.shut_wr or self.shut_rd:
                    return b"", 0, 0, []
            if nonblock:
                description.rearm()
                return -EAGAIN
            revents = linux_files.wait_ready(calls.call, [(description, select.POLLIN)], timeout_ms)
            if revents is None:
                return -EINTR
            if not revents[0]:
                return -EAGAIN

    def write(self, calls, description, data):
        return self.send(calls, description, data, 0, ())

    def read(self, calls, description, total):
        result = self.recv(calls, description, total, 0)
        if isinstance(result, int):
            return result
        data, _, _, rights = result
        for d in rights:
            d.put()
        return data

    def shutdown(self, how):
        with self.lock:
            if how in (socket.SHUT_RD, socket.SHUT_RDWR):
                self.shut_rd = True
            if how in (socket.SHUT_WR, socket.SHUT_RDWR):
                self.shut_wr = True
            mine, peer_desc = self.description, self.peer.description
        if mine is not None:
            mine.rearm()
            mine.notify()
        if peer_desc is not None:
            peer_desc.rearm()
            peer_desc.notify()

    def close(self):
        with self.lock:
            self.closed = True
            dropped = list(self.queue)
            self.queue.clear()
            peer_desc = self.peer.description
        for _, rights in dropped:
            for d in rights:
                d.put()
        if peer_desc is not None:
            peer_desc.rearm()
            peer_desc.notify()


def info(description):
    """The description's Socket, or None if it is not a socket. A host
    socket the runner passed in gets one on first use."""
    if description.net:
        return description.net
    try:
        if not stat.S_ISSOCK(os.fstat(description.host).st_mode):
            return None
        with socket.socket(fileno=os.dup(description.host)) as sock:
            family, kind = LINUX_FAMILIES.get(sock.family, AF_UNSPEC), sock.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE)
    except OSError:
        return None
    description.net = Socket(family, kind, 0)
    return description.net


def checked(description, raw=False):
    """(Socket, 0), or (None, negative errno). Raw IP sockets only pass
    when the caller handles them (raw)."""
    if description is None:
        return None, -EBADF
    net = info(description)
    if net and not raw and isinstance(description.anon, linux_netfilter.RawIP):
        return None, -EOPNOTSUPP
    return (net, 0) if net else (None, -ENOTSOCK)


def on_socket(host, action):
    """action(socket) on a host descriptor the caller still owns."""
    sock = socket.socket(fileno=host)
    try:
        return action(sock)
    finally:
        sock.detach()


def failed(error):
    return -linux_files.linux_errno(error)


def caller_cred(calls):
    uid, gid = linux_files.creds(calls.call) if linux_files.creds else (0, 0)
    return (calls.call.tgid, uid, gid)


def cleanup():
    """Removes all abstract socket directories created by this service, and
    the host sockets and FIFOs of guest volumes'."""
    linux_ns.cleanup_net_namespaces()
    if linux_files.guest_nodes is not None:
        shutil.rmtree(linux_files.guest_nodes, ignore_errors=True)


def read_address(calls, address, length):
    if length > SOCKADDR_MAX or length < 2:
        return -EINVAL
    raw = linux_files.memory.read(calls.root, address, length)
    return -EFAULT if raw is None else raw


@contextlib.contextmanager
def short_unix_path(netns, path):
    """Yields a host path fitting macOS's sun_path limit. When a real host
    socket path exceeds HOST_UNIX_PATH_MAX, temporarily symlinks its parent
    directory inside netns's short /tmp directory."""
    if not isinstance(path, str) or len(os.fsencode(path)) <= HOST_UNIX_PATH_MAX:
        yield path
        return
    parent, base = os.path.split(path)
    link = os.path.join(netns.ensure_abstract_dir(), secrets.token_hex(3))
    os.symlink(parent, link)
    try:
        yield os.path.join(link, base)
    finally:
        try:
            os.unlink(link)
        except OSError:
            pass


def guest_socket(identity, binding):
    """The host path of the socket on a guest volume whose inode identity
    ("<dev>-<ino>") the VFS staged. The VFS made the inode for a bind, so an
    old host socket under that identity is a leftover."""
    host = linux_files.guest_node("s", identity)
    if binding and os.path.lexists(host):
        os.unlink(host)
    return host


def unix_target(calls, net, raw, binding):
    """(host path, abstract name or None) for a Linux sockaddr_un, or a negative errno."""
    path = raw[2:UNIX_PATH_MAX + 2]
    if path[:1] == b"\0":
        return net.netns.abstract_path(path[1:]), path[1:]
    client = linux_files.descriptor_client
    staged = client and client.staged_path(calls.call, "socket")
    if isinstance(staged, tuple) and staged[0] == "/.nano-socket":
        return guest_socket(staged[1], binding), None
    if isinstance(staged, tuple) and staged[0] == "/.nano-remote":
        return client.socket_target(calls.call, staged[1], binding)
    path = path.split(b"\0", 1)[0]
    if not path:
        return -EINVAL
    resolved = linux_files.walk(calls.files.cwd, os.fsdecode(path), not binding,
                                mounts=calls.fs, chroot=calls.files.chroot)
    if isinstance(resolved, int):
        return resolved
    parts, _ = resolved
    if linux_proc.inside(parts) or linux_files.device(parts):
        return -EACCES if binding else -ECONNREFUSED
    host = calls.fs.unix_path(parts, binding=binding)
    if isinstance(host, int):
        return host
    if len(os.fsencode(host)) > HOST_UNIX_PATH_MAX:
        short_len = len(os.fsencode(net.netns.ensure_abstract_dir())) + 8 + len(os.fsencode(os.path.basename(host)))
        if short_len > HOST_UNIX_PATH_MAX:
            return -ENAMETOOLONG
    return host, None


def _parse_inet_raw(net, raw):
    """Parses Linux sockaddr_in / sockaddr_in6 into (ip_str, port, flow, scope) or negative errno."""
    family = struct.unpack_from("<H", raw)[0]
    if family != net.domain:
        return -EAFNOSUPPORT
    if family == AF_INET:
        if len(raw) < 16:
            return -EINVAL
        port, = struct.unpack_from(">H", raw, 2)
        return socket.inet_ntop(socket.AF_INET, raw[4:8]), port, 0, 0
    if family == AF_INET6:
        if len(raw) < 24:
            return -EINVAL
        port, flow = struct.unpack_from(">HI", raw, 2)
        scope = struct.unpack_from("<I", raw, 24)[0] if len(raw) >= 28 else 0
        return socket.inet_ntop(socket.AF_INET6, raw[8:24]), port, flow, scope
    return -EAFNOSUPPORT


def _virt_linux_address(domain, virt_pair):
    """Converts (ip_str, port) to a Linux sockaddr for domain (AF_INET or AF_INET6)."""
    ip_str, port = virt_pair
    if domain == AF_INET:
        if ip_str.startswith("::ffff:"):
            ip_str = ip_str[7:]
        return linux_address(socket.AF_INET, (ip_str, port))
    if ":" not in ip_str:
        ip_str = "::ffff:" + ip_str
    return linux_address(socket.AF_INET6, (ip_str, port, 0, 0))


def _ensure_virtual_source_bound(description, net, src_virt_ip):
    """Binds an unbound host socket to ephemeral loopback and registers it in
    linux_vnet so accept()/recvfrom() reports the container's virtual IP and
    UDP replies route back."""
    if net.backing_port is not None:
        return
    if net.domain == AF_INET:
        bind_addr = ("127.0.0.1", 0)
    else:
        bind_addr = ("::", 0, 0, 0) if not net.v6only else ("::1", 0, 0, 0)
    try:
        on_socket(description.host, lambda s: s.bind(bind_addr))
        local = on_socket(description.host, lambda s: s.getsockname())
    except OSError:
        return
    backing_ip, backing_port = local[0], local[1]
    net.backing_port = backing_port
    src_ip = src_virt_ip or ("127.0.0.1" if net.domain == AF_INET else "::1")
    if net.kind == SOCK_DGRAM and net.netns is not None:
        with linux_vnet.VNET_LOCK:
            st = linux_vnet.ensure_state(net.netns)
            vport = st.alloc_ephemeral_port(net.protocol, net.domain, src_ip) or backing_port
            linux_vnet.commit_bind(
                net.netns, net.protocol, net.domain, src_ip, vport,
                backing_ip, backing_port, v6only=net.v6only,
                reuseaddr=net.reuseaddr, reuseport=net.reuseport,
                is_virtual_backing=True, sock_id=id(net),
            )
        net.virt_local = (src_ip, vport)
    else:
        linux_vnet.register_ephemeral_peer(net.protocol, backing_port, src_ip, backing_port)
        net.virt_local = (src_ip, backing_port)


def host_address(calls, net, raw, binding=False):
    """The host address for a Linux one, as Python's socket module takes it,
    or a negative errno. A Unix address also gives its abstract name."""
    family = struct.unpack_from("<H", raw)[0]
    if family != net.domain:
        return -EAFNOSUPPORT if net.domain != AF_UNIX else -EINVAL
    if family == AF_INET:
        if len(raw) < 16:
            return -EINVAL
        port, = struct.unpack_from(">H", raw, 2)
        return (socket.inet_ntop(socket.AF_INET, raw[4:8]), port), None
    if family == AF_INET6:
        if len(raw) < 24:
            return -EINVAL
        port, flow = struct.unpack_from(">HI", raw, 2)
        scope = struct.unpack_from("<I", raw, 24)[0] if len(raw) >= 28 else 0
        return (socket.inet_ntop(socket.AF_INET6, raw[8:24]), port, flow, scope), None
    return unix_target(calls, net, raw, binding)


def unix_address(name):
    """Linux's sockaddr_un for a path (bytes) or abstract name (b"\\0" + name)."""
    if not name:
        return struct.pack("<H", AF_UNIX)
    return struct.pack("<H", AF_UNIX) + name + (b"" if name[:1] == b"\0" else b"\0")


def linux_address(family, address, netns=None, fs=None):
    """Linux's sockaddr for an address Python's socket module returned."""
    if family == socket.AF_INET:
        return struct.pack("<H", AF_INET) + struct.pack(">H", address[1]) + \
            socket.inet_pton(socket.AF_INET, address[0]) + bytes(8)
    if family == socket.AF_INET6:
        host = address[0].split("%", 1)[0]
        return struct.pack("<H", AF_INET6) + struct.pack(">HI", address[1], address[2]) + \
            socket.inet_pton(socket.AF_INET6, host) + struct.pack("<I", address[3])
    if isinstance(address, bytes):
        address = os.fsdecode(address)
    if not address:
        return unix_address(b"")
    if netns is not None:
        name = netns.lookup_abstract(address)
        if name is not None:
            return unix_address(b"\0" + name)
    mounts = fs if fs is not None else linux_files.fs
    if mounts is not None:
        mapped = mounts.guest_path_for_host(address)
        if mapped:
            return unix_address(os.fsencode(mapped))
    return unix_address(b"")


def put_address(calls, address, length_address, data):
    """Writes a Linux sockaddr where the guest asked for one, truncated to its
    buffer, with the full length, as Linux does."""
    if not address or not length_address:
        return 0
    raw = linux_files.memory.read(calls.root, length_address, 4)
    if raw is None:
        return -EFAULT
    room = struct.unpack("<i", raw)[0]
    if room < 0:
        return -EINVAL
    if not linux_files.memory.write(calls.root, address, data[:room]) or \
            not linux_files.memory.write(calls.root, length_address, struct.pack("<I", len(data))):
        return -EFAULT
    return 0


def new_socket(calls, host, net, flags):
    host.setblocking(False)
    description = Description(host.detach(), O_RDWR | flags & SOCK_NONBLOCK, None, False)
    description.net = net
    return calls.files.install(description, bool(flags & SOCK_CLOEXEC))


def kind_and_flags(kind):
    flags = kind & (SOCK_NONBLOCK | SOCK_CLOEXEC)
    if kind & ~0xF & ~flags:
        return None, None
    return kind & 0xF, flags


def socket_call(calls, domain, kind, protocol):
    kind, flags = kind_and_flags(kind)
    if kind is None:
        return -EINVAL
    if domain == AF_NETLINK:
        if kind not in (SOCK_RAW, SOCK_DGRAM):
            return -ESOCKTNOSUPPORT
        if protocol == NETLINK_NETFILTER:
            nl = linux_nfnetlink.Socket(netns=calls.ns.net)
        elif protocol == NETLINK_ROUTE:
            nl = Netlink(netns=calls.ns.net)
        else:
            return -EPROTONOSUPPORT
        description = Description(-1, O_RDWR | flags & SOCK_NONBLOCK, None, False, anon=nl)
        description.net = Socket(AF_NETLINK, kind, protocol, netns=calls.ns.net)
        return calls.files.install(description, bool(flags & SOCK_CLOEXEC))
    if domain not in HOST_FAMILIES:
        return -EAFNOSUPPORT
    if kind == SOCK_RAW and domain != AF_UNIX and protocol == IPPROTO_RAW:
        # Raw IP sockets carry only the netfilter socket options iptables uses.
        description = Description(-1, O_RDWR | flags & SOCK_NONBLOCK, None, False, anon=linux_netfilter.RawIP())
        description.net = Socket(domain, kind, protocol, netns=calls.ns.net)
        return calls.files.install(description, bool(flags & SOCK_CLOEXEC))
    if kind not in HOST_TYPES or domain != AF_UNIX and kind == SOCK_SEQPACKET:
        return -ESOCKTNOSUPPORT
    allowed = {AF_UNIX: (0, AF_UNIX)}.get(domain) or {SOCK_STREAM: (0, IPPROTO_TCP), SOCK_DGRAM: (0, IPPROTO_UDP)}[kind]
    if protocol not in allowed:
        return -EPROTONOSUPPORT
    try:
        host = socket.socket(HOST_FAMILIES[domain], HOST_TYPES[kind], 0)
        if domain == AF_INET6:
            # Linux defaults IPV6_V6ONLY to 0 (dual-stack), whereas macOS defaults to 1.
            try:
                host.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            except OSError:
                pass
    except OSError as error:
        return failed(error)
    standard = 0 if domain == AF_UNIX else IPPROTO_TCP if kind == SOCK_STREAM else IPPROTO_UDP
    return new_socket(calls, host, Socket(domain, kind, standard, netns=calls.ns.net), flags)


def socketpair(calls, domain, kind, protocol, address):
    if domain != AF_UNIX:
        return -EAFNOSUPPORT
    kind, flags = kind_and_flags(kind)
    if kind is None:
        return -EINVAL
    if kind not in HOST_TYPES:
        return -ESOCKTNOSUPPORT
    if protocol not in (0, AF_UNIX):
        return -EPROTONOSUPPORT
    try:
        ends = socket.socketpair(socket.AF_UNIX, HOST_TYPES[kind])
    except OSError as error:
        if kind == SOCK_SEQPACKET:
            return seqpacket_pair(calls, flags, address)
        return failed(error)
    fds = []
    cred = caller_cred(calls)
    for end in ends:
        net = Socket(AF_UNIX, kind, 0, netns=calls.ns.net)
        net.peercred = cred
        fd = new_socket(calls, end, net, flags)
        if fd < 0:
            for installed in fds:
                calls.files.close(installed)
            return fd
        fds.append(fd)
    if not linux_files.memory.write(calls.root, address, struct.pack("<ii", *fds)):
        for fd in fds:
            calls.files.close(fd)
        return -EFAULT
    return 0


def seqpacket_pair(calls, flags, address):
    lock = threading.Lock()
    a, b = SeqPacket(lock), SeqPacket(lock)
    a.peer, b.peer = b, a
    fds = []
    cred = caller_cred(calls)
    for end in (a, b):
        description = Description(-1, O_RDWR | (flags & SOCK_NONBLOCK), None, False, anon=end)
        end.description = description
        net = Socket(AF_UNIX, SOCK_SEQPACKET, 0, netns=calls.ns.net)
        net.peercred = cred
        description.net = net
        fd = calls.files.install(description, bool(flags & SOCK_CLOEXEC))
        if fd < 0:
            description.put()
            for installed in fds:
                calls.files.close(installed)
            return fd
        fds.append(fd)
    if not linux_files.memory.write(calls.root, address, struct.pack("<ii", *fds)):
        for fd in fds:
            calls.files.close(fd)
        return -EFAULT
    return 0


def bind(calls, fd, address, length):
    raw = read_address(calls, address, length)
    if isinstance(raw, int):
        return raw
    with described(calls.files, fd) as description:
        net, denied = checked(description)
        if denied:
            return denied
        if net.domain == AF_NETLINK:
            if len(raw) < SOCKADDR_NL.size:
                return -EINVAL
            family, _, pid, groups = SOCKADDR_NL.unpack_from(raw, 0)
            if family != AF_NETLINK:
                return -EINVAL
            description.anon.pid = pid or calls.call.tgid
            description.anon.groups = groups
            return 0
        if net.domain == AF_UNIX and len(raw) == 2:
            return autobind(description, net)
        if net.domain in (AF_INET, AF_INET6):
            parsed = _parse_inet_raw(net, raw)
            if isinstance(parsed, int):
                return parsed
            ip_str, port, flow, scope = parsed
            prep = linux_vnet.prepare_bind(
                net.netns, net.protocol, net.domain, ip_str, port,
                v6only=net.v6only, reuseaddr=net.reuseaddr, reuseport=net.reuseport,
                sock_id=id(net),
            )
            if isinstance(prep, int):
                return prep
            host_addr, virt_ip, virt_port, is_virt = prep
            if not is_virt and net.domain == AF_INET6:
                host_addr = (host_addr[0], host_addr[1], flow, scope)
            try:
                on_socket(description.host, lambda s: s.bind(host_addr))
                actual = on_socket(description.host, lambda s: s.getsockname())
            except OSError as error:
                return failed(error)
            backing_ip, backing_port = actual[0], actual[1]
            if not is_virt and virt_port == 0:
                virt_port = backing_port
            linux_vnet.commit_bind(
                net.netns, net.protocol, net.domain, virt_ip, virt_port,
                backing_ip, backing_port, v6only=net.v6only,
                reuseaddr=net.reuseaddr, reuseport=net.reuseport,
                is_virtual_backing=is_virt, sock_id=id(net),
            )
            net.backing_port = backing_port
            if is_virt:
                net.virt_local = (virt_ip, virt_port)
            return 0
        target = host_address(calls, net, raw, binding=True)
        if isinstance(target, int):
            return target
        where, abstract = target
        if net.domain == AF_UNIX and net.name is not None:
            return -EINVAL
        try:
            if abstract is not None:
                return bind_abstract(description, net, abstract, where)
            with short_unix_path(net.netns, where) as target_path:
                on_socket(description.host, lambda s: s.bind(target_path))
        except OSError as error:
            return failed(error)
        if net.domain == AF_UNIX:
            net.name = raw[2:UNIX_PATH_MAX + 2].split(b"\0", 1)[0]
            net.bound_host = where
            if net.kind == SOCK_DGRAM:
                with net.netns.unix_peers_lock:
                    net.netns.unix_pending.setdefault(where, collections.deque())
        return 0


def bind_abstract(description, net, name, where):
    """Binds to an abstract name's host path. A leftover socket nothing
    listens on, from a service that ended uncleanly, is replaced."""
    netns = net.netns
    with netns.abstract_lock:
        if where in netns.abstract_names:
            return -EADDRINUSE
        if os.path.lexists(where):
            os.unlink(where)
        on_socket(description.host, lambda s: s.bind(where))
        netns.abstract_names[where] = name
    net.name, net.abstract, net.bound_host = b"\0" + name, where, where
    return 0


def autobind(description, net):
    """Linux names a Unix socket bound to an empty address: five hex digits
    in the abstract namespace."""
    if net.name is not None:
        return -EINVAL
    for _ in range(64):
        name = secrets.token_hex(3)[:5].encode()
        try:
            if bind_abstract(description, net, name, net.netns.abstract_path(name)) == 0:
                return 0
        except OSError as error:
            return failed(error)
    return -EADDRINUSE


def listen(calls, fd, backlog):
    with described(calls.files, fd) as description:
        net, denied = checked(description)
        if denied:
            return denied
        if net.kind == SOCK_DGRAM:
            return -EOPNOTSUPP
        try:
            on_socket(description.host, lambda s: s.listen(max(0, min(linux_files.signed(backlog, 32), 4096))))
        except OSError as error:
            return failed(error)
        net.listening = True
        if net.domain == AF_UNIX and net.bound_host:
            netns = net.netns
            with netns.unix_peers_lock:
                netns.unix_listeners[net.bound_host] = caller_cred(calls)
                netns.unix_pending.setdefault(net.bound_host, collections.deque())
        description.notify()
        return 0


def accept4(calls, fd, address, length_address, flags=0):
    if flags & ~(SOCK_NONBLOCK | SOCK_CLOEXEC):
        return -EINVAL
    with described(calls.files, fd) as description:
        net, denied = checked(description)
        if denied:
            return denied
        if net.kind == SOCK_DGRAM:
            return -EOPNOTSUPP
        accepted = calls.transfer(description, select.POLLIN,
                                  lambda: on_socket(description.host, lambda s: s._accept()))
        if isinstance(accepted, int):
            return accepted
        host, peer = accepted
        netns = net.netns
        child = Socket(net.domain, net.kind, net.protocol, netns=netns)
        child.name = net.name
        peer_out = None
        if net.domain == AF_UNIX:
            with netns.unix_peers_lock:
                queue = netns.unix_pending.get(net.bound_host)
                child.peercred = queue.popleft() if queue else (0, 0, 0)
        elif net.domain in (AF_INET, AF_INET6):
            if net.virt_local is not None:
                child.virt_local = net.virt_local
            if peer:
                peer_ip = peer[0].split("%", 1)[0]
                if peer_ip in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
                    vpeer = linux_vnet.lookup_peer_addr(net.protocol, peer[1])
                    if vpeer is not None:
                        child.virt_peer = vpeer
                        peer_out = _virt_linux_address(net.domain, vpeer)
        family = HOST_FAMILIES[net.domain]
        fd = new_socket(calls, socket.socket(family, HOST_TYPES[net.kind], 0, host), child, flags)
        if fd < 0:
            return fd
    if address and length_address:
        if peer_out is not None:
            addr_bytes = peer_out
        elif peer is None:
            addr_bytes = b""
        else:
            addr_bytes = linux_address(family, peer, netns=netns, fs=calls.fs)
        if put_address(calls, address, length_address, addr_bytes):
            calls.files.close(fd)
            return -EFAULT
    return fd


def accept(calls, fd, address, length_address):
    return accept4(calls, fd, address, length_address)


def connect(calls, fd, address, length):
    raw = read_address(calls, address, length)
    if isinstance(raw, int):
        return raw
    with described(calls.files, fd) as description:
        net, denied = checked(description)
        if denied:
            return denied
        netns = net.netns
        if net.domain in (AF_INET, AF_INET6):
            parsed = _parse_inet_raw(net, raw)
            if isinstance(parsed, int):
                return parsed
            dst_ip, dst_port, flow, scope = parsed
            routed = linux_vnet.resolve_connect(netns, net.protocol, net.domain, dst_ip, dst_port)
            if isinstance(routed, int):
                return routed
            mode, target_addr, vdst_ip, vdst_port, src_virt_ip = routed
            if mode == "drop":
                net.virt_peer = (vdst_ip, vdst_port)
                return 0
            if mode == "virtual":
                _ensure_virtual_source_bound(description, net, src_virt_ip)
            elif mode == "direct" and net.domain == AF_INET6:
                target_addr = (target_addr[0], target_addr[1], flow, scope)
            elif mode == "nat" and net.domain == AF_INET6:
                target_addr = (target_addr[0], target_addr[1], flow, scope)
            where, abstract = target_addr, None
            if mode in ("virtual", "nat") or linux_vnet.translated(net.domain, target_addr, vdst_ip, vdst_port):
                net.virt_peer = (vdst_ip, vdst_port)
        else:
            target = host_address(calls, net, raw)
            if isinstance(target, int):
                return target
            where, abstract = target
            mode, src_virt_ip = "direct", None
        queued = False
        if net.domain == AF_UNIX:
            cred = caller_cred(calls)
            with netns.unix_peers_lock:
                queue = netns.unix_pending.get(where)
                if queue is not None:
                    queue.append(cred)
                    queued = True
        try:
            with short_unix_path(netns, where) as target_path:
                on_socket(description.host, lambda s: s.connect(target_path))
        except BlockingIOError:
            if net.domain == AF_UNIX:
                with netns.unix_peers_lock:
                    net.peercred = netns.unix_listeners.get(where, (0, 0, 0))
            if description.flags & O_NONBLOCK:
                description.rearm()
                return -EINPROGRESS
            done = finish_connect(calls, description, net)
            if done:
                return done
        except OSError as error:
            if queued:
                with netns.unix_peers_lock:
                    queue = netns.unix_pending.get(where)
                    if queue:
                        try:
                            queue.remove(cred)
                        except ValueError:
                            pass
            if abstract is not None and error.errno == 2:
                return -ECONNREFUSED
            return failed(error)
        if net.domain == AF_UNIX:
            with netns.unix_peers_lock:
                net.peercred = netns.unix_listeners.get(where, (0, 0, 0))
            net.peer = raw[2:UNIX_PATH_MAX + 2]
            net.peer_host = where
            if net.peer[:1] != b"\0":
                net.peer = net.peer.split(b"\0", 1)[0]
        elif mode == "nat" and net.virt_local is None and src_virt_ip:
            try:
                local = on_socket(description.host, lambda s: s.getsockname())
                net.virt_local = (src_virt_ip, local[1])
            except OSError:
                pass
        description.notify()
        return 0


def finish_connect(calls, description, net):
    """Waits for a blocking connect the host started: 0 or a negative errno.
    A signal ends the wait with EINTR, and SO_SNDTIMEO with EINPROGRESS."""
    timeout = net.timeout(select.POLLOUT)
    deadline = None if timeout is None else time.monotonic() + timeout
    while True:
        poller = select.poll()
        poller.register(description.host, select.POLLOUT)
        remaining = None if deadline is None else max(0, (deadline - time.monotonic()) * 1000)
        results = linux_files.block(calls.call, poller, remaining)
        if results is None:
            return -EINTR
        if results:
            break
        if deadline is not None and time.monotonic() >= deadline:
            return -EINPROGRESS
    error = on_socket(description.host, lambda s: s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR))
    return failed(OSError(error, "")) if error else 0


def host_send_flags(flags):
    return flags & (MSG_OOB | MSG_DONTROUTE) | (HOST_MSG_EOR if flags & MSG_EOR else 0)


def linux_message_flags(flags):
    return flags & MSG_OOB | (MSG_EOR if flags & HOST_MSG_EOR else 0) | \
        (MSG_TRUNC if flags & HOST_MSG_TRUNC else 0) | (MSG_CTRUNC if flags & HOST_MSG_CTRUNC else 0)


def send(calls, fd, pieces, flags, address=0, address_length=0, rights=()):
    """Sends gathered pieces, with an optional destination and descriptions
    to pass. Returns the count sent or a negative errno."""
    if flags & ~SENDS:
        return -EINVAL
    with described(calls.files, fd) as description:
        net, denied = checked(description)
        denied = denied or calls.writable(description)
        if denied:
            return denied
        if net.domain == AF_NETLINK:
            data = calls.gather(pieces)
            if isinstance(data, int):
                return data
            return description.anon.handle_request(data, calls.call.tgid, description, calls=calls)
        if isinstance(description.anon, SeqPacket):
            data = calls.gather(pieces)
            if isinstance(data, int):
                return data
            return description.anon.send(calls, description, data, flags, rights)
        where = None
        drop_udp = False
        if address:
            raw = read_address(calls, address, address_length)
            if isinstance(raw, int):
                return raw
            if net.domain in (AF_INET, AF_INET6):
                parsed = _parse_inet_raw(net, raw)
                if isinstance(parsed, int):
                    return parsed
                dst_ip, dst_port, flow, scope = parsed
                routed = linux_vnet.resolve_connect(net.netns, net.protocol, net.domain, dst_ip, dst_port)
                if isinstance(routed, int):
                    return routed
                mode, target_addr, _, _, src_virt_ip = routed
                if mode == "drop":
                    drop_udp = True
                else:
                    if mode == "virtual":
                        _ensure_virtual_source_bound(description, net, src_virt_ip)
                    elif net.domain == AF_INET6:
                        target_addr = (target_addr[0], target_addr[1], flow, scope)
                    where = target_addr
            else:
                target = host_address(calls, net, raw)
                if isinstance(target, int):
                    return target
                where = target[0]
        data = calls.gather(pieces)
        if isinstance(data, int):
            return data
        if drop_udp:
            return len(data)
        if not data and not rights and net.kind == SOCK_STREAM:
            return 0
        try:
            tokens = in_flight(rights) if rights else []
        except OSError as error:
            return failed(error)
        ancillary = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", tokens))] if tokens else []
        host_flags = host_send_flags(flags)

        dgram_dest = None
        dgram_cred = None
        if net.domain == AF_UNIX and net.kind == SOCK_DGRAM:
            dgram_dest = where if where is not None else net.peer_host
            if dgram_dest is not None:
                dgram_cred = caller_cred(calls)
                with net.netns.unix_peers_lock:
                    q = net.netns.unix_pending.get(dgram_dest)
                    if q is not None:
                        q.append(dgram_cred)
                    else:
                        dgram_dest = None

        def operation():
            with short_unix_path(net.netns, where) as target_path:
                return on_socket(description.host, lambda s: s.sendmsg([data], ancillary, host_flags, target_path)
                                 if target_path is not None or ancillary else s.send(data, host_flags))
        try:
            result = calls.transfer(description, select.POLLOUT, operation, flags & MSG_DONTWAIT)
        finally:
            for token in tokens:
                os.close(token)
        if isinstance(result, int) and result < 0:
            if tokens:
                discard_tokens(tokens)
            if dgram_dest is not None:
                with net.netns.unix_peers_lock:
                    q = net.netns.unix_pending.get(dgram_dest)
                    if q:
                        try:
                            q.remove(dgram_cred)
                        except ValueError:
                            pass
        return result


def receive(calls, fd, pieces, flags):
    """(data, real length, host message flags, host address, received
    descriptions, Socket) or a negative errno."""
    if flags & ~RECEIVES:
        return -EINVAL
    with described(calls.files, fd) as description:
        net, denied = checked(description)
        denied = denied or calls.readable(description)
        if denied:
            return denied
        if flags & MSG_ERRQUEUE:
            return -EAGAIN
        if net.domain == AF_NETLINK:
            total = min(sum(length for _, length in pieces), linux_files.IO_LIMIT)
            if total and not linux_files.memory.writable(calls.root, pieces, total):
                return -EFAULT
            res = description.anon.recv(description, total, flags)
            if isinstance(res, int):
                return res
            data, real = res
            return data, real, 0, (AF_NETLINK, SOCKADDR_NL.pack(AF_NETLINK, 0, 0, 0)), [], net
        if isinstance(description.anon, SeqPacket):
            total = min(sum(length for _, length in pieces), linux_files.IO_LIMIT)
            if total and not linux_files.memory.writable(calls.root, pieces, total):
                return -EFAULT
            res = description.anon.recv(calls, description, total, flags)
            if isinstance(res, int):
                return res
            data, real, mflags, received = res
            return data, real, mflags, (socket.AF_UNIX, ""), received, net
        total = min(sum(length for _, length in pieces), linux_files.IO_LIMIT)
        if total and not linux_files.memory.writable(calls.root, pieces, total):
            return -EFAULT
        host_flags = flags & (MSG_OOB | MSG_PEEK)
        space = socket.CMSG_SPACE(4 * SCM_MAX_FD) if net.domain == AF_UNIX else 0
        datagrams = net.kind != SOCK_STREAM

        def operation():
            def act(s):
                size = s.getsockopt(socket.SOL_SOCKET, HOST_SO_NREAD) if datagrams and flags & MSG_TRUNC else 0
                return (*s.recvmsg(total, space, host_flags), size)
            return on_socket(description.host, act)
        result = calls.transfer(description, select.POLLIN, operation, flags & MSG_DONTWAIT)
        if isinstance(result, int):
            return result
        data, ancillary, message_flags, address, size = result
        received = received_rights(ancillary)
        # MSG_WAITALL on a stream reads until the buffer fills, the stream
        # ends, or something interrupts it.
        while flags & MSG_WAITALL and not datagrams and data and len(data) < total and not flags & MSG_PEEK:
            more = calls.transfer(description, select.POLLIN, lambda: on_socket(
                description.host, lambda s: s.recv(total - len(data))))
            if isinstance(more, int) or not more:
                break
            data += more
        family = HOST_FAMILIES.get(net.domain)
        return data, max(size, len(data)), message_flags, (family, address), received, net


def scatter(calls, pieces, data):
    offset = 0
    for address, length in pieces:
        if offset >= len(data):
            break
        chunk = data[offset:offset + length]
        if not linux_files.memory.write(calls.root, address, chunk):
            return -EFAULT
        offset += len(chunk)
    return 0


def peer_address(net, family, address):
    """Linux's sockaddr for where a message came from, or None when Linux
    reports none: a stream socket's peer, which recvfrom leaves alone."""
    if net.domain == AF_NETLINK:
        return address
    if net.kind == SOCK_STREAM and net.domain != AF_UNIX:
        return None
    if net.domain == AF_UNIX and not address:
        return unix_address(net.peer or b"")
    if address is None:
        return None
    if net.domain in (AF_INET, AF_INET6) and isinstance(address, tuple) and len(address) >= 2:
        peer_ip = address[0].split("%", 1)[0]
        if peer_ip in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
            vpeer = linux_vnet.lookup_peer_addr(net.protocol, address[1])
            if vpeer is not None:
                return _virt_linux_address(net.domain, vpeer)
    return linux_address(family, address, netns=net.netns)


def sendto(calls, fd, buffer, length, flags, address, address_length):
    return send(calls, fd, [(buffer, length)], flags, address, address_length)


def recvfrom(calls, fd, buffer, length, flags, address, length_address):
    if flags & MSG_CMSG_CLOEXEC:
        return -EINVAL
    pieces = [(buffer, min(length, linux_files.IO_LIMIT))]
    result = receive(calls, fd, pieces, flags)
    if isinstance(result, int):
        return result
    data, real, _, (family, source), received, net = result
    for description in received:
        description.put()
    if scatter(calls, pieces, data):
        return -EFAULT
    peer = peer_address(net, family, source)
    if peer is not None and put_address(calls, address, length_address, peer):
        return -EFAULT
    return real if flags & MSG_TRUNC else len(data)


def sendmsg(calls, fd, header, flags):
    raw = linux_files.memory.read(calls.root, header, MSGHDR.size)
    if raw is None:
        return -EFAULT
    name, name_length, iov, iov_count, control, control_length, _ = MSGHDR.unpack(raw)
    pieces = calls.iovecs(iov, iov_count)
    if isinstance(pieces, int):
        return pieces
    rights = control_rights(calls, control, control_length)
    if isinstance(rights, int):
        return rights
    try:
        return send(calls, fd, pieces, flags, name, name_length, rights)
    finally:
        for description in rights:
            description.put()


def control_rights(calls, control, length):
    """The descriptions an SCM_RIGHTS message passes, each with a reference
    the caller puts, or a negative errno. SCM_CREDENTIALS is ignored."""
    if not control or not length:
        return []
    if length > 1 << 16:
        return -EINVAL
    raw = linux_files.memory.read(calls.root, control, length)
    if raw is None:
        return -EFAULT
    rights, offset = [], 0
    try:
        while offset + CMSGHDR.size <= len(raw):
            size, level, kind = CMSGHDR.unpack_from(raw, offset)
            if size < CMSGHDR.size or offset + size > len(raw):
                raise ValueError
            if level == SOL_SOCKET and kind == SCM_RIGHTS:
                body = raw[offset + CMSGHDR.size:offset + size]
                for fd in struct.unpack(f"<{len(body) // 4}i", body[:len(body) // 4 * 4]):
                    description = calls.files.get(fd)
                    if description is None:
                        raise LookupError
                    rights.append(description)
                if len(rights) > SCM_MAX_FD:
                    raise ValueError
            elif not (level == SOL_SOCKET and kind == SCM_CREDENTIALS):
                raise ValueError
            offset += size + 7 & ~7
    except (ValueError, LookupError) as error:
        for description in rights:
            description.put()
        return -EBADF if isinstance(error, LookupError) else -EINVAL
    return rights


# Descriptions in flight over Unix sockets. Each travels as the read end of
# a fresh host pipe, which the host kernel queues with the data; the
# receiver looks the pipe up here to find the description. Once a message
# carrying a pipe is dropped unread, its write end hangs up, and the next
# send lets the description go.
flight_lock = threading.Lock()
flights = {}  # Pipe (device, inode) -> (description, write end)


def in_flight(rights):
    """Host descriptors that stand for the descriptions, which each take a
    reference. The caller closes the descriptors once they are sent."""
    sweep()
    tokens = []
    try:
        for description in rights:
            reader, writer = os.pipe()
            tokens.append(reader)
            info = os.fstat(reader)
            with flight_lock:
                flights[(info.st_dev, info.st_ino)] = (description.get(), writer)
    except OSError:
        discard_tokens(tokens)
        for token in tokens:
            os.close(token)
        raise
    return tokens


def discard_tokens(tokens):
    """Drops the flights of tokens that were never sent. The caller still
    has them open."""
    for token in tokens:
        info = os.fstat(token)
        with flight_lock:
            entry = flights.pop((info.st_dev, info.st_ino), None)
        if entry:
            entry[0].put()
            os.close(entry[1])


def sweep():
    with flight_lock:
        entries = list(flights.items())
    if not entries:
        return
    poller = select.poll()
    for _, (_, writer) in entries:
        poller.register(writer, 0)
    hung = {fd for fd, events in poller.poll(0) if events & (select.POLLHUP | select.POLLERR)}
    for key, (description, writer) in entries:
        if writer in hung:
            with flight_lock:
                if flights.pop(key, None) is None:
                    continue
            os.close(writer)
            description.put()


def received_rights(ancillary):
    """Descriptions for the host descriptors an SCM_RIGHTS message brought."""
    received = []
    for level, kind, data in ancillary:
        if level != socket.SOL_SOCKET or kind != socket.SCM_RIGHTS:
            continue
        for host in struct.unpack(f"{len(data) // 4}i", data[:len(data) // 4 * 4]):
            info = os.fstat(host)
            with flight_lock:
                entry = flights.pop((info.st_dev, info.st_ino), None)
            if entry:
                os.close(host)
                os.close(entry[1])
                received.append(entry[0])
            else:
                os.set_blocking(host, False)
                received.append(Description(host, O_RDWR, None, False))
    return received


def recvmsg(calls, fd, header, flags):
    raw = linux_files.memory.read(calls.root, header, MSGHDR.size)
    if raw is None:
        return -EFAULT
    name, name_length, iov, iov_count, control, control_length, _ = MSGHDR.unpack(raw)
    pieces = calls.iovecs(iov, iov_count)
    if isinstance(pieces, int):
        return pieces
    result = receive(calls, fd, pieces, flags)
    if isinstance(result, int):
        return result
    data, real, message_flags, (family, source), received, net = result
    out_flags = linux_message_flags(message_flags) & ~MSG_CTRUNC
    if datagram_truncated(net, real, data):
        out_flags |= MSG_TRUNC
    control_chunks = []
    if net.domain == AF_UNIX and net.kept.get((SOL_SOCKET, 16), 0):
        cred = None
        if net.kind == SOCK_DGRAM and net.bound_host and net.netns is not None:
            with net.netns.unix_peers_lock:
                q = net.netns.unix_pending.get(net.bound_host)
                if q:
                    cred = q.popleft()
        if cred is None:
            cred = net.peercred or caller_cred(calls)
        ppid, puid, pgid = cred
        if calls.ns is not None:
            if ppid > 0:
                lp = calls.ns.pid.to_local(ppid)
                ppid = lp if lp is not None else 0
            puid = calls.ns.user.view_uid(puid)
            pgid = calls.ns.user.view_gid(pgid)
        cmsg = CMSGHDR.pack(CMSGHDR.size + UCRED.size, SOL_SOCKET, SCM_CREDENTIALS) + UCRED.pack(ppid, puid, pgid)
        control_chunks.append(cmsg)
    if received:
        used_so_far = sum((len(c) + 7) & ~7 for c in control_chunks)
        avail = max(0, control_length - used_so_far) if control else 0
        room = (avail - CMSGHDR.size) // 4 if avail >= CMSGHDR.size else 0
        kept, dropped = received[:max(room, 0)], received[max(room, 0):]
        for description in dropped:
            description.put()
        if dropped:
            out_flags |= MSG_CTRUNC
        fds = []
        for description in kept:
            installed = calls.files.install(description, bool(flags & MSG_CMSG_CLOEXEC))
            if installed < 0:
                out_flags |= MSG_CTRUNC
                continue
            fds.append(installed)
        if fds:
            control_chunks.append(
                CMSGHDR.pack(CMSGHDR.size + 4 * len(fds), SOL_SOCKET, SCM_RIGHTS) +
                struct.pack(f"<{len(fds)}i", *fds))
    control_bytes = b""
    if control_chunks:
        out = bytearray()
        for chunk in control_chunks:
            if not control or len(out) + len(chunk) > control_length:
                out_flags |= MSG_CTRUNC
                break
            out.extend(chunk)
            pad = (-len(out)) & 7
            if pad and len(out) + pad <= control_length:
                out.extend(b"\x00" * pad)
        control_bytes = bytes(out)
    if scatter(calls, pieces, data):
        return -EFAULT
    peer = peer_address(net, family, source) if name else None
    written_name = b"" if peer is None else peer[:name_length]
    if written_name and not linux_files.memory.write(calls.root, name, written_name):
        return -EFAULT
    if control_bytes and not linux_files.memory.write(calls.root, control, control_bytes):
        return -EFAULT
    update = [(8, struct.pack("<I", 0 if peer is None else len(peer))),
              (40, struct.pack("<Q", len(control_bytes))), (48, struct.pack("<i", out_flags))]
    for offset, value in update:
        if not linux_files.memory.write(calls.root, header + offset, value):
            return -EFAULT
    return real if flags & MSG_TRUNC else len(data)


def datagram_truncated(net, real, data):
    return net.kind != SOCK_STREAM and real > len(data)


def shutdown(calls, fd, how):
    if how not in (socket.SHUT_RD, socket.SHUT_WR, socket.SHUT_RDWR):
        return -EINVAL
    with described(calls.files, fd) as description:
        net, denied = checked(description)
        if denied:
            return denied
        if isinstance(description.anon, SeqPacket):
            description.anon.shutdown(how)
            return 0
        try:
            on_socket(description.host, lambda s: s.shutdown(how))
        except OSError as error:
            # On macOS, shutdown() on a connected AF_UNIX socketpair whose peer
            # has already closed returns ENOTCONN; Linux returns 0.
            if net.domain == AF_UNIX and error.errno == errno.ENOTCONN and (net.peercred is not None or net.peer is not None):
                description.notify()
                return 0
            return failed(error)
        description.notify()
        return 0


def getsockname(calls, fd, address, length_address):
    with described(calls.files, fd) as description:
        net, denied = checked(description)
        if denied:
            return denied
        if net.domain == AF_NETLINK:
            data = SOCKADDR_NL.pack(AF_NETLINK, 0, description.anon.pid, description.anon.groups)
        elif net.domain == AF_UNIX:
            data = unix_address(net.name or b"")
        elif net.virt_local is not None:
            data = _virt_linux_address(net.domain, net.virt_local)
        else:
            try:
                data = linux_address(HOST_FAMILIES[net.domain], on_socket(description.host, lambda s: s.getsockname()),
                                     netns=net.netns, fs=calls.fs)
            except OSError as error:
                return failed(error)
    return put_address(calls, address, length_address, data) if length_address else -EFAULT


def getpeername(calls, fd, address, length_address):
    with described(calls.files, fd) as description:
        net, denied = checked(description)
        if denied:
            return denied
        if isinstance(description.anon, SeqPacket):
            data = unix_address(net.peer or b"")
            return put_address(calls, address, length_address, data) if length_address else -EFAULT
        if net.domain in (AF_INET, AF_INET6) and net.virt_peer is not None:
            data = _virt_linux_address(net.domain, net.virt_peer)
            return put_address(calls, address, length_address, data) if length_address else -EFAULT
        try:
            peer = on_socket(description.host, lambda s: s.getpeername())
        except OSError as error:
            return failed(error)
        if net.domain == AF_UNIX and net.peer is not None:
            data = unix_address(net.peer)
        else:
            data = linux_address(HOST_FAMILIES.get(net.domain, socket.AF_UNIX), peer,
                                 netns=net.netns, fs=calls.fs)
    return put_address(calls, address, length_address, data) if length_address else -EFAULT


def option_length(calls, length_address):
    raw = linux_files.memory.read(calls.root, length_address, 4)
    if raw is None:
        return -EFAULT
    length = struct.unpack("<i", raw)[0]
    return -EINVAL if length < 0 else length


def setsockopt(calls, fd, level, option, address, length):
    level, option = linux_files.signed(level, 32), linux_files.signed(option, 32)
    with described(calls.files, fd) as description:
        net, denied = checked(description, raw=True)
        if denied:
            return denied
        if net.domain == AF_NETLINK:
            return 0
        if isinstance(description.anon, linux_netfilter.RawIP) and level != SOL_SOCKET:
            return linux_netfilter.setsockopt(linux_files.memory, calls.root, net.netns, net.domain,
                                              level, option, address, length)
        key = (level, option)
        if key in ((SOL_SOCKET, SO_RCVTIMEO), (SOL_SOCKET, SO_SNDTIMEO)):
            if length < TIMEVAL.size:
                return -EINVAL
            raw = linux_files.memory.read(calls.root, address, TIMEVAL.size)
            if raw is None:
                return -EFAULT
            seconds, micros = TIMEVAL.unpack(raw)
            if seconds < 0 or not 0 <= micros < 1_000_000:
                return -EINVAL if seconds >= 0 or micros < 0 else 0
            value = seconds + micros / 1_000_000 or None
            net.timeouts[select.POLLIN if option == SO_RCVTIMEO else select.POLLOUT] = value
            return 0
        if key == (SOL_SOCKET, SO_LINGER):
            if length < LINGER.size:
                return -EINVAL
            raw = linux_files.memory.read(calls.root, address, LINGER.size)
            if raw is None:
                return -EFAULT
            if isinstance(description.anon, (SeqPacket, linux_netfilter.RawIP)):
                return 0
            try:
                on_socket(description.host, lambda s: s.setsockopt(socket.SOL_SOCKET, HOST_SO_LINGER_SEC, raw))
            except OSError as error:
                return failed(error)
            return 0
        if key not in HOST_OPTIONS and key not in KEPT_OPTIONS:
            return -ENOPROTOOPT
        if length < 4:
            return -EINVAL
        raw = linux_files.memory.read(calls.root, address, 4)
        if raw is None:
            return -EFAULT
        value = struct.unpack("<i", raw)[0]
        if key in KEPT_OPTIONS or isinstance(description.anon, (SeqPacket, linux_netfilter.RawIP)):
            net.kept[key] = value
            return 0
        if option in (SO_SNDBUF, SO_RCVBUF, SO_SNDBUFFORCE, SO_RCVBUFFORCE) and level == SOL_SOCKET:
            value = max(value, 1024)
        try:
            on_socket(description.host, lambda s: s.setsockopt(*HOST_OPTIONS[key], value))
        except OSError as error:
            return failed(error)
        if key == (SOL_SOCKET, 2):
            net.reuseaddr = bool(value)
        elif key == (SOL_SOCKET, 15):
            net.reuseport = bool(value)
        elif key == (IPPROTO_IPV6, 26):
            net.v6only = bool(value)
        return 0


def getsockopt(calls, fd, level, option, address, length_address):
    level, option = linux_files.signed(level, 32), linux_files.signed(option, 32)
    with described(calls.files, fd) as description:
        net, denied = checked(description, raw=True)
        if denied:
            return denied
        if net.domain == AF_NETLINK:
            return 0
        if isinstance(description.anon, linux_netfilter.RawIP) and level != SOL_SOCKET:
            raw = linux_files.memory.read(calls.root, length_address, 4)
            if raw is None:
                return -EFAULT
            value = linux_netfilter.getsockopt(linux_files.memory, calls.root, net.netns, net.domain,
                                               level, option, address, struct.unpack("<i", raw)[0])
            if isinstance(value, int):
                return value
            if value and not linux_files.memory.write(calls.root, address, value):
                return -EFAULT
            return 0
        key = (level, option)
        try:
            if key == (SOL_SOCKET, SO_TYPE):
                value = struct.pack("<i", net.kind)
            elif key == (SOL_SOCKET, SO_DOMAIN):
                value = struct.pack("<i", net.domain)
            elif key == (SOL_SOCKET, SO_ACCEPTCONN):
                value = struct.pack("<i", net.listening)
            elif key == (SOL_SOCKET, SO_PROTOCOL):
                value = struct.pack("<i", net.protocol)
            elif key == (SOL_SOCKET, SO_ERROR):
                if isinstance(description.anon, (SeqPacket, linux_netfilter.RawIP)):
                    value = struct.pack("<i", 0)
                else:
                    error = on_socket(description.host, lambda s: s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR))
                    value = struct.pack("<i", -failed(OSError(error, "")) if error else 0)
            elif key in ((SOL_SOCKET, SO_RCVTIMEO), (SOL_SOCKET, SO_SNDTIMEO)):
                seconds = net.timeouts[select.POLLIN if option == SO_RCVTIMEO else select.POLLOUT] or 0
                value = TIMEVAL.pack(int(seconds), round(seconds % 1 * 1_000_000))
            elif key == (SOL_SOCKET, SO_LINGER):
                if isinstance(description.anon, (SeqPacket, linux_netfilter.RawIP)):
                    value = LINGER.pack(0, 0)
                else:
                    value = on_socket(description.host,
                                      lambda s: s.getsockopt(socket.SOL_SOCKET, HOST_SO_LINGER_SEC, LINGER.size))
            elif key == (SOL_SOCKET, SO_PEERCRED):
                if net.domain != AF_UNIX:
                    return -ENOPROTOOPT
                if net.peercred is not None and calls.ns is not None:
                    ppid, puid, pgid = net.peercred
                    value = UCRED.pack(calls.ns.pid.to_local(ppid),
                                       calls.ns.user.view_uid(puid),
                                       calls.ns.user.view_gid(pgid))
                else:
                    value = UCRED.pack(*(net.peercred or (0, 0xFFFFFFFF, 0xFFFFFFFF)))
            elif key in KEPT_OPTIONS or (isinstance(description.anon, (SeqPacket, linux_netfilter.RawIP)) and key in HOST_OPTIONS):
                value = struct.pack("<i", net.kept.get(key, 0))
            elif key in HOST_OPTIONS:
                number = on_socket(description.host, lambda s: s.getsockopt(*HOST_OPTIONS[key]))
                value = struct.pack("<i", number)
            else:
                return -ENOPROTOOPT
        except OSError as error:
            return failed(error)
    length = option_length(calls, length_address)
    if length < 0:
        return length
    if not linux_files.memory.write(calls.root, address, value[:length]) or \
            not linux_files.memory.write(calls.root, length_address, struct.pack("<I", min(length, len(value)))):
        return -EFAULT
    return 0


def sendmmsg(calls, fd, msgvec, vlen, flags):
    # struct mmsghdr { struct msghdr msg_hdr; unsigned int msg_len; /* pad 4 */ };
    count = min(vlen & 0xFFFFFFFF, 1024)
    stride = MSGHDR.size + 8
    sent = 0
    while sent < count:
        entry = msgvec + sent * stride
        result = sendmsg(calls, fd, entry, flags)
        if result < 0:
            return sent if sent > 0 else result
        if not linux_files.memory.write(calls.root, entry + MSGHDR.size, struct.pack("<I", result)):
            return sent if sent > 0 else -EFAULT
        sent += 1
    return sent


def recvmmsg(calls, fd, msgvec, vlen, flags, timeout_addr):
    flags &= 0xFFFFFFFF
    waitforone = bool(flags & MSG_WAITFORONE)
    recv_flags = flags & ~MSG_WAITFORONE
    deadline = None
    if timeout_addr:
        raw = linux_files.memory.read(calls.root, timeout_addr, 16)
        if raw is None:
            return -EFAULT
        sec, nsec = struct.unpack("<qq", raw)
        if sec < 0 or not (0 <= nsec < 1_000_000_000):
            return -EINVAL
        deadline = time.monotonic() + sec + nsec / 1e9
    count = min(vlen & 0xFFFFFFFF, 1024)
    stride = MSGHDR.size + 8
    received = 0
    while received < count:
        if deadline is not None:
            with described(calls.files, fd) as description:
                net, denied = checked(description)
                if denied:
                    return received if received > 0 else denied
                nonblock = bool((description.flags & O_NONBLOCK) or (recv_flags & MSG_DONTWAIT) or (waitforone and received > 0))
                if not nonblock:
                    remaining = max(0.0, (deadline - time.monotonic()) * 1000)
                    poller = select.poll()
                    poller.register(description.host, select.POLLIN)
                    res = linux_files.block(calls.call, poller, remaining)
                    if res is None:
                        return received if received > 0 else -EINTR
                    if not res:
                        break
        entry = msgvec + received * stride
        cur_flags = recv_flags | (MSG_DONTWAIT if (waitforone and received > 0) or deadline is not None else 0)
        result = recvmsg(calls, fd, entry, cur_flags)
        if result < 0:
            if received > 0:
                break
            if result == -EAGAIN and deadline is not None:
                return 0
            return result
        if not linux_files.memory.write(calls.root, entry + MSGHDR.size, struct.pack("<I", result)):
            return received if received > 0 else -EFAULT
        received += 1
        if deadline is not None and time.monotonic() >= deadline:
            break
    if timeout_addr:
        rem = max(0.0, deadline - time.monotonic())
        rsec = int(rem)
        rnsec = int((rem - rsec) * 1_000_000_000)
        linux_files.memory.write(calls.root, timeout_addr, struct.pack("<qq", rsec, rnsec))
    return received


SIOCGIFNAME, SIOCSIFNAME, SIOCGIFTXQLEN = 0x8910, 0x8923, 0x8942
SIOCGIFCONF, SIOCGIFFLAGS, SIOCSIFFLAGS, SIOCGIFADDR, SIOCSIFADDR = 0x8912, 0x8913, 0x8914, 0x8915, 0x8916
SIOCGIFNETMASK, SIOCSIFNETMASK, SIOCGIFMTU, SIOCSIFMTU = 0x891B, 0x891C, 0x8921, 0x8922
SIOCSIFHWADDR, SIOCGIFHWADDR, SIOCGIFINDEX = 0x8924, 0x8927, 0x8933
SIOCBRADDBR, SIOCBRDELBR, SIOCBRADDIF, SIOCBRDELIF = 0x89A0, 0x89A1, 0x89A2, 0x89A3
IFF_BROADCAST, IFF_MULTICAST = 0x2, 0x1000
IFREQ_SIZE = 40


def _all_interfaces(loopback_only=False, netns=None):
    """Returns [(index, name_bytes, flags, mtu, [(ip4_bytes, prefix)], mac_bytes, arphrd)] including lo."""
    result = []
    if netns is not None:
        for lk in linux_vnet.list_links(netns):
            v4 = [(a.address, a.prefix) for a in lk.addrs if a.family == AF_INET]
            result.append((lk.index, lk.name.encode("ascii"), lk.effective_flags(), lk.mtu, v4, lk.mac, lk.arphrd))
        if linux_vnet.is_root_netns(netns):
            for index, name, addrs in host_interfaces():
                v4 = [(addr, prefix) for fam, addr, prefix in addrs if fam == AF_INET]
                result.append((index, name, IFF_UP | IFF_BROADCAST | IFF_RUNNING | IFF_MULTICAST, 1500, v4, b"\x00" * 6, ARPHRD_ETHER))
        return result
    result.append((1, b"lo", IFF_UP | IFF_LOOPBACK | IFF_RUNNING, 65536, [(socket.inet_aton("127.0.0.1"), 8)], b"\x00" * 6, ARPHRD_LOOPBACK))
    if not loopback_only:
        for index, name, addrs in host_interfaces():
            v4 = [(addr, prefix) for fam, addr, prefix in addrs if fam == AF_INET]
            result.append((index, name, IFF_UP | IFF_BROADCAST | IFF_RUNNING | IFF_MULTICAST, 1500, v4, b"\x00" * 6, ARPHRD_ETHER))
    return result


def socket_ioctl(calls, description, request, argument):
    netns = calls.ns.net if calls.ns else None
    loopback_only = bool(netns and netns.loopback_only)
    if request in (SIOCBRADDBR, SIOCBRDELBR) and netns is not None:
        raw = linux_files.memory.read(calls.root, argument, 16)
        if raw is None:
            return -EFAULT
        name = raw.split(b"\0", 1)[0].decode("ascii", errors="replace")
        if request == SIOCBRADDBR:
            res = linux_vnet.create_bridge(netns, name=name)
            return res if isinstance(res, int) else 0
        return linux_vnet.delete_link(netns, name=name)
    if request in (SIOCBRADDIF, SIOCBRDELIF) and netns is not None:
        raw = linux_files.memory.read(calls.root, argument, IFREQ_SIZE)
        if raw is None:
            return -EFAULT
        br_name = raw[:16].split(b"\0", 1)[0].decode("ascii", errors="replace")
        ifindex = struct.unpack_from("<i", raw, 16)[0]
        br = linux_vnet.find_link(netns, name=br_name)
        if br is None:
            return -linux_files.ENODEV
        return linux_vnet.set_link(netns, index=ifindex, master_idx=br.index if request == SIOCBRADDIF else 0)
    if request == SIOCGIFCONF:
        raw = linux_files.memory.read(calls.root, argument, 16)
        if raw is None:
            return -EFAULT
        ifc_len, ifc_buf = struct.unpack("<i4xQ", raw)
        records = []
        for _, name, _, _, v4, _, _ in _all_interfaces(loopback_only=loopback_only, netns=netns):
            for ip4, _ in v4:
                rec = bytearray(IFREQ_SIZE)
                rec[:min(15, len(name))] = name[:15]
                struct.pack_into("<HH4s", rec, 16, AF_INET, 0, ip4)
                records.append(bytes(rec))
        total = len(records) * IFREQ_SIZE
        if not ifc_buf:
            return 0 if linux_files.memory.write(calls.root, argument, struct.pack("<i", total)) else -EFAULT
        count = min(len(records), max(0, ifc_len) // IFREQ_SIZE)
        payload = b"".join(records[:count])
        if payload and not linux_files.memory.write(calls.root, ifc_buf, payload):
            return -EFAULT
        return 0 if linux_files.memory.write(calls.root, argument, struct.pack("<i", len(payload))) else -EFAULT
    if request in (SIOCSIFFLAGS, SIOCSIFADDR, SIOCSIFNETMASK, SIOCSIFMTU, SIOCSIFHWADDR):
        raw = linux_files.memory.read(calls.root, argument, IFREQ_SIZE)
        if raw is None:
            return -EFAULT
        name = raw[:16].split(b"\0", 1)[0]
        if netns is not None:
            lk = linux_vnet.find_link(netns, name=name.decode("ascii", errors="replace"))
            if lk is not None:
                if request == SIOCSIFFLAGS:
                    new_flags = struct.unpack_from("<H", raw, 16)[0]
                    linux_vnet.set_link(netns, index=lk.index, flags=new_flags, change=0xFFFF)
                elif request == SIOCSIFMTU:
                    new_mtu = struct.unpack_from("<i", raw, 16)[0]
                    linux_vnet.set_link(netns, index=lk.index, mtu=new_mtu)
                elif request == SIOCSIFHWADDR:
                    linux_vnet.set_link(netns, index=lk.index, mac=raw[18:24])
                return 0
        match = next((iface for iface in _all_interfaces(loopback_only=loopback_only, netns=netns) if iface[1] == name), None)
        return 0 if match is not None else -linux_files.ENODEV
    if request == SIOCSIFNAME and netns is not None:
        raw = linux_files.memory.read(calls.root, argument, IFREQ_SIZE)
        if raw is None:
            return -EFAULT
        old, new = (part.split(b"\0", 1)[0].decode("ascii", errors="replace") for part in (raw[:16], raw[16:32]))
        link = linux_vnet.find_link(netns, name=old)
        if link is None:
            return -linux_files.ENODEV
        if not new:
            return -EINVAL
        return linux_vnet.set_link(netns, index=link.index, new_name=new)
    if request == SIOCGIFNAME:
        raw = linux_files.memory.read(calls.root, argument, IFREQ_SIZE)
        if raw is None:
            return -EFAULT
        index = struct.unpack_from("<i", raw, 16)[0]
        match = next((iface for iface in _all_interfaces(loopback_only=loopback_only, netns=netns) if iface[0] == index), None)
        if match is None:
            return -linux_files.ENODEV
        return 0 if linux_files.memory.write(calls.root, argument, match[1].ljust(16, b"\0")) else -EFAULT
    if request in (SIOCGIFTXQLEN, SIOCGIFFLAGS, SIOCGIFADDR, SIOCGIFNETMASK, SIOCGIFMTU, SIOCGIFINDEX, SIOCGIFHWADDR):
        raw = linux_files.memory.read(calls.root, argument, IFREQ_SIZE)
        if raw is None:
            return -EFAULT
        name = raw[:16].split(b"\0", 1)[0]
        match = next((iface for iface in _all_interfaces(loopback_only=loopback_only, netns=netns) if iface[1] == name), None)
        if match is None:
            return -linux_files.ENODEV
        index, _, flags, mtu, v4, mac, arphrd = match
        if request == SIOCGIFFLAGS:
            out = struct.pack("<H", flags & 0xFFFF)
        elif request == SIOCGIFTXQLEN:
            out = struct.pack("<i", 1000)
        elif request == SIOCGIFMTU:
            out = struct.pack("<i", mtu)
        elif request == SIOCGIFINDEX:
            out = struct.pack("<i", index)
        elif request == SIOCGIFHWADDR:
            out = struct.pack("<H6s8x", arphrd, mac)
        elif request == SIOCGIFADDR:
            if not v4:
                return -99  # EADDRNOTAVAIL
            out = struct.pack("<HH4s8x", AF_INET, 0, v4[0][0])
        else:  # SIOCGIFNETMASK
            if not v4:
                return -99
            prefix = v4[0][1]
            mask = ((0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF) if prefix else 0
            out = struct.pack("<HH4s8x", AF_INET, 0, struct.pack("!I", mask))
        return 0 if linux_files.memory.write(calls.root, argument + 16, out) else -EFAULT
    return -linux_files.ENOTTY


# Syscall number -> (function, argument count).
SYSCALLS = {198: (socket_call, 3), 199: (socketpair, 4), 200: (bind, 3), 201: (listen, 2), 202: (accept, 3),
            203: (connect, 3), 204: (getsockname, 3), 205: (getpeername, 3), 206: (sendto, 6),
            207: (recvfrom, 6), 208: (setsockopt, 5), 209: (getsockopt, 5), 210: (shutdown, 2),
            211: (sendmsg, 3), 212: (recvmsg, 3), 242: (accept4, 4), 243: (recvmmsg, 5), 269: (sendmmsg, 4)}
NAMES = {198: "socket", 199: "socketpair", 200: "bind", 201: "listen", 202: "accept", 203: "connect",
         204: "getsockname", 205: "getpeername", 206: "sendto", 207: "recvfrom", 208: "setsockopt",
         209: "getsockopt", 210: "shutdown", 211: "sendmsg", 212: "recvmsg", 242: "accept4",
         243: "recvmmsg", 269: "sendmmsg"}


def handle(call, files, ns=None):
    function, count = SYSCALLS[call.number]
    return function(linux_files.Calls(call, files, ns=ns), *call.args[:count])
