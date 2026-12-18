"""Legacy ip_tables and ip6_tables, enough for iptables-legacy.

iptables-legacy talks to the kernel through getsockopt and setsockopt on a
raw IP socket: IPT_SO_GET_INFO and IPT_SO_GET_ENTRIES read a table as one
blob of entries, and IPT_SO_SET_REPLACE swaps in a new blob. Each network
namespace keeps its own tables here. The rules are stored and read back as
written but never enforced: packets in nano do not pass through netfilter.
"""

import random
import stat
import struct
import threading
import time

import limits

ENOENT, EFAULT, EAGAIN, EINVAL, ENOPROTOOPT = 2, 14, 11, 22, 92
SOL_IP, SOL_IPV6 = 0, 41
SO_SET_REPLACE, SO_SET_ADD_COUNTERS = 64, 65
SO_GET_INFO, SO_GET_ENTRIES, SO_GET_REVISION_MATCH, SO_GET_REVISION_TARGET = 64, 65, 66, 67
HOOKS = 5  # PRE_ROUTING, LOCAL_IN, FORWARD, LOCAL_OUT, POST_ROUTING
NO_HOOK = 0xFFFFFFFF
NAME = 32
GETINFO = struct.Struct(f"<{NAME}sI{HOOKS}I{HOOKS}III")
GET_ENTRIES = struct.Struct(f"<{NAME}sI4x")
REPLACE = struct.Struct(f"<{NAME}sIII{HOOKS}I{HOOKS}IIQ")
REVISION = 30  # struct xt_get_revision
COUNTERS = 16  # struct xt_counters
TARGET = struct.Struct("<H29sB")
ACCEPT = -2  # -NF_ACCEPT - 1
# Per family: sizeof(ipt_entry), then where target_offset, next_offset and
# the counters sit inside it.
LAYOUT = {SOL_IP: (112, 88, 90, 96), SOL_IPV6: (168, 140, 142, 152)}
TABLES = {"filter": 0b01110, "nat": 0b11011, "mangle": 0b11111, "raw": 0b01001, "security": 0b01110}
MAX_TABLE = limits.NETFILTER_TABLE_BYTES


class Table:
    def __init__(self, level, valid_hooks):
        size, target_offset, next_offset, _ = LAYOUT[level]
        self.valid_hooks = valid_hooks
        self.hook_entry = [NO_HOOK] * HOOKS
        self.underflow = [NO_HOOK] * HOOKS
        blob = bytearray()
        for hook in range(HOOKS):
            if valid_hooks & 1 << hook:
                self.hook_entry[hook] = self.underflow[hook] = len(blob)
                blob += entry(size, target_offset, next_offset,
                              TARGET.pack(40, b"", 0) + struct.pack("<i4x", ACCEPT))
        blob += entry(size, target_offset, next_offset, TARGET.pack(64, b"ERROR", 0) + b"ERROR".ljust(NAME, b"\0"))
        self.blob = bytes(blob)
        self.entries = bin(valid_hooks).count("1") + 1


def entry(size, target_offset, next_offset, target):
    data = bytearray(size) + target
    struct.pack_into("<H", data, target_offset, size)
    struct.pack_into("<H", data, next_offset, len(data))
    return data


_lock = threading.Lock()
_fallback = {}


def tables(netns, level):
    """The namespace's tables for one family, made on first use."""
    with _lock:
        owner = netns.__dict__ if netns is not None else _fallback
        family = owner.setdefault("xtables", {}).setdefault(level, {})
        if not family:
            family.update((name, Table(level, hooks)) for name, hooks in TABLES.items())
        return family


def table_name(raw):
    return raw.split(b"\0", 1)[0].decode("latin-1")


class RawIP:
    """The service side of a raw IP socket, which only carries netfilter
    socket options."""
    kind = "[rawip]"

    def ready(self):
        return 4  # POLLOUT

    def stat(self):
        now = time.time_ns()
        return type("Stat", (), dict(
            st_dev=0, st_ino=id(self) & 0xFFFFFFFF, st_mode=stat.S_IFSOCK | 0o777, st_nlink=1,
            st_rdev=0, st_size=0, st_blksize=4096, st_blocks=0,
            st_atime_ns=now, st_mtime_ns=now, st_ctime_ns=now))()

    def close(self):
        pass


def level_for(domain):
    return SOL_IP if domain == 2 else SOL_IPV6


def getsockopt(memory, root, netns, domain, level, option, address, length):
    """(bytes to copy out, or a negative errno)."""
    if level != level_for(domain):
        return -ENOPROTOOPT
    if option in (SO_GET_REVISION_MATCH, SO_GET_REVISION_TARGET):
        # Every revision userspace knows is accepted: the rules are only stored.
        return b"" if length == REVISION else -EINVAL
    if option not in (SO_GET_INFO, SO_GET_ENTRIES):
        return -ENOPROTOOPT
    header = GETINFO if option == SO_GET_INFO else GET_ENTRIES
    if length < header.size:
        return -EINVAL
    raw = memory.read(root, address, header.size)
    if raw is None:
        return -EFAULT
    name = table_name(raw[:NAME])
    family = tables(netns, level)
    with _lock:
        table = family.get(name)
        if table is None:
            return -ENOENT
        if option == SO_GET_INFO:
            if length != GETINFO.size:
                return -EINVAL
            return GETINFO.pack(name.encode(), table.valid_hooks, *table.hook_entry, *table.underflow,
                                table.entries, len(table.blob))
        size = GET_ENTRIES.unpack(raw)[1]
        if length != GET_ENTRIES.size + size:
            return -EINVAL
        if size != len(table.blob):
            return -EAGAIN
        return GET_ENTRIES.pack(name.encode(), size) + table.blob


def setsockopt(memory, root, netns, domain, level, option, address, length):
    """0 or a negative errno."""
    if level != level_for(domain):
        return -ENOPROTOOPT
    if option == SO_SET_ADD_COUNTERS:
        return 0
    if option != SO_SET_REPLACE:
        return -ENOPROTOOPT
    if length < REPLACE.size:
        return -EINVAL
    raw = memory.read(root, address, REPLACE.size)
    if raw is None:
        return -EFAULT
    name, valid_hooks, entries, size, *rest = REPLACE.unpack(raw)
    hook_entry, underflow = rest[:HOOKS], rest[HOOKS:2 * HOOKS]
    counters_count, counters = rest[2 * HOOKS:]
    if length != REPLACE.size + size:
        return -ENOPROTOOPT
    if size > MAX_TABLE or counters_count > MAX_TABLE // COUNTERS:
        return -EINVAL
    blob = memory.read(root, address + REPLACE.size, size) if size else b""
    if blob is None:
        return -EFAULT
    blob = checked_blob(level, bytearray(blob), entries)
    if blob is None:
        return -EINVAL
    for hook in range(HOOKS):
        if valid_hooks & 1 << hook and not (hook_entry[hook] < size and underflow[hook] < size):
            return -EINVAL
    family = tables(netns, level)
    with _lock:
        table = family.get(table_name(name))
        if table is None:
            return -ENOENT
        if valid_hooks != table.valid_hooks:
            return -EINVAL
        if counters_count != table.entries:
            return -EAGAIN
        if counters_count and not memory.write(root, counters, bytes(counters_count * COUNTERS)):
            return -EFAULT
        table.blob, table.entries = bytes(blob), entries
        table.hook_entry = [hook_entry[h] if valid_hooks & 1 << h else NO_HOOK for h in range(HOOKS)]
        table.underflow = [underflow[h] if valid_hooks & 1 << h else NO_HOOK for h in range(HOOKS)]
    return 0


def checked_blob(level, blob, entries):
    """The blob with its counters zeroed, or None when its entries do not
    chain to its end in exactly the given number of steps."""
    size, target_offset, next_offset, counters = LAYOUT[level]
    offset = count = 0
    while offset < len(blob):
        if offset + size > len(blob):
            return None
        target, step = struct.unpack_from("<HH", blob, offset + target_offset)
        if step < size or target < size or target > step or offset + step > len(blob):
            return None
        blob[offset + counters:offset + counters + COUNTERS] = bytes(COUNTERS)
        offset += step
        count += 1
    return blob if count == entries else None


# Applying the nat table. A connection is translated once, when it is made:
# its first packet would walk nat OUTPUT in the namespace that sends it and
# nat PREROUTING in each namespace that forwards it. Only what kube-proxy's
# Service chains need is understood: addresses, protocol, the comment, tcp,
# udp, statistic, addrtype and mark matches, jumps, gotos, RETURN, DNAT, and
# MARK (which marks nothing). Interfaces and unknown matches always match.
PRE_ROUTING, LOCAL_OUT = 0, 3
IPPROTO_TCP, IPPROTO_UDP = 6, 17
RETURN = -5  # -NF_REPEAT - 1
# Per family: address size, where the ip part keeps proto, flags and
# invflags, and the goto flag.
IP_PART = {SOL_IP: (4, 80, 82, 83, 0x02), SOL_IPV6: (16, 128, 131, 132, 0x04)}
INV_SRCIP, INV_DSTIP, INV_PROTO = 0x08, 0x10, 0x40
IPV6_PROTO = 0x01
ADDRTYPE_UNICAST, ADDRTYPE_LOCAL = 1 << 1, 1 << 2
CONTINUING = {"MARK", "CONNMARK", "LOG", "NFLOG", "TRACE", "CT"}
MAX_STEPS = limits.NETFILTER_STEPS


def _masked(address, value, mask):
    return all(a & m == v & m for a, v, m in zip(address, value, mask))


def dnat(netns, level, proto, source, destination, port, hook, is_local):
    """(destination, port) after the namespace's nat chain for hook, or None
    when nothing translates it. source is None when not yet known;
    is_local(address) says whether an address is the namespace's own."""
    family = (netns.__dict__ if netns is not None else _fallback).get("xtables", {}).get(level)
    if not family:
        return None
    with _lock:
        table = family.get("nat")
        if table is None or not table.valid_hooks & 1 << hook:
            return None
        blob, start = table.blob, table.hook_entry[hook]
    size, target_offset, next_offset, _ = LAYOUT[level]
    width, proto_at, flags_at, inv_at, goto_flag = IP_PART[level]
    packet = dict(proto=proto, source=source, destination=destination, port=port, is_local=is_local, hook=hook)
    offset, stack = start, []
    for _ in range(MAX_STEPS):
        if offset + size > len(blob):
            return None
        target, step = struct.unpack_from("<HH", blob, offset + target_offset)
        if not _ip_matches(blob, offset, level, packet) or not _matches(blob, offset + size, offset + target, packet):
            offset += step
            continue
        name = blob[offset + target + 2:offset + target + 31].split(b"\0", 1)[0].decode("latin-1")
        data = offset + target + TARGET.size
        if name == "":
            verdict = struct.unpack_from("<i", blob, data)[0]
            if verdict == RETURN:
                if not stack:
                    return None
                offset = stack.pop()
            elif verdict < 0:
                return None
            else:
                if not blob[offset + flags_at] & goto_flag:
                    stack.append(offset + step)
                offset = verdict
        elif name == "DNAT":
            return _dnat_target(blob, data, blob[offset + target + 31], level, destination, port)
        elif name in CONTINUING:
            offset += step
        else:
            return None
    return None


def _ip_matches(blob, offset, level, packet):
    width, proto_at, flags_at, inv_at, _ = IP_PART[level]
    inv = blob[offset + inv_at]
    src, dst = blob[offset:offset + width], blob[offset + width:offset + 2 * width]
    smsk, dmsk = blob[offset + 2 * width:offset + 3 * width], blob[offset + 3 * width:offset + 4 * width]
    if any(smsk):
        known = packet["source"] is not None and _masked(packet["source"], src, smsk)
        if known == bool(inv & INV_SRCIP):
            return False
    if _masked(packet["destination"], dst, dmsk) == bool(inv & INV_DSTIP):
        return False
    proto = struct.unpack_from("<H", blob, offset + proto_at)[0]
    if level == SOL_IPV6 and not blob[offset + flags_at] & IPV6_PROTO:
        proto = 0
    if proto and (proto == packet["proto"]) == bool(inv & INV_PROTO):
        return False
    return True


def _matches(blob, offset, end, packet):
    while offset < end:
        size = struct.unpack_from("<H", blob, offset)[0]
        if size < TARGET.size:
            return False
        name = blob[offset + 2:offset + 31].split(b"\0", 1)[0].decode("latin-1")
        data = offset + TARGET.size
        if name in ("tcp", "udp"):
            low, high = struct.unpack_from("<HH", blob, data + 4)
            invert = blob[data + (11 if name == "tcp" else 8)] & 0x02
            proto = IPPROTO_TCP if name == "tcp" else IPPROTO_UDP
            if packet["proto"] != proto or (low <= packet["port"] <= high) == bool(invert):
                return False
            if packet.get("full"):
                low, high = struct.unpack_from("<HH", blob, data)
                flags = blob[data + (11 if name == "tcp" else 8)]
                if (low <= packet["sport"] <= high) == bool(flags & 0x01):
                    return False
                # Only a connection's first packet comes here, a SYN.
                if name == "tcp" and (blob[data + 9] & 0x02 == blob[data + 10]) == bool(flags & 0x04):
                    return False
        elif name == "statistic":
            mode, flags, value = struct.unpack_from("<HHI", blob, data)
            chance = value / 0x80000000 if mode == 0 else 1 / max(value + 1, 1)
            if (random.random() < chance) == bool(flags & 1):
                return False
        elif name == "addrtype" and blob[offset + 31] == 1:
            source, dest, flags = struct.unpack_from("<HHI", blob, data)
            if dest:
                kind = ADDRTYPE_LOCAL if packet["is_local"](packet["destination"]) else ADDRTYPE_UNICAST
                if bool(kind & dest) == bool(flags & 0x02):
                    return False
            if source:
                kind = ADDRTYPE_LOCAL if packet["hook"] == LOCAL_OUT else ADDRTYPE_UNICAST
                if bool(kind & source) == bool(flags & 0x01):
                    return False
        elif name == "mark":
            mark, mask, invert = struct.unpack_from("<IIB", blob, data)
            if (packet.get("mark", 0) & mask == mark) == bool(invert):
                return False
        elif name == "conntrack" and packet.get("full") and blob[offset + 31] in (2, 3):
            match, invert, state = struct.unpack_from("<HHH", blob, data + 146)
            if match & 1 and bool(state & 0x08) == bool(invert & 1):  # XT_CONNTRACK_STATE, new
                return False
            if match & ~1:
                packet["guessed"] = True
        elif name != "comment":
            packet["guessed"] = True
        offset += size
    return True


def _dnat_target(blob, data, revision, level, destination, port):
    if revision == 0:
        flags, low = struct.unpack_from("<I4s", blob, data + 4)
        low_port = struct.unpack_from(">H", blob, data + 16)[0]
    else:
        flags, low = struct.unpack_from("<I16s", blob, data)
        low_port = struct.unpack_from(">H", blob, data + 36)[0]
        low = low[:IP_PART[level][0]]
    return (low if flags & 1 else destination), (low_port if flags & 2 else port)


import sys as _sys
from fs import proc as _proc
_proc.linux_netfilter = _sys.modules[__name__]
