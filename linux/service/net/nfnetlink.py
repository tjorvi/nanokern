"""NETLINK_NETFILTER sockets: nf_tables, nfacct, the xtables compat revision
query, conntrack and nfqueue, enough for nft, iptables-nft, kube-proxy and
kindnet.

Like the legacy tables in linux/service/net/netfilter.py this is bookkeeping:
packets in nano do not pass through netfilter, though under the guest dispatcher
the filter chains decide about connections too (linux/service/net/guest_nat.py). nf_tables keeps each network
namespace's tables, chains, rules, sets, elements, objects and flowtables and
reads them back as written, rule expressions included; linux/service/net/nftables.py
reads them to apply nat chains' DNAT, and nothing else evaluates them.
nfacct counters stay zero, the conntrack table is always empty, and a bound
queue never receives a packet.

linux/service/net/sockets.py makes the socket; everything about the protocol is here.
"""

import collections
import copy
import select
import stat
import struct
import threading
import time

ENOENT, EPERM, EAGAIN, EBUSY, EEXIST, ENODEV, EINVAL = 2, 1, 11, 16, 17, 19, 22
ENAMETOOLONG, ERESTART, EOPNOTSUPP, EAFNOSUPPORT = 36, 85, 95, 97
MSG_PEEK = 2

NLMSGHDR = struct.Struct("<IHHII")
NLMSG_MIN_TYPE, NLMSG_ERROR, NLMSG_DONE = 16, 2, 3
NLM_F_MULTI, NLM_F_ACK, NLM_F_ECHO, NLM_F_DUMP = 2, 4, 8, 0x300
NLM_F_REPLACE, NLM_F_EXCL, NLM_F_APPEND = 0x100, 0x200, 0x800
NLM_F_NONREC = NLM_F_CAPPED = 0x100
NLA_F_NESTED, NLA_TYPE_MASK = 0x8000, 0x3FFF
DATAGRAM = 4096  # Linux packs dump replies into skbs of about a page.
ELEMENTS_PER_MESSAGE = 3072  # Bytes of set elements per message; an attribute holds at most 64 KiB.

# Subsystems (the high byte of nlmsg_type).
CTNETLINK, CTNETLINK_EXP, QUEUE, ACCT, NFTABLES, NFT_COMPAT = 1, 2, 3, 7, 10, 11
BATCH_BEGIN, BATCH_END = 16, 17
BATCH_GENID = 1

FAMILIES = {1, 2, 3, 5, 7, 10}  # inet, ip, arp, netdev, bridge, ip6
NAME_MAX = 256

# nf_tables messages.
(NEWTABLE, GETTABLE, DELTABLE, NEWCHAIN, GETCHAIN, DELCHAIN, NEWRULE, GETRULE, DELRULE, NEWSET, GETSET, DELSET,
 NEWSETELEM, GETSETELEM, DELSETELEM, NEWGEN, GETGEN, TRACE, NEWOBJ, GETOBJ, DELOBJ, GETOBJ_RESET, NEWFLOWTABLE,
 GETFLOWTABLE, DELFLOWTABLE, GETRULE_RESET, DESTROYTABLE, DESTROYCHAIN, DESTROYRULE, DESTROYSET, DESTROYSETELEM,
 DESTROYOBJ, DESTROYFLOWTABLE, GETSETELEM_RESET) = range(34)
DESTROYS = {DESTROYTABLE: DELTABLE, DESTROYCHAIN: DELCHAIN, DESTROYRULE: DELRULE, DESTROYSET: DELSET,
            DESTROYSETELEM: DELSETELEM, DESTROYOBJ: DELOBJ, DESTROYFLOWTABLE: DELFLOWTABLE}
RESETS = {GETOBJ_RESET: GETOBJ, GETRULE_RESET: GETRULE, GETSETELEM_RESET: GETSETELEM}

# Attributes, by object.
TABLE_NAME, TABLE_FLAGS, TABLE_USE, TABLE_HANDLE, TABLE_USERDATA, TABLE_OWNER = 1, 2, 3, 4, 6, 7
TABLE_F_OWNER = 2
CHAIN_TABLE, CHAIN_HANDLE, CHAIN_NAME, CHAIN_HOOK, CHAIN_POLICY, CHAIN_USE, CHAIN_TYPE = 1, 2, 3, 4, 5, 6, 7
CHAIN_COUNTERS, CHAIN_FLAGS, CHAIN_ID, CHAIN_USERDATA = 8, 10, 11, 12
CHAIN_F_BASE, CHAIN_F_BINDING = 1, 4
RULE_TABLE, RULE_CHAIN, RULE_HANDLE, RULE_EXPRESSIONS, RULE_COMPAT, RULE_POSITION = 1, 2, 3, 4, 5, 6
RULE_USERDATA, RULE_ID, RULE_POSITION_ID, RULE_CHAIN_ID = 7, 9, 10, 11
SET_TABLE, SET_NAME, SET_FLAGS, SET_ID, SET_HANDLE = 1, 2, 3, 10, 16
SET_F_ANONYMOUS = 1
LIST_TABLE, LIST_SET, LIST_ELEMENTS, LIST_SET_ID = 1, 2, 3, 4
LIST_ELEM = 1  # Linux ignores the type of an element list's entries; libnftnl numbers them.
ELEM_KEY, ELEM_FLAGS, ELEM_KEY_END = 1, 3, 10
ELEM_F_INTERVAL_END = 1
GEN_ID, GEN_PROC_PID, GEN_PROC_NAME = 1, 2, 3
OBJ_TABLE, OBJ_NAME, OBJ_TYPE, OBJ_DATA, OBJ_USE, OBJ_HANDLE, OBJ_USERDATA = 1, 2, 3, 4, 5, 6, 8
FLOWTABLE_TABLE, FLOWTABLE_NAME, FLOWTABLE_HOOK, FLOWTABLE_USE, FLOWTABLE_HANDLE, FLOWTABLE_FLAGS = 1, 2, 3, 4, 5, 7
EXPR_NAME, EXPR_DATA = 1, 2
IMMEDIATE_DATA, ELEM_DATA, DATA_VERDICT = 2, 2, 2
VERDICT_CODE, VERDICT_CHAIN, VERDICT_CHAIN_ID = 1, 2, 3
NFT_JUMP, NFT_GOTO = -3, -4
# Expressions that name a set: (name attribute, in-batch id attribute).
SET_REFERENCES = {b"lookup": (1, 4), b"dynset": (1, 2), b"objref": (4, 5)}

NFACCT_NEW, NFACCT_GET, NFACCT_GET_CTRZERO, NFACCT_DEL = 0, 1, 2, 3
NFACCT_NAME, NFACCT_PKTS, NFACCT_BYTES, NFACCT_USE, NFACCT_FLAGS, NFACCT_QUOTA = 1, 2, 3, 4, 5, 6
NFACCT_NAME_MAX = 32

CT_NEW, CT_GET, CT_DELETE, CT_GET_CTRZERO, CT_GET_STATS_CPU, CT_GET_STATS = 0, 1, 2, 3, 4, 5
CT_TUPLE_ORIG, CT_TUPLE_REPLY, CT_ID = 1, 2, 12
CT_STATS_GLOBAL_ENTRIES, CT_STATS_GLOBAL_MAX_ENTRIES = 1, 2
CT_MAX = 262144

QUEUE_VERDICT, QUEUE_CONFIG, QUEUE_VERDICT_BATCH = 1, 2, 3
QUEUE_CFG_CMD = 1
QUEUE_BIND, QUEUE_UNBIND = 1, 2

COMPAT_GET = 0
COMPAT_NAME, COMPAT_REV, COMPAT_TYPE = 1, 2, 3


def be32(value):
    return struct.pack(">I", value & 0xFFFFFFFF)


def be64(value):
    return struct.pack(">Q", value)


def number(payload):
    return int.from_bytes(payload[:8], "big") if len(payload) >= 4 else 0


def text(payload):
    return payload.split(b"\0", 1)[0]


def attr(kind, payload):
    length = 4 + len(payload)
    return struct.pack("<HH", length, kind) + payload + bytes(-length % 4)


def nested(kind, payload):
    return attr(kind | NLA_F_NESTED, payload)


def attributes(buffer, offset=0):
    """[(type, payload, whole attribute)] in order."""
    found = []
    while offset + 4 <= len(buffer):
        length, kind = struct.unpack_from("<HH", buffer, offset)
        if length < 4 or offset + length > len(buffer):
            break
        found.append((kind & NLA_TYPE_MASK, bytes(buffer[offset + 4:offset + length]),
                      bytes(buffer[offset:offset + length + (-length % 4)])))
        offset += length + (-length % 4)
    return found


def message(kind, flags, seq, pid, body):
    length = NLMSGHDR.size + len(body)
    return NLMSGHDR.pack(length, kind, flags, seq, pid) + body + bytes(-length % 4)


def nfgen(family, res=0):
    return struct.pack("<BB", family, 0) + struct.pack(">H", res & 0xFFFF)


class Request:
    def __init__(self, raw):
        _, self.type, self.flags, self.seq, _ = NLMSGHDR.unpack_from(raw)
        self.raw = raw
        self.subsys, self.op = self.type >> 8, self.type & 0xFF
        body = raw[NLMSGHDR.size:]
        self.family = body[0] if len(body) >= 4 else 0
        self.res = struct.unpack_from(">H", body, 2)[0] if len(body) >= 4 else 0
        self.items = attributes(body, 4)
        self.attrs = {kind: payload for kind, payload, _ in self.items}

    def name(self, kind):
        return text(self.attrs[kind]) if kind in self.attrs else None

    @property
    def dump(self):
        return self.flags & NLM_F_DUMP == NLM_F_DUMP


def requests(data):
    found, offset = [], 0
    while offset + NLMSGHDR.size <= len(data):
        length = NLMSGHDR.unpack_from(data, offset)[0]
        if length < NLMSGHDR.size or offset + length > len(data):
            break
        found.append(Request(bytes(data[offset:offset + length])))
        offset += length + (-length % 4)
    return found


def ack(error, request, pid):
    # Linux echoes the whole request with an error and only its header with
    # a success, unless NETLINK_CAP_ACK is set.
    echoed = request.raw if error else request.raw[:NLMSGHDR.size]
    return message(NLMSG_ERROR, 0 if error else NLM_F_CAPPED, request.seq, pid, struct.pack("<i", error) + echoed)


def datagrams(messages):
    """Dump replies packed the way Linux packs them into skbs."""
    packed, current = [], b""
    for item in messages:
        if current and len(current) + len(item) > DATAGRAM:
            packed.append(current)
            current = b""
        current += item
    if current:
        packed.append(current)
    return packed


class Dump(list):
    """Reply messages to send as a multipart dump ending in NLMSG_DONE."""


# nf_tables objects. Attributes Linux stores and reports back are kept as
# the raw attributes userspace sent, in order.

class Table:
    def __init__(self, family, name, handle, flags, userdata, owner):
        self.family, self.name, self.handle, self.flags = family, name, handle, flags
        self.userdata, self.owner = userdata, owner
        self.chains, self.sets, self.objects, self.flowtables = {}, {}, {}, {}
        self.handles = 0

    def next_handle(self):
        self.handles += 1
        return self.handles


class Chain:
    def __init__(self, name, handle, kept, base):
        self.name, self.handle, self.kept, self.base = name, handle, kept, base
        self.rules = []


class Rule:
    def __init__(self, handle, kept, sets, jumps):
        self.handle, self.kept, self.sets, self.jumps = handle, kept, sets, jumps


class Set:
    def __init__(self, name, handle, kept, flags):
        self.name, self.handle, self.kept, self.flags = name, handle, kept, flags
        self.elements = {}
        self.jumps = collections.Counter()  # chains this map's verdicts jump or go to


class Thing:
    """An object (counter, quota, ...) or a flowtable."""

    def __init__(self, name, handle, kept):
        self.name, self.handle, self.kept = name, handle, kept


class Ruleset:
    """One namespace's nf_tables state; a batch works on a copy of it."""

    def __init__(self):
        self.tables = []
        self.handles = 0
        self.genid = 1

    def table(self, family, name):
        return next((t for t in self.tables if t.family == family and t.name == name), None)

    def matching(self, family):
        return [t for t in self.tables if family == 0 or t.family == family]


class Namespace:
    def __init__(self):
        self.lock = threading.Lock()
        self.ruleset = Ruleset()
        self.accounting = {}  # nfacct name -> (flags, quota)
        self.queues = {}  # queue number -> owning socket


_lock = threading.Lock()
_fallback = {}


def namespace(netns):
    with _lock:
        owner = netns.__dict__ if netns is not None else _fallback
        if "nfnetlink" not in owner:
            owner["nfnetlink"] = Namespace()
        return owner["nfnetlink"]


class Socket:
    """The service side of an AF_NETLINK NETLINK_NETFILTER socket."""
    kind = "[nfnetlink]"

    def __init__(self, netns=None):
        self.netns = netns
        self.shared = namespace(netns)
        self.lock = threading.Lock()
        self.pid = 0
        self.groups = 0
        self.queue = collections.deque()
        self.portid = 0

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
        shared = self.shared
        with shared.lock:
            for number in [n for n, owner in shared.queues.items() if owner is self]:
                del shared.queues[number]
            ruleset = shared.ruleset
            owned = [t for t in ruleset.tables if t.flags & TABLE_F_OWNER and t.owner == self.portid and self.portid]
            if owned:
                ruleset.tables = [t for t in ruleset.tables if t not in owned]
                ruleset.genid += 1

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

    def handle_request(self, data, default_pid, description, calls=None):
        found = requests(data)
        if not found:
            return -EINVAL
        self.portid = self.pid or default_pid
        self.caller = (calls.call.tgid if calls is not None else default_pid,
                       bytes(getattr(calls, "name", b"") or b"")[:15])
        if found[0].type == BATCH_BEGIN:
            replies = self.batch(found)
        else:
            replies = []
            for request in found:
                replies += self.single(request)
        with self.lock:
            self.queue.extend(replies)
        if replies:
            description.notify()
        return len(data)

    # Requests outside a batch.

    def single(self, request):
        if request.type < NLMSG_MIN_TYPE:
            return [ack(0, request, self.portid)] if request.flags & NLM_F_ACK else []
        handler = {NFTABLES: self.nftables_get, ACCT: self.nfacct, NFT_COMPAT: self.compat,
                   CTNETLINK: self.conntrack, CTNETLINK_EXP: self.conntrack, QUEUE: self.nfqueue}.get(request.subsys)
        result = handler(request) if handler else -EINVAL
        if isinstance(result, int):
            return [ack(result, request, self.portid)] if result or request.flags & NLM_F_ACK else []
        if isinstance(result, Dump):
            done = message(NLMSG_DONE, NLM_F_MULTI, request.seq, self.portid, struct.pack("<i", 0))
            return datagrams([self.reply(item, request, NLM_F_MULTI) for item in result] + [done])
        replies = [self.reply(item, request, 0) for item in result]
        if request.flags & NLM_F_ACK:
            replies.append(ack(0, request, self.portid))
        return replies

    def reply(self, item, request, flags):
        kind, body = item
        return message(kind, flags, request.seq, self.portid, body)

    # nf_tables changes come in batches that commit or abort as a whole.

    def batch(self, found):
        begin, replies = found[0], []
        if begin.res != NFTABLES:
            return [ack(-EOPNOTSUPP, begin, self.portid)]
        shared = self.shared
        with shared.lock:
            committed = shared.ruleset
            if BATCH_GENID in begin.attrs and number(begin.attrs[BATCH_GENID]) != committed.genid & 0xFFFFFFFF:
                return [ack(-ERESTART, begin, self.portid)]
            work = Transaction(copy.deepcopy(committed), self.portid)
            if begin.flags & NLM_F_ACK:
                replies.append(ack(0, begin, self.portid))
            failed = ended = False
            for request in found[1:]:
                if request.type == BATCH_END:
                    ended = True
                    if request.flags & NLM_F_ACK:
                        replies.append(ack(0, request, self.portid))
                    break
                if request.type == BATCH_BEGIN or request.subsys != NFTABLES:
                    error = -EINVAL
                else:
                    error = work.apply(request)
                failed = failed or error != 0
                if error or request.flags & NLM_F_ACK:
                    replies.append(ack(error, request, self.portid))
            if not ended or failed or not work.changed:
                return replies
            work.ruleset.genid += 1
            shared.ruleset = work.ruleset
            echoes = [message(kind, 0, request.seq, self.portid, body)
                      for request, make in work.echoes for kind, body in [make()]]
        return echoes + replies

    def nftables_get(self, request):
        op = RESETS.get(request.op, request.op)
        with self.shared.lock:
            ruleset = self.shared.ruleset
            if op == GETGEN:
                pid, name = self.caller
                return [(NFTABLES << 8 | NEWGEN, nfgen(0, ruleset.genid) + attr(GEN_ID, be32(ruleset.genid))
                         + attr(GEN_PROC_PID, be32(pid)) + attr(GEN_PROC_NAME, name + b"\0"))]
            view = View(ruleset)
            handler = {GETTABLE: view.tables, GETCHAIN: view.chains, GETRULE: view.rules, GETSET: view.sets,
                       GETSETELEM: view.elements, GETOBJ: view.objects, GETFLOWTABLE: view.flowtables}.get(op)
            return handler(request) if handler else -EINVAL

    # nfacct: named counters that never count.

    def nfacct(self, request):
        shared, name = self.shared, request.name(NFACCT_NAME)
        with shared.lock:
            counters = shared.accounting
            if request.op == NFACCT_NEW:
                if not name:
                    return -EINVAL
                if len(name) >= NFACCT_NAME_MAX:
                    return -ENAMETOOLONG
                if name in counters:
                    return 0 if request.flags & NLM_F_REPLACE else -EBUSY
                counters[name] = (number(request.attrs.get(NFACCT_FLAGS, b"")),
                                  number(request.attrs.get(NFACCT_QUOTA, b"")))
                return 0
            if request.op in (NFACCT_GET, NFACCT_GET_CTRZERO):
                if request.dump:
                    return Dump(self.counter(n, *v) for n, v in counters.items())
                if name is None:
                    return -EINVAL
                return [self.counter(name, *counters[name])] if name in counters else -ENOENT
            if request.op == NFACCT_DEL:
                if name is None:
                    counters.clear()
                    return 0
                return 0 if counters.pop(name, None) is not None else -ENOENT
        return -EOPNOTSUPP

    @staticmethod
    def counter(name, flags, quota):
        body = (nfgen(0) + attr(NFACCT_NAME, name + b"\0") + attr(NFACCT_PKTS, be64(0))
                + attr(NFACCT_BYTES, be64(0)) + attr(NFACCT_USE, be32(1)))
        if flags:
            body += attr(NFACCT_FLAGS, be32(flags)) + attr(NFACCT_QUOTA, be64(quota))
        return ACCT << 8 | NFACCT_NEW, body

    # The xtables compat revision query: every revision is "available",
    # since rules are only stored.

    def compat(self, request):
        if request.op != COMPAT_GET:
            return -EOPNOTSUPP
        if any(k not in request.attrs for k in (COMPAT_NAME, COMPAT_REV, COMPAT_TYPE)):
            return -EINVAL
        body = nfgen(request.family) + b"".join(
            attr(k, request.attrs[k]) for k in (COMPAT_NAME, COMPAT_REV, COMPAT_TYPE))
        return [(NFT_COMPAT << 8 | COMPAT_GET, body)]

    # conntrack: no packet passes netfilter, so nothing is ever tracked.

    def conntrack(self, request):
        if request.op == CT_NEW:
            return -EOPNOTSUPP
        if request.op == CT_DELETE:
            specific = any(k in request.attrs for k in (CT_TUPLE_ORIG, CT_TUPLE_REPLY, CT_ID))
            return -ENOENT if specific else 0
        if request.subsys == CTNETLINK and request.op == CT_GET_STATS:
            return [(CTNETLINK << 8 | CT_GET_STATS, nfgen(0) + attr(CT_STATS_GLOBAL_ENTRIES, be32(0))
                     + attr(CT_STATS_GLOBAL_MAX_ENTRIES, be32(CT_MAX)))]
        return Dump() if request.dump else -ENOENT

    # nfqueue: a queue binds to one socket and never receives a packet.

    def nfqueue(self, request):
        shared, queue_number = self.shared, request.res
        with shared.lock:
            owner = shared.queues.get(queue_number)
            if request.op in (QUEUE_VERDICT, QUEUE_VERDICT_BATCH):
                return -ENODEV if owner is not self else -ENOENT
            if request.op != QUEUE_CONFIG:
                return -EOPNOTSUPP
            command = request.attrs.get(QUEUE_CFG_CMD)
            if command:
                if command[0] == QUEUE_BIND:
                    if owner is not None:
                        return -EBUSY
                    shared.queues[queue_number] = self
                    return 0
                if command[0] == QUEUE_UNBIND:
                    if owner is None:
                        return -ENODEV
                    if owner is not self:
                        return -EPERM
                    del shared.queues[queue_number]
                    return 0
                if command[0] > QUEUE_UNBIND + 2:
                    return -EOPNOTSUPP
                return 0  # PF_BIND and PF_UNBIND do nothing since Linux 3.8.
            if owner is None:
                return -ENODEV
            return 0 if owner is self else -EPERM


def table_body(t, genid):
    body = (nfgen(t.family, genid) + attr(TABLE_NAME, t.name + b"\0") + attr(TABLE_FLAGS, be32(t.flags))
            + attr(TABLE_USE, be32(len(t.chains) + len(t.sets) + len(t.objects) + len(t.flowtables)))
            + attr(TABLE_HANDLE, be64(t.handle)))
    if t.userdata is not None:
        body += attr(TABLE_USERDATA, t.userdata)
    if t.flags & TABLE_F_OWNER:
        body += attr(TABLE_OWNER, be32(t.owner))
    return NFTABLES << 8 | NEWTABLE, body


def chain_users(t, name):
    """Rules and map elements that jump or go to the chain."""
    return (sum(r.jumps.count(name) for c in t.chains.values() for r in c.rules)
            + sum(s.jumps[name] for s in t.sets.values()))


def jump(data):
    """(code, chain name, in-batch chain id) of a jump or goto in an
    NFTA_DATA nest, or None."""
    found = {k: p for k, p, _ in attributes(data)}
    if DATA_VERDICT not in found:
        return None
    verdict = {k: p for k, p, _ in attributes(found[DATA_VERDICT])}
    code = verdict.get(VERDICT_CODE, b"")
    code = struct.unpack(">i", code[:4])[0] if len(code) >= 4 else 0
    if code not in (NFT_JUMP, NFT_GOTO):
        return None
    return code, verdict.get(VERDICT_CHAIN), verdict.get(VERDICT_CHAIN_ID)


def replaced(payload, kind, value):
    return b"".join(value if k == kind else whole for k, _, whole in attributes(payload))


def chain_body(t, c, genid):
    flags = number(next((p for k, p, _ in c.kept if k == CHAIN_FLAGS), b"")) | (CHAIN_F_BASE if c.base else 0)
    body = (nfgen(t.family, genid) + attr(CHAIN_TABLE, t.name + b"\0") + attr(CHAIN_HANDLE, be64(c.handle))
            + attr(CHAIN_NAME, c.name + b"\0") + b"".join(whole for k, _, whole in c.kept if k != CHAIN_FLAGS)
            + attr(CHAIN_USE, be32(chain_users(t, c.name))) + attr(CHAIN_FLAGS, be32(flags)))
    return NFTABLES << 8 | NEWCHAIN, body


def rule_body(t, c, r, genid, previous=None):
    body = (nfgen(t.family, genid) + attr(RULE_TABLE, t.name + b"\0") + attr(RULE_CHAIN, c.name + b"\0")
            + attr(RULE_HANDLE, be64(r.handle)))
    if previous is not None:
        body += attr(RULE_POSITION, be64(previous.handle))
    return NFTABLES << 8 | NEWRULE, body + b"".join(whole for _, _, whole in r.kept)


def set_body(t, s, genid):
    body = (nfgen(t.family, genid) + attr(SET_TABLE, t.name + b"\0") + attr(SET_NAME, s.name + b"\0")
            + attr(SET_HANDLE, be64(s.handle)) + b"".join(whole for _, _, whole in s.kept))
    return NFTABLES << 8 | NEWSET, body


def element_bodies(t, s, genid, elements):
    """Elements split over as many messages as their size needs."""
    bodies, chunk = [], b""
    for payload in elements:
        item = nested(LIST_ELEM, payload)
        if chunk and len(chunk) + len(item) > ELEMENTS_PER_MESSAGE:
            bodies.append(chunk)
            chunk = b""
        chunk += item
    if chunk:
        bodies.append(chunk)
    head = nfgen(t.family, genid) + attr(LIST_TABLE, t.name + b"\0") + attr(LIST_SET, s.name + b"\0")
    return [(NFTABLES << 8 | NEWSETELEM, head + nested(LIST_ELEMENTS, chunk)) for chunk in bodies]


def object_body(t, o, genid):
    body = (nfgen(t.family, genid) + attr(OBJ_TABLE, t.name + b"\0") + attr(OBJ_NAME, o.name[1] + b"\0")
            + attr(OBJ_TYPE, be32(o.name[0])) + attr(OBJ_USE, be32(0)) + attr(OBJ_HANDLE, be64(o.handle))
            + b"".join(whole for _, _, whole in o.kept))
    return NFTABLES << 8 | NEWOBJ, body


def flowtable_body(t, f, genid):
    body = (nfgen(t.family, genid) + attr(FLOWTABLE_TABLE, t.name + b"\0") + attr(FLOWTABLE_NAME, f.name + b"\0")
            + attr(FLOWTABLE_HANDLE, be64(f.handle)) + attr(FLOWTABLE_USE, be32(0))
            + b"".join(whole for _, _, whole in f.kept))
    return NFTABLES << 8 | NEWFLOWTABLE, body


def element_identity(payload):
    found = {k: p for k, p, _ in attributes(payload)}
    return found.get(ELEM_KEY), found.get(ELEM_KEY_END), number(found.get(ELEM_FLAGS, b"")) & ELEM_F_INTERVAL_END


def kept(request, skip):
    return [item for item in request.items if item[0] not in skip]


class View:
    """GET requests: dumps, or one object by name or handle."""

    def __init__(self, ruleset):
        self.ruleset, self.genid = ruleset, ruleset.genid

    def scope(self, request, table_attr):
        """The tables a dump covers, after its family and table filters."""
        tables = self.ruleset.matching(request.family)
        name = request.name(table_attr)
        return [t for t in tables if name is None or t.name == name]

    def one_table(self, request, table_attr):
        if request.family not in FAMILIES:
            return -EAFNOSUPPORT
        name = request.name(table_attr)
        if name is None:
            return -EINVAL
        return self.ruleset.table(request.family, name) or -ENOENT

    def tables(self, request):
        if request.dump:
            return Dump(table_body(t, self.genid) for t in self.ruleset.matching(request.family))
        t = self.one_table(request, TABLE_NAME)
        return t if isinstance(t, int) else [table_body(t, self.genid)]

    def chains(self, request):
        if request.dump:
            return Dump(chain_body(t, c, self.genid) for t in self.scope(request, CHAIN_TABLE)
                        for c in t.chains.values())
        t = self.one_table(request, CHAIN_TABLE)
        if isinstance(t, int):
            return t
        c = t.chains.get(request.name(CHAIN_NAME))
        return [chain_body(t, c, self.genid)] if c else -ENOENT

    def rules(self, request):
        if request.dump:
            chain_name = request.name(RULE_CHAIN)
            found = Dump()
            for t in self.scope(request, RULE_TABLE):
                for c in t.chains.values():
                    if chain_name is None or c.name == chain_name:
                        found += [rule_body(t, c, r, self.genid, c.rules[i - 1] if i else None)
                                  for i, r in enumerate(c.rules)]
            return found
        t = self.one_table(request, RULE_TABLE)
        if isinstance(t, int):
            return t
        c = t.chains.get(request.name(RULE_CHAIN))
        if c is None or RULE_HANDLE not in request.attrs:
            return -ENOENT if c is None else -EINVAL
        handle = number(request.attrs[RULE_HANDLE])
        r = next((r for r in c.rules if r.handle == handle), None)
        return [rule_body(t, c, r, self.genid)] if r else -ENOENT

    def sets(self, request):
        if request.dump:
            return Dump(set_body(t, s, self.genid) for t in self.scope(request, SET_TABLE) for s in t.sets.values())
        t = self.one_table(request, SET_TABLE)
        if isinstance(t, int):
            return t
        s = t.sets.get(request.name(SET_NAME))
        return [set_body(t, s, self.genid)] if s else -ENOENT

    def elements(self, request):
        t = self.one_table(request, LIST_TABLE)
        if isinstance(t, int):
            return t
        s = t.sets.get(request.name(LIST_SET))
        if s is None:
            return -ENOENT
        if request.dump:
            return Dump(element_bodies(t, s, self.genid, s.elements.values()))
        wanted = [p for _, p, _ in attributes(request.attrs.get(LIST_ELEMENTS, b""))]
        found = []
        for payload in wanted:
            stored = s.elements.get(element_identity(payload))
            if stored is None:
                return -ENOENT
            found.append(stored)
        return element_bodies(t, s, self.genid, found)

    def objects(self, request):
        kind = number(request.attrs[OBJ_TYPE]) if OBJ_TYPE in request.attrs else None
        if request.dump:
            return Dump(object_body(t, o, self.genid) for t in self.scope(request, OBJ_TABLE)
                        for o in t.objects.values() if kind in (None, 0) or o.name[0] == kind)
        t = self.one_table(request, OBJ_TABLE)
        if isinstance(t, int):
            return t
        o = t.objects.get((kind, request.name(OBJ_NAME)))
        return [object_body(t, o, self.genid)] if o else -ENOENT

    def flowtables(self, request):
        if request.dump:
            return Dump(flowtable_body(t, f, self.genid) for t in self.scope(request, FLOWTABLE_TABLE)
                        for f in t.flowtables.values())
        t = self.one_table(request, FLOWTABLE_TABLE)
        if isinstance(t, int):
            return t
        f = t.flowtables.get(request.name(FLOWTABLE_NAME))
        return [flowtable_body(t, f, self.genid)] if f else -ENOENT


class Transaction:
    """One batch's changes, made to a copy of the ruleset. Objects a batch
    creates can be named by the ids userspace gave them in the same batch."""

    def __init__(self, ruleset, portid):
        self.ruleset, self.portid = ruleset, portid
        self.changed = False
        self.echoes = []  # (request, () -> (type, body)) sent once the batch commits
        self.set_ids, self.chain_ids, self.rule_ids = {}, {}, {}

    def apply(self, request):
        op = DESTROYS.get(request.op, request.op)
        handler = {NEWTABLE: self.new_table, DELTABLE: self.del_table, NEWCHAIN: self.new_chain,
                   DELCHAIN: self.del_chain, NEWRULE: self.new_rule, DELRULE: self.del_rule, NEWSET: self.new_set,
                   DELSET: self.del_set, NEWSETELEM: self.new_elements, DELSETELEM: self.del_elements,
                   NEWOBJ: self.new_object, DELOBJ: self.del_object, NEWFLOWTABLE: self.new_flowtable,
                   DELFLOWTABLE: self.del_flowtable}.get(op)
        if handler is None:
            return -EOPNOTSUPP if op in (GETTABLE, GETCHAIN, GETRULE, GETSET, GETSETELEM, GETGEN, GETOBJ,
                                         GETFLOWTABLE) else -EINVAL
        if op != DELTABLE and request.family not in FAMILIES:
            return -EAFNOSUPPORT
        error = handler(request)
        if error == -ENOENT and request.op in DESTROYS:
            error = 0
        self.changed = self.changed or error == 0
        return error

    def echo(self, request, make):
        if request.flags & NLM_F_ECHO:
            self.echoes.append((request, make))

    def table(self, request, kind):
        name = request.name(kind)
        if name is None:
            return -EINVAL
        return self.ruleset.table(request.family, name) or -ENOENT

    @staticmethod
    def by_name_or_handle(things, request, name_attr, handle_attr):
        if handle_attr in request.attrs:
            handle = number(request.attrs[handle_attr])
            return next((x for x in things.values() if x.handle == handle), None)
        name = request.name(name_attr)
        return things.get(name) if name is not None else -EINVAL

    @staticmethod
    def free_name(name, taken):
        if b"%d" not in name:
            return name
        n = 0
        while name.replace(b"%d", str(n).encode(), 1) in taken:
            n += 1
        return name.replace(b"%d", str(n).encode(), 1)

    # Tables.

    def new_table(self, request):
        name = request.name(TABLE_NAME)
        if not name:
            return -EINVAL
        if len(name) >= NAME_MAX:
            return -ENAMETOOLONG
        flags = number(request.attrs.get(TABLE_FLAGS, b""))
        t = self.ruleset.table(request.family, name)
        if t is not None:
            if request.flags & NLM_F_EXCL:
                return -EEXIST
            if request.flags & NLM_F_REPLACE:
                return -EOPNOTSUPP
            if (flags ^ t.flags) & TABLE_F_OWNER and TABLE_FLAGS in request.attrs:
                return -EOPNOTSUPP
            if TABLE_FLAGS in request.attrs:
                t.flags = flags
        else:
            self.ruleset.handles += 1
            t = Table(request.family, name, self.ruleset.handles, flags, request.attrs.get(TABLE_USERDATA),
                      self.portid)
            self.ruleset.tables.append(t)
        genid = self.ruleset.genid + 1
        self.echo(request, lambda: table_body(t, genid))
        return 0

    def del_table(self, request):
        name = request.name(TABLE_NAME)
        if name is None and TABLE_HANDLE not in request.attrs:
            # No table named: flush the family's tables, or every table.
            self.ruleset.tables = [t for t in self.ruleset.tables
                                   if request.family not in (0, t.family)]
            return 0
        if request.family not in FAMILIES:
            return -EAFNOSUPPORT
        tables = {t.name: t for t in self.ruleset.tables if t.family == request.family}
        t = self.by_name_or_handle(tables, request, TABLE_NAME, TABLE_HANDLE)
        if not isinstance(t, Table):
            return -ENOENT
        if t.flags & TABLE_F_OWNER and t.owner != self.portid:
            return -EPERM
        self.ruleset.tables.remove(t)
        return 0

    # Chains.

    def new_chain(self, request):
        t = self.table(request, CHAIN_TABLE)
        if isinstance(t, int):
            return t
        c = self.by_name_or_handle(t.chains, request, CHAIN_NAME, CHAIN_HANDLE)
        flags = number(request.attrs.get(CHAIN_FLAGS, b""))
        if c == -EINVAL and flags & CHAIN_F_BINDING:
            c = None
        if isinstance(c, int):
            return c
        if c is None and CHAIN_HANDLE in request.attrs:
            return -ENOENT
        hook = CHAIN_HOOK in request.attrs
        if c is not None:
            if request.flags & NLM_F_EXCL:
                return -EEXIST
            if request.flags & NLM_F_REPLACE:
                return -EOPNOTSUPP
            if CHAIN_POLICY in request.attrs and not c.base:
                return -EOPNOTSUPP
            updates = {item[0]: item for item in request.items if item[0] in (CHAIN_POLICY, CHAIN_USERDATA, CHAIN_FLAGS)}
            c.kept = [updates.pop(item[0], item) for item in c.kept] + list(updates.values())
            new_name = request.name(CHAIN_NAME)
            if CHAIN_HANDLE in request.attrs and new_name and new_name != c.name:
                if new_name in t.chains:
                    return -EEXIST
                t.chains = {(new_name if n == c.name else n): x for n, x in t.chains.items()}
                c.name = new_name
        else:
            if CHAIN_POLICY in request.attrs and not hook:
                return -EOPNOTSUPP
            name = request.name(CHAIN_NAME) or b"__chain%d"
            if len(name) >= NAME_MAX:
                return -ENAMETOOLONG
            name = self.free_name(name, t.chains)
            stored = kept(request, {CHAIN_TABLE, CHAIN_NAME, CHAIN_HANDLE, CHAIN_ID, CHAIN_USE})
            if hook:
                present = {k for k, _, _ in stored}
                if CHAIN_POLICY not in present:
                    stored.append((CHAIN_POLICY, be32(1), attr(CHAIN_POLICY, be32(1))))  # NF_ACCEPT
                if CHAIN_TYPE not in present:
                    stored.append((CHAIN_TYPE, b"filter\0", attr(CHAIN_TYPE, b"filter\0")))
            c = Chain(name, t.next_handle(), stored, hook)
            t.chains[name] = c
        if CHAIN_ID in request.attrs:
            self.chain_ids[number(request.attrs[CHAIN_ID])] = (t, c)
        genid = self.ruleset.genid + 1
        self.echo(request, lambda: chain_body(t, c, genid))
        return 0

    def chain(self, t, request, name_attr, id_attr):
        if id_attr in request.attrs:
            found = self.chain_ids.get(number(request.attrs[id_attr]))
            return found[1] if found and found[0] is t else -ENOENT
        name = request.name(name_attr)
        if name is None:
            return -EINVAL
        return t.chains.get(name) or -ENOENT

    def del_chain(self, request):
        t = self.table(request, CHAIN_TABLE)
        if isinstance(t, int):
            return t
        c = self.by_name_or_handle(t.chains, request, CHAIN_NAME, CHAIN_HANDLE)
        if not isinstance(c, Chain):
            return c if c == -EINVAL else -ENOENT
        if request.flags & NLM_F_NONREC and c.rules:
            return -EBUSY
        for r in c.rules:
            self.release(t, r)
        removed, c.rules = c.rules, []
        if chain_users(t, c.name):
            c.rules = removed
            return -EBUSY
        del t.chains[c.name]
        return 0

    # Rules.

    def target(self, t, data):
        """data, an NFTA_DATA nest, with a jump to a chain made earlier in
        the batch naming the chain, and the chain any jump goes to; or
        -ENOENT."""
        found = jump(data)
        if found is None:
            return data, None
        code, name, chain_id = found
        c = t.chains.get(text(name)) if name is not None else None
        if c is None and chain_id is not None:
            pair = self.chain_ids.get(number(chain_id))
            c = pair[1] if pair and pair[0] is t else None
        if c is None:
            return -ENOENT, None
        return nested(DATA_VERDICT, attr(VERDICT_CODE, struct.pack(">i", code)) + attr(VERDICT_CHAIN, c.name + b"\0")), c

    def expressions(self, t, raw):
        """The expressions with sets and chains named by in-batch id renamed
        to the names they got, the names of the sets they use, and the
        chains they jump or go to."""
        rebuilt, used, jumped = b"", [], []
        for kind, payload, whole in attributes(raw):
            found = {k: p for k, p, _ in attributes(payload)} if kind == LIST_ELEM else {}
            name = text(found.get(EXPR_NAME, b""))
            if name == b"immediate" and EXPR_DATA in found:
                values = {k: p for k, p, _ in attributes(found[EXPR_DATA])}
                data, c = self.target(t, values.get(IMMEDIATE_DATA, b""))
                if isinstance(data, int):
                    return data, None, None
                if c is not None:
                    jumped.append(c.name)
                    data = replaced(found[EXPR_DATA], IMMEDIATE_DATA, nested(IMMEDIATE_DATA, data))
                    whole = nested(LIST_ELEM, replaced(payload, EXPR_DATA, nested(EXPR_DATA, data)))
            references = SET_REFERENCES.get(name)
            if not references or EXPR_DATA not in found:
                rebuilt += whole
                continue
            name_attr, id_attr = references
            data = attributes(found[EXPR_DATA])
            values = {k: p for k, p, _ in data}
            s = self.find_set(t, values.get(name_attr), values.get(id_attr))
            if s is None:
                return -ENOENT, None, None
            used.append(s.name)
            data = b"".join(attr(name_attr, s.name + b"\0") if k == name_attr else w
                            for k, _, w in data if k != id_attr)
            if name_attr not in values:
                data = attr(name_attr, s.name + b"\0") + data
            body = b"".join(nested(EXPR_DATA, data) if k == EXPR_DATA else w for k, _, w in attributes(payload))
            rebuilt += nested(LIST_ELEM, body)
        return rebuilt, used, jumped

    def new_rule(self, request):
        t = self.table(request, RULE_TABLE)
        if isinstance(t, int):
            return t
        c = self.chain(t, request, RULE_CHAIN, RULE_CHAIN_ID)
        if isinstance(c, int):
            return c
        old = None
        if RULE_HANDLE in request.attrs:
            handle = number(request.attrs[RULE_HANDLE])
            old = next((r for r in c.rules if r.handle == handle), None)
            if old is None:
                return -ENOENT
            if request.flags & NLM_F_EXCL:
                return -EEXIST
            if not request.flags & NLM_F_REPLACE:
                return -EOPNOTSUPP
        elif request.flags & NLM_F_REPLACE:
            return -EINVAL
        position = None
        if RULE_POSITION in request.attrs:
            handle = number(request.attrs[RULE_POSITION])
            position = next((r for r in c.rules if r.handle == handle), None)
            if position is None:
                return -ENOENT
        elif RULE_POSITION_ID in request.attrs:
            position = self.rule_ids.get(number(request.attrs[RULE_POSITION_ID]))
            if position is None or position not in c.rules:
                return -ENOENT
        expressions, used, jumped = self.expressions(t, request.attrs.get(RULE_EXPRESSIONS, b""))
        if isinstance(expressions, int):
            return expressions
        stored = [(RULE_EXPRESSIONS, expressions, nested(RULE_EXPRESSIONS, expressions))] if expressions else []
        stored += kept(request, {RULE_TABLE, RULE_CHAIN, RULE_HANDLE, RULE_EXPRESSIONS, RULE_POSITION, RULE_ID,
                                 RULE_POSITION_ID, RULE_CHAIN_ID})
        if old is not None:
            rule = Rule(old.handle, stored, used, jumped)
            c.rules[c.rules.index(old)] = rule
            self.release(t, old)
        else:
            rule = Rule(t.next_handle(), stored, used, jumped)
            if request.flags & NLM_F_APPEND:
                c.rules.insert(c.rules.index(position) + 1 if position else len(c.rules), rule)
            else:
                c.rules.insert(c.rules.index(position) if position else 0, rule)
        if RULE_ID in request.attrs:
            self.rule_ids[number(request.attrs[RULE_ID])] = rule
        genid = self.ruleset.genid + 1
        self.echo(request, lambda: rule_body(t, c, rule, genid))
        return 0

    def release(self, t, rule):
        """Drop the anonymous sets a removed rule was the only user of."""
        for name in rule.sets:
            s = t.sets.get(name)
            if s is not None and s.flags & SET_F_ANONYMOUS and not self.users(t, name, rule):
                del t.sets[name]

    @staticmethod
    def users(t, name, besides=None):
        return [r for c in t.chains.values() for r in c.rules if r is not besides and name in r.sets]

    def del_rule(self, request):
        t = self.table(request, RULE_TABLE)
        if isinstance(t, int):
            return t
        if RULE_CHAIN not in request.attrs and RULE_CHAIN_ID not in request.attrs:
            chains = list(t.chains.values())
        else:
            c = self.chain(t, request, RULE_CHAIN, RULE_CHAIN_ID)
            if isinstance(c, int):
                return c
            chains = [c]
            if RULE_HANDLE in request.attrs or RULE_ID in request.attrs:
                if RULE_HANDLE in request.attrs:
                    handle = number(request.attrs[RULE_HANDLE])
                    rule = next((r for r in c.rules if r.handle == handle), None)
                else:
                    rule = self.rule_ids.get(number(request.attrs[RULE_ID]))
                if rule is None or rule not in c.rules:
                    return -ENOENT
                c.rules.remove(rule)
                self.release(t, rule)
                return 0
        for c in chains:
            removed, c.rules = c.rules, []
            for rule in removed:
                self.release(t, rule)
        return 0

    # Sets and their elements.

    def new_set(self, request):
        t = self.table(request, SET_TABLE)
        if isinstance(t, int):
            return t
        name = request.name(SET_NAME)
        if not name:
            return -EINVAL
        if len(name) >= NAME_MAX:
            return -ENAMETOOLONG
        s = t.sets.get(name)
        if s is not None:
            if request.flags & NLM_F_EXCL:
                return -EEXIST
            if request.flags & NLM_F_REPLACE:
                return -EOPNOTSUPP
        else:
            name = self.free_name(name, t.sets)
            s = Set(name, t.next_handle(), kept(request, {SET_TABLE, SET_NAME, SET_ID, SET_HANDLE}),
                    number(request.attrs.get(SET_FLAGS, b"")))
            t.sets[name] = s
        if SET_ID in request.attrs:
            self.set_ids[number(request.attrs[SET_ID])] = (t, s)
        genid = self.ruleset.genid + 1
        self.echo(request, lambda: set_body(t, s, genid))
        return 0

    def del_set(self, request):
        t = self.table(request, SET_TABLE)
        if isinstance(t, int):
            return t
        s = self.by_name_or_handle(t.sets, request, SET_NAME, SET_HANDLE)
        if not isinstance(s, Set):
            return s if s == -EINVAL else -ENOENT
        if self.users(t, s.name):
            return -EBUSY
        del t.sets[s.name]
        return 0

    def element_set(self, request):
        t = self.table(request, LIST_TABLE)
        if isinstance(t, int):
            return t
        if LIST_SET not in request.attrs and LIST_SET_ID not in request.attrs:
            return -EINVAL
        return self.find_set(t, request.attrs.get(LIST_SET), request.attrs.get(LIST_SET_ID)) or -ENOENT

    def find_set(self, t, name, set_id):
        """Like Linux, a set's name first, then the id a set made earlier in
        the batch was given."""
        s = t.sets.get(text(name)) if name is not None else None
        if s is None and set_id is not None:
            pair = self.set_ids.get(number(set_id))
            s = pair[1] if pair and pair[0] is t else None
        return s

    def new_elements(self, request):
        s = self.element_set(request)
        if isinstance(s, int):
            return s
        t = self.ruleset.table(request.family, request.name(LIST_TABLE))
        for _, payload, _ in attributes(request.attrs.get(LIST_ELEMENTS, b"")):
            identity = element_identity(payload)
            if identity in s.elements and request.flags & NLM_F_EXCL:
                return -EEXIST
            data = {k: p for k, p, _ in attributes(payload)}.get(ELEM_DATA)
            data, c = self.target(t, data) if data is not None else (None, None)
            if isinstance(data, int):
                return data
            if c is not None:
                payload = replaced(payload, ELEM_DATA, nested(ELEM_DATA, data))
            self.forget(s, identity)
            s.elements[identity] = payload
            if c is not None:
                s.jumps[c.name] += 1
        return 0

    @staticmethod
    def forget(s, identity):
        """Remove an element, and its jump, if the set has it."""
        payload = s.elements.pop(identity, None)
        if payload is None:
            return False
        data = {k: p for k, p, _ in attributes(payload)}.get(ELEM_DATA)
        found = jump(data) if data is not None else None
        if found and found[1] is not None:
            s.jumps[text(found[1])] -= 1
            s.jumps += collections.Counter()  # drops chains no element jumps to any more
        return True

    def del_elements(self, request):
        s = self.element_set(request)
        if isinstance(s, int):
            return s
        if LIST_ELEMENTS not in request.attrs:
            s.elements.clear()
            s.jumps.clear()
            return 0
        for _, payload, _ in attributes(request.attrs[LIST_ELEMENTS]):
            if not self.forget(s, element_identity(payload)) and request.op not in DESTROYS:
                return -ENOENT
        return 0

    # Stateful objects and flowtables.

    def new_object(self, request):
        t = self.table(request, OBJ_TABLE)
        if isinstance(t, int):
            return t
        name = request.name(OBJ_NAME)
        if not name or OBJ_TYPE not in request.attrs:
            return -EINVAL
        key = (number(request.attrs[OBJ_TYPE]), name)
        o = t.objects.get(key)
        stored = kept(request, {OBJ_TABLE, OBJ_NAME, OBJ_TYPE, OBJ_HANDLE, OBJ_USE})
        if o is not None:
            if request.flags & NLM_F_EXCL:
                return -EEXIST
            o.kept = stored
        else:
            o = Thing(key, t.next_handle(), stored)
            t.objects[key] = o
        genid = self.ruleset.genid + 1
        self.echo(request, lambda: object_body(t, o, genid))
        return 0

    def del_object(self, request):
        t = self.table(request, OBJ_TABLE)
        if isinstance(t, int):
            return t
        if OBJ_TYPE not in request.attrs:
            return -EINVAL
        kind = number(request.attrs[OBJ_TYPE])
        same = {key[1]: o for key, o in t.objects.items() if key[0] == kind}
        o = self.by_name_or_handle(same, request, OBJ_NAME, OBJ_HANDLE)
        if not isinstance(o, Thing):
            return o if o == -EINVAL else -ENOENT
        del t.objects[o.name]
        return 0

    def new_flowtable(self, request):
        t = self.table(request, FLOWTABLE_TABLE)
        if isinstance(t, int):
            return t
        name = request.name(FLOWTABLE_NAME)
        if not name:
            return -EINVAL
        f = t.flowtables.get(name)
        stored = kept(request, {FLOWTABLE_TABLE, FLOWTABLE_NAME, FLOWTABLE_HANDLE, FLOWTABLE_USE})
        if f is not None:
            if request.flags & NLM_F_EXCL:
                return -EEXIST
            f.kept = stored
        else:
            f = Thing(name, t.next_handle(), stored)
            t.flowtables[name] = f
        genid = self.ruleset.genid + 1
        self.echo(request, lambda: flowtable_body(t, f, genid))
        return 0

    def del_flowtable(self, request):
        t = self.table(request, FLOWTABLE_TABLE)
        if isinstance(t, int):
            return t
        f = self.by_name_or_handle(t.flowtables, request, FLOWTABLE_NAME, FLOWTABLE_HANDLE)
        if not isinstance(f, Thing):
            return f if f == -EINVAL else -ENOENT
        del t.flowtables[f.name]
        return 0
