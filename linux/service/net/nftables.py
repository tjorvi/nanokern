"""Destination NAT from nf_tables nat chains.

linux/service/net/nfnetlink.py keeps each network namespace's nf_tables ruleset; this
runs its nat base chains for a connection the way linux_netfilter.dnat()
runs the legacy nat table, so Service addresses kube-proxy writes through
iptables-nft translate like those it writes through iptables-legacy.

Only what decides a destination is evaluated: the IP and transport headers'
protocol, destination address and destination port, meta l4proto, nfproto
and protocol, fib address types, sets and maps, numgen, immediate verdicts
and data, cmp, bitwise, range, the nat expression's dnat, and the xtables
matches and DNAT target iptables-nft keeps through nft_compat, by the same
code the legacy tables use. The source address is not known yet, so a
comparison with it fails (and its negation holds); interfaces, ct and every
other field match anything. Any other terminal expression ends the search
with no translation.

The guest dispatcher knows the whole packet (linux/service/net/guest_nat.py),
and run() gives it source NAT, masquerading and the filter chains' verdicts
too. A drop or reject that hangs on something unknown does not count.
"""

import random
import struct
import weakref

import limits
from net import netfilter as linux_netfilter
from net import nfnetlink as nf
from net.nfnetlink import attributes, text

AF_INET, AF_INET6 = 2, 10
NFPROTO_INET, NFPROTO_IPV4, NFPROTO_IPV6 = 1, 2, 10
FAMILIES = {AF_INET: (NFPROTO_IPV4, NFPROTO_INET), AF_INET6: (NFPROTO_IPV6, NFPROTO_INET)}
ETHERTYPE = {AF_INET: b"\x08\x00", AF_INET6: b"\x86\xdd"}

# Verdicts.
NF_DROP, NF_ACCEPT = 0, 1
NFT_CONTINUE, NFT_BREAK, NFT_JUMP, NFT_GOTO, NFT_RETURN = -1, -2, -3, -4, -5
REJECT = "reject"  # not a code of Linux's

# Chain attributes.
HOOK_HOOKNUM, HOOK_PRIORITY = 1, 2
CHAIN_HOOK, CHAIN_TYPE = nf.CHAIN_HOOK, nf.CHAIN_TYPE

# Set attributes and flags.
SET_KEY_LEN, SET_F_INTERVAL = 5, 4
DATA_VALUE = 1

# Expression attributes.
PAYLOAD_DREG, PAYLOAD_BASE, PAYLOAD_OFFSET, PAYLOAD_LEN = 1, 2, 3, 4
BASE_LL, BASE_NETWORK, BASE_TRANSPORT = 0, 1, 2
META_DREG, META_KEY, META_SREG = 1, 2, 3
META_PROTOCOL, META_MARK, META_IIFNAME, META_OIFNAME, META_NFPROTO, META_L4PROTO = 1, 3, 6, 7, 15, 16
CMP_SREG, CMP_OP, CMP_DATA = 1, 2, 3
CMP_EQ, CMP_NEQ, CMP_LT, CMP_LTE, CMP_GT, CMP_GTE = range(6)
BITWISE_SREG, BITWISE_DREG, BITWISE_LEN, BITWISE_MASK, BITWISE_XOR, BITWISE_OP = 1, 2, 3, 4, 5, 6
RANGE_SREG, RANGE_OP, RANGE_FROM, RANGE_TO = 1, 2, 3, 4
IMMEDIATE_DREG, IMMEDIATE_DATA = 1, 2
LOOKUP_SET, LOOKUP_SREG, LOOKUP_DREG, LOOKUP_FLAGS = 1, 2, 3, 5
LOOKUP_F_INV = 1
NUMGEN_DREG, NUMGEN_MODULUS, NUMGEN_TYPE, NUMGEN_OFFSET = 1, 2, 3, 4
NUMGEN_INCREMENTAL, NUMGEN_RANDOM = 0, 1
FIB_DREG, FIB_RESULT, FIB_FLAGS = 1, 2, 3
FIB_RESULT_ADDRTYPE, FIB_F_SADDR, FIB_F_DADDR = 3, 1, 2
RTN_UNICAST, RTN_LOCAL = 1, 2
NAT_TYPE, NAT_FAMILY, NAT_ADDR_MIN, NAT_PROTO_MIN = 1, 2, 3, 5
NAT_SNAT, NAT_DNAT = 0, 1
COMPAT_NAME, COMPAT_REV, COMPAT_INFO = 1, 2, 3
CT_DREG, CT_KEY = 1, 2
CT_STATE, CT_STATE_NEW = 0, 8

# Expressions that change nothing evaluated here.
PASSIVE = {b"counter", b"log", b"limit", b"quota", b"objref", b"connlimit", b"last", b"notrack", b"dynset",
           b"meta_set"}
# xtables targets after which a rule's chain goes on.
CONTINUING = linux_netfilter.CONTINUING

ANY, NONE = "any", "none"  # register contents: unknown and matching anything, unknown and matching nothing
MAX_STEPS = limits.NETFILTER_STEPS


class Stop(Exception):
    """The packet's fate is decided without a translation, or cannot be."""


def dnat(netns, family, proto, destination, port, hook, is_local):
    """(destination, port) after the namespace's nf_tables nat chains for
    hook, or None when nothing translates it. is_local(address) says whether
    an address is the namespace's own."""
    owner = netns.__dict__ if netns is not None else nf._fallback
    shared = owner.get("nfnetlink")
    if shared is None or family not in FAMILIES:
        return None
    ruleset = shared.ruleset  # committed rulesets are replaced, never changed
    chains = _base_chains(ruleset, family, hook)
    if not chains:
        return None
    packet = Packet(family, proto, destination, port, hook, is_local)
    try:
        for t, c in chains:
            result = _run(ruleset, t, c, packet)
            if result is not None and result[0] == "dnat":
                return result[1]
    except (Stop, struct.error):  # or a field cut short
        pass
    return None


def run(netns, kind, packet):
    """What the namespace's chains of a type on the packet's hook do with it:
    ("dnat" or "snat", (address, port)), where None stays as it is or is the
    interface's own, "drop", "reject" or None."""
    shared = netns.__dict__.get("nfnetlink")
    if shared is None:
        return None
    ruleset = shared.ruleset
    for t, c in _base_chains(ruleset, packet.family, packet.hook, kind):
        try:
            result = _run(ruleset, t, c, packet)
        except (Stop, struct.error):  # or a field cut short
            continue
        if result is None and kind == b"filter":
            policy = next((p for k, p, _ in c.kept if k == nf.CHAIN_POLICY), None)
            if policy is not None and nf.number(policy) == NF_DROP:
                return "drop"
        elif result is not None and result[0] != "accept":
            return result if result[0] in ("dnat", "snat") else result[0]
    return None


_compiled = weakref.WeakKeyDictionary()


def _base_chains(ruleset, family, hook, kind=b"nat"):
    """[(table, chain)] of the chains of a type on hook, in priority order."""
    by_hook = _compiled.get(ruleset)
    if by_hook is None:
        by_hook = {}
        for t in ruleset.tables:
            for c in t.chains.values():
                kept = {k: p for k, p, _ in c.kept}
                if not c.base:
                    continue
                spec = {k: p for k, p, _ in attributes(kept.get(CHAIN_HOOK, b""))}
                number = nf.number(spec[HOOK_HOOKNUM]) if HOOK_HOOKNUM in spec else -1
                priority = int.from_bytes(spec.get(HOOK_PRIORITY, b"")[:4], "big", signed=True)
                by_hook.setdefault((text(kept.get(CHAIN_TYPE, b"")), t.family, number), []).append((priority, t, c))
        _compiled[ruleset] = by_hook
    found = [entry for f in FAMILIES[family] for entry in by_hook.get((kind, f, hook), [])]
    return [(t, c) for _, t, c in sorted(found, key=lambda entry: entry[0])]


class Packet:
    def __init__(self, family, proto, destination, port, hook, is_local, source=None, sport=None):
        self.family, self.proto, self.destination, self.port = family, proto, destination, port
        self.hook, self.is_local = hook, is_local
        self.source, self.sport, self.full = source, sport, source is not None
        self.mark = 0
        self.interfaces = {}  # META_IIFNAME and META_OIFNAME, where there is one
        self.guessed = False  # whether the rule being looked at met something unknown

    def network(self, offset, length):
        """Bytes of the IP header, ANY for fields not tracked, NONE for
        a source address not known."""
        source = (NONE, len(self.destination)) if self.source is None else (self.source,)
        if self.family == AF_INET:
            fields = [(9, bytes([self.proto])), (12, *source), (16, self.destination)]
        else:
            fields = [(6, bytes([self.proto])), (8, *source), (24, self.destination)]
        return _field(fields, offset, length)

    def transport(self, offset, length):
        source = [(0, struct.pack(">H", self.sport))] if self.full else []
        return _field(source + [(2, struct.pack(">H", self.port))], offset, length)


def _field(fields, offset, length):
    for entry in fields:
        start, value = entry[0], entry[1]
        size = entry[2] if len(entry) > 2 else len(value)
        if start <= offset and offset + length <= start + size:
            return value if value is NONE else value[offset - start:offset - start + length]
        if offset < start + size and start < offset + length and value is NONE:
            return NONE
    return ANY


class Registers:
    """The verdict register and sixteen 32-bit data registers; an
    NFT_REG_1..4 (16 bytes) is four of them."""

    def __init__(self):
        self.words = [b"\0\0\0\0"] * 16

    @staticmethod
    def index(register):
        if 1 <= register <= 4:
            return (register - 1) * 4
        if 8 <= register <= 23:
            return register - 8
        raise Stop()

    def store(self, register, value, length):
        start = self.index(register)
        count = (length + 3) // 4
        if isinstance(value, str):
            count = min(count, 16 - start)  # an unknown of unknown width fills what is there
        if start + count > 16:
            raise Stop()
        if isinstance(value, str):
            words = [value] * count
        else:
            value = value[:length] + bytes(count * 4 - min(len(value), length))
            words = [value[i * 4:i * 4 + 4] for i in range(count)]
        self.words[start:start + count] = words

    def load(self, register, length):
        start = self.index(register)
        count = (length + 3) // 4
        if start + count > 16:
            raise Stop()
        words = self.words[start:start + count]
        token = next((w for w in words if isinstance(w, str)), None)
        if token is not None:
            return NONE if NONE in words else ANY
        return b"".join(words)[:length]


def _value(data):
    """The bytes of an NFTA_DATA nest's value."""
    return {k: p for k, p, _ in attributes(data)}.get(DATA_VALUE, b"")


def _u32(found, key, default=0):
    payload = found.get(key)
    return struct.unpack(">I", payload[:4])[0] if payload is not None and len(payload) >= 4 else default


def _verdict(data):
    """(code, chain name) of an NFTA_DATA nest holding a verdict, or None."""
    found = {k: p for k, p, _ in attributes(data)}
    if nf.DATA_VERDICT not in found:
        return None
    verdict = {k: p for k, p, _ in attributes(found[nf.DATA_VERDICT])}
    code = verdict.get(nf.VERDICT_CODE, b"")
    code = struct.unpack(">i", code[:4])[0] if len(code) >= 4 else NFT_CONTINUE
    name = verdict.get(nf.VERDICT_CHAIN)
    return code, text(name) if name is not None else None


def _rules(c):
    """[[(name, attributes)]] of a chain's rules."""
    rules = []
    for rule in c.rules:
        raw = next((p for k, p, _ in rule.kept if k == nf.RULE_EXPRESSIONS), b"")
        expressions = []
        for _, payload, _ in attributes(raw):
            found = {k: p for k, p, _ in attributes(payload)}
            values = {k: p for k, p, _ in attributes(found.get(nf.EXPR_DATA, b""))}
            expressions.append((text(found.get(nf.EXPR_NAME, b"")), values))
        rules.append(expressions)
    return rules


def _run(ruleset, t, base, packet):
    """What a base chain does with the packet, ("accept", None) included, or
    None when it comes to its end."""
    cache = _compiled[ruleset]
    # Whether the packet only got to this chain by a guess goes with it.
    chain, position, unsure, stack = base, 0, False, []
    for _ in range(MAX_STEPS):
        rules = cache.get(chain)
        if rules is None:
            rules = cache[chain] = _rules(chain)
        if position >= len(rules):
            if not stack:
                return None  # the base chain's policy; a nat chain's only matters for drop
            chain, position, unsure = stack.pop()
            continue
        packet.guessed = False
        outcome = _rule(ruleset, t, rules[position], packet)
        position += 1
        if outcome is None:
            continue
        guess = unsure or packet.guessed
        if outcome[0] in ("dnat", "snat"):
            return outcome
        code, name = outcome[1]
        if packet.full and code in (NF_DROP, REJECT):
            if guess:
                continue
            return "drop" if code == NF_DROP else "reject", None
        if code == NFT_RETURN:
            if not stack:
                return None
            chain, position, unsure = stack.pop()
        elif code in (NFT_JUMP, NFT_GOTO):
            target = t.chains.get(name)
            if target is None:
                raise Stop()
            if code == NFT_JUMP:
                stack.append((chain, position, unsure))
            chain, position, unsure = target, 0, guess
        elif code == NF_ACCEPT:
            return "accept", None
        else:
            raise Stop()
    raise Stop()


def _rule(ruleset, t, expressions, packet):
    """None when the rule ends without a verdict, ("verdict", (code, chain)),
    ("dnat", (destination, port)) or ("snat", (source, port))."""
    regs = Registers()
    level = linux_netfilter.SOL_IP if packet.family == AF_INET else linux_netfilter.SOL_IPV6
    for name, a in expressions:
        if name == b"payload":
            base, offset, length = _u32(a, PAYLOAD_BASE), _u32(a, PAYLOAD_OFFSET), _u32(a, PAYLOAD_LEN)
            if base == BASE_NETWORK:
                value = packet.network(offset, length)
            elif base == BASE_TRANSPORT:
                value = packet.transport(offset, length)
            else:
                value = ANY
            regs.store(_u32(a, PAYLOAD_DREG), value, length)
        elif name == b"meta":
            key = _u32(a, META_KEY)
            if META_DREG not in a:
                value = regs.load(_u32(a, META_SREG), 4)
                if key == META_MARK and not isinstance(value, str):
                    packet.mark = struct.unpack("<I", value)[0]
                continue
            if key == META_L4PROTO:
                value, length = bytes([packet.proto]), 1
            elif key == META_NFPROTO:
                value, length = bytes([FAMILIES[packet.family][0]]), 1
            elif key == META_PROTOCOL:
                value, length = ETHERTYPE[packet.family], 2
            elif key == META_MARK:
                value, length = struct.pack("<I", packet.mark), 4
            elif packet.full and key in (META_IIFNAME, META_OIFNAME):
                name = packet.interfaces.get(key)
                value, length = NONE if name is None else name.encode().ljust(16, b"\0"), 16
            else:
                value, length = ANY, 16
            regs.store(_u32(a, META_DREG), value, length)
        elif name == b"cmp":
            data = _value(a.get(CMP_DATA, b""))
            if not _compare(regs.load(_u32(a, CMP_SREG), len(data)), _u32(a, CMP_OP), data, packet):
                return None
        elif name == b"bitwise":
            length = _u32(a, BITWISE_LEN)
            value = regs.load(_u32(a, BITWISE_SREG), length)
            if _u32(a, BITWISE_OP) != 0:
                value = ANY  # shifts
            elif not isinstance(value, str):
                mask, xor = _value(a.get(BITWISE_MASK, b"")), _value(a.get(BITWISE_XOR, b""))
                value = bytes((v & m) ^ x for v, m, x in zip(value, mask.ljust(length, b"\0"),
                                                             xor.ljust(length, b"\0")))
            regs.store(_u32(a, BITWISE_DREG), value, length)
        elif name == b"range":
            low, high = _value(a.get(RANGE_FROM, b"")), _value(a.get(RANGE_TO, b""))
            value = regs.load(_u32(a, RANGE_SREG), len(low))
            if value is ANY:
                packet.guessed = True
                continue
            inside = value is not NONE and low <= value <= high
            if inside == (_u32(a, RANGE_OP) == CMP_NEQ):
                return None
        elif name == b"immediate":
            data = a.get(IMMEDIATE_DATA, b"")
            if _u32(a, IMMEDIATE_DREG) == 0:
                verdict = _verdict(data)
                if verdict is None:
                    raise Stop()
                if verdict[0] == NFT_BREAK:
                    return None
                if verdict[0] != NFT_CONTINUE:
                    return "verdict", verdict
            else:
                value = _value(data)
                regs.store(_u32(a, IMMEDIATE_DREG), value, len(value))
        elif name == b"lookup":
            outcome = _lookup(t, a, regs, packet)
            if outcome is False:
                return None
            if outcome is not True:
                return "verdict", outcome
        elif name == b"numgen":
            modulus = max(_u32(a, NUMGEN_MODULUS, 1), 1)
            if _u32(a, NUMGEN_TYPE) == NUMGEN_RANDOM:
                chosen = random.randrange(modulus)
            else:
                chosen = _next_increment(t, modulus)
            regs.store(_u32(a, NUMGEN_DREG), struct.pack("<I", chosen + _u32(a, NUMGEN_OFFSET)), 4)
        elif name == b"fib":
            if _u32(a, FIB_RESULT) != FIB_RESULT_ADDRTYPE:
                regs.store(_u32(a, FIB_DREG), ANY, 16)
                continue
            flags = _u32(a, FIB_FLAGS)
            if flags & FIB_F_DADDR:
                local = packet.is_local(packet.destination)
            elif packet.full:
                local = packet.is_local(packet.source)
            else:
                local = packet.hook == linux_netfilter.LOCAL_OUT
            regs.store(_u32(a, FIB_DREG), struct.pack("<I", RTN_LOCAL if local else RTN_UNICAST), 4)
        elif name == b"nat":
            source = packet.full and _u32(a, NAT_TYPE) == NAT_SNAT
            if _u32(a, NAT_TYPE) != NAT_DNAT and not source:
                raise Stop()
            width = 4 if _u32(a, NAT_FAMILY) == NFPROTO_IPV4 else 16
            address, port = (packet.source, packet.sport) if source else (packet.destination, packet.port)
            if NAT_ADDR_MIN in a:
                address = regs.load(_u32(a, NAT_ADDR_MIN), width)
            if NAT_PROTO_MIN in a:
                value = regs.load(_u32(a, NAT_PROTO_MIN), 2)
                port = value if isinstance(value, str) else struct.unpack(">H", value)[0]
            if isinstance(address, str) or isinstance(port, str) or len(address) != len(packet.destination):
                raise Stop()
            return "snat" if source else "dnat", (address, port)
        elif name == b"masq" and packet.full:
            return "snat", (None, packet.sport)
        elif name == b"reject" and packet.full:
            return "verdict", (REJECT, None)
        elif name == b"match":
            info = a.get(COMPAT_INFO, b"")
            match = linux_netfilter.TARGET.pack(linux_netfilter.TARGET.size + len(info),
                                                text(a.get(COMPAT_NAME, b"")), _u32(a, COMPAT_REV) & 0xFF) + info
            legacy = dict(proto=packet.proto, source=packet.source, destination=packet.destination, port=packet.port,
                          is_local=packet.is_local, hook=packet.hook, mark=packet.mark, sport=packet.sport, full=packet.full)
            matched = linux_netfilter._matches(match, 0, len(match), legacy)
            packet.guessed = packet.guessed or legacy.get("guessed", False)
            if not matched:
                return None
        elif name == b"target":
            target = text(a.get(COMPAT_NAME, b"")).decode("latin-1")
            info = a.get(COMPAT_INFO, b"")
            if packet.full:
                if target == "MASQUERADE":
                    return "snat", (None, packet.sport)
                if target == "SNAT":
                    return "snat", linux_netfilter._dnat_target(info, 0, _u32(a, COMPAT_REV), level,
                                                                packet.source, packet.sport)
                if target == "REJECT":
                    return "verdict", (REJECT, None)
            if target == "MARK" and _u32(a, COMPAT_REV) == 2:
                mark, mask = struct.unpack_from("<II", info)
                packet.mark = packet.mark & ~mask & 0xFFFFFFFF ^ mark
            if target == "DNAT":
                return "dnat", linux_netfilter._dnat_target(info, 0, _u32(a, COMPAT_REV), level,
                                                           packet.destination, packet.port)
            if target not in CONTINUING:
                raise Stop()
        elif name == b"ct":
            if packet.full and CT_DREG in a and _u32(a, CT_KEY) == CT_STATE:
                regs.store(_u32(a, CT_DREG), struct.pack("<I", CT_STATE_NEW), 4)
            elif CT_DREG in a:
                regs.store(_u32(a, CT_DREG), ANY, 16)
        elif name in PASSIVE:
            continue
        else:
            raise Stop()  # reject, masq, redir, queue, fwd, dup, ...
    return None


def _compare(value, op, data, packet):
    if value is ANY:
        packet.guessed = True
        return True
    if value is NONE:
        return op == CMP_NEQ
    return {CMP_EQ: value == data, CMP_NEQ: value != data, CMP_LT: value < data, CMP_LTE: value <= data,
            CMP_GT: value > data, CMP_GTE: value >= data}.get(op, False)


def _lookup(t, a, regs, packet):
    """True or False for a set, the verdict of a verdict map, True after a
    data map stores its value."""
    s = t.sets.get(text(a.get(LOOKUP_SET, b"")))
    if s is None:
        raise Stop()
    kept = {k: p for k, p, _ in s.kept}
    length = _u32(kept, SET_KEY_LEN)
    key = regs.load(_u32(a, LOOKUP_SREG), length)
    inverted = bool(_u32(a, LOOKUP_FLAGS) & LOOKUP_F_INV)
    if key is ANY:
        packet.guessed = True
        if LOOKUP_DREG in a:
            raise Stop()
        return True
    element = None if key is NONE else _element(s, key)
    if LOOKUP_DREG not in a:
        return (element is not None) != inverted
    if element is None:
        return False
    data = {k: p for k, p, _ in attributes(element)}.get(nf.ELEM_DATA, b"")
    dreg = _u32(a, LOOKUP_DREG)
    if dreg == 0:
        verdict = _verdict(data)
        if verdict is None:
            raise Stop()
        if verdict[0] == NFT_CONTINUE:
            return True
        if verdict[0] == NFT_BREAK:
            return False
        return verdict
    value = _value(data)
    regs.store(dreg, value, len(value))
    return True


def _element(s, key):
    """The element payload whose key or interval holds key, or None."""
    intervals = s.flags & SET_F_INTERVAL
    best = None
    for (start, end, interval_end), payload in s.elements.items():
        low = _value(start or b"")
        if end is not None:
            if low <= key <= _value(end):
                return payload
            continue
        if not intervals:
            if low == key:
                return payload
            continue
        # An interval set without key ends: each element starts a range, or
        # ends one if flagged, and a key belongs to the nearest one below.
        if low <= key and (best is None or low > best[0] or (low == best[0] and not interval_end)):
            best = (low, interval_end, payload)
    if best is not None and not best[1]:
        return best[2]
    return None


_increments = weakref.WeakKeyDictionary()


def _next_increment(t, modulus):
    count = _increments.get(t, 0)
    _increments[t] = count + 1
    return count % modulus
