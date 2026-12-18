"""Unit tests for linux/service/net/nftables.py: nat chains written as iptables-nft
writes kube-proxy's and Docker's rules, and as nft writes maps, intervals
and numgen."""
import os
import socket
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "nanolin", "ext"))

from process import namespaces as linux_ns
from net import nfnetlink as nf
from net import nftables as nft
from net.nfnetlink import attr, be32, nested

IP = 2
REQUEST, ACK, CREATE, APPEND = 1, 4, 0x400, 0x800
PREROUTING, OUTPUT = 0, 3
TCP, UDP = 6, 17
REG1, REG2, REG32_00, REG32_01 = 1, 2, 8, 9


def cstr(name):
    return name + b"\0"


def ip(text):
    return socket.inet_aton(text)


def value(data):
    return nested(1, data)


def verdict(code, chain=None):
    body = attr(1, struct.pack(">i", code)) + (attr(2, cstr(chain)) if chain else b"")
    return nested(2, body)


def expr(name, *attributes):
    return nested(nf.LIST_ELEM, attr(nf.EXPR_NAME, cstr(name)) + nested(nf.EXPR_DATA, b"".join(attributes)))


def payload(base, offset, length, dreg=REG1):
    return expr(b"payload", attr(1, be32(dreg)), attr(2, be32(base)), attr(3, be32(offset)), attr(4, be32(length)))


def cmp(data, op=0, sreg=REG1):
    return expr(b"cmp", attr(1, be32(sreg)), attr(2, be32(op)), nested(3, value(data)))


def l4proto(proto):
    return [expr(b"meta", attr(2, be32(16)), attr(1, be32(REG1))), cmp(bytes([proto]))]


def daddr(address):
    return [payload(1, 16, 4), cmp(ip(address))]


def dport(port):
    return [payload(2, 2, 2), cmp(struct.pack(">H", port))]


def jump(chain, code=-3):
    return [expr(b"immediate", attr(1, be32(0)), nested(2, verdict(code, chain)))]


def counter():
    return expr(b"counter")


def xt(kind, name, revision, info):
    return expr(kind, attr(1, cstr(name)), attr(2, be32(revision)), attr(3, info))


def dnat_target(address, port):
    # nf_nat_range2: flags, min and max address, min and max port, base port.
    info = (struct.pack("<I", 3) + ip(address).ljust(16, b"\0") * 2 + struct.pack(">HHH", port, port, 0)
            + b"\0\0")
    return xt(b"target", b"DNAT", 2, info)


def native_dnat(address, port):
    return [expr(b"immediate", attr(1, be32(REG1)), nested(2, value(ip(address)))),
            expr(b"immediate", attr(1, be32(REG2)), nested(2, value(struct.pack(">H", port)))),
            expr(b"nat", attr(1, be32(1)), attr(2, be32(2)), attr(3, be32(REG1)), attr(5, be32(REG2)))]


def statistic(always):
    # xt_statistic_info, random mode: probability out of 2**31.
    return xt(b"match", b"statistic", 0, struct.pack("<HHIIIQ", 0, 0, 0x80000000 if always else 0, 0, 0, 0))


class Description:
    def notify(self):
        pass


class Builder:
    def __init__(self, netns, table=b"nat"):
        self.sock, self.table, self.messages, self.seq = nf.Socket(netns), table, [], 100

    def send(self, op, body):
        self.seq += 1
        self.messages.append(nf.message(nf.NFTABLES << 8 | op, REQUEST | ACK | CREATE | APPEND, self.seq, 0,
                                        nf.nfgen(IP) + body))

    def chain(self, name, hook=None, priority=-100):
        body = attr(nf.CHAIN_TABLE, cstr(self.table)) + attr(nf.CHAIN_NAME, cstr(name))
        if hook is not None:
            body += (nested(nf.CHAIN_HOOK, attr(1, be32(hook)) + attr(2, be32(priority)))
                     + attr(nf.CHAIN_TYPE, cstr(b"nat")))
        self.send(nf.NEWCHAIN, body)

    def rule(self, chain, *expressions):
        flat = b"".join(e for item in expressions for e in (item if isinstance(item, list) else [item]))
        self.send(nf.NEWRULE, attr(nf.RULE_TABLE, cstr(self.table)) + attr(nf.RULE_CHAIN, cstr(chain))
                  + nested(nf.RULE_EXPRESSIONS, flat))

    def set(self, name, key_len, flags=0, elements=()):
        self.send(nf.NEWSET, attr(nf.SET_TABLE, cstr(self.table)) + attr(nf.SET_NAME, cstr(name))
                  + attr(nf.SET_FLAGS, be32(flags)) + attr(4, be32(0)) + attr(5, be32(key_len)))
        if elements:
            self.send(nf.NEWSETELEM, attr(nf.LIST_TABLE, cstr(self.table)) + attr(nf.LIST_SET, cstr(name))
                      + nested(nf.LIST_ELEMENTS, b"".join(nested(1, e) for e in elements)))

    def commit(self):
        begin = nf.message(nf.BATCH_BEGIN, REQUEST, 1, 0, nf.nfgen(0, nf.NFTABLES))
        end = nf.message(nf.BATCH_END, REQUEST, 2, 0, nf.nfgen(0, nf.NFTABLES))
        self.send(nf.NEWTABLE, attr(nf.TABLE_NAME, cstr(self.table)))
        table = self.messages.pop()
        data = begin + table + b"".join(self.messages) + end
        assert self.sock.handle_request(data, 4242, Description()) == len(data)
        packet = self.sock.recv(None, 1 << 20, 0)[0]
        errors, offset = [], 0
        while offset < len(packet):
            length, kind = struct.unpack_from("<IH", packet, offset)
            if kind == nf.NLMSG_ERROR:
                errors.append(struct.unpack_from("<i", packet, offset + 16)[0])
            offset += length + (-length % 4)
        assert not any(errors), errors


def translate(netns, address, port, proto=TCP, hook=OUTPUT, local=()):
    result = nft.dnat(netns, nft.AF_INET, proto, ip(address), port, hook, lambda a: socket.inet_ntoa(a) in local)
    return None if result is None else (socket.inet_ntoa(result[0]), result[1])


def test_iptables_nft_service_chains():
    """kube-proxy's Service chains as iptables-nft writes them: native
    matches for addresses, ports and protocols, xt matches and targets for
    the rest."""
    netns = linux_ns.NetNamespace(loopback_only=True)
    b = Builder(netns)
    for name in (b"KUBE-SERVICES", b"KUBE-SVC-API", b"KUBE-SEP-ONE", b"KUBE-SEP-TWO", b"KUBE-MARK-MASQ",
                 b"KUBE-NODEPORTS", b"DOCKER_OUTPUT"):
        b.chain(name)
    b.chain(b"OUTPUT", OUTPUT)
    b.chain(b"PREROUTING", PREROUTING)
    b.rule(b"OUTPUT", counter(), xt(b"match", b"comment", 0, bytes(256)), jump(b"KUBE-SERVICES"))
    b.rule(b"OUTPUT", daddr("127.0.0.11"), counter(), jump(b"DOCKER_OUTPUT"))
    b.rule(b"PREROUTING", counter(), jump(b"KUBE-SERVICES"))
    # ! -s 10.244.0.0/16 -d 10.96.0.1/32 -p tcp --dport 443 -j KUBE-MARK-MASQ
    b.rule(b"KUBE-SERVICES", payload(1, 12, 4),
           expr(b"bitwise", attr(1, be32(REG1)), attr(2, be32(REG1)), attr(3, be32(4)),
                nested(4, value(ip("255.255.0.0"))), nested(5, value(bytes(4)))),
           cmp(ip("10.244.0.0"), op=1), daddr("10.96.0.1"), l4proto(TCP), dport(443), counter(),
           jump(b"KUBE-MARK-MASQ"))
    b.rule(b"KUBE-SERVICES", daddr("10.96.0.1"), l4proto(TCP), dport(443), counter(), jump(b"KUBE-SVC-API"))
    # -m addrtype --dst-type LOCAL -j KUBE-NODEPORTS
    b.rule(b"KUBE-SERVICES", xt(b"match", b"addrtype", 1, struct.pack("<HHI", 0, 4, 0)), jump(b"KUBE-NODEPORTS"))
    b.rule(b"KUBE-MARK-MASQ", counter(), xt(b"target", b"MARK", 2, struct.pack("<II", 0x4000, 0x4000)))
    b.rule(b"KUBE-SVC-API", statistic(False), jump(b"KUBE-SEP-ONE"))
    b.rule(b"KUBE-SVC-API", jump(b"KUBE-SEP-TWO"))
    b.rule(b"KUBE-SEP-ONE", l4proto(TCP), dnat_target("172.18.0.2", 6443))
    b.rule(b"KUBE-SEP-TWO", payload(1, 12, 4), cmp(ip("172.18.0.3")), jump(b"KUBE-MARK-MASQ"))
    b.rule(b"KUBE-SEP-TWO", l4proto(TCP), dnat_target("172.18.0.3", 6443))
    b.rule(b"KUBE-NODEPORTS", l4proto(TCP), dport(30080), native_dnat("10.244.0.9", 80))
    # Docker's embedded DNS: -d 127.0.0.11 -p udp --dport 53 -j DNAT --to-destination 127.0.0.11:41234
    b.rule(b"DOCKER_OUTPUT", daddr("127.0.0.11"), l4proto(UDP), dport(53), dnat_target("127.0.0.11", 41234))
    b.commit()

    assert translate(netns, "10.96.0.1", 443) == ("172.18.0.3", 6443)
    assert translate(netns, "10.96.0.1", 443, hook=PREROUTING) == ("172.18.0.3", 6443)
    assert translate(netns, "10.96.0.1", 80) is None
    assert translate(netns, "10.96.0.1", 443, proto=UDP) is None
    assert translate(netns, "10.96.0.2", 443) is None
    assert translate(netns, "127.0.0.11", 53, proto=UDP) == ("127.0.0.11", 41234)
    assert translate(netns, "127.0.0.11", 53) is None
    assert translate(netns, "172.18.0.2", 30080, local={"172.18.0.2"}) == ("10.244.0.9", 80)
    assert translate(netns, "172.18.0.2", 30080) is None
    # Only nat chains translate, and only on their hooks.
    assert translate(netns, "10.96.0.1", 443, hook=1) is None
    assert translate(linux_ns.NetNamespace(loopback_only=True), "10.96.0.1", 443) is None


def test_maps_intervals_and_numgen():
    """kube-proxy's nftables mode: a verdict map on address and port, a
    numgen map choosing an endpoint; and interval sets."""
    netns = linux_ns.NetNamespace(loopback_only=True)
    b = Builder(netns, b"kube-proxy")
    for name in (b"services", b"svc-a", b"sep-1", b"sep-2", b"blocked"):
        b.chain(name)
    b.chain(b"nat-output", OUTPUT, priority=-100)
    b.chain(b"early", OUTPUT, priority=-200)
    map_flags, interval = 8 | 0x80, 4
    key = ip("10.96.0.10") + struct.pack(">H", 53) + b"\0\0"
    b.set(b"service-ips", 8, map_flags, [
        nested(nf.ELEM_KEY, value(key)) + nested(nf.ELEM_DATA, verdict(-3, b"svc-a"))])
    b.set(b"pick", 4, 8, [
        nested(nf.ELEM_KEY, value(struct.pack("<I", 0))) + nested(nf.ELEM_DATA, verdict(-4, b"sep-1")),
        nested(nf.ELEM_KEY, value(struct.pack("<I", 1))) + nested(nf.ELEM_DATA, verdict(-4, b"sep-1"))])
    b.set(b"cidrs", 4, interval, [
        nested(nf.ELEM_KEY, value(ip("10.200.0.0"))),
        nested(nf.ELEM_KEY, value(ip("10.201.0.0"))) + attr(nf.ELEM_FLAGS, be32(1))])
    b.rule(b"nat-output", jump(b"services"))
    b.rule(b"services", payload(1, 16, 4, REG32_00), payload(2, 2, 2, REG32_01),
           expr(b"lookup", attr(1, cstr(b"service-ips")), attr(2, be32(REG32_00)), attr(3, be32(0))))
    b.rule(b"services", payload(1, 16, 4), expr(b"lookup", attr(1, cstr(b"cidrs")), attr(2, be32(REG1))),
           native_dnat("10.244.1.1", 8080))
    b.rule(b"svc-a", expr(b"numgen", attr(1, be32(REG1)), attr(2, be32(2)), attr(3, be32(1))),
           expr(b"lookup", attr(1, cstr(b"pick")), attr(2, be32(REG1)), attr(3, be32(0))))
    b.rule(b"sep-1", native_dnat("10.244.0.4", 53))
    # A chain at a lower priority goes first, and accept leaves it untranslated.
    b.rule(b"early", daddr("10.96.0.99"), native_dnat("10.244.9.9", 1))
    b.rule(b"early", daddr("10.96.0.10"), jump(None, 1))
    b.commit()

    assert translate(netns, "10.96.0.10", 53) == ("10.244.0.4", 53)
    assert translate(netns, "10.96.0.10", 54) is None
    assert translate(netns, "10.200.3.4", 1) == ("10.244.1.1", 8080)
    assert translate(netns, "10.201.0.0", 1) is None
    assert translate(netns, "10.199.255.255", 1) is None
    assert translate(netns, "10.96.0.99", 1) == ("10.244.9.9", 1)


def test_unknowns_stop_without_translating():
    netns = linux_ns.NetNamespace(loopback_only=True)
    b = Builder(netns)
    b.chain(b"OUTPUT", OUTPUT)
    b.rule(b"OUTPUT", daddr("10.0.0.1"), expr(b"masq"))
    # The source is not known: -s fails and ! -s holds.
    b.rule(b"OUTPUT", daddr("10.0.0.2"), payload(1, 12, 4), cmp(ip("10.0.0.5")), native_dnat("1.1.1.1", 1))
    b.rule(b"OUTPUT", daddr("10.0.0.3"), payload(1, 12, 4), cmp(ip("10.0.0.5"), op=1), native_dnat("1.1.1.3", 3))
    # Interfaces match anything.
    b.rule(b"OUTPUT", daddr("10.0.0.4"), expr(b"meta", attr(2, be32(7)), attr(1, be32(REG1))), cmp(b"eth9".ljust(16, b"\0")),
           native_dnat("1.1.1.4", 4))
    b.rule(b"OUTPUT", native_dnat("10.0.0.9", 9))
    b.commit()
    assert translate(netns, "10.0.0.1", 1) is None
    assert translate(netns, "10.0.0.2", 1) == ("10.0.0.9", 9)
    assert translate(netns, "10.0.0.3", 1) == ("1.1.1.3", 3)
    assert translate(netns, "10.0.0.4", 1) == ("1.1.1.4", 4)


def test_first_packets():
    """What the guest asks: marks, masquerading, refusals, and fields cut short."""
    def run(address, hook=OUTPUT, kind=b"nat", source="10.0.0.5", **interfaces):
        packet = nft.Packet(socket.AF_INET, TCP, ip(address), 80, hook, lambda a: False, ip(source), 5555)
        packet.interfaces = {7: interfaces.get("out")}
        return nft.run(netns, kind, packet), packet.mark
    netns = linux_ns.NetNamespace()
    b = Builder(netns)
    b.chain(b"KUBE-MARK-MASQ")
    b.chain(b"OUTPUT", OUTPUT)
    b.chain(b"POSTROUTING", 4)
    b.rule(b"KUBE-MARK-MASQ", xt(b"target", b"MARK", 2, struct.pack("<II", 0x4000, 0x4000)))
    b.rule(b"OUTPUT", payload(1, 12, 4), cmp(ip("10.0.0.5")), *daddr("10.96.0.1"), jump(b"KUBE-MARK-MASQ"))
    b.rule(b"OUTPUT", *daddr("10.96.0.1"), native_dnat("10.0.0.9", 8080))
    b.rule(b"OUTPUT", *daddr("10.96.0.2"), expr(b"immediate", attr(1, be32(0)), nested(2, verdict(0))))
    b.rule(b"POSTROUTING", expr(b"meta", attr(2, be32(7)), attr(1, be32(REG1))), cmp(b"eth0".ljust(16, b"\0")), expr(b"masq"))
    b.commit()
    assert run("10.96.0.1") == (("dnat", (ip("10.0.0.9"), 8080)), 0x4000)
    assert run("10.96.0.1", source="10.0.0.6") == (("dnat", (ip("10.0.0.9"), 8080)), 0)
    assert run("10.96.0.2")[0] == "drop" and run("10.96.0.3")[0] is None
    assert run("1.1.1.1", 4, out="eth0")[0][0] == "snat" and run("1.1.1.1", 4, out="cni0")[0] is None
    b.rule(b"OUTPUT", expr(b"payload", attr(1, b"\0"), attr(2, b""), attr(3, b""), attr(4, b"")), cmp(b""), expr(b"masq"))
    b.commit()
    run("10.96.0.3")


if __name__ == "__main__":
    for name, test in list(globals().items()):
        if name.startswith("test_"):
            test()
            print("ok", name)
