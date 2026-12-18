"""Unit tests for linux/service/net/nfnetlink.py, with messages shaped as nft,
iptables-nft, kube-proxy's nfacct client and nfqueue users send them."""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "nanolin", "ext"))

from process import namespaces as linux_ns
from net import nfnetlink as nf
from net.nfnetlink import attr, be32, be64, nested

INET = 1
REQUEST, ACK, ECHO, CREATE, EXCL, APPEND, DUMP = 1, 4, 8, 0x400, 0x200, 0x800, 0x300
seq = [100]


class Description:
    def notify(self):
        pass


def msg(subsys, op, flags, family=0, res=0, body=b""):
    seq[0] += 1
    return nf.message(subsys << 8 | op, REQUEST | flags, seq[0], 0, nf.nfgen(family, res) + body)


def batch(*messages, end=True, genid=None):
    begin = nf.message(nf.BATCH_BEGIN, REQUEST, 1, 0,
                       nf.nfgen(0, nf.NFTABLES) + (attr(nf.BATCH_GENID, be32(genid)) if genid else b""))
    tail = nf.message(nf.BATCH_END, REQUEST, 2, 0, nf.nfgen(0, nf.NFTABLES)) if end else b""
    return begin + b"".join(messages) + tail


def talk(sock, data):
    assert sock.handle_request(data, 4242, Description()) == len(data)
    replies = []
    while True:
        got = sock.recv(None, 1 << 20, 0)
        if isinstance(got, int):
            return replies
        packet, offset = got[0], 0
        while offset < len(packet):
            length, kind, flags, s, pid = nf.NLMSGHDR.unpack_from(packet, offset)
            assert pid == 4242
            body = packet[offset + 16:offset + length]
            if kind == nf.NLMSG_ERROR:
                replies.append(("error", struct.unpack_from("<i", body)[0], s))
            elif kind == nf.NLMSG_DONE:
                replies.append(("done",))
            else:
                replies.append((kind, {k: p for k, p, _ in nf.attributes(body, 4)}, flags))
            offset += length + (-length % 4)


def errors(replies):
    return [r[1] for r in replies if r[0] == "error"]


def objects(replies):
    return [r[1] for r in replies if r[0] not in ("error", "done")]


def cstr(name):
    return name + b"\0"


def lookup_rule(set_id):
    lookup = nested(nf.LIST_ELEM, attr(nf.EXPR_NAME, cstr(b"lookup")) + nested(
        nf.EXPR_DATA, attr(1, cstr(b"__set%d")) + attr(2, be32(1)) + attr(4, be32(set_id))))
    counter = nested(nf.LIST_ELEM, attr(nf.EXPR_NAME, cstr(b"counter")) + nested(nf.EXPR_DATA, b""))
    return (attr(nf.RULE_TABLE, cstr(b"t")) + attr(nf.RULE_CHAIN, cstr(b"input"))
            + nested(nf.RULE_EXPRESSIONS, lookup + counter))


def setup(sock):
    hook = nested(nf.CHAIN_HOOK, attr(1, be32(1)) + attr(2, be32(0)))
    element = b"".join(nested(n, nested(nf.ELEM_KEY, attr(1, bytes([10, 0, 0, n])))) for n in (1, 2))
    return talk(sock, batch(
        msg(nf.NFTABLES, nf.NEWTABLE, ACK | CREATE, INET, body=attr(nf.TABLE_NAME, cstr(b"t"))),
        msg(nf.NFTABLES, nf.NEWCHAIN, ACK | CREATE, INET,
            body=attr(nf.CHAIN_TABLE, cstr(b"t")) + attr(nf.CHAIN_NAME, cstr(b"input")) + hook
            + attr(nf.CHAIN_TYPE, cstr(b"filter"))),
        msg(nf.NFTABLES, nf.NEWSET, ACK | CREATE, INET,
            body=attr(nf.SET_TABLE, cstr(b"t")) + attr(nf.SET_NAME, cstr(b"__set%d"))
            + attr(nf.SET_FLAGS, be32(nf.SET_F_ANONYMOUS | 2)) + attr(4, be32(7)) + attr(5, be32(4))
            + attr(nf.SET_ID, be32(9))),
        msg(nf.NFTABLES, nf.NEWSETELEM, ACK | CREATE, INET,
            body=attr(nf.LIST_TABLE, cstr(b"t")) + attr(nf.LIST_SET, cstr(b"__set%d"))
            + attr(nf.LIST_SET_ID, be32(9)) + nested(nf.LIST_ELEMENTS, element)),
        msg(nf.NFTABLES, nf.NEWRULE, ACK | CREATE | APPEND | ECHO, INET, body=lookup_rule(9))))


def test_ruleset_round_trip():
    netns = linux_ns.NetNamespace(loopback_only=True)
    sock = nf.Socket(netns)
    gen = objects(talk(sock, msg(nf.NFTABLES, nf.GETGEN, 0)))[0]
    first = nf.number(gen[nf.GEN_ID])

    replies = setup(sock)
    assert errors(replies) == [0, 0, 0, 0, 0], replies
    echoed = objects(replies)
    assert len(echoed) == 1 and nf.number(echoed[0][nf.RULE_HANDLE]) > 0

    gen = objects(talk(sock, msg(nf.NFTABLES, nf.GETGEN, 0)))[0]
    assert nf.number(gen[nf.GEN_ID]) == first + 1

    tables = talk(sock, msg(nf.NFTABLES, nf.GETTABLE, DUMP))
    assert tables[-1] == ("done",)
    assert [nf.text(t[nf.TABLE_NAME]) for t in objects(tables)] == [b"t"]
    assert nf.number(objects(tables)[0][nf.TABLE_USE]) == 2

    chains = objects(talk(sock, msg(nf.NFTABLES, nf.GETCHAIN, DUMP)))
    assert nf.text(chains[0][nf.CHAIN_NAME]) == b"input"
    assert nf.number(chains[0][nf.CHAIN_POLICY]) == 1 and nf.CHAIN_HOOK in chains[0]

    sets = objects(talk(sock, msg(nf.NFTABLES, nf.GETSET, DUMP, INET)))
    assert [nf.text(s[nf.SET_NAME]) for s in sets] == [b"__set0"]

    # The rule names the anonymous set by the name it got, not its batch id.
    rules = objects(talk(sock, msg(nf.NFTABLES, nf.GETRULE, DUMP, INET, body=attr(nf.RULE_TABLE, cstr(b"t")))))
    assert len(rules) == 1
    expressions = [dict((k, p) for k, p, _ in nf.attributes(e)) for _, e, _ in
                   nf.attributes(rules[0][nf.RULE_EXPRESSIONS])]
    data = {k: p for k, p, _ in nf.attributes(expressions[0][nf.EXPR_DATA])}
    assert nf.text(data[1]) == b"__set0" and 4 not in data

    elements = objects(talk(sock, msg(nf.NFTABLES, nf.GETSETELEM, DUMP, INET,
                                      body=attr(nf.LIST_TABLE, cstr(b"t")) + attr(nf.LIST_SET, cstr(b"__set0")))))
    assert len(nf.attributes(elements[0][nf.LIST_ELEMENTS])) == 2

    # Flushing the chain frees the anonymous set its rule used.
    replies = talk(sock, batch(msg(nf.NFTABLES, nf.DELRULE, ACK, INET,
                                   body=attr(nf.RULE_TABLE, cstr(b"t")) + attr(nf.RULE_CHAIN, cstr(b"input")))))
    assert errors(replies) == [0]
    assert objects(talk(sock, msg(nf.NFTABLES, nf.GETSET, DUMP))) == []

    # Flushing the ruleset removes everything.
    assert errors(talk(sock, batch(msg(nf.NFTABLES, nf.DELTABLE, ACK)))) == [0]
    assert objects(talk(sock, msg(nf.NFTABLES, nf.GETTABLE, DUMP))) == []


def test_batches_commit_whole_or_not_at_all():
    netns = linux_ns.NetNamespace(loopback_only=True)
    sock = nf.Socket(netns)
    table = msg(nf.NFTABLES, nf.NEWTABLE, ACK | CREATE, INET, body=attr(nf.TABLE_NAME, cstr(b"t")))
    missing = msg(nf.NFTABLES, nf.NEWRULE, ACK | CREATE | APPEND, INET,
                  body=attr(nf.RULE_TABLE, cstr(b"t")) + attr(nf.RULE_CHAIN, cstr(b"nope")))
    assert errors(talk(sock, batch(table, missing))) == [0, -nf.ENOENT]
    assert objects(talk(sock, msg(nf.NFTABLES, nf.GETTABLE, DUMP))) == []

    # nft --check sends no batch end, so nothing commits.
    assert errors(talk(sock, batch(table, end=False))) == [0]
    assert objects(talk(sock, msg(nf.NFTABLES, nf.GETTABLE, DUMP))) == []

    genid = nf.number(objects(talk(sock, msg(nf.NFTABLES, nf.GETGEN, 0)))[0][nf.GEN_ID])
    assert errors(talk(sock, batch(table, genid=genid + 5))) == [-nf.ERESTART]
    assert errors(talk(sock, batch(table, genid=genid))) == [0]
    excl = msg(nf.NFTABLES, nf.NEWTABLE, ACK | CREATE | EXCL, INET, body=attr(nf.TABLE_NAME, cstr(b"t")))
    assert errors(talk(sock, batch(excl))) == [-nf.EEXIST]
    destroy = msg(nf.NFTABLES, nf.DESTROYTABLE, ACK, INET, body=attr(nf.TABLE_NAME, cstr(b"other")))
    assert errors(talk(sock, batch(destroy))) == [0]
    delete = msg(nf.NFTABLES, nf.DELTABLE, ACK, INET, body=attr(nf.TABLE_NAME, cstr(b"other")))
    assert errors(talk(sock, batch(delete))) == [-nf.ENOENT]

    # Namespaces keep separate rulesets.
    other = nf.Socket(linux_ns.NetNamespace(loopback_only=True))
    assert objects(talk(other, msg(nf.NFTABLES, nf.GETTABLE, DUMP))) == []
    assert len(objects(talk(nf.Socket(netns), msg(nf.NFTABLES, nf.GETTABLE, DUMP)))) == 1


def test_accounting_conntrack_queue_and_compat():
    netns = linux_ns.NetNamespace(loopback_only=True)
    sock = nf.Socket(netns)
    name = attr(nf.NFACCT_NAME, cstr(b"localhost_nps_accepted_pkts"))
    assert errors(talk(sock, msg(nf.ACCT, nf.NFACCT_GET, ACK, body=name))) == [-nf.ENOENT]
    assert errors(talk(sock, msg(nf.ACCT, nf.NFACCT_NEW, ACK | CREATE, body=name))) == [0]
    got = objects(talk(sock, msg(nf.ACCT, nf.NFACCT_GET, 0, body=name)))
    assert nf.number(got[0][nf.NFACCT_PKTS]) == 0
    assert errors(talk(sock, msg(nf.ACCT, nf.NFACCT_NEW, ACK | CREATE, body=name))) == [-nf.EBUSY]
    assert len(objects(talk(sock, msg(nf.ACCT, nf.NFACCT_GET, DUMP)))) == 1

    assert talk(sock, msg(nf.CTNETLINK, nf.CT_GET, DUMP, 2)) == [("done",)]
    assert errors(talk(sock, msg(nf.CTNETLINK, nf.CT_DELETE, ACK, 2))) == [0]

    bind = attr(nf.QUEUE_CFG_CMD, struct.pack(">BBH", nf.QUEUE_BIND, 0, 0))
    assert errors(talk(sock, msg(nf.QUEUE, nf.QUEUE_CONFIG, ACK, 0, 100, bind))) == [0]
    second = nf.Socket(netns)
    assert errors(talk(second, msg(nf.QUEUE, nf.QUEUE_CONFIG, ACK, 0, 100, bind))) == [-nf.EBUSY]
    sock.close()
    assert errors(talk(second, msg(nf.QUEUE, nf.QUEUE_CONFIG, ACK, 0, 100, bind))) == [0]

    query = attr(nf.COMPAT_NAME, cstr(b"comment")) + attr(nf.COMPAT_REV, be32(0)) + attr(nf.COMPAT_TYPE, be32(0))
    got = objects(talk(second, msg(nf.NFT_COMPAT, nf.COMPAT_GET, 0, 2, body=query)))
    assert nf.text(got[0][nf.COMPAT_NAME]) == b"comment"


def jump_to(name, code=-3):
    verdict = nested(2, attr(1, struct.pack(">i", code)) + attr(2, cstr(name)))
    return nested(nf.LIST_ELEM, attr(nf.EXPR_NAME, cstr(b"immediate")) + nested(
        nf.EXPR_DATA, attr(1, be32(0)) + nested(nf.IMMEDIATE_DATA, verdict)))


def test_chains_in_use_stay():
    sock = nf.Socket(linux_ns.NetNamespace(loopback_only=True))
    table = lambda op, name: msg(nf.NFTABLES, op, ACK | CREATE, INET,
                                 body=attr(nf.CHAIN_TABLE, cstr(b"t")) + attr(nf.CHAIN_NAME, cstr(name)))
    rule = msg(nf.NFTABLES, nf.NEWRULE, ACK | CREATE | APPEND, INET,
               body=attr(nf.RULE_TABLE, cstr(b"t")) + attr(nf.RULE_CHAIN, cstr(b"a"))
               + nested(nf.RULE_EXPRESSIONS, jump_to(b"b")))
    new_table = msg(nf.NFTABLES, nf.NEWTABLE, ACK | CREATE, INET, body=attr(nf.TABLE_NAME, cstr(b"t")))
    assert errors(talk(sock, batch(new_table, table(nf.NEWCHAIN, b"a"), table(nf.NEWCHAIN, b"b"), rule))) == [0] * 4
    chains = {nf.text(c[nf.CHAIN_NAME]): nf.number(c[nf.CHAIN_USE])
              for c in objects(talk(sock, msg(nf.NFTABLES, nf.GETCHAIN, DUMP)))}
    assert chains == {b"a": 0, b"b": 1}
    assert errors(talk(sock, batch(table(nf.DELCHAIN, b"b")))) == [-nf.EBUSY]
    # A jump to a chain that does not exist fails the batch.
    dangling = msg(nf.NFTABLES, nf.NEWRULE, ACK | CREATE | APPEND, INET,
                   body=attr(nf.RULE_TABLE, cstr(b"t")) + attr(nf.RULE_CHAIN, cstr(b"a"))
                   + nested(nf.RULE_EXPRESSIONS, jump_to(b"missing")))
    assert errors(talk(sock, batch(dangling))) == [-nf.ENOENT]
    # Flushing the chain that jumps frees the other to go, in one batch.
    flush = msg(nf.NFTABLES, nf.DELRULE, ACK, INET, body=attr(nf.RULE_TABLE, cstr(b"t")) + attr(nf.RULE_CHAIN, cstr(b"a")))
    assert errors(talk(sock, batch(flush, table(nf.DELCHAIN, b"b")))) == [0, 0]


if __name__ == "__main__":
    for name, test in list(globals().items()):
        if name.startswith("test_"):
            test()
            print("ok", name)
