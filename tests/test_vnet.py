"""Unit tests for linux/service/net/vnet.py (topology, routing, NAT, port isolation)."""
import os
import socket
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "nanolin", "ext"))

from process import namespaces as linux_ns
from net import vnet as linux_vnet


def test_veth_bridge_and_routing():
    root = linux_ns.NetNamespace(loopback_only=False)
    ns_a = linux_ns.NetNamespace(loopback_only=True)
    ns_b = linux_ns.NetNamespace(loopback_only=True)
    ns_none = linux_ns.NetNamespace(loopback_only=True)

    # Create docker0 bridge in root netns with 172.17.0.1/16.
    br = linux_vnet.create_bridge(root, name="docker0", flags=linux_vnet.IFF_UP)
    assert not isinstance(br, int)
    assert linux_vnet.add_addr(root, br.index, linux_vnet.AF_INET, socket.inet_pton(socket.AF_INET, "172.17.0.1"), 16) == 0

    # Create veth pairs and attach host ends to docker0, move peers into ns_a and ns_b.
    va_h, va_c = linux_vnet.create_veth(root, name="vethA", peer_name="vethAp")
    assert linux_vnet.set_link(root, index=va_h.index, flags=linux_vnet.IFF_UP, change=linux_vnet.IFF_UP, master_idx=br.index) == 0
    assert linux_vnet.set_link(root, index=va_c.index, target_netns=ns_a, new_name="eth0") == 0
    assert linux_vnet.set_link(ns_a, name="eth0", flags=linux_vnet.IFF_UP, change=linux_vnet.IFF_UP) == 0
    assert linux_vnet.add_addr(ns_a, va_c.index, linux_vnet.AF_INET, socket.inet_pton(socket.AF_INET, "172.17.0.2"), 16) == 0
    assert linux_vnet.add_route(ns_a, linux_vnet.AF_INET, b"\0\0\0\0", 0,
                                gateway=socket.inet_pton(socket.AF_INET, "172.17.0.1"), oif=va_c.index) == 0

    vb_h, vb_c = linux_vnet.create_veth(root, name="vethB", peer_name="vethBp", peer_netns=ns_b)
    assert linux_vnet.set_link(root, index=vb_h.index, flags=linux_vnet.IFF_UP, change=linux_vnet.IFF_UP, master_idx=br.index) == 0
    assert linux_vnet.set_link(ns_b, index=vb_c.index, new_name="eth0", flags=linux_vnet.IFF_UP, change=linux_vnet.IFF_UP) == 0
    assert linux_vnet.add_addr(ns_b, vb_c.index, linux_vnet.AF_INET, socket.inet_pton(socket.AF_INET, "172.17.0.3"), 16) == 0
    assert linux_vnet.add_route(ns_b, linux_vnet.AF_INET, b"\0\0\0\0", 0,
                                gateway=socket.inet_pton(socket.AF_INET, "172.17.0.1"), oif=vb_c.index) == 0

    # Both ns_a and ns_b bind 0.0.0.0:80 without colliding!
    prep_a = linux_vnet.prepare_bind(ns_a, linux_vnet.IPPROTO_TCP, linux_vnet.AF_INET, "0.0.0.0", 80, sock_id=101)
    assert not isinstance(prep_a, int) and prep_a[3] is True
    linux_vnet.commit_bind(ns_a, linux_vnet.IPPROTO_TCP, linux_vnet.AF_INET, "0.0.0.0", 80, "127.0.0.1", 40001, sock_id=101)

    prep_b = linux_vnet.prepare_bind(ns_b, linux_vnet.IPPROTO_TCP, linux_vnet.AF_INET, "0.0.0.0", 80, sock_id=102)
    assert not isinstance(prep_b, int) and prep_b[3] is True
    linux_vnet.commit_bind(ns_b, linux_vnet.IPPROTO_TCP, linux_vnet.AF_INET, "0.0.0.0", 80, "127.0.0.1", 40002, sock_id=102)

    # Duplicate bind on same port in ns_a fails with -EADDRINUSE.
    assert linux_vnet.prepare_bind(ns_a, linux_vnet.IPPROTO_TCP, linux_vnet.AF_INET, "172.17.0.2", 80, sock_id=103) == -linux_vnet.EADDRINUSE

    # Binding foreign IP in ns_a fails with -EADDRNOTAVAIL.
    assert linux_vnet.prepare_bind(ns_a, linux_vnet.IPPROTO_TCP, linux_vnet.AF_INET, "172.17.0.99", 80, sock_id=104) == -linux_vnet.EADDRNOTAVAIL

    # Container A -> Container B:80 routes to B's backing port 40002 with src 172.17.0.2.
    r = linux_vnet.resolve_connect(ns_a, linux_vnet.IPPROTO_TCP, linux_vnet.AF_INET, "172.17.0.3", 80)
    assert r == ("virtual", ("127.0.0.1", 40002), "172.17.0.3", 80, "172.17.0.2"), r

    # Root (docker-proxy) -> Container A:80 routes to A's backing port 40001 with src 172.17.0.1.
    r = linux_vnet.resolve_connect(root, linux_vnet.IPPROTO_TCP, linux_vnet.AF_INET, "172.17.0.2", 80)
    assert r == ("virtual", ("127.0.0.1", 40001), "172.17.0.2", 80, "172.17.0.1"), r

    # Root listener on 0.0.0.0:9090 is reachable from Container A via gateway 172.17.0.1:9090.
    linux_vnet.commit_bind(root, linux_vnet.IPPROTO_TCP, linux_vnet.AF_INET, "0.0.0.0", 9090, "0.0.0.0", 9090, is_virtual_backing=False, sock_id=200)
    r = linux_vnet.resolve_connect(ns_a, linux_vnet.IPPROTO_TCP, linux_vnet.AF_INET, "172.17.0.1", 9090)
    assert r == ("virtual", ("127.0.0.1", 9090), "172.17.0.1", 9090, "172.17.0.2"), r

    # Container A -> Internet (1.1.1.1:443) routes via NAT through root netns!
    r = linux_vnet.resolve_connect(ns_a, linux_vnet.IPPROTO_TCP, linux_vnet.AF_INET, "1.1.1.1", 443)
    assert r == ("nat", ("1.1.1.1", 443), "1.1.1.1", 443, "172.17.0.2"), r

    # Dual-stack AF_INET6 client in ns_a connecting to ::ffff:172.17.0.3:80 reaches B!
    r = linux_vnet.resolve_connect(ns_a, linux_vnet.IPPROTO_TCP, linux_vnet.AF_INET6, "::ffff:172.17.0.3", 80)
    assert r == ("virtual", ("::ffff:127.0.0.1", 40002, 0, 0), "::ffff:172.17.0.3", 80, "172.17.0.2"), r

    # Connecting to 0.0.0.0 or :: reaches the namespace's own loopback, as Go's
    # net.Dial(":80") does on Linux.
    r = linux_vnet.resolve_connect(ns_a, linux_vnet.IPPROTO_TCP, linux_vnet.AF_INET, "0.0.0.0", 80)
    assert r == ("virtual", ("127.0.0.1", 40001), "127.0.0.1", 80, "127.0.0.1"), r
    r = linux_vnet.resolve_connect(ns_a, linux_vnet.IPPROTO_TCP, linux_vnet.AF_INET6, "::ffff:0.0.0.0", 80)
    assert r == ("virtual", ("::ffff:127.0.0.1", 40001, 0, 0), "::ffff:127.0.0.1", 80, "127.0.0.1"), r
    r = linux_vnet.resolve_connect(ns_a, linux_vnet.IPPROTO_TCP, linux_vnet.AF_INET6, "::", 80)
    assert r == -linux_vnet.ECONNREFUSED, r
    r = linux_vnet.resolve_connect(ns_none, linux_vnet.IPPROTO_TCP, linux_vnet.AF_INET, "0.0.0.0", 80)
    assert r == -linux_vnet.ECONNREFUSED, r

    # Isolated --network=none container gets -ENETUNREACH for external IP.
    r = linux_vnet.resolve_connect(ns_none, linux_vnet.IPPROTO_TCP, linux_vnet.AF_INET, "1.1.1.1", 443)
    assert r == -linux_vnet.ENETUNREACH, r

    # Deleting vethA removes both ends (including eth0 in ns_a).
    assert linux_vnet.delete_link(root, name="vethA") == 0
    assert linux_vnet.find_link(ns_a, name="eth0") is None
    assert linux_vnet.resolve_connect(ns_a, linux_vnet.IPPROTO_TCP, linux_vnet.AF_INET, "172.17.0.3", 80) == -linux_vnet.ENETUNREACH

    # Cleanup.
    linux_vnet.unregister_socket(ns_a, linux_vnet.IPPROTO_TCP, 101, 40001)
    linux_vnet.unregister_socket(ns_b, linux_vnet.IPPROTO_TCP, 102, 40002)
    linux_vnet.unregister_socket(root, linux_vnet.IPPROTO_TCP, 200, 9090)
    print("vnet unit tests passed")


if __name__ == "__main__":
    test_veth_bridge_and_routing()
