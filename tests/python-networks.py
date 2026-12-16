# Network namespaces and route netlink under the guest dispatcher. Each check
# runs in a child, which keeps its changes to itself.
import ctypes
import errno
import functools
import os
import select
import socket
import struct
import subprocess
import sys
import threading
import traceback

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
NS, USER, NET, CHLD = 0x20000, 0x10000000, 0x40000000, 17
ACK, DUMP, EXCL, CREATE = 4, 0x300, 0x200, 0x400
ERROR, DONE, NEWLINK, GETLINK, NEWADDR, GETADDR = 2, 3, 16, 18, 20, 22
HERE = ("127.0.0.1", 8080)
print = functools.partial(print, flush=True)


def call(number, *args):
    result = libc.syscall(number, *(ctypes.c_long(a) if isinstance(a, int) else a for a in args))
    if result < 0:
        raise OSError(ctypes.get_errno(), f"syscall {number}")
    return result


def unshare(flags): call(97, flags)
def setns(fd): call(268, fd, NET)
def network(of="thread-self"): return os.readlink(f"/proc/{of}/ns/net")


def fails(error, work, *args):
    try:
        work(*args)
    except OSError as caught:
        assert caught.errno == error, caught
    else:
        raise AssertionError(f"{work} did not fail")


def run(work, flags=0):
    pid = call(220, flags | CHLD, 0, 0, 0, 0)
    if pid == 0:
        status = 1
        try:
            work()
            status = 0
        except BaseException:
            traceback.print_exc()
        finally:
            os._exit(status)
    assert os.waitpid(pid, 0) == (pid, 0), work


class Netlink:
    def __init__(self):
        self.socket = socket.socket(16, socket.SOCK_RAW, 0)
        self.sequence = 0

    def ask(self, kind, flags, body):
        self.sequence += 1
        self.socket.send(struct.pack("<IHHII", 16 + len(body), kind, flags | 1, self.sequence, 0) + body)
        found = []
        while True:
            data, at = self.socket.recv(65536), 0
            while at < len(data):
                size, answer, multi, sequence, port = struct.unpack_from("<IHHII", data, at)
                assert (sequence, port) == (self.sequence, self.socket.getsockname()[0])
                found.append((answer, data[at + 16:at + size]))
                at += size + 3 & ~3
            if answer == ERROR:
                error = struct.unpack_from("<i", found[-1][1])[0]
                if error:
                    raise OSError(-error, "netlink")
                return found[:-1]
            if answer == DONE:
                return found[:-1]
            if not flags & ACK and not multi & 2:
                return found

    def links(self):
        """{name: (index, flags)}"""
        found = {}
        for _, body in self.ask(GETLINK, DUMP, bytes(16)):
            index, flags = struct.unpack_from("<4xiI", body)
            size = struct.unpack_from("<H", body, 16)[0]
            found[body[20:16 + size].rstrip(b"\0").decode()] = index, flags
        return found

    def addresses(self): return len(self.ask(GETADDR, DUMP, bytes(8)))
    def set(self, index, up): self.ask(NEWLINK, ACK, struct.pack("<BxHiII", 0, 0, index, up, 1))


def attribute(kind, data): return struct.pack("<HH", 4 + len(data), kind) + data.ljust(len(data) + 3 & ~3, b"\0")
def lines(name): return open(f"/proc/thread-self/net/{name}").read().count("\n") - 1


def private():
    """A new namespace has nothing of the first one's."""
    netlink = Netlink()
    assert netlink.links() == {"lo": (1, 8)} and netlink.addresses() == 0
    assert lines("tcp") == lines("unix") == 0 and lines("dev") == 2
    fails(errno.EADDRNOTAVAIL, socket.socket().bind, HERE)
    fails(errno.ENETUNREACH, socket.socket().connect, HERE)
    netlink.set(1, True)
    assert netlink.links() == {"lo": (1, 0x10049)} and netlink.addresses() == 2
    fails(errno.ECONNREFUSED, socket.socket().connect, HERE)
    server = socket.create_server(HERE)
    client = socket.create_connection(HERE)
    client.send(b"tcp")
    assert server.accept()[0].recv(9) == b"tcp"
    datagrams = socket.socket(type=socket.SOCK_DGRAM)
    datagrams.bind(HERE)
    socket.socket(type=socket.SOCK_DGRAM).sendto(b"udp", HERE)
    assert datagrams.recv(9) == b"udp"
    local = socket.socket(socket.AF_UNIX)
    fails(errno.ECONNREFUSED, local.connect, "\0name")
    local.bind("\0name")
    assert lines("tcp") == 3 and lines("udp") == 1 and lines("unix") == 1
    return server


def separate():
    taken = socket.create_server(HERE), socket.socket(socket.AF_UNIX)
    taken[1].bind("\0name")
    taken[1].listen()
    run(private, NET)
    first = os.open("/proc/self/ns/net", os.O_RDONLY)

    def move():
        unshare(NET)
        assert network() == network("self") != os.readlink(f"/proc/{os.getppid()}/ns/net")
        server, client = private(), socket.socket()
        setns(first)
        # A socket stays in the namespace it was made in.
        client.connect(HERE)
        server.accept()
        back = socket.create_connection(HERE)
        assert taken[0].accept()[1] == back.getsockname()
    run(move)


def threads():
    """Only the thread that asks moves, and so do its children."""
    taken = socket.create_server(HERE)

    def work():
        unshare(NET)
        assert network() != network("self")
        server = private()
        run(lambda: fails(errno.EADDRINUSE, socket.create_server, HERE))
        inner = []
        other = threading.Thread(target=lambda: inner.append(network()))
        other.start()
        other.join()
        assert inner == [network()]
        passed.append(server)
    passed = []
    thread = threading.Thread(target=work)
    thread.start()
    thread.join()
    assert passed and network() == network("self")
    socket.create_connection(HERE)
    taken.accept()


def execs():
    """The program a thread starts is in the thread's namespace."""
    code = "import os, sys; sys.exit(os.readlink('/proc/self/ns/net') != sys.argv[1] or len(open('/proc/net/tcp').readlines()) != 1)"
    taken = socket.create_server(HERE)

    def work():
        unshare(NET)
        os.execv(sys.executable, ["python3", "-c", code, network()])
    threading.Thread(target=work).start()
    threading.Event().wait()


def names():
    """As `ip netns` keeps them: a file with the namespace mounted on it."""
    path = "/tmp/blue"
    open(path, "w").close()

    def make():
        assert libc.mount(b"/proc/self/ns/net", path.encode(), None, 4096, None) == 0
        Netlink().set(1, True)
    run(make, NET)
    fd = os.open(path, os.O_RDONLY)
    assert os.fstat(fd).st_ino != os.stat("/proc/self/ns/net").st_ino

    def enter():
        setns(fd)
        assert Netlink().links()["lo"][1] & 1
        socket.create_server(HERE)
    socket.create_server(HERE)
    run(enter)
    assert libc.umount2(path.encode(), 2) == 0


def permission():
    os.setresuid(1000, 1000, 1000)
    fails(errno.EPERM, unshare, NET)
    fails(errno.EPERM, Netlink().set, 1, True)
    unshare(USER | NET)
    Netlink().set(1, True)


def devices():
    """Links and addresses are kept, though only a loopback carries data."""
    first = os.open("/proc/self/ns/net", os.O_RDONLY)
    unshare(NET)
    netlink = Netlink()
    peer = bytes(16) + attribute(3, b"there\0") + attribute(28, struct.pack("<i", first))
    info = attribute(1, b"veth\0") + attribute(2, attribute(1, peer))
    netlink.ask(NEWLINK, ACK | CREATE | EXCL, bytes(16) + attribute(3, b"here\0") + attribute(18, info))
    index = netlink.links()["here"][0]
    netlink.ask(NEWADDR, ACK | CREATE | EXCL, struct.pack("<BBBBi", 2, 24, 0, 0, index) + attribute(2, bytes((10, 0, 0, 2))))
    assert netlink.addresses() == 1 and "here" in open("/proc/self/net/dev").read()
    fails(errno.ENODEV, netlink.set, 77, True)
    # Too many answers for one datagram.
    for k in range(40):
        netlink.ask(NEWLINK, ACK | CREATE, bytes(16) + attribute(3, b"d%d\0" % k) + attribute(18, attribute(1, b"dummy\0")))
    assert len(netlink.links()) == 42
    setns(first)
    netlink = Netlink()
    assert "there" in netlink.links()
    netlink.ask(17, ACK, bytes(16) + attribute(3, b"there\0"))
    assert "there" not in netlink.links()


def sockets():
    a, b = socket.socket(16, socket.SOCK_RAW), socket.socket(16, socket.SOCK_DGRAM | socket.SOCK_NONBLOCK)
    a.bind((0, 0))
    b.bind((0, 0))
    assert a.getsockname() == (os.getpid(), 0) and b.getsockname()[0] not in (0, os.getpid())
    fails(errno.EADDRINUSE, socket.socket(16, socket.SOCK_RAW).bind, (os.getpid(), 0))
    fails(errno.EPROTONOSUPPORT, socket.socket, 16, socket.SOCK_RAW, 12)
    fails(errno.ECONNREFUSED, a.sendto, b"", (77, 0))
    fails(errno.EAGAIN, b.recv, 1)
    epoll = select.epoll()
    epoll.register(b, select.EPOLLIN)
    assert epoll.poll(0) == []
    b.sendto(struct.pack("<IHHII", 32, GETLINK, 1 | DUMP, 1, 0) + bytes(16), (0, 0))
    assert epoll.poll(0) == [(b.fileno(), select.EPOLLIN)]
    size = len(b.recv(65536, socket.MSG_PEEK))
    assert b.recv(1, socket.MSG_PEEK | socket.MSG_TRUNC) and b.recvmsg(4)[2:] == (socket.MSG_TRUNC, (0, 0))
    assert size > 32
    fails(errno.EAGAIN, b.recv, 1)
    assert socket.if_nameindex() == [(1, "lo")]
    assert "127.0.0.1" in subprocess.run(["/bin/busybox", "ip", "addr"], capture_output=True, text=True).stdout


def many():
    """Those that are gone make room for others."""
    for _ in range(300): run(lambda: Netlink().set(1, True), NET)


for check in (separate, threads, execs, names, permission, devices, sockets, many):
    if len(sys.argv) < 2 or check.__name__ in sys.argv[1:]: run(check)
print("network checks passed")
