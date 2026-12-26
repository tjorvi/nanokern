# TCP and UDP over loopback without the host service. Runs on its own and
# under the guest dispatcher.
import asyncio
import errno
import http.client
import http.server
import os
import select
import selectors
import signal
import socket
import struct
import threading
import time

HOST = "127.0.0.1"


def fails(number, call, *args):
    try:
        call(*args)
    except OSError as error:
        assert error.errno == number, (error, errno.errorcode[number])
    else:
        raise AssertionError(f"{call} did not fail")


def listener(family=socket.AF_INET, address=HOST, backlog=8):
    s = socket.socket(family, socket.SOCK_STREAM)
    s.bind((address, 0))
    s.listen(backlog)
    return s


def pair():
    with listener() as server:
        a = socket.create_connection(server.getsockname())
        b, address = server.accept()
        assert address == a.getsockname() == b.getpeername() and b.getsockname() == a.getpeername()
    return a, b


def streams():
    a, b = pair()
    assert a.send(b"hello") == 5 and b.recv(3, socket.MSG_PEEK) == b"hel" and b.recv(64) == b"hello"
    fails(errno.EAGAIN, b.recv, 1, socket.MSG_DONTWAIT)
    # Half a connection still carries the other way.
    a.shutdown(socket.SHUT_WR)
    assert b.recv(1) == b"" and b.recv(1) == b""
    assert b.sendmsg([b"one", b"two"]) == 6
    data, _, flags, _ = a.recvmsg(64)
    assert data == b"onetwo" and flags == 0
    b.close()
    assert a.recv(1) == b""
    a.close()
    # Closing with bytes unread resets, as does SO_LINGER of zero.
    a, b = pair()
    a.send(b"unread")
    b.close()
    fails(errno.ECONNRESET, a.recv, 1)
    assert a.recv(1) == b""
    fails(errno.EPIPE, a.send, b"x")
    a.close()
    a, b = pair()
    b.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    b.close()
    fails(errno.ECONNRESET, a.recv, 1)
    a.close()


def bulk():
    a, b = pair()
    data = os.urandom(1 << 20) * 3
    threading.Thread(target=lambda: (a.sendall(data), a.close())).start()
    with b, b.makefile("rb") as f:
        assert f.read() == data
    # A waiting send goes whole, and MSG_WAITALL returns whole.
    a, b = pair()
    sent = []
    sender = threading.Thread(target=lambda: sent.append(a.send(data)))
    sender.start()
    got = b""
    while len(got) < len(data):
        got += b.recv(min(300001, len(data) - len(got)), socket.MSG_WAITALL)
    sender.join()
    assert sent == [len(data)] and got == data
    # One that may not wait fills both buffers and stops.
    a.setblocking(False)
    total = 0
    try:
        while True:
            total += a.send(data)
    except BlockingIOError:
        pass
    assert 32768 <= total < 1 << 20
    assert select.select([], [a], [], 0)[1] == []
    left = total
    while left:
        left -= len(b.recv(left))
    assert select.select([], [a], [], 1)[1] == [a]
    a.close()
    b.close()


def half_closed():
    """What is still queued when a side ends arrives before the end does."""
    data = os.urandom(300000)
    a, b = pair()
    a.shutdown(socket.SHUT_WR)
    assert b.recv(1) == b""
    sender = threading.Thread(target=lambda: (b.sendall(data), b.close()))
    sender.start()
    a.settimeout(5)
    with a, a.makefile("rb") as f:
        assert f.read() == data
    sender.join()
    # Both ends, with all of it queued before anybody reads.
    a, b = pair()
    for s in (a, b):
        s.settimeout(5)
        s.sendall(data[:60000])
        s.shutdown(socket.SHUT_WR)
    for s in (a, b):
        with s.makefile("rb") as f:
            assert f.read() == data[:60000]
    a.close()
    b.close()


def one_way():
    """The same length each time, to a reader that says nothing back."""
    a, b = pair()
    c, d = (socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(2))
    d.bind((HOST, 0))
    c.connect(d.getsockname())
    for writer, reader in ((a, b), (c, d)):
        reader.settimeout(None)
        got = []
        thread = threading.Thread(target=lambda: [got.append(reader.recv(64)) for _ in range(5)], daemon=True)
        thread.start()
        for _ in range(5):
            time.sleep(0.01)
            writer.send(b"x")
        thread.join(2)
        assert got == [b"x"] * 5, got
        writer.close()
        reader.close()


def errors():
    closed = listener()
    address = closed.getsockname()
    closed.close()
    s = socket.socket()
    fails(errno.ECONNREFUSED, s.connect, address)
    fails(errno.ENOTCONN, s.getpeername)
    fails(errno.ENOTCONN, s.recv, 1)
    fails(errno.EADDRNOTAVAIL, s.bind, ("192.0.2.1", 0))
    fails(errno.ENETUNREACH, s.connect, ("192.0.2.1", 80))
    with listener() as server:
        fails(errno.EADDRINUSE, s.bind, server.getsockname())
        fails(errno.EADDRINUSE, s.bind, ("0.0.0.0", server.getsockname()[1]))
        s.connect(server.getsockname())
        fails(errno.EISCONN, s.connect, server.getsockname())
        fails(errno.EINVAL, s.accept)
    # The listener went with the connection unaccepted.
    fails(errno.ECONNRESET, s.recv, 1)
    s.close()
    fails(errno.EPROTONOSUPPORT, socket.socket, socket.AF_INET, socket.SOCK_STREAM, 17)
    a, b = pair()
    port = b.getsockname()
    a.close()
    b.close()
    # Nothing lingers to hold the port.
    with socket.socket() as again:
        again.bind(port)
    s = socket.socket()
    s.settimeout(0.05)
    with listener() as server:
        server.settimeout(0.05)
        started = time.monotonic()
        try:
            server.accept()
        except TimeoutError:
            assert time.monotonic() - started >= 0.04
        else:
            raise AssertionError("accepted nothing")
    s.close()
    a, b = pair()
    a.setsockopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, struct.pack("qq", 0, 50000))
    fails(errno.EAGAIN, a.recv, 1)
    a.close()
    b.close()


def backlog():
    server = listener(backlog=0)
    first = socket.create_connection(server.getsockname())
    second = socket.socket()
    second.setblocking(False)
    assert second.connect_ex(server.getsockname()) == errno.EINPROGRESS
    assert second.connect_ex(server.getsockname()) == errno.EALREADY
    assert select.select([], [second], [], 0)[1] == []
    server.accept()[0].close()
    assert select.select([], [second], [], 1)[1] == [second]
    assert second.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0
    server.accept()[0].close()
    for s in (first, second, server):
        s.close()


def datagrams():
    a, b = (socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(2))
    a.bind((HOST, 0))
    assert b.sendto(b"", a.getsockname()) == 0
    assert select.select([a], [], [], 0)[0] == [a]
    assert a.recv(8, socket.MSG_PEEK) == b""
    assert a.recvfrom(8) == (b"", (HOST, b.getsockname()[1]))
    assert not select.select([a], [], [], 0)[0]
    assert b.sendto(b"two", a.getsockname()) == 3
    assert a.recv(1, socket.MSG_PEEK) == b"t"
    data, _, flags, address = a.recvmsg(2)
    assert data == b"tw" and flags == socket.MSG_TRUNC and address[1] == b.getsockname()[1]
    fails(errno.EDESTADDRREQ, a.send, b"x")
    # A connected one hears only its peer.
    b.connect(a.getsockname())
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
        other.sendto(b"stranger", (HOST, b.getsockname()[1]))
    a.sendto(b"friend", (HOST, b.getsockname()[1]))
    assert b.recv(64) == b"friend"
    big = os.urandom(30000)
    b.send(big)
    assert a.recv(65536) == big
    fails(errno.EMSGSIZE, b.send, bytes(70000))
    a.close()
    b.send(b"gone")
    fails(errno.ECONNREFUSED, b.recv, 1)
    b.close()


def addressed():
    """Which address a datagram came to, and answering from that one."""
    IP_PKTINFO, IPV6_RECVPKTINFO, IPV6_PKTINFO = 8, 49, 50
    wide = lambda address: socket.inet_pton(socket.AF_INET6, address)
    a = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    a.bind(("0.0.0.0", 0))
    a.setsockopt(socket.IPPROTO_IP, IP_PKTINFO, 1)
    assert a.getsockopt(socket.IPPROTO_IP, IP_PKTINFO) == 1
    c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    to = ("127.0.0.9", a.getsockname()[1])
    c.sendto(b"to nine", to)
    data, control, flags, sender = a.recvmsg(64, 64)
    nine = socket.inet_aton("127.0.0.9")
    assert (data, control, flags) == (b"to nine", [(0, IP_PKTINFO, struct.pack("<I", 1) + nine + nine)], 0), control
    a.sendmsg([b"from nine"], [(0, IP_PKTINFO, struct.pack("<I4s4x", 0, nine))], 0, sender)
    assert c.recvfrom(64) == (b"from nine", to)
    fails(errno.EINVAL, a.sendmsg, [b"x"], [(0, IP_PKTINFO, struct.pack("<I4s4x", 0, bytes((10, 9, 8, 7))))], 0, sender)
    c.sendto(b"no room", to)
    assert a.recvmsg(64, 0)[1:3] == ([], socket.MSG_CTRUNC)
    b = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    b.bind(("::", 0))
    b.setsockopt(socket.IPPROTO_IPV6, IPV6_RECVPKTINFO, 1)
    for family, host, seen in ((socket.AF_INET, "127.0.0.9", "::ffff:127.0.0.9"), (socket.AF_INET6, "::1", "::1")):
        with socket.socket(family, socket.SOCK_DGRAM) as d:
            d.sendto(b"x", (host, b.getsockname()[1]))
            _, control, _, sender = b.recvmsg(64, 64)
            assert control == [(41, IPV6_PKTINFO, wide(seen) + struct.pack("<I", 1))], control
            b.sendmsg([b"y"], [(41, IPV6_PKTINFO, wide(seen) + bytes(4))], 0, sender)
            assert d.recvfrom(9)[1][0] == host
    for s in (a, b, c):
        s.close()


def six():
    server = listener(socket.AF_INET6, "::")
    port = server.getsockname()[1]
    for host in (HOST, "127.0.0.9", "::1", "localhost"):
        a = socket.create_connection((host, port))
        b, address = server.accept()
        assert address[0] in ("::1", "::ffff:127.0.0.1"), address
        a.send(b"x")
        assert b.recv(1) == b"x"
        a.close()
        b.close()
    server.close()
    only = socket.socket(socket.AF_INET6)
    only.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    only.bind(("::", 0))
    only.listen()
    with socket.socket() as s:
        fails(errno.ECONNREFUSED, s.connect, (HOST, only.getsockname()[1]))
    only.close()


def inherited():
    server = listener()
    child = os.fork()
    if child == 0:
        connection, _ = server.accept()
        connection.sendall(connection.recv(64).upper())
        os._exit(0)
    s = socket.create_connection(server.getsockname())
    s.sendall(b"child")
    assert s.recv(64) == b"CHILD" and s.recv(64) == b""
    assert os.waitpid(child, 0)[1] == 0
    s.close()
    # A killed process's connections end.
    child = os.fork()
    if child == 0:
        connection, _ = server.accept()
        connection.send(b"up")
        signal.pause()
    s = socket.create_connection(server.getsockname())
    assert s.recv(2) == b"up"
    os.kill(child, signal.SIGKILL)
    os.waitpid(child, 0)
    assert s.recv(1) == b""
    s.close()
    server.close()
    # A signal ends a wait, and the wait goes on after a Python handler.
    a, b = pair()
    hits = []
    signal.signal(signal.SIGUSR1, lambda *_: (hits.append(1), b.send(b"handled")))
    threading.Timer(0.05, os.kill, (os.getpid(), signal.SIGUSR1)).start()
    assert a.recv(64) == b"handled" and hits == [1]
    a.close()
    b.close()


def events():
    server = listener()
    poll = select.epoll()
    poll.register(server, select.EPOLLIN)
    assert poll.poll(0) == []
    a = socket.create_connection(server.getsockname())
    assert poll.poll(1) == [(server.fileno(), select.EPOLLIN)]
    b, _ = server.accept()
    assert poll.poll(0) == []
    poll.register(b, select.EPOLLIN | select.EPOLLRDHUP | select.EPOLLET)
    assert poll.poll(0) == []
    for _ in range(2):
        a.send(b"x")
        assert poll.poll(1) == [(b.fileno(), select.EPOLLIN)] and poll.poll(0) == []
    a.close()
    assert poll.poll(1) == [(b.fileno(), select.EPOLLIN | select.EPOLLRDHUP)]
    b.close()
    server.close()
    poll.close()


def many():
    """More connections in turn than there are sockets, then many at once."""
    with listener() as server:
        for k in range(600):
            a = socket.create_connection(server.getsockname())
            b, _ = server.accept()
            a.send(b"x")
            assert b.recv(2) == b"x"
            (a if k % 2 else b).close()
            (b if k % 2 else a).close()
        held = []
        for _ in range(100):
            held.append(socket.create_connection(server.getsockname()))
            held.append(server.accept()[0])
        for k in range(0, 200, 2):
            held[k].send(bytes([k]))
        for k in range(0, 200, 2):
            assert held[k + 1].recv(2) == bytes([k])
        for s in held:
            s.close()


def exhausted():
    """With no socket left connect says so, and closing some makes room."""
    server = listener(backlog=64)
    # There are as many as a process has descriptors, so another holds some.
    ready, done = os.pipe(), os.pipe()
    other = os.fork()
    if other == 0:
        os.close(done[1])
        some = [socket.socket() for _ in range(200)]
        os.write(ready[1], b"x")
        os.read(done[0], 1)
        os._exit(0)
    os.read(ready[0], 1)
    held = []
    try:
        while len(held) < 1000:
            held.append(socket.create_connection(server.getsockname()))
            held.append(server.accept()[0])
    except OSError as error:
        assert error.errno == errno.ENOBUFS, error
    assert 750 <= len(held) < 1000, len(held)
    # An odd one out takes the last place, so its peer has none.
    spare = []
    try:
        while True:
            spare.append(socket.socket())
    except OSError as error:
        assert error.errno == errno.ENOBUFS
    fails(errno.ENOBUFS, spare[0].connect, server.getsockname())
    for s in spare[1:]:
        s.close()
    # Half-closed connections make way for new ones.
    for s in held[::2]:
        s.close()
    for s in held[1::2]:
        assert s.recv(1) == b""
        s.close()
    again = socket.create_connection(server.getsockname())
    again.close()
    for s in (*spare[:1], server):
        s.close()
    for fd in (*done, *ready):
        os.close(fd)
    assert os.waitpid(other, 0) == (other, 0)


class Handler(http.server.SimpleHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass


def web():
    os.chdir("/tmp")
    with open("/tmp/page", "wb") as f:
        f.write(b"page" * 50000)
    with http.server.ThreadingHTTPServer((HOST, 0), Handler) as server:
        threading.Thread(target=server.serve_forever, args=(0.01,)).start()
        client = http.client.HTTPConnection(*server.server_address)
        for _ in range(5):
            client.request("GET", "/page")
            assert client.getresponse().read() == b"page" * 50000
        client.request("GET", "/missing")
        response = client.getresponse()
        assert response.status == 404 and response.read()
        client.close()
        server.shutdown()
    os.unlink("/tmp/page")


async def loops():
    async def serve(reader, writer):
        while line := await reader.readline():
            writer.write(line[::-1])
            await writer.drain()
        writer.close()

    async def client(k, port):
        reader, writer = await asyncio.open_connection(HOST, port)
        for _ in range(10):
            writer.write(b"%d\n" % k)
            assert await reader.readexactly(len(b"%d\n" % k)) == (b"%d\n" % k)[::-1]
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(serve, HOST, 0)
    async with server:
        await asyncio.gather(*(client(k, server.sockets[0].getsockname()[1]) for k in range(20)))


# Far more at once than the backlog holds, of which one accept lets in one.
def crowd():
    server = listener(backlog=4)
    waiting = selectors.DefaultSelector()
    clients = [socket.socket() for _ in range(60)]
    for client in clients:
        client.setblocking(False)
        assert client.connect_ex(server.getsockname()) in (0, errno.EINPROGRESS)
        waiting.register(client, selectors.EVENT_WRITE)
    taken = []
    while waiting.get_map():
        server.settimeout(5)
        if len(taken) < len(clients):
            taken.append(server.accept()[0])
        for key, _ in waiting.select(0 if len(taken) < len(clients) else 5):
            assert key.fileobj.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0
            waiting.unregister(key.fileobj)
    for each in clients + taken + [server]:
        each.close()


for test in (streams, bulk, half_closed, one_way, errors, backlog, crowd, datagrams, addressed, six, inherited, events, many, exhausted, web):
    test()
asyncio.run(loops())
if os.path.exists("/proc/net/tcp"):
    with listener() as s:
        port = s.getsockname()[1]
        rows = [line.split() for line in open("/proc/net/tcp").read().splitlines()[1:]]
        row = next(r for r in rows if r[1] == f"0100007F:{port:04X}")
        assert row[3] == "0A" and int(row[9]) == os.fstat(s.fileno()).st_ino
        assert os.readlink(f"/proc/self/fd/{s.fileno()}") == f"socket:[{row[9]}]"
print("inet checks passed")
