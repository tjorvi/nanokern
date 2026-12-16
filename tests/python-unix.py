# Unix sockets, eventfd and descriptor passing without the host service
# (linux/vfs/unix.rs, linux/vfs/ipc.rs). tests/processes runs this under the
# guest supervisor alone and again under the dispatcher.
import array
import asyncio
import errno
import fcntl
import gc
import os
import select
import signal
import socket
import stat
import struct
import sys
import tempfile
import threading
import time

from socket import AF_UNIX, SOCK_DGRAM, SOCK_SEQPACKET, SOCK_STREAM, SOL_SOCKET

SO_PASSCRED, SO_PEERCRED = 16, 17
SCM_RIGHTS, SCM_CREDENTIALS = 1, 2
MSG_CMSG_CLOEXEC = 0x40000000


def fails(code, call, *args):
    try:
        result = call(*args)
    except OSError as error:
        assert error.errno == code, (errno.errorcode[error.errno], errno.errorcode[code])
    else:
        raise AssertionError(f"{call} returned {result!r}, not {errno.errorcode[code]}")


def later(call, *args):
    def run():
        time.sleep(0.02)
        call(*args)
    thread = threading.Thread(target=run)
    thread.start()
    return thread


def ready(*fds, timeout=0):
    poll = select.poll()
    for fd in fds:
        poll.register(fd, select.POLLIN | select.POLLOUT | select.POLLRDHUP)
    return dict(poll.poll(timeout))


def receive(s, size, room, flags=0):
    """socket.recv_fds, which ignores its flags in CPython 3.12."""
    data, control, flags, address = s.recvmsg(size, socket.CMSG_SPACE(4 * room), flags)
    return data, list(array.array("i", b"".join(d for _, t, d in control if t == SCM_RIGHTS))), flags, address


def connected(kind=SOCK_STREAM, name="\0pair"):
    with socket.socket(AF_UNIX, kind) as server:
        server.bind(name)
        server.listen()
        client = socket.socket(AF_UNIX, kind)
        client.connect(name)
        return client, server.accept()[0]


def eventfds():
    fd = os.eventfd(3, os.EFD_NONBLOCK | os.EFD_CLOEXEC)
    if DISPATCHED:
        assert os.readlink(f"/proc/self/fd/{fd}") == "anon_inode:[eventfd]"
    assert os.eventfd_read(fd) == 3
    fails(errno.EAGAIN, os.eventfd_read, fd)
    os.eventfd_write(fd, 5)
    os.eventfd_write(fd, 2)
    fails(errno.EINVAL, os.read, fd, 4)
    fails(errno.EINVAL, os.write, fd, b"\xff" * 8)
    assert os.eventfd_read(fd) == 7
    os.eventfd_write(fd, 2 ** 64 - 2)
    assert ready(fd) == {fd: select.POLLIN}
    fails(errno.EAGAIN, os.eventfd_write, fd, 1)
    assert os.eventfd_read(fd) == 2 ** 64 - 2
    assert ready(fd) == {fd: select.POLLOUT}
    # Every write is news to an edge-triggered wait.
    with select.epoll() as epoll:
        epoll.register(fd, select.EPOLLIN | select.EPOLLET)
        for _ in range(2):
            os.eventfd_write(fd, 1)
            assert epoll.poll(0) == [(fd, select.EPOLLIN)]
            assert epoll.poll(0) == []
    os.close(fd)
    fd = os.eventfd(2, os.EFD_SEMAPHORE)
    assert (os.eventfd_read(fd), os.eventfd_read(fd)) == (1, 1)
    # A blocked read waits for a write, also one from another process.
    thread = later(os.eventfd_write, fd, 1)
    assert os.eventfd_read(fd) == 1
    thread.join()
    child = os.fork()
    if child == 0:
        time.sleep(0.02)
        os.eventfd_write(fd, 1)
        os._exit(0)
    assert os.eventfd_read(fd) == 1
    assert os.waitpid(child, 0)[1] == 0
    # A full one holds its writer up.
    os.eventfd_write(fd, 2 ** 64 - 2)
    thread = later(os.eventfd_read, fd)
    os.eventfd_write(fd, 1)
    thread.join()
    os.close(fd)


def paths():
    path = "server.sock"
    with socket.socket(AF_UNIX) as server, socket.socket(AF_UNIX) as client:
        assert server.getsockname() == ""
        fails(errno.EINVAL, server.listen)
        server.bind(path)
        assert stat.S_ISSOCK(os.stat(path).st_mode)
        assert server.getsockname() == path
        fails(errno.EINVAL, server.bind, "other.sock")
        fails(errno.ENXIO, os.open, path, os.O_RDWR)
        with socket.socket(AF_UNIX) as other:
            fails(errno.EADDRINUSE, other.bind, path)
            fails(errno.ECONNREFUSED, other.connect, path)  # Not listening yet
            fails(errno.ENOENT, other.connect, "missing.sock")
            open("plain", "w").close()
            fails(errno.ECONNREFUSED, other.connect, "plain")
            fails(errno.ENOTCONN, other.send, b"x")
            fails(errno.EINVAL, other.recv, 1)
            fails(errno.ENOTCONN, other.getpeername)
        server.listen()
        assert server.getsockopt(SOL_SOCKET, socket.SO_ACCEPTCONN) == 1
        with socket.socket(AF_UNIX, SOCK_DGRAM) as other:
            fails(errno.EPROTOTYPE, other.connect, path)
            fails(errno.EOPNOTSUPP, other.listen)
        # The inode is the name: it follows renames and links.
        os.rename(path, "moved.sock")
        os.symlink("moved.sock", "link.sock")
        client.connect(os.path.abspath("link.sock"))
        fails(errno.EISCONN, client.connect, "moved.sock")
        accepted, address = server.accept()
        with accepted:
            assert address == ""
            assert client.getpeername() == accepted.getsockname() == path
            client.sendall(b"hello")
            assert accepted.recv(16) == b"hello"
            os.unlink("moved.sock")
            with socket.socket(AF_UNIX) as other:
                fails(errno.ENOENT, other.connect, "moved.sock")
                # A new socket at the old path is another one.
                other.bind(path)
            accepted.sendall(b"still")
            assert client.recv(16) == b"still"
    # The inode stays, but nobody is behind it.
    with socket.socket(AF_UNIX) as client:
        fails(errno.ECONNREFUSED, client.connect, path)
    os.umask(0o027)
    with socket.socket(AF_UNIX) as server:
        longest = "x" * 107
        server.bind(longest)
        assert server.getsockname() == longest
        assert os.stat(longest).st_mode & 0o777 == 0o750
    os.umask(0o022)


def abstract():
    with socket.socket(AF_UNIX) as server, socket.socket(AF_UNIX) as other:
        server.bind("\0name\0with nul")
        assert server.getsockname() == b"\0name\0with nul"
        fails(errno.EADDRINUSE, other.bind, "\0name\0with nul")
        fails(errno.ECONNREFUSED, other.connect, "\0name")
        with socket.socket(AF_UNIX, SOCK_DGRAM) as datagram:
            datagram.bind("\0name\0with nul")  # Names are per type.
        server.listen()
        if DISPATCHED:
            rows = [line.split() for line in open("/proc/net/unix").read().splitlines()[1:]]
            row = next(r for r in rows if r[-2:] == ["@name@with", "nul"])
            assert row[3:6] == ["00010000", "0001", "01"] and int(row[6]) == os.fstat(server.fileno()).st_ino
    with socket.socket(AF_UNIX) as server:
        server.bind("\0name\0with nul")  # It went with the first one.
    with socket.socket(AF_UNIX, SOCK_DGRAM) as one:
        one.bind("")
        name = one.getsockname()
        assert len(name) == 6 and name[0] == 0 and int(name[1:], 16) >= 0


def streams():
    client, server = connected()
    with client, server:
        assert ready(client) == {client.fileno(): select.POLLOUT}
        client.sendall(b"abcdef")
        assert server.recv(3, socket.MSG_PEEK) == b"abc"
        assert struct.unpack("i", fcntl.ioctl(server, 0x541B, b"\0" * 4))[0] == 6
        assert server.recv(3) + server.recv(9) == b"abcdef"
        fails(errno.EAGAIN, server.recv, 1, socket.MSG_DONTWAIT)
        # MSG_WAITALL waits for the rest.
        client.sendall(b"12")
        thread = later(client.sendall, b"34")
        assert server.recv(4, socket.MSG_WAITALL) == b"1234"
        thread.join()
        # A blocking send goes in whole, however slow the reader.
        block = bytes(range(256)) * 4096
        sent = []
        thread = threading.Thread(target=lambda: sent.append(client.send(block)))
        thread.start()
        got = bytearray()
        while len(got) < len(block):
            got += server.recv(100_000)
        thread.join()
        assert sent == [len(block)] and got == block
        # One that may not wait sends what fits.
        client.setblocking(False)
        filled = client.send(block)
        assert 0 < filled < len(block)
        fails(errno.EAGAIN, client.send, b"x")
        assert client.fileno() not in ready(client)
        while filled:
            filled -= len(server.recv(1 << 20))
        assert ready(client) == {client.fileno(): select.POLLOUT}
        client.setblocking(True)
        # Timeouts of the socket's own.
        server.setsockopt(SOL_SOCKET, socket.SO_RCVTIMEO, struct.pack("qq", 0, 20_000))
        start = time.monotonic()
        fails(errno.EAGAIN, server.recv, 1)
        assert time.monotonic() - start >= 0.015
        client.shutdown(socket.SHUT_WR)
        assert server.recv(1) == b""
        assert ready(server)[server.fileno()] & (select.POLLIN | select.POLLRDHUP) == select.POLLIN | select.POLLRDHUP
        fails(errno.EPIPE, client.send, b"x")
        server.sendall(b"back")
        assert client.recv(9) == b"back"
    # A peer that leaves bytes unread resets the connection; one that does
    # not ends it.
    client, server = connected()
    client.sendall(b"unread")
    server.close()
    fails(errno.ECONNRESET, client.recv, 1)
    assert client.recv(1) == b""
    fails(errno.EPIPE, client.send, b"x")
    client.close()
    client, server = connected()
    server.sendall(b"last")
    server.close()
    assert ready(client)[client.fileno()] & select.POLLHUP
    assert client.recv(9) == b"last" and client.recv(9) == b""
    client.close()
    with socket.socket(AF_UNIX) as client:
        fails(errno.EOPNOTSUPP, client.sendto, b"x", "\0nobody")
        assert ready(client)[client.fileno()] == select.POLLOUT | select.POLLHUP


def backlog():
    with socket.socket(AF_UNIX) as server:
        server.bind("\0backlog")
        server.listen(1)
        waiting = [socket.socket(AF_UNIX) for _ in range(3)]
        assert ready(server) == {}
        waiting[0].connect("\0backlog")
        assert ready(server) == {server.fileno(): select.POLLIN}
        waiting[1].connect("\0backlog")
        waiting[2].setblocking(False)
        fails(errno.EAGAIN, waiting[2].connect, "\0backlog")
        waiting[2].setblocking(True)
        # A blocked connect goes on once accept makes room.
        waiting[0].sendall(b"first")
        accepted = []
        thread = later(lambda: accepted.append(server.accept()[0]))
        waiting[2].connect("\0backlog")
        thread.join()
        assert accepted[0].recv(9) == b"first"
        accepted.append(server.accept()[0])
        server.setblocking(False)
        accepted.append(server.accept()[0])
        fails(errno.EAGAIN, server.accept)
        late = socket.socket(AF_UNIX)
        late.connect("\0backlog")
    # Nobody accepted this one.
    fails(errno.ECONNRESET, late.recv, 1)
    for s in [late, *waiting, *accepted]:
        s.close()


def datagrams():
    with socket.socket(AF_UNIX, SOCK_DGRAM) as a, socket.socket(AF_UNIX, SOCK_DGRAM) as b, \
            socket.socket(AF_UNIX, SOCK_DGRAM) as c:
        a.bind("a.dgram")
        b.bind("\0b")
        b.sendto(b"one", "a.dgram")
        b.sendto(b"", "a.dgram")
        c.sendto(b"three", "a.dgram")
        assert a.recvfrom(9) == (b"one", b"\0b")
        assert a.recvfrom(9) == (b"", b"\0b")
        data, _, flags, address = a.recvmsg(2)
        assert (data, flags, address) == (b"th", socket.MSG_TRUNC, None)
        fails(errno.ENOTCONN, c.send, b"x")
        fails(errno.ECONNREFUSED, c.sendto, b"x", "\0nobody")
        fails(errno.EMSGSIZE, c.sendto, b"x" * 70_000, "a.dgram")
        # A connected one hears only from its peer.
        a.connect("\0b")
        assert a.getpeername() == b"\0b"
        fails(errno.EPERM, c.sendto, b"x", "a.dgram")
        b.sendto(b"mine", "a.dgram")
        assert a.recv(9) == b"mine"
        # A full queue holds senders up until it is read.
        c.connect("\0b")
        c.setblocking(False)
        sent = 0
        while True:
            try:
                sent += c.send(b"z" * 8000) // 8000
            except BlockingIOError:
                break
        assert sent >= 6 and c.fileno() not in ready(c)
        c.setblocking(True)
        thread = later(b.recv, 8000)
        c.send(b"z" * 8000)
        thread.join()
        for _ in range(sent):
            assert len(b.recv(9000)) == 8000
        b.close()
        fails(errno.ECONNREFUSED, c.send, b"x")
        fails(errno.ENOTCONN, c.send, b"x")


def packets():
    client, server = connected(SOCK_SEQPACKET)
    with client, server:
        client.send(b"one")
        client.send(b"three")
        assert server.recv(9) == b"one"
        assert server.recvmsg(2)[::2] == (b"th", socket.MSG_TRUNC)
        client.close()
        assert server.recv(9) == b""
        fails(errno.EPIPE, server.send, b"x")


def credentials():
    ids = (5, 7) if DISPATCHED else (0, 0)
    with socket.socket(AF_UNIX) as server:
        server.bind("\0creds")
        server.listen()
        child = os.fork()
        if child == 0:
            if DISPATCHED:  # Nothing else changes IDs.
                os.setgid(7)
                os.setuid(5)
            with socket.socket(AF_UNIX) as client:
                client.connect("\0creds")
                own = struct.pack("3i", os.getpid(), *ids)
                client.sendmsg([b"me"], [(SOL_SOCKET, SCM_CREDENTIALS, own)])
                false = struct.pack("3i", os.getpid(), 0, 7)
                if DISPATCHED:
                    fails(errno.EPERM, client.sendmsg, [b"root"], [(SOL_SOCKET, SCM_CREDENTIALS, false)])
                assert struct.unpack("3i", client.getsockopt(SOL_SOCKET, SO_PEERCRED, 12)) == (os.getppid(), 0, 0)
                client.recv(1)
            os._exit(0)
        accepted = server.accept()[0]
        with accepted:
            assert struct.unpack("3i", accepted.getsockopt(SOL_SOCKET, SO_PEERCRED, 12)) == (child, *ids)
            accepted.setsockopt(SOL_SOCKET, SO_PASSCRED, 1)
            data, control, _, _ = accepted.recvmsg(9, 64)
            assert data == b"me"
            assert [struct.unpack("3i", d) for _, t, d in control if t == SCM_CREDENTIALS] == [(child, *ids)]
            accepted.send(b"x")
        assert os.waitpid(child, 0)[1] == 0
    # Asking for credentials is enough to get them, message by message.
    one, two = socket.socketpair(AF_UNIX, SOCK_DGRAM)
    with one, two:
        two.setsockopt(SOL_SOCKET, SO_PASSCRED, 1)
        one.send(b"a")
        one.send(b"b")
        for letter in b"ab":
            data, control, _, _ = two.recvmsg(9, 64)
            assert data[0] == letter and struct.unpack("3i", control[0][2]) == (os.getpid(), 0, 0)
    # Bytes of two processes on one stream stay apart.
    one, two = socket.socketpair()
    with one, two:
        two.setsockopt(SOL_SOCKET, SO_PASSCRED, 1)
        one.send(b"parent")
        child = os.fork()
        if child == 0:
            one.send(b"child")
            os._exit(0)
        os.waitpid(child, 0)
        for text, pid in ((b"parent", os.getpid()), (b"child", child)):
            data, control, _, _ = two.recvmsg(99, 64)
            assert data == text and struct.unpack("3i", control[0][2])[0] == pid


def rights():
    for kind in SOCK_STREAM, SOCK_DGRAM, SOCK_SEQPACKET:
        one, two = socket.socketpair(AF_UNIX, kind)
        with one, two:
            # A pipe, an eventfd, a file and a TCP socket outlive their sender's
            # descriptors.
            reader, writer = os.pipe()
            counter = os.eventfd(5)
            with open("passed", "w+") as file, socket.create_server(("127.0.0.1", 0)) as listener:
                file.write("contents")
                file.flush()
                port = listener.getsockname()[1]
                socket.send_fds(one, [b"take"], [writer, counter, file.fileno(), listener.fileno()])
            os.close(writer)
            os.close(counter)
            data, fds, flags, _ = receive(two, 9, 4, MSG_CMSG_CLOEXEC)
            assert data == b"take" and len(fds) == 4 and flags & ~MSG_CMSG_CLOEXEC == 0
            assert all(fcntl.fcntl(fd, fcntl.F_GETFD) == fcntl.FD_CLOEXEC for fd in fds)
            os.write(fds[0], b"via")
            assert os.read(reader, 9) == b"via" and os.eventfd_read(fds[1]) == 5
            assert os.pread(fds[2], 99, 0) == b"contents"
            with socket.socket(fileno=fds[3]) as listener, socket.create_connection(("127.0.0.1", port)):
                listener.accept()[0].close()
            for fd in fds[:3]:
                os.close(fd)
            assert os.read(reader, 9) == b""  # No writer is left.
            # Too little room drops the rest, and none drops them all.
            reader2, writer2 = os.pipe()
            for room, kept in ((1, 1), (0, 0)):
                socket.send_fds(one, [b"x"], [writer2, writer2])
                data, control, flags, _ = two.recvmsg(9, socket.CMSG_LEN(4 * room) if room else 0)
                assert flags & socket.MSG_CTRUNC
                fds = array.array("i", b"".join(d for _, t, d in control))
                assert len(fds) == kept
                for fd in fds:
                    os.close(fd)
            # So does a plain read, and closing with some still on their way.
            socket.send_fds(one, [b"x"], [writer2])
            assert two.recv(9) == b"x"
            socket.send_fds(one, [b"x"], [writer2])
            os.close(writer2)
            assert not select.select([reader2], [], [], 0)[0]
        assert os.read(reader2, 1) == b""
        os.close(reader)
        os.close(reader2)
    one, two = socket.socketpair()
    with one, two:
        fails(errno.EBADF, socket.send_fds, one, [b"x"], [999])
        fails(errno.EINVAL, socket.send_fds, one, [b"x"], [0] * 254)
        # Reads stop after bytes that came with files, so each message's
        # files come with its bytes.
        one.send(b"plain")
        socket.send_fds(one, [b"first"], [0])
        socket.send_fds(one, [b"second"], [1, 2])
        one.send(b"rest")
        for text, count in ((b"plainfirst", 1), (b"second", 2), (b"rest", 0)):
            data, fds, _, _ = receive(two, 99, 4)
            assert (data, len(fds)) == (text, count), (data, fds)
            for fd in fds:
                os.close(fd)
        # Peeking makes descriptors too, and leaves the message's.
        socket.send_fds(one, [b"peek"], [0])
        for flag in (socket.MSG_PEEK, 0):
            data, fds, _, _ = receive(two, 99, 4, flag)
            assert data == b"peek" and len(fds) == 1
            os.close(fds[0])
        # A blocked receiver in another process, with the most one message takes.
        child = os.fork()
        if child == 0:
            fds = receive(two, 9, 253)[1]
            os._exit(len(fds) % 251)
        time.sleep(0.02)
        socket.send_fds(one, [b"x"], [0] * 253)
        assert os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]) == 2


def unreachable():
    """Sockets in messages that only they could receive are released."""
    for _ in range(600):
        one, two = socket.socketpair()
        socket.send_fds(one, [b"x"], [one.fileno(), two.fileno()])
        one.close()
        two.close()
        # Two pairs, each on its way through the other.
        (a, b), (c, d) = socket.socketpair(), socket.socketpair()
        socket.send_fds(a, [b"x"], [c.fileno(), d.fileno()])
        socket.send_fds(c, [b"x"], [a.fileno(), b.fileno()])
        for s in a, b, c, d:
            s.close()
    # One that a descriptor leads to stays.
    one, two = socket.socketpair()
    three, four = socket.socketpair()
    with one, two, three:
        socket.send_fds(one, [b"x"], [four.fileno()])
        four.close()
        three.send(b"kept")
        with socket.socket(fileno=receive(two, 9, 1)[1][0]) as four:
            assert four.recv(9) == b"kept"


def many():
    """Idle connections hold no buffers, so there can be many."""
    with socket.socket(AF_UNIX) as server:
        server.bind("\0many")
        server.listen(1000)
        # Half of the descriptors a process may have.
        pairs = []
        for _ in range(400):
            client = socket.socket(AF_UNIX)
            client.connect("\0many")
            pairs.append((client, server.accept()[0]))
        for client, accepted in pairs:
            client.send(b"ping")
            assert accepted.recv(9) == b"ping"
        # Memory for bytes nobody reads runs out, and comes back.
        block, sent = b"m" * 65536, []
        for client, _ in pairs:
            client.setblocking(False)
            try:
                sent.append(client.send(block))
            except BlockingIOError:
                sent.append(0)
        assert 100 < sum(n > 0 for n in sent) < 400
        starved = pairs[-1][0]
        assert starved.fileno() not in ready(starved)
        with select.epoll() as epoll:
            epoll.register(starved, select.EPOLLOUT | select.EPOLLET)
            assert epoll.poll(0) == []
            for (_, accepted), n in zip(pairs, sent):
                while n:
                    n -= len(accepted.recv(1 << 20))
            assert epoll.poll(0) == [(starved.fileno(), select.EPOLLOUT)]
        for pair in pairs:
            for s in pair:
                s.close()


def interrupted():
    one, two = socket.socketpair()
    hits = []
    signal.signal(signal.SIGUSR1, lambda *_: (hits.append(1), one.send(b"after")))
    with one, two, socket.socket(AF_UNIX) as server:
        later(os.kill, os.getpid(), signal.SIGUSR1)
        assert two.recv(9) == b"after" and hits
        server.bind("\0signal")
        server.listen()
        client = socket.socket(AF_UNIX)
        signal.signal(signal.SIGUSR1, lambda *_: client.connect("\0signal"))
        later(os.kill, os.getpid(), signal.SIGUSR1)
        server.accept()[0].close()
        client.close()


def permissions():
    os.chmod(".", 0o777)
    with socket.socket(AF_UNIX) as server:
        server.bind("private.sock")
        server.listen()
        os.chmod("private.sock", 0o700)
        child = os.fork()
        if child == 0:
            os.setuid(5)
            with socket.socket(AF_UNIX) as client:
                fails(errno.EACCES, client.connect, "private.sock")
            os.mkdir("own", 0o500)
            with socket.socket(AF_UNIX) as server:
                fails(errno.EACCES, server.bind, "own/new.sock")
            os._exit(0)
        assert os.waitpid(child, 0)[1] == 0


def loops():
    async def echo(reader, writer):
        while data := await reader.read(1 << 16):
            writer.write(data)
            await writer.drain()
        writer.close()

    async def client(k):
        reader, writer = await asyncio.open_unix_connection("loop.sock")
        data = bytes([k]) * 200_000
        writer.write(data)
        writer.write_eof()
        assert await reader.read() == data
        writer.close()
        await writer.wait_closed()

    async def main():
        server = await asyncio.start_unix_server(echo, "loop.sock")
        async with server:
            await asyncio.gather(*(client(k) for k in range(20)))

    asyncio.run(main())


DISPATCHED = os.path.exists("/proc/net/unix")


def main():
    os.chdir(tempfile.mkdtemp(dir="/tmp"))
    for test in (eventfds, paths, abstract, streams, backlog, datagrams, packets, credentials, rights,
                 unreachable, many, interrupted, *([permissions] if DISPATCHED else []), loops):
        if test.__name__ in sys.argv[1:] or not sys.argv[1:]:
            try:
                test()
            except BaseException:
                print("failed in", test.__name__, flush=True)
                raise
            gc.collect()
    print("unix checks passed")


main()
