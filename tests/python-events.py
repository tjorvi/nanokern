# timerfd, epoll instances inside others, sendmmsg and recvmmsg, inotify with
# all of them, named pipes and the owners of unnamed ones.
import ctypes
import errno
import os
import select
import signal
import socket
import stat
import struct
import threading
import time

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long


def call(number, *args):
    result = libc.syscall(number, *(ctypes.c_long(a) if isinstance(a, int) else a for a in args))
    if result < 0:
        raise OSError(ctypes.get_errno(), f"syscall {number}")
    return result


def fails(code, work, *args):
    try:
        work(*args)
    except OSError as error:
        assert error.errno == code, error
    else:
        raise AssertionError(f"{args} did not fail")


def spec(seconds):
    ns = round(seconds * 1e9)
    return struct.pack("<2q", ns // 10**9, ns % 10**9)


def settime(fd, value, interval=0, flags=0):
    old = ctypes.create_string_buffer(32)
    call(86, fd, flags, spec(interval) + spec(value), old)
    return struct.unpack("<4q", old.raw)


def expirations(fd): return struct.unpack("<Q", os.read(fd, 8))[0]


# A timer blocks a read until it goes off, and counts how often it did.
fd = call(85, 1, 0)
if os.path.exists("/proc/self"):
    assert os.readlink(f"/proc/self/fd/{fd}") == "anon_inode:[timerfd]"
start = time.monotonic()
settime(fd, 0.1)
assert expirations(fd) == 1 and 0.09 < time.monotonic() - start < 1
os.set_blocking(fd, False)
fails(errno.EAGAIN, os.read, fd, 8)
fails(errno.EINVAL, os.read, fd, 4)
settime(fd, 0.05, 0.05)
time.sleep(0.28)
assert 4 <= expirations(fd) <= 12
old = settime(fd, 0)
assert old[0:2] == (0, 50000000) and old[2] == 0 and 0 < old[3] <= 50000000, old
time.sleep(0.06)
fails(errno.EAGAIN, os.read, fd, 8)
settime(fd, time.monotonic() + 0.05, flags=1)
assert select.select([fd], [], [], 5)[0] and expirations(fd) == 1
wall = call(85, 0, 0o4000)
settime(wall, time.time() + 0.05, flags=1)
assert select.select([wall], [], [], 5)[0] and expirations(wall) == 1
settime(wall, time.time() - 5, flags=1)
assert expirations(wall) == 1
current = ctypes.create_string_buffer(32)
settime(fd, 100)
call(87, fd, current)
assert struct.unpack("<4q", current.raw)[2] == 99
fails(errno.EINVAL, call, 85, 77, 0)
settime(fd, 0)

# One set while another thread waits wakes it, and only its own time ends
# a wait that has one.
poll = select.epoll()
fails(errno.EINVAL, call, 86, poll.fileno(), 0, spec(0) * 2, 0)
poll.register(fd, select.EPOLLIN)
got = []
thread = threading.Thread(target=lambda: got.append((poll.poll(10), time.monotonic())))
thread.start()
time.sleep(0.1)
start = time.monotonic()
settime(fd, 0.1)
thread.join()
assert got[0][0] == [(fd, select.EPOLLIN)] and got[0][1] - start < 2, got
expirations(fd)
settime(wall, 0.02, 0.02)
start = time.monotonic()
assert poll.poll(0.3) == [] and 0.29 < time.monotonic() - start < 2
settime(wall, 0)

# An instance inside another shows there when something in it is ready.
outer = select.epoll()
outer.register(poll.fileno(), select.EPOLLIN)
assert outer.poll(0) == []
settime(fd, 0.05)
assert outer.poll(5) == [(poll.fileno(), select.EPOLLIN)]
expirations(fd)
assert outer.poll(0) == []
edge = select.epoll()
edge.register(poll.fileno(), select.EPOLLIN | select.EPOLLET)
r, w = os.pipe()
poll.register(r, select.EPOLLIN)
os.write(w, b"a")
assert len(edge.poll(0)) == 1 and edge.poll(0) == []
os.write(w, b"b")
assert len(edge.poll(0)) == 1 and edge.poll(0) == []
fails(errno.ELOOP, poll.register, outer.fileno(), select.EPOLLIN)
fails(errno.EINVAL, poll.register, poll.fileno(), select.EPOLLIN)
chain = [select.epoll()]
for _ in range(5):
    chain.append(select.epoll())
    chain[-1].register(chain[-2].fileno(), select.EPOLLIN)
fails(errno.ELOOP, select.epoll().register, chain[-1].fileno(), select.EPOLLIN)

# Several messages in one call.
a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)


def messages(sizes):
    """An mmsghdr array over buffers of these sizes."""
    buffers = [ctypes.create_string_buffer(size) for size in sizes]
    vectors = (ctypes.c_uint64 * (2 * len(sizes)))()
    headers = ctypes.create_string_buffer(64 * len(sizes))
    for k, buffer in enumerate(buffers):
        vectors[2 * k], vectors[2 * k + 1] = ctypes.addressof(buffer), sizes[k]
        struct.pack_into("<2Q2Q", headers, 64 * k, 0, 0, ctypes.addressof(vectors) + 16 * k, 1)
    return headers, buffers, vectors


def lengths(headers, n): return [struct.unpack_from("<I", headers, 64 * k + 56)[0] for k in range(n)]


out, buffers, keep = messages([1, 5, 3])
for buffer, text in zip(buffers, (b"x", b"hello", b"abc")):
    buffer.raw = text
assert call(269, a.fileno(), out, 3, 0) == 3 and lengths(out, 3) == [1, 5, 3]
into, buffers, keep2 = messages([10] * 4)
assert call(243, b.fileno(), into, 4, 0x10000, 0) == 3 and lengths(into, 3) == [1, 5, 3]
assert [buffer.value for buffer in buffers[:3]] == [b"x", b"hello", b"abc"]
fails(errno.EAGAIN, call, 243, b.fileno(), into, 4, 0x40, 0)
fails(errno.ENOTSOCK, call, 269, r, out, 1, 0)

# inotify through poll, select and epoll, as Go's file watchers use it.
folder = "/tmp/watched"
os.mkdir(folder)
watch = call(26, 0o4000)
assert call(27, watch, folder.encode(), 0x100 | 0x200) == 1
level, edge, poller = select.epoll(), select.epoll(), select.poll()
level.register(watch, select.EPOLLIN)
edge.register(watch, select.EPOLLIN | select.EPOLLET)
poller.register(watch, select.POLLIN)
fails(errno.EAGAIN, os.read, watch, 4096)
assert not level.poll(0) and not edge.poll(0) and not poller.poll(0)
assert not select.select([watch], [], [], 0)[0]


def touch():
    time.sleep(0.1)
    open(f"{folder}/file", "w").close()


for wait in (lambda: level.poll(5), lambda: edge.poll(5), lambda: poller.poll(5000),
             lambda: select.select([watch], [], [], 5)[0]):
    thread = threading.Thread(target=touch)
    thread.start()
    start = time.monotonic()
    assert wait(), "no event"
    assert time.monotonic() - start < 2
    thread.join()
    assert level.poll(0) and os.read(watch, 4096)[4:8] == struct.pack("<I", 0x100)
    edge.poll(0)
    assert not level.poll(0) and not edge.poll(0)
    os.unlink(f"{folder}/file")
    assert edge.poll(0) and not edge.poll(0)  # One edge, though it stays readable
    assert os.read(watch, 4096)[4:8] == struct.pack("<I", 0x200)
os.close(watch)
assert not level.poll(0)
again = call(26, 0o4000)
fails(errno.ENOENT, level.modify, again, select.EPOLLIN)  # The old interest is gone
os.close(again)
# Named pipes. Opening one end waits for the other.
class Hit(Exception):
    pass


def hit(*_):
    raise Hit


def later(work, *args):
    thread = threading.Thread(target=lambda: (time.sleep(0.1), work(*args)))
    thread.start()
    return thread


def writer(path, data):
    fd = os.open(path, os.O_WRONLY)
    os.write(fd, data)
    os.close(fd)


signal.signal(signal.SIGALRM, hit)
fifo = "/tmp/fifo"
os.mkfifo(fifo, 0o600)
start = time.monotonic()
thread = later(writer, fifo, b"hello")
r = os.open(fifo, os.O_RDONLY)
assert time.monotonic() - start > 0.08
assert os.read(r, 9) == b"hello" and os.read(r, 9) == b""
thread.join()
assert os.fstat(r).st_ino == os.stat(fifo).st_ino
if os.path.exists("/proc/self"):  # Not without the dispatcher
    assert os.readlink(f"/proc/self/fd/{r}") == fifo
os.fchmod(r, 0o640)
assert stat.S_IMODE(os.stat(fifo).st_mode) == 0o640
os.close(r)
got = []
thread = later(lambda: got.append(os.open(fifo, os.O_RDONLY)))
w = os.open(fifo, os.O_WRONLY)
thread.join()
os.write(w, b"x")
assert os.read(got[0], 5) == b"x"
os.close(w)
os.close(got[0])
fails(errno.ENXIO, os.open, fifo, os.O_WRONLY | os.O_NONBLOCK)
fails(errno.EINVAL, os.truncate, fifo, 0)
# Only a writer that was there can hang up.
r = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
p = select.poll()
p.register(r, select.POLLIN)
assert p.poll(0) == []
w = os.open(fifo, os.O_WRONLY | os.O_NONBLOCK)
fails(errno.EAGAIN, os.read, r, 1)
os.write(w, b"z")
assert p.poll(0) == [(r, select.POLLIN)] and os.read(r, 1) == b"z"
os.close(w)
assert p.poll(0) == [(r, select.POLLHUP)]
os.close(r)
# As runc starts a container: through a descriptor, the name gone.
fd = os.open(fifo, os.O_PATH)
os.unlink(fifo)
thread = later(writer, f"/proc/self/fd/{fd}", b"0")
r = os.open(f"/proc/self/fd/{fd}", os.O_RDONLY)
assert os.read(r, 9) == b"0"
thread.join()
os.close(fd)
# A signal ends the wait and leaves no end open.
os.mkfifo(fifo)
before = os.dup(r)
os.close(before)
thread = later(signal.pthread_kill, threading.get_ident(), signal.SIGALRM)
try:
    os.open(fifo, os.O_RDONLY)
except Hit:
    pass
else:
    raise AssertionError("opened alone")
thread.join()
assert os.dup(r) == before  # The lowest free one
os.close(before)
fails(errno.ENXIO, os.open, fifo, os.O_WRONLY | os.O_NONBLOCK)
os.unlink(fifo)

# An unnamed pipe has an owner and a mode too, the same at both ends.
r, w = os.pipe()
os.fchown(r, 12, 34)
os.fchmod(w, 0o620)
for fd in (r, w):
    info = os.fstat(fd)
    assert (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) == (12, 34, 0o620), info
print("events checks passed")
