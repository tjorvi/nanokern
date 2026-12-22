# The kernel repeats the VFS's "no such file" and "not a symlink" by itself
# (kernel/chain/answers.rs). Each check first asks often enough for that,
# changes something, and expects the very next answer to be the new one.
import ctypes
import errno
import glob
import mmap
import os
import re
import signal
import sys
import threading
import time
import traceback

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
AT_FDCWD = -100
NS = 0x20000


def call(number, *args):
    result = libc.syscall(number, *(ctypes.c_long(a) if isinstance(a, int) else a for a in args))
    return -ctypes.get_errno() if result < 0 else result


buffer = ctypes.create_string_buffer(256)
def link(path): return call(78, AT_FDCWD, path.encode(), buffer, 256)
def stat(path): return call(79, AT_FDCWD, path.encode(), buffer, 0)
def access(path): return call(48, AT_FDCWD, path.encode(), 0)
def opened(path, flags=os.O_RDONLY):
    fd = call(56, AT_FDCWD, path.encode(), flags, 0o600)
    if fd >= 0: os.close(fd)
    return min(fd, 0)
ASK = (link, stat, access, opened)


def expect(path, error, asks=ASK):
    for ask in asks:
        for _ in range(3):
            got = ask(path)
            assert got == -error, f"{ask.__name__} {path}: {got}, not {-error}"


def missing(path): expect(path, errno.ENOENT)
def plain(path):
    # Asked in both orders, as each may be the first after a change.
    assert link(path) == -errno.EINVAL
    expect(path, 0, ASK[1:])
    expect(path, errno.EINVAL, (link,))


def child(work):
    sys.stdout.flush()
    pid = os.fork()
    if pid == 0:
        status = 1
        try:
            work()
            status = 0
        except BaseException:
            traceback.print_exc()
        finally:
            sys.stdout.flush()
            os._exit(status)
    return pid


def join(pid): assert os.waitpid(pid, 0)[1] == 0


def names(at):
    a, b, d = f"{at}/a", f"{at}/b", f"{at}/d"
    missing(a)
    open(a, "w").close()
    plain(a)
    missing(b)
    os.rename(a, b)
    missing(a)
    plain(b)
    os.symlink(b, a)
    assert link(a) == len(b)
    expect(a, 0, ASK[1:])
    os.unlink(b)
    expect(a, errno.ENOENT, ASK[1:])
    os.unlink(a)
    missing(a)
    open(b, "w").close()
    plain(b)
    os.link(b, a)
    plain(a)
    # A file, then a symlink, in the place of another.
    os.symlink("nowhere", f"{at}/s")
    os.rename(f"{at}/s", a)
    assert link(a) == 7
    os.unlink(a)
    # What is under a file or a directory that comes, moves and goes.
    expect(f"{b}/x", errno.ENOTDIR)
    missing(f"{d}/x")
    os.mkdir(d)
    missing(f"{d}/x")
    open(f"{d}/x", "w").close()
    plain(f"{d}/x")
    missing(f"{at}/e/x")
    os.rename(d, f"{at}/e")
    missing(f"{d}/x")
    plain(f"{at}/e/x")
    os.symlink("e", d)
    plain(f"{d}/x")
    os.unlink(d)
    missing(f"{d}/x")
    os.unlink(f"{at}/e/x")
    os.rmdir(f"{at}/e")
    missing(f"{at}/e/x")
    os.unlink(b)
    missing(b)


def arguments(at):
    # Creating is never answered from memory, nor another size or mode.
    path = f"{at}/made"
    missing(path)
    assert opened(path, os.O_RDWR | os.O_CREAT | os.O_EXCL) == 0
    assert opened(path, os.O_RDWR | os.O_CREAT | os.O_EXCL) == -errno.EEXIST
    os.unlink(path)
    os.symlink("x" * 20, path)
    for _ in range(3): assert call(78, AT_FDCWD, path.encode(), buffer, 0) == -errno.EINVAL
    assert call(78, AT_FDCWD, path.encode(), buffer, 5) == 5
    assert link(path) == 20
    for _ in range(3): assert stat(path) == -errno.ENOENT
    assert call(79, AT_FDCWD, path.encode(), buffer, 0x100) == 0
    os.unlink(path)
    # Bytes after the end, long names and names that end at a page's edge.
    page = mmap.mmap(-1, 2 * mmap.PAGESIZE)
    at_page = ctypes.addressof(ctypes.c_char.from_buffer(page))
    for n in (1, 7, 8, 40, 86, 87, 88, 89, 200):
        name = (f"{at}/" + "n" * 250)[:len(at) + 1 + n].encode()
        for start in (0, 3, mmap.PAGESIZE - len(name) - 1, mmap.PAGESIZE - len(name) // 2):
            page[:] = b"z" * len(page)
            page[start:start + len(name) + 1] = name + b"\0"
            for _ in range(3): assert call(79, AT_FDCWD, at_page + start, buffer, 0) == -errno.ENOENT
            open(name, "w").close()
            assert call(79, AT_FDCWD, at_page + start, buffer, 0) == 0
            os.unlink(name)
            assert call(79, AT_FDCWD, at_page + start, buffer, 0) == -errno.ENOENT
    for _ in range(3): assert call(79, AT_FDCWD, 16, buffer, 0) == -errno.EFAULT


def mounts(at):
    def inside():
        point = f"{at}/mount"
        assert call(97, NS) == 0
        missing(f"{point}/x")
        assert call(40, b"none", point.encode(), b"tmpfs", 0, None) == 0
        missing(f"{point}/x")
        open(f"{point}/x", "w").close()
        plain(f"{point}/x")
        os.write(ready[1], b"1")
        os.read(go[0], 1)
        plain(f"{point}/x")
        assert call(39, point.encode(), 0) == 0
        missing(f"{point}/x")
        # What is under a mount point is hidden, and then not.
        open(f"{point}/under", "w").close()
        plain(f"{point}/under")
        assert call(40, b"none", point.encode(), b"tmpfs", 0, None) == 0
        missing(f"{point}/under")
        assert call(39, point.encode(), 2) == 0
        plain(f"{point}/under")
        os.unlink(f"{point}/under")
    os.mkdir(f"{at}/mount")
    # The other namespace's file is not in this one, and stays so.
    ready, go = os.pipe(), os.pipe()
    missing(f"{at}/mount/x")
    pid = child(inside)
    os.read(ready[0], 1)
    missing(f"{at}/mount/x")
    os.write(go[1], b"1")
    missing(f"{at}/mount/x")
    join(pid)
    os.rmdir(f"{at}/mount")


def roots(at):
    os.makedirs(f"{at}/root/{at}")
    open(f"{at}/root/only", "w").close()
    open(f"{at}/outside", "w").close()
    def inside():
        missing("/only")
        plain(f"{at}/outside")
        os.chroot(f"{at}/root")
        plain("/only")
        missing(f"{at}/outside")
    for _ in range(2):
        missing("/only")
        join(child(inside))
        missing("/only")
        plain(f"{at}/outside")
    os.unlink(f"{at}/root/only")
    os.unlink(f"{at}/outside")
    os.removedirs(f"{at}/root/{at}")
    os.makedirs(at, exist_ok=True)


def users(at):
    shut = f"{at}/shut"
    os.mkdir(shut, 0o700)
    missing(f"{shut}/x")
    def inside():
        missing(f"{shut}/x")
        os.setresuid(1000, 1000, 0)
        expect(f"{shut}/x", errno.EACCES)
        os.setresuid(0, 0, 0)
        missing(f"{shut}/x")
        os.setuid(1000)
        expect(f"{shut}/x", errno.EACCES)
    join(child(inside))
    missing(f"{shut}/x")
    os.rmdir(shut)


def filtered(at):
    # A filter still sees a call the kernel could answer by itself.
    class Filter(ctypes.Structure):
        _fields_ = [("n", ctypes.c_ushort), ("code", ctypes.c_void_p)]
    def inside():
        missing(f"{at}/no")
        code = b"".join(c.to_bytes(2, "little") + bytes([t, f]) + k.to_bytes(4, "little") for c, t, f, k in (
            (0x20, 0, 0, 0), (0x15, 0, 1, 78), (6, 0, 0, 0x50000 | errno.EXDEV), (6, 0, 0, 0x7fff0000)))
        kept = ctypes.create_string_buffer(code)
        assert call(167, 38, 1, 0, 0, 0) == 0
        assert call(277, 1, 0, ctypes.byref(Filter(4, ctypes.addressof(kept)))) == 0
        expect(f"{at}/no", errno.EXDEV, (link,))
        expect(f"{at}/no", errno.ENOENT, ASK[1:])
    join(child(inside))


def others(at):
    """Several processes ask while another makes and removes the file: once
    a pipe says that it is there, or gone, no one may think otherwise."""
    path = f"{at}/shared"
    def asks(told, answer):
        while state := os.read(told, 1):
            for ask in (stat, access, link):
                got = ask(path)
                want = (-errno.EINVAL if ask is link else 0) if state == b"+" else -errno.ENOENT
                assert got == want, (ask.__name__, state, got)
            for _ in range(5): ask(path)
            os.write(answer, b".")
    tell, answers = [os.pipe() for _ in range(4)], os.pipe()
    pids = []
    for told, _ in tell:
        def work(told=told):
            for _, end in tell: os.close(end)
            asks(told, answers[1])
        pids.append(child(work))
    for i in range(300):
        for state in (b"+", b"-"):
            open(path, "w").close() if state == b"+" else os.unlink(path)
            for _, end in tell: os.write(end, state)
            got = 0
            while got < 4: got += len(os.read(answers[0], 4))
    for _, end in tell: os.close(end)
    for pid in pids: join(pid)


def threads(at):
    # Threads of one process, one of which loops over a single answer: it
    # still gets signals, and shares the CPUs.
    path, caught = f"{at}/thread", []
    signal.signal(signal.SIGALRM, lambda *_: caught.append(1))
    signal.setitimer(signal.ITIMER_REAL, 0.05)
    end = time.monotonic() + 5
    while not caught: assert stat(path) == -errno.ENOENT and time.monotonic() < end
    seen = threading.Event()
    def wait():
        while stat(path): pass
        seen.set()
    waiter = threading.Thread(target=wait)
    waiter.start()
    time.sleep(0.02)
    open(path, "w").close()
    assert seen.wait(5)
    waiter.join()
    os.unlink(path)


def image():
    """The path itself in a page of the image, which the kernel reads in the
    caller's address space and the VFS in its own: at the same address. Two
    translations of it in one CPU's TLB would end the VM."""
    libc.mmap.restype = ctypes.c_void_p
    for library in glob.glob("/usr/lib/*.so*") + glob.glob("/lib/*.so*"):
        with open(library, "rb") as f: data = f.read()
        found = next((m for m in re.finditer(rb"/[a-z][a-z0-9/._-]{6,60}\0", data)
                      if not os.path.lexists(m[0][:-1]) and m.start() % 16384 < 16000), None)
        if found: break
    fd = os.open(library, os.O_RDONLY)
    base = libc.mmap(None, ctypes.c_size_t(len(data)), 1, 2, fd, ctypes.c_long(0))
    os.close(fd)
    def work():
        for _ in range(20000):
            assert call(56, AT_FDCWD, base + found.start(), 0, 0) == -errno.ENOENT
    for pid in [child(work) for _ in range(4)]: join(pid)


places = ["/tmp"]
if os.access("/", os.W_OK):
    os.makedirs("/work", exist_ok=True)
    places.append("/work")
for place in places:
    for check in (names, arguments, mounts, roots, users, filtered, others, threads): check(place)
image()
print("lookup checks passed")
