# Namespaces, PID numbering, orphans and parent-death signals under the guest
# dispatcher. Each check runs in a child, which keeps its changes to itself.
import ctypes
import errno
import os
import signal
import socket
import sys
import threading
import time
import traceback

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
NS, UTS, IPC, USER, PID, NET, CGROUP = (
    0x20000, 0x4000000, 0x8000000, 0x10000000, 0x20000000, 0x40000000, 0x2000000)
PARENT, CHLD = 0x8000, 17
BIND, REC, PRIVATE = 4096, 16384, 1 << 18


def call(number, *args):
    result = libc.syscall(number, *(ctypes.c_long(a) if isinstance(a, int) else a for a in args))
    if result < 0:
        raise OSError(ctypes.get_errno(), f"syscall {number}")
    return result


def unshare(flags): call(97, flags)
def setns(fd, kind=0): call(268, fd, kind)
def mount(source, target, kind=None, flags=0, data=None):
    call(40, source.encode(), target.encode(), kind and kind.encode(), flags, data and data.encode())


def fails(error, work, *args):
    try:
        work(*args)
    except OSError as caught:
        assert caught.errno == error, caught
    else:
        raise AssertionError(f"{work} did not fail")


def clone(flags, work):
    """The child's number here. It exits with 0 if `work` goes well."""
    sys.stdout.flush()
    pid = call(220, flags | CHLD, 0, 0, 0, 0)
    if pid == 0:
        status = 1
        try:
            status = work() or 0
        except BaseException:
            traceback.print_exc()
        finally:
            sys.stdout.flush()
            os._exit(status)
    return pid


def wait(pid, status=0):
    got = os.waitpid(pid, 0)
    assert got == (pid, status << 8), (got, pid, status)


def run(work, flags=0): wait(clone(flags, work))


class Pipe:
    """Words between processes."""

    def __init__(self): self.r, self.w = os.pipe()
    def put(self, word=0): os.write(self.w, b"%d\n" % word)

    def get(self):
        data = b""
        while not data.endswith(b"\n"):
            piece = os.read(self.r, 1)
            assert piece, "nobody left to write"
            data += piece
        return int(data)


def label(kind, pid="self"): return os.readlink(f"/proc/{pid}/ns/{kind}")


def targets():
    # What is mounted on must exist, on the dispatcher's file systems too:
    # runc hides files of /proc that are not there, and relies on the error.
    call(97, NS)
    open("/tmp/plain", "w").close()
    for path in ("/proc/no-such", "/sys/no-such", "/tmp/no-such"):
        fails(errno.ENOENT, mount, "/dev/null", path, None, BIND)
        fails(errno.ENOENT, mount, "tmpfs", path, "tmpfs")
    for path in ("/proc/version", "/tmp/plain"):
        fails(errno.ENOTDIR, mount, "tmpfs", path, "tmpfs")
        mount("/dev/null", path, None, BIND)
        with open(path) as f:
            assert f.read() == ""
        fails(errno.ENOTDIR, mount, "tmpfs", path, "tmpfs")
    mount("tmpfs", "/proc/sys", "tmpfs")
    assert os.listdir("/proc/sys") == []


def mounts():
    before = label("mnt")
    os.makedirs("/tmp/a", exist_ok=True)

    def inside():
        assert label("mnt") != before
        mount("none", "/", None, REC | PRIVATE)
        mount("tmpfs", "/tmp/a", "tmpfs")
        open("/tmp/a/secret", "w").close()
        ready.put()
        assert go.get() == 1
        return 0

    for way in ("clone", "unshare"):
        ready, go = Pipe(), Pipe()
        if way == "clone":
            pid = clone(NS, inside)
        else:
            pid = clone(0, lambda: (unshare(NS), inside())[1])
        ready.get()
        assert os.listdir("/tmp/a") == []
        there = os.open(f"/proc/{pid}/ns/mnt", os.O_RDONLY)
        assert os.readlink(f"/proc/self/fd/{there}") == label("mnt", pid) != before
        home = os.open("/proc/self/ns/mnt", os.O_RDONLY)
        os.chdir("/tmp")
        setns(there, NS)
        assert os.getcwd() == "/" and os.listdir("/tmp/a") == ["secret"]
        setns(home)
        assert os.listdir("/tmp/a") == [] and label("mnt") == before
        fails(errno.EINVAL, setns, there, UTS)
        go.put(1)
        wait(pid)
        os.close(there), os.close(home)
    fails(errno.EBADF, setns, 1000)
    fails(errno.EINVAL, setns, os.open("/tmp", os.O_RDONLY))


def threads():
    # A thread that unshares its mounts keeps the process's descriptors.
    before, found = label("mnt"), {}
    begun, checked = threading.Event(), threading.Event()
    os.makedirs("/tmp/t", exist_ok=True)

    def work():
        try:
            unshare(NS)
            os.chdir("/tmp")
            mount("tmpfs", "/tmp/t", "tmpfs")
            open("/tmp/t/own", "w").close()
            found["mine"] = os.readlink("/proc/thread-self/ns/mnt")
            found["list"] = os.listdir("t")
            # A child starts where the thread that forked it is.
            found["child"] = subprocess_list("/tmp/t")
            begun.set()
            checked.wait()
        except BaseException as error:
            found["error"] = error
            begun.set()

    def subprocess_list(path):
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.write(w, " ".join([os.getcwd(), *os.listdir(path)]).encode())
            os._exit(0)
        os.waitpid(pid, 0)
        return os.read(r, 100).decode()

    os.chdir("/")
    thread = threading.Thread(target=work)
    thread.start()
    begun.wait()
    assert "error" not in found, found["error"]
    assert found["mine"] != before and found["list"] == ["own"] and found["child"] == "/tmp own", found
    assert label("mnt") == before and os.listdir("/tmp/t") == [] and os.getcwd() == "/"
    checked.set()
    thread.join()


def root():
    def inside():
        mount("none", "/", None, REC | PRIVATE)
        os.makedirs("/tmp/root", exist_ok=True)
        mount("tmpfs", "/tmp/root", "tmpfs")
        for name in ("old", "proc", "lib", "usr"):
            os.mkdir("/tmp/root/" + name)
        mount("proc", "/tmp/root/proc", "proc")
        call(41, b"/tmp/root", b"/tmp/root/old")
        os.chdir("/")
        assert sorted(os.listdir("/")) == ["lib", "old", "proc", "usr"], os.listdir("/")
        assert "usr" in os.listdir("/old") and os.getpid() == 1
        call(39, b"/old", 2)
        assert os.listdir("/old") == []
        assert sorted(int(n) for n in os.listdir("/proc") if n.isdigit()) == [1]
        assert os.readlink("/proc/self") == "1"
        status = dict(line.split(":\t", 1) for line in open("/proc/1/status").read().splitlines() if ":\t" in line)
        assert (status["Pid"], status["PPid"]) == ("1", "0"), status
        names = [line.split()[4] for line in open("/proc/self/mountinfo")]
        assert "/proc" in names and not any(n.startswith("/old") for n in names), names

    run(inside, NS | PID)
    assert "old" not in os.listdir("/")


def names():
    here = os.uname().nodename

    def managed():
        socket.sethostname("box")
        assert os.uname().nodename == "box"
        assert open("/proc/sys/kernel/hostname").read() == "box\n"
        home = os.open("/proc/self/ns/uts", os.O_RDONLY)
        unshare(UTS)
        socket.sethostname("other")
        assert os.uname().nodename == "other"
        setns(home, UTS)
        assert os.uname().nodename == "box"
        seen = []

        def worker():
            socket.sethostname("shared")
            unshare(UTS)
            socket.sethostname("worker")
            seen.append((os.uname().nodename, open("/proc/sys/kernel/hostname").read()))

        child = threading.Thread(target=worker)
        child.start()
        child.join()
        assert seen == [("worker", "worker\n")], seen
        assert os.uname().nodename == "shared"

    run(managed, UTS)
    assert os.uname().nodename == here
    for kind, flag in (("uts", UTS), ("ipc", IPC), ("user", USER), ("cgroup", CGROUP), ("net", NET)):
        old = label(kind)
        run(lambda: int(label(kind) == old), flag)
        run(lambda: (unshare(flag), int(label(kind) == old))[1])
        assert label(kind) == old
    key = 4242
    call(190, key, 1, 0o1600)
    run(lambda: fails(errno.ENOENT, call, 190, key, 1, 0), IPC)
    call(190, key, 1, 0)


def fixed():
    """The same fixed view under guest.py and the standalone wrapper."""
    assert os.uname().nodename == "orchard"
    assert open("/proc/sys/kernel/hostname").read() == "orchard\n"
    assert "uts" not in os.listdir("/proc/self/ns")
    fails(errno.ENOENT, os.open, "/proc/self/ns/uts", os.O_RDONLY)
    fails(errno.EPERM, socket.sethostname, "other")
    fails(errno.EPERM, call, 162, b"other", 5)
    for field in ("hostname", "domainname"):
        fd = os.open("/proc/sys/kernel/" + field, os.O_WRONLY)
        fails(errno.EPERM, os.write, fd, b"other")
        os.close(fd)
    fails(errno.ENOSYS, unshare, UTS | USER)
    fails(errno.ENOSYS, call, 220, UTS | CHLD, 0, 0, 0, 0)
    assert os.uname().nodename == "orchard"


def unprivileged():
    def inside():
        os.setuid(1000)
        fails(errno.EPERM, unshare, NS)
        fails(errno.EPERM, call, 220, PID | CHLD, 0, 0, 0, 0)
        unshare(USER | UTS)
        socket.sethostname("mine")
    run(inside)


def numbers():
    mine, report = os.getpid(), Pipe()

    def inside():
        assert (os.getpid(), os.getppid(), call(178)) == (1, 0, 1), (os.getpid(), os.getppid())
        child = os.fork()
        if child == 0:
            assert (os.getpid(), os.getppid()) == (2, 1)
            os._exit(7)
        assert child == 2 and os.waitid(os.P_PID, 2, os.WEXITED | os.WNOWAIT).si_pid == 2
        wait(2, 7)
        seen = []
        thread = threading.Thread(target=lambda: seen.append(threading.get_native_id()))
        thread.start(), thread.join()
        assert seen == [3], seen
        # Groups and sessions count alike. 0 names those from outside.
        assert os.getpgid(0) == 0 and os.getsid(0) == 0
        child = os.fork()
        if child == 0:
            assert os.setsid() is None and os.getsid(0) == os.getpgrp() == os.getpid() == 4
            os._exit(0)
        wait(child)
        fails(errno.ESRCH, os.kill, mine, 0)
        fails(errno.ESRCH, os.getpgid, mine)
        report.put(os.getpid())
        return 0

    pid = clone(PID, inside)
    assert pid != 1 and report.get() == 1
    wait(pid)
    # Deeper ones number their tasks in each.
    deep = lambda left: run(lambda: (os.getpid() == 1 or 1 / 0) and deep(left - 1) if left else None, PID)
    deep(2)
    run(lambda: run(lambda: run(lambda: fails(errno.ENOSPC, clone, PID, int), PID), PID), PID)


def later():
    # unshare leaves the caller where it is. Its first child is PID 1.
    before = label("pid")
    unshare(PID)
    assert label("pid") == before != label("pid_for_children")
    r = Pipe()
    first = clone(0, lambda: (r.get(), os.getpid() - 1)[1])
    wait(clone(0, lambda: os.getpid() - 2))
    other = os.open(f"/proc/{first}/ns/pid", os.O_RDONLY)

    def join():
        home = os.open("/proc/self/ns/pid", os.O_RDONLY)
        setns(other, PID)
        wait(clone(0, lambda: os.getpid() - 3))
        setns(home)
        wait(clone(0, lambda: int(os.getpid() < 10)))
    r.put()
    # A sibling, as runc makes one: its parent is the caller's parent.
    wait(first)
    fails(errno.ENOMEM, os.fork)


def joined():
    stop = Pipe()
    first = clone(PID, lambda: stop.get())
    other = os.open(f"/proc/{first}/ns/pid", os.O_RDONLY)

    def join():
        home = os.open("/proc/self/ns/pid", os.O_RDONLY)
        setns(other, PID)
        assert os.getpid() != 2
        wait(clone(0, lambda: os.getpid() - 2))
        fails(errno.EINVAL, setns, home)
    run(join)
    stop.put(0)
    wait(first)


def siblings():
    told = Pipe()
    mine = os.getpid()
    middle = clone(0, lambda: told.put(clone(PARENT, lambda: int(os.getppid() != mine))))
    wait(middle)
    wait(told.get())


def endings():
    # The first process ignores what it does not handle, even SIGKILL from
    # inside. Outside, that one ends it and everything in its namespace.
    ready, held = Pipe(), os.pipe()

    def inside():
        os.close(held[0])
        child = os.fork()
        if child == 0:
            os.kill(1, signal.SIGKILL)
            os.kill(1, signal.SIGTERM)
            ready.put()
            signal.pause()
        signal.pause()

    pid = clone(PID, inside)
    ready.get()
    os.close(held[1])
    os.kill(pid, signal.SIGTERM)
    time.sleep(0.05)
    assert os.waitpid(pid, os.WNOHANG) == (0, 0)
    os.kill(pid, signal.SIGKILL)
    assert os.waitpid(pid, 0) == (pid, 9)
    assert os.read(held[0], 1) == b""  # Once no process holds the other end.


def senders():
    got = []
    signal.signal(signal.SIGUSR1, lambda *_: None)
    signal.pthread_sigmask(signal.SIG_BLOCK, [signal.SIGUSR1, signal.SIGCHLD])
    outer = os.getpid()
    stop = Pipe()

    def inside():
        child = os.fork()
        if child == 0:
            os.kill(1, signal.SIGUSR1)
            os._exit(0)
        got.append(signal.sigwaitinfo([signal.SIGUSR1]).si_pid)
        got.append(signal.sigwaitinfo([signal.SIGCHLD]).si_pid)
        os.waitpid(child, 0)
        assert got == [2, 2], got
        stop.put()
        assert signal.sigwaitinfo([signal.SIGUSR1]).si_pid == 0
        a, b = socket.socketpair()
        peer = a.getsockopt(socket.SOL_SOCKET, 17, 12)
        assert int.from_bytes(peer[:4], "little") == 1

    pid = clone(PID, inside)
    stop.get()
    os.kill(pid, signal.SIGUSR1)
    assert signal.sigwaitinfo([signal.SIGCHLD]).si_pid == pid
    wait(pid)


def orphans():
    value = ctypes.c_int(5)
    call(167, 37, ctypes.byref(value), 0, 0, 0)
    assert value.value == 0
    call(167, 36, 1, 0, 0, 0)
    call(167, 37, ctypes.byref(value), 0, 0, 0)
    assert value.value == 1
    told, go, mine = Pipe(), Pipe(), os.getpid()

    def middle():
        told.put(clone(0, lambda: (go.get(), int(os.getppid() != mine))[1]))

    wait(clone(0, middle))
    go.put()
    wait(told.get())
    # In a PID namespace its first process gets them.
    def inside():
        def between():
            os.fork() or (go.get(), os._exit(int(os.getppid() != 1)))
        wait(clone(0, between))
        go.put()
        wait(3)
    run(inside, PID)


def mourning():
    ready, held = Pipe(), os.pipe()

    def middle():
        def child():
            os.close(held[0])
            signal.signal(signal.SIGUSR2, lambda *_: os._exit(0 if os.write(held[1], b"m") else 1))
            call(167, 1, int(signal.SIGUSR2), 0, 0, 0)
            value = ctypes.c_int()
            call(167, 2, ctypes.byref(value), 0, 0, 0)
            assert value.value == signal.SIGUSR2
            ready.put()
            while True:
                signal.pause()
        clone(0, child)
        ready.get()

    wait(clone(0, middle))
    os.close(held[1])
    assert os.read(held[0], 2) == b"m"


if sys.argv[1:] == ["standalone"]:
    fixed()
    run(lambda: os.execv("/usr/bin/python3.12", ["python3", __file__, "inherited"]))
    print("standalone fixed hostname checks passed")
    sys.exit(0)
if sys.argv[1:] == ["fixed"]:
    fixed()
    run(lambda: os.execv("/usr/bin/python3.12", ["python3", __file__, "inherited"]), IPC)
    print("fixed hostname checks passed")
    sys.exit(0)
if sys.argv[1:] == ["inherited"]:
    fixed()
    sys.exit(0)

for check in (targets, mounts, threads, root, names, unprivileged, numbers, later, joined, siblings,
              endings, senders, orphans, mourning):
    if len(sys.argv) < 2 or check.__name__ in sys.argv[1:]:
        pid = clone(0, check)
        _, status = os.waitpid(pid, 0)
        if status:
            print(check.__name__, "failed with", status, flush=True)
            sys.exit(1)
print("namespace checks passed")
