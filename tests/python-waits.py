# wait4 and resource limits are the supervisor's, while the dispatcher answers
# waitid and /proc and hears of processes by notice. Both have to agree on
# who is left to collect, however far behind the dispatcher is.
import ctypes
import errno
import os
import resource
import signal
import sys
import threading
import time
import traceback

libc = ctypes.CDLL(None, use_errno=True)
NEWPID = 0x20000000


def child(work=lambda: None, status=0):
    sys.stdout.flush()
    pid = os.fork()
    if pid == 0:
        try:
            work()
        except BaseException:
            traceback.print_exc()
            status = 99
        finally:
            sys.stdout.flush()
            os._exit(status)
    return pid


def join(pid): assert os.waitpid(pid, 0) == (pid, 0)


def none_left(*args):
    for wait in (lambda: os.waitpid(-1, os.WNOHANG), lambda: os.waitid(os.P_ALL, 0, os.WEXITED | os.WNOHANG)):
        try:
            got = wait()
        except ChildProcessError:
            continue
        raise AssertionError(f"still a child: {got}")


def gone(pid):
    assert not os.path.exists(f"/proc/{pid}") and str(pid) not in os.listdir("/proc")


def bursts():
    """More short processes than the dispatcher has room for, some of which
    start others, from several processes at once."""
    def storm():
        for i in range(400):
            pid = child(lambda: join(child()) if i % 8 == 0 else None, i % 50)
            assert os.waitpid(pid, 0) == (pid, i % 50 << 8), i
        gone(pid)
        none_left()
    for pid in [child(storm) for _ in range(4)]: join(pid)
    # All alive or zombies together, and collected in another order.
    pids = [child(status=i) for i in range(100)]
    for i, pid in sorted(enumerate(pids), key=lambda p: p[0] * 37 % 100):
        assert os.waitpid(pid, 0)[1] == i << 8
        gone(pid)
    none_left()


def programs():
    # The last program and its arguments are what a zombie or child shows.
    me = "/usr/bin/python3.12"
    for _ in range(10):
        pid = os.posix_spawn(me, [me, "-ISc", ""], os.environ)
        join(pid)
    gone(pid)
    pid = child(lambda: os.execv(me, ["sleeper", "-ISc", "import time; time.sleep(30)"]))
    end = time.monotonic() + 5
    while open(f"/proc/{pid}/cmdline").read() != "sleeper\0-ISc\0import time; time.sleep(30)\0": assert time.monotonic() < end
    os.kill(pid, 9)
    assert os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT).si_status == 9
    assert open(f"/proc/{pid}/stat").read().split()[1:3] == ["(python3.12)", "Z"]
    assert os.waitpid(pid, 0) == (pid, 9)
    gone(pid)


def contested():
    """Threads that wait with both calls: each child goes to one of them."""
    for _ in range(10):
        pids, got, lock = [child(status=7) for _ in range(20)], [], threading.Lock()
        def by_wait4():
            while True:
                try: pid, status = os.waitpid(-1, 0)
                except ChildProcessError: return
                assert status == 7 << 8
                with lock: got.append(pid)
        def by_waitid():
            while True:
                try: info = os.waitid(os.P_ALL, 0, os.WEXITED)
                except ChildProcessError: return
                assert info.si_status == 7
                with lock: got.append(info.si_pid)
        threads = [threading.Thread(target=f) for f in (by_wait4, by_waitid) * 2]
        for t in threads: t.start()
        for t in threads: t.join(10)
        assert not any(t.is_alive() for t in threads) and sorted(got) == sorted(pids), (got, pids)
    none_left()


def stops():
    pid = child(signal.pause)
    for first, second in ((0, 1), (1, 0)):
        def by_wait4(options): return os.waitpid(pid, options | os.WNOHANG)[0]
        def by_waitid(options):
            info = os.waitid(os.P_PID, pid, options | os.WNOHANG)
            return info.si_pid if info else 0
        waits = by_wait4, by_waitid
        for sig, option in ((signal.SIGSTOP, os.WUNTRACED), (signal.SIGCONT, os.WCONTINUED)):
            os.kill(pid, sig)
            end = time.monotonic() + 5
            while not waits[first](option): assert time.monotonic() < end
            # Taken once, whichever call took it.
            assert waits[second](option) == waits[first](option) == 0
            assert open(f"/proc/{pid}/stat").read().split()[2] == ("T" if sig == signal.SIGSTOP else "R")
    os.kill(pid, 9)
    assert os.waitpid(pid, 0) == (pid, 9)


def interrupted():
    # A handler runs and the wait goes on, or ends if it raises.
    seen = []
    signal.signal(signal.SIGALRM, lambda *_: seen.append(1))
    pid = child(lambda: time.sleep(0.2))
    signal.setitimer(signal.ITIMER_REAL, 0.02, 0.02)
    join(pid)
    signal.setitimer(signal.ITIMER_REAL, 0)
    assert len(seen) > 2
    # Ignored, SIGCHLD leaves nothing to collect, and wait4 waits for the last.
    signal.signal(signal.SIGCHLD, signal.SIG_IGN)
    pids = [child(lambda: time.sleep(0.05)) for _ in range(3)]
    try: os.waitpid(-1, 0)
    except ChildProcessError: pass
    else: raise AssertionError("collected an ignored child")
    for pid in pids: gone(pid)
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    status = ctypes.c_int()
    pid = child(status=3)
    os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT)
    assert libc.wait4(pid, 16, 0, None) == -1 and ctypes.get_errno() == errno.EFAULT
    assert libc.wait4(pid, None, 0x100, None) == -1 and ctypes.get_errno() == errno.EINVAL
    assert libc.wait4(pid, ctypes.byref(status), 0, None) == pid and status.value == 3 << 8


def orphans():
    """An orphan goes to the nearest process that adopts, zombies too."""
    def inside():
        assert libc.prctl(36, 1, 0, 0, 0) == 0
        read, write = os.pipe()
        def middle():
            zombie = child(status=5)
            os.waitid(os.P_PID, zombie, os.WEXITED | os.WNOWAIT)
            alive = child(lambda: time.sleep(0.05), 6)
            os.write(write, f"{zombie} {alive}".encode())
        pid = child(middle)
        join(pid)
        zombie, alive = map(int, os.read(read, 64).split())
        assert {os.waitpid(-1, 0), os.waitpid(-1, 0)} == {(zombie, 5 << 8), (alive, 6 << 8)}
        gone(zombie), gone(alive)
        none_left()
    join(child(inside))


def namespaces():
    """wait4 speaks the caller's numbers."""
    def first():
        assert os.getpid() == 1
        a = child(status=4)
        assert a == 2 and os.waitpid(a, 0) == (2, 4 << 8)
        b = child(lambda: os.setpgid(0, 0) or time.sleep(0.05), 5)
        os.waitid(os.P_PID, b, os.WEXITED | os.WNOWAIT)
        assert os.waitpid(-b, 0) == (3, 5 << 8)
        try: os.waitpid(outside, 0)
        except ChildProcessError: pass
        else: raise AssertionError("waited for a process outside")
        for i in range(300):
            assert os.waitpid(child(), 0) == (4 + i, 0)
        assert resource.prlimit(1, resource.RLIMIT_CORE) == resource.getrlimit(resource.RLIMIT_CORE)
    outside = child(signal.pause)
    def outer():
        assert libc.unshare(NEWPID) == 0
        join(child(first))
    join(child(outer))
    os.kill(outside, 9)
    os.waitpid(outside, 0)


def limits():
    core, nofile = resource.RLIMIT_CORE, resource.RLIMIT_NOFILE
    unlimited = resource.RLIM_INFINITY
    before = resource.getrlimit(core)
    resource.setrlimit(core, (12345, 54321))
    def line(pid): return next(l for l in open(f"/proc/{pid}/limits") if l.startswith("Max core")).split()
    assert line("self")[4:6] == ["12345", "54321"]
    def inside():
        assert resource.getrlimit(core) == (12345, 54321)
        os.read(read, 1)
        assert resource.getrlimit(core) == (1, 2)
        resource.setrlimit(core, (0, 1))
    read, write = os.pipe()
    pid = child(inside)
    assert line(pid)[4:6] == ["12345", "54321"]
    assert resource.prlimit(pid, core, (1, 2)) == (12345, 54321)
    os.write(write, b"1")
    os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT)
    assert line(pid)[4:6] == ["0", "1"]
    join(pid)
    assert resource.getrlimit(core) == (12345, 54321)
    resource.setrlimit(core, (0, unlimited))
    for work, error in ((lambda: resource.prlimit(pid, core), ProcessLookupError),
                        (lambda: resource.setrlimit(nofile, (1, 1 << 30)), (PermissionError, ValueError)),
                        (lambda: resource.setrlimit(core, (2, 1)), ValueError)):
        try: work()
        except error: pass
        else: raise AssertionError("allowed")
    pair = (ctypes.c_uint64 * 2)()
    for number, args in ((163, (core, None)), (164, (core, None)), (261, (0, core, 16, None)), (261, (0, core, None, 16))):
        assert libc.syscall(number, *args) == -1 and ctypes.get_errno() == errno.EFAULT
    assert libc.syscall(261, 0, 16, None, pair) == -1 and ctypes.get_errno() == errno.EINVAL
    assert libc.syscall(99, pair, 24) == -1 and ctypes.get_errno() == errno.ENOSYS


for check in (bursts, programs, contested, stops, interrupted, orphans, namespaces, limits): check()
# What the dispatcher does not hear of leaves nothing behind either.
assert {p for p in os.listdir("/proc") if p.isdigit()} == {str(os.getpid())} | {p for p in ("1",) if os.path.exists("/proc/1")}
print("wait checks passed")
