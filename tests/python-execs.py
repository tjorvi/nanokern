# What the dispatcher keeps of processes that come and go: the identity a
# program starts with, the cgroup of a child whose fork it hears of late, and
# orphans that only it can collect.
import ctypes
import os
import shutil
import signal
import sys
import time
import traceback

libc = ctypes.CDLL(None, use_errno=True)
PYTHON = "/usr/bin/python3.12"
ALL = int(next(l for l in open("/proc/self/status") if l.startswith("CapBnd")).split()[1], 16)
SHOW = """
import os, socket
caps = next(l for l in open('/proc/self/status') if l.startswith('CapEff')).split()[1]
try: socket.socket().bind(('127.0.0.1', 80)); bound = 1
except PermissionError: bound = 0
print(*os.getresuid(), *os.getresgid(), int(caps, 16), bound)
"""


def child(work, status=0):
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


def started(program, before=lambda: None, code=SHOW):
    """What a program sees of itself: its IDs, capabilities and port 80."""
    read, write = os.pipe()
    def work():
        os.dup2(write, 1)
        before()
        os.execv(program, [program, "-ISc", code])
    pid = child(work)
    os.close(write)
    with open(read) as f: shown = [int(n) for n in f.read().split()]
    join(pid)
    return shown


def user():
    os.setgid(1000)
    os.setuid(1000)


def identities():
    here = "/tmp/execs"
    os.mkdir(here)
    os.chmod(here, 0o755)
    def copy(name, mode, uid=0, gid=0):
        path = f"{here}/{name}"
        shutil.copyfile(PYTHON, path)
        os.chown(path, uid, gid)
        os.chmod(path, mode)
        return path
    plain = [1000] * 6 + [0, 0]
    assert started(PYTHON) == [0] * 6 + [ALL, 1]
    assert started(PYTHON, user) == plain
    setuid = copy("setuid", 0o4755)
    assert started(setuid, user) == [1000, 0, 0, 1000, 1000, 1000, ALL, 1]
    assert started(copy("setgid", 0o2755, gid=7), user) == [1000, 1000, 1000, 1000, 7, 7, 0, 0]
    assert started(copy("other", 0o4755, uid=1000)) == [0, 1000, 1000, 0, 0, 0, 0, 0]
    def fixed():
        user()
        assert libc.prctl(38, 1, 0, 0, 0) == 0  # PR_SET_NO_NEW_PRIVS
    assert started(setuid, fixed) == plain
    # What one program had is not the next one's, however soon that is asked.
    drop = f"import os; os.setresuid(1000, 1000, 1000); os.execv({PYTHON!r}, [{PYTHON!r}, '-ISc', {SHOW!r}])"
    for _ in range(15):
        assert started(setuid, user) == [1000, 0, 0, 1000, 1000, 1000, ALL, 1]
        assert started(setuid, user, drop) == plain
    shutil.rmtree(here)


def orphans():
    """More than the process table holds, some of them zombies already."""
    me = os.getpid()
    def leave():
        def middle():
            for i in range(10): child(lambda: time.sleep(0.02) if i % 2 else None)
        for _ in range(40): join(child(middle))
    for pid in [child(leave) for _ in range(4)]: join(pid)
    keep = {str(me), "1", str(os.getppid())}
    end = time.monotonic() + 10
    while left := {p for p in os.listdir("/proc") if p.isdigit()} - keep:
        assert time.monotonic() < end, sorted(left)[:10]
        time.sleep(0.01)


def cgroups():
    """A burst of short processes must not use up the places for later ones."""
    base = "/tmp/cg"
    os.mkdir(base)
    assert libc.mount(b"cgroup2", base.encode(), b"cgroup2", 0, None) == 0
    def storm():
        for _ in range(400): join(child(lambda: None))
    for pid in [child(storm) for _ in range(4)]: join(pid)
    open(f"{base}/cgroup.subtree_control", "w").write("+pids")
    os.mkdir(f"{base}/few")
    open(f"{base}/few/pids.max", "w").write("3")
    def inside():
        open(f"{base}/few/cgroup.procs", "w").write(str(os.getpid()))
        pids = [child(signal.pause)]
        # The child's own children count too, so it is in there itself.
        def nested():
            pid = child(signal.pause)
            try: os.fork()
            except BlockingIOError: pass
            else: os._exit(1)
            finally: os.kill(pid, 9)
            os.waitpid(pid, 0)
        os.kill(pids[0], 9)
        os.waitpid(pids[0], 0)
        join(child(nested))
        assert open("/proc/self/cgroup").read().strip().endswith("/few")
    join(child(inside))
    libc.umount(base.encode())


for check in (identities, orphans, cgroups): check()
print("exec checks passed")
