# What the dispatcher keeps of processes that come and go: the identity a
# program starts with, the cgroup of a child whose fork it hears of late, and
# orphans that only it can collect.
import ctypes
import os
import shutil
import signal
import struct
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


def mov(register, value): return 0xD2800000 | value << 5 | register


def program(path, data, *code):
    """A static program without a start of its own. x1 is the data's address,
    and it exits with 1 if its last call fails."""
    code = [*code, 0xD37FFC00, mov(8, 93), 0xD4000001]  # exit(x0 >> 63)
    code.insert(0, 0x10000001 | (len(code) + 1) << 5)   # adr x1, data
    body = struct.pack(f"<{len(code)}I", *code) + data
    size = 120 + len(body)
    with open(path, "wb") as f:
        f.write(b"\x7fELF\2\1\1".ljust(16, b"\0"))
        f.write(struct.pack("<2HI3QI6H", 2, 183, 1, 0x400078, 64, 0, 0, 64, 56, 1, 0, 0, 0))
        f.write(struct.pack("<2I6Q", 1, 5, 0, 0x400000, 0x400000, size, size, 0x4000))
        f.write(body)
    os.chmod(path, 0o755)


def first_calls():
    """Not even its first call finds a program with the rights of the one
    before, though the dispatcher is busy."""
    here = "/tmp/first"
    os.mkdir(here)
    os.chmod(here, 0o755)
    secret, reads, binds = f"{here}/secret", f"{here}/reads", f"{here}/binds"
    open(secret, "w").close()
    os.chmod(secret, 0o600)
    # openat(AT_FDCWD, secret, O_RDONLY)
    program(reads, secret.encode() + b"\0", 0x92800C60, mov(2, 0), mov(8, 56), 0xD4000001)
    # bind(socket(AF_INET, SOCK_STREAM, 0), 127.0.0.1:81, 16)
    program(binds, struct.pack("<H", 2) + bytes([0, 81, 127, 0, 0, 1]) + bytes(8),
            0xAA0103E9, mov(0, 2), mov(1, 1), mov(2, 0), mov(8, 198), 0xD4000001,
            0xAA0903E1, mov(2, 16), mov(8, 200), 0xD4000001)
    def run(path, before):
        def work():
            before()
            os.execv(path, [path])
        return os.waitstatus_to_exitcode(os.waitpid(child(work), 0)[1])
    def capable():
        assert libc.prctl(8, 1, 0, 0, 0) == 0  # PR_SET_KEEPCAPS
        user()
        header = struct.pack("<Ii", 0x20080522, 0)
        assert libc.capset(header, struct.pack("<6I", 1 << 10, 1 << 10, 0, 0, 0, 0)) == 0
    def ask():
        while True: os.getppid()
    askers = [child(ask) for _ in range(6)]
    try:
        assert run(reads, user) == 1 and run(binds, user) == 1
        assert run(reads, lambda: None) == 0 and run(binds, lambda: None) == 0
        os.chmod(reads, 0o4755)
        got = [(run(reads, user), run(binds, capable)) for _ in range(60)]
        assert got == [(0, 1)] * 60, got
        # A held program can be killed all the same.
        for _ in range(30):
            pid = child(lambda: (user(), os.execv(reads, [reads])))
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
    finally:
        for pid in askers: os.kill(pid, signal.SIGKILL)
        for pid in askers: os.waitpid(pid, 0)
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


for check in (identities, first_calls, orphans, cgroups): check()
print("exec checks passed")
