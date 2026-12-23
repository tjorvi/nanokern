# The Linux parent runs the same Python handlers as the host service.
import concurrent.futures
import ctypes
import errno
import fcntl
import stat
import struct
import os
import resource
import signal
import threading
import time

def synthetic_files():
    pid = os.getpid()
    assert {"proc", "dev"} <= set(os.listdir("/"))
    assert str(pid) in os.listdir("/proc")
    assert os.readlink("/proc/self") == str(pid)
    assert os.readlink("/proc/thread-self") == f"{pid}/task/{pid}"
    assert os.readlink("/proc/self/exe") == "/usr/bin/python3.12"
    assert str(pid) in os.listdir("/proc/self/task")
    assert "task" not in os.listdir(f"/proc/self/task/{pid}")
    assert not os.path.exists("/proc/thread-self/task")
    assert f"Pid:\t{pid}\n" in open("/proc/self/status").read()
    assert open("/proc/self/cmdline", "rb").read().endswith(b"/service-test.py\0")
    assert "MemTotal:" in open("/proc/meminfo").read()
    assert "processor" in open("/proc/cpuinfo").read()
    mounts = open("/proc/mounts").read()
    assert "/tmp tmpfs rw" in mounts and "/ ext4 ro" in mounts
    assert os.statvfs("/proc").f_namemax == 255
    here = os.getcwd()
    os.chdir("/tmp")
    assert os.readlink("/proc/self/cwd") == "/tmp"
    os.chdir(here)
    directory = os.open("/proc/self", os.O_DIRECTORY)
    fd = os.open("comm", os.O_RDONLY, dir_fd=directory)
    os.close(directory)
    assert os.fstat(fd).st_ino == os.stat("/proc/self/comm").st_ino
    assert os.readlink(f"/proc/self/fd/{fd}") == f"/proc/{pid}/comm"
    assert str(fd) in os.listdir("/dev/fd")
    assert os.read(fd, 2) == b"py"
    twin = os.dup(fd)
    assert os.pread(twin, 3, 0) == b"pyt"
    assert os.read(twin, 4) == b"thon"
    os.close(twin)
    assert os.read(fd, 10) == b"3.12\n"
    os.lseek(fd, 0, 0)
    child = os.fork()
    if child == 0:
        os._exit(0 if os.read(fd, 2) == b"py" else 1)
    assert os.waitpid(child, 0)[1] == 0
    assert os.read(fd, 4) == b"thon"
    os.close(fd)
    assert not os.path.exists(f"/proc/{child}")
    assert os.readlink("/dev/stdout") == "/proc/self/fd/1"
    assert {"zero", "null", "full", "random", "urandom"} <= set(os.listdir("/dev"))
    with open("/dev/null", "r+b", buffering=0) as sink:
        assert stat.S_ISCHR(os.fstat(sink.fileno()).st_mode)
        assert sink.write(b"discard") == 7 and sink.read(4) == b""
    assert open("/dev/zero", "rb").read(8193) == bytes(8193)
    with open("/dev/full", "wb", buffering=0) as full:
        try:
            full.write(b"x")
        except OSError as error:
            assert error.errno == errno.ENOSPC
        else:
            raise AssertionError("write to full succeeded")
    assert open("/dev/random", "rb").read(32) != open("/dev/urandom", "rb").read(32)
    with open("/tmp/fd-test", "w+") as f:
        f.write("target")
        f.flush()
        assert open(f"/dev/fd/{f.fileno()}").read() == "target"
    for _ in range(150):
        os.close(os.open("/proc/version", os.O_RDONLY))


synthetic_files()

assert os.getpriority(os.PRIO_PROCESS, 0) == 0
os.setpriority(os.PRIO_PROCESS, 0, 7)
assert os.getpriority(os.PRIO_PROCESS, os.getpid()) == 7
assert resource.getrusage(resource.RUSAGE_SELF).ru_maxrss == 0
libc = ctypes.CDLL(None, use_errno=True)
assert libc.getrusage(0, None) == -1 and ctypes.get_errno() == errno.EFAULT
assert libc.getrusage(42, None) == -1 and ctypes.get_errno() == errno.EINVAL


for number in (148, 150):
    values = [ctypes.c_uint(99) for _ in range(3)]
    pointers = [ctypes.byref(value) for value in values]
    assert libc.syscall(number, *pointers) == 0
    assert [value.value for value in values] == [0, 0, 0]
    assert libc.syscall(number, pointers[0], None, pointers[2]) == -1 and ctypes.get_errno() == errno.EFAULT
    assert libc.syscall(number, *([pointers[0]] * 3)) == 0


def thread_name():
    name = ctypes.create_string_buffer(b"!" * 16, 16)
    assert libc.syscall(167, 16, name) == 0
    assert name.raw == name.value.ljust(16, b"\0")
    return name.value


def set_name(name):
    assert libc.syscall(167, 15, name) == 0


assert thread_name() == b"python3.12"
set_name(b"0123456789abcdef")
assert thread_name() == b"0123456789abcde"
set_name(b"")
assert thread_name() == b""
set_name(b"main\0extra")
for option in (15, 16):
    assert libc.syscall(167, option, None) == -1 and ctypes.get_errno() == errno.EFAULT
assert thread_name() == b"main"
assert libc.syscall(167, 3, 0) == 1
assert libc.syscall(167, 4, 0) == 0 and libc.syscall(167, 3, 0) == 0
assert libc.syscall(167, 4, 1) == 0
assert libc.syscall(167, 38, 1, 0, 0, 1) == -1 and ctypes.get_errno() == errno.EINVAL
assert libc.syscall(999) == -1 and ctypes.get_errno() == errno.ENOSYS
assert libc.syscall(283, 0, 0, 0) > 0
tv = (ctypes.c_long * 2)()
tz = (ctypes.c_int * 2)(-1, -1)
assert libc.syscall(169, tv, tz) == 0 and list(tz) == [0, 0]
assert libc.syscall(179, ctypes.create_string_buffer(112)) == 0

# A service binding can change credentials without affecting its parent.
header = (ctypes.c_uint * 2)(0x20080522, 0)
caps = (ctypes.c_uint * 6)()
assert libc.syscall(90, header, caps) == 0 and caps[0]
assert libc.syscall(91, header, caps) == 0
assert libc.syscall(90, None, caps) == -1 and ctypes.get_errno() == errno.EFAULT


def denied(operation, *args):
    try:
        operation(*args)
    except PermissionError:
        return
    raise AssertionError((operation, args))


parent = os.getpid()
private = "/tmp/private"
shared = "/tmp/shared"
os.mkdir("/tmp/secret", 0o700)
with open(private, "wb") as stream:
    stream.write(b"intact")
os.chmod(private, 0o600)
with open(shared, "wb") as stream:
    stream.write(b"group")
os.chown(shared, 0, 512)
os.chmod(shared, 0o040)
pid = os.fork()
if pid == 0:
    assert libc.syscall(167, 38, 1, 0, 0, 0) == 0
    assert libc.syscall(167, 39, 0, 0, 0, 0) == 1
    # access uses real IDs, while open and AT_EACCESS use filesystem IDs.
    assert libc.syscall(151, 42) == 0
    assert os.access(private, os.R_OK)
    assert libc.syscall(439, -100, private.encode(), os.R_OK, 0x200) == -1
    assert ctypes.get_errno() == errno.EACCES
    denied(os.open, private, os.O_RDONLY)
    assert libc.syscall(151, 0) == 42
    groups = list(range(513))
    os.setgroups(groups)
    assert os.getgroups() == groups
    assert libc.syscall(25, os.getpid(), 0x4e475250, 0, 0) == -1 and ctypes.get_errno() == errno.EPERM
    os.setresgid(12, 13, 14)
    os.setresuid(15, 16, 17)
    assert os.getresgid() == (12, 13, 14) and os.getresuid() == (15, 16, 17)
    assert libc.syscall(146, 0) == -1 and ctypes.get_errno() == errno.EPERM
    os.setpgid(0, 0)
    denied(os.killpg, os.getpgid(parent), 0)
    denied(os.kill, parent, 0)
    assert libc.syscall(131, parent, parent, 0) == -1 and ctypes.get_errno() == errno.EPERM
    os.kill(parent, signal.SIGCONT)
    os.kill(os.getpid(), 0)
    assert not os.access(private, os.R_OK)
    denied(os.open, private, os.O_WRONLY | os.O_TRUNC)
    denied(os.chmod, private, 0o777)
    denied(os.unlink, private)
    denied(os.open, "/tmp/secret/file", os.O_CREAT | os.O_WRONLY, 0o600)
    assert os.access(shared, os.R_OK)
    with open(shared, "rb") as stream:
        assert stream.read() == b"group"
    with open("/tmp/owned", "wb") as stream:
        info = os.fstat(stream.fileno())
        assert (info.st_uid, info.st_gid) == (16, 13)
        denied(os.fchown, stream.fileno(), 0, 0)
    grandchild = os.fork()
    if not grandchild:
        denied(os.kill, parent, 0)
        denied(os.open, private, os.O_RDONLY)
        os.kill(os.getppid(), 0)
        assert os.access(shared, os.R_OK)
        os._exit(0)
    assert os.waitpid(grandchild, 0) == (grandchild, 0)
    os._exit(0)
assert os.waitpid(pid, 0) == (pid, 0)
assert os.getuid() == 0 and os.getgroups() == []
with open(private, "rb") as stream:
    assert stream.read() == b"intact"

# Shared SysV handlers run on the guest event loop. Wake a blocked
# receiver from another process and apply SEM_UNDO when it exits.
queue = libc.syscall(186, 0, 0o600)
sem = libc.syscall(190, 0, 2, 0o600)
assert queue >= 0 and sem >= 0
assert libc.syscall(187, queue, 2, ctypes.create_string_buffer(120)) == 0
assert libc.syscall(191, sem, 0, 2, ctypes.create_string_buffer(88)) == 0
take = struct.pack("<Hhh", 0, -1, 0)
assert libc.syscall(192, sem, take, 1, struct.pack("<qq", 0, 1000000)) == -1
assert ctypes.get_errno() == errno.EAGAIN
msg = struct.pack("<q", 7) + bytes(range(256)) * 32
out = ctypes.create_string_buffer(len(msg))
pid = os.fork()
if pid == 0:
    time.sleep(0.02)
    assert libc.syscall(193, sem, struct.pack("<Hhh", 0, 1, 0o10000), 1) == 0
    assert libc.syscall(189, queue, msg, 8192, 0) == 0
    os._exit(0)
assert libc.syscall(188, queue, out, 8192, 7, 0) == 8192 and out.raw == msg
assert os.waitpid(pid, 0) == (pid, 0)
assert libc.syscall(191, sem, 0, 12, 0) == 0
# Wait until the kernel and the dispatcher both have a pending operation.
# A killed process must leave no waiter to consume a later increment.
pid = os.fork()
if pid == 0:
    libc.syscall(193, sem, take, 1)
    os._exit(1)
deadline = time.monotonic() + 2
while libc.syscall(191, sem, 0, 14, 0) != 1:  # GETNCNT
    assert time.monotonic() < deadline
    time.sleep(0.001)
os.kill(pid, signal.SIGKILL)
assert os.waitpid(pid, 0) == (pid, signal.SIGKILL)
assert libc.syscall(191, sem, 0, 14, 0) == 0
values = (ctypes.c_ushort * 2)()
assert libc.syscall(191, sem, 0, 17, struct.pack("<HH", 3, 4)) == 0
assert libc.syscall(191, sem, 0, 13, values) == 0 and list(values) == [3, 4]
pid = os.fork()
if pid == 0:
    assert libc.syscall(97, 0x0c000000) == 0  # CLONE_NEWUTS | CLONE_NEWIPC
    assert libc.syscall(161, b"private", 7) == 0
    assert os.uname().nodename == "private"
    assert libc.syscall(188, queue, out, 8192, 7, 0o4000) == -1 and ctypes.get_errno() == errno.EINVAL
    os._exit(0)
assert os.waitpid(pid, 0) == (pid, 0) and os.uname().nodename != "private"
# Interrupted waiters must leave the queue before the next send.
old_alarm = signal.signal(signal.SIGALRM, lambda *_: None)
signal.siginterrupt(signal.SIGALRM, False)
signal.setitimer(signal.ITIMER_REAL, 0.03)
assert libc.syscall(188, queue, out, 8192, 7, 0) == -1 and ctypes.get_errno() == errno.EINTR
signal.signal(signal.SIGALRM, old_alarm)
assert libc.syscall(189, queue, msg, 8192, 0) == 0
assert libc.syscall(188, queue, None, 8192, 7, 0o4000) == -1 and ctypes.get_errno() == errno.EFAULT
assert libc.syscall(188, queue, out, 8192, 7, 0o4000) == 8192
assert libc.syscall(187, queue, 0, None) == 0
assert libc.syscall(191, sem, 0, 0, 0) == 0

# A terminated name at the page edge succeeds. A fault before the
# terminator must leave the previous name intact.
page = os.sysconf("SC_PAGE_SIZE")
libc.mmap.restype = ctypes.c_void_p
base = libc.mmap(None, page * 2, 3, 0x22, -1, 0)
assert base != ctypes.c_void_p(-1).value
edge = ctypes.c_void_p(base + page - 4)
ctypes.memmove(edge, b"cross\0", 6)
set_name(edge)
assert thread_name() == b"cross"
assert libc.munmap(ctypes.c_void_p(base + page), page) == 0
ctypes.memmove(edge, b"end\0", 4)
set_name(edge)
ctypes.memmove(edge, b"oops", 4)
assert libc.syscall(167, 15, edge) == -1 and ctypes.get_errno() == errno.EFAULT
assert thread_name() == b"end"
assert libc.munmap(ctypes.c_void_p(base), page) == 0

# Each worker inherits its creator's name and owns subsequent changes.
set_name(b"leader")


def rename():
    assert thread_name() == b"leader"
    set_name(b"worker")
    with concurrent.futures.ThreadPoolExecutor(1) as nested:
        assert nested.submit(thread_name).result() == b"worker"
    return thread_name()


with concurrent.futures.ThreadPoolExecutor(1) as pool:
    assert pool.submit(rename).result() == b"worker"
assert thread_name() == b"leader"

# UTS inputs are length-delimited and uname returns six 65-byte fields.
assert libc.syscall(161, b"guest-extra", 5) == 0
assert libc.syscall(162, b"d" * 64, 64) == 0
assert libc.syscall(161, None, 65) == -1 and ctypes.get_errno() == errno.EINVAL
assert libc.syscall(161, None, 1) == -1 and ctypes.get_errno() == errno.EFAULT
assert libc.syscall(160, None) == -1 and ctypes.get_errno() == errno.EFAULT
uts = ctypes.create_string_buffer(390)
assert libc.syscall(160, uts) == 0
assert uts.raw[325:] == b"d" * 64 + b"\0"
assert os.uname().nodename == "guest"

# prlimit64 must read the new limit before writing the old one, even
# when the two buffers overlap. A failed write must leave state intact.
nofile = resource.RLIMIT_NOFILE
limit = ctypes.c_ulong * 2
original = limit()
assert libc.syscall(163, nofile, original) == 0
soft, hard = original
assert soft > 2
pair = limit(soft - 1, hard)
assert libc.syscall(261, os.getpid(), nofile, pair, pair) == 0
assert tuple(pair) == (soft, hard)
assert libc.syscall(261, 0, nofile, original, 1) == -1 and ctypes.get_errno() == errno.EFAULT
assert libc.syscall(261, 0, nofile, 1, None) == -1 and ctypes.get_errno() == errno.EFAULT
for number in (163, 164):
    assert libc.syscall(number, nofile, None) == -1 and ctypes.get_errno() == errno.EFAULT
assert resource.getrlimit(nofile) == (soft - 1, hard)
assert libc.syscall(164, nofile, original) == 0
assert resource.getrlimit(nofile) == (soft, hard)
with concurrent.futures.ThreadPoolExecutor(4) as pool:
    assert list(pool.map(lambda _: os.getpriority(os.PRIO_PROCESS, 0), range(64))) == [7] * 64

# Overlapping waits: the shorter sleep and a priority request must
# complete while the earlier 60-second sleep is still blocked.
timespec = ctypes.c_long * 2
assert libc.syscall(101, None, None) == -1 and ctypes.get_errno() == errno.EFAULT
assert libc.syscall(115, 1, 0, timespec(0, 10**9), None) == -1 and ctypes.get_errno() == errno.EINVAL
read, write = os.pipe()
pid = os.fork()
if not pid:
    os.close(read)
    signal.signal(signal.SIGUSR1, lambda *_: None)
    os.write(write, b"!")
    left = timespec(60, 0)
    result = libc.syscall(101, left, left)
    assert result == -1 and ctypes.get_errno() == errno.EINTR
    assert 0 < left[0] < 60 and 0 <= left[1] < 10**9
    assert os.getpriority(0, 0) == 7
    os._exit(0)
os.close(write)
assert os.read(read, 1) == b"!"
os.close(read)
start = time.monotonic_ns()
time.sleep(0.05)
assert time.monotonic_ns() - start >= 50_000_000
assert os.getpriority(0, pid) == 7
os.kill(pid, signal.SIGUSR1)
assert os.waitpid(pid, 0) == (pid, 0)
deadline = time.monotonic_ns() + 10_000_000
assert libc.syscall(115, 1, 1, timespec(*divmod(deadline, 10**9)), None) == 0
assert time.monotonic_ns() >= deadline

# Timer signals interrupt both delegated sleeps and VFS waits.
alarms = []
signal.signal(signal.SIGALRM, lambda sig, frame: alarms.append(sig))
for rem, error in ((timespec(), errno.EINTR), (1, errno.EFAULT)):
    signal.setitimer(signal.ITIMER_REAL, 0.03)
    assert libc.syscall(115, 1, 0, timespec(60, 0), rem) == -1
    assert ctypes.get_errno() == error
    if error == errno.EINTR:
        assert 0 < rem[0] < 60 and 0 <= rem[1] < 10**9
assert signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0)
assert len(alarms) == 2
read, write = os.pipe()
signal.setitimer(signal.ITIMER_REAL, 0.03)
assert libc.syscall(63, read, ctypes.create_string_buffer(1), 1) == -1
assert ctypes.get_errno() == errno.EINTR
pollfd = (ctypes.c_int * 2)(read, 1)
signal.setitimer(signal.ITIMER_REAL, 0.03)
assert libc.syscall(73, pollfd, 1, None, None, 8) == -1
assert ctypes.get_errno() == errno.EINTR
assert libc.syscall(73, pollfd, 1, timespec(0, 1_000_000), None, 8) == 0
with concurrent.futures.ThreadPoolExecutor(1) as pool:
    future = pool.submit(lambda: (time.sleep(0.03), os.write(write, b"x")))
    assert libc.syscall(73, pollfd, 1, timespec(2, 0), None, 8) == 1
    assert os.read(read, 1) == b"x"
    assert future.result()[1] == 1
os.close(read)
os.close(write)
assert len(alarms) == 4

timer_id = ctypes.c_int()
timer_spec = ctypes.c_long * 4
assert libc.syscall(107, 1, None, ctypes.byref(timer_id)) == 0
old = timer_spec()
assert libc.syscall(110, timer_id, 0, timer_spec(0, 0, 0, 30_000_000), old) == 0
assert tuple(old) == (0, 0, 0, 0)
assert libc.syscall(108, timer_id, old) == 0 and old[3] > 0
assert libc.syscall(101, timespec(60, 0), None) == -1 and ctypes.get_errno() == errno.EINTR
assert libc.syscall(109, timer_id) == 0 and len(alarms) == 5
assert libc.syscall(111, timer_id) == 0
assert libc.syscall(108, timer_id, old) == -1 and ctypes.get_errno() == errno.EINVAL

# /proc reports the signal sets the supervisor keeps.
def signal_sets():
    with open("/proc/self/status") as status:
        rows = dict(line.rstrip("\n").split(":\t", 1) for line in status if line.startswith(("Sig", "Shd")))
    return {name: int(rows[name], 16) for name in ("SigPnd", "ShdPnd", "SigBlk", "SigIgn", "SigCgt")}
usr1, usr2 = 1 << signal.SIGUSR1 - 1, 1 << signal.SIGUSR2 - 1
signal.signal(signal.SIGUSR1, lambda *_: None)
signal.signal(signal.SIGUSR2, signal.SIG_IGN)
sets = signal_sets()
assert sets["SigCgt"] & (usr1 | usr2) == usr1 and sets["SigIgn"] & (usr1 | usr2) == usr2
assert not sets["SigBlk"] & usr1
saved = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGUSR1})
os.kill(os.getpid(), signal.SIGUSR1)
sets = signal_sets()
assert sets["SigBlk"] & usr1 and (sets["ShdPnd"] | sets["SigPnd"]) & usr1
signal.pthread_sigmask(signal.SIG_SETMASK, saved)
signal.signal(signal.SIGUSR1, signal.SIG_DFL)
signal.signal(signal.SIGUSR2, signal.SIG_DFL)
sets = signal_sets()
assert not (sets["SigCgt"] | sets["SigIgn"] | sets["SigBlk"] | sets["ShdPnd"]) & (usr1 | usr2)

# A parent that ignores SIGCHLD leaves no zombie.
signal.signal(signal.SIGCHLD, signal.SIG_IGN)
child = os.fork()
if not child:
    os._exit(3)
try:
    os.waitpid(child, 0)
    raise AssertionError("an ignored child left a status")
except ChildProcessError:
    pass
assert not os.path.exists(f"/proc/{child}")
signal.signal(signal.SIGCHLD, signal.SIG_DFL)

# Pending signals and masks stay in the supervisor.
saved = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGALRM})
os.kill(os.getpid(), signal.SIGALRM)
assert signal.SIGALRM in signal.sigpending()
assert signal.SIGALRM in signal.pthread_sigmask(signal.SIG_SETMASK, saved)
assert len(alarms) == 6
assert libc.syscall(134, signal.SIGKILL, 1, None, 8) == -1 and ctypes.get_errno() == errno.EINVAL
assert libc.syscall(135, 0, 1, None, 8) == -1 and ctypes.get_errno() == errno.EFAULT

# The VFS retains descriptor state and applies the creation mask.
assert stat.S_ISCHR(os.fstat(1).st_mode)
assert not os.isatty(1)
previous = os.umask(0o077)
fd = os.open("/tmp/masked", os.O_CREAT | os.O_RDWR | os.O_NONBLOCK, 0o666)
assert os.umask(previous) == 0o077
assert os.write(fd, b"metadata") == 8
info = os.fstat(fd)
assert stat.S_IMODE(info.st_mode) == 0o600
assert info.st_size == 8 and info.st_blocks > 0
assert os.stat("/tmp/masked") == info
raw = ctypes.create_string_buffer(256)
assert libc.syscall(291, fd, b"", 0x1000, 0x7ff, raw) == 0
assert int.from_bytes(raw[32:40], "little") == info.st_ino
assert int.from_bytes(raw[40:48], "little") == info.st_size
assert libc.syscall(79, fd, b"", None, 0x1000) == -1 and ctypes.get_errno() == errno.EFAULT
assert fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_NONBLOCK
assert not os.get_inheritable(fd)
os.set_inheritable(fd, True)
assert os.get_inheritable(fd)
assert os.access("/tmp/masked", os.W_OK)
assert not os.access("/tmp/masked", os.X_OK)
assert not os.access("/bin/busybox", os.W_OK)
assert os.access("/bin/busybox", os.X_OK)
alias = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 100)
assert alias == 100 and not os.get_inheritable(alias)
fcntl.fcntl(alias, fcntl.F_SETFL, os.O_APPEND)
assert fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_APPEND
assert not fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_NONBLOCK
assert libc.syscall(24, fd, alias, 0) == alias and os.get_inheritable(alias)
assert libc.syscall(24, fd, fd, 0) == -1 and ctypes.get_errno() == errno.EINVAL
assert libc.syscall(25, fd, 9999, 0) == -1 and ctypes.get_errno() == errno.EINVAL
# The console's descriptors take the same calls.
console = fcntl.fcntl(1, fcntl.F_DUPFD_CLOEXEC, 50)
assert console >= 50 and not os.get_inheritable(console)
assert fcntl.fcntl(console, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDWR
fcntl.fcntl(console, fcntl.F_SETFD, 0)
assert os.get_inheritable(console)
os.close(console)
assert libc.syscall(25, console, 1, 0) == -1 and ctypes.get_errno() == errno.EBADF
os.close(alias)
os.close(fd)
os.unlink("/tmp/masked")

# Failed output copies and WNOWAIT must preserve the zombie. Compare
# Python's group view with the supervisor's signal and reap tables.
parent = os.getpid()
read, write = os.pipe()
child = os.fork()
if not child:
    os.close(write)
    assert os.read(read, 1) == b"!"
    assert os.getppid() == parent and os.getpgrp() == os.getpid()
    assert os.getsid(0) == os.getsid(parent)
    os._exit(29)
os.close(read)
os.setpgid(child, child)
assert os.getpgid(child) == child
os.killpg(child, 0)
assert os.waitpid(-child, os.WNOHANG) == (0, 0)
signal.setitimer(signal.ITIMER_REAL, 0.03)
assert libc.syscall(260, child, None, 0, None) == -1 and ctypes.get_errno() == errno.EINTR
os.write(write, b"!")
os.close(write)
assert os.waitid(os.P_PGID, child, os.WEXITED | os.WNOWAIT).si_status == 29
status_word = ctypes.c_int()
assert libc.syscall(260, child, ctypes.byref(status_word), 0, 1) == -1 and ctypes.get_errno() == errno.EFAULT
assert os.wait4(-child, 0)[:2] == (child, 29 << 8)
assert libc.syscall(129, child, 0) == -1 and ctypes.get_errno() == errno.ESRCH
child = os.fork()
if not child:
    os.setsid()
    assert os.getsid(0) == os.getpgrp() == os.getpid()
    assert libc.syscall(154, 0, parent) == -1 and ctypes.get_errno() == errno.EPERM
    assert os.getpgrp() == os.getpid()
    os._exit(0)
assert os.waitpid(child, 0) == (child, 0)

# A worker becomes the leader on exec. Its new image can clone again
# and still sees the same process state.
pid = os.fork()
if not pid:
    assert thread_name() == b"leader"
    set_name(b"forked")

    def replace():
        assert thread_name() == b"forked"
        set_name(b"before-exec")
        os.execl("/usr/bin/python3.12", "python3", "-c",
                 "import os, threading; assert threading.get_native_id() == os.getpid(); "
                 "import ctypes; name = ctypes.create_string_buffer(16); "
                 "assert ctypes.CDLL(None).syscall(167, 16, name) == 0 and name.value == b'python3.12'; "
                 "values = []; t = threading.Thread(target=lambda: values.append(os.getpriority(0, 0))); "
                 "t.start(); t.join(); assert values == [7]")

    threading.Thread(target=replace).start()
    time.sleep(60)
    os._exit(2)
assert os.waitpid(pid, 0) == (pid, 0)

assert thread_name() == b"leader"

# A fork copies priority and limits, but shares the UTS namespace.
# The next fork and exec must keep the child's own values.
pid = os.fork()
if not pid:
    assert os.getpriority(0, 0) == 7
    assert os.uname().nodename == "guest"
    os.setpriority(0, 0, 9)
    resource.setrlimit(nofile, (soft - 2, hard))
    assert libc.syscall(161, b"shared", 6) == 0
    grandchild = os.fork()
    if not grandchild:
        os.execl("/usr/bin/python3.12", "python3", "-c",
                 "import os, resource; assert os.getpriority(0, 0) == 9; "
                 f"assert resource.getrlimit({nofile}) == {(soft - 2, hard)}; "
                 "assert os.uname().nodename == 'shared'")
    assert os.waitpid(grandchild, 0) == (grandchild, 0)
    os._exit(0)
assert os.waitpid(pid, 0) == (pid, 0)
assert os.getpriority(0, 0) == 7
assert resource.getrlimit(nofile) == (soft, hard)
assert os.uname().nodename == "shared"
try:
    os.getpriority(0, pid)
except ProcessLookupError:
    pass
else:
    raise AssertionError("exited process still present")
# Leave a zombie behind for PID 1 to adopt when this parent exits.
zombie = os.fork()
if not zombie:
    os._exit(23)
assert os.waitid(os.P_PID, zombie, os.WEXITED | os.WNOWAIT).si_status == 23

# The dispatcher stays alive after the original child exits. A pipe EOF
# makes the orphan issue its first delegated call after that exit.
read, write = os.pipe()
if not os.fork():
    os.close(write)
    assert os.read(read, 1) == b""
    assert os.getpriority(0, 0) == 7
    try:
        os.getpgid(zombie)
    except ProcessLookupError:
        pass
    else:
        raise AssertionError("adopted zombie was not reaped")
    assert os.uname().nodename == "shared"
    print("guest service checks passed", flush=True)
    os._exit(0)
os.close(read)
raise SystemExit(17)
