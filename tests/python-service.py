# The Linux parent runs the same Python handlers as the host service.
import concurrent.futures
import ctypes
import errno
import os
import resource
import signal
import threading
import time

assert os.getpriority(os.PRIO_PROCESS, 0) == 0
os.setpriority(os.PRIO_PROCESS, 0, 7)
assert os.getpriority(os.PRIO_PROCESS, os.getpid()) == 7
assert resource.getrusage(resource.RUSAGE_SELF).ru_maxrss == 0
libc = ctypes.CDLL(None, use_errno=True)
assert libc.getrusage(0, None) == -1 and ctypes.get_errno() == errno.EFAULT
assert libc.getrusage(42, None) == -1 and ctypes.get_errno() == errno.EINVAL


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
assert libc.syscall(167, 3, 0) == -1 and ctypes.get_errno() == errno.ENOSYS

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
    result = libc.syscall(101, timespec(60, 0), None)
    assert result == -1 and ctypes.get_errno() == errno.EINTR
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
