# The Linux parent runs the same Python handlers as the host service.
import concurrent.futures
import ctypes
import errno
import os
import resource

assert os.getpriority(os.PRIO_PROCESS, 0) == 0
os.setpriority(os.PRIO_PROCESS, 0, 7)
assert os.getpriority(os.PRIO_PROCESS, os.getpid()) == 7
assert resource.getrusage(resource.RUSAGE_SELF).ru_maxrss == 0
libc = ctypes.CDLL(None, use_errno=True)
assert libc.getrusage(0, None) == -1 and ctypes.get_errno() == errno.EFAULT
assert libc.getrusage(42, None) == -1 and ctypes.get_errno() == errno.EINVAL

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

# The binding stops at this process.
pid = os.fork()
if not pid:
    os._exit(0 if libc.syscall(141, 0, 0) == -1 and ctypes.get_errno() == errno.ENOSYS else 1)
assert os.waitpid(pid, 0) == (pid, 0)

# Bind a new child directly and exercise the supervisor's copy checks
# independently of the dispatcher. Never give the parent a raw token.
pr_nano = 0x4e414e4f
read, write = os.pipe()
pid = os.fork()
if not pid:
    os.close(write)
    assert os.read(read, 1)
    os._exit(0 if libc.syscall(161, b"test", 4) == 0 else 1)
os.close(read)
assert libc.syscall(167, pr_nano, 1, pid) == 0
os.write(write, b"!")
os.close(write)
packet = (ctypes.c_ulong * 9)()
assert libc.syscall(167, pr_nano, 2, pid, packet) == 1
sequence = ctypes.c_ulong(packet[0])
assert packet[2] == 161 and packet[5:] == [0] * 4
buffer = ctypes.create_string_buffer(5)
for op, size in ((5, 4), (4, 5), (4, 3)):
    assert libc.syscall(167, pr_nano, op, pid, sequence, buffer, size) == -1
    assert ctypes.get_errno() == errno.EINVAL
assert libc.syscall(167, pr_nano, 4, pid, sequence, buffer, 4) == 0
assert buffer.value == b"test"
assert libc.syscall(167, pr_nano, 3, pid, sequence, 0) == 0
assert libc.syscall(167, pr_nano, 4, pid, sequence, buffer, 4) == -1
assert ctypes.get_errno() == errno.ESRCH
assert os.waitpid(pid, 0) == (pid, 0)
print("guest service checks passed")
raise SystemExit(17)
