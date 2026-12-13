# These calls have no implementation in standalone Rust. The Linux
# parent runs the same Python handlers as the host service.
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
with concurrent.futures.ThreadPoolExecutor(4) as pool:
    assert list(pool.map(lambda _: os.getpriority(os.PRIO_PROCESS, 0), range(64))) == [7] * 64

# The binding stops at this process.
pid = os.fork()
if not pid:
    os._exit(0 if libc.syscall(141, 0, 0) == -1 and ctypes.get_errno() == errno.ENOSYS else 1)
assert os.waitpid(pid, 0) == (pid, 0)
print("guest service checks passed")
raise SystemExit(17)
