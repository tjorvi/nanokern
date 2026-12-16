"""Resource limits and usage, and system information."""
import struct
import time

from abi import EFAULT, EINVAL, EPERM, ESRCH
from fs import files as linux_files
from fs import proc as linux_proc
from process import loader as linux_exec
from process.lifecycle import RUSAGE_SIZE

service = None  # The service's main module, set before it serves.


RLIM_INFINITY = (1 << 64) - 1
RLIMIT = struct.Struct("<QQ")  # soft, hard
# Linux's defaults for an init process, by resource number: CPU, FSIZE, DATA,
# STACK, CORE, RSS, NPROC, NOFILE, MEMLOCK, AS, LOCKS, SIGPENDING, MSGQUEUE,
# NICE, RTPRIO, RTTIME. The service enforces none of them, though the
# descriptor table's own size matches NOFILE's hard limit.
DEFAULT_LIMITS = {
    0: (RLIM_INFINITY, RLIM_INFINITY), 1: (RLIM_INFINITY, RLIM_INFINITY),
    2: (RLIM_INFINITY, RLIM_INFINITY), 3: (linux_exec.STACK_LIMIT, RLIM_INFINITY),
    4: (0, RLIM_INFINITY), 5: (RLIM_INFINITY, RLIM_INFINITY), 6: (4096, 4096),
    7: (linux_files.MAX_FDS, linux_files.MAX_FDS), 8: (8 << 20, 8 << 20),
    9: (RLIM_INFINITY, RLIM_INFINITY), 10: (RLIM_INFINITY, RLIM_INFINITY),
    11: (4096, 4096), 12: (819200, 819200), 13: (0, 0), 14: (0, 0),
    15: (RLIM_INFINITY, RLIM_INFINITY),
}
RLIMIT_NOFILE = 7

RUSAGE_SELF, RUSAGE_CHILDREN, RUSAGE_THREAD = 0, -1, 1
# struct sysinfo: uptime, three loads, six memory sizes, procs, padding, two
# high-memory sizes, mem_unit, padded to 112 bytes.
SYSINFO = struct.Struct("<q3Q6QH6x2QI4x")
WINDOW_SIZE = 8 << 30  # The host memory window, which holds Linux memory.
BOOT = time.monotonic_ns()


def limits(call, group):
    """getrlimit (163), setrlimit (164), and prlimit64 (261). Limits are
    stored, inherited, and reported; see DEFAULT_LIMITS."""
    number, args, root = call.number, call.args, call.root
    if number == 261:
        local_pid, resource, new, old = linux_files.signed(args[0], 32), args[1], args[2], args[3]
        with service.records_lock:
            if local_pid == 0:
                target = group
            else:
                global_pid = group.ns.pid.to_global(local_pid)
                target = service.groups.get(global_pid) if global_pid is not None else None
            if target is None or target.status is not None:
                return -ESRCH
    else:
        target, resource = group, args[0]
        new, old = (args[1], 0) if number == 164 else (0, args[1])
    resource &= 0xFFFFFFFF
    if resource not in DEFAULT_LIMITS:
        return -EINVAL
    if number != 261 and not args[1]:
        return -EFAULT
    value = None
    if new:
        data = service.memory.read(root, new, RLIMIT.size)
        if data is None:
            return -EFAULT
        value = RLIMIT.unpack(data)
        if value[0] > value[1]:
            return -EINVAL
        if resource == RLIMIT_NOFILE and value[1] > linux_files.MAX_FDS:
            return -EPERM
    with service.records_lock:
        current = target.limits[resource]
        if old and not service.memory.write(root, old, RLIMIT.pack(*current)):
            return -EFAULT
        if value is not None:
            target.limits[resource] = value
    return 0


def getrusage(call):
    """getrusage (165): reports accumulated CPU time when measured in guest mode."""
    who = linux_files.signed(call.args[0], 32)
    if who not in (RUSAGE_SELF, RUSAGE_CHILDREN, RUSAGE_THREAD):
        return -EINVAL
    buf = bytearray(RUSAGE_SIZE)
    if who in (RUSAGE_SELF, RUSAGE_THREAD) and hasattr(service.memory, "cpu_usec"):
        sec, usec = divmod(service.memory.cpu_usec(call.tgid), 1_000_000)
        struct.pack_into("<qq", buf, 0, sec, usec)
    return 0 if service.memory.write(call.root, call.args[1], bytes(buf)) else -EFAULT


def sysinfo(call):
    """sysinfo (179): uptime since the service started and the host window
    as memory, free but for the pages processes have mapped."""
    with service.records_lock:
        count = len(service.threads)
    uptime = (time.monotonic_ns() - BOOT) // 1_000_000_000
    free = max(0, WINDOW_SIZE - linux_proc.used_memory())
    out = SYSINFO.pack(uptime, 0, 0, 0, WINDOW_SIZE, free, 0, 0, 0, 0, min(count, 0xFFFF), 0, 0, 1)
    return 0 if service.memory.write(call.root, call.args[0], out) else -EFAULT
