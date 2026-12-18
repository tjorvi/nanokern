"""Process control: prctl, seccomp filters and their checks, and bpf program
handles."""
import stat
import struct
import time

from abi import EACCES, EBADF, EFAULT, EINVAL, ENOSYS, EPERM, FILTER, KILL, SECCOMP_HANDOFF
from fs import files as linux_files
from process import seccomp as linux_seccomp
from process.signals import SIGSYS, enqueue_sig, siginfo

service = None  # The service's main module, set before it serves.


PR_SET_PDEATHSIG, PR_GET_PDEATHSIG, PR_GET_DUMPABLE, PR_SET_DUMPABLE = 1, 2, 3, 4
PR_GET_KEEPCAPS, PR_SET_KEEPCAPS = 7, 8
PR_SET_NAME, PR_GET_NAME, PR_GET_SECCOMP, PR_SET_SECCOMP = 15, 16, 21, 22
PR_CAPBSET_READ, PR_CAPBSET_DROP = 23, 24
PR_GET_SECUREBITS, PR_SET_SECUREBITS = 27, 28
PR_SET_CHILD_SUBREAPER, PR_GET_CHILD_SUBREAPER = 36, 37
PR_SET_NO_NEW_PRIVS, PR_GET_NO_NEW_PRIVS = 38, 39
PR_CAP_AMBIENT = 47
PR_CAP_AMBIENT_IS_SET, PR_CAP_AMBIENT_RAISE, PR_CAP_AMBIENT_LOWER, PR_CAP_AMBIENT_CLEAR_ALL = 1, 2, 3, 4
CAP_LAST_CAP = 40
CAP_SETPCAP = 8


# Puts a checked program to work, or returns an error, where this service does
# not check each call itself: install(call, instructions, whole group).
install = None


def seccomp_op(call, thread, op, flags, args_addr):
    op &= 0xFFFFFFFF
    flags &= 0xFFFFFFFF
    if op == linux_seccomp.SECCOMP_SET_MODE_STRICT:
        if flags != 0 or args_addr != 0:
            return -EINVAL
        with service.records_lock:
            if thread.seccomp_mode != linux_seccomp.SECCOMP_MODE_DISABLED:
                return -EINVAL
            if install and (error := install(call, linux_seccomp.STRICT_PROGRAM, False)):
                return error
            thread.seccomp_mode = linux_seccomp.SECCOMP_MODE_STRICT
        call.reply(0, [(FILTER, 0, call.tgid, SECCOMP_HANDOFF)])
        return None
    if op == linux_seccomp.SECCOMP_SET_MODE_FILTER:
        if flags & ~linux_seccomp.SECCOMP_KNOWN_FLAGS:
            return -EINVAL
        if not thread.no_new_privs and thread.group.euid != 0:
            return -EACCES
        if not args_addr:
            return -EFAULT
        raw_prog = service.memory.read(call.root, args_addr, linux_seccomp.SOCK_FPROG.size)
        if raw_prog is None:
            return -EFAULT
        count, filter_ptr = linux_seccomp.SOCK_FPROG.unpack(raw_prog)
        if not 1 <= count <= linux_seccomp.BPF_MAXINSNS:
            return -EINVAL
        raw_insns = service.memory.read(call.root, filter_ptr, count * linux_seccomp.SOCK_FILTER.size)
        if raw_insns is None:
            return -EFAULT
        insns = tuple(linux_seccomp.SOCK_FILTER.unpack_from(raw_insns, i * linux_seccomp.SOCK_FILTER.size)
                      for i in range(count))
        if not linux_seccomp.validate(insns):
            return -EINVAL
        with service.records_lock:
            if thread.seccomp_mode == linux_seccomp.SECCOMP_MODE_STRICT:
                return -EINVAL
            if install and (error := install(call, insns, bool(flags & linux_seccomp.SECCOMP_FILTER_FLAG_TSYNC))):
                return error
            thread.seccomp_mode = linux_seccomp.SECCOMP_MODE_FILTER
            thread.seccomp_filters.append(insns)
            if flags & linux_seccomp.SECCOMP_FILTER_FLAG_TSYNC:
                for sibling in service.members(thread.group):
                    if sibling is not thread:
                        sibling.seccomp_mode = linux_seccomp.SECCOMP_MODE_FILTER
                        sibling.seccomp_filters = list(thread.seccomp_filters)
        # Subscribe the group, including TSYNC siblings. The policy is
        # per thread and new children inherit the subscription.
        call.reply(0, [(FILTER, 0, call.tgid, SECCOMP_HANDOFF)])
        return None
    if op == linux_seccomp.SECCOMP_GET_ACTION_AVAIL:
        if flags != 0:
            return -EINVAL
        raw = service.memory.read(call.root, args_addr, 4)
        if raw is None:
            return -EFAULT
        act, = struct.unpack("<I", raw)
        return 0 if act in linux_seccomp.SUPPORTED_ACTIONS else -linux_files.EOPNOTSUPP
    return -EINVAL


def seccomp_check(call):
    """Evaluates seccomp filters before a real syscall. Returns (blocked, result)."""
    with service.records_lock:
        thread = service.threads.get(call.tid)
        if thread is None or thread.seccomp_mode == linux_seccomp.SECCOMP_MODE_DISABLED:
            return False, 0
        mode = thread.seccomp_mode
        filters = tuple(thread.seccomp_filters)
    pc = service.memory.frame(call.base)[32]
    action = linux_seccomp.evaluate(mode, filters, call.number, pc, call.args)
    act = action & linux_seccomp.SECCOMP_RET_ACTION_FULL
    if act in (linux_seccomp.SECCOMP_RET_ALLOW, linux_seccomp.SECCOMP_RET_LOG):
        return False, 0
    if act == linux_seccomp.SECCOMP_RET_ERRNO:
        code = action & linux_seccomp.SECCOMP_RET_DATA
        return True, -code if code else 0
    if act == linux_seccomp.SECCOMP_RET_TRAP:
        with service.records_lock:
            thread = service.threads.get(call.tid)
            if thread is not None:
                info = siginfo(SIGSYS, 1, pc, call.number, linux_seccomp.AUDIT_ARCH_AARCH64, form="<QiI")
                enqueue_sig(thread.signals, SIGSYS, info)
        return True, -ENOSYS
    # SECCOMP_RET_KILL_THREAD / SECCOMP_RET_KILL_PROCESS / unknown -> SIGSYS kill.
    call.reply(0, [(KILL, 0, SIGSYS, 0)])
    return True, None


def prctl(call, thread):
    """The thread name, parent-death signal, dumpable flag, seccomp, and
    no_new_privs. Other options return -EINVAL, as for an unknown option."""
    option, arg = call.args[0] & 0xFFFFFFFF, call.args[1]
    root = call.root
    if option == PR_GET_SECCOMP:
        return thread.seccomp_mode
    if option == PR_SET_SECCOMP:
        if arg == linux_seccomp.SECCOMP_MODE_STRICT:
            return seccomp_op(call, thread, linux_seccomp.SECCOMP_SET_MODE_STRICT, 0, 0)
        if arg == linux_seccomp.SECCOMP_MODE_FILTER:
            return seccomp_op(call, thread, linux_seccomp.SECCOMP_SET_MODE_FILTER, 0, call.args[2])
        return -EINVAL
    if option == PR_SET_NAME:
        data = service.memory.read(root, arg, 15, partial=True)
        if len(data) < 15 and b"\0" not in data:
            return -EFAULT
        thread.name = data.split(b"\0", 1)[0]
        return 0
    if option == PR_GET_NAME:
        return 0 if service.memory.write(root, arg, thread.name.ljust(16, b"\0")) else -EFAULT
    if option == PR_SET_PDEATHSIG:
        if arg > 64:
            return -EINVAL
        thread.pdeathsig = arg
        return 0
    if option == PR_GET_PDEATHSIG:
        return 0 if service.memory.write(root, arg, struct.pack("<i", thread.pdeathsig)) else -EFAULT
    if option == PR_GET_DUMPABLE:
        return thread.group.dumpable
    if option == PR_SET_DUMPABLE:
        if arg > 1:
            return -EINVAL
        thread.group.dumpable = arg
        return 0
    if option == PR_SET_NO_NEW_PRIVS:
        if arg != 1 or any(call.args[2:5]):
            return -EINVAL
        thread.no_new_privs = True
        return 0
    if option == PR_GET_NO_NEW_PRIVS:
        return -EINVAL if any(call.args[1:5]) else int(thread.no_new_privs)
    if option == PR_GET_KEEPCAPS:
        return int(thread.keepcaps)
    if option == PR_SET_KEEPCAPS:
        if arg not in (0, 1):
            return -EINVAL
        thread.keepcaps = bool(arg)
        return 0
    if option == PR_CAPBSET_READ:
        if arg > CAP_LAST_CAP:
            return -EINVAL
        return (thread.cap_bset >> arg) & 1
    if option == PR_CAPBSET_DROP:
        if arg > CAP_LAST_CAP:
            return -EINVAL
        if not (thread.caps[0] & (1 << CAP_SETPCAP)):
            return -EPERM
        thread.cap_bset &= ~(1 << arg)
        return 0
    if option == PR_GET_SECUREBITS:
        return thread.securebits
    if option == PR_SET_SECUREBITS:
        if not (thread.caps[0] & (1 << CAP_SETPCAP)):
            return -EPERM
        thread.securebits = arg & 0xFFFFFFFF
        return 0
    if option == PR_SET_CHILD_SUBREAPER:
        thread.group.child_subreaper = bool(arg)
        return 0
    if option == PR_GET_CHILD_SUBREAPER:
        return 0 if service.memory.write(root, arg, struct.pack("<i", int(thread.group.child_subreaper))) else -EFAULT
    if option == PR_CAP_AMBIENT:
        cap = call.args[2]
        if any(call.args[3:5]):
            return -EINVAL
        if arg == PR_CAP_AMBIENT_CLEAR_ALL:
            if cap != 0:
                return -EINVAL
            thread.cap_ambient = 0
            return 0
        if cap > CAP_LAST_CAP:
            return -EINVAL
        bit = 1 << cap
        if arg == PR_CAP_AMBIENT_IS_SET:
            return 1 if (thread.cap_ambient & bit) else 0
        if arg == PR_CAP_AMBIENT_RAISE:
            if not (thread.caps[1] & bit) or not (thread.caps[2] & bit):
                return -EPERM
            thread.cap_ambient |= bit
            return 0
        if arg == PR_CAP_AMBIENT_LOWER:
            thread.cap_ambient &= ~bit
            return 0
        return -EINVAL
    return -EINVAL


class BpfProgHandle:
    """Stub fd for cgroup2 device BPF programs (BPF_PROG_TYPE_CGROUP_DEVICE)."""
    kind = "bpf-prog"

    def ready(self):
        return 0

    def stat(self):
        now = time.time_ns()
        return type("Stat", (), dict(
            st_dev=0, st_ino=id(self) & 0xFFFFFFFF, st_mode=stat.S_IFREG | 0o600, st_nlink=1,
            st_rdev=0, st_size=0, st_blksize=4096, st_blocks=0,
            st_atime_ns=now, st_mtime_ns=now, st_ctime_ns=now))()

    def close(self):
        pass


def bpf_call(call, thread):
    """Minimal bpf(2) stub for cgroup v2 device filters used by crun/runc."""
    cmd, attr_addr, size = call.args[0] & 0xFFFFFFFF, call.args[1], call.args[2] & 0xFFFFFFFF
    BPF_PROG_LOAD, BPF_PROG_ATTACH, BPF_PROG_DETACH, BPF_PROG_QUERY = 5, 8, 9, 16
    BPF_PROG_TYPE_CGROUP_SKB, BPF_PROG_TYPE_CGROUP_DEVICE = 8, 15
    BPF_CGROUP_DEVICE = 6
    if cmd == BPF_PROG_LOAD:
        if size < 4:
            return -EINVAL
        head = service.memory.read(call.root, attr_addr, 4)
        if head is None:
            return -EFAULT
        (prog_type,) = struct.unpack("<I", head)
        if prog_type not in (BPF_PROG_TYPE_CGROUP_SKB, BPF_PROG_TYPE_CGROUP_DEVICE):
            return -ENOSYS
        desc = linux_files.Description(-1, linux_files.O_RDWR, None, False, anon=BpfProgHandle())
        return thread.group.files.install(desc, True)
    if cmd in (BPF_PROG_ATTACH, BPF_PROG_DETACH):
        if size < 12:
            return -EINVAL
        head = service.memory.read(call.root, attr_addr, 12)
        if head is None:
            return -EFAULT
        target_fd, prog_fd, attach_type = struct.unpack("<iiI", head)
        t_desc = thread.group.files.get(target_fd) if target_fd >= 0 else None
        p_desc = thread.group.files.get(prog_fd) if prog_fd >= 0 else None
        ok = (t_desc is not None and p_desc is not None and isinstance(p_desc.anon, BpfProgHandle))
        if t_desc is not None:
            t_desc.put()
        if p_desc is not None:
            p_desc.put()
        if not ok:
            return -EBADF
        if attach_type != BPF_CGROUP_DEVICE:
            return -EINVAL
        return 0
    if cmd == BPF_PROG_QUERY:
        if size < 28:
            return -EINVAL
        head = service.memory.read(call.root, attr_addr, 28)
        if head is None:
            return -EFAULT
        _, attach_type = struct.unpack("<II", head[:8])
        if attach_type != BPF_CGROUP_DEVICE:
            return -ENOSYS
        # Report 0 attached programs (prog_cnt at offset 24).
        if not service.memory.write(call.root, attr_addr + 24, struct.pack("<I", 0)):
            return -EFAULT
        return 0
    return -ENOSYS
