"""Linux/arm64 syscall service. fd 0 is a full-duplex socket to Nano."""
import concurrent.futures
import json
import os
import select
import signal
import socket
import struct
import sys
import threading
import time
import traceback

from fs import files as linux_files
from fs import locks as linux_locks
from fs import proc as linux_proc
from fs import tmpfs as linux_tmpfs
from fs import vfs as linux_fs
from net import sockets as linux_net
from mm import memory as mm_memory
from mm import shared as linux_shared
from ipc import events as linux_events
from ipc import sysv as linux_sysv
from dev import tty as linux_tty
from process import control
from process import credentials as credentials_mod
from process import futex
from process import lifecycle
from process import loader as linux_exec
from process import namespaces as linux_ns
from process import resources
from process import seccomp as linux_seccomp
from process import signals
from process import timers as timers_mod

from abi import (
    CHECK, CONTEXT, CONTINUE, EACCES, EBADF, EEXIST, EFAULT, EINVAL, EIO, ENOMEM, ENOSYS,
    ENOTTY, EPERM, EPIPE, ESRCH, EXEC, EXITED, FAULTED, FORK, HEADER, KILL, LOAD, OP, REPLY,
    SECCOMP_HANDOFF)
from mm.calls import map_call, msync, shmat, shmdt
from mm.memory import (
    ANONYMOUS, AddressSpace, BRK_BASE, COW_WRITE, FILE_SHARED, GuestMemory, HOST_BASE, PAGE,
    SHARE, SHARED, STACK_TOP, USER, VDSO)
from process.control import bpf_call, prctl, seccomp_check, seccomp_op
from limits import WORKERS
from process.credentials import (
    CAP_SETGID, CAP_SETUID, capget, capset, credentials, current_creds, has_cap,
    has_sys_admin)
from process.futex import Futexes
from process.lifecycle import (
    ALL_CAPS, CLONE_NEWCGROUP, CLONE_NEWIPC, CLONE_NEWNET, CLONE_NEWNS, CLONE_NEWPID,
    CLONE_NEWUSER, CLONE_NEWUTS, clone, execve, execveat, exit_thread, exited, processes,
    reap, record, setns_call, unshare_call, wait4, waitid)
from process.resources import (
    BOOT, DEFAULT_LIMITS, RLIM_INFINITY, WINDOW_SIZE, getrusage, limits, sysinfo)
from process.signals import (
    ERESTARTNOHAND, ERESTARTSYS, SIGACTION, SIGKILL, SIGPIPE, SIG_DFL, SIG_IGN, SIG_UNBLOCK,
    SI_TKILL, SI_USER, Signals, UNBLOCKABLE, bit, deliverable, dequeue_sig, fault, ignored,
    lazy_flags, may_signal, on_return, send_group, send_thread, siginfo, signal_calls,
    sigreturn, suspend, take, timed_wait)
from process.timers import (
    CLOCKS, CLOCK_MONOTONIC, TIMER_ABSTIME, TIMESPEC, Timers, itimer, monotonic_deadline,
    posix_timer, read_timespec, sleep)

# Modules that call back into the service.
SUBSYSTEMS = (mm_memory, signals, timers_mod, futex, lifecycle, credentials_mod, control, resources)
for _module in SUBSYSTEMS:
    _module.service = sys.modules[__name__]


NAMES = {number: name for number, (name, _) in linux_files.SYSCALLS.items()}
NAMES.update({26: "inotify_init1", 27: "inotify_add_watch", 28: "inotify_rm_watch",
         39: "umount2", 40: "mount", 41: "pivot_root", 51: "chroot", 93: "exit", 94: "exit_group", 96: "set_tid_address", 97: "unshare", 268: "setns",
         98: "futex", 101: "nanosleep", 102: "getitimer", 103: "setitimer", 107: "timer_create", 108: "timer_gettime",
         109: "timer_getoverrun", 110: "timer_settime", 111: "timer_delete", 113: "clock_gettime", 115: "clock_nanosleep",
         123: "sched_getaffinity", 124: "sched_yield", 132: "sigaltstack",
         5: "setxattr", 6: "lsetxattr", 7: "fsetxattr", 8: "getxattr", 9: "lgetxattr", 10: "fgetxattr",
         11: "listxattr", 12: "llistxattr", 13: "flistxattr", 14: "removexattr", 15: "lremovexattr",
         16: "fremovexattr", 134: "rt_sigaction", 135: "rt_sigprocmask", 172: "getpid", 178: "gettid",
         160: "uname", 161: "sethostname", 162: "setdomainname", 169: "gettimeofday", 173: "getppid", 174: "getuid", 175: "geteuid", 176: "getgid", 177: "getegid",
         140: "setpriority", 141: "getpriority",
         143: "setregid", 144: "setgid", 145: "setreuid", 146: "setuid", 147: "setresuid",
         148: "getresuid", 149: "setresgid", 150: "getresgid", 151: "setfsuid", 152: "setfsgid",
         158: "getgroups", 159: "setgroups",
         180: "mq_open", 181: "mq_unlink", 182: "mq_timedsend", 183: "mq_timedreceive", 185: "mq_getsetattr",
         186: "msgget", 187: "msgctl", 188: "msgrcv", 189: "msgsnd",
         190: "semget", 191: "semctl", 192: "semtimedop", 193: "semop",
         194: "shmget", 195: "shmctl", 196: "shmat", 197: "shmdt", 227: "msync",
         215: "munmap", 216: "mremap", 220: "clone", 222: "mmap", 226: "mprotect", 233: "madvise",
         129: "kill", 154: "setpgid", 155: "getpgid", 156: "getsid", 157: "setsid",
         214: "brk", 221: "execve", 281: "execveat", 95: "waitid", 260: "wait4", 130: "tkill", 131: "tgkill",
         133: "rt_sigsuspend", 136: "rt_sigpending", 137: "rt_sigtimedwait", 138: "rt_sigqueueinfo", 139: "rt_sigreturn",
         240: "rt_tgsigqueueinfo", 167: "prctl",
         163: "getrlimit", 164: "setrlimit", 165: "getrusage", 179: "sysinfo",
         92: "personality", 261: "prlimit64", 277: "seccomp", 278: "getrandom", 280: "bpf", 90: "capget", 91: "capset", 114: "clock_getres", 283: "membarrier",
         19: "eventfd2", 20: "epoll_create1", 21: "epoll_ctl", 22: "epoll_pwait", 74: "signalfd4",
         85: "timerfd_create", 86: "timerfd_settime", 87: "timerfd_gettime",
         424: "pidfd_send_signal", 434: "pidfd_open", 438: "pidfd_getfd", 441: "epoll_pwait2",
         CHECK: "signal-check", FAULTED: "fault"})
NAMES.update(linux_net.NAMES)


STACK_BOTTOM = STACK_TOP - linux_exec.STACK_LIMIT


class Group:
    """What a thread group's threads share: memory areas, signal actions, and
    files, plus its place among processes.

    The lock orders their memory decisions with the replies that carry them,
    since the kernel applies replies in the order they are sent. Family
    fields (parent, children, waiters, status) change under records_lock.
    """

    def __init__(self, tgid, parent=None, parent_tid=0):
        self.lock = threading.Lock()
        self.tgid = tgid
        self.parent_tid = parent_tid if parent_tid else (parent.tgid if parent else 0)
        if parent is None:
            self.space = AddressSpace()
            self.actions = {}
            self.files = linux_files.Files(standard, tgid)
            self.ns = root_ns
            self.parent, self.pgid, self.sid = 0, tgid, tgid
            self.ctty = linux_tty.console
            self.limits = dict(DEFAULT_LIMITS)
            self.exe, self.argv, self.envp, self.images, self.auxv = "/", [], [], [], b""
            self.exe_desc = None
            self.ruid = self.euid = self.suid = self.fsuid = 0
            self.rgid = self.egid = self.sgid = self.fsgid = 0
            self.groups = []
            self.nice = 0
            self.oom_score_adj = 0
        else:
            with parent.lock, linux_shared.LOCK, records_lock:
                self.space = parent.space.copy()
                self.actions = dict(parent.actions)
            self.files = parent.files.fork(tgid)
            self.ns = parent.ns
            self.parent, self.pgid, self.sid = parent.tgid, parent.pgid, parent.sid
            self.ctty = parent.ctty
            self.limits = dict(parent.limits)
            self.exe, self.argv, self.envp, self.images, self.auxv = (
                parent.exe, parent.argv, parent.envp, parent.images, parent.auxv)
            self.exe_desc = parent.exe_desc.get() if parent.exe_desc is not None else None
            self.ruid, self.euid, self.suid, self.fsuid = parent.ruid, parent.euid, parent.suid, parent.fsuid
            self.rgid, self.egid, self.sgid, self.fsgid = parent.rgid, parent.egid, parent.sgid, parent.fsgid
            self.groups = list(parent.groups)
            self.nice = parent.nice
            self.oom_score_adj = parent.oom_score_adj
        self.start = time.monotonic_ns()
        self.children = {}  # pid -> Group, kept after exit until reaped
        self.waiters = []   # pending wait4 calls
        self.timers, self.next_timer = {}, 0
        self.stopped = False
        self.transition = None  # Uncollected stop or continuation for wait4.
        self.parked = []        # CHECK calls held until SIGCONT or SIGKILL.
        self.status = None  # wait status once the process has exited
        self.pending = 0    # process-directed signals, and their siginfo
        self.info = {}
        # Like Linux's init, PID 1 ignores signals it has no handler for,
        # until a fault forces one on it.
        self.unkillable = tgid == 1
        self.dumpable = 1
        self.personality = 0
        self.child_subreaper = False
        self.vfork_parent = None  # Parent tid parked in CLONE_VFORK until exec or exit.


class Wake:
    """A pipe a thread's interruptible poll watches, so a signal can end it."""

    def __init__(self):
        self.read, self.write = os.pipe()
        os.set_blocking(self.read, False)
        os.set_blocking(self.write, False)

    def ring(self):
        try:
            os.write(self.write, b"!")
        except OSError:
            pass  # Full: it is already ringing.

    def drain(self):
        try:
            while os.read(self.read, 64):
                pass
        except OSError:
            pass

    def __del__(self):
        os.close(self.read)
        os.close(self.write)


class Thread:
    """call is the thread's pending call, if any. cancel, while set, ends a
    wait that replies later (a sleep, futex, wait4, or rt_sigsuspend)."""

    def __init__(self, tid, group, mask=0, name=b""):
        self.tid, self.group = tid, group
        self.base = 0  # Bookkeeping page, learned from the thread's first host request.
        self.ns = group.ns
        self.files = group.files
        self.signals = Signals(group.actions, mask)
        self.clear_child_tid = 0
        self.name = name  # prctl's PR_SET_NAME; exec sets the program's name.
        self.pdeathsig = 0
        self.no_new_privs = False
        self.seccomp_mode = linux_seccomp.SECCOMP_MODE_DISABLED
        self.seccomp_filters = []
        self.caps = (ALL_CAPS, ALL_CAPS, 0)  # (effective, permitted, inheritable)
        self.cap_bset = ALL_CAPS
        self.cap_ambient = 0
        self.keepcaps = False
        self.securebits = 0
        self.call = None
        self.cancel = None
        self.vfork_child = None   # Child tgid we are waiting on for CLONE_VFORK.
        self.vfork_resume = None  # Parked CHECK reply for CLONE_VFORK.
        self.wake = None
        self.dead = False  # Its process is gone; any wait should end.


groups = {}   # thread group ID -> Group
threads = {}  # thread ID -> Thread
# Guards process records and all signal state. Code that holds it never
# takes another lock that might be held while calling into here.
records_lock = threading.RLock()
memory = None
standard = []  # Descriptions of the runner's stdin, stdout, and stderr
futexes = Futexes()
timers = None
root_ns = None


def thread_for(call):
    with records_lock:
        thread = threads.get(call.tid)
        if thread is None:
            group = groups.get(call.tgid)
            if group is None:
                group = groups[call.tgid] = Group(call.tgid)
            thread = threads[call.tid] = Thread(call.tid, group)
        thread.base = call.base
        return thread


def members(group):
    return [thread for thread in threads.values() if thread.group is group]


def run(actions):
    for action in actions:
        action()


def block(call, cancel):
    """Lets a signal end a wait that replies later: cancel must reply.
    Call once the wait is registered where its normal completion finds it."""
    with records_lock:
        thread = threads.get(call.tid)
        if thread is None or thread.call is not call:
            return  # Already replied, or nothing can signal it.
        if not deliverable(thread):
            thread.cancel = cancel
            return
    cancel()


def block_poll(call, poller, milliseconds, watch=(), changed=None):
    """poller.poll for linux_files, also woken by signals: the results, or
    None when the call should end so a signal can be acted on. Descriptions
    in watch ring the wait when they change; it then returns, perhaps with
    no results, so the caller can look again. changed, checked once the
    watch is set, says whether something changed before it was."""
    with records_lock:
        thread = threads.get(call.tid)
        if thread is not None and thread.wake is None:
            thread.wake = Wake()
    if thread is None:
        return dict(poller.poll(milliseconds))
    wake = thread.wake
    wake.drain()
    for description in watch:
        description.watch(wake)
    try:
        with records_lock:
            if thread.call is not call or deliverable(thread):
                return None
        if changed and changed():
            return {}
        poller.register(wake.read, select.POLLIN)
        deadline = None if milliseconds is None else time.monotonic() + milliseconds / 1000
        while True:
            remaining = None if deadline is None else max(0, (deadline - time.monotonic()) * 1000)
            results = dict(poller.poll(remaining))
            if wake.read not in results:
                return results
            del results[wake.read]
            wake.drain()
            with records_lock:
                if thread.call is not call or deliverable(thread):
                    return None
            if results or remaining == 0 or watch:
                return results
    finally:
        for description in watch:
            description.unwatch(wake)


GRND_NONBLOCK, GRND_RANDOM, GRND_INSECURE = 1, 2, 4


MEMBARRIER_SUPPORTED = 0x1FF  # Global, private expedited, sync-core, and rseq commands.


def membarrier(call):
    cmd = linux_files.signed(call.args[0], 32)
    flags = call.args[1] & 0xFFFFFFFF
    if cmd == 0:
        return -EINVAL if flags else MEMBARRIER_SUPPORTED
    if cmd <= 0 or (cmd & (cmd - 1)) or not (cmd & MEMBARRIER_SUPPORTED):
        return -EINVAL
    if flags & ~1:
        return -EINVAL
    return 0


def getrandom(call):
    """getrandom (278): the host's random bytes, at most IO_LIMIT per call."""
    buffer, length, flags = call.args[0], call.args[1], call.args[2] & 0xFFFFFFFF
    if flags & ~(GRND_NONBLOCK | GRND_RANDOM | GRND_INSECURE) or flags & GRND_RANDOM and flags & GRND_INSECURE:
        return -EINVAL
    length = min(length, linux_files.IO_LIMIT)
    return length if memory.write(call.root, buffer, os.urandom(length)) else -EFAULT


# Calls that take a signal mask to apply while they wait -> its argument index.
# The size follows it.
# sendto and sendmsg: where their flags are, which may hold MSG_NOSIGNAL.
SEND_FLAGS = {206: 3, 211: 2, 269: 3}
WAIT_MASKS = {73: 3, 22: 4, 441: 4}
# Calls on descriptors, by the module that implements them.
FILE_MODULES = {number: module for module in (linux_files, linux_events, linux_net)
                for number in module.SYSCALLS}


def dispatch(call, backend):
    """Returns the result, or None once the call has replied or will later."""
    number, args, root = call.number, call.args, call.root
    if getattr(call, "backend_query", False):
        return linux_files.descriptor_client.backend_query(call)
    if number == 172:
        with records_lock:
            return thread_for(call).group.ns.pid.to_local(call.tgid)
    if number == 140:  # setpriority(which, who, prio)
        which, who, prio = args[0], args[1], linux_files.signed(args[2], 32)
        if which not in (0, 1, 2):
            return -EINVAL
        prio = max(-20, min(19, prio))
        with records_lock:
            thread = thread_for(call)
            group = thread.group
            if which == 0 and who != 0:
                global_who = group.ns.pid.to_global(who)
                target = groups.get(global_who) if global_who is not None else None
                if target is None:
                    return -ESRCH
            else:
                target = group
            if prio < target.nice and not has_sys_admin(thread):
                return -EACCES
            target.nice = prio
        return 0
    if number == 141:  # getpriority(which, who) -> 20 - nice (1..40)
        which, who = args[0], args[1]
        if which not in (0, 1, 2):
            return -EINVAL
        with records_lock:
            group = thread_for(call).group
            if which == 0 and who != 0:
                global_who = group.ns.pid.to_global(who)
                target = groups.get(global_who) if global_who is not None else None
                if target is None:
                    return -ESRCH
            else:
                target = group
            return 20 - target.nice
    if number in (143, 144, 145, 146, 147, 148, 149, 150, 151, 152, 158, 159, 174, 175, 176, 177):
        return credentials(call)
    if number == 160:
        # struct utsname: six NUL-padded 65-byte fields.
        uts = thread_for(call).group.ns.uts
        with uts.lock:
            nodename = uts.nodename.encode("utf-8", errors="surrogateescape")[:64]
            domainname = (uts.domainname or "(none)").encode("utf-8", errors="surrogateescape")[:64]
        fields = (b"Linux", nodename, b"6.1.0-nano", b"#1 Nano", b"aarch64", domainname)
        return 0 if memory.write(root, args[0], b"".join(f.ljust(65, b"\0") for f in fields)) else -EFAULT
    if number in (161, 162):
        # sethostname (161) / setdomainname (162).
        thread = thread_for(call)
        if not has_sys_admin(thread):
            return -EPERM
        length = linux_files.signed(args[1], 64)
        if not 0 <= length <= 64:
            return -EINVAL
        data = memory.read(root, args[0], length)
        if data is None:
            return -EFAULT
        value = data.decode("utf-8", errors="surrogateescape")
        uts = thread.group.ns.uts
        with uts.lock:
            if number == 161:
                uts.nodename = value
            else:
                uts.domainname = value
        return 0
    if number == 178:
        with records_lock:
            return thread_for(call).group.ns.pid.to_local(call.tid)
    if number == 124:
        return 0  # The kernel's timer preempts; yielding early is optional.
    if number == 114:
        # clock_getres: every clock counts in nanoseconds.
        if args[0] not in CLOCKS:
            return -EINVAL
        return 0 if not args[1] or memory.write(root, args[1], TIMESPEC.pack(0, 1)) else -EFAULT
    if number == 90:
        return capget(call)
    if number == 91:
        return capset(call)
    if number == 92:
        persona = args[0] & 0xFFFFFFFF
        grp = groups[call.tgid]
        old = grp.personality
        if persona != 0xFFFFFFFF:
            grp.personality = persona
        return old
    if number == 283:
        return membarrier(call)
    if number == 169:  # gettimeofday(tv, tz)
        if args[0]:
            sec, nsec = divmod(CLOCKS[0](), 1_000_000_000)
            if not memory.write(root, args[0], struct.pack("<qq", sec, nsec // 1000)):
                return -EFAULT
        if args[1]:
            if not memory.write(root, args[1], struct.pack("<ii", 0, 0)):
                return -EFAULT
        return 0
    if number == 113:
        clock = CLOCKS.get(args[0])
        if clock is None:
            return -EINVAL
        now = clock()
        if not memory.write(root, args[1], TIMESPEC.pack(*divmod(now, 1_000_000_000))):
            return -EFAULT
        return 0
    if number in (102, 103):
        with records_lock:
            return itimer(call, thread_for(call).group)
    if 107 <= number <= 111:
        with records_lock:
            return posix_timer(call, thread_for(call).group)
    if number in (101, 115):
        clock, flags, request = (CLOCK_MONOTONIC, 0, args[0]) if number == 101 else args[:3]
        if clock not in CLOCKS:
            return -EINVAL
        # EL0 forwards a nudged relative sleep with the remaining duration
        # as its continuation. Only the server can supply it.
        nanoseconds = call.continuation if number == 101 and call.continuation else read_timespec(root, request)
        if nanoseconds < 0:
            return nanoseconds
        absolute = flags & TIMER_ABSTIME
        return sleep(call, monotonic_deadline(clock, nanoseconds, absolute),
                     0 if absolute else args[1 if number == 101 else 3])
    if number == 123:
        # One virtual CPU.
        size, mask = args[1], args[2]
        if size < 8 or size % 8:
            return -EINVAL
        if not memory.write(root, mask, struct.pack("<Q", 1)):
            return -EFAULT
        return 8
    if number == 98:
        return futexes.futex(call, *args[:6])
    if number == 278:
        return getrandom(call)
    if number == 165:
        return getrusage(call)
    if number == 179:
        return sysinfo(call)
    thread = thread_for(call)
    if number == CHECK:
        result = linux_files.signed(memory.frame(call.base)[0])
        with records_lock:
            if thread.vfork_child is not None:
                thread.vfork_resume = lambda: call.reply(result)
                return None
            if thread.group.stopped:
                thread.group.parked.append(lambda: call.reply(result))
                return None
        return result
    if number == FAULTED:
        return fault(call, thread)
    if number == 139:
        return sigreturn(call, thread)
    if number == 133:
        return suspend(call, thread)
    if number == 137:
        return timed_wait(call, thread)
    if number in (129, 130, 131, 136, 138, 240):
        return signal_calls(call, thread)
    if number == 167:
        return prctl(call, thread)
    if number == 277:
        return seccomp_op(call, thread, args[0], args[1], args[2])
    if number == 95:
        return waitid(call, thread.group)
    if number == 260:
        return wait4(call, thread.group)
    if number in (154, 155, 156, 157, 173):
        return processes(call, thread.group)
    if number in (163, 164, 261):
        return limits(call, thread.group)
    if number in (132, 134, 135):
        signals = thread.signals
        with records_lock:
            if number == 132:
                return signals.sigaltstack(memory, root, args[0], args[1])
            if number == 134:
                result = signals.sigaction(memory, root, *args[:4])
                sig = args[0]
                if result == 0 and args[1] and ignored(thread.group, sig):
                    # Setting a signal to be ignored discards it where pending.
                    for holder in [thread.group] + [t.signals for t in members(thread.group)]:
                        holder.pending &= ~bit(sig)
                        holder.info.pop(sig, None)
                return result
            return signals.sigprocmask(memory, root, *args[:4])
    ipc = thread.group.ns.ipc
    if number == 186:
        return linux_sysv.msgget(ipc, call, args[0], args[1])
    if number == 187:
        return linux_sysv.msgctl(ipc, call, args[0], args[1], args[2])
    if number == 188:
        return linux_sysv.msgrcv(ipc, call, args[0], args[1], args[2], args[3], args[4])
    if number == 189:
        return linux_sysv.msgsnd(ipc, call, args[0], args[1], args[2], args[3])
    if number == 190:
        return linux_sysv.semget(ipc, call, args[0], args[1], args[2])
    if number == 191:
        return linux_sysv.semctl(ipc, call, args[0], args[1], args[2], args[3])
    if number == 192:
        return linux_sysv.semtimedop(ipc, call, args[0], args[1], args[2], args[3])
    if number == 193:
        return linux_sysv.semtimedop(ipc, call, args[0], args[1], args[2], 0)
    if number == 97:  # unshare(flags)
        return unshare_call(thread, args[0])
    return backend(call, thread)


def host_backend(call, thread):
    """Handlers that need runner operations, host descriptors or host mappings."""
    number, args, root = call.number, call.args, call.root
    module = FILE_MODULES.get(number)
    if module:
        mask_at = WAIT_MASKS.get(number)
        mask, size = args[mask_at:mask_at + 2] if mask_at else (0, 0)
        if number == 72 and args[5]:  # pselect6 packs both in its last argument.
            pair = memory.read(root, args[5], 16)
            if pair is None:
                return -EFAULT
            mask, size = struct.unpack("<QQ", pair)
        if mask:
            if size != 8:
                return -EINVAL
            data = memory.read(root, mask, 8)
            if data is None:
                return -EFAULT
            with records_lock:
                s = thread.signals
                s.saved_mask, s.mask = s.mask, struct.unpack("<Q", data)[0] & ~UNBLOCKABLE
        reload = linux_shared.before(call, thread.group.files)
        if getattr(call, "filesystem_request", False):
            result = linux_files.descriptor_client.filesystem_request(call, thread)
        else:
            result = module.handle(call, thread.files, ns=thread.ns)
        if reload:
            linux_shared.after(reload)
        flags_at = SEND_FLAGS.get(number)
        if result == -EPIPE and (number in (64, 66, 68, 71) or flags_at and not args[flags_at] & linux_net.MSG_NOSIGNAL):
            with records_lock:
                actions = send_thread(thread, SIGPIPE, siginfo(SIGPIPE, SI_USER, call.tgid, 0))
            run(actions)
        return result
    if number == 93:
        return exit_thread(call, thread)
    if number == 94:
        return 0
    if number == 96:
        thread.clear_child_tid = args[0]
        with records_lock:
            return thread.group.ns.pid.to_local(call.tid)
    if number == 220:
        return clone(call, thread)
    if number == 221:
        return execve(call, thread)
    if number == 281:
        return execveat(call, thread)
    if number == 280:
        return bpf_call(call, thread)
    if number in (214, 215, 216, 222, 226, 233, 196, 197):
        group = thread.group
        with group.lock, linux_shared.LOCK:
            space = group.space
            space.ops = []
            if number == 222:
                result = map_call(call, space, group.files, args, ns=group.ns)
            elif number == 215:
                result = space.munmap(args[0], args[1])
            elif number == 216:
                result = space.mremap(root, args[0], args[1], args[2], args[3], args[4])
            elif number == 226:
                result = space.mprotect(args[0], args[1], args[2])
            elif number == 214:
                result = space.brk(args[0])
            elif number == 196:
                result = shmat(call, group.ns.ipc, space, *args[:3])
            elif number == 197:
                result = shmdt(space, args[0])
            else:
                result = space.madvise(args[0], args[1], args[2])
            linux_shared.settle()
            call.reply(result, space.ops)
        return None
    if number == 227:
        return msync(thread.group, *args[:3])
    if number == 39:  # umount2(target, flags)
        if not has_sys_admin(thread):
            return -EPERM
        return linux_files.Calls(call, thread.files, ns=thread.ns).umount2(args[0], args[1])
    if number == 40:  # mount(source, target, fstype, flags, data)
        if not has_sys_admin(thread):
            return -EPERM
        return linux_files.Calls(call, thread.files, ns=thread.ns).mount(*args[:5])
    if number == 41:  # pivot_root(new_root, put_old)
        if not has_sys_admin(thread):
            return -EPERM
        return linux_files.Calls(call, thread.files, ns=thread.ns).pivot_root(args[0], args[1])
    if number == 51:  # chroot(path)
        if not has_sys_admin(thread):
            return -EPERM
        return linux_files.Calls(call, thread.files, ns=thread.ns).chroot(args[0])
    if number == 268:  # setns(fd, nstype)
        return setns_call(thread, args[0], args[1])
    ipc = thread.group.ns.ipc
    if number == 194:
        return linux_shared.shmget(ipc, args[0], args[1], args[2], call.tgid, int(time.time()))
    if number == 195:
        return linux_shared.shmctl(ipc, memory, root, args[0], args[1], args[2], int(time.time()))
    return -ENOSYS


class Call:
    """One pending syscall. reply() sends its completion exactly once:
    later replies, from a wait a signal already ended, do nothing."""
    channel = None
    lock = threading.Lock()
    claim = threading.Lock()

    def __init__(self, request, tid, number, args, root, tgid, reserved, base, continuation=0):
        self.request, self.tid, self.number, self.args = request, tid, number, args
        self.root, self.tgid, self.reserved, self.base = root, tgid, reserved, base
        self.continuation = continuation
        self.done = False
        self.actions = []
        self.notices = []  # NOTIFY operations to send with the reply.

    @staticmethod
    def send(packet):
        with Call.lock:
            Call.channel.sendall(packet)

    def reply(self, result, ops=(), trace=True):
        """trace=False leaves the call out of the syscall trace on stderr."""
        with Call.claim:
            if self.done:
                return
            self.done = True
        result, ops = on_return(self, result, ops)
        if self.tgid == 1 and ((self.number in (93, 94) and self.continuation != SECCOMP_HANDOFF)
                               or any(op[0] == KILL for op in ops)):
            for flush in before_stop:
                if flush() < 0:
                    raise OSError("could not flush guest storage")
        if linux_files.descriptor_client:
            linux_files.descriptor_client.complete(self, result)
        ops = [*ops, *self.notices]
        run(self.actions)
        trace_env = os.environ.get("NANO_TRACE")
        if trace and ((not linux_tty.console and trace_env != "0") or (trace_env and trace_env != "0")):
            name = NAMES.get(self.number, "unknown")
            backend = f" backend={self.backend_op}" if hasattr(self, "backend_op") else ""
            values = ",".join(map(str, self.args))
            shown = hex(result) if self.number in (216, 222) and result > 0 else result
            os.write(2, f"linux pid={self.tgid} tid={self.tid} req={self.request} "
                        f"{name}[{self.number}]({values}) -> {shown}{backend}\n".encode())
        # Memory pages belong to the thread group, so the reply names it.
        packet = REPLY.pack(self.request, result, self.tgid, len(ops))
        for op in ops:
            packet += OP.pack(*op[:4])
            if op[0] == LOAD:  # Byte offset, length, and the bytes.
                packet += struct.pack("<QQ", op[4], len(op[5])) + op[5]
            elif op[0] == SHARE:  # The first page's physical address.
                packet += struct.pack("<Q", op[4])
        if any(op[0] == FORK for op in ops):
            # A direct write must finish before fork protects the PTEs, or
            # walk them after protection. Order the barrier on the same stream.
            with memory.copyout:
                Call.send(packet)
                memory.prepare(0, 0)
        else:
            Call.send(packet)


catalog = {}  # Linux app name -> (host path, argv)
LAUNCH_ERRORS = {linux_exec.ENOEXEC: "not a static AArch64 Linux executable",
                 linux_exec.ELIBBAD: "its interpreter is not a usable ELF file",
                 linux_exec.E2BIG: "arguments exceed 64 KiB", linux_exec.ENOMEM: "file too large",
                 linux_files.ENOENT: "no such file, or its interpreter is missing from NANO_ROOT", linux_exec.EACCES: "permission denied"}


# Backends that depend on the running guest must flush before PID 1 exits.
before_stop = []


def load_catalog(channel, stdin_fd, driver):
    """Reads the runner's startup payload (root mount config, tty flag, and
    Linux apps), mounts the root filesystem, and checks that each app can start.
    Returns an error message, empty if all can."""
    def exactly(count):
        data = b""
        while len(data) < count:
            chunk = channel.recv(count - len(data))
            if not chunk:
                raise EOFError("runner closed the channel")
            data += chunk
        return data
    length = struct.unpack("<I", exactly(4))[0]
    payload = json.loads(exactly(length))
    apps = payload["apps"]
    mount_specs = payload.get("mounts", [])
    if payload.get("guest_files"):
        # Reserve the worker's memory grant before other pool users.
        pages = linux_shared.pool.take(32768)
        if not pages or pages[0] != linux_shared.SERVICE_BASE:
            return "could not reserve filesystem memory"
        from fs import proxy as linux_proxy
        error = linux_proxy.start(driver[0])
        if error:
            return error
        linux_files.descriptor_client = linux_proxy
    interactive = bool(payload.get("tty", False))
    linux_exec.load_vdso(os.path.join(os.path.dirname(sys.argv[0]), "vdso.so"),
                         payload["timer_offset"], payload["realtime_offset_ns"])
    if interactive or os.environ.get("NANO_TTY") == "1":
        console = linux_tty.attach_console(stdin_fd, 1)
        tty_desc = linux_tty.make_slave_description(console, linux_files.O_RDWR, refs=2)
        for i, description in enumerate(standard):
            if os.isatty(description.host):
                standard[i] = tty_desc
        linux_exec.LAUNCH_ENV.append(b"TERM=" + os.fsencode(os.environ.get("TERM") or "xterm"))
    if mount_specs:
        table = linux_fs.MountTable()
        for spec in mount_specs:
            try:
                if spec["op"] == "disk-el0":
                    from fs.worker import WorkerFS
                    backend = WorkerFS(*driver, read_only=spec["ro"])
                    table.mount(spec["target"], backend)
                    before_stop.append(backend.sync)
                elif linux_files.descriptor_client:
                    table.apply_guest_spec(spec)
                else:
                    table.apply_spec(spec)
            except Exception as error:
                table.close()
                return f"{spec.get('op', 'mount')} {spec.get('source', '')}:{spec.get('target', '')}: {error}"
        linux_files.fs = table
    elif os.environ.get("NANO_ROOT"):
        table = linux_fs.MountTable()
        try:
            table.mount("/", linux_fs.HostFS(os.environ["NANO_ROOT"], read_only=False))
        except Exception as error:
            return f"NANO_ROOT {os.environ['NANO_ROOT']}: {error}"
        linux_files.fs = table
    if (linux_files.fs is not None
            and ("sys", "fs", "cgroup") not in linux_files.fs.mounts
            and linux_files.fs.lstat(["sys"]) is not None):
        linux_files.fs.mount("/sys/fs/cgroup", linux_tmpfs.Cgroup2FS())
    global root_ns
    if linux_files.descriptor_client:
        # The guest VFS keeps the table. Python's tables name namespaces.
        root_ns = linux_ns.Namespaces(mnt=linux_files.fs or linux_fs.MountTable())
        try:
            linux_files.descriptor_client.initialize(linux_files.fs, root_ns.mnt.id)
        except (OSError, ValueError) as error:
            return f"initial mounts: {error}"
    else:
        root_ns = linux_ns.Namespaces(mnt=linux_files.fs)
    for app in apps:
        argv = [os.fsencode(word) for word in app["argv"]]
        guest = bool(app.get("guest", False))
        result = linux_exec.launch(app["path"], argv, guest=guest)
        if isinstance(result, int):
            reason = LAUNCH_ERRORS.get(-result, f"error {-result}")
            return f"{app['path']}: {reason}"
        catalog[os.fsencode(app["name"])] = (app["path"], argv, guest)
    return ""


def start(call):
    """The first check from a Linux app the kernel launched: x0 and x1 name
    its catalog entry in guest RAM. The reply execs the app's file."""
    name = memory.physical(call.args[0], call.args[1])
    app = catalog.get(name)
    program = linux_exec.launch(*app) if app else -linux_exec.ENOEXEC
    thread = thread_for(call)
    thread.name = (name or b"")[:15]
    # A launch is not a syscall, so it stays out of the trace.
    if isinstance(program, int):
        # The file changed since startup.
        call.reply(0, [(KILL, 0, SIGKILL, 0)], trace=False)
    else:
        record(thread.group, program)
        pid = thread.group.ns.pid.to_local(call.tgid)
        call.reply(0, [*program.ops, (CONTEXT, 0, call.tgid, pid)], trace=False)


def grow_for_call(call, thread):
    """A call made with SP below the mapped stack, whose buffers may lie
    there, first grows the stack and runs again. Returns whether it did."""
    frame = memory.frame(call.base)
    if not STACK_BOTTOM <= frame[31] < STACK_TOP:
        return False
    group = thread.group
    with group.lock:
        space = group.space
        space.ops = []
        if not space.grow_stack(frame[31]):
            return False
        frame[32] -= 4
        memory.set_frame(call.base, frame)
        call.reply(linux_files.signed(call.args[0]), space.ops, trace=False)
    return True


def init_shared(runtime):
    linux_proc.service = runtime
    linux_tty.init(runtime)
    linux_sysv.init(runtime)


def serve(channel):
    global memory, timers
    _, fds, _, _ = socket.recv_fds(channel, 1, 6)
    if len(fds) not in (4, 5, 6):
        raise RuntimeError("expected guest RAM, host memory, stdin and copyout descriptors")
    memory = linux_files.memory = GuestMemory(fds[0], fds[1], fds[3])
    memory.lazy = lazy_flags
    linux_shared.window = memory.host
    init_shared(sys.modules[__name__])
    linux_events.init(sys.modules[__name__])
    linux_files.tty = linux_tty
    linux_files.block = block_poll
    linux_files.creds = current_creds
    linux_files.net_ioctl = linux_net.socket_ioctl
    linux_files.inotify_notify = linux_events.inotify_notify
    linux_files.inotify_cookie = linux_events.inotify_cookie
    def _cg2_resolve_pid(val):
        call = getattr(linux_proc.caller, "call", None)
        if call is None:
            return (None, None)
        with records_lock:
            group = groups.get(call.tgid)
            if group is None:
                return (None, None)
            pns = group.ns.pid
            if val == 0:
                return (group.tgid, pns)
            tgid = pns.to_global(val)
            return (tgid, pns) if tgid is not None else (None, None)
    linux_tmpfs.cgroup2_resolve_pid = _cg2_resolve_pid
    linux_tmpfs.cgroup2_notify = linux_events.inotify_notify
    linux_locks.block = block
    standard.extend(linux_files.standard_descriptions(fds[2]))
    timers = Timers()
    error = load_catalog(channel, fds[2], fds[4:])
    channel.sendall(struct.pack("<I", len(error.encode())) + error.encode())
    if error:
        return
    Call.channel = channel

    def handle(call):
        try:
            if call.continuation == SECCOMP_HANDOFF:
                blocked, result = seccomp_check(call)
                if not blocked:
                    # Still inside the syscall. Leave signal delivery, VFS
                    # notices and return registers to the final endpoint.
                    Call.send(REPLY.pack(call.request, 0, call.tgid, 1) + OP.pack(CONTINUE, 0, 0, 0))
                elif result is not None:
                    call.reply(result)
                return
            if call.number == CHECK:
                with records_lock:
                    new = call.tid not in threads
                if new:
                    start(call)
                    return
            thread = thread_for(call)
            with records_lock:
                thread.call = call
            linux_proc.caller.call = call
            if linux_files.descriptor_client:
                linux_files.descriptor_client.prepare(call)
                result = linux_files.descriptor_client.intercept(call, thread)
                if result is not None:
                    call.reply(result)
                    return
            if call.number < CHECK and grow_for_call(call, thread):
                return
            result = dispatch(call, host_backend)
            if result is not None:
                call.reply(result)
        except Exception as error:
            client = linux_files.descriptor_client
            if client and isinstance(error, client.Redirect):
                call.reply(client.redirect(call, error))
                return
            traceback.print_exc(file=sys.stderr)
            linux_net.cleanup()
            os._exit(1)  # Disconnect the runner instead of stranding a pending call.

    with channel.makefile("rb") as stream, concurrent.futures.ThreadPoolExecutor(WORKERS) as pool:
        while header := stream.read(HEADER.size):
            if len(header) != HEADER.size:
                raise EOFError("truncated syscall request")
            request, tid, number, *args, root, tgid, reserved, base, continuation = HEADER.unpack(header)
            if number == EXITED:
                exited(tid, args[0])
                continue
            pool.submit(handle, Call(request, tid, number, args, root, tgid, reserved, base, continuation))
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        linux_shared.flush_all()
        if root_ns is not None and root_ns.mnt is not None:
            root_ns.mnt.registry.close()
        linux_net.cleanup()
        os._exit(0)  # The VM has gone away, including any blocked callers.


def terminated(signum, frame):
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    linux_shared.flush_all()
    if root_ns is not None and root_ns.mnt is not None:
        root_ns.mnt.registry.close()
    linux_net.cleanup()
    os._exit(0)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, terminated)  # The runner ends the service so.
    serve(socket.socket(fileno=0))
