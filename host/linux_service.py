"""Linux/arm64 syscall service. fd 0 is a full-duplex socket to Nano."""
import bisect
import concurrent.futures
import heapq
import mmap
import os
import socket
import struct
import threading
import time

import linux_exec
import linux_files

# Linux errno values. Python's errno module has the host's, which differ
# (ENOSYS is 78 on macOS).
EPERM, EINTR, EBADF, EAGAIN, ENOMEM, EFAULT, EEXIST, EINVAL, EPIPE, ENOSYS = \
    1, 4, 9, 11, 12, 14, 17, 22, 32, 38
EIO, ESRCH, ENOTTY, ETIMEDOUT, ECHILD = 5, 3, 25, 110, 10

# request, thread ID, number, six args, root table, thread group ID, and the
# ID the kernel set aside for a clone's new thread.
HEADER = struct.Struct("<12Q")
REPLY = struct.Struct("<QqQI")
OP = struct.Struct("<IIQQ")
EXITED = 0xFFFFFFFFFFFFFFFF  # Pseudo syscall number: the process is gone.
NOT_STARTED = 0xFFFFFFFFFFFFFFFF  # Its exit status when a fork failed in the kernel.
NAMES = {number: name for number, (name, _) in linux_files.SYSCALLS.items()}
NAMES.update({93: "exit", 94: "exit_group", 96: "set_tid_address",
         98: "futex", 101: "nanosleep", 113: "clock_gettime", 115: "clock_nanosleep",
         123: "sched_getaffinity", 124: "sched_yield", 132: "sigaltstack",
         134: "rt_sigaction", 135: "rt_sigprocmask", 172: "getpid", 178: "gettid",
         160: "uname", 173: "getppid", 174: "getuid", 175: "geteuid", 176: "getgid", 177: "getegid", 158: "getgroups",
         215: "munmap", 220: "clone", 222: "mmap", 226: "mprotect", 233: "madvise",
         129: "kill", 154: "setpgid", 155: "getpgid", 156: "getsid", 157: "setsid",
         214: "brk", 221: "execve", 260: "wait4"})

# Address-space operations returned to the runner, which backs MAP with
# zeroed host pages. Flags use ELF PF_X (1), PF_W (2), PF_R (4).
UNMAP, MAP, PROTECT = 1, 2, 3
# Starts the clone's thread: stack as the address, thread pointer as the page
# count, and SET_TLS in the flags. FORK starts a child the same way on a copy
# of the address space. EXEC and LOAD come from linux_exec.
SPAWN, SET_TLS, FORK = 4, 1, 5
LOAD = linux_exec.LOAD

PAGE = 16384
STACK_TOP = 1 << 47
STACK = (STACK_TOP - 128 * 1024, STACK_TOP)
MMAP_BASE = 1 << 36  # Executables load below; mmap without MAP_FIXED stays above.
BRK_BASE = MMAP_BASE  # The program break grows up from here.
# Virtual ranges a process cannot map (see SPEC.md).
RESERVED = [(0x10000000, 0x12000000), (0x40000000, 0x42000000),
            (0x1_0000_0000, 0x3_0000_0000), STACK]

PROT_READ, PROT_WRITE, PROT_EXEC = 1, 2, 4
MAP_SHARED, MAP_PRIVATE, MAP_FIXED, MAP_ANONYMOUS = 0x1, 0x2, 0x10, 0x20
MAP_FIXED_NOREPLACE = 0x100000
MADV_DONTNEED = 4


RAM_BASE, RAM_SIZE = 0x40000000, 32 << 20
HOST_BASE, HOST_SIZE = 0x1_0000_0000, 8 << 30
ADDRESS = 0x0000_FFFF_FFFF_C000
USER, READ_ONLY, OWNED = 1 << 6, 1 << 7, 1 << 55


class GuestMemory:
    """Process memory, reached through the runner's shared RAM and host window.

    Translation walks the caller's stage-1 tables in shared RAM. Only pages the
    process owns and EL0 may access count; writes also need EL0 write access.
    The caller is blocked in its syscall, so its tables are stable here.
    """

    def __init__(self, ram_fd, host_fd):
        self.ram = mmap.mmap(ram_fd, RAM_SIZE)
        self.host = mmap.mmap(host_fd, HOST_SIZE)

    def _descriptor(self, table, index):
        if not RAM_BASE <= table < RAM_BASE + RAM_SIZE:
            return 0
        return struct.unpack_from("<Q", self.ram, table - RAM_BASE + index * 8)[0]

    def _page(self, root, va, write):
        """(buffer, offset) for the page holding va, or None."""
        if va >> 47:
            return None
        table = root
        for shift in (36, 25):
            descriptor = self._descriptor(table, (va >> shift) & 2047)
            if descriptor & 3 != 3:
                return None
            table = descriptor & ADDRESS
        leaf = self._descriptor(table, (va >> 14) & 2047)
        if leaf & 3 != 3 or not leaf & OWNED or not leaf & USER or (write and leaf & READ_ONLY):
            return None
        physical = (leaf & ADDRESS) | (va & (PAGE - 1))
        if RAM_BASE <= physical < RAM_BASE + RAM_SIZE:
            return self.ram, physical - RAM_BASE
        if HOST_BASE <= physical < HOST_BASE + HOST_SIZE:
            return self.host, physical - HOST_BASE
        return None

    def _pieces(self, root, va, length, write):
        """Page-sized (buffer, offset, count) pieces of the accessible prefix."""
        pieces = []
        while length > 0:
            page = self._page(root, va, write)
            if page is None:
                break
            count = min(length, PAGE - va % PAGE)
            pieces.append((*page, count))
            va += count
            length -= count
        return pieces

    def read(self, root, va, length, partial=False):
        """Bytes at va, or None if any byte is inaccessible (unless partial)."""
        pieces = self._pieces(root, va, length, False)
        data = b"".join(buffer[offset:offset + count] for buffer, offset, count in pieces)
        return data if partial or len(data) == length else None

    def writable(self, root, pieces, total):
        """Whether the first total bytes of (va, length) pieces are writable."""
        for va, length in pieces:
            length = min(length, total)
            if sum(count for *_, count in self._pieces(root, va, length, True)) != length:
                return False
            total -= length
            if total == 0:
                break
        return True

    def string(self, root, va, limit):
        """NUL-terminated bytes at va without the NUL, None if inaccessible,
        or -ENAMETOOLONG if no NUL comes within limit bytes."""
        data = b""
        while len(data) < limit:
            page = self._page(root, va, False)
            if page is None:
                return None
            buffer, offset = page
            count = min(PAGE - va % PAGE, limit - len(data))
            chunk = buffer[offset:offset + count]
            end = chunk.find(0)
            if end >= 0:
                return data + chunk[:end]
            data += chunk
            va += count
        return -linux_files.ENAMETOOLONG

    def write(self, root, va, data):
        """Copies data to va. Fails without writing if any byte is inaccessible."""
        pieces = self._pieces(root, va, len(data), True)
        if sum(count for *_, count in pieces) != len(data):
            return False
        done = 0
        for buffer, offset, count in pieces:
            buffer[offset:offset + count] = data[done:done + count]
            done += count
        return True


def page_flags(prot):
    return ((prot & PROT_READ and 4) | (prot & PROT_WRITE and 2)
            | (prot & PROT_EXEC and 1))


class AddressSpace:
    """Areas a process created with mmap, as sorted [start, end, prot, backed].

    An unbacked area (PROT_NONE since creation) has no pages; the first
    mprotect that grants access maps fresh ones. Executable images are not
    listed here: they live below MMAP_BASE and the kernel owns their pages.
    """

    def __init__(self):
        self.areas = []
        self.ops = []
        self.brk_end = BRK_BASE

    def copy(self):
        """The areas of a forked child, whose pages the kernel copies."""
        space = AddressSpace()
        space.areas = [list(area) for area in self.areas]
        space.brk_end = self.brk_end
        return space

    def brk(self, addr):
        """Moves the break to addr if it can; returns the break either way."""
        if addr < BRK_BASE:
            return self.brk_end
        old = (self.brk_end + PAGE - 1) & ~(PAGE - 1)
        new = (addr + PAGE - 1) & ~(PAGE - 1)
        if new > old:
            if new > STACK[0] or any(a < new and b > old for a, b, *_ in self.areas):
                return self.brk_end
            self.insert(old, new, PROT_READ | PROT_WRITE, True)
            self.emit(MAP, old, new, PROT_READ | PROT_WRITE)
        elif new < old:
            self.carve(new, old)
            self.emit(UNMAP, new, old)
        self.brk_end = addr
        return addr

    def carve(self, start, end):
        """Removes [start, end) from the list and returns the removed pieces."""
        kept, removed = [], []
        for area in self.areas:
            a, b, prot, backed = area
            if b <= start or a >= end:
                kept.append(area)
                continue
            if a < start:
                kept.append([a, start, prot, backed])
            if b > end:
                kept.append([end, b, prot, backed])
            removed.append([max(a, start), min(b, end), prot, backed])
        self.areas = sorted(kept)
        return removed

    def insert(self, start, end, prot, backed):
        bisect.insort(self.areas, [start, end, prot, backed])

    def emit(self, kind, start, end, prot=0):
        self.ops.append((kind, page_flags(prot), start, (end - start) // PAGE))

    def free_range(self, length, hint):
        """Highest gap in [MMAP_BASE, stack) that fits, preferring the hint."""
        def fits(start):
            end = start + length
            return (MMAP_BASE <= start and end <= STACK[0]
                    and all(b <= start or a >= end for a, b, *_ in self.areas))
        if hint and fits(hint):
            return hint
        top = STACK[0]  # Areas are sorted and disjoint; walk gaps downwards.
        for a, b, *_ in reversed(self.areas):
            if b <= top and top - b >= length:
                break
            top = min(top, a)
        return top - length if top - length >= MMAP_BASE else None

    def mmap(self, addr, length, prot, flags, fd):
        if length == 0 or flags & 3 not in (MAP_SHARED, MAP_PRIVATE) or prot & ~7:
            return -EINVAL
        if not flags & MAP_ANONYMOUS:
            return -EBADF  # No files yet.
        length = (length + PAGE - 1) & ~(PAGE - 1)
        if flags & (MAP_FIXED | MAP_FIXED_NOREPLACE):
            if addr % PAGE:
                return -EINVAL
            end = addr + length
            if end > STACK_TOP or any(addr < b and end > a for a, b in RESERVED):
                return -ENOMEM
            if flags & MAP_FIXED_NOREPLACE and not flags & MAP_FIXED and any(
                    addr < b and end > a for a, b, *_ in self.areas):
                return -EEXIST
            self.carve(addr, end)
            self.emit(UNMAP, addr, end)
        else:
            addr = self.free_range(length, addr & ~(PAGE - 1))
            if addr is None:
                return -ENOMEM
        backed = prot != 0
        self.insert(addr, addr + length, prot, backed)
        if backed:
            self.emit(MAP, addr, addr + length, prot)
        return addr

    def munmap(self, addr, length):
        if addr % PAGE or length == 0:
            return -EINVAL
        end = addr + ((length + PAGE - 1) & ~(PAGE - 1))
        self.carve(addr, end)
        self.emit(UNMAP, addr, min(end, STACK[0]))
        return 0

    def mprotect(self, addr, length, prot):
        if addr % PAGE or prot & ~7:
            return -EINVAL
        end = addr + ((length + PAGE - 1) & ~(PAGE - 1))
        pieces = self.carve(addr, end)
        covered = 0
        for a, b, _, backed in pieces:
            covered += b - a
            if backed:
                self.emit(PROTECT, a, b, prot)
            elif prot:
                self.emit(MAP, a, b, prot)
                backed = True
            self.insert(a, b, prot, backed)
        if covered < end - addr:
            # Image pages (or nothing) outside listed areas.
            self.emit(PROTECT, addr, end, prot)
        return 0

    def madvise(self, addr, length, advice):
        if addr % PAGE:
            return -EINVAL
        if advice == MADV_DONTNEED:
            # Private anonymous pages read back as zero afterwards.
            end = addr + ((length + PAGE - 1) & ~(PAGE - 1))
            for a, b, prot, backed in self.carve(addr, end):
                if backed:
                    self.emit(UNMAP, a, b)
                    if prot:
                        self.emit(MAP, a, b, prot)
                    else:
                        backed = False
                self.insert(a, b, prot, backed)
        return 0


# Signal state for one process. Nothing delivers signals yet; these calls
# record and report what the program asks for, as Linux would.
SIGKILL, SIGSTOP = 9, 19
SIG_BLOCK, SIG_UNBLOCK, SIG_SETMASK = 0, 1, 2
SS_ONSTACK, SS_DISABLE = 1, 2
MINSIGSTKSZ = 5120
SIGACTION = struct.Struct("<QQQQ")  # handler, flags, restorer, mask
STACK_T = struct.Struct("<QiiQ")     # sp, flags, padding, size
UNBLOCKABLE = (1 << (SIGKILL - 1)) | (1 << (SIGSTOP - 1))


class Signals:
    """One thread's mask and alternate stack, plus its group's actions."""

    def __init__(self, actions, mask=0):
        self.mask = mask
        self.actions = actions  # signal number -> packed sigaction, shared
        self.altstack = STACK_T.pack(0, SS_DISABLE, 0, 0)

    def sigaction(self, memory, root, sig, act, oact, size):
        if size != 8 or not 1 <= sig <= 64:
            return -EINVAL
        new = None
        if act:
            if sig in (SIGKILL, SIGSTOP):
                return -EINVAL
            new = memory.read(root, act, SIGACTION.size)
            if new is None:
                return -EFAULT
        if oact and not memory.write(root, oact, self.actions.get(sig, bytes(SIGACTION.size))):
            return -EFAULT
        if new is not None:
            handler, flags, restorer, mask = SIGACTION.unpack(new)
            self.actions[sig] = SIGACTION.pack(handler, flags, restorer, mask & ~UNBLOCKABLE)
        return 0

    def sigprocmask(self, memory, root, how, set_, oldset, size):
        if size != 8:
            return -EINVAL
        change = None
        if set_:
            data = memory.read(root, set_, 8)
            if data is None:
                return -EFAULT
            change = struct.unpack("<Q", data)[0]
            if how not in (SIG_BLOCK, SIG_UNBLOCK, SIG_SETMASK):
                return -EINVAL
        if oldset and not memory.write(root, oldset, struct.pack("<Q", self.mask)):
            return -EFAULT
        if change is not None:
            mask = {SIG_BLOCK: self.mask | change, SIG_UNBLOCK: self.mask & ~change,
                    SIG_SETMASK: change}[how]
            self.mask = mask & ~UNBLOCKABLE
        return 0

    def sigaltstack(self, memory, root, ss, old):
        new = None
        if ss:
            data = memory.read(root, ss, STACK_T.size)
            if data is None:
                return -EFAULT
            sp, flags, _, size = STACK_T.unpack(data)
            if flags & ~(SS_DISABLE | SS_ONSTACK) or flags & SS_DISABLE and flags & SS_ONSTACK:
                return -EINVAL
            if flags & SS_DISABLE:
                new = STACK_T.pack(0, SS_DISABLE, 0, 0)
            elif size < MINSIGSTKSZ:
                return -ENOMEM
            else:
                new = STACK_T.pack(sp, 0, 0, size)
        if old and not memory.write(root, old, self.altstack):
            return -EFAULT
        if new is not None:
            self.altstack = new
        return 0


# A thread's sleep ends when the service sends its reply. Timers holds
# those replies until their deadline, on one thread.
class Timers:
    def __init__(self):
        self.ready = threading.Condition()
        self.heap = []
        self.count = 0
        threading.Thread(target=self.run, daemon=True).start()

    def add(self, deadline, action):
        with self.ready:
            self.count += 1
            heapq.heappush(self.heap, (deadline, self.count, action))
            self.ready.notify()

    def run(self):
        while True:
            with self.ready:
                while not self.heap or self.heap[0][0] > time.monotonic_ns():
                    wait = (self.heap[0][0] - time.monotonic_ns()) / 1e9 if self.heap else None
                    self.ready.wait(wait)
                _, _, action = heapq.heappop(self.heap)
            action()


TIMESPEC = struct.Struct("<qq")
CLOCK_REALTIME, CLOCK_MONOTONIC = 0, 1
CLOCKS = {0: time.time_ns, 1: time.monotonic_ns, 4: time.monotonic_ns,
          5: time.time_ns, 6: time.monotonic_ns, 7: time.monotonic_ns}
TIMER_ABSTIME = 1


def read_timespec(root, address):
    """Nanoseconds in a timespec, or a negative errno."""
    data = memory.read(root, address, TIMESPEC.size)
    if data is None:
        return -EFAULT
    seconds, nanoseconds = TIMESPEC.unpack(data)
    if seconds < 0 or not 0 <= nanoseconds < 1_000_000_000:
        return -EINVAL
    return seconds * 1_000_000_000 + nanoseconds


def monotonic_deadline(clock, nanoseconds, absolute):
    if not absolute:
        return time.monotonic_ns() + nanoseconds
    return nanoseconds - CLOCKS[clock]() + time.monotonic_ns()


FUTEX_WAIT, FUTEX_WAKE, FUTEX_REQUEUE, FUTEX_CMP_REQUEUE = 0, 1, 3, 4
FUTEX_WAIT_BITSET, FUTEX_WAKE_BITSET = 9, 10
FUTEX_PRIVATE, FUTEX_CLOCK_REALTIME = 128, 256
BITSET_ANY = 0xFFFFFFFF


class Futexes:
    """Threads blocked in FUTEX_WAIT, keyed by (thread group, address).

    A waiter's syscall stays pending: waking it sends the reply. Every check
    and change happens under one lock, so a wake that follows the store
    which changed the futex word cannot miss a waiter that saw the old value.
    No memory is shared between thread groups, so private and shared futexes
    behave alike.
    """

    def __init__(self):
        self.lock = threading.Lock()
        self.waiters = {}  # key -> [[call, bitset]]

    def wait(self, call, address, expected, deadline, bitset):
        if address % 4:
            return -EINVAL
        if bitset == 0:
            return -EINVAL
        key = (call.tgid, address)
        with self.lock:
            data = memory.read(call.root, address, 4)
            if data is None:
                return -EFAULT
            if struct.unpack("<I", data)[0] != expected:
                return -EAGAIN
            waiter = [call, bitset]
            self.waiters.setdefault(key, []).append(waiter)
        if deadline is not None:
            timers.add(deadline, lambda: self.expire(key, waiter))
        return None

    def expire(self, key, waiter):
        with self.lock:
            queue = self.waiters.get(key, [])
            if waiter not in queue:
                return
            queue.remove(waiter)
            if not queue:
                del self.waiters[key]
        waiter[0].reply(-ETIMEDOUT)

    def _take(self, key, count, bitset=BITSET_ANY):
        queue = self.waiters.get(key, [])
        taken = [w for w in queue if w[1] & bitset][:max(count, 0)]
        for waiter in taken:
            queue.remove(waiter)
        if not queue:
            self.waiters.pop(key, None)
        return taken

    def wake(self, tgid, address, count, bitset=BITSET_ANY):
        with self.lock:
            taken = self._take((tgid, address), count, bitset)
        for call, _ in taken:
            call.reply(0)
        return len(taken)

    def requeue(self, call, address, count, moved, target, expected):
        key = (call.tgid, address)
        with self.lock:
            if expected is not None:
                data = memory.read(call.root, address, 4)
                if data is None:
                    return -EFAULT
                if struct.unpack("<I", data)[0] != expected:
                    return -EAGAIN
            taken = self._take(key, count)
            shifted = self._take(key, moved)
            if shifted:
                self.waiters.setdefault((call.tgid, target), []).extend(shifted)
        for waiter, _ in taken:
            waiter.reply(0)
        return len(taken) + len(shifted)

    def forget(self, tgid):
        """Drops the waiters of a thread group the kernel has torn down."""
        with self.lock:
            for key in [key for key in self.waiters if key[0] == tgid]:
                del self.waiters[key]

    def futex(self, call, address, op, value, timeout, target, value3):
        # The kernel takes these as 32-bit ints; the upper register bits are
        # unspecified.
        op, value, value3 = op & 0xFFFFFFFF, value & 0xFFFFFFFF, value3 & 0xFFFFFFFF
        command = op & ~(FUTEX_PRIVATE | FUTEX_CLOCK_REALTIME)
        if command in (FUTEX_WAIT, FUTEX_WAIT_BITSET):
            deadline = None
            if timeout:
                nanoseconds = read_timespec(call.root, timeout)
                if nanoseconds < 0:
                    return nanoseconds
                # FUTEX_WAIT takes a relative timeout on CLOCK_MONOTONIC;
                # the bitset form an absolute one on the chosen clock.
                clock = CLOCK_REALTIME if op & FUTEX_CLOCK_REALTIME else CLOCK_MONOTONIC
                deadline = monotonic_deadline(clock, nanoseconds, command == FUTEX_WAIT_BITSET)
            bitset = BITSET_ANY if command == FUTEX_WAIT else value3
            return self.wait(call, address, value, deadline, bitset)
        if command in (FUTEX_WAKE, FUTEX_WAKE_BITSET):
            bitset = BITSET_ANY if command == FUTEX_WAKE else value3
            if bitset == 0:
                return -EINVAL
            return self.wake(call.tgid, address, value, bitset)
        if command in (FUTEX_REQUEUE, FUTEX_CMP_REQUEUE):
            # The timeout argument carries the requeue count here.
            expected = value3 if command == FUTEX_CMP_REQUEUE else None
            return self.requeue(call, address, value, timeout, target, expected)
        return -ENOSYS


CLONE_VM, CLONE_FS, CLONE_FILES, CLONE_SIGHAND = 0x100, 0x200, 0x400, 0x800
CLONE_THREAD, CLONE_SYSVSEM, CLONE_SETTLS = 0x10000, 0x40000, 0x80000
CLONE_PARENT_SETTID, CLONE_CHILD_CLEARTID, CLONE_DETACHED = 0x100000, 0x200000, 0x400000
CLONE_CHILD_SETTID = 0x1000000
CLONE_VFORK = 0x4000
THREAD_FLAGS = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD
CLONE_KNOWN = (THREAD_FLAGS | CLONE_SYSVSEM | CLONE_SETTLS | CLONE_PARENT_SETTID
               | CLONE_CHILD_CLEARTID | CLONE_DETACHED | CLONE_CHILD_SETTID)


class Group:
    """What a thread group's threads share: memory areas, signal actions, and
    files, plus its place among processes.

    The lock orders their memory decisions with the replies that carry them,
    since the kernel applies replies in the order they are sent. Family
    fields (parent, children, waiters, status) change under records_lock.
    """

    def __init__(self, tgid, parent=None):
        self.lock = threading.Lock()
        self.tgid = tgid
        if parent is None:
            self.space = AddressSpace()
            self.actions = {}
            self.files = linux_files.Files(standard)
            self.parent, self.pgid, self.sid = 0, tgid, tgid
        else:
            with parent.lock:
                self.space = parent.space.copy()
                self.actions = dict(parent.actions)
            self.files = parent.files.fork()
            self.parent, self.pgid, self.sid = parent.tgid, parent.pgid, parent.sid
        self.children = {}  # pid -> Group, kept after exit until reaped
        self.waiters = []   # pending wait4 calls
        self.status = None  # wait status once the process has exited


class Thread:
    def __init__(self, group, mask=0):
        self.group = group
        self.signals = Signals(group.actions, mask)
        self.clear_child_tid = 0


groups = {}   # thread group ID -> Group
threads = {}  # thread ID -> Thread
records_lock = threading.Lock()
memory = None
standard = []  # Descriptions of the runner's stdin, stdout, and stderr
futexes = Futexes()
timers = None


def thread_for(call):
    with records_lock:
        thread = threads.get(call.tid)
        if thread is None:
            group = groups.get(call.tgid)
            if group is None:
                group = groups[call.tgid] = Group(call.tgid)
            thread = threads[call.tid] = Thread(group)
        return thread


def fork(call, thread, flags, stack, tls):
    """Starts a child process on a copy of the caller's memory and state.
    vfork runs as fork: the parent does not wait for the child's exec."""
    pid = call.reserved
    if pid == 0:
        return -EAGAIN
    parent = thread.group
    child = Group(pid, parent)
    leader = Thread(child, thread.signals.mask)
    leader.signals.altstack = thread.signals.altstack
    with records_lock:
        groups[pid] = child
        threads[pid] = leader
        parent.children[pid] = child
    call.reply(pid, [(FORK, SET_TLS if flags & CLONE_SETTLS else 0, stack, tls)])
    return None


def clone(call, thread):
    flags, stack, parent_tid, tls, child_tid = call.args[:5]
    if not flags & CLONE_THREAD:
        # The exit signal is accepted; nothing delivers it yet.
        allowed = CLONE_VFORK | CLONE_SETTLS | (CLONE_VM if flags & CLONE_VFORK else 0)
        if flags & ~0xFF & ~allowed:
            return -ENOSYS
        return fork(call, thread, flags, stack, tls)
    if flags & 0xFF or flags & ~CLONE_KNOWN & ~0xFF:
        return -EINVAL if flags & 0xFF and flags & CLONE_THREAD else -ENOSYS
    if flags & THREAD_FLAGS != THREAD_FLAGS:
        return -ENOSYS
    tid = call.reserved
    if tid == 0:
        return -EAGAIN
    packed = struct.pack("<i", tid)
    if flags & CLONE_PARENT_SETTID and not memory.write(call.root, parent_tid, packed):
        return -EFAULT
    if flags & CLONE_CHILD_SETTID and not memory.write(call.root, child_tid, packed):
        return -EFAULT
    child = Thread(thread.group, thread.signals.mask)
    if flags & CLONE_CHILD_CLEARTID:
        child.clear_child_tid = child_tid
    with records_lock:
        threads[tid] = child
    call.reply(tid, [(SPAWN, SET_TLS if flags & CLONE_SETTLS else 0, stack, tls)])
    return None


def exit_thread(call, thread):
    # Linux clears the registered word and wakes one waiter, which is how
    # pthread_join learns the thread is gone.
    address = thread.clear_child_tid
    if address and memory.write(call.root, address, bytes(4)):
        futexes.wake(call.tgid, address, 1)
    with records_lock:
        threads.pop(call.tid, None)
    return 0


SIG_IGN = 1


def execve(call, thread):
    """Replaces the caller's program. Only a group's leader may exec."""
    if call.tid != call.tgid:
        return -ENOSYS
    group = thread.group
    path = linux_files.Calls(call, group.files).path(call.args[0])
    if isinstance(path, int):
        return path
    argv = linux_exec.strings(memory, call.root, call.args[1])
    if isinstance(argv, int):
        return argv
    envp = linux_exec.strings(memory, call.root, call.args[2])
    if isinstance(envp, int):
        return envp
    ops = linux_exec.prepare(group.files.cwd, os.fsencode(path), argv, envp)
    if isinstance(ops, int):
        return ops
    # Past this point the old program is gone, as on Linux. The kernel ends
    # the group's other threads.
    with records_lock:
        for tid in [t for t, other in threads.items() if other.group is group and t != call.tid]:
            del threads[tid]
    with group.lock:
        group.space = AddressSpace()
        # Handlers point into the old image; ignored signals stay ignored.
        for sig in [sig for sig, action in group.actions.items() if SIGACTION.unpack(action)[0] != SIG_IGN]:
            del group.actions[sig]
        group.files.exec()
        thread.signals.altstack = STACK_T.pack(0, SS_DISABLE, 0, 0)
        thread.clear_child_tid = 0
        call.reply(0, ops)
    return None


WNOHANG, WUNTRACED, WCONTINUED = 1, 2, 8
WAIT_OPTIONS = WNOHANG | WUNTRACED | WCONTINUED | 0x20000000 | 0x40000000 | 0x80000000
RUSAGE_SIZE = 144
SIGSEGV = 11


def wait_status(status):
    """A kernel exit status as a wait status: an exit code, or a fault as SIGSEGV."""
    return (status & 0xFF) << 8 if status < 256 else SIGSEGV


class Waiter:
    def __init__(self, call, pid, status, rusage):
        self.call, self.pid, self.status, self.rusage = call, pid, status, rusage


def matches(group, child, pid):
    if pid > 0:
        return child.tgid == pid
    if pid == -1:
        return True
    return child.pgid == (group.pgid if pid == 0 else -pid)


def reap(group, waiter):
    """Collects an exited child for waiter: its PID, -ECHILD when nothing can
    match, or None to keep waiting. Hold records_lock."""
    candidates = [child for child in group.children.values() if matches(group, child, waiter.pid)]
    if not candidates:
        return -ECHILD
    for child in candidates:
        if child.status is None:
            continue
        root = waiter.call.root
        if waiter.status and not memory.write(root, waiter.status, struct.pack("<i", child.status)):
            return -EFAULT
        if waiter.rusage and not memory.write(root, waiter.rusage, bytes(RUSAGE_SIZE)):
            return -EFAULT
        del group.children[child.tgid]
        return child.tgid
    return None


def wait4(call, group):
    pid = linux_files.signed(call.args[0], 32)
    status, options, rusage = call.args[1], call.args[2] & 0xFFFFFFFF, call.args[3]
    if options & ~WAIT_OPTIONS:
        return -EINVAL
    waiter = Waiter(call, pid, status, rusage)
    with records_lock:
        result = reap(group, waiter)
        if result is None:
            if options & WNOHANG:
                return 0
            group.waiters.append(waiter)
    return result


def exited(tgid, status):
    """The kernel tore down tgid's address space after it exited with status."""
    replies = []
    with records_lock:
        group = groups.pop(tgid, None)
        for gone in [t for t, thread in threads.items() if thread.group is group]:
            del threads[gone]
        if group:
            parent = groups.get(group.parent)
            if status == NOT_STARTED:
                if parent:
                    parent.children.pop(tgid, None)
            elif parent and tgid in parent.children:
                group.status = wait_status(status)
                for waiter in list(parent.waiters):
                    result = reap(parent, waiter)
                    if result is not None:
                        parent.waiters.remove(waiter)
                        replies.append((waiter.call, result))
            # Orphans are nobody's to wait for; their zombies go now.
            for child in group.children.values():
                child.parent = 0
            group.children.clear()
            group.waiters.clear()
    futexes.forget(tgid)
    if group:
        group.files.close_all()
    for call, result in replies:
        call.reply(result)


def processes(call, group):
    """getppid, process groups, sessions, and kill's existence check."""
    number, args = call.number, call.args
    if number == 173:
        with records_lock:
            return group.parent if group.parent in groups else 0
    if number == 157:
        with records_lock:
            if group.pgid == group.tgid:
                return -EPERM
            group.pgid = group.sid = group.tgid
            return group.tgid
    pid = linux_files.signed(args[0], 32)
    with records_lock:
        if number == 129:
            sig = args[1] & 0xFFFFFFFF
            if sig > 64:
                return -EINVAL
            if pid > 0:
                targets = [groups[pid]] if pid in groups else []
            else:
                targets = [g for g in groups.values()
                           if pid == -1 or g.pgid == (group.pgid if pid == 0 else -pid)]
            if not targets:
                return -ESRCH
            return 0 if sig == 0 else -ENOSYS  # Nothing delivers signals yet.
        target = group if pid in (0, group.tgid) else groups.get(pid)
        if number == 154:
            pgid = linux_files.signed(args[1], 32)
            if pgid < 0:
                return -EINVAL
            if target is None or target is not group and target.tgid not in group.children:
                return -ESRCH
            target.pgid = pgid or target.tgid
            return 0
        if target is None:
            return -ESRCH
        return target.pgid if number == 155 else target.sid


def sleep(call, deadline):
    timers.add(deadline, lambda: call.reply(0))
    return None


def dispatch(call):
    """Returns the result, or None once the call has replied or will later."""
    number, args, root = call.number, call.args, call.root
    if number == 172:
        return call.tgid
    if number in (174, 175, 176, 177):
        return 0
    if number == 158:
        return 0  # No supplementary groups.
    if number == 160:
        # struct utsname: six NUL-padded 65-byte fields.
        fields = (b"Linux", b"nano", b"6.1.0-nano", b"#1 Nano", b"aarch64", b"(none)")
        return 0 if memory.write(root, args[0], b"".join(f.ljust(65, b"\0") for f in fields)) else -EFAULT
    if number == 178:
        return call.tid
    if number == 124:
        return 0  # The kernel's timer preempts; yielding early is optional.
    if number == 113:
        clock = CLOCKS.get(args[0])
        if clock is None:
            return -EINVAL
        now = clock()
        if not memory.write(root, args[1], TIMESPEC.pack(*divmod(now, 1_000_000_000))):
            return -EFAULT
        return 0
    if number in (101, 115):
        clock, flags, request = (CLOCK_MONOTONIC, 0, args[0]) if number == 101 else args[:3]
        if clock not in CLOCKS:
            return -EINVAL
        nanoseconds = read_timespec(root, request)
        if nanoseconds < 0:
            return nanoseconds
        return sleep(call, monotonic_deadline(clock, nanoseconds, flags & TIMER_ABSTIME))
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
    thread = thread_for(call)
    if number in linux_files.SYSCALLS:
        return linux_files.handle(call, thread.group.files)
    if number == 93:
        return exit_thread(call, thread)
    if number == 94:
        return 0
    if number == 96:
        thread.clear_child_tid = args[0]
        return call.tid
    if number == 220:
        return clone(call, thread)
    if number == 221:
        return execve(call, thread)
    if number == 260:
        return wait4(call, thread.group)
    if number in (129, 154, 155, 156, 157, 173):
        return processes(call, thread.group)
    if number in (132, 134, 135):
        signals = thread.signals
        if number == 132:
            return signals.sigaltstack(memory, root, args[0], args[1])
        with thread.group.lock:  # Actions are shared by the group.
            if number == 134:
                return signals.sigaction(memory, root, *args[:4])
        return signals.sigprocmask(memory, root, *args[:4])
    if number in (214, 215, 222, 226, 233):
        group = thread.group
        with group.lock:
            space = group.space
            space.ops = []
            if number == 222:
                result = space.mmap(args[0], args[1], args[2], args[3], args[4])
            elif number == 215:
                result = space.munmap(args[0], args[1])
            elif number == 226:
                result = space.mprotect(args[0], args[1], args[2])
            elif number == 214:
                result = space.brk(args[0])
            else:
                result = space.madvise(args[0], args[1], args[2])
            call.reply(result, space.ops)
        return None
    return -ENOSYS


class Call:
    """One pending syscall. reply() sends its completion exactly once."""
    channel = None
    lock = threading.Lock()

    def __init__(self, request, tid, number, args, root, tgid, reserved):
        self.request, self.tid, self.number, self.args = request, tid, number, args
        self.root, self.tgid, self.reserved = root, tgid, reserved

    def reply(self, result, ops=()):
        name = NAMES.get(self.number, "unknown")
        values = ",".join(map(str, self.args))
        shown = hex(result) if self.number == 222 and result > 0 else result
        os.write(2, f"linux pid={self.tgid} tid={self.tid} req={self.request} "
                    f"{name}[{self.number}]({values}) -> {shown}\n".encode())
        # Memory pages belong to the thread group, so the reply names it.
        packet = REPLY.pack(self.request, result, self.tgid, len(ops))
        for op in ops:
            packet += OP.pack(*op[:4])
            if op[0] == LOAD:  # Byte offset, length, and the bytes.
                packet += struct.pack("<QQ", op[4], len(op[5])) + op[5]
        with Call.lock:
            Call.channel.sendall(packet)


def serve(channel):
    global memory, timers
    _, fds, _, _ = socket.recv_fds(channel, 1, 3)
    if len(fds) != 3:
        raise RuntimeError("expected guest RAM, host memory, and stdin descriptors")
    memory = linux_files.memory = GuestMemory(*fds[:2])
    standard.extend(linux_files.standard_descriptions(fds[2]))
    if os.environ.get("NANO_ROOT"):
        linux_files.root = os.path.realpath(os.environ["NANO_ROOT"])
    timers = Timers()
    Call.channel = channel

    def handle(call):
        try:
            result = dispatch(call)
            if result is not None:
                call.reply(result)
        except Exception:
            os._exit(1)  # Disconnect the runner instead of stranding a pending call.

    with channel.makefile("rb") as stream, concurrent.futures.ThreadPoolExecutor(64) as pool:
        while header := stream.read(HEADER.size):
            if len(header) != HEADER.size:
                raise EOFError("truncated syscall request")
            request, tid, number, *args, root, tgid, reserved = HEADER.unpack(header)
            if number == EXITED:
                exited(tid, args[0])
                continue
            pool.submit(handle, Call(request, tid, number, args, root, tgid, reserved))
        os._exit(0)  # The VM has gone away, including any blocked callers.


if __name__ == "__main__":
    serve(socket.socket(fileno=0))
