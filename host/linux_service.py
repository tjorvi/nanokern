"""Linux/arm64 syscall service. fd 0 is a full-duplex socket to Nano."""
import bisect
import concurrent.futures
import heapq
import json
import mmap
import os
import select
import signal
import socket
import stat
import struct
import sys
import threading
import time
import traceback

import linux_exec
import linux_events
import linux_files
import linux_fs
import linux_locks
import linux_net
import linux_ns
import linux_proc
import linux_seccomp
import linux_shared
import linux_sysv
import linux_tmpfs
import linux_tty

# Linux errno values. Python's errno module has the host's, which differ
# (ENOSYS is 78 on macOS).
EPERM, EINTR, EBADF, EAGAIN, ENOMEM, EFAULT, EEXIST, EINVAL, EPIPE, ENOSYS = \
    1, 4, 9, 11, 12, 14, 17, 22, 32, 38
EIO, ESRCH, ENOTTY, ETIMEDOUT, ECHILD, EACCES = 5, 3, 25, 110, 10, 13

# request, thread ID, number, six args, root table, thread group ID, the ID
# the kernel set aside for a clone's new thread, the guest address of the
# thread's saved registers (its kernel bookkeeping page), and the continuation
# word the EL0 server passed with a forwarded call.
HEADER = struct.Struct("<14Q")
REPLY = struct.Struct("<QqQI")
OP = struct.Struct("<IIQQ")
EXITED = 0xFFFFFFFFFFFFFFFF  # Pseudo syscall number: the process is gone.
NOT_STARTED = 0xFFFFFFFFFFFFFFFF  # Its exit status when a fork failed in the kernel.
# Pseudo calls from the kernel: check a thread that was not in a call for
# signals, and report a synchronous exception (ESR and FAR as arguments).
CHECK, FAULTED = 0x1000, 0x1001
NUDGE = 0xFFFFFFFFFFFFFFFF  # Reply request ID that asks the kernel for a CHECK.
FAULT_STATUS = 256  # Kernel exit statuses from here up are deaths by signal.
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
         261: "prlimit64", 277: "seccomp", 278: "getrandom", 280: "bpf", 90: "capget", 91: "capset", 114: "clock_getres", 283: "membarrier",
         19: "eventfd2", 20: "epoll_create1", 21: "epoll_ctl", 22: "epoll_pwait", 74: "signalfd4",
         85: "timerfd_create", 86: "timerfd_settime", 87: "timerfd_gettime",
         424: "pidfd_send_signal", 434: "pidfd_open", 438: "pidfd_getfd", 441: "epoll_pwait2",
         CHECK: "signal-check", FAULTED: "fault"})
NAMES.update(linux_net.NAMES)

# Address-space operations returned to the runner, which backs MAP with
# zeroed host pages. Flags use ELF PF_X (1), PF_W (2), PF_R (4).
UNMAP, MAP, PROTECT = 1, 2, 3
# Starts the clone's thread: stack as the address, thread pointer as the page
# count, and SET_TLS in the flags. FORK starts a child the same way on a copy
# of the address space. EXEC and LOAD come from linux_exec.
SPAWN, SET_TLS, FORK, VFORK_WAIT = 4, 1, 5, 2
LOAD, EXEC = linux_exec.LOAD, linux_exec.EXEC
# Ends the thread group as killed by the signal in the address word.
KILL = 8
# The EL0 identity handler receives the PID visible in the group's namespace.
CONTEXT = 10
# A separate subscription preserves the group's PID and filesystem bindings.
FILTER, CONTINUE = 13, 14
SECCOMP_HANDOFF = 0x5343 << 48
# A one-way notice to the EL0 server for the replying group: wake up to the
# page count of its private futex waiters at the address, with the flags as
# the bitset. See ARCHITECTURE.md, "Threads and futex".
NOTIFY = 11

PAGE = 16384
STACK_TOP = 1 << 47
VDSO = linux_exec.VDSO  # One page below the stack's reservation.
STACK_GUARD_GAP = 1 << 20  # 1 MiB unmapped guard gap below the stack/trampoline.
AREA_TOP = VDSO - STACK_GUARD_GAP  # mmap areas and the program break stay below it.
MMAP_BASE = 1 << 36  # Executables load below; mmap without MAP_FIXED stays above.
BRK_BASE = MMAP_BASE  # The program break grows up from here.
# Virtual ranges a process cannot map (see SPEC.md).
RESERVED = [(0x10000000, 0x16000000), (0x40000000, 0x42000000),
            (0x1_0000_0000, 0x3_0000_0000), (AREA_TOP, STACK_TOP)]
STACK_BOTTOM = STACK_TOP - linux_exec.STACK_LIMIT

PROT_READ, PROT_WRITE, PROT_EXEC = 1, 2, 4
MAP_SHARED, MAP_PRIVATE, MAP_FIXED, MAP_ANONYMOUS = 0x1, 0x2, 0x10, 0x20
MAP_FIXED_NOREPLACE = 0x100000
MADV_DONTNEED = 4
# Kinds of mmap area. SHARED is anonymous MAP_SHARED or System V memory.
ANONYMOUS, FILE_PRIVATE, FILE_SHARED, SHARED = 0, 1, 2, 3
# Maps pages of the service's part of the host window, shared between groups:
# the operation carries their physical address after the page count.
SHARE = 9
MAX_SHARE_RUNS = 256  # A reply carries at most 511 operations in all.
# Private anonymous areas this large get pages only when touched, as Linux
# does: kubectl's Starlark reserves 4 GiB of PROT_READ address space.
LAZY = 2  # The backed value of such an area.
LAZY_MIN = 64 << 20


RAM_BASE, RAM_SIZE = 0x40000000, 32 << 20
HOST_BASE, HOST_SIZE = 0x1_0000_0000, 8 << 30
ADDRESS = 0x0000_FFFF_FFFF_C000
COW_WRITE = 1 << 57
COPYOUT = NUDGE - 1  # Synchronous write preparation, or a fork barrier for root zero.
USER, READ_ONLY, OWNED = 1 << 6, 1 << 7, 1 << 55
# A blocked thread's saved state in its kernel bookkeeping page: x0-x30, sp,
# pc, pstate, and the thread pointer, then at offset 288 the FP registers as
# 64 words, FPCR, and FPSR.
FRAME = struct.Struct("<35Q")
FPSTATE = struct.Struct("<66Q")
FP_OFFSET = 288


class GuestMemory:
    """Process memory, reached through the runner's shared RAM and host window.

    Translation walks the caller's stage-1 tables in shared RAM. Only pages the
    process owns and EL0 may access count; writes also need EL0 write access.
    Siblings can still run while the caller is blocked in its syscall.
    """

    def __init__(self, ram_fd, host_fd, ack_fd):
        self.ack = ack_fd
        self.copyout = threading.RLock()
        self.lazy = None  # (root, va, write) -> page flags of an untouched demand-paged page, or None
        self.ram = mmap.mmap(ram_fd, RAM_SIZE)
        self.host = mmap.mmap(host_fd, HOST_SIZE)

    def _descriptor(self, table, index):
        if not RAM_BASE <= table < RAM_BASE + RAM_SIZE:
            return 0
        return struct.unpack_from("<Q", self.ram, table - RAM_BASE + index * 8)[0]

    def leaf(self, root, va):
        """The leaf page table descriptor for va, or 0 if unmapped."""
        if va >> 47:
            return 0
        table = root
        for shift in (36, 25):
            descriptor = self._descriptor(table, (va >> shift) & 2047)
            if descriptor & 3 != 3:
                return 0
            table = descriptor & ADDRESS
        return self._descriptor(table, (va >> 14) & 2047)

    def prepare(self, root, va):
        # Called under copyout. A separate pipe lets even the request reader
        # wait for the vCPU without depending on itself to dispatch the ack.
        # Send the page address: bit 0 of the VA asks for a demand-paged fill
        # instead, which counts a present copy-on-write page as done.
        Call.send(REPLY.pack(COPYOUT, root, va & ~(PAGE - 1), 0))
        return os.read(self.ack, 1) == b"\x01"

    def populate(self, root, va, flags):
        """Has the vCPU back the empty page at va with a zeroed one."""
        with self.copyout:
            Call.send(REPLY.pack(COPYOUT, root, (va & ~(PAGE - 1)) | 1 | flags << 1, 0))
            return os.read(self.ack, 1) == b"\x01"

    def _page(self, root, va, write, resolve=False):
        """(buffer, offset) for the page holding va, or None. An untouched
        page of a demand-paged area is filled first, as a fault would."""
        page = self._walk(root, va, write, resolve)
        if page is None and self.lazy and self.leaf(root, va) == 0:
            flags = self.lazy(root, va, write)
            if flags and self.populate(root, va, flags):
                page = self._walk(root, va, write, resolve)
        return page

    def _walk(self, root, va, write, resolve=False):
        if va >> 47:
            return None
        table = root
        for shift in (36, 25):
            descriptor = self._descriptor(table, (va >> shift) & 2047)
            if descriptor & 3 != 3:
                return None
            table = descriptor & ADDRESS
        leaf = self._descriptor(table, (va >> 14) & 2047)
        # The vCPU briefly clears VALID between the old and new mappings.
        while leaf & COW_WRITE and not leaf & 1:
            leaf = self._descriptor(table, (va >> 14) & 2047)
        if leaf & 3 != 3 or not leaf & OWNED or not leaf & USER:
            return None
        if write and leaf & READ_ONLY:
            if not leaf & COW_WRITE:
                return None
            if resolve:
                if not self.prepare(root, va):
                    return None
                leaf = self._descriptor(table, (va >> 14) & 2047)
                if leaf & (3 | OWNED | USER | READ_ONLY) != (3 | OWNED | USER):
                    return None
        physical = (leaf & ADDRESS) | (va & (PAGE - 1))
        if RAM_BASE <= physical < RAM_BASE + RAM_SIZE:
            return self.ram, physical - RAM_BASE
        if HOST_BASE <= physical < HOST_BASE + HOST_SIZE:
            return self.host, physical - HOST_BASE
        return None

    def _pieces(self, root, va, length, write, resolve=False):
        """Page-sized (buffer, offset, count) pieces of the accessible prefix."""
        pieces = []
        while length > 0:
            page = self._page(root, va, write, resolve)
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

    def locate(self, root, va):
        """The physical address behind va, or None if the process cannot read it."""
        page = self._page(root, va, False)
        if page is None:
            return None
        buffer, offset = page
        return offset + (RAM_BASE if buffer is self.ram else HOST_BASE)

    def physical(self, address, length):
        """Bytes of guest RAM at a physical address, or None outside it."""
        if not RAM_BASE <= address <= address + length <= RAM_BASE + RAM_SIZE:
            return None
        return self.ram[address - RAM_BASE:address - RAM_BASE + length]

    def frame(self, base):
        """A blocked thread's registers: x0-x30, sp, pc, pstate, thread pointer."""
        return list(FRAME.unpack_from(self.ram, base - RAM_BASE))

    def waiting_call(self, thread):
        if not thread.base:
            return None
        status, = struct.unpack_from("<Q", self.ram, thread.base - RAM_BASE + FRAME.size)
        return status & 0xffffffff if status and status >> 32 == thread.tid else None

    def set_frame(self, base, frame):
        FRAME.pack_into(self.ram, base - RAM_BASE, *frame)

    def fp(self, base):
        return list(FPSTATE.unpack_from(self.ram, base - RAM_BASE + FP_OFFSET))

    def set_fp(self, base, state):
        FPSTATE.pack_into(self.ram, base - RAM_BASE + FP_OFFSET, *state)

    def write(self, root, va, data):
        """Copies data to va. Fails without writing if any byte is inaccessible."""
        with self.copyout:
            pieces = self._pieces(root, va, len(data), True, resolve=True)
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
    """Areas a process created with mmap, as sorted [start, end, prot, backed,
    kind, name, shared], kind being ANONYMOUS, FILE_PRIVATE, FILE_SHARED, or
    SHARED, name what /proc's maps shows: a mapped file's guest path, [heap],
    or nothing, and shared None or (object, index of the first page, whether
    the area may become writable) for pages from linux_shared.

    An unbacked area (private, anonymous, and PROT_NONE since creation) has
    no pages; the first mprotect that grants access maps fresh ones. A LAZY
    area (private, anonymous, at least LAZY_MIN, not executable) gets each
    page when first touched. Readers may walk areas without the lock, so
    the list is replaced rather than changed in place. A
    private file mapping is backed from the start with a copy of the file;
    shared areas map their object's pages from the start. Executable images
    are not listed here: they live below MMAP_BASE and the kernel owns their
    pages. Changing the areas needs linux_shared.LOCK.
    """

    def __init__(self):
        self.areas = []
        self.file_offsets = {}  # area start -> file byte offset for /proc/<pid>/maps
        self.ops = []
        self.brk_end = BRK_BASE
        self.stack_low = STACK_TOP - linux_exec.STACK_SIZE  # Lowest mapped stack page

    def copy(self):
        """The areas of a forked child, whose private pages the kernel copies."""
        space = AddressSpace()
        space.areas = [list(area) for area in self.areas]
        space.file_offsets = dict(self.file_offsets)
        for a, b, *_, shared in space.areas:
            if shared:
                shared[0].adjust((b - a) // PAGE)
        space.brk_end = self.brk_end
        space.stack_low = self.stack_low
        return space

    def grow_stack(self, address):
        """Maps the stack's reservation down to address, if address lies in
        its unmapped part. Returns whether it did."""
        low = address // PAGE * PAGE
        if not STACK_TOP - linux_exec.STACK_LIMIT <= low < self.stack_low:
            return False
        self.emit(MAP, low, self.stack_low, PROT_READ | PROT_WRITE)
        self.stack_low = low
        return True

    def fault_shared(self, address, is_write):
        """Demand-maps a 16 KiB page of a lazy MAP_SHARED area on translation fault."""
        page_va = address & ~(PAGE - 1)
        for a, b, prot, backed, _, _, shared in self.areas:
            if a <= page_va < b:
                if not shared or backed:
                    return False
                if is_write and not (prot & PROT_WRITE):
                    return False
                if not (prot & (PROT_READ | PROT_WRITE | PROT_EXEC)):
                    return False
                obj, base_idx, may_write = shared
                idx = base_idx + (page_va - a) // PAGE
                if not obj.ensure(idx, 1):
                    return False
                self.share(page_va, page_va + PAGE, prot, (obj, idx, may_write))
                return True
        return False

    def lazy_flags(self, address, write, execute=False):
        """Page flags for filling address if it lies in a LAZY area that
        allows the access, else None."""
        for a, b, prot, backed, *_ in self.areas:
            if a <= address < b:
                if backed != LAZY or execute or not prot & (PROT_WRITE if write else PROT_READ):
                    return None
                return page_flags(prot)
        return None

    def brk(self, addr):
        """Moves the break to addr if it can; returns the break either way."""
        if addr < BRK_BASE:
            return self.brk_end
        old = (self.brk_end + PAGE - 1) & ~(PAGE - 1)
        new = (addr + PAGE - 1) & ~(PAGE - 1)
        if new > old:
            if new > AREA_TOP or any(a < new and b > old for a, b, *_ in self.areas):
                return self.brk_end
            self.insert(old, new, PROT_READ | PROT_WRITE, True, ANONYMOUS, "[heap]")
            self.emit(MAP, old, new, PROT_READ | PROT_WRITE)
        elif new < old:
            self.carve(new, old)
            self.emit(UNMAP, new, old)
        self.brk_end = addr
        return addr

    def carve(self, start, end):
        """Removes [start, end) from the list and returns the removed pieces."""
        def piece(area, low, high):
            a, b, *rest, shared = area
            if shared:
                shared = (shared[0], shared[1] + (low - a) // PAGE, shared[2])
            return [low, high, *rest, shared]
        kept, removed = [], []
        for area in self.areas:
            a, b = area[:2]
            if b <= start or a >= end:
                kept.append(area)
                continue
            if a < start:
                kept.append(piece(area, a, start))
            if b > end:
                kept.append(piece(area, end, b))
                if a in self.file_offsets:
                    self.file_offsets[end] = self.file_offsets[a] + (end - a)
            if a >= start:
                self.file_offsets.pop(a, None)
            cut = piece(area, max(a, start), min(b, end))
            if cut[6]:
                cut[6][0].adjust(-(cut[1] - cut[0]) // PAGE)
            removed.append(cut)
        self.areas = sorted(kept, key=lambda area: area[0])
        return removed

    def insert(self, start, end, prot, backed, kind, name="", shared=None, file_offset=0):
        if shared:
            shared[0].adjust((end - start) // PAGE)
        if file_offset or kind in (FILE_PRIVATE, FILE_SHARED):
            self.file_offsets[start] = file_offset
        areas = list(self.areas)
        bisect.insort(areas, [start, end, prot, backed, kind, name, shared], key=lambda area: area[0])
        self.areas = areas

    def release(self):
        """Drops every area, as exec and exit do."""
        self.carve(0, STACK_TOP)

    def share(self, start, end, prot, shared):
        """Maps the object's pages over [start, end)."""
        found, index, _ = shared
        for first, physical, count in found.runs(index, (end - start) // PAGE):
            self.ops.append((SHARE, page_flags(prot), start + (first - index) * PAGE, count, physical))

    def emit(self, kind, start, end, prot=0):
        self.ops.append((kind, page_flags(prot), start, (end - start) // PAGE))

    def free_range(self, length, hint):
        """Highest gap in [MMAP_BASE, stack) that fits, preferring the hint."""
        def fits(start):
            end = start + length
            return (MMAP_BASE <= start and end <= AREA_TOP
                    and all(b <= start or a >= end for a, b, *_ in self.areas))
        if hint and fits(hint):
            return hint
        top = AREA_TOP  # Areas are sorted and disjoint; walk gaps downwards.
        for a, b, *_ in reversed(self.areas):
            if b <= top and top - b >= length:
                break
            top = min(top, a)
        return top - length if top - length >= MMAP_BASE else None

    def mmap(self, addr, length, prot, flags, data=None, name="", shared=None, file_offset=0):
        """data is a private file mapping's bytes from its offset, which may
        be shorter than the mapping; the rest reads as zero. name is the
        file's guest path. shared is (object, first index, may write) for a
        MAP_SHARED file mapping; anonymous MAP_SHARED makes its own object."""
        if length == 0 or flags & 3 not in (MAP_SHARED, MAP_PRIVATE) or prot & ~7:
            return -EINVAL
        length = (length + PAGE - 1) & ~(PAGE - 1)
        if data is None and shared is None and flags & 3 == MAP_SHARED:
            shared = (linux_shared.anonymous(), 0, True)
            name = shared[0].name
        lazy_shared = bool(shared and length // PAGE > MAX_SHARE_RUNS)
        if shared and not lazy_shared:
            if not shared[0].ensure(shared[1], length // PAGE):
                return -ENOMEM
            if len(shared[0].runs(shared[1], length // PAGE)) > MAX_SHARE_RUNS:
                lazy_shared = True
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
        if shared:
            kind = FILE_SHARED if isinstance(shared[0], linux_shared.FileObject) else SHARED
            self.insert(addr, addr + length, prot, not lazy_shared, kind, name, shared, file_offset=file_offset)
            if not lazy_shared:
                self.share(addr, addr + length, prot, shared)
            return addr
        backed = prot != 0 or data is not None
        kind = ANONYMOUS if data is None else FILE_PRIVATE
        if backed and data is None and length >= LAZY_MIN and not prot & PROT_EXEC:
            backed = LAZY
        self.insert(addr, addr + length, prot, backed, kind, name, file_offset=file_offset)
        if data is not None:
            self.ops.append((LOAD, page_flags(prot), addr, length // PAGE, 0, data[:length]))
        elif backed is True:
            self.emit(MAP, addr, addr + length, prot)
        return addr

    def munmap(self, addr, length):
        if addr % PAGE or length == 0:
            return -EINVAL
        end = addr + ((length + PAGE - 1) & ~(PAGE - 1))
        self.carve(addr, end)
        self.emit(UNMAP, addr, min(end, AREA_TOP))
        return 0

    def mremap(self, root, old_addr, old_size, new_size, flags, new_addr):
        MREMAP_MAYMOVE, MREMAP_FIXED = 1, 2
        if old_addr % PAGE or new_size == 0:
            return -EINVAL
        if flags & ~(MREMAP_MAYMOVE | MREMAP_FIXED) or ((flags & MREMAP_FIXED) and not (flags & MREMAP_MAYMOVE)):
            return -EINVAL
        old_len = (old_size + PAGE - 1) & ~(PAGE - 1)
        new_len = (new_size + PAGE - 1) & ~(PAGE - 1)
        area = next((x for x in self.areas if x[0] <= old_addr and x[1] >= old_addr + old_len), None)
        if area is None:
            return -EFAULT
        a, _, prot, backed, kind, name, shared = area
        if not (flags & MREMAP_FIXED):
            if new_len == old_len:
                return old_addr
            if new_len < old_len:
                self.carve(old_addr + new_len, old_addr + old_len)
                self.emit(UNMAP, old_addr + new_len, min(old_addr + old_len, AREA_TOP))
                return old_addr
            grow_start, grow_end = old_addr + old_len, old_addr + new_len
            if (grow_end <= AREA_TOP
                    and not any(grow_start < rb and grow_end > ra for ra, rb in RESERVED)
                    and not any(grow_start < eb and grow_end > ea for ea, eb, *_ in self.areas)):
                if shared:
                    tail_index = shared[1] + (grow_start - a) // PAGE
                    extra = (new_len - old_len) // PAGE
                    if not shared[0].ensure(tail_index, extra) or len(shared[0].runs(tail_index, extra)) > MAX_SHARE_RUNS:
                        return -ENOMEM
                    tail_shared = (shared[0], tail_index, shared[2])
                    self.share(grow_start, grow_end, prot, tail_shared)
                    if grow_start == area[1]:
                        shared[0].adjust(extra)
                        area[1] = grow_end
                    else:
                        self.insert(grow_start, grow_end, prot, True, kind, name, tail_shared)
                    return old_addr
                if grow_start == area[1]:
                    area[1] = grow_end
                else:
                    self.insert(grow_start, grow_end, prot, backed, kind, name)
                if backed is True:
                    self.emit(MAP, grow_start, grow_end, prot)
                return old_addr
        if not (flags & MREMAP_MAYMOVE):
            return -ENOMEM
        if flags & MREMAP_FIXED:
            if new_addr % PAGE or new_addr + new_len > STACK_TOP:
                return -EINVAL
            if any(new_addr < rb and new_addr + new_len > ra for ra, rb in RESERVED):
                return -EINVAL
            if new_addr < old_addr + old_len and new_addr + new_len > old_addr:
                return -EINVAL
            dest = new_addr
        else:
            dest = self.free_range(new_len, 0)
            if dest is None:
                return -ENOMEM
        if shared:
            base_index = shared[1] + (old_addr - a) // PAGE
            if new_len > old_len and not shared[0].ensure(base_index, new_len // PAGE):
                return -ENOMEM
            if len(shared[0].runs(base_index, new_len // PAGE)) > MAX_SHARE_RUNS:
                return -ENOMEM
            new_shared = (shared[0], base_index, shared[2])
            if flags & MREMAP_FIXED:
                self.carve(dest, dest + new_len)
                self.emit(UNMAP, dest, dest + new_len)
            self.carve(old_addr, old_addr + old_len)
            self.emit(UNMAP, old_addr, old_addr + old_len)
            self.insert(dest, dest + new_len, prot, True, kind, name, new_shared)
            self.share(dest, dest + new_len, prot, new_shared)
            return dest
        copy_len = min(old_len, new_len)
        if backed == LAZY:
            # Move only the pages that were touched; the rest stay untouched.
            runs = []
            for offset in range(0, copy_len, PAGE):
                if not memory.leaf(root, old_addr + offset) & 1:
                    continue
                page = memory.read(root, old_addr + offset, PAGE)
                if page is None:
                    return -EFAULT
                if runs and runs[-1][0] + len(runs[-1][1]) == offset:
                    runs[-1][1].extend(page)
                else:
                    runs.append((offset, bytearray(page)))
            if len(runs) > MAX_SHARE_RUNS:
                return -ENOMEM
            if flags & MREMAP_FIXED:
                self.carve(dest, dest + new_len)
                self.emit(UNMAP, dest, dest + new_len)
            self.carve(old_addr, old_addr + old_len)
            self.emit(UNMAP, old_addr, old_addr + old_len)
            self.insert(dest, dest + new_len, prot, LAZY, kind, name)
            for offset, data in runs:
                self.ops.append((LOAD, page_flags(prot), dest + offset, len(data) // PAGE, 0, bytes(data)))
            return dest
        data = memory.read(root, old_addr, copy_len) if backed and copy_len else None
        if backed and copy_len and data is None:
            return -EFAULT
        if flags & MREMAP_FIXED:
            self.carve(dest, dest + new_len)
            self.emit(UNMAP, dest, dest + new_len)
        self.carve(old_addr, old_addr + old_len)
        self.emit(UNMAP, old_addr, old_addr + old_len)
        self.insert(dest, dest + new_len, prot, backed, kind, name)
        if backed:
            if data:
                self.ops.append((LOAD, page_flags(prot), dest, new_len // PAGE, 0, data))
            else:
                self.emit(MAP, dest, dest + new_len, prot)
        return dest

    def mprotect(self, addr, length, prot):
        if addr % PAGE or prot & ~7:
            return -EINVAL
        end = addr + ((length + PAGE - 1) & ~(PAGE - 1))
        if prot & PROT_WRITE and any(a < end and b > addr and shared and not shared[2]
                                     for a, b, *_, shared in self.areas):
            return -EACCES
        pieces = self.carve(addr, end)
        covered = 0
        for a, b, _, backed, kind, name, shared in pieces:
            covered += b - a
            if backed:
                self.emit(PROTECT, a, b, prot)
            elif shared:
                self.emit(PROTECT, a, b, prot)
            elif prot and kind == ANONYMOUS and b - a >= LAZY_MIN and not prot & PROT_EXEC:
                backed = LAZY
            elif prot:
                self.emit(MAP, a, b, prot)
                backed = True
            self.insert(a, b, prot, backed, kind, name, shared)
        if covered < end - addr:
            # Image pages (or nothing) outside listed areas.
            self.emit(PROTECT, addr, end, prot)
        return 0

    def madvise(self, addr, length, advice):
        if addr % PAGE:
            return -EINVAL
        if advice == MADV_DONTNEED:
            # Private anonymous pages read back as zero afterwards. File
            # pages keep their contents, where Linux would reread the file,
            # and shared pages keep theirs, as on Linux.
            end = addr + ((length + PAGE - 1) & ~(PAGE - 1))
            for a, b, prot, backed, kind, name, shared in self.carve(addr, end):
                if backed and kind == ANONYMOUS:
                    self.emit(UNMAP, a, b)
                    if backed == LAZY:
                        pass  # Untouched again: the next access fills a zeroed page.
                    elif prot:
                        self.emit(MAP, a, b, prot)
                    else:
                        backed = False
                self.insert(a, b, prot, backed, kind, name, shared)
        return 0


# Signal state. Each thread has a mask, pending set, and alternate stack;
# its group shares actions and a pending set of its own. Signals are
# delivered when the service replies to a thread's call, so a thread that is
# running gets a CHECK call from the kernel first (see kick).
SIGHUP, SIGINT, SIGQUIT, SIGILL, SIGTRAP, SIGABRT, SIGBUS, SIGFPE = 1, 2, 3, 4, 5, 6, 7, 8
SIGKILL, SIGUSR1, SIGSEGV, SIGUSR2, SIGPIPE, SIGALRM, SIGTERM = 9, 10, 11, 12, 13, 14, 15
SIGCHLD, SIGCONT, SIGSTOP, SIGSYS = 17, 18, 19, 31
SIGRTMIN = 32
MAX_QUEUED_SIGNALS = 1024
SIG_DFL, SIG_IGN = 0, 1
SIG_BLOCK, SIG_UNBLOCK, SIG_SETMASK = 0, 1, 2
SA_NOCLDWAIT, SA_SIGINFO, SA_RESTORER, SA_ONSTACK = 2, 4, 0x04000000, 0x08000000
SA_RESTART, SA_NODEFER, SA_RESETHAND = 0x10000000, 0x40000000, 0x80000000
SI_USER, SI_TKILL, CLD_EXITED, CLD_KILLED = 0, -6, 1, 2
ERESTARTSYS, ERESTARTNOHAND = linux_files.ERESTARTSYS, linux_files.ERESTARTNOHAND
STOP_SIGNALS = {SIGSTOP, 20, 21, 22}
DEFAULT_IGNORE = {SIGCHLD, SIGCONT, 23, 28}
SA_NOCLDSTOP, CLD_STOPPED, CLD_CONTINUED = 1, 5, 6
# Taken before others, so a fault is handled before a queued signal.
URGENT = [SIGKILL, SIGSEGV, SIGBUS, SIGILL, SIGTRAP, SIGFPE, SIGSYS]
SS_ONSTACK, SS_DISABLE = 1, 2
MINSIGSTKSZ = 5120
SIGACTION = struct.Struct("<QQQQ")  # handler, flags, restorer, mask
STACK_T = struct.Struct("<QiiQ")     # sp, flags, padding, size
UNBLOCKABLE = (1 << (SIGKILL - 1)) | (1 << (SIGSTOP - 1))


def bit(sig):
    return 1 << (sig - 1)


def siginfo(sig, code, *fields, form="<iI"):
    """A 128-byte siginfo: number, errno, code, then the union's fields."""
    info = bytearray(128)
    struct.pack_into("<iii", info, 0, sig, 0, code)
    struct.pack_into(form, info, 16, *fields)
    return bytes(info)


class Signals:
    """One thread's mask, pending signals, and alternate stack, plus its
    group's actions. saved_mask holds the mask that rt_sigsuspend or ppoll
    replaced for the length of the call."""

    def __init__(self, actions, mask=0):
        self.mask = mask
        self.actions = actions  # signal number -> packed sigaction, shared
        self.altstack = STACK_T.pack(0, SS_DISABLE, 0, 0)
        self.pending = 0
        self.info = {}  # signal number -> siginfo, while pending
        self.saved_mask = None
        # The mask before rt_sigtimedwait unblocked its set, as Linux's
        # real_blocked: ignored signals in it stay pending for the wait.
        self.real_blocked = 0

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

    def handler(self, sig):
        action = self.actions.get(sig)
        return SIGACTION.unpack(action)[0] if action else SIG_DFL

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
                    self.ready.wait(min(wait, threading.TIMEOUT_MAX) if wait is not None else None)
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
    """Threads blocked in FUTEX_WAIT, keyed by (thread group, address), or
    by (None, physical address) for a word in memory groups share.

    A waiter's syscall stays pending: waking it sends the reply. Every check
    and change happens under one lock, so a wake that follows the store
    which changed the futex word cannot miss a waiter that saw the old value.
    Private and shared futexes behave alike: the key follows the memory.

    The EL0 server holds private waits of the groups it is bound to. A wake
    here on a private key therefore also notifies the server, on the reply
    of the call that woke, for whatever count is left. The server sends
    its own wakes and requeues here when it has sent waits here for the
    same word, with what it has done in the continuation.
    """

    def __init__(self):
        self.lock = threading.Lock()
        self.waiters = {}  # key -> [[call, bitset]]

    @staticmethod
    def key(tgid, root, address):
        physical = memory.locate(root, address)
        if physical is not None and linux_shared.SERVICE_BASE <= physical < linux_shared.SERVICE_END:
            return (None, physical)
        return (tgid, address)

    def wait(self, call, address, expected, deadline, bitset):
        if address % 4:
            return -EINVAL
        if bitset == 0:
            return -EINVAL
        key = self.key(call.tgid, call.root, address)
        with self.lock:
            data = memory.read(call.root, address, 4)
            if data is None:
                return -EFAULT
            if struct.unpack("<I", data)[0] != expected:
                return -EAGAIN
            waiter = [call, bitset, key]
            self.waiters.setdefault(key, []).append(waiter)
        if deadline is not None:
            timers.add(deadline, lambda: self.cancel(waiter, -ETIMEDOUT))
        # Linux restarts an untimed wait after a handler with SA_RESTART.
        block(call, lambda: self.cancel(waiter, -ERESTARTNOHAND if deadline else -ERESTARTSYS))
        return None

    def cancel(self, waiter, result):
        """Ends a wait that timed out or a signal interrupted."""
        with self.lock:
            queue = self.waiters.get(waiter[2], [])
            if not any(w is waiter for w in queue):
                return
            queue.remove(waiter)
            if not queue:
                del self.waiters[waiter[2]]
        waiter[0].reply(result)

    def _take(self, key, count, bitset=BITSET_ANY):
        queue = self.waiters.get(key, [])
        taken = [w for w in queue if w[1] & bitset][:max(count, 0)]
        for waiter in taken:
            queue.remove(waiter)
        if not queue:
            self.waiters.pop(key, None)
        return taken

    def wake(self, call, address, count, bitset=BITSET_ANY, notify=True):
        key = self.key(call.tgid, call.root, address)
        with self.lock:
            taken = self._take(key, count, bitset)
        left = max(count, 0) - len(taken)
        if notify and key[0] is not None and left > 0:
            call.notices.append((NOTIFY, bitset, address, left))
        for waiter, *_ in taken:
            waiter.reply(0)
        return len(taken)

    def requeue(self, call, address, count, moved, target, expected, notify=True):
        key = self.key(call.tgid, call.root, address)
        destination = self.key(call.tgid, call.root, target)
        with self.lock:
            if expected is not None:
                data = memory.read(call.root, address, 4)
                if data is None:
                    return -EFAULT
                if struct.unpack("<I", data)[0] != expected:
                    return -EAGAIN
            taken = self._take(key, count)
            shifted = self._take(key, moved)
            for waiter in shifted:
                waiter[2] = destination
            if shifted:
                self.waiters.setdefault(destination, []).extend(shifted)
        if notify and key[0] is not None:
            # Waiters in EL0 cannot move here: wake them all instead, which
            # they see as spurious wakes.
            call.notices.append((NOTIFY, BITSET_ANY, address, 1 << 63))
        for waiter, *_ in taken:
            waiter.reply(0)
        return len(taken) + len(shifted)

    def forget(self, tgid):
        """Drops the waiters of a thread group the kernel has torn down."""
        with self.lock:
            for key in list(self.waiters):
                queue = [w for w in self.waiters[key] if w[0].tgid != tgid]
                if queue:
                    self.waiters[key] = queue
                else:
                    del self.waiters[key]

    def futex(self, call, address, op, value, timeout, target, value3):
        # The kernel takes these as 32-bit ints; the upper register bits are
        # unspecified.
        op, value, value3 = op & 0xFFFFFFFF, value & 0xFFFFFFFF, value3 & 0xFFFFFFFF
        command = op & ~(FUTEX_PRIVATE | FUTEX_CLOCK_REALTIME)
        if call.continuation and command in (FUTEX_WAIT, FUTEX_WAIT_BITSET):
            # A wait in EL0 that a check ended. A deliverable signal ends
            # it as Linux would, and anything else is a spurious wake.
            with records_lock:
                thread = threads.get(call.tid)
                interrupted = thread is not None and deliverable(thread)
            if not interrupted:
                return 0
            return -ERESTARTNOHAND if timeout else -ERESTARTSYS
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
            if call.continuation:
                # EL0 woke this many of its own waiters first.
                prior = call.continuation - 1
                return prior + self.wake(call, address, value - prior, bitset, notify=False)
            return self.wake(call, address, value, bitset)
        if command in (FUTEX_REQUEUE, FUTEX_CMP_REQUEUE):
            # The timeout argument carries the requeue count here.
            if call.continuation:
                # EL0 compared the word, then woke and moved its own waiters:
                # the low 32 bits count those woken, the rest those moved.
                prior = call.continuation - 1
                woken, shifted = prior & 0xFFFFFFFF, prior >> 32
                return woken + shifted + self.requeue(call, address, value - woken, (timeout & 0xFFFFFFFF) - shifted,
                                                      target, None, notify=False)
            expected = value3 if command == FUTEX_CMP_REQUEUE else None
            return self.requeue(call, address, value, timeout, target, expected)
        return -ENOSYS


CLONE_VM, CLONE_FS, CLONE_FILES, CLONE_SIGHAND = 0x100, 0x200, 0x400, 0x800
CLONE_THREAD, CLONE_SYSVSEM, CLONE_SETTLS = 0x10000, 0x40000, 0x80000
CLONE_PARENT_SETTID, CLONE_CHILD_CLEARTID, CLONE_DETACHED = 0x100000, 0x200000, 0x400000
CLONE_CHILD_SETTID = 0x1000000
CLONE_VFORK, CLONE_PARENT = 0x4000, 0x8000
CLONE_NEWNS = linux_ns.CLONE_NEWNS
CLONE_NEWUTS = linux_ns.CLONE_NEWUTS
CLONE_NEWIPC = linux_ns.CLONE_NEWIPC
CLONE_NEWUSER = linux_ns.CLONE_NEWUSER
CLONE_NEWPID = linux_ns.CLONE_NEWPID
CLONE_NEWNET = linux_ns.CLONE_NEWNET
CLONE_NEWCGROUP = linux_ns.CLONE_NEWCGROUP
CLONE_NS_SUPPORTED = (CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC |
                      CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET)
CAP_SETGID, CAP_SETUID, CAP_SYS_ADMIN = 6, 7, 21
THREAD_FLAGS = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD
CLONE_KNOWN = (THREAD_FLAGS | CLONE_SYSVSEM | CLONE_SETTLS | CLONE_PARENT_SETTID
               | CLONE_CHILD_CLEARTID | CLONE_DETACHED | CLONE_CHILD_SETTID)


def has_cap(thread, cap):
    return bool(thread.caps[0] & (1 << cap))


def has_sys_admin(thread):
    return has_cap(thread, CAP_SYS_ADMIN)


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


def ignored(group, sig):
    """Whether sig would be thrown away on arrival. Holds records_lock."""
    action = group.actions.get(sig)
    handler = SIGACTION.unpack(action)[0] if action else SIG_DFL
    if handler == SIG_DFL and group.unkillable:
        return True
    if sig == SIGKILL:
        return False
    return handler == SIG_IGN or handler == SIG_DFL and sig in DEFAULT_IGNORE


def members(group):
    return [thread for thread in threads.values() if thread.group is group]


def deliverable(thread):
    """Whether a reply to this thread would act on a signal now, or its
    process has gone. Holds records_lock."""
    if thread.dead:
        return True
    if thread.group.stopped:
        return False
    s = thread.signals
    bits = (s.pending | thread.group.pending) & ~s.mask
    return any(bits & bit(sig) and not ignored(thread.group, sig) for sig in range(1, 65))


def enqueue_sig(holder, sig, info):
    """Queues sig on holder (Signals or Group). Standard signals (< 32)
    coalesce; real-time signals (32..64) queue FIFO up to MAX_QUEUED_SIGNALS."""
    if sig < SIGRTMIN:
        if holder.pending & bit(sig):
            return False
        holder.pending |= bit(sig)
        holder.info[sig] = [info]
        return True
    queue = holder.info.setdefault(sig, [])
    if len(queue) >= MAX_QUEUED_SIGNALS:
        return False
    queue.append(info)
    holder.pending |= bit(sig)
    return True


def dequeue_sig(holder, sig):
    """Removes and returns the next siginfo for sig from holder."""
    queue = holder.info.get(sig)
    if not queue:
        holder.pending &= ~bit(sig)
        return b"\0" * 128
    info = queue.pop(0)
    if not queue:
        holder.info.pop(sig, None)
        holder.pending &= ~bit(sig)
    return info


def take(thread):
    """Removes the next signal for the thread to act on: (sig, siginfo) or
    None. Signals that became ignored while blocked are dropped."""
    s, group = thread.signals, thread.group
    while True:
        bits = (s.pending | group.pending) & ~s.mask
        if not bits:
            return None
        sig = next((n for n in URGENT if bits & bit(n)), (bits & -bits).bit_length())
        info = dequeue_sig(s if s.pending & bit(sig) else group, sig)
        if not ignored(group, sig):
            return sig, info


def nudge(thread_id, tgid):
    Call.send(REPLY.pack(NUDGE, thread_id, tgid, 0))


def kick(thread):
    """Gets the thread to act on a signal soon. Returns what to run once
    records_lock is released."""
    if thread.cancel:
        cancel, thread.cancel = thread.cancel, None
        return [cancel]
    if thread.call is None:
        # Running, or about to: the kernel will hand it over in a CHECK.
        return [lambda: nudge(thread.tid, thread.group.tgid)]
    return [thread.wake.ring] if thread.wake else []


def job_change(group, sig):
    """Change the whole job's state under records_lock. A nudge forces
    each sibling through CHECK before it can return to user space, even
    when its current syscall has yet to finish."""
    group.stopped = sig in STOP_SIGNALS
    actions = []
    if group.stopped:
        actions = [lambda t=t: nudge(t.tid, group.tgid) for t in members(group)]
    else:
        actions, group.parked = group.parked, []
        if sig == SIGKILL:
            return actions
    group.transition = (sig << 8 | 0x7f) if group.stopped else 0xffff
    parent = groups.get(group.parent)
    if parent:
        for waiter in list(parent.waiters):
            result = reap(parent, waiter)
            if result is not None:
                parent.waiters.remove(waiter)
                actions.append(lambda w=waiter, r=result: w.call.reply(r))
        action = parent.actions.get(SIGCHLD)
        if not action or not SIGACTION.unpack(action)[1] & SA_NOCLDSTOP:
            code = CLD_STOPPED if group.stopped else CLD_CONTINUED
            actions += send_group(parent, SIGCHLD, siginfo(
                SIGCHLD, code, group.tgid, 0, sig, form="<iIi"))
    return actions


def job_signal(group, sig):
    # Generation cancels opposing pending signals, even for blocked CONT.
    if sig in STOP_SIGNALS or sig == SIGCONT:
        discard = STOP_SIGNALS if sig == SIGCONT else {SIGCONT}
        for target in [group] + [t.signals for t in members(group)]:
            for other in discard:
                target.pending &= ~bit(other)
                target.info.pop(other, None)
    if group.stopped and sig in (SIGCONT, SIGKILL):
        return job_change(group, sig)
    return []


def send_thread(thread, sig, info):
    return job_signal(thread.group, sig) + queue_thread(thread, sig, info)


def queue_thread(thread, sig, info):
    """Queues a thread-directed signal. Holds records_lock; returns the
    follow-up actions."""
    s = thread.signals
    if sig == 0:
        return []
    if ignored(thread.group, sig) and not (s.mask | s.real_blocked) & bit(sig):
        return []
    if not enqueue_sig(s, sig, info):
        return []
    return linux_events.signal_actions(sig) + ([] if s.mask & bit(sig) else kick(thread))


def send_group(group, sig, info):
    return job_signal(group, sig) + queue_group(group, sig, info)


def queue_group(group, sig, info):
    """Queues a process-directed signal for the first thread that does not
    block it. Holds records_lock; returns the follow-up actions."""
    if sig == 0:
        return []
    found = members(group)
    open_to = [thread for thread in found if not thread.signals.mask & bit(sig)]
    # A thread in rt_sigtimedwait for sig takes it first, even when ignored.
    open_to.sort(key=lambda thread: not thread.signals.real_blocked & bit(sig))
    if ignored(group, sig) and (open_to or not found) \
            and not (open_to and open_to[0].signals.real_blocked & bit(sig)):
        return []
    if not enqueue_sig(group, sig, info):
        return []
    return linux_events.signal_actions(sig) + (kick(open_to[0]) if open_to else [])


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


SIGFRAME_SIZE = 128 + 4560  # siginfo, then ucontext with 4096 reserved bytes
UC_MCONTEXT = 176   # Within the ucontext: fault address, x0-x30, sp, pc, pstate
UC_RESERVED = 464   # The reserved area, holding the FP record
FPSIMD_MAGIC, FPSIMD_SIZE = 0x46508001, 528
MASK64 = (1 << 64) - 1


def deliver(call, thread, result, sig, info, saved_mask):
    """Builds a Linux rt_sigframe on the thread's stack and points its saved
    registers at the handler. Returns the reply's result and operations.
    Holds records_lock."""
    s = thread.signals
    handler, flags, restorer, action_mask = SIGACTION.unpack(s.actions[sig])
    frame, fp = memory.frame(call.base), memory.fp(call.base)
    regs, sp, pc, pstate = frame[:31], frame[31], frame[32], frame[33]
    if result in (-ERESTARTSYS, -ERESTARTNOHAND):
        # A VFS redirect continues a lookup with no side effects. A signal
        # handler may reuse its staging slot, so resume from the original
        # arguments even if the handler did not request SA_RESTART.
        if result == -ERESTARTSYS and (flags & SA_RESTART or getattr(call, "redirected", 0)):
            result, pc = linux_files.signed(call.args[0]), pc - 4
        else:
            result = -EINTR
    regs[0] = result & MASK64
    alt_sp, alt_flags, _, alt_size = STACK_T.unpack(s.altstack)
    enabled = not alt_flags & SS_DISABLE
    on_alt = enabled and alt_sp < sp <= alt_sp + alt_size
    top = alt_sp + alt_size if flags & SA_ONSTACK and enabled and not on_alt else sp
    base = (top - SIGFRAME_SIZE - 16) & ~15
    fault_address = struct.unpack_from("<Q", info, 16)[0] if sig in URGENT[1:] else 0
    uc = bytearray(4560)
    struct.pack_into("<QQ", uc, 0, 0, 0)
    uc[16:40] = STACK_T.pack(alt_sp, (SS_ONSTACK if on_alt else 0) | (alt_flags & SS_DISABLE), 0, alt_size)
    struct.pack_into("<Q", uc, 40, s.mask if saved_mask is None else saved_mask)
    struct.pack_into("<Q31QQQQ", uc, UC_MCONTEXT, fault_address, *regs, sp, pc, pstate)
    struct.pack_into("<IIII64Q", uc, UC_RESERVED, FPSIMD_MAGIC, FPSIMD_SIZE, fp[65] & 0xFFFFFFFF,
                     fp[64] & 0xFFFFFFFF, *fp[:64])
    record = struct.pack("<QQ", regs[29], regs[30])
    if not memory.write(call.root, base, info + bytes(uc) + record):
        return result, [(KILL, 0, SIGSEGV, 0)]  # No room for the frame.
    regs[0], regs[1], regs[2] = sig, base, base + 128
    regs[29], regs[30] = base + SIGFRAME_SIZE, restorer if flags & SA_RESTORER else linux_exec.TRAMPOLINE
    memory.set_frame(call.base, regs + [base, handler, pstate, frame[34]])
    s.mask = (s.mask | action_mask | (0 if flags & SA_NODEFER else bit(sig))) & ~UNBLOCKABLE
    if flags & SA_RESETHAND:
        del s.actions[sig]
    return sig, []


def on_return(call, result, ops):
    """Acts on a pending signal as the call returns: a handler frame, a
    restart, or the end of the process. Returns the result and operations."""
    with records_lock:
        thread = threads.get(call.tid)
        if thread is None or thread.group.tgid != call.tgid:
            return result, ops
        if thread.call is call:
            thread.call = thread.cancel = None
        if (call.number == 94 and call.continuation != SECCOMP_HANDOFF) or any(op[0] in (EXEC, KILL) for op in ops):
            return result, ops
        if any(op[0] in (FORK, SPAWN) for op in ops):
            if deliverable(thread):
                call.actions = list(call.actions) + [lambda: nudge(thread.tid, thread.group.tgid)]
            return result, ops
        s = thread.signals
        picked = None if thread.group.stopped else take(thread)
        if picked and picked[0] in STOP_SIGNALS and s.handler(picked[0]) == SIG_DFL:
            call.actions = job_change(thread.group, picked[0])
            picked = None
        saved_mask, s.saved_mask = s.saved_mask, None
        if picked is None:
            if saved_mask is not None:
                s.mask = saved_mask
            if result in (-ERESTARTSYS, -ERESTARTNOHAND) and call.number < CHECK and call.number != 139:
                # Nothing to handle: run the call again.
                frame = memory.frame(call.base)
                frame[32] -= 4
                memory.set_frame(call.base, frame)
                result = linux_files.signed(call.args[0])
            return result, ops
        sig, info = picked
        if s.handler(sig) == SIG_DFL:
            return result, list(ops) + [(KILL, 0, sig, 0)]
        result, extra = deliver(call, thread, result, sig, info, saved_mask)
        return result, list(ops) + extra


def sigreturn(call, thread):
    """Restores the registers, FP state, and mask a handler's frame saved."""
    frame = memory.frame(call.base)
    sp = frame[31]
    data = memory.read(call.root, sp, SIGFRAME_SIZE) if sp % 16 == 0 else None
    if data is None:
        call.reply(0, [(KILL, 0, SIGSEGV, 0)])
        return None
    uc = data[128:]
    mask = struct.unpack_from("<Q", uc, 40)[0]
    values = struct.unpack_from("<31QQQQ", uc, UC_MCONTEXT + 8)
    # Only the condition flags come from the frame; EL0 cannot raise its level.
    pstate = values[33] & 0xF000_0000 | frame[33] & ~0xF000_0000 & MASK64
    memory.set_frame(call.base, list(values[:33]) + [pstate, frame[34]])
    magic, size, fpsr, fpcr = struct.unpack_from("<IIII", uc, UC_RESERVED)
    if magic == FPSIMD_MAGIC and size == FPSIMD_SIZE:
        vregs = struct.unpack_from("<64Q", uc, UC_RESERVED + 16)
        memory.set_fp(call.base, list(vregs) + [fpcr, fpsr])
    with records_lock:
        thread.signals.mask = mask & ~UNBLOCKABLE
    return linux_files.signed(values[0])


def lazy_flags(root, va, write):
    """Page flags for filling va on behalf of the call this worker handles,
    if va is an untouched page of a demand-paged area of its own process."""
    call = getattr(linux_proc.caller, "call", None)
    if call is None or call.root != root:
        return None
    group = groups.get(call.tgid)
    return group.space.lazy_flags(va, write) if group is not None else None


def fault(call, thread):
    """A synchronous exception: queues the matching signal, which a handler
    may catch. Like Linux, a blocked or ignored one takes its default action."""
    esr, address = call.args[0], call.args[1]
    frame = memory.frame(call.base)
    kind = esr >> 26
    if kind in (0x20, 0x24) and esr & 0x3C == 0x04:
        # A translation fault below the mapped stack grows it, or demand-maps
        # a page of a lazy MAP_SHARED area, and the instruction runs again.
        group = thread.group
        is_write = bool(kind == 0x24 and (esr & (1 << 6)))
        with group.lock, linux_shared.LOCK:
            space = group.space
            space.ops = []
            if (kind == 0x24 and space.grow_stack(address)) or space.fault_shared(address, is_write):
                call.reply(linux_files.signed(frame[0]), space.ops)
                return None
            flags = space.lazy_flags(address, is_write, execute=kind == 0x20)
        # Fill outside the locks: the vCPU answers while others may wait on them.
        if flags and memory.populate(call.root, address, flags):
            call.reply(linux_files.signed(frame[0]), [])
            return None
    if kind in (0x20, 0x21, 0x24, 0x25):
        sig, code = SIGSEGV, 2 if esr & 0x3C == 0x0C else 1  # SEGV_ACCERR or SEGV_MAPERR
    elif kind in (0x22, 0x26):
        sig, code, address = SIGBUS, 1, frame[32] if kind == 0x22 else frame[31]
    elif kind == 0x3C:
        sig, code, address = SIGTRAP, 1, frame[32]
    elif kind == 0x2C:
        sig, code, address = SIGFPE, 0, frame[32]
    else:
        sig, code, address = SIGILL, 1, frame[32]
    with records_lock:
        s = thread.signals
        if s.mask & bit(sig) or s.handler(sig) == SIG_IGN:
            s.actions.pop(sig, None)
            s.mask &= ~bit(sig)
        if s.handler(sig) == SIG_DFL:
            thread.group.unkillable = False  # Even PID 1 dies of an unhandled fault.
        s.pending |= bit(sig)
        s.info[sig] = [siginfo(sig, code, address, form="<Q")]
    return linux_files.signed(frame[0])


def suspend(call, thread):
    """rt_sigsuspend: waits under a temporary mask until a signal is acted on."""
    if call.args[1] != 8:
        return -EINVAL
    data = memory.read(call.root, call.args[0], 8)
    if data is None:
        return -EFAULT
    with records_lock:
        s = thread.signals
        s.saved_mask, s.mask = s.mask, struct.unpack("<Q", data)[0] & ~UNBLOCKABLE
    block(call, lambda: call.reply(-ERESTARTNOHAND))
    return None


def timed_wait(call, thread):
    """rt_sigtimedwait: takes a pending signal from the set, or waits for one.
    As on Linux, the set is unblocked for the wait, so a signal in it wakes
    the thread and is taken here instead of being handled. Any other signal
    ends the wait with -EINTR, and its handler runs on return."""
    set_, info_at, timeout, size = call.args[:4]
    if size != 8:
        return -EINVAL
    data = memory.read(call.root, set_, 8)
    if data is None:
        return -EFAULT
    wanted = struct.unpack("<Q", data)[0] & ~UNBLOCKABLE
    nanoseconds = read_timespec(call.root, timeout) if timeout else None
    if nanoseconds is not None and nanoseconds < 0:
        return nanoseconds

    def taken():
        """The first pending signal in the set, dequeued. Holds records_lock."""
        s, group = thread.signals, thread.group
        for holder in (s, group):
            bits = holder.pending & wanted
            if bits:
                sig = (bits & -bits).bit_length()
                return sig, dequeue_sig(holder, sig)
        return None

    def answer(picked):
        if picked is None:
            return -EAGAIN
        sig, info = picked
        if info_at and not memory.write(call.root, info_at, info):
            return -EFAULT
        return sig

    with records_lock:
        picked = taken()
        if picked is not None or nanoseconds == 0:
            return answer(picked)
        s = thread.signals
        s.saved_mask, s.mask = s.mask, s.mask & ~wanted
        s.real_blocked = s.saved_mask & wanted
    done = []

    def finish(timed_out):
        with records_lock:
            if done:
                return
            done.append(True)
            s.real_blocked = 0
            if thread.cancel is woken:
                thread.cancel = None
            picked = None if timed_out else taken()
            if timed_out or picked is not None:
                s.mask, s.saved_mask = s.saved_mask, None
        if timed_out or picked is not None:
            call.reply(answer(picked))
        else:
            call.reply(-EINTR)  # on_return runs the handler and restores the mask.

    def woken():
        finish(False)
    if nanoseconds is not None:
        timers.add(time.monotonic_ns() + nanoseconds, lambda: finish(True))
    block(call, woken)
    return None


def may_signal(sender, target, sig):
    """Linux's kill permission: root (or userns root over a descendant userns),
    a matching real or effective uid against the target's real or saved uid,
    or SIGCONT within a session. Holds records_lock."""
    if sender.euid == 0 or sig == SIGCONT and sender.sid == target.sid:
        return True
    if sender.ns.user.view_uid(sender.euid) == 0 and sender.ns.user.is_ancestor_of(target.ns.user):
        return True
    return bool({sender.ruid, sender.euid} & {target.ruid, target.suid})


def _can_force_init_signal(sender, target, sig):
    """Whether a signal from sender to a non-root PID 1 target forces delivery
    (SIGKILL/SIGSTOP from an ancestor PID namespace)."""
    if not target.unkillable or target.ns.pid.parent is None:
        return False
    if sig not in (SIGKILL, SIGSTOP):
        return False
    return sender.ns.pid is not target.ns.pid and sender.ns.pid.is_ancestor_of(target.ns.pid)


def signal_calls(call, thread):
    """kill, tkill, tgkill, rt_sigpending, rt_sigqueueinfo, and rt_tgsigqueueinfo."""
    number, args = call.number, call.args
    if number == 136:
        if args[1] > 8:
            return -EINVAL
        with records_lock:
            s = thread.signals
            pending = (s.pending | thread.group.pending) & s.mask
        return 0 if memory.write(call.root, args[0], struct.pack("<Q", pending)[:args[1]]) else -EFAULT
    if number in (138, 240):
        sig = args[1 if number == 138 else 2] & 0xFFFFFFFF
        uinfo_addr = args[2 if number == 138 else 3]
        if sig > 64:
            return -EINVAL
        raw = memory.read(call.root, uinfo_addr, 128)
        if raw is None:
            return -EFAULT
        si_code = struct.unpack_from("<i", raw, 8)[0]
        info = struct.pack("<i", sig) + raw[4:]
        actions = []
        with records_lock:
            pns = thread.group.ns.pid
            if number == 138:
                local_tgid = linux_files.signed(args[0], 32)
                if local_tgid <= 0:
                    return -ESRCH
                tgid = pns.to_global(local_tgid)
                if tgid is None:
                    return -ESRCH
                target = groups.get(tgid)
                if target is None:
                    zombies = [c for g in groups.values() for c in g.children.values()
                               if c.status is not None and c.tgid == tgid]
                    return 0 if zombies else -ESRCH
                if (si_code >= 0 or si_code == SI_TKILL) and tgid != call.tgid:
                    return -EPERM
                if not may_signal(thread.group, target, sig):
                    return -EPERM
                if sig:
                    if sig >= SIGRTMIN and len(target.info.get(sig, ())) >= MAX_QUEUED_SIGNALS:
                        return -EAGAIN
                    if _can_force_init_signal(thread.group, target, sig):
                        target.unkillable = False
                    actions = send_group(target, sig, info)
            else:
                local_tgid = linux_files.signed(args[0], 32)
                local_tid = linux_files.signed(args[1], 32)
                if local_tgid <= 0 or local_tid <= 0:
                    return -EINVAL
                tgid = pns.to_global(local_tgid)
                tid = pns.to_global(local_tid)
                target = threads.get(tid) if tid is not None else None
                if target is None or target.group.tgid != tgid:
                    return -ESRCH
                if (si_code >= 0 or si_code == SI_TKILL) and tid != call.tid:
                    return -EPERM
                if not may_signal(thread.group, target.group, sig):
                    return -EPERM
                if sig:
                    if sig >= SIGRTMIN and len(target.signals.info.get(sig, ())) >= MAX_QUEUED_SIGNALS:
                        return -EAGAIN
                    if _can_force_init_signal(thread.group, target.group, sig):
                        target.group.unkillable = False
                    actions = send_thread(target, sig, info)
        run(actions)
        return 0
    sig = args[{129: 1, 130: 1, 131: 2}[number]] & 0xFFFFFFFF
    if sig > 64:
        return -EINVAL
    actions = []
    with records_lock:
        group = thread.group
        pns = group.ns.pid
        if number == 129:
            pid = linux_files.signed(args[0], 32)
            if pid > 0:
                tgid = pns.to_global(pid)
                targets = [groups[tgid]] if (tgid is not None and tgid in groups) else []
            elif pid == -1:
                targets = [g for g in groups.values()
                           if pns.to_local(g.tgid) > 1 and g is not group]
            else:
                pgid = group.pgid if pid == 0 else pns.to_global(-pid)
                targets = ([g for g in groups.values() if g.pgid == pgid and pns.to_local(g.tgid) > 0]
                           if pgid is not None else [])
            if not targets:
                # A zombie keeps its PID and process group until it is
                # reaped: signalling it succeeds and does nothing.
                zombies = [c for g in groups.values() for c in g.children.values()
                           if c.status is not None and pns.to_local(c.tgid) > 0]
                if pid > 0:
                    zombies = [c for c in zombies if c.tgid == tgid]
                elif pid == -1:
                    zombies = []
                else:
                    zombies = [c for c in zombies if pgid is not None and c.pgid == pgid]
                return 0 if zombies else -ESRCH
            targets = [target for target in targets if may_signal(group, target, sig)]
            if not targets:
                return -EPERM
            for target in targets:
                if _can_force_init_signal(group, target, sig):
                    target.unkillable = False
                sender_local = target.ns.pid.to_local(call.tgid)
                info = siginfo(sig, SI_USER, sender_local, target.ns.user.view_uid(group.ruid))
                actions += send_group(target, sig, info)
        else:
            local_tid = linux_files.signed(args[1 if number == 131 else 0], 32)
            local_tgid = linux_files.signed(args[0], 32) if number == 131 else 0
            if local_tid <= 0 or number == 131 and local_tgid <= 0:
                return -EINVAL
            tid = pns.to_global(local_tid)
            tgid = pns.to_global(local_tgid) if number == 131 else None
            target = threads.get(tid) if tid is not None else None
            if target is None or number == 131 and target.group.tgid != tgid:
                return -ESRCH
            if not may_signal(group, target.group, sig):
                return -EPERM
            if _can_force_init_signal(group, target.group, sig):
                target.group.unkillable = False
            sender_local = target.group.ns.pid.to_local(call.tgid)
            actions = send_thread(target, sig, siginfo(sig, SI_TKILL, sender_local,
                                                       target.group.ns.user.view_uid(group.ruid)))
    run(actions)
    return 0


def release_vfork(group):
    """Wakes the parent thread waiting on a CLONE_VFORK child. Holds records_lock."""
    parent_tid = group.vfork_parent
    if parent_tid is None:
        return []
    group.vfork_parent = None
    parent_thread = threads.get(parent_tid)
    if parent_thread is None or parent_thread.vfork_child != group.tgid:
        return []
    parent_thread.vfork_child = None
    resume, parent_thread.vfork_resume = parent_thread.vfork_resume, None
    return [resume] if resume is not None else []


def fork(call, thread, flags, stack, tls, parent_tid=0, child_tid=0):
    """Starts a child process on a copy of the caller's memory and state.
    With CLONE_VFORK the parent thread parks on CHECK until the child
    calls execve or exits."""
    pid = call.reserved
    if pid == 0:
        return -EAGAIN
    parent = thread.group
    owner = parent
    owner_tid = thread.tid
    if flags & CLONE_PARENT:
        with records_lock:
            real_parent = groups.get(parent.parent)
        if real_parent is None:
            return -EINVAL
        owner = real_parent
        owner_tid = real_parent.tgid
    child = Group(pid, parent, parent_tid=owner_tid)
    child.parent = owner.tgid
    ns_flags = flags & CLONE_NS_SUPPORTED
    child_ns = thread.ns.clone(
        new_mnt=bool(ns_flags & CLONE_NEWNS),
        new_net=bool(ns_flags & CLONE_NEWNET),
        new_ipc=bool(ns_flags & CLONE_NEWIPC),
        new_uts=bool(ns_flags & CLONE_NEWUTS),
        new_user=bool(ns_flags & CLONE_NEWUSER),
        owner_uid=parent.euid,
        owner_gid=parent.egid,
        new_pid=bool(ns_flags & CLONE_NEWPID),
        pid_for_children_only=False,
        for_child=True,
        new_cgroup=bool(ns_flags & CLONE_NEWCGROUP),
    )
    child.ns = child_ns
    if linux_files.descriptor_client and child_ns.mnt is not thread.ns.mnt:
        linux_files.descriptor_client.note_ns(call, pid, child_ns.mnt)
    with records_lock:
        if not child_ns.pid.register(pid, is_leader=True):
            return -ENOMEM
        ret_pid = parent.ns.pid.to_local(pid)
    if flags & CLONE_PARENT_SETTID and not memory.write(call.root, parent_tid, struct.pack("<i", ret_pid)):
        with records_lock:
            child_ns.pid.unregister(pid)
        return -EFAULT
    if child_ns.pid.parent is not None and child_ns.pid.init_tgid == pid:
        child.unkillable = True
    leader = Thread(pid, child, thread.signals.mask, thread.name)
    leader.signals.altstack = thread.signals.altstack
    leader.no_new_privs = thread.no_new_privs
    leader.seccomp_mode = thread.seccomp_mode
    leader.seccomp_filters = list(thread.seccomp_filters)
    leader.caps = (ALL_CAPS, ALL_CAPS, 0) if (ns_flags & CLONE_NEWUSER) else thread.caps
    leader.cap_bset = ALL_CAPS if (ns_flags & CLONE_NEWUSER) else thread.cap_bset
    leader.cap_ambient = 0 if (ns_flags & CLONE_NEWUSER) else thread.cap_ambient
    leader.keepcaps = False if (ns_flags & CLONE_NEWUSER) else thread.keepcaps
    leader.securebits = 0 if (ns_flags & CLONE_NEWUSER) else thread.securebits
    if flags & CLONE_CHILD_CLEARTID:
        leader.clear_child_tid = child_tid
    child.dumpable = parent.dumpable
    with records_lock:
        groups[pid] = child
        threads[pid] = leader
        owner.children[pid] = child
        if flags & CLONE_VFORK:
            child.vfork_parent = thread.tid
            thread.vfork_child = pid
    linux_tmpfs.cgroup2_process_fork(parent.tgid, pid)
    op_flags = (SET_TLS if flags & CLONE_SETTLS else 0) | (VFORK_WAIT if flags & CLONE_VFORK else 0)
    local_pid = child_ns.pid.to_local(pid)
    call.reply(ret_pid, [(FORK, op_flags, stack, tls), (CONTEXT, 0, pid, local_pid)])
    return None


def clone(call, thread):
    flags, stack, parent_tid, tls, child_tid = call.args[:5]
    if not flags & CLONE_THREAD:
        # The exit signal is accepted; children always send SIGCHLD.
        allowed = (CLONE_VFORK | CLONE_PARENT | CLONE_SETTLS | CLONE_PARENT_SETTID |
                   CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID |
                   CLONE_NS_SUPPORTED |
                   (CLONE_VM if flags & CLONE_VFORK else 0))
        if flags & ~0xFF & ~allowed:
            return -ENOSYS
        # CLONE_NEWUSER is allowed unprivileged and grants CAP_SYS_ADMIN in the
        # child for any other namespaces created in the same clone() call.
        if (flags & (CLONE_NS_SUPPORTED & ~CLONE_NEWUSER)) and not (flags & CLONE_NEWUSER) and not has_sys_admin(thread):
            return -EPERM
        return fork(call, thread, flags, stack, tls, parent_tid, child_tid)
    if flags & 0xFF or flags & ~CLONE_KNOWN & ~0xFF:
        return -EINVAL if flags & 0xFF and flags & CLONE_THREAD else -ENOSYS
    if flags & THREAD_FLAGS != THREAD_FLAGS:
        return -ENOSYS
    tid = call.reserved
    if tid == 0:
        return -EAGAIN
    with records_lock:
        if not thread.group.ns.pid.register(tid, is_leader=False):
            return -ENOMEM
        local_tid = thread.group.ns.pid.to_local(tid)
    packed = struct.pack("<i", local_tid)
    if flags & CLONE_PARENT_SETTID and not memory.write(call.root, parent_tid, packed):
        with records_lock:
            thread.group.ns.pid.unregister(tid)
        return -EFAULT
    if flags & CLONE_CHILD_SETTID and not memory.write(call.root, child_tid, packed):
        with records_lock:
            thread.group.ns.pid.unregister(tid)
        return -EFAULT
    child = Thread(tid, thread.group, thread.signals.mask, thread.name)
    child.ns = thread.ns
    child.no_new_privs = thread.no_new_privs
    child.seccomp_mode = thread.seccomp_mode
    child.seccomp_filters = list(thread.seccomp_filters)
    child.caps = thread.caps
    child.cap_bset = thread.cap_bset
    child.cap_ambient = thread.cap_ambient
    child.keepcaps = thread.keepcaps
    child.securebits = thread.securebits
    if flags & CLONE_CHILD_CLEARTID:
        child.clear_child_tid = child_tid
    with records_lock:
        threads[tid] = child
    call.reply(local_tid, [(SPAWN, SET_TLS if flags & CLONE_SETTLS else 0, stack, tls)])
    return None


def unshare_call(thread, flags):
    flags &= 0xFFFFFFFF
    allowed = CLONE_NS_SUPPORTED | CLONE_FS | CLONE_FILES | CLONE_SYSVSEM
    if flags & ~allowed:
        return -EINVAL
    ns_flags = flags & CLONE_NS_SUPPORTED
    group = thread.group
    if (flags & (CLONE_FS | CLONE_NEWNS)) and not ns_flags:
        with records_lock:
            if len(members(group)) > 1 and thread.files is group.files:
                thread.files = thread.files.detach_fs()
                if linux_files.descriptor_client:
                    linux_files.descriptor_client.detach_fs(linux_proc.caller.call, thread.files, thread.tid)
        return 0
    if not ns_flags:
        return 0
    new_user = bool(ns_flags & CLONE_NEWUSER)
    if (ns_flags & ~CLONE_NEWUSER) and not new_user and not has_sys_admin(thread):
        return -EPERM
    with records_lock:
        if new_user and len(members(group)) > 1:
            return -EINVAL
        if (flags & (CLONE_FS | CLONE_NEWNS)) and len(members(group)) > 1 and thread.files is group.files:
            thread.files = thread.files.detach_fs()
            if linux_files.descriptor_client:
                linux_files.descriptor_client.detach_fs(linux_proc.caller.call, thread.files, thread.tid)
        new_ns = thread.ns.clone(
            new_mnt=bool(ns_flags & CLONE_NEWNS),
            new_net=bool(ns_flags & CLONE_NEWNET),
            new_ipc=bool(ns_flags & CLONE_NEWIPC),
            new_uts=bool(ns_flags & CLONE_NEWUTS),
            new_user=new_user,
            owner_uid=group.euid,
            owner_gid=group.egid,
            new_pid=bool(ns_flags & CLONE_NEWPID),
            pid_for_children_only=True,
            new_cgroup=bool(ns_flags & CLONE_NEWCGROUP),
        )
        if linux_files.descriptor_client and new_ns.mnt is not thread.ns.mnt:
            linux_files.descriptor_client.note_ns(linux_proc.caller.call,
                                                  linux_files.descriptor_client.fs_key(thread.files), new_ns.mnt)
        thread.ns = new_ns
        if len(members(group)) <= 1:
            group.ns = new_ns
        if new_user:
            thread.caps = (ALL_CAPS, ALL_CAPS, 0)
            thread.cap_bset = ALL_CAPS
            thread.cap_ambient = 0
    return 0


def setns_call(thread, fd, nstype):
    nstype &= 0xFFFFFFFF
    valid_types = (CLONE_NEWNS, CLONE_NEWCGROUP, CLONE_NEWUTS, CLONE_NEWIPC, CLONE_NEWUSER, CLONE_NEWPID, CLONE_NEWNET)
    if nstype and nstype not in valid_types:
        return -EINVAL
    group = thread.group
    with linux_files.described(group.files, fd) as description:
        if description is None:
            return -EBADF
        handle = description.anon
        if not isinstance(handle, linux_ns.NsHandle):
            return -EINVAL
        if nstype and nstype != handle.flag:
            return -EINVAL
        with records_lock:
            if handle.flag == CLONE_NEWUSER:
                if len(members(group)) > 1:
                    return -EINVAL
                if not has_sys_admin(thread) and not thread.ns.user.is_ancestor_of(handle.ns):
                    return -EPERM
                new_ns = thread.ns.with_ns("user", handle.ns)
                thread.ns = group.ns = new_ns
                if group.euid == handle.ns.owner_uid or handle.ns.view_uid(group.euid) == 0:
                    thread.caps = (ALL_CAPS, ALL_CAPS, 0)
                else:
                    thread.caps = (0, 0, thread.caps[2])
            elif handle.flag == CLONE_NEWPID:
                if not has_sys_admin(thread):
                    return -EPERM
                if not thread.ns.pid.is_ancestor_of(handle.ns):
                    return -EINVAL
                new_ns = thread.ns.with_ns("pid", handle.ns)
                thread.ns = new_ns
                if len(members(group)) <= 1:
                    group.ns = new_ns
            else:
                if not has_sys_admin(thread):
                    return -EPERM
                new_ns = thread.ns.with_ns(handle.kind, handle.ns)
                if linux_files.descriptor_client and handle.kind == "mnt":
                    linux_files.descriptor_client.note_ns(linux_proc.caller.call,
                                                          linux_files.descriptor_client.fs_key(thread.files), handle.ns)
                thread.ns = new_ns
                if len(members(group)) <= 1:
                    group.ns = new_ns
    return 0


def exit_thread(call, thread):
    # Linux clears the registered word and wakes one waiter, which is how
    # pthread_join learns the thread is gone.
    address = thread.clear_child_tid
    if address and memory.write(call.root, address, bytes(4)):
        futexes.wake(call, address, 1)
    actions = []
    with records_lock:
        group = thread.group
        for child in group.children.values():
            if child.parent_tid == call.tid:
                child.parent_tid = 0
                for member in members(child):
                    if member.pdeathsig:
                        actions += send_thread(member, member.pdeathsig,
                                               siginfo(member.pdeathsig, SI_USER,
                                                       child.ns.pid.to_local(group.tgid), 0))
        threads.pop(call.tid, None)
        if linux_files.descriptor_client:
            linux_files.descriptor_client.drop_fs(call, thread.files, call.tid)
        if call.tid != group.tgid:
            group.ns.pid.unregister(call.tid)
    run(actions)
    return 0


def _finish_execve(call, thread, path_bytes, program, exe_desc=None):
    """Commits a prepared Program, replacing the caller's address space and threads."""
    group = thread.group
    # Past this point the old program is gone, as on Linux. The kernel ends
    # the group's other threads, and the caller takes over the leader's PID.
    with records_lock:
        for tid in [t for t, other in threads.items() if other.group is group and t != call.tid]:
            other = threads.pop(tid)
            other.dead = True
            if tid != group.tgid:
                group.ns.pid.unregister(tid)
            if other.wake:
                other.wake.ring()
        if call.tid != group.tgid:
            threads.pop(call.tid, None)
            group.ns.pid.unregister(call.tid)
            thread.tid = group.tgid
            threads[group.tgid] = thread
        if thread.call is call:
            thread.call = thread.cancel = None
    with group.lock, linux_shared.LOCK, records_lock:
        group.space.release()
        linux_shared.settle()
        group.space = AddressSpace()
        # Handlers point into the old image; ignored signals stay ignored.
        for sig in [sig for sig, action in group.actions.items() if SIGACTION.unpack(action)[0] != SIG_IGN]:
            del group.actions[sig]
        group.files.exec()
        group.timers.clear()
        thread.signals.altstack = STACK_T.pack(0, SS_DISABLE, 0, 0)
        thread.signals.saved_mask = None
        thread.clear_child_tid = 0
        thread.name = path_bytes.rsplit(b"/", 1)[-1][:15]
        if group.ns.user.view_uid(group.euid) == 0:
            eff = thread.cap_bset & ALL_CAPS
            thread.caps = (eff, eff, thread.caps[2])
        else:
            perm = thread.cap_ambient & thread.caps[2]
            thread.caps = (perm, perm, thread.caps[2])
        thread.keepcaps = False
        group.dumpable = 1
        group.ns = thread.ns
        old_exe_desc = group.exe_desc
        group.exe_desc = exe_desc
        record(group, program)
        vfork_actions = release_vfork(group)
        call.reply(0, program.ops)
    if old_exe_desc is not None:
        old_exe_desc.put()
    run(vfork_actions)
    return None


def execve(call, thread):
    """Replaces the caller's program. If a non-leader thread calls execve,
    it takes over the thread group leader's PID, as on Linux."""
    group = thread.group
    files = thread.files
    path = linux_files.Calls(call, files, ns=thread.ns).path(call.args[0])
    if isinstance(path, int):
        return path
    argv = linux_exec.strings(memory, call.root, call.args[1])
    if isinstance(argv, int):
        return argv
    envp = linux_exec.strings(memory, call.root, call.args[2])
    if isinstance(envp, int):
        return envp
    call.resolved = [(call.args[0], None)]  # A redirect names the program's path.
    named = own_exe(os.fsencode(path), thread)
    raw = memory.string(call.root, call.args[0], linux_files.PATH_MAX)
    how = linux_exec.resume(call.tid, raw)
    mounts = linux_files.mounts_of(files, thread.ns)
    try:
        if how is None:
            # Linux names a script by the caller's string, not the file a
            # symlink leads to: iptables-wrapper re-execs "$0" as iptables.
            name = raw if named == os.fsencode(path) and isinstance(raw, bytes) else None
            program = linux_exec.prepare(files.cwd, named, argv, envp, mounts=mounts, chroot=files.chroot, name=name)
        else:
            program = linux_exec.continued(files.cwd, named, argv, envp, how, mounts=mounts, chroot=files.chroot)
            if how[0] == "loader":  # The program, not its loader, is what ran.
                named = os.fsencode(how[1][1])
    except Exception as error:
        linux_exec.remember(call.tid, raw, error)
        raise
    if isinstance(program, int):
        return program
    return _finish_execve(call, thread, named, program)


def own_exe(path, thread):
    """A program run through /proc/self/exe keeps its name, as Linux names
    the file the link leads to. The guest VFS stages it under the link."""
    if path == b"/proc/self/exe" and thread.group.exe:
        return os.fsencode(thread.group.exe)
    return path


def execveat(call, thread):
    """execveat(dirfd, pathname, argv, envp, flags)."""
    group = thread.group
    dirfd = linux_files.signed(call.args[0], 32)
    flags = call.args[4] & 0xFFFFFFFF
    AT_EMPTY_PATH, AT_SYMLINK_NOFOLLOW = 0x1000, 0x100
    if flags & ~(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW):
        return -EINVAL
    files = thread.files
    calls = linux_files.Calls(call, files, ns=thread.ns)
    path = calls.path(call.args[1])
    if isinstance(path, int):
        return path
    argv = linux_exec.strings(memory, call.root, call.args[2])
    if isinstance(argv, int):
        return argv
    envp = linux_exec.strings(memory, call.root, call.args[3])
    if isinstance(envp, int):
        return envp
    exe_desc = None
    client = linux_files.descriptor_client
    staged = client.staged_path(call, call.args[1]) if client else None
    # The caller's own string: path may be one the VFS staged for it.
    raw = memory.string(call.root, call.args[1], linux_files.PATH_MAX)
    empty = raw == b"" and bool(flags & AT_EMPTY_PATH)
    mounts = linux_files.mounts_of(files, thread.ns)
    # A loader or interpreter on a guest mount restarts the call, as for
    # execve; an empty path is told apart by its descriptor.
    if empty:
        raw = b"\0fd%d" % dirfd
    how = linux_exec.resume(call.tid, raw)
    call.resolved = [(call.args[1], None)]
    try:
        if how is not None:
            name = os.fsencode(staged[0] if isinstance(staged, tuple) else path)
            program = linux_exec.continued(files.cwd, name, argv, envp, how, mounts=mounts, chroot=files.chroot)
            if how[0] == "loader":  # The program, not its loader, is what ran.
                name = os.fsencode(how[1][1])
        elif empty and isinstance(staged, tuple) and getattr(call, "guest_program", None) is not None:
            # The VFS staged its descriptor's file, named by where it was opened.
            name = os.fsencode(staged[0])
            program = linux_exec.prepare(files.cwd, name, argv, envp, mounts=mounts, chroot=files.chroot)
        elif empty:
            with linux_files.described(files, dirfd) as description:
                if description is None:
                    return -EBADF
                name = os.fsencode(description.path or f"/dev/fd/{dirfd}")
                program = linux_exec.prepare_description(
                    files.cwd, description, name, argv, envp, mounts=mounts, chroot=files.chroot)
                if not isinstance(program, int):
                    exe_desc = description.get()
        else:
            if path == "":
                return -ENOENT
            if path.startswith("/") or dirfd == linux_files.AT_FDCWD:
                base_cwd = files.cwd
            else:
                with linux_files.described(files, dirfd) as description:
                    if description is None:
                        return -EBADF
                    if not description.directory:
                        return -ENOTDIR
                    base_cwd = description.path
            name = own_exe(os.fsencode(path), thread)
            program = linux_exec.prepare(
                base_cwd, name, argv, envp, mounts=mounts, chroot=files.chroot,
                follow=not (flags & AT_SYMLINK_NOFOLLOW),
            )
    except Exception as error:
        linux_exec.remember(call.tid, raw, error)
        raise
    if isinstance(program, int):
        if exe_desc is not None:
            exe_desc.put()
        return program
    return _finish_execve(call, thread, name, program, exe_desc=exe_desc)


WNOHANG, WUNTRACED, WEXITED, WCONTINUED, WNOWAIT = 1, 2, 4, 8, 0x01000000
WAIT_OPTIONS = WNOHANG | WUNTRACED | WCONTINUED | 0x20000000 | 0x40000000 | 0x80000000
WAITID_OPTIONS = WNOHANG | WUNTRACED | WEXITED | WCONTINUED | WNOWAIT | 0x20000000 | 0x40000000 | 0x80000000
P_ALL, P_PID, P_PGID, P_PIDFD = 0, 1, 2, 3
RUSAGE_SIZE = 144


def wait_status(status):
    """A kernel exit status as a wait status: an exit code, a death by the
    signal FAULT_STATUS above, or a bare fault as SIGSEGV."""
    if status < FAULT_STATUS:
        return (status & 0xFF) << 8
    return status - FAULT_STATUS if status > FAULT_STATUS else SIGSEGV


class Waiter:
    def __init__(self, call, pid, status, rusage, is_waitid=False, options=0):
        self.call, self.pid, self.status, self.rusage = call, pid, status, rusage
        self.is_waitid, self.options = is_waitid, options


def matches(group, child, pid):
    if pid is None:
        return False
    if pid > 0:
        return child.tgid == pid
    if pid == -1:
        return True
    return child.pgid == (group.pgid if pid == 0 else -pid)


def reap(group, waiter):
    """Collects a child state change for waiter: its PID (or 0 for waitid),
    -ECHILD when nothing can match, or None to keep waiting. Hold records_lock."""
    candidates = [child for child in group.children.values() if matches(group, child, waiter.pid)]
    if not candidates:
        return -ECHILD
    root = waiter.call.root
    if waiter.is_waitid:
        opts = waiter.options
        for child in candidates:
            if child.status is not None:
                if not (opts & WEXITED):
                    continue
                killed = (child.status & 0x7F) != 0
                code = CLD_KILLED if killed else CLD_EXITED
                si_status = (child.status & 0x7F) if killed else (child.status >> 8)
            else:
                tr = child.transition
                if tr is None:
                    continue
                stopped = tr != 0xffff
                if stopped and not (opts & WUNTRACED):
                    continue
                if not stopped and not (opts & WCONTINUED):
                    continue
                code = CLD_STOPPED if stopped else CLD_CONTINUED
                si_status = (tr >> 8) if stopped else SIGCONT
            if waiter.status:
                local_pid = group.ns.pid.to_local(child.tgid)
                local_uid = group.ns.user.view_uid(child.ruid)
                info = siginfo(SIGCHLD, code, local_pid, local_uid, si_status, form="<iIi")
                if not memory.write(root, waiter.status, info):
                    return -EFAULT
            if waiter.rusage and not memory.write(root, waiter.rusage, bytes(RUSAGE_SIZE)):
                return -EFAULT
            if not (opts & WNOWAIT):
                if child.status is None:
                    child.transition = None
                else:
                    del group.children[child.tgid]
                    child.ns.pid.unregister(child.tgid)
            return 0
        return None
    for child in candidates:
        status = child.status
        if status is None:
            status = child.transition
            option = WCONTINUED if status == 0xffff else WUNTRACED
            if status is None or not waiter.call.args[2] & option:
                continue
        if waiter.status and not memory.write(root, waiter.status, struct.pack("<i", status)):
            return -EFAULT
        if waiter.rusage and not memory.write(root, waiter.rusage, bytes(RUSAGE_SIZE)):
            return -EFAULT
        local_pid = group.ns.pid.to_local(child.tgid)
        if child.status is None:
            child.transition = None
        else:
            del group.children[child.tgid]
            child.ns.pid.unregister(child.tgid)
        return local_pid
    return None


def wait4(call, group):
    local_pid = linux_files.signed(call.args[0], 32)
    status, options, rusage = call.args[1], call.args[2] & 0xFFFFFFFF, call.args[3]
    if options & ~WAIT_OPTIONS:
        return -EINVAL
    with records_lock:
        if local_pid > 0:
            pid = group.ns.pid.to_global(local_pid)
        elif local_pid < -1:
            g = group.ns.pid.to_global(-local_pid)
            pid = -g if g is not None else None
        else:
            pid = local_pid
        waiter = Waiter(call, pid, status, rusage)
        result = reap(group, waiter)
        if result is None:
            if options & WNOHANG:
                return 0
            group.waiters.append(waiter)
    if result is None:
        def cancel():
            with records_lock:
                if waiter not in group.waiters:
                    return
                group.waiters.remove(waiter)
            call.reply(-ERESTARTSYS)
        block(call, cancel)
    return result


def waitid(call, group):
    which = linux_files.signed(call.args[0], 32)
    ident = linux_files.signed(call.args[1], 32)
    infop, options, rusage = call.args[2], call.args[3] & 0xFFFFFFFF, call.args[4]
    if options & ~WAITID_OPTIONS or not (options & (WEXITED | WUNTRACED | WCONTINUED)):
        return -EINVAL
    pidfd_nonblock = False
    if which == P_ALL:
        pid = -1
    elif which == P_PID:
        if ident <= 0:
            return -EINVAL
        with records_lock:
            pid = group.ns.pid.to_global(ident)
    elif which == P_PGID:
        if ident < 0:
            return -EINVAL
        if ident == 0:
            pid = 0
        else:
            with records_lock:
                g = group.ns.pid.to_global(ident)
                pid = -g if g is not None else None
    elif which == P_PIDFD:
        with linux_files.described(group.files, ident) as desc:
            if desc is None:
                return -EBADF
            if not isinstance(desc.anon, linux_events.PidFd):
                return -EINVAL
            pid = desc.anon.pid
            pidfd_nonblock = bool(desc.flags & linux_files.O_NONBLOCK)
    else:
        return -EINVAL
    waiter = Waiter(call, pid, infop, rusage, is_waitid=True, options=options)
    with records_lock:
        result = reap(group, waiter)
        if result is None:
            if options & WNOHANG:
                if infop and not memory.write(call.root, infop, bytes(128)):
                    return -EFAULT
                return 0
            if pidfd_nonblock:
                return -EAGAIN
            group.waiters.append(waiter)
    if result is None:
        def cancel():
            with records_lock:
                if waiter not in group.waiters:
                    return
                group.waiters.remove(waiter)
            call.reply(-ERESTARTSYS)
        block(call, cancel)
    return result


def exited(tgid, status):
    """The kernel tore down tgid's address space after it exited with status."""
    replies, actions = [], []
    with records_lock:
        group = groups.pop(tgid, None)
        for gone in [t for t, thread in threads.items() if thread.group is group]:
            # End any poll the thread was in, now that nobody gets the reply.
            thread = threads.pop(gone)
            thread.dead = True
            if group and gone != tgid:
                group.ns.pid.unregister(gone)
            if thread.wake:
                thread.wake.ring()
        if group:
            # If PID 1 of a non-root PID namespace exits, mark the namespace dead
            # and send SIGKILL to every remaining process inside it.
            if group.ns.pid.parent is not None and group.ns.pid.init_tgid == tgid:
                group.ns.pid.dead = True
                for other in list(groups.values()):
                    if group.ns.pid.is_ancestor_of(other.ns.pid):
                        other.unkillable = False
                        actions += send_group(other, SIGKILL, siginfo(SIGKILL, SI_USER, 0, 0))
            parent = groups.get(group.parent)
            kept_zombie = False
            if status == NOT_STARTED:
                if parent:
                    parent.children.pop(tgid, None)
            elif parent and tgid in parent.children:
                group.status = wait_status(status)
                killed = status >= FAULT_STATUS
                code = group.status if killed else status & 0xFF
                local_pid = parent.ns.pid.to_local(tgid)
                local_uid = parent.ns.user.view_uid(group.ruid)
                actions += send_group(parent, SIGCHLD, siginfo(
                    SIGCHLD, CLD_KILLED if killed else CLD_EXITED, local_pid, local_uid, code, form="<iIi"))
                # A parent ignoring SIGCHLD leaves no zombies to collect.
                action = parent.actions.get(SIGCHLD)
                handler, flags = SIGACTION.unpack(action)[:2] if action else (SIG_DFL, 0)
                if handler == SIG_IGN or flags & SA_NOCLDWAIT:
                    del parent.children[tgid]
                else:
                    kept_zombie = True
                for waiter in list(parent.waiters):
                    result = reap(parent, waiter)
                    if result is not None:
                        parent.waiters.remove(waiter)
                        replies.append((waiter.call, result))
                        if tgid not in parent.children:
                            kept_zombie = False
            if not kept_zombie:
                group.ns.pid.unregister(tgid)
            actions += orphan(group)
            actions += release_vfork(group)
            actions += linux_events.pidfd_exited(tgid)
            group.waiters.clear()
    futexes.forget(tgid)
    linux_locks.forget(tgid)
    if group:
        linux_sysv.forget(group.ns.ipc, tgid)
        linux_tmpfs.cgroup2_process_exit(tgid)
        with group.lock, linux_shared.LOCK:
            group.space.release()
            linux_shared.settle()
        group.files.close_all()
        if group.ctty and group.ctty.sid == group.tgid:
            group.ctty.detach_session(group.tgid, hangup=True)
    for call, result in replies:
        call.reply(result)
    run(actions)


def _find_reaper(group):
    """Finds the nearest live subreaper ancestor in group's PID namespace,
    else the live PID 1 reaper for group's PID namespace (or an ancestor)."""
    ns = group.ns.pid
    seen = {group.tgid}
    cur = groups.get(group.parent)
    while cur is not None and cur.tgid not in seen:
        seen.add(cur.tgid)
        if cur.status is None and cur.ns.pid is ns and cur.child_subreaper:
            return cur
        if ns.init_tgid == cur.tgid:
            break
        cur = groups.get(cur.parent)
    while ns is not None:
        init = groups.get(ns.init_tgid) if ns.init_tgid is not None else None
        if init is not None and init is not group and init.status is None:
            return init
        ns = ns.parent
    return None


def orphan(group):
    """Hands an exiting group's children to its PID namespace's PID 1, as
    Linux does, after sending each its parent-death signal. PID 1 is told of
    children that have already exited. Holds records_lock; returns the
    follow-up actions."""
    actions = []
    init = _find_reaper(group)
    action = init and init.actions.get(SIGCHLD)
    handler, flags = SIGACTION.unpack(action)[:2] if action else (SIG_DFL, 0)
    reaps = handler == SIG_IGN or flags & SA_NOCLDWAIT
    for pid, child in group.children.items():
        if child.parent_tid:
            child.parent_tid = 0
            for thread in members(child):
                if thread.pdeathsig:
                    actions += send_thread(thread, thread.pdeathsig,
                                           siginfo(thread.pdeathsig, SI_USER,
                                                   child.ns.pid.to_local(group.tgid), 0))
        child.parent = init.tgid if init else 0
        if init is None or child.status is not None and reaps:
            if child.status is not None:
                child.ns.pid.unregister(pid)
            continue
        init.children[pid] = child
        if child.status is not None:
            killed = child.status & 0x7F != 0
            code = child.status & 0x7F if killed else child.status >> 8
            local_pid = init.ns.pid.to_local(pid)
            local_uid = init.ns.user.view_uid(child.ruid)
            actions += send_group(init, SIGCHLD, siginfo(
                SIGCHLD, CLD_KILLED if killed else CLD_EXITED, local_pid, local_uid, code, form="<iIi"))
    group.children.clear()
    if init:
        for waiter in list(init.waiters):
            result = reap(init, waiter)
            if result is not None:
                init.waiters.remove(waiter)
                actions.append(lambda waiter=waiter, result=result: waiter.call.reply(result))
    return actions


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


def seccomp_op(call, thread, op, flags, args_addr):
    op &= 0xFFFFFFFF
    flags &= 0xFFFFFFFF
    if op == linux_seccomp.SECCOMP_SET_MODE_STRICT:
        if flags != 0 or args_addr != 0:
            return -EINVAL
        with records_lock:
            if thread.seccomp_mode != linux_seccomp.SECCOMP_MODE_DISABLED:
                return -EINVAL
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
        raw_prog = memory.read(call.root, args_addr, linux_seccomp.SOCK_FPROG.size)
        if raw_prog is None:
            return -EFAULT
        count, filter_ptr = linux_seccomp.SOCK_FPROG.unpack(raw_prog)
        if not 1 <= count <= linux_seccomp.BPF_MAXINSNS:
            return -EINVAL
        raw_insns = memory.read(call.root, filter_ptr, count * linux_seccomp.SOCK_FILTER.size)
        if raw_insns is None:
            return -EFAULT
        insns = tuple(linux_seccomp.SOCK_FILTER.unpack_from(raw_insns, i * linux_seccomp.SOCK_FILTER.size)
                      for i in range(count))
        if not linux_seccomp.validate(insns):
            return -EINVAL
        with records_lock:
            if thread.seccomp_mode == linux_seccomp.SECCOMP_MODE_STRICT:
                return -EINVAL
            thread.seccomp_mode = linux_seccomp.SECCOMP_MODE_FILTER
            thread.seccomp_filters.append(insns)
            if flags & linux_seccomp.SECCOMP_FILTER_FLAG_TSYNC:
                for sibling in members(thread.group):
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
        raw = memory.read(call.root, args_addr, 4)
        if raw is None:
            return -EFAULT
        act, = struct.unpack("<I", raw)
        return 0 if act in linux_seccomp.SUPPORTED_ACTIONS else -linux_files.EOPNOTSUPP
    return -EINVAL


def seccomp_check(call):
    """Evaluates seccomp filters before a real syscall. Returns (blocked, result)."""
    with records_lock:
        thread = threads.get(call.tid)
        if thread is None or thread.seccomp_mode == linux_seccomp.SECCOMP_MODE_DISABLED:
            return False, 0
        mode = thread.seccomp_mode
        filters = tuple(thread.seccomp_filters)
    pc = memory.frame(call.base)[32]
    action = linux_seccomp.evaluate(mode, filters, call.number, pc, call.args)
    act = action & linux_seccomp.SECCOMP_RET_ACTION_FULL
    if act in (linux_seccomp.SECCOMP_RET_ALLOW, linux_seccomp.SECCOMP_RET_LOG):
        return False, 0
    if act == linux_seccomp.SECCOMP_RET_ERRNO:
        code = action & linux_seccomp.SECCOMP_RET_DATA
        return True, -code if code else 0
    if act == linux_seccomp.SECCOMP_RET_TRAP:
        with records_lock:
            thread = threads.get(call.tid)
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
        data = memory.read(root, arg, 16, partial=True)
        if not data and memory.read(root, arg, 1) is None:
            return -EFAULT
        thread.name = data.split(b"\0", 1)[0][:15]
        return 0
    if option == PR_GET_NAME:
        return 0 if memory.write(root, arg, thread.name.ljust(16, b"\0")) else -EFAULT
    if option == PR_SET_PDEATHSIG:
        if arg > 64:
            return -EINVAL
        thread.pdeathsig = arg
        return 0
    if option == PR_GET_PDEATHSIG:
        return 0 if memory.write(root, arg, struct.pack("<i", thread.pdeathsig)) else -EFAULT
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
        return 0 if memory.write(root, arg, struct.pack("<i", int(thread.group.child_subreaper))) else -EFAULT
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


def processes(call, group):
    """getppid, process groups, and sessions."""
    number, args = call.number, call.args
    if number == 173:
        with records_lock:
            return group.ns.pid.to_local(group.parent) if group.parent in groups else 0
    if number == 157:
        with records_lock:
            if group.pgid == group.tgid:
                return -EPERM
            group.pgid = group.sid = group.tgid
            group.ctty = None
            return group.ns.pid.to_local(group.tgid)
    local_pid = linux_files.signed(args[0], 32)
    with records_lock:
        pns = group.ns.pid
        if local_pid == 0:
            target = group
        else:
            global_pid = pns.to_global(local_pid)
            target = groups.get(global_pid) if global_pid is not None else None
        if number == 154:
            local_pgid = linux_files.signed(args[1], 32)
            if local_pgid < 0:
                return -EINVAL
            if target is None or target is not group and target.tgid not in group.children:
                return -ESRCH
            if local_pgid == 0:
                target.pgid = target.tgid
            else:
                global_pgid = pns.to_global(local_pgid)
                target.pgid = global_pgid if global_pgid is not None else local_pgid
            return 0
        if target is None:
            return -ESRCH
        return pns.to_local(target.pgid) if number == 155 else pns.to_local(target.sid)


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
GRND_NONBLOCK, GRND_RANDOM, GRND_INSECURE = 1, 2, 4
RUSAGE_SELF, RUSAGE_CHILDREN, RUSAGE_THREAD = 0, -1, 1
# struct sysinfo: uptime, three loads, six memory sizes, procs, padding, two
# high-memory sizes, mem_unit, padded to 112 bytes.
SYSINFO = struct.Struct("<q3Q6QH6x2QI4x")
WINDOW_SIZE = 8 << 30  # The host memory window, which holds Linux memory.
BOOT = time.monotonic_ns()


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
        head = memory.read(call.root, attr_addr, 4)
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
        head = memory.read(call.root, attr_addr, 12)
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
        head = memory.read(call.root, attr_addr, 28)
        if head is None:
            return -EFAULT
        _, attach_type = struct.unpack("<II", head[:8])
        if attach_type != BPF_CGROUP_DEVICE:
            return -ENOSYS
        # Report 0 attached programs (prog_cnt at offset 24).
        if not memory.write(call.root, attr_addr + 24, struct.pack("<I", 0)):
            return -EFAULT
        return 0
    return -ENOSYS


def limits(call, group):
    """getrlimit (163), setrlimit (164), and prlimit64 (261). Limits are
    stored, inherited, and reported; see DEFAULT_LIMITS."""
    number, args, root = call.number, call.args, call.root
    if number == 261:
        local_pid, resource, new, old = linux_files.signed(args[0], 32), args[1], args[2], args[3]
        with records_lock:
            if local_pid == 0:
                target = group
            else:
                global_pid = group.ns.pid.to_global(local_pid)
                target = groups.get(global_pid) if global_pid is not None else None
            if target is None or target.status is not None:
                return -ESRCH
    else:
        target, resource = group, args[0]
        new, old = (args[1], 0) if number == 164 else (0, args[1])
    resource &= 0xFFFFFFFF
    if resource not in DEFAULT_LIMITS:
        return -EINVAL
    value = None
    if new:
        data = memory.read(root, new, RLIMIT.size)
        if data is None:
            return -EFAULT
        value = RLIMIT.unpack(data)
        if value[0] > value[1]:
            return -EINVAL
        if resource == RLIMIT_NOFILE and value[1] > linux_files.MAX_FDS:
            return -EPERM
    with records_lock:
        current = target.limits[resource]
        if old and not memory.write(root, old, RLIMIT.pack(*current)):
            return -EFAULT
        if value is not None:
            target.limits[resource] = value
    return 0


CAP_VERSIONS = {0x19980330: 1, 0x20071026: 2, 0x20080522: 2}  # -> 32-bit words per set
ALL_CAPS = (1 << 41) - 1  # Through CAP_CHECKPOINT_RESTORE (40); uid 0 holds them all.
MEMBARRIER_SUPPORTED = 0x1FF  # Global, private expedited, sync-core, and rseq commands.


def capget(call):
    header, data = call.args[:2]
    raw = memory.read(call.root, header, 8)
    if raw is None:
        return -EFAULT
    version, pid = struct.unpack("<Ii", raw)
    words = CAP_VERSIONS.get(version)
    if words is None:
        if not memory.write(call.root, header, struct.pack("<I", 0x20080522)):
            return -EFAULT
        return 0 if not data else -EINVAL
    if pid < 0:
        return -EINVAL
    with records_lock:
        caller_thread = thread_for(call)
        if pid == 0:
            target = caller_thread
        else:
            global_tid = caller_thread.group.ns.pid.to_global(pid)
            target = threads.get(global_tid) if global_tid is not None else None
        if target is None:
            return -ESRCH
        eff, perm, inh = target.caps
    if not data:
        return 0
    sets = b"".join(struct.pack("<III",
                                (eff >> (32 * word)) & 0xFFFFFFFF,
                                (perm >> (32 * word)) & 0xFFFFFFFF,
                                (inh >> (32 * word)) & 0xFFFFFFFF) for word in range(words))
    return 0 if memory.write(call.root, data, sets) else -EFAULT


def capset(call):
    header, data = call.args[:2]
    raw = memory.read(call.root, header, 8)
    if raw is None:
        return -EFAULT
    version, pid = struct.unpack("<Ii", raw)
    words = CAP_VERSIONS.get(version)
    if words is None:
        if not memory.write(call.root, header, struct.pack("<I", 0x20080522)):
            return -EFAULT
        return -EINVAL
    if not data:
        return -EFAULT
    raw_data = memory.read(call.root, data, 12 * words)
    if raw_data is None:
        return -EFAULT
    eff = perm = inh = 0
    for word in range(words):
        e, p, i = struct.unpack_from("<III", raw_data, 12 * word)
        eff |= e << (32 * word)
        perm |= p << (32 * word)
        inh |= i << (32 * word)
    eff &= ALL_CAPS
    perm &= ALL_CAPS
    inh &= ALL_CAPS
    if eff & ~perm:
        return -EPERM
    with records_lock:
        target = threads.get(call.tid)
        if target is None:
            return -ESRCH
        local_self = target.group.ns.pid.to_local(call.tid)
        if pid not in (0, local_self):
            return -EPERM
        _, cur_perm, _ = target.caps
        if (perm & ~cur_perm) and target.group.ns.user.view_uid(target.group.euid) != 0:
            return -EPERM
        target.caps = (eff, perm, inh)
    return 0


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


def getrusage(call):
    """getrusage (165): usage is not measured, so every field reads zero."""
    who = linux_files.signed(call.args[0], 32)
    if who not in (RUSAGE_SELF, RUSAGE_CHILDREN, RUSAGE_THREAD):
        return -EINVAL
    return 0 if memory.write(call.root, call.args[1], bytes(RUSAGE_SIZE)) else -EFAULT


def sysinfo(call):
    """sysinfo (179): uptime since the service started and the host window
    as memory, free but for the pages processes have mapped."""
    with records_lock:
        count = len(threads)
    uptime = (time.monotonic_ns() - BOOT) // 1_000_000_000
    free = max(0, WINDOW_SIZE - linux_proc.used_memory())
    out = SYSINFO.pack(uptime, 0, 0, 0, WINDOW_SIZE, free, 0, 0, 0, 0, min(count, 0xFFFF), 0, 0, 1)
    return 0 if memory.write(call.root, call.args[0], out) else -EFAULT


class PosixTimer:
    """A process timer. Stale heap entries from rearming, exec or exit
    carry only the timer, never a reference to a dead address space."""
    def __init__(self, pid, identifier, clock, sig, value, tid):
        self.pid, self.identifier, self.clock = pid, identifier, clock
        self.sig, self.value, self.tid = sig, value, tid
        self.interval = self.deadline = self.overrun = 0

    def schedule(self, deadline):
        self.deadline = deadline
        timers.add(deadline, lambda: self.expire(deadline))

    def expire(self, deadline):
        with records_lock:
            group = groups.get(self.pid)
            if not group or group.timers.get(self.identifier) is not self or deadline != self.deadline:
                return
            self.deadline = self.overrun = 0
            if self.interval:
                self.overrun = min(0x7fffffff, max(0, time.monotonic_ns() - deadline) // self.interval)
                self.schedule(deadline + (self.overrun + 1) * self.interval)
            if not self.sig:
                return
            info = siginfo(self.sig, -2, self.identifier, self.overrun, self.value, form="<iiQ")
            if self.tid is None:
                actions = send_group(group, self.sig, info)
            else:
                thread = threads.get(self.tid)
                actions = send_thread(thread, self.sig, info) if thread and thread.group is group else []
        run(actions)


def itimer(call, group):
    number = call.number
    which = linux_files.signed(call.args[0], 32)
    if which not in (0, 1, 2):
        return -EINVAL
    key = -(which + 1)
    if number == 103:
        raw = memory.read(call.root, call.args[1], 32)
        if raw is None:
            return -EFAULT
        isec, iusec, vsec, vusec = struct.unpack("<qqqq", raw)
        if isec < 0 or vsec < 0 or not (0 <= iusec < 1_000_000) or not (0 <= vusec < 1_000_000):
            return -EINVAL
        interval = isec * 10**9 + iusec * 1000
        value = vsec * 10**9 + vusec * 1000
    timer = group.timers.get(key)
    out_addr = call.args[1] if number == 102 else call.args[2]
    if out_addr:
        if timer is not None and timer.deadline:
            rem = max(0, timer.deadline - time.monotonic_ns())
            old_int = timer.interval
        else:
            rem, old_int = 0, 0
        oi_s, oi_ns = divmod(old_int, 10**9)
        r_s, r_ns = divmod(rem, 10**9)
        if not memory.write(call.root, out_addr, struct.pack("<qqqq", oi_s, oi_ns // 1000, r_s, r_ns // 1000)):
            return -EFAULT
    if number == 103:
        if timer is None:
            sig = (SIGALRM, 26, 27)[which]
            timer = group.timers[key] = PosixTimer(group.tgid, key, CLOCK_MONOTONIC, sig, 0, None)
        timer.interval, timer.deadline = interval, 0
        if value:
            timer.schedule(time.monotonic_ns() + value)
    return 0


def posix_timer(call, group):
    number = call.number
    identifier, arg, new, old = call.args[:4]
    if number == 107:
        clock = identifier
        if clock not in (CLOCK_REALTIME, CLOCK_MONOTONIC):
            return -EINVAL
        identifier = group.next_timer
        sig, value, tid = SIGALRM, identifier, None
        if arg:
            data = memory.read(call.root, arg, 64)
            if data is None:
                return -EFAULT
            value, sig, notify = struct.unpack_from("<Qii", data)
            if notify == 1:  # SIGEV_NONE
                sig = 0
            elif notify not in (0, 4) or not 1 <= sig <= 64:
                return -EINVAL
            elif notify == 4:  # SIGEV_THREAD_ID, used by musl for SIGEV_THREAD
                tid, = struct.unpack_from("<i", data, 16)
                if tid not in threads or threads[tid].group is not group:
                    return -EINVAL
        if not memory.write(call.root, new, struct.pack("<i", identifier)):
            return -EFAULT
        group.timers[identifier] = PosixTimer(group.tgid, identifier, clock, sig, value, tid)
        group.next_timer += 1
        return 0
    timer = group.timers.get(identifier)
    if timer is None:
        return -EINVAL
    if number == 111:
        del group.timers[identifier]
        return 0
    if number == 109:
        return timer.overrun
    if number == 110:
        interval = read_timespec(call.root, new)
        value = read_timespec(call.root, new + 16)
        if min(interval, value) < 0:
            return min(interval, value)
    if number == 108 or old:
        remaining = max(0, timer.deadline - time.monotonic_ns())
        data = b"".join(TIMESPEC.pack(*divmod(n, 10**9)) for n in (timer.interval, remaining))
        if not memory.write(call.root, arg if number == 108 else old, data):
            return -EFAULT
    if number == 110:
        timer.interval, timer.deadline = interval, 0
        if value:
            timer.schedule(monotonic_deadline(timer.clock, value, arg & TIMER_ABSTIME))
    return 0


def sleep(call, deadline, remaining):
    """Replies at the deadline, or early with -EINTR for a signal, storing
    the time left at remaining if that is nonzero."""
    timers.add(deadline, lambda: call.reply(0))

    def interrupt():
        left = max(0, deadline - time.monotonic_ns())
        if remaining:
            memory.write(call.root, remaining, TIMESPEC.pack(*divmod(left, 1_000_000_000)))
        call.reply(-EINTR)
    block(call, interrupt)
    return None


# Calls that take a signal mask to apply while they wait -> its argument index.
# The size follows it.
# sendto and sendmsg: where their flags are, which may hold MSG_NOSIGNAL.
SEND_FLAGS = {206: 3, 211: 2, 269: 3}
WAIT_MASKS = {73: 3, 22: 4, 441: 4}
# Calls on descriptors, by the module that implements them.
FILE_MODULES = {number: module for module in (linux_files, linux_events, linux_net)
                for number in module.SYSCALLS}


NO_ID = 0xFFFFFFFF
NGROUPS_MAX = 65536


def _adjust_caps_on_uid_change(group, user, old_euid_zero):
    """Drops or restores capabilities when mapped UIDs transition across 0."""
    ruid_z = user.view_uid(group.ruid) == 0
    euid_z = user.view_uid(group.euid) == 0
    suid_z = user.view_uid(group.suid) == 0
    if not (ruid_z or euid_z or suid_z):
        for t in members(group):
            if t.keepcaps or (t.securebits & 0x10):
                t.caps = (0, t.caps[1], t.caps[2])
            else:
                t.caps = (0, 0, t.caps[2])
                t.cap_ambient = 0
    elif old_euid_zero and not euid_z:
        for t in members(group):
            t.caps = (0, t.caps[1], t.caps[2])
    elif not old_euid_zero and euid_z:
        for t in members(group):
            t.caps = (t.caps[1], t.caps[1], t.caps[2])


def credentials(call):
    number, args, root = call.number, call.args, call.root
    with records_lock:
        thread = thread_for(call)
        group = thread.group
        user = group.ns.user
        if number == 174:
            return user.view_uid(group.ruid)
        if number == 175:
            return user.view_uid(group.euid)
        if number == 176:
            return user.view_gid(group.rgid)
        if number == 177:
            return user.view_gid(group.egid)
        if number == 148:
            vals = (user.view_uid(group.ruid), user.view_uid(group.euid), user.view_uid(group.suid))
            return 0 if all(memory.write(root, addr, struct.pack("<I", v)) for addr, v in zip(args[:3], vals)) else -EFAULT
        if number == 150:
            vals = (user.view_gid(group.rgid), user.view_gid(group.egid), user.view_gid(group.sgid))
            return 0 if all(memory.write(root, addr, struct.pack("<I", v)) for addr, v in zip(args[:3], vals)) else -EFAULT
        if number == 158:
            size = linux_files.signed(args[0], 32)
            if size < 0:
                return -EINVAL
            count = len(group.groups)
            if size == 0:
                return count
            if size < count:
                return -EINVAL
            mapped = [user.view_gid(g) for g in group.groups]
            if count and not memory.write(root, args[1], struct.pack(f"<{count}I", *mapped)):
                return -EFAULT
            return count
        if number == 159:
            size = args[0]
            if size > NGROUPS_MAX:
                return -EINVAL
            if user.setgroups == "deny" or not has_cap(thread, CAP_SETGID):
                return -EPERM
            if size:
                raw = memory.read(root, args[1], size * 4)
                if raw is None:
                    return -EFAULT
                new_groups = []
                for g in struct.unpack(f"<{size}I", raw):
                    kg = user.to_global_gid(g)
                    if kg is None:
                        return -EINVAL
                    new_groups.append(kg)
                group.groups = new_groups
            else:
                group.groups = []
            return 0
        if number == 151:
            old, uid = user.view_uid(group.fsuid), args[0] & NO_ID
            if uid != NO_ID:
                kuid = user.to_global_uid(uid)
                if kuid is not None and (has_cap(thread, CAP_SETUID) or kuid in (group.ruid, group.euid, group.suid, group.fsuid)):
                    group.fsuid = kuid
            return old
        if number == 152:
            old, gid = user.view_gid(group.fsgid), args[0] & NO_ID
            if gid != NO_ID:
                kgid = user.to_global_gid(gid)
                if kgid is not None and (has_cap(thread, CAP_SETGID) or kgid in (group.rgid, group.egid, group.sgid, group.fsgid)):
                    group.fsgid = kgid
            return old
        if number == 146:  # setuid
            uid = args[0] & NO_ID
            if uid == NO_ID:
                return -EINVAL
            kuid = user.to_global_uid(uid)
            if kuid is None:
                return -EINVAL
            old_zero = user.view_uid(group.euid) == 0
            if has_cap(thread, CAP_SETUID):
                group.ruid = group.euid = group.suid = group.fsuid = kuid
                _adjust_caps_on_uid_change(group, user, old_zero)
                return 0
            if kuid in (group.ruid, group.euid, group.suid):
                group.euid = group.fsuid = kuid
                _adjust_caps_on_uid_change(group, user, old_zero)
                return 0
            return -EPERM
        if number == 144:  # setgid
            gid = args[0] & NO_ID
            if gid == NO_ID:
                return -EINVAL
            kgid = user.to_global_gid(gid)
            if kgid is None:
                return -EINVAL
            if has_cap(thread, CAP_SETGID):
                group.rgid = group.egid = group.sgid = group.fsgid = kgid
                return 0
            if kgid in (group.rgid, group.egid, group.sgid):
                group.egid = group.fsgid = kgid
                return 0
            return -EPERM
        if number == 145:  # setreuid
            ruid, euid = args[0] & NO_ID, args[1] & NO_ID
            kruid = user.to_global_uid(ruid) if ruid != NO_ID else NO_ID
            keuid = user.to_global_uid(euid) if euid != NO_ID else NO_ID
            if kruid is None or keuid is None:
                return -EINVAL
            if not has_cap(thread, CAP_SETUID):
                if kruid != NO_ID and kruid not in (group.ruid, group.euid):
                    return -EPERM
                if keuid != NO_ID and keuid not in (group.ruid, group.euid, group.suid):
                    return -EPERM
            old_zero = user.view_uid(group.euid) == 0
            old_ruid = group.ruid
            if kruid != NO_ID:
                group.ruid = kruid
            if keuid != NO_ID:
                group.euid = keuid
            if kruid != NO_ID or (keuid != NO_ID and keuid != old_ruid):
                group.suid = group.euid
            group.fsuid = group.euid
            _adjust_caps_on_uid_change(group, user, old_zero)
            return 0
        if number == 143:  # setregid
            rgid, egid = args[0] & NO_ID, args[1] & NO_ID
            krgid = user.to_global_gid(rgid) if rgid != NO_ID else NO_ID
            kegid = user.to_global_gid(egid) if egid != NO_ID else NO_ID
            if krgid is None or kegid is None:
                return -EINVAL
            if not has_cap(thread, CAP_SETGID):
                if krgid != NO_ID and krgid not in (group.rgid, group.egid):
                    return -EPERM
                if kegid != NO_ID and kegid not in (group.rgid, group.egid, group.sgid):
                    return -EPERM
            old_rgid = group.rgid
            if krgid != NO_ID:
                group.rgid = krgid
            if kegid != NO_ID:
                group.egid = kegid
            if krgid != NO_ID or (kegid != NO_ID and kegid != old_rgid):
                group.sgid = group.egid
            group.fsgid = group.egid
            return 0
        if number == 147:  # setresuid
            ruid, euid, suid = args[0] & NO_ID, args[1] & NO_ID, args[2] & NO_ID
            kruid = user.to_global_uid(ruid) if ruid != NO_ID else NO_ID
            keuid = user.to_global_uid(euid) if euid != NO_ID else NO_ID
            ksuid = user.to_global_uid(suid) if suid != NO_ID else NO_ID
            if kruid is None or keuid is None or ksuid is None:
                return -EINVAL
            if not has_cap(thread, CAP_SETUID):
                allowed = (group.ruid, group.euid, group.suid)
                if any(v != NO_ID and v not in allowed for v in (kruid, keuid, ksuid)):
                    return -EPERM
            old_zero = user.view_uid(group.euid) == 0
            if kruid != NO_ID:
                group.ruid = kruid
            if keuid != NO_ID:
                group.euid = keuid
            if ksuid != NO_ID:
                group.suid = ksuid
            group.fsuid = group.euid
            _adjust_caps_on_uid_change(group, user, old_zero)
            return 0
        if number == 149:  # setresgid
            rgid, egid, sgid = args[0] & NO_ID, args[1] & NO_ID, args[2] & NO_ID
            krgid = user.to_global_gid(rgid) if rgid != NO_ID else NO_ID
            kegid = user.to_global_gid(egid) if egid != NO_ID else NO_ID
            ksgid = user.to_global_gid(sgid) if sgid != NO_ID else NO_ID
            if krgid is None or kegid is None or ksgid is None:
                return -EINVAL
            if not has_cap(thread, CAP_SETGID):
                allowed = (group.rgid, group.egid, group.sgid)
                if any(v != NO_ID and v not in allowed for v in (krgid, kegid, ksgid)):
                    return -EPERM
            if krgid != NO_ID:
                group.rgid = krgid
            if kegid != NO_ID:
                group.egid = kegid
            if ksgid != NO_ID:
                group.sgid = ksgid
            group.fsgid = group.egid
            return 0
    return -ENOSYS


def dispatch(call):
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
    if number == 95:
        return waitid(call, thread.group)
    if number == 260:
        return wait4(call, thread.group)
    if number in (154, 155, 156, 157, 173):
        return processes(call, thread.group)
    if number == 280:
        return bpf_call(call, thread)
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
    if number == 97:  # unshare(flags)
        return unshare_call(thread, args[0])
    if number == 268:  # setns(fd, nstype)
        return setns_call(thread, args[0], args[1])
    if number == 194:
        return linux_shared.shmget(ipc, args[0], args[1], args[2], call.tgid, int(time.time()))
    if number == 195:
        return linux_shared.shmctl(ipc, memory, root, args[0], args[1], args[2], int(time.time()))
    return -ENOSYS


def map_call(call, space, files, args, ns=None):
    """mmap (222). A private file mapping copies the file's bytes through the
    descriptor; a shared one maps the file's object."""
    addr, length, prot, flags, fd, offset = args
    if flags & MAP_ANONYMOUS:
        return space.mmap(addr, length, prot, flags)
    if getattr(call, "guest_map", None):
        return linux_files.descriptor_client.map_guest(call, space, addr, length, prot, flags, offset)
    if length == 0 or offset % PAGE:
        return -EINVAL
    with linux_files.described(files, fd) as description:
        fake = description and description.anon
    if isinstance(fake, linux_files.DeviceFd):
        # Mapping /dev/zero is an anonymous mapping, shared or private.
        if fake.name != "zero":
            return -linux_files.ENODEV
        return space.mmap(addr, length, prot, flags | MAP_ANONYMOUS)
    source = linux_files.Calls(call, files, ns=ns).map_source(
        fd, offset, (length + PAGE - 1) & ~(PAGE - 1), prot, flags & 3 == MAP_SHARED)
    if isinstance(source, int):
        return source
    with linux_files.described(files, fd) as description:
        name = description.path or "" if description else ""
    if flags & 3 == MAP_SHARED:
        host, writable = source
        if isinstance(host, linux_shared.Object):
            found = host
        else:
            try:
                found = linux_shared.file_object(host, writable, name)
            except OSError as error:
                return -linux_files.linux_errno(error)
            finally:
                os.close(host)
        return space.mmap(addr, length, prot, flags, name=name, shared=(found, offset // PAGE, writable), file_offset=offset)
    return space.mmap(addr, length, prot, flags, source, name, file_offset=offset)


MS_ASYNC, MS_INVALIDATE, MS_SYNC = 1, 2, 4


def msync(group, addr, length, flags):
    """Writes back the file objects behind [addr, addr + length)."""
    if addr % PAGE or flags & ~7 or flags & MS_ASYNC and flags & MS_SYNC:
        return -EINVAL
    end = addr + ((length + PAGE - 1) & ~(PAGE - 1))
    with group.lock, linux_shared.LOCK:
        areas = [area for area in group.space.areas if area[0] < end and area[1] > addr]
        covered = sum(min(b, end) - max(a, addr) for a, b, *_ in areas)
        for *_, shared in areas:
            if shared and hasattr(shared[0], "flush"):
                error = shared[0].flush()
                if isinstance(error, int) and error < 0:
                    return error
    return 0 if covered == end - addr else -ENOMEM


SHMLBA = PAGE


def shmat(call, ipc, space, shmid, addr, flags):
    """Attaches a System V segment like a shared mapping of all of it."""
    segment = ipc.shm_segments.get(shmid)
    if segment is None:
        return -EINVAL
    if addr % SHMLBA:
        if not flags & linux_shared.SHM_RND:
            return -EINVAL
        addr -= addr % SHMLBA
    prot = PROT_READ | (0 if flags & linux_shared.SHM_RDONLY else PROT_WRITE)
    prot |= PROT_EXEC if flags & linux_shared.SHM_EXEC else 0
    map_flags = MAP_SHARED
    if addr:
        map_flags |= MAP_FIXED if flags & linux_shared.SHM_REMAP else MAP_FIXED_NOREPLACE
    result = space.mmap(addr, segment.size, prot, map_flags, name=segment.name,
                        shared=(segment, 0, not flags & linux_shared.SHM_RDONLY))
    if result == -EEXIST:
        return -EINVAL
    if result >= 0:
        segment.atime, segment.lpid = int(time.time()), call.tgid
    return result


def shmdt(space, addr):
    """Detaches the segment attached at addr: its areas from there on."""
    for a, b, *_, shared in space.areas:
        if a == addr and shared and isinstance(shared[0], linux_shared.Segment) and shared[1] == 0:
            segment = shared[0]
            end = addr + segment.pages_count() * PAGE
            for start, stop, *_, other in list(space.areas):
                if addr <= start < end and other and other[0] is segment:
                    space.carve(start, stop)
                    space.emit(UNMAP, start, stop)
            segment.dtime = int(time.time())
            return 0
    return -EINVAL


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
        import linux_proxy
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
                    from linux_worker import WorkerFS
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


def record(group, program):
    """Keeps what /proc reports about a group's new program."""
    group.exe, group.argv, group.envp, group.images, group.auxv = (
        program.exe, program.argv, program.envp, program.images, program.auxv)


def start(call):
    """The first check from a Linux app the kernel launched: x0 and x1 name
    its catalog entry in guest RAM. The reply execs the app's file."""
    name = memory.physical(call.args[0], call.args[1])
    app = catalog.get(name)
    program = linux_exec.launch(*app) if app else -ENOEXEC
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


def current_creds(call):
    with records_lock:
        group = groups.get(call.tgid)
        return (group.fsuid, group.fsgid) if group is not None else (0, 0)


def serve(channel):
    global memory, timers
    _, fds, _, _ = socket.recv_fds(channel, 1, 6)
    if len(fds) not in (4, 5, 6):
        raise RuntimeError("expected guest RAM, host memory, stdin and copyout descriptors")
    memory = linux_files.memory = GuestMemory(fds[0], fds[1], fds[3])
    memory.lazy = lazy_flags
    linux_shared.window = memory.host
    linux_proc.service = sys.modules[__name__]
    linux_tty.init(sys.modules[__name__])
    linux_events.init(sys.modules[__name__])
    linux_sysv.init(sys.modules[__name__])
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
            result = dispatch(call)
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

    with channel.makefile("rb") as stream, concurrent.futures.ThreadPoolExecutor(512) as pool:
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
