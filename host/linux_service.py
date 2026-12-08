"""Linux/arm64 syscall service. fd 0 is a full-duplex socket to Nano."""
import bisect
import concurrent.futures
import errno
import mmap
import os
import socket
import struct
import threading

# Linux errno values. Python's errno module has the host's, which differ
# (ENOSYS is 78 on macOS).
EPERM, EINTR, EBADF, EAGAIN, ENOMEM, EFAULT, EEXIST, EINVAL, EPIPE, ENOSYS = \
    1, 4, 9, 11, 12, 14, 17, 22, 32, 38
EIO = 5
HOST_ERRNO = {errno.EINTR: EINTR, errno.EAGAIN: EAGAIN, errno.EPIPE: EPIPE, errno.EBADF: EBADF}

HEADER = struct.Struct("<10Q")  # request, pid, number, six args, root table
REPLY = struct.Struct("<QqQI")
OP = struct.Struct("<IIQQ")
EXITED = 0xFFFFFFFFFFFFFFFF  # Pseudo syscall number: the process is gone.
NAMES = {25: "fcntl", 64: "write", 93: "exit", 94: "exit_group", 132: "sigaltstack",
         134: "rt_sigaction", 135: "rt_sigprocmask", 172: "getpid", 178: "gettid",
         215: "munmap", 222: "mmap", 226: "mprotect", 233: "madvise"}

# Address-space operations returned to the runner, which backs MAP with
# zeroed host pages. Flags use ELF PF_X (1), PF_W (2), PF_R (4).
UNMAP, MAP, PROTECT = 1, 2, 3

PAGE = 16384
STACK_TOP = 1 << 47
STACK = (STACK_TOP - 128 * 1024, STACK_TOP)
MMAP_BASE = 1 << 36  # Executables load below; mmap without MAP_FIXED stays above.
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
F_GETFD, F_GETFL = 1, 3
O_RDONLY, O_WRONLY = 0, 1
WRITE_LIMIT = 1 << 20  # Longer writes return a short count.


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
    def __init__(self):
        self.mask = 0
        self.actions = {}  # signal number -> packed sigaction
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


class Process:
    def __init__(self):
        self.space = AddressSpace()
        self.signals = Signals()


processes = {}
processes_lock = threading.Lock()
memory = None


def dispatch(pid, number, args, root):
    """Returns (result, address-space operations)."""
    if number == 64:
        fd, buffer, count = args[:3]
        if fd not in (1, 2):
            return -EBADF, []
        if count == 0:
            return 0, []
        data = memory.read(root, buffer, min(count, WRITE_LIMIT), partial=True)
        if not data:
            return -EFAULT, []
        try:
            return os.write(fd, data), []
        except OSError as exc:
            return -HOST_ERRNO.get(exc.errno, EIO), []
    if number == 25:
        # Only the standard descriptors exist so far.
        fd, command = args[:2]
        if fd not in (0, 1, 2):
            return -EBADF, []
        if command == F_GETFD:
            return 0, []
        if command == F_GETFL:
            return O_RDONLY if fd == 0 else O_WRONLY, []
        return -EINVAL, []
    if number in (93, 94):
        return 0, []
    if number in (172, 178):
        return pid, []  # One thread per process, so the TID is the PID.
    with processes_lock:
        process = processes.setdefault(pid, Process())
    if number in (132, 134, 135):
        signals = process.signals
        if number == 132:
            return signals.sigaltstack(memory, root, args[0], args[1]), []
        if number == 134:
            return signals.sigaction(memory, root, *args[:4]), []
        return signals.sigprocmask(memory, root, *args[:4]), []
    if number in (215, 222, 226, 233):
        space = process.space
        space.ops = []
        if number == 222:
            result = space.mmap(args[0], args[1], args[2], args[3], args[4])
        elif number == 215:
            result = space.munmap(args[0], args[1])
        elif number == 226:
            result = space.mprotect(args[0], args[1], args[2])
        else:
            result = space.madvise(args[0], args[1], args[2])
        return result, space.ops
    return -ENOSYS, []


def serve(channel):
    global memory
    _, fds, _, _ = socket.recv_fds(channel, 1, 2)
    if len(fds) != 2:
        raise RuntimeError("expected guest RAM and host memory descriptors")
    memory = GuestMemory(*fds)
    replies = threading.Lock()

    def handle(request, pid, number, args, root):
        try:
            result, ops = dispatch(pid, number, args, root)
            name = NAMES.get(number, "unknown")
            values = ",".join(map(str, args))
            shown = hex(result) if number == 222 and result > 0 else result
            os.write(2, f"linux pid={pid} req={request} {name}[{number}]({values}) -> {shown}\n".encode())
            packet = REPLY.pack(request, result, pid, len(ops)) + b"".join(OP.pack(*op) for op in ops)
            with replies:
                channel.sendall(packet)
        except Exception:
            os._exit(1)  # Disconnect the runner instead of stranding a pending call.

    with channel.makefile("rb") as stream, concurrent.futures.ThreadPoolExecutor() as pool:
        while header := stream.read(HEADER.size):
            if len(header) != HEADER.size:
                raise EOFError("truncated syscall request")
            request, pid, number, *args, root = HEADER.unpack(header)
            if number == EXITED:
                with processes_lock:
                    processes.pop(pid, None)
                continue
            pool.submit(handle, request, pid, number, args, root)
        os._exit(0)  # The VM has gone away, including any blocked callers.


if __name__ == "__main__":
    serve(socket.socket(fileno=0))
