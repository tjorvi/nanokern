"""Guest memory and Linux address spaces: guest RAM and the host window, page
tables, and each process's mapped areas."""
import bisect
import mmap
import os
import struct
import threading

from abi import EACCES, EEXIST, EFAULT, EINVAL, ENOMEM, LOAD, MAP, NUDGE, PROTECT, REPLY, UNMAP
from fs import files as linux_files
from core import layout as linux_layout
from core import shared as linux_shared

service = None  # The service's main module, set before it serves.


PAGE = 16384
STACK_TOP = 1 << 47
VDSO = linux_layout.VDSO  # One page below the stack's reservation.
STACK_GUARD_GAP = 1 << 20  # 1 MiB unmapped guard gap below the stack/trampoline.
AREA_TOP = VDSO - STACK_GUARD_GAP  # mmap areas and the program break stay below it.
MMAP_BASE = 1 << 36  # Executables load below; mmap without MAP_FIXED stays above.
BRK_BASE = MMAP_BASE  # The program break grows up from here.
# Virtual ranges a process cannot map (see SPEC.md).
RESERVED = [(0x40000000, 0x50000000), (0x70000000, 0x76000000),
            (0x1_0000_0000, 0x3_0000_0000), (0xC_0000_0000, 0x10_0000_0000),
            (AREA_TOP, STACK_TOP)]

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


RAM_BASE, RAM_SIZE = 0x40000000, 256 << 20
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
        service.Call.send(REPLY.pack(COPYOUT, root, va & ~(PAGE - 1), 0))
        return os.read(self.ack, 1) == b"\x01"

    def populate(self, root, va, flags):
        """Has the vCPU back the empty page at va with a zeroed one."""
        with self.copyout:
            service.Call.send(REPLY.pack(COPYOUT, root, (va & ~(PAGE - 1)) | 1 | flags << 1, 0))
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
        self.stack_low = STACK_TOP - linux_layout.STACK_SIZE  # Lowest mapped stack page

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
        if not STACK_TOP - linux_layout.STACK_LIMIT <= low < self.stack_low:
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
                if not service.memory.leaf(root, old_addr + offset) & 1:
                    continue
                page = service.memory.read(root, old_addr + offset, PAGE)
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
        data = service.memory.read(root, old_addr, copy_len) if backed and copy_len else None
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
