# Private memory that comes when it is first touched: by the program, by
# system calls for it, across fork, and as mprotect, munmap and madvise
# change parts of it.
import ctypes
import errno
import os
import signal
import threading

PAGE, BLOCK, GIB = 16384, 32 << 20, 1 << 30
READ, WRITE = 1, 2
libc = ctypes.CDLL(None, use_errno=True)
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
for name in ("munmap", "mprotect", "madvise"):
    getattr(libc, name).argtypes = [ctypes.c_void_p, ctypes.c_size_t] + [ctypes.c_int] * (name != "munmap")
for name in ("read", "write"):
    getattr(libc, name).argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t]


def check(result):
    if result in (-1, 2**64 - 1):
        raise OSError(ctypes.get_errno(), "call failed")
    return result


def reserve(size, access=READ | WRITE):
    return check(libc.mmap(None, size, access, 0x22, -1, 0))


def resident():
    with open("/proc/self/status") as status:
        return next(int(line.split()[1]) for line in status if line.startswith("VmRSS")) << 10


def byte(address): return ctypes.c_ubyte.from_address(address)


def dies(work):
    child = os.fork()
    if not child:
        work()
        os._exit(0)
    return os.waitstatus_to_exitcode(os.waitpid(child, 0)[1])


# Far more than the 6 GiB there is, as long as little of it is touched.
before = resident()
large = [reserve(4 * GIB) for _ in range(4)]
assert resident() - before < 1 << 20
for start in large:
    for at in (0, BLOCK - 1, BLOCK, GIB + 5, 4 * GIB - 1):
        assert byte(start + at).value == 0
        byte(start + at).value = 7
assert 4 * 4 * PAGE <= resident() - before < 2 << 20

# sysinfo and /proc/meminfo count what is touched, once, and get it back.
def used():
    info = (ctypes.c_uint64 * 14)()
    check(libc.syscall(179, info))
    with open("/proc/meminfo") as rows:
        rows = {name: int(rest.split()[0]) << 10 for name, rest in (line.split(":") for line in rows)}
    assert info[4] == rows["MemTotal"] == 8 * GIB and info[13] & 0xffffffff == 1
    assert info[10] & 0xffff >= 2 and info[0] < 3600
    assert abs(info[5] - rows["MemFree"]) < 2 << 20
    return info[4] - info[5]


assert libc.syscall(179, 1) == -1 and ctypes.get_errno() == errno.EFAULT
idle, size = used(), 64 << 20
start = reserve(size)
assert used() - idle < 2 << 20
ctypes.memset(start, 1, size)
assert size - (2 << 20) < used() - idle < size + (4 << 20)
ready, done = os.pipe(), os.pipe()
child = os.fork()
if not child:
    os.write(ready[1], b"x")
    os.read(done[0], 1)
    os._exit(0)
os.read(ready[0], 1)
assert used() - idle < size + (8 << 20)
os.write(done[1], b"x")
os.waitpid(child, 0)
check(libc.munmap(start, size))
assert used() - idle < 4 << 20

# A mapping that grows in place keeps its pages to itself: what is mapped
# next goes past its new end.
libc.mremap.restype = ctypes.c_void_p
libc.mremap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_size_t, ctypes.c_int]
start = reserve(4 * PAGE)
assert check(libc.mremap(start, 4 * PAGE, 16 * PAGE, 0)) == start
ctypes.memset(start, 0x5A, 16 * PAGE)
after = reserve(4 * PAGE)
assert after >= start + 16 * PAGE
ctypes.memset(after, 0xA5, 4 * PAGE)
assert ctypes.string_at(start, 16 * PAGE) == b"\x5a" * (16 * PAGE)
# So does one at a fixed address, ahead of all others.
fixed = check(libc.mmap(after + 5 * PAGE, 4 * PAGE, READ | WRITE, 0x32, -1, 0))
ctypes.memset(fixed, 0x3C, 4 * PAGE)
last = reserve(4 * PAGE)
assert last >= fixed + 4 * PAGE
# And a mapping that has to move does not land on one either.
ahead = check(libc.mmap(last + 5 * PAGE, 4 * PAGE, READ | WRITE, 0x32, -1, 0))
ctypes.memset(ahead, 0x3C, 4 * PAGE)
moved = check(libc.mremap(start, 16 * PAGE, 32 * PAGE, 1))
assert moved >= ahead + 4 * PAGE
assert ctypes.string_at(moved, 16 * PAGE) == b"\x5a" * (16 * PAGE)
for address in (fixed, ahead):
    assert ctypes.string_at(address, 4 * PAGE) == b"\x3c" * (4 * PAGE)
for address, size in ((moved, 32 * PAGE), (after, 4 * PAGE), (fixed, 4 * PAGE), (last, 4 * PAGE), (ahead, 4 * PAGE)):
    check(libc.munmap(address, size))

# One writable piece larger than all there is gets refused.
try:
    reserve(64 * GIB)
except OSError as error:
    assert error.errno == errno.ENOMEM
else:
    raise AssertionError("64 GiB fit")

# System calls reach untouched memory on either side of a block boundary.
r, w = os.pipe()
at = large[0] + 3 * BLOCK - 100
os.write(w, b"x" * 200)
assert check(libc.read(r, at, 200)) == 200 and ctypes.string_at(at, 200) == b"x" * 200
assert check(libc.write(w, large[0] + 5 * BLOCK - 100, 200)) == 200 and os.read(r, 500) == bytes(200)

# A fork has the touched and the untouched, and neither side sees the other's.
at = large[1] + 7 * BLOCK
byte(at).value = 1


def child():
    assert byte(at).value == 1 and byte(at + PAGE).value == 0
    byte(at).value = byte(at + PAGE).value = byte(at + BLOCK).value = 9


assert dies(child) == 0
assert byte(at).value == 1 and byte(at + PAGE).value == 0 and byte(at + BLOCK).value == 0

# Parts change access, and go away, without the rest of their block.
at = large[2] + 9 * BLOCK
check(libc.mprotect(at + PAGE, PAGE, READ))
check(libc.mprotect(at + 4 * PAGE, 2 * BLOCK, 0))
assert byte(at + PAGE).value == 0
assert dies(lambda: setattr(byte(at + PAGE), "value", 1)) == -signal.SIGSEGV
assert dies(lambda: byte(at + 4 * PAGE).value) == -signal.SIGSEGV
assert libc.read(r, at + BLOCK + PAGE, 1) == -1 if os.write(w, b"y") else False
assert ctypes.get_errno() == errno.EFAULT and os.read(r, 1) == b"y"
check(libc.mprotect(at + 4 * PAGE, 2 * BLOCK, READ | WRITE))
for offset in (0, 4 * PAGE, BLOCK + PAGE, 2 * BLOCK + 3 * PAGE):
    byte(at + offset).value = 3
check(libc.munmap(at + 8 * PAGE, BLOCK))
assert dies(lambda: byte(at + 8 * PAGE).value) == -signal.SIGSEGV
assert dies(lambda: byte(at + BLOCK + 7 * PAGE).value) == -signal.SIGSEGV
assert byte(at + BLOCK + 8 * PAGE).value == 0 and byte(at + 4 * PAGE).value == 3

# MADV_DONTNEED gives memory back, which reads as zero again.
size = 64 << 20
at = reserve(size)
ctypes.memset(at, 5, size)
full = resident()
check(libc.madvise(at, size, 4))
assert full - resident() >= size - PAGE
assert byte(at + 12345).value == 0 and ctypes.string_at(at + size - 10, 10) == bytes(10)
check(libc.munmap(at, size))

# Threads that touch the same pages at once.
at = reserve(size)


def stripe(k):
    for offset in range(k, size, PAGE):
        byte(at + offset).value = k + 1


threads = [threading.Thread(target=stripe, args=(k,)) for k in range(4)]
for thread in threads: thread.start()
for thread in threads: thread.join()
assert all(ctypes.string_at(at + offset, 4) == b"\1\2\3\4" for offset in range(0, size, PAGE))

# Reused memory is zeroed.
check(libc.munmap(at, size))
at = reserve(size)
assert ctypes.string_at(at, size) == bytes(size)


# Read-only MAP_PRIVATE file mappings share the VFS page cache and copy on
# mprotect(PROT_WRITE) without altering the file or other mappings.
path = "/tmp/private-file-cow.bin"
pages = 40
with open(path, "wb") as f:
    for p in range(pages):
        f.write(bytes([0x41 + (p % 26)]) * PAGE)
fd = os.open(path, os.O_RDWR)
ro1 = check(libc.mmap(None, pages * PAGE, READ, 2, fd, 0))
ro2 = check(libc.mmap(None, pages * PAGE, READ, 2, fd, 0))
sh1 = check(libc.mmap(None, pages * PAGE, READ, 1, fd, 0))
for p in range(pages):
    assert byte(ro1 + p * PAGE).value == 0x41 + (p % 26)
    assert byte(ro2 + p * PAGE).value == 0x41 + (p % 26)
check(libc.mprotect(ro1 + PAGE, (pages - 3) * PAGE, READ | WRITE))
for p in range(1, pages - 2):
    byte(ro1 + p * PAGE).value = 0x7A
for p in range(1, pages - 2):
    assert byte(ro1 + p * PAGE).value == 0x7A
    assert byte(ro2 + p * PAGE).value == 0x41 + (p % 26)
    assert byte(sh1 + p * PAGE).value == 0x41 + (p % 26)
check(libc.mprotect(ro1 + PAGE, (pages - 3) * PAGE, READ))
assert byte(ro1 + 5 * PAGE).value == 0x7A
check(libc.mprotect(ro1 + PAGE, (pages - 3) * PAGE, READ | WRITE))
assert byte(ro1 + 5 * PAGE).value == 0x7A
pn = check(libc.mmap(None, 20 * PAGE, 0, 2, fd, 0))
check(libc.mprotect(pn, 20 * PAGE, READ | WRITE))
assert byte(pn + 19 * PAGE).value == 0x41 + 19
byte(pn + 19 * PAGE).value = 0x55
assert byte(ro2 + 19 * PAGE).value == 0x41 + 19
check(libc.munmap(ro1, pages * PAGE))
check(libc.munmap(ro2, pages * PAGE))
check(libc.munmap(sh1, pages * PAGE))
check(libc.munmap(pn, 20 * PAGE))
os.close(fd)
os.unlink(path)

# Touching more than there is ends the process, and gives it all back.
def hog():
    for _ in range(2):
        start = reserve(4 * GIB)
        for offset in range(0, 4 * GIB, PAGE):
            byte(start + offset).value = 1


assert dies(hog) == -signal.SIGKILL
at = reserve(size)
ctypes.memset(at, 1, size)
print("memory checks passed")
