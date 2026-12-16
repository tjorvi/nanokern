# The cgroup v2 hierarchy, sysfs and mounts of both, under the guest dispatcher.
import ctypes
import errno
import mmap
import os
import select
import signal
import struct
import time

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
TOP = "/sys/fs/cgroup"
NS, CGROUP, PID = 0x20000, 0x2000000, 0x20000000


def call(number, *args):
    result = libc.syscall(number, *(ctypes.c_long(a) if isinstance(a, int) else a for a in args))
    if result < 0:
        raise OSError(ctypes.get_errno(), f"syscall {number}")
    return result


def fails(code, work, *args):
    try:
        work(*args)
    except OSError as error:
        assert error.errno == code, error
    else:
        raise AssertionError(f"{args} did not fail")


def put(path, text):
    with open(path, "w") as stream:
        stream.write(str(text))


def get(path):
    with open(path) as stream:
        return stream.read()


def clone(flags, work):
    pid = call(220, flags | 17, 0, 0, 0, 0)
    if pid == 0:
        status = 1
        try:
            work()
            status = 0
        except BaseException:
            import traceback
            traceback.print_exc()
        finally:
            os._exit(status)
    return pid


def magic(path):
    buffer = ctypes.create_string_buffer(120)
    call(43, path.encode(), buffer)
    return struct.unpack_from("<Q", buffer)[0]


assert magic(TOP) == 0x63677270 and magic("/sys") == 0x62656572
assert get("/sys/devices/system/cpu/online") == ("0\n" if os.cpu_count() == 1 else f"0-{os.cpu_count() - 1}\n")
assert os.path.realpath("/sys/devices/system/node/node0/cpu0") == "/sys/devices/system/cpu/cpu0"
assert get("/sys/devices/system/node/node0/cpu0/topology/core_id") == "0\n"
assert get("/proc/self/cgroup") == "0::/\n"
assert get(f"{TOP}/cgroup.controllers") == "cpuset cpu io memory pids\n"
assert str(os.getpid()) in get(f"{TOP}/cgroup.procs").split()
assert "memory.max" not in os.listdir(TOP) and "sys" in os.listdir("/")
kinds = {line.split()[1]: line.split()[2] for line in open("/proc/mounts")}
assert kinds["/sys"] == "sysfs" and kinds[TOP] == "cgroup2", kinds

# Controllers reach a cgroup through its parent's cgroup.subtree_control.
os.mkdir(f"{TOP}/pods")
fails(errno.EEXIST, os.mkdir, f"{TOP}/pods")
assert "memory.max" not in os.listdir(f"{TOP}/pods")
put(f"{TOP}/cgroup.subtree_control", "+cpu +memory +pids")
assert "memory.max" in os.listdir(f"{TOP}/pods") and "cpuset.cpus" not in os.listdir(f"{TOP}/pods")
assert get(f"{TOP}/pods/cgroup.controllers") == "cpu memory pids\n"
fails(errno.ENOENT, put, f"{TOP}/pods/cgroup.subtree_control", "+io")
fails(errno.EINVAL, put, f"{TOP}/pods/cgroup.subtree_control", "+nothing")
put(f"{TOP}/pods/cgroup.subtree_control", "+memory +pids")
fails(errno.EBUSY, put, f"{TOP}/cgroup.subtree_control", "-memory")
fails(errno.EBUSY, put, f"{TOP}/pods/cgroup.procs", os.getpid())

for name, text, shown in (("memory.max", "64M", "67108864"), ("memory.max", "5000", "4096"), ("memory.max", "max", "max"),
                          ("pids.max", "100", "100"), ("cpu.max", "50000", "50000 100000"),
                          ("cpu.max", "max 200000", "max 200000"), ("cpu.weight", "79", "79")):
    put(f"{TOP}/pods/{name}", text)
    assert get(f"{TOP}/pods/{name}") == shown + "\n", (name, get(f"{TOP}/pods/{name}"))
for name, text in (("memory.max", "lots"), ("cpu.weight", "0"), ("cpu.max", "max 5"), ("pids.max", "-1")):
    fails(errno.EINVAL, put, f"{TOP}/pods/{name}", text)
fails(errno.EACCES, put, f"{TOP}/pods/memory.current", "1")

# Membership goes to children, and cgroup.events says when it ends.
one = f"{TOP}/pods/one"
os.mkdir(one)
watch = call(26, 0o4000)
call(27, watch, f"{one}/cgroup.events".encode(), 2)
down, up = os.pipe(), os.pipe()


def member():
    put(f"{one}/cgroup.procs", 0)
    child = os.fork()
    if child == 0:
        os.write(up[1], b"r")
        os.read(down[0], 1)
        os._exit(0)
    assert get("/proc/self/cgroup") == "0::/pods/one\n"
    assert get(f"{one}/cgroup.procs").split() == [str(os.getpid()), str(child)]
    os.write(up[1], b"r")
    os.waitpid(child, 0)


pid = clone(0, member)
assert os.read(up[0], 1) + os.read(up[0], 1) == b"rr"
assert "populated 1\n" in get(f"{one}/cgroup.events") and "populated 1\n" in get(f"{TOP}/pods/cgroup.events")
assert get(f"{one}/pids.current") == "2\n" and int(get(f"{one}/memory.current")) > 0
assert len(get(f"{TOP}/pods/one/cgroup.threads").split()) == 2
assert get(f"/proc/{pid}/cgroup") == "0::/pods/one\n"
fails(errno.EBUSY, os.rmdir, one)
assert select.select([watch], [], [], 5)[0] and os.read(watch, 64)
os.write(down[1], b"x")
assert os.waitpid(pid, 0) == (pid, 0)
assert select.select([watch], [], [], 5)[0] and os.read(watch, 64)
assert "populated 0\n" in get(f"{one}/cgroup.events")

# cgroup.kill ends them all.
pid = clone(0, lambda: (put(f"{one}/cgroup.procs", 0), os.fork(), os.write(up[1], b"r"), signal.pause()))
os.read(up[0], 1), os.read(up[0], 1)
put(f"{one}/cgroup.kill", 1)
assert os.waitpid(pid, 0) == (pid, 9)

# A namespace shows its own cgroup as the root, also in a new mount.
os.makedirs("/tmp/cg", exist_ok=True)


def inside():
    put(f"{one}/cgroup.procs", 0)
    call(97, NS | CGROUP)
    assert get("/proc/self/cgroup") == "0::/\n"
    call(40, b"cgroup", b"/tmp/cg", b"cgroup2", 0, None)
    assert "cgroup.type" in os.listdir("/tmp/cg") and "one" not in os.listdir("/tmp/cg")
    assert get("/tmp/cg/cgroup.procs") == f"{os.getpid()}\n"
    os.mkdir("/tmp/cg/nested")
    put("/tmp/cg/nested/cgroup.procs", os.getpid())
    put("/tmp/cg/cgroup.subtree_control", "+memory")
    assert get("/proc/self/cgroup") == "0::/nested\n" and get(f"/proc/{os.getppid()}/cgroup") == "0::/../..\n"
    assert get(f"{one}/nested/cgroup.procs") == f"{os.getpid()}\n"
    call(40, b"cgroup", b"/tmp/cg", b"cgroup2", 1, None)
    fails(errno.EROFS, os.mkdir, "/tmp/cg/more")
    fails(errno.EROFS, put, "/tmp/cg/memory.max", "max")


pid = clone(0, inside)
assert os.waitpid(pid, 0) == (pid, 0)
assert os.listdir("/tmp/cg") == []

# A cgroup's device program, as runc loads, attaches and looks for one. Its
# first attempt is with a program of another type and a bad descriptor.
def load(kind):
    return call(280, 5, struct.pack("<2I5Q", kind, 2, 0, 0, 0, 0, 0), 48)


program = load(15)
load(8)
folder = os.open(one, os.O_RDONLY)
call(280, 8, struct.pack("<4I", folder, program, 6, 0), 16)
query = ctypes.create_string_buffer(struct.pack("<4IQ2I", folder, 6, 0, 0, 0, 9, 0), 32)
call(280, 16, query, 32)
assert struct.unpack_from("<I", query, 24)[0] == 0
fails(errno.EINVAL, load, 1)
other = os.open("/", os.O_RDONLY)
for bad in (999, other, program):
    fails(errno.EBADF, call, 280, 8, struct.pack("<4I", bad, program, 6, 0), 16)
for fd in (folder, other):
    os.close(fd)

# The namespace's link opens, though /proc/<pid>/cgroup is another file.
os.close(os.open("/proc/self/ns/cgroup", os.O_RDONLY))

# pids.max enforces task counts across the subtree and increments pids.events.
two = f"{TOP}/pods/two"
os.mkdir(two)
put(f"{two}/pids.max", 2)


def pids_test():
    put(f"{two}/cgroup.procs", 0)
    r, w = os.pipe()
    grand = os.fork()
    if grand == 0:
        os.close(w)
        os.read(r, 1)
        os._exit(0)
    os.close(r)
    fails(errno.EAGAIN, os.fork)
    os.write(w, b"x")
    os.close(w)
    assert os.waitpid(grand, 0) == (grand, 0)


pid = clone(0, pids_test)
assert os.waitpid(pid, 0) == (pid, 0)
assert int(get(f"{two}/pids.events").split()[1]) >= 1
put(f"{two}/pids.max", "max")

# cgroup.freeze stops members (ignoring SIGCONT), thaws them, and still allows SIGKILL.
fr, fw = os.pipe()
os.set_blocking(fr, False)


def ticker():
    put(f"{two}/cgroup.procs", 0)
    os.close(fr)
    while True:
        os.write(fw, b".")
        time.sleep(0.02)


pid = clone(0, ticker)
os.close(fw)
assert select.select([fr], [], [], 5)[0] and os.read(fr, 64)
put(f"{two}/cgroup.freeze", 1)
assert get(f"{two}/cgroup.freeze") == "1\n" and "frozen 1\n" in get(f"{two}/cgroup.events")
time.sleep(0.05)
try:
    os.read(fr, 4096)
except BlockingIOError:
    pass
os.kill(pid, signal.SIGCONT)
assert not select.select([fr], [], [], 0.1)[0], "frozen process kept running"
put(f"{two}/cgroup.freeze", 0)
assert get(f"{two}/cgroup.freeze") == "0\n" and "frozen 0\n" in get(f"{two}/cgroup.events")
assert select.select([fr], [], [], 5)[0] and os.read(fr, 64)
put(f"{two}/cgroup.freeze", 1)
os.kill(pid, signal.SIGKILL)
assert os.waitpid(pid, 0) == (pid, 9)
put(f"{two}/cgroup.freeze", 0)
os.close(fr)

# memory.max OOM-kills a process that touches past its limit (both private
# anonymous and shared mappings), and memory.oom.group kills every member.
def oom_hog(flags=mmap.MAP_PRIVATE):
    put(f"{two}/cgroup.procs", 0)
    os.write(up[1], b"r")
    os.read(down[0], 1)
    buf = mmap.mmap(-1, 24 << 20, flags=flags)
    for off in range(0, 24 << 20, 4096):
        buf[off] = 1


pid = clone(0, lambda: oom_hog(mmap.MAP_PRIVATE))
assert os.read(up[0], 1) == b"r"
base_mem = int(get(f"{two}/memory.current"))
put(f"{two}/memory.max", base_mem + (2 << 20))
os.write(down[1], b"g")
assert os.waitpid(pid, 0) == (pid, 9)
ev = dict(line.split() for line in get(f"{two}/memory.events").splitlines())
assert int(ev["max"]) >= 1 and int(ev["oom"]) >= 1 and int(ev["oom_kill"]) >= 1, ev

put(f"{two}/memory.oom.group", 1)
bystander = clone(0, lambda: (put(f"{two}/cgroup.procs", 0), os.write(up[1], b"b"), signal.pause()))
assert os.read(up[0], 1) == b"b"
hog = clone(0, lambda: oom_hog(mmap.MAP_SHARED))
assert os.read(up[0], 1) == b"r"
put(f"{two}/memory.max", int(get(f"{two}/memory.current")) + (2 << 20))
os.write(down[1], b"g")
assert os.waitpid(hog, 0) == (hog, 9)
assert os.waitpid(bystander, 0) == (bystander, 9)
ev = dict(line.split() for line in get(f"{two}/memory.events").splitlines())
assert int(ev["oom_group_kill"]) >= 1, ev
put(f"{two}/memory.oom.group", 0)
put(f"{two}/memory.max", "max")

# cpu.stat accounts real CPU time across running and exited members.
def burner():
    put(f"{two}/cgroup.procs", 0)
    s = 0
    for i in range(200000):
        s += i
    assert s > 0


pid = clone(0, burner)
assert os.waitpid(pid, 0) == (pid, 0)
cpu = dict(line.split() for line in get(f"{two}/cpu.stat").splitlines())
assert int(cpu["usage_usec"]) > 0, cpu
os.rmdir(two)

fails(errno.EPERM, os.unlink, f"{one}/cgroup.procs")
fails(errno.EBUSY, os.rmdir, one)
os.rmdir(f"{one}/nested")
os.read(watch, 4096)  # From the two that came and went since.
call(27, watch, one.encode(), 0x400)
os.rmdir(one)
events = [event[1] for event in struct.iter_unpack("<iIII", os.read(watch, 4096))]
assert sorted(events) == [0x8000, 0x8000, 0x40000400], events
os.rmdir(f"{TOP}/pods")
fails(errno.ENOENT, os.listdir, f"{TOP}/pods")
print("cgroup checks passed")
