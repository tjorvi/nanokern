"""Memory a trial costs the Mac, sampled from outside while it runs.

`footprint` is what macOS charges to processes as Memory in Activity Monitor:
anonymous, compressed and wired pages, for a VM all of its guest's RAM. The
processes counted are

  native            the job and its descendants
  nanokern          the runner, whose footprint is the whole VM, and the file
                    coordinator when there is one
  Apple Container   the trial's VM, its runtime helper and the CLI
  Docker            the whole Colima VM, which outlives and is shared between
                    trials. `container_peak`, read from the container's cgroup,
                    is the part Linux charges to this one, page cache included.

A footprint leaves out macOS's own cache of files, which it can drop or write
back at any time. A Linux VM caches its files in guest RAM, inside its
footprint. nanokern leaves that to macOS, as native programs do. `file_cache`
is therefore measured for those two: the pages of the trial's NanoFS image, or
of its workspace, in macOS's cache at the end. Apple Container's disk image is
not cached by macOS."""

import ctypes, mmap, os, threading, time
from contextlib import contextmanager

CGROUP = "/sys/fs/cgroup/memory.peak"
INTERVAL = 0.01  # Costs about 1% of a core. Shorter peaks can be missed.
VM = "com.apple.Virtualization.VirtualMachine"
HELPERS = (VM, "container-runtime-linux")
MB = 1 << 20
libc = ctypes.CDLL(None, use_errno=True)
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int64]
libc.mincore.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p]
libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]


def footprint(pid):
    # rusage_info_v0: a 16-byte UUID, then u64 counters. The eighth is
    # ri_phys_footprint.
    info = (ctypes.c_uint64 * 64)()
    return 0 if libc.proc_pid_rusage(pid, 0, info) else info[9]


def pids(call, *args):
    buffer = (ctypes.c_int * 8192)()
    count = call(*args, buffer, ctypes.sizeof(buffer))
    return buffer[:max(count, 0)]


def tree(pid):
    found = [pid]
    for parent in found:
        found += pids(libc.proc_listchildpids, parent)
    return found


def named(names):
    result = set()
    path = ctypes.create_string_buffer(4096)
    for pid in pids(libc.proc_listallpids):
        if pid > 0 and libc.proc_pidpath(pid, path, 4096) > 0 and os.path.basename(path.value.decode()) in names:
            result.add(pid)
    return result


def cached(path):
    """Bytes of a file, or of the files in a directory, in macOS's cache."""
    if os.path.isdir(path):
        files = (os.path.join(top, name) for top, _, names in os.walk(path) for name in names)
        links = {(i := os.lstat(f)).st_ino: f for f in files if not os.path.islink(f)}
        return sum(map(cached, links.values()))
    size = os.path.getsize(path)
    if not size:
        return 0
    pages = -(-size // mmap.PAGESIZE)
    state = (ctypes.c_ubyte * pages)()
    fd = os.open(path, os.O_RDONLY)
    address = libc.mmap(None, size, mmap.PROT_READ, mmap.MAP_SHARED, fd, 0)
    os.close(fd)
    if address == ctypes.c_void_p(-1).value or libc.mincore(address, size, state):
        raise OSError(ctypes.get_errno(), "mincore")
    libc.munmap(address, size)
    return sum(bytes(state).translate(bytes(i & 1 for i in range(256)))) * mmap.PAGESIZE


class Meter:
    def __init__(self, target):
        self.target = target
        self.roots = []
        self.files = None  # The trial's image or workspace on the Mac.
        self.container_peak = 0
        # VMs that are there already are other people's, except Colima's.
        self.before = named(HELPERS)
        self.helpers = self.before & named((VM,)) if target == "docker" else set()
        self.peak = self.samples = 0
        self.first = sum(map(footprint, self.helpers))
        self.done = threading.Event()

    def watch(self, pid):
        """Adds a process of the trial, with its descendants."""
        self.roots.append(pid)

    def sample(self):
        if self.target == "container" and len(self.helpers) < len(HELPERS):
            self.helpers = named(HELPERS) - self.before
        roots = [] if self.target == "docker" else [p for root in self.roots for p in tree(root)]
        self.peak = max(self.peak, sum(map(footprint, {*roots, *self.helpers})))
        self.samples += 1

    def loop(self):
        while not self.done.wait(INTERVAL):
            self.sample()

    def result(self):
        """Call after the trial, before its files go."""
        assert self.samples and self.peak, "no memory samples"
        if self.target == "container":
            assert len(self.helpers) == len(HELPERS), f"one trial at a time: {self.helpers}"
        row = {"footprint": self.peak}
        if self.target == "docker":
            row["vm_before"] = self.first
        if self.container_peak:
            row["container_peak"] = self.container_peak
        if self.files and os.path.exists(self.files):
            row["file_cache"] = cached(self.files)
        return {k: round(v / MB, 1) for k, v in row.items()} | {"samples": self.samples}


@contextmanager
def measure(target):
    """Samples until the block ends. Call watch(pid) for each process in it."""
    meter = Meter(target)
    thread = threading.Thread(target=meter.loop, daemon=True)
    thread.start()
    try:
        yield meter
    finally:
        meter.done.set()
        thread.join()
