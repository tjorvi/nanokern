"""The cgroup v2 hierarchy and sysfs under the guest dispatcher.

Membership, population, cgroup.kill, delegation through cgroup.subtree_control,
pids.max, memory.max (with OOM kill and memory.oom.group), and cgroup.freeze
are enforced in the EL0 supervisor. Processor time is not yet accounted.
"""
import ctypes
import errno
import os
import signal
import stat
import struct
import types

from fs import proc

CGROUP_DEV, SYSFS_DEV, MQUEUE_DEV, NSFS_DEV = 17, 16, 15, 4
# statfs types, by device number.
MAGIC = {CGROUP_DEV: 0x63677270, SYSFS_DEV: 0x62656572, MQUEUE_DEV: 0x19800202, NSFS_DEV: 0x6E736673}
IN_MODIFY, IN_CREATE, IN_DELETE, IN_DELETE_SELF = 0x2, 0x100, 0x200, 0x400
CONTROLLERS = ("cpuset", "cpu", "io", "memory", "pids")
PAGE = 4096
service = None
notify = None  # notify(ino, parent ino, own mask, parent's mask, name, gone, directory)
enforce = None  # enforce(sub, a, b) -> supervisor PR_NANO CGROUP control


class Refused(Exception):
    """A value that a file does not take. Its argument is an errno."""


def whole(low, high):
    def check(value, _):
        if not value.lstrip("-").isdigit() or not low <= int(value) <= high:
            raise Refused(errno.EINVAL)
        return str(int(value))
    return check


def count(value, _):
    return "max" if value == "max" else whole(0, 1 << 62)(value, _)


def size(value, _):
    if value == "max":
        return value
    unit = {"k": 10, "m": 20, "g": 30, "t": 40}.get(value[-1:].lower())
    digits = value[:-1] if unit else value
    if not digits.isdigit():
        raise Refused(errno.EINVAL)
    pages = (int(digits) << (unit or 0)) // PAGE
    return "max" if pages >= 1 << 51 else str(pages * PAGE)


def bandwidth(value, old):
    quota, *period = value.split()
    period = period[0] if period else old.split()[1]
    if not period.isdigit() or not 1000 <= int(period) <= 1000000 or (
            quota != "max" and (not quota.isdigit() or int(quota) < 1000)):
        raise Refused(errno.EINVAL)
    return f"{quota} {period}"


def processors(value, _):
    for part in filter(None, value.split(",")):
        first, _, last = part.partition("-")
        if int(first) > int(last or first) or int(last or first) >= os.cpu_count():
            raise Refused(errno.EINVAL)
    return value


def node_list(value, _):
    if value not in ("", "0"):
        raise Refused(errno.EINVAL)
    return value


def weight(value, old):
    return f"default {whole(1, 10000)(value.removeprefix('default '), old)}"


def per_device(value, old):
    # Lines of "major:minor limits", one for each device.
    lines = dict(line.split(" ", 1) for line in old.splitlines())
    device, _, limits = value.partition(" ")
    if device.count(":") != 1 or not device.replace(":", "").isdigit():
        raise Refused(errno.EINVAL)
    lines[device] = limits
    return "\n".join(" ".join(item) for item in lines.items())


# Files that keep what is written: controller, name, first value, check.
SETTINGS = (
    (None, "cgroup.max.depth", "max", count), (None, "cgroup.max.descendants", "max", count),
    ("cpuset", "cpuset.cpus", "", processors), ("cpuset", "cpuset.mems", "", node_list),
    ("cpu", "cpu.weight", "100", whole(1, 10000)), ("cpu", "cpu.weight.nice", "0", whole(-20, 19)),
    ("cpu", "cpu.max", "max 100000", bandwidth), ("cpu", "cpu.max.burst", "0", whole(0, 1 << 40)),
    ("cpu", "cpu.idle", "0", whole(0, 1)),
    ("memory", "memory.min", "0", size), ("memory", "memory.low", "0", size),
    ("memory", "memory.high", "max", size), ("memory", "memory.max", "max", size),
    ("memory", "memory.swap.high", "max", size), ("memory", "memory.swap.max", "max", size),
    ("memory", "memory.oom.group", "0", whole(0, 1)),
    ("pids", "pids.max", "max", count),
    ("io", "io.weight", "default 100", weight), ("io", "io.max", "", per_device),
)


class Cgroup:
    last = 1

    def __init__(self, parent=None, name=""):
        self.parent, self.name = parent, name
        self.children, self.members = {}, set()
        self.enabled = set()  # What cgroup.subtree_control gives its children.
        self.values = {key: first for _, key, first, _ in SETTINGS}
        self.frozen = False
        self.number = Cgroup.last
        Cgroup.last += 100  # Its files are numbered from its own.

    @property
    def path(self):
        return (self.parent.path if self.parent.parent else "") + "/" + self.name if self.parent else "/"

    def subtree(self):
        yield self
        for child in self.children.values():
            yield from child.subtree()

    def controllers(self):
        return self.parent.enabled if self.parent else set(CONTROLLERS)

    def groups(self):
        found = (service.groups.get(tgid) for cgroup in self.subtree() for tgid in cgroup.members)
        return [group for group in found if group]

    def populated(self):
        return any(cgroup.members for cgroup in self.subtree())

    def effective_frozen(self):
        cur = self
        while cur is not None:
            if cur.frozen:
                return True
            cur = cur.parent
        return False


root = Cgroup()
places = {}  # What each file's name adds to its cgroup's number.
homes = {}  # The cgroup of each process.


def of(tgid):
    return homes.get(tgid, root)


def move(tgid, cgroup, number=None):
    """Puts a process in a cgroup, or in none. number is where the
    supervisor has it already, zero if it has exited there."""
    old = homes.get(tgid)
    if old is cgroup:
        return
    ancestors = []
    for end in (old, cgroup):
        while end is not None and end.parent:
            if end not in ancestors:
                ancestors.append(end)
            end = end.parent
    before = [each.populated() for each in ancestors]
    if old:
        old.members.discard(tgid)
    if cgroup:
        cgroup.members.add(tgid)
        homes[tgid] = cgroup
        if enforce is not None and number not in (0, cgroup.number):
            enforce(3, tgid, cgroup.number)
    else:
        homes.pop(tgid, None)
    for each, was in zip(ancestors, before):
        if each.populated() != was:
            modified(each, "cgroup.events")


def place(name):
    return places.setdefault(name, len(places) + 1)


def modified(cgroup, name):
    notify(cgroup.number + place(name), cgroup.number, IN_MODIFY, IN_MODIFY, name, False, False)


def shown(cgroup, seer):
    """A cgroup's path as a process sees it, below its namespace's root."""
    base = [] if seer.root == "/" else seer.root.strip("/").split("/")
    parts = [] if cgroup is root else cgroup.path.strip("/").split("/")
    same = 0
    while same < min(len(base), len(parts)) and base[same] == parts[same]:
        same += 1
    return "/" + "/".join([".."] * (len(base) - same) + parts[same:])


def numbers(found):
    pns = proc.service.groups[proc.caller.call.tgid].ns.pid
    return "".join(f"{pns.to_local(each) or 0}\n" for each in sorted(found))


def usage(cgroup):
    """The memory of its processes: (all, anonymous). Shared pages count
    for each that has them."""
    sizes = [proc.Memory(group) for group in cgroup.groups()]
    return sum(each.rss for each in sizes), sum(each.anon for each in sizes)


def effective(cgroup, key, everything):
    while cgroup:
        if cgroup.values[key]:
            return cgroup.values[key] + "\n"
        cgroup = cgroup.parent
    return everything + "\n"


def all_processors():
    return f"0-{os.cpu_count() - 1}" if os.cpu_count() > 1 else "0"


def memory_stat(cgroup):
    total, anon = usage(cgroup)
    return (f"anon {anon}\nfile {total - anon}\nkernel 0\nshmem 0\nfile_mapped {total - anon}\nfile_dirty 0\n"
            f"inactive_anon 0\nactive_anon {anon}\ninactive_file 0\nactive_file {total - anon}\nunevictable 0\n"
            "pgfault 0\npgmajfault 0\n")


def cgroup_events(cgroup):
    if enforce is None:
        return (0, 0, 0, 0, 0)
    buf = ctypes.create_string_buffer(20)
    enforce(8, cgroup.number, ctypes.addressof(buf))
    return struct.unpack("<5I", buf.raw)


def memory_events(cgroup):
    _, mx, oom, kill_n, group_kill = cgroup_events(cgroup)
    return f"low 0\nhigh 0\nmax {mx}\noom {oom}\noom_kill {kill_n}\noom_group_kill {group_kill}\n"


def pids_events(cgroup):
    return f"max {cgroup_events(cgroup)[0]}\n"


def cpu_stat(cgroup):
    u = enforce(9, cgroup.number, 0) if enforce is not None else 0
    return f"usage_usec {u}\nuser_usec {u}\nsystem_usec 0\n"


def files(cgroup):
    """The files of a cgroup: name -> (what it reads as, what takes writes)."""
    found = {
        "cgroup.controllers": (lambda: " ".join(c for c in CONTROLLERS if c in cgroup.controllers()) + "\n", None),
        "cgroup.subtree_control": (lambda: " ".join(c for c in CONTROLLERS if c in cgroup.enabled) + "\n", control),
        "cgroup.procs": (lambda: numbers(cgroup.members), join),
        "cgroup.threads": (lambda: numbers(
            thread.tid for tgid in cgroup.members if tgid in service.groups
            for thread in service.members(service.groups[tgid])), join_thread),
        "cgroup.stat": (lambda: f"nr_descendants {sum(1 for _ in cgroup.subtree()) - 1}\nnr_dying_descendants 0\n", None),
        "cpu.stat": (lambda: cpu_stat(cgroup), None),
    }
    if cgroup.parent:
        found.update({
            "cgroup.type": (lambda: "domain\n", None),
            "cgroup.events": (lambda: f"populated {int(cgroup.populated())}\nfrozen {int(cgroup.effective_frozen())}\n", None),
            "cgroup.freeze": (lambda: f"{int(cgroup.frozen)}\n", freeze),
            "cgroup.kill": (None, kill),
        })
    on = cgroup.controllers()
    if "cpuset" in on:
        found["cpuset.cpus.effective"] = lambda: effective(cgroup, "cpuset.cpus", all_processors()), None
        found["cpuset.mems.effective"] = lambda: effective(cgroup, "cpuset.mems", "0"), None
    if "io" in on:
        found["io.stat"] = lambda: "", None
    if cgroup.parent:
        if "memory" in on:
            found["memory.current"] = lambda: f"{usage(cgroup)[0]}\n", None
            found["memory.stat"] = lambda: memory_stat(cgroup), None
            found["memory.swap.current"] = lambda: "0\n", None
            found["memory.events"] = lambda: memory_events(cgroup), None
        if "pids" in on:
            found["pids.current"] = lambda: f"{sum(len(service.members(g)) for g in cgroup.groups())}\n", None
            found["pids.events"] = lambda: pids_events(cgroup), None
        for controller, key, _, check in SETTINGS:
            if controller is None or controller in on:
                found[key] = ((lambda key=key: cgroup.values[key] + "\n" if cgroup.values[key] else "\n"),
                              (lambda cgroup, text, key=key, check=check: keep(cgroup, key, check, text)))
    return found


def keep(cgroup, key, check, text):
    try:
        val = check(text, cgroup.values[key])
        cgroup.values[key] = val
    except (ValueError, IndexError):
        raise Refused(errno.EINVAL) from None
    if enforce is not None:
        if key == "pids.max":
            enforce(4, cgroup.number, (1 << 64) - 1 if val == "max" else int(val))
        elif key == "memory.max":
            enforce(5, cgroup.number, (1 << 64) - 1 if val == "max" else int(val))
        elif key == "memory.oom.group":
            enforce(6, cgroup.number, int(val))


def control(cgroup, text):
    on, off = set(), set()
    for word in text.split():
        if word[0] not in "+-" or word[1:] not in CONTROLLERS:
            raise Refused(errno.EINVAL)
        (on if word[0] == "+" else off).add(word[1:])
    if not on <= cgroup.controllers():
        raise Refused(errno.ENOENT)
    if any(off & child.enabled for child in cgroup.children.values()):
        raise Refused(errno.EBUSY)
    after = (cgroup.enabled | on) - off
    # Processes are only in the leaves once controllers divide a cgroup.
    if after and cgroup.parent and cgroup.members:
        raise Refused(errno.EBUSY)
    cgroup.enabled = after


def target(text):
    """The process or thread that a number the caller wrote is for."""
    if not text.isdigit():
        raise Refused(errno.EINVAL)
    group = service.groups[proc.caller.call.tgid]
    return group.ns.pid.to_global(int(text)) if int(text) else group.tgid


def join(cgroup, text):
    tgid = target(text)
    thread = service.threads.get(tgid)
    if thread is not None:
        tgid = thread.group.tgid
    if tgid not in service.groups:
        raise Refused(errno.ESRCH)
    if cgroup.enabled and cgroup.parent:
        raise Refused(errno.EBUSY)
    move(tgid, cgroup)


def join_thread(cgroup, text):
    thread = service.threads.get(target(text) or proc.caller.call.tid)
    if thread is None:
        raise Refused(errno.ESRCH)
    if of(thread.group.tgid) is not cgroup:
        raise Refused(errno.EOPNOTSUPP)  # There are no threaded cgroups.


def freeze(cgroup, text):
    if text not in ("0", "1"):
        raise Refused(errno.EINVAL)
    want = text == "1"
    if cgroup.frozen == want:
        return
    sub = list(cgroup.subtree())
    before = [each.effective_frozen() for each in sub]
    cgroup.frozen = want
    if enforce is not None:
        enforce(7, cgroup.number, int(want))
    for each, was in zip(sub, before):
        if each.effective_frozen() != was:
            modified(each, "cgroup.events")


def kill(cgroup, text):
    if text != "1":
        raise Refused(errno.EINVAL)
    for group in cgroup.groups():
        try:
            os.kill(group.tgid, signal.SIGKILL)
        except ProcessLookupError:
            pass


class Place(proc.Node):
    """A node on a file system of its own."""

    def __init__(self, parts, mode, dev, number=None, **more):
        # Directories show 0755, but are proc.DIR to whoever looks here.
        super().__init__(parts, mode, **more)
        self.dev, self.number = dev, number

    def ino(self, parts=None):
        return self.number if self.number and parts is None else super().ino(parts)

    def stat(self):
        info = super().stat()
        info.st_dev = self.dev
        if self.mode == proc.DIR:
            info.st_mode = stat.S_IFDIR | 0o755
        return info


class CgroupNode(Place):
    def __init__(self, parts, cgroup):
        super().__init__(parts, proc.DIR, CGROUP_DEV, cgroup.number, children=self.entries)
        self.cgroup = cgroup

    def entries(self):
        found = {}
        for name, (read, write) in sorted(files(self.cgroup).items()):
            mode = stat.S_IFREG | (0o444 if read else 0) | (0o200 if write else 0)
            found[name] = lambda parts, n=self.cgroup.number + place(name), mode=mode, read=read, write=write: Place(
                parts, mode, CGROUP_DEV, n, content=read and (lambda: read().encode()),
                writer=write and (lambda data: self.write(write, data)))
        for name, child in self.cgroup.children.items():
            found[name] = lambda parts, child=child: CgroupNode(parts, child)
        return found

    def write(self, work, data):
        try:
            work(self.cgroup, data.decode(errors="replace").strip())
        except Refused as refused:
            return -refused.args[0]
        return len(data)


def walk(node, parts):
    for name in parts:
        if node is None or node.mode != proc.DIR:
            return None
        node = proc.child(node, name)
    return node


def lookup(parts):
    if parts[1:2] == [""]:
        # What mounting the file system shows: the caller's root.
        seer = service.groups[proc.caller.call.tgid].ns.cgroup
        parts = ["cgroup2", *filter(None, seer.root.split("/"))]
    return walk(CgroupNode(["cgroup2"], root), parts[1:])


def make(parts):
    parent, name = lookup(parts[:-1]), parts[-1]
    if parent is None:
        return -errno.ENOENT
    if not isinstance(parent, CgroupNode):
        return -errno.ENOTDIR
    if name in parent.entries():
        return -errno.EEXIST
    if "\n" in name:
        return -errno.EINVAL
    cgroup = parent.cgroup.children[name] = Cgroup(parent.cgroup, name)
    if enforce is not None:
        enforce(1, cgroup.number, parent.cgroup.number)
    notify(cgroup.number, parent.cgroup.number, 0, IN_CREATE, name, False, True)
    return 0


def remove(node):
    cgroup = node.cgroup
    if cgroup.children or cgroup.members or not cgroup.parent:
        return -errno.EBUSY
    # Its files go without a word of their own, as Linux has it.
    for name in files(cgroup):
        notify(cgroup.number + place(name), 0, IN_DELETE_SELF, 0, "", True, False)
    del cgroup.parent.children[cgroup.name]
    if enforce is not None:
        enforce(2, cgroup.number, 0)
    notify(cgroup.number, cgroup.parent.number, IN_DELETE_SELF, IN_DELETE, cgroup.name, True, True)
    return 0


def file(text):
    return lambda parts: Place(parts, proc.FILE, SYSFS_DEV, content=lambda: text().encode())


def directory(children):
    return lambda parts: Place(parts, proc.DIR, SYSFS_DEV, children=lambda: children() if callable(children) else children)


def processor(number):
    return directory({"online": file(lambda: "1\n"), "topology": directory({
        "physical_package_id": file(lambda: "0\n"), "core_id": file(lambda: f"{number}\n"),
        "die_id": file(lambda: "0\n"), "core_siblings_list": file(lambda: all_processors() + "\n"),
        "thread_siblings_list": file(lambda: f"{number}\n")})})


def link(target, path):
    """A link, and the full path of what it leads to."""
    return lambda parts: Place(parts, proc.LINK, SYSFS_DEV, target=target, path=path)


def processors_here():
    present = file(lambda: all_processors() + "\n")
    found = {f"cpu{n}": processor(n) for n in range(os.cpu_count())}
    return {"online": present, "possible": present, "present": present, **found}


SYSFS = directory({
    "block": directory({}), "class": directory({"net": directory({})}),
    "devices": directory({"system": directory({
        "cpu": directory(processors_here),
        "node": directory({"online": file(lambda: "0\n"), "possible": file(lambda: "0\n"), "node0": directory({
            "cpulist": file(lambda: all_processors() + "\n"), "distance": file(lambda: "10\n"),
            **{f"cpu{n}": link(f"../../cpu/cpu{n}", f"/sys/devices/system/cpu/cpu{n}") for n in range(os.cpu_count())}})})})}),
    "fs": directory({"cgroup": directory({})}), "kernel": directory({}), "module": directory({}),
})


def sysfs(parts, follow=False):
    node = SYSFS(["sys"])
    for k, name in enumerate(parts[1:], 2):
        node = walk(node, [name])
        if node and node.mode == proc.LINK and (k < len(parts) or follow):
            return sysfs(node.path.split("/")[1:] + parts[k:], follow)
    return node


def queues(parts):
    """POSIX message queues, of which there are none."""
    return walk(Place(["mqueue"], proc.DIR, MQUEUE_DEV, children=dict), parts[1:])
