"""eventfd and epoll, which the service implements over its own descriptions.

Each is an anonymous description (anon) whose host descriptor is /dev/null.
Their readiness is Python state, so poll and epoll ask them directly, and
they ring waiting threads through Description.notify when it changes. An
epoll watches host descriptors with the host's poll. Edge-triggered
interests report a ready event once, then again only after it went away, a
read or write on the description returned EAGAIN, or an eventfd changed.
"""
import itertools
import os
import select
import stat
import struct
import threading
import time
import types

import limits
from fs import files as linux_files
from fs import proc as linux_proc
from fs.files import (EBADF, EAGAIN, EEXIST, EFAULT, EINVAL, ENOENT, EPERM, ERESTARTSYS,
                         O_CLOEXEC, O_NONBLOCK, O_RDWR, POLLERR, POLLHUP, Description, signed)

EINTR, ELOOP = 4, 40
U64 = struct.Struct("<Q")
EVENT = struct.Struct("<IxxxxQ")  # struct epoll_event: events, data. Not packed on arm64.
ANON_DEV = 13  # Device 0:13, as Linux's anonymous inodes show.
inodes = itertools.count(1)
service = None
signalfds_lock = threading.Lock()
signalfds = set()
pidfds_lock = threading.Lock()
pidfds = set()
inotify_lock = threading.Lock()
inotify_fds = set()
_inotify_cookies = itertools.count(1)
SIGNALFD_UNBLOCKABLE = (1 << 8) | (1 << 18)  # SIGKILL, SIGSTOP


def init(svc):
    global service
    service = svc


def signal_actions(sig):
    if sig <= 0 or sig > 64:
        return []
    bit = 1 << (sig - 1)
    with signalfds_lock:
        targets = [s.description for s in signalfds if s.mask & bit and s.description is not None]
    return [d.rearm for d in targets]


def pidfd_exited(tgid):
    with pidfds_lock:
        targets = [p.description for p in pidfds if p.pid == tgid and p.description is not None]
    return [d.rearm for d in targets]

EFD_SEMAPHORE = 1
EVENTFD_MAX = (1 << 64) - 2
TFD_TIMER_ABSTIME, TFD_TIMER_CANCEL_ON_SET = 1, 2
ITIMERSPEC = struct.Struct("<qqqq")
TIMERFD_CLOCKS = {0: time.time_ns, 1: time.monotonic_ns, 7: time.monotonic_ns}

EPOLL_CTL_ADD, EPOLL_CTL_DEL, EPOLL_CTL_MOD = 1, 2, 3
EPOLLIN, EPOLLPRI, EPOLLOUT, EPOLLRDNORM, EPOLLRDBAND = 0x1, 0x2, 0x4, 0x40, 0x80
EPOLLWRNORM, EPOLLWRBAND, EPOLLRDHUP = 0x100, 0x200, 0x2000
EPOLLEXCLUSIVE, EPOLLWAKEUP, EPOLLONESHOT, EPOLLET = 1 << 28, 1 << 29, 1 << 30, 1 << 31
# Bits the host's poll shares with Linux. POLLWRNORM differs, so it travels as POLLOUT.
POLL_BITS = EPOLLIN | EPOLLPRI | EPOLLOUT | EPOLLRDNORM | EPOLLRDBAND
MAX_EVENTS = (1 << 31) // EVENT.size


class Anon:
    """The service's side of an anonymous inode."""
    kind = "file"

    def __init__(self):
        self.ino = next(inodes)
        self.lock = threading.Lock()
        self.description = None

    def ready(self):
        return 0

    def read(self, calls, description, count):
        return -EINVAL

    def write(self, calls, description, data):
        return -EINVAL

    def close(self):
        pass

    def stat(self):
        now = time.time_ns()
        return types.SimpleNamespace(
            st_dev=ANON_DEV, st_ino=self.ino, st_mode=0o600, st_nlink=1, st_rdev=0, st_size=0,
            st_blksize=4096, st_blocks=0, st_atime_ns=now, st_mtime_ns=now, st_ctime_ns=now)


def install(calls, anon, nonblocking, cloexec):
    host = os.open("/dev/null", os.O_RDONLY)
    description = Description(host, O_RDWR | (O_NONBLOCK if nonblocking else 0), None, False, anon=anon)
    anon.description = description
    return calls.files.install(description, cloexec)


def wait_for(calls, description, condition):
    """Waits until condition() holds. False when a signal ends the wait."""
    while not condition():
        if linux_files.block(calls.call, select.poll(), None, [description], condition) is None:
            return False
    return True


class EventFd(Anon):
    kind = "[eventfd]"

    def __init__(self, count, semaphore):
        super().__init__()
        self.count, self.semaphore = count, semaphore

    def ready(self):
        return (EPOLLIN if self.count else 0) | (EPOLLOUT if self.count < EVENTFD_MAX else 0)

    def read(self, calls, description, count):
        if count < 8:
            return -EINVAL
        while True:
            with self.lock:
                if self.count:
                    value = 1 if self.semaphore else self.count
                    self.count -= value
                    break
            if description.flags & O_NONBLOCK:
                description.rearm()
                return -EAGAIN
            if not wait_for(calls, description, lambda: self.count):
                return -ERESTARTSYS
        description.rearm()
        return U64.pack(value)

    def write(self, calls, description, data):
        if len(data) < 8:
            return -EINVAL
        value = U64.unpack_from(data)[0]
        if value > EVENTFD_MAX:
            return -EINVAL
        while True:
            with self.lock:
                if self.count + value <= EVENTFD_MAX:
                    self.count += value
                    break
            if description.flags & O_NONBLOCK:
                description.rearm()
                return -EAGAIN
            if not wait_for(calls, description, lambda: self.count + value <= EVENTFD_MAX):
                return -ERESTARTSYS
        if value:
            description.rearm()
        return 8


class Interest:
    def __init__(self, events, data):
        self.events, self.data = events, data
        self.enabled = True  # EPOLLONESHOT clears it once the interest reports.
        self.reported = 0    # Edge-triggered: ready bits already reported.
        self.again = 0       # The description's EAGAIN count when reported was last reset.

    def wanted(self):
        """The events to ask poll about."""
        events = self.events & POLL_BITS
        if self.events & (EPOLLWRNORM | EPOLLWRBAND):
            events |= EPOLLOUT
        return events

    def translate(self, revents):
        """poll's answer as epoll events."""
        if revents & EPOLLOUT and self.events & EPOLLWRNORM:
            revents |= EPOLLWRNORM
        if revents & POLLHUP and self.events & EPOLLRDHUP:
            revents |= EPOLLRDHUP
        return revents & (self.events | POLLERR | POLLHUP)


class Epoll(Anon):
    kind = "[eventpoll]"

    def __init__(self):
        super().__init__()
        self.interests = {}  # (fd, Description) -> Interest
        self.turn = 0  # Where the next report starts, so no descriptor starves.

    def close(self):
        with self.lock:
            self.interests.clear()

    def live(self):
        """The interests whose descriptions are still open. Holds self.lock."""
        for key in [key for key in self.interests if key[1].closed]:
            del self.interests[key]
        return list(self.interests.items())

    def collect(self, limit, commit):
        """Up to limit (Interest, events) reports. With commit, they count as
        delivered: edge-triggered ones are marked and one-shot ones disabled."""
        with self.lock:
            entries = [(key[1], interest) for key, interest in self.live() if interest.enabled]
            revents = linux_files.poll_now([(d, i.wanted()) for d, i in entries])
            found = []
            count = len(entries)
            for n in range(count):
                index = (self.turn + n) % count
                description, interest = entries[index]
                events = interest.translate(revents[index])
                if interest.events & EPOLLET:
                    if interest.again != description.again:
                        interest.again, interest.reported = description.again, 0
                    if commit:
                        interest.reported &= events
                    events &= ~interest.reported
                if events and len(found) < limit:
                    found.append((interest, events))
            if commit:
                for interest, events in found:
                    if interest.events & EPOLLET:
                        interest.reported |= events
                    if interest.events & EPOLLONESHOT:
                        interest.enabled = False
                self.turn = (self.turn + len(found)) % count if count else 0
            return found

    def ready(self):
        return EPOLLIN if self.collect(1, False) else 0

    def contains(self, other, seen=None):
        """Whether other is reachable through this epoll's interests."""
        seen = seen if seen is not None else set()
        if self in seen:
            return False
        seen.add(self)
        with self.lock:
            nested = [d.anon for (_, d) in self.interests if isinstance(d.anon, Epoll)]
        return any(anon is other or anon.contains(other, seen) for anon in nested)

    def ctl(self, op, fd, target, event):
        key = (signed(fd, 32), target)
        if op == EPOLL_CTL_ADD:
            if target.anon is self or (isinstance(target.anon, Epoll) and target.anon.contains(self)):
                return -ELOOP if target.anon is not self else -EINVAL
            if not target.anon and not target.special and target.virtual is None:
                return -EPERM  # Regular files and directories are always ready.
        with self.lock:
            present = key in self.interests and not target.closed
            if op == EPOLL_CTL_ADD:
                if present:
                    return -EEXIST
                self.interests[key] = Interest(*event)
            elif not present:
                return -ENOENT
            elif op == EPOLL_CTL_DEL:
                del self.interests[key]
            else:
                if event[0] & EPOLLEXCLUSIVE:
                    return -EINVAL
                interest = self.interests[key]
                interest.events, interest.data = event
                interest.enabled, interest.reported = True, 0
        self.description.notify()  # A waiter may now have something to report.
        return 0

    def collect_watches(self, host_events, watch, seen=None):
        """Recursively collects watched descriptions and host fd event masks so
        nested epolls and outer ppoll/pselect waits wake on inner changes."""
        if seen is None:
            seen = set()
        if self in seen or len(seen) >= 8:
            return
        seen.add(self)
        if self.description is not None:
            watch.append(self.description)
        with self.lock:
            items = list(self.live())
        for (_, description), interest in items:
            watch.append(description)
            if not interest.enabled:
                continue
            if isinstance(description.anon, Epoll):
                description.anon.collect_watches(host_events, watch, seen)
                continue
            if description.anon or description.virtual is not None or description.image_file is not None:
                continue
            if interest.reported & (POLLERR | POLLHUP):
                continue  # Still hung up, and already reported.
            events = interest.wanted() & ~interest.reported
            if events and description.host >= 0:
                host_events[description.host] = host_events.get(description.host, 0) | events

    def wait(self, calls, address, limit, milliseconds):
        deadline = None if milliseconds is None else time.monotonic() + milliseconds / 1000
        while True:
            found = self.collect(limit, True)
            remaining = None if deadline is None else max(0, (deadline - time.monotonic()) * 1000)
            if found or remaining == 0:
                break
            poller, watch, host_events = select.poll(), [], {}
            self.collect_watches(host_events, watch)
            has_fifo = False
            for host_fd, events in host_events.items():
                poller.register(host_fd, events)
            for desc in watch:
                if (desc.flags & 3) != 1 and desc.is_fifo:
                    has_fifo = True
                    break
            slice_ms = remaining if not has_fifo else (10 if remaining is None else min(remaining, 10))
            if linux_files.block(calls.call, poller, slice_ms, watch,
                                 lambda: bool(self.collect(1, False))) is None:
                return -EINTR
        out = b"".join(EVENT.pack(events, interest.data) for interest, events in found)
        return len(found) if linux_files.memory.write(calls.root, address, out) else -EFAULT


class SignalFd(Anon):
    kind = "[signalfd]"

    def __init__(self, mask, tgid, tid):
        super().__init__()
        self.mask = mask & ~SIGNALFD_UNBLOCKABLE
        self.tgid = tgid
        self.tid = tid
        with signalfds_lock:
            signalfds.add(self)

    def close(self):
        with signalfds_lock:
            signalfds.discard(self)

    def _pending_bits(self, tid=None, tgid=None):
        if service is None:
            return 0
        with service.records_lock:
            thread = service.threads.get(self.tid if tid is None else tid)
            group = thread.group if thread is not None else service.groups.get(self.tgid if tgid is None else tgid)
            bits = (thread.signals.pending if thread is not None else 0) | (group.pending if group is not None else 0)
            return bits & self.mask

    def _dequeue(self, tid, tgid, limit):
        if service is None:
            return []
        taken = []
        with service.records_lock:
            thread = service.threads.get(tid)
            group = thread.group if thread is not None else service.groups.get(tgid)
            if group is None:
                return []
            while len(taken) < limit:
                bits = ((thread.signals.pending if thread is not None else 0) | group.pending) & self.mask
                if not bits:
                    break
                sig = (bits & -bits).bit_length()
                b = 1 << (sig - 1)
                if thread is not None and thread.signals.pending & b:
                    info = service.dequeue_sig(thread.signals, sig)
                else:
                    info = service.dequeue_sig(group, sig)
                taken.append((sig, info))
        return taken

    @staticmethod
    def _pack_siginfo(sig, info):
        out = bytearray(128)
        signo, err, code = struct.unpack_from("<iii", info, 0)
        pid, uid, status = struct.unpack_from("<iIi", info, 16)
        sival_int = struct.unpack_from("<i", info, 24)[0]
        sival_ptr = struct.unpack_from("<Q", info, 24)[0]
        struct.pack_into("<IiiII", out, 0, signo or sig, err, code, pid & 0xFFFFFFFF, uid)
        struct.pack_into("<i", out, 40, status)
        struct.pack_into("<i", out, 44, sival_int)
        struct.pack_into("<Q", out, 48, sival_ptr)
        return bytes(out)

    def ready(self):
        return EPOLLIN if self._pending_bits() else 0

    def read(self, calls, description, count):
        if count < 128:
            return -EINVAL
        limit = count // 128
        while True:
            taken = self._dequeue(calls.call.tid, calls.call.tgid, limit)
            if taken:
                description.rearm()
                return b"".join(self._pack_siginfo(sig, info) for sig, info in taken)
            if description.flags & O_NONBLOCK:
                description.rearm()
                return -EAGAIN
            if not wait_for(calls, description,
                            lambda: bool(self._pending_bits(calls.call.tid, calls.call.tgid))):
                return -ERESTARTSYS


def signalfd4(calls, fd, mask_address, sizemask, flags):
    fd, flags = signed(fd, 32), flags & 0xFFFFFFFF
    if sizemask != 8 or flags & ~(O_NONBLOCK | O_CLOEXEC):
        return -EINVAL
    raw = linux_files.memory.read(calls.root, mask_address, 8)
    if raw is None:
        return -EFAULT
    mask = U64.unpack(raw)[0]
    if fd == -1:
        return install(calls, SignalFd(mask, calls.call.tgid, calls.call.tid),
                       flags & O_NONBLOCK, flags & O_CLOEXEC)
    with linux_files.described(calls.files, fd) as description:
        if description is None:
            return -EBADF
        if not isinstance(description.anon, SignalFd):
            return -EINVAL
        description.anon.mask = mask & ~SIGNALFD_UNBLOCKABLE
        description.rearm()
        return fd


class TimerFd(Anon):
    kind = "[timerfd]"

    def __init__(self, clock):
        super().__init__()
        self.clock = clock
        self.interval = 0
        self.deadline = 0
        self.expirations = 0
        self.generation = 0
        self.closed = False

    def _schedule_locked(self):
        gen = self.generation
        deadline = self.deadline
        if service is not None:
            service.timers.add(deadline, lambda: self._fire(gen))

    def _fire(self, gen):
        notify = False
        with self.lock:
            if self.closed or self.generation != gen or self.deadline == 0:
                return
            now = time.monotonic_ns()
            if self.interval > 0:
                elapsed = max(0, now - self.deadline)
                count = 1 + elapsed // self.interval
                self.expirations += count
                self.deadline += count * self.interval
                self._schedule_locked()
            else:
                self.expirations += 1
                self.deadline = 0
            notify = True
        if notify and self.description is not None:
            self.description.rearm()

    def settime(self, flags, interval, value):
        with self.lock:
            old_interval = self.interval
            old_remaining = max(0, self.deadline - time.monotonic_ns()) if self.deadline else 0
            self.generation += 1
            self.expirations = 0
            self.interval = interval
            if value > 0:
                if flags & TFD_TIMER_ABSTIME:
                    self.deadline = value - TIMERFD_CLOCKS[self.clock]() + time.monotonic_ns()
                else:
                    self.deadline = time.monotonic_ns() + value
                self._schedule_locked()
            else:
                self.deadline = 0
        if self.description is not None:
            self.description.rearm()
        return old_interval, old_remaining

    def gettime(self):
        with self.lock:
            remaining = max(0, self.deadline - time.monotonic_ns()) if self.deadline else 0
            return self.interval, remaining

    def close(self):
        with self.lock:
            self.closed = True
            self.generation += 1
            self.deadline = 0

    def ready(self):
        return EPOLLIN if self.expirations else 0

    def read(self, calls, description, count):
        if count < 8:
            return -EINVAL
        while True:
            with self.lock:
                if self.expirations:
                    value = self.expirations
                    self.expirations = 0
                    break
            if description.flags & O_NONBLOCK:
                description.rearm()
                return -EAGAIN
            if not wait_for(calls, description, lambda: self.expirations):
                return -ERESTARTSYS
        description.rearm()
        return U64.pack(value)


def _pack_itimerspec(interval, value):
    isec, insec = divmod(interval, 1_000_000_000)
    vsec, vnsec = divmod(value, 1_000_000_000)
    return ITIMERSPEC.pack(isec, insec, vsec, vnsec)


def timerfd_create(calls, clockid, flags):
    clockid, flags = signed(clockid, 32), flags & 0xFFFFFFFF
    if clockid not in TIMERFD_CLOCKS or flags & ~(O_NONBLOCK | O_CLOEXEC):
        return -EINVAL
    return install(calls, TimerFd(clockid), flags & O_NONBLOCK, flags & O_CLOEXEC)


def timerfd_settime(calls, fd, flags, new_address, old_address):
    flags = flags & 0xFFFFFFFF
    if flags & ~(TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET):
        return -EINVAL
    if not new_address:
        return -EFAULT
    raw = linux_files.memory.read(calls.root, new_address, ITIMERSPEC.size)
    if raw is None:
        return -EFAULT
    isec, insec, vsec, vnsec = ITIMERSPEC.unpack(raw)
    if isec < 0 or vsec < 0 or not (0 <= insec < 1_000_000_000) or not (0 <= vnsec < 1_000_000_000):
        return -EINVAL
    interval = isec * 1_000_000_000 + insec
    value = vsec * 1_000_000_000 + vnsec
    with linux_files.described(calls.files, fd) as description:
        if description is None:
            return -EBADF
        if not isinstance(description.anon, TimerFd):
            return -EINVAL
        old_interval, old_remaining = description.anon.settime(flags, interval, value)
    if old_address and not linux_files.memory.write(calls.root, old_address, _pack_itimerspec(old_interval, old_remaining)):
        return -EFAULT
    return 0


def timerfd_gettime(calls, fd, curr_address):
    if not curr_address:
        return -EFAULT
    with linux_files.described(calls.files, fd) as description:
        if description is None:
            return -EBADF
        if not isinstance(description.anon, TimerFd):
            return -EINVAL
        interval, remaining = description.anon.gettime()
    if not linux_files.memory.write(calls.root, curr_address, _pack_itimerspec(interval, remaining)):
        return -EFAULT
    return 0


def eventfd2(calls, count, flags):
    if flags & ~(EFD_SEMAPHORE | O_NONBLOCK | O_CLOEXEC):
        return -EINVAL
    return install(calls, EventFd(count & 0xFFFFFFFF, flags & EFD_SEMAPHORE),
                   flags & O_NONBLOCK, flags & O_CLOEXEC)


def epoll_create1(calls, flags):
    if flags & ~O_CLOEXEC:
        return -EINVAL
    return install(calls, Epoll(), False, flags & O_CLOEXEC)


def epoll_of(description):
    if description is None:
        return -EBADF
    return description.anon if isinstance(description.anon, Epoll) else -EINVAL


def epoll_ctl(calls, epfd, op, fd, address):
    if op not in (EPOLL_CTL_ADD, EPOLL_CTL_DEL, EPOLL_CTL_MOD):
        return -EINVAL
    event = None
    if op != EPOLL_CTL_DEL:
        data = linux_files.memory.read(calls.root, address, EVENT.size)
        if data is None:
            return -EFAULT
        event = EVENT.unpack(data)
    with linux_files.described(calls.files, epfd) as description, \
            linux_files.described(calls.files, fd) as target:
        if description is None or target is None:
            return -EBADF
        epoll = epoll_of(description)
        if isinstance(epoll, int):
            return epoll
        return epoll.ctl(op, fd, target, event)


def epoll_wait(calls, epfd, address, limit, milliseconds):
    if not 0 < signed(limit, 32) <= MAX_EVENTS:
        return -EINVAL
    if not linux_files.memory.writable(calls.root, [(address, EVENT.size * limit)], EVENT.size * limit):
        return -EFAULT
    with linux_files.described(calls.files, epfd) as description:
        epoll = epoll_of(description)
        if isinstance(epoll, int):
            return epoll
        return epoll.wait(calls, address, limit, milliseconds)


def epoll_pwait(calls, epfd, address, limit, timeout):
    timeout = signed(timeout, 32)
    return epoll_wait(calls, epfd, address, limit, None if timeout < 0 else timeout)


def epoll_pwait2(calls, epfd, address, limit, timeout):
    milliseconds = None
    if timeout:
        data = linux_files.memory.read(calls.root, timeout, 16)
        if data is None:
            return -EFAULT
        seconds, nanoseconds = struct.unpack("<qq", data)
        if seconds < 0 or not 0 <= nanoseconds < 1_000_000_000:
            return -EINVAL
        milliseconds = seconds * 1000 + nanoseconds / 1_000_000
    return epoll_wait(calls, epfd, address, limit, milliseconds)


class PidFd(Anon):
    kind = "[pidfd]"

    def __init__(self, pid, group):
        super().__init__()
        self.pid = pid
        self.group = group
        with pidfds_lock:
            pidfds.add(self)

    def close(self):
        with pidfds_lock:
            pidfds.discard(self)

    def ready(self):
        if service is None:
            return 0
        with service.records_lock:
            exited = self.group.status is not None or self.group.tgid not in service.groups
        return EPOLLIN if exited else 0


def pidfd_open(calls, pid, flags):
    pid, flags = signed(pid, 32), flags & 0xFFFFFFFF
    if pid <= 0 or flags & ~O_NONBLOCK:
        return -EINVAL
    with service.records_lock:
        global_pid = calls.ns.pid.to_global(pid) if calls.ns is not None else pid
        if global_pid is None:
            return -3  # ESRCH
        group = service.groups.get(global_pid)
        if group is None:
            for parent in service.groups.values():
                child = parent.children.get(global_pid)
                if child is not None and child.status is not None:
                    group = child
                    break
        if group is None:
            return -3  # ESRCH
    # Linux pidfd_open always sets O_CLOEXEC on the returned descriptor.
    return install(calls, PidFd(global_pid, group), flags & O_NONBLOCK, True)


def pidfd_send_signal(calls, pidfd, sig, info_addr, flags):
    sig, flags = signed(sig, 32), flags & 0xFFFFFFFF
    if flags != 0 or not 0 <= sig <= 64:
        return -EINVAL
    with linux_files.described(calls.files, pidfd) as description:
        if description is None:
            return -EBADF
        if not isinstance(description.anon, PidFd):
            return -EINVAL
        target_group = description.anon.group
        target_pid = description.anon.pid
    if info_addr:
        raw = linux_files.memory.read(calls.root, info_addr, 128)
        if raw is None:
            return -EFAULT
        si_code = struct.unpack_from("<i", raw, 8)[0]
        if (si_code >= 0 or si_code == service.SI_TKILL) and target_pid != calls.call.tgid:
            return -EPERM
        info = struct.pack("<i", sig) + raw[4:]
    else:
        info = service.siginfo(sig, service.SI_USER, calls.call.tgid, 0)
    actions = []
    with service.records_lock:
        sender = service.groups.get(calls.call.tgid)
        if target_group.status is not None or service.groups.get(target_pid) is not target_group:
            return -3  # ESRCH
        if sender is not None and not service.may_signal(sender, target_group, sig):
            return -EPERM
        if sig:
            actions = service.send_group(target_group, sig, info)
    service.run(actions)
    return 0


def pidfd_getfd(calls, pidfd, targetfd, flags):
    targetfd, flags = signed(targetfd, 32), flags & 0xFFFFFFFF
    if flags != 0:
        return -EINVAL
    with linux_files.described(calls.files, pidfd) as description:
        if description is None:
            return -EBADF
        if not isinstance(description.anon, PidFd):
            return -EINVAL
        target_group = description.anon.group
        target_pid = description.anon.pid
    with service.records_lock:
        if target_group.status is not None or service.groups.get(target_pid) is not target_group:
            return -3  # ESRCH
    target_desc = target_group.files.get(targetfd)
    if target_desc is None:
        return -EBADF
    return calls.files.install(target_desc, True)


MQ_ATTR = struct.Struct("<4q32x")
EMSGSIZE, ETIMEDOUT = 90, 110


class PosixMQueue:
    def __init__(self, maxmsg, msgsize):
        self.lock = threading.Lock()
        self.maxmsg = maxmsg
        self.msgsize = msgsize
        self.messages = []  # [(prio, seq, bytes)]
        self.seq = 0
        self.watchers = set()  # open MQueueFd descriptions

    def notify_all(self):
        with self.lock:
            targets = list(self.watchers)
        for d in targets:
            d.rearm()


class MQueueFd(Anon):
    kind = "[mqueue]"

    def __init__(self, queue, accmode):
        super().__init__()
        self.queue = queue
        self.accmode = accmode

    def attach(self, description):
        self.description = description
        with self.queue.lock:
            self.queue.watchers.add(description)

    def close(self):
        with self.queue.lock:
            self.queue.watchers.discard(self.description)

    def ready(self):
        with self.queue.lock:
            n = len(self.queue.messages)
            cap = self.queue.maxmsg
        return (EPOLLIN if n > 0 else 0) | (EPOLLOUT if n < cap else 0)


def _mq_name(root, addr):
    raw = linux_files.memory.string(root, addr, 256)
    if raw is None:
        return -EFAULT
    if isinstance(raw, int):
        return raw
    name = raw.decode("utf-8", errors="surrogateescape")
    if name.startswith("/"):
        name = name[1:]
    if not name or "/" in name or name in (".", ".."):
        return -EINVAL
    return name


def mq_open(calls, name_addr, oflag, mode, attr_addr):
    name = _mq_name(calls.root, name_addr)
    if isinstance(name, int):
        return name
    oflag &= 0xFFFFFFFF
    accmode = oflag & linux_files.O_ACCMODE
    if accmode not in (linux_files.O_RDONLY, linux_files.O_WRONLY, linux_files.O_RDWR):
        return -EINVAL
    maxmsg, msgsize = 10, 8192
    if (oflag & linux_files.O_CREAT) and attr_addr:
        raw = linux_files.memory.read(calls.root, attr_addr, MQ_ATTR.size)
        if raw is None:
            return -EFAULT
        _, maxmsg, msgsize, _ = MQ_ATTR.unpack(raw)
        if maxmsg <= 0 or msgsize <= 0 or maxmsg > 65536 or msgsize > (1 << 20):
            return -EINVAL
    ipc = calls.ns.ipc
    with ipc.mqueues_lock:
        q = ipc.mqueues.get(name)
        if q is not None:
            if (oflag & linux_files.O_CREAT) and (oflag & linux_files.O_EXCL):
                return -EEXIST
        else:
            if not (oflag & linux_files.O_CREAT):
                return -ENOENT
            q = PosixMQueue(maxmsg, msgsize)
            ipc.mqueues[name] = q
    anon = MQueueFd(q, accmode)
    host = os.open("/dev/null", os.O_RDONLY)
    desc = Description(host, accmode | (O_NONBLOCK if oflag & O_NONBLOCK else 0), None, False, anon=anon)
    anon.attach(desc)
    fd = calls.files.install(desc, True)
    if fd < 0:
        desc.put()
    return fd


def mq_unlink(calls, name_addr):
    name = _mq_name(calls.root, name_addr)
    if isinstance(name, int):
        return name
    ipc = calls.ns.ipc
    with ipc.mqueues_lock:
        if name not in ipc.mqueues:
            return -ENOENT
        del ipc.mqueues[name]
    return 0


def _mq_wait(calls, description, condition, deadline):
    while not condition():
        remaining = None if deadline is None else max(0.0, (deadline - time.monotonic()) * 1000)
        if remaining == 0:
            return -ETIMEDOUT
        if linux_files.block(calls.call, select.poll(), remaining, [description], condition) is None:
            return -ERESTARTSYS
    return 0


def mq_timedsend(calls, mqdes, msg_ptr, msg_len, msg_prio, timeout_addr):
    if msg_prio > 32767:
        return -EINVAL
    deadline = None
    if timeout_addr:
        raw_ts = linux_files.memory.read(calls.root, timeout_addr, 16)
        if raw_ts is None:
            return -EFAULT
        sec, nsec = struct.unpack("<qq", raw_ts)
        if sec < 0 or not (0 <= nsec < 1_000_000_000):
            return -EINVAL
        deadline = time.monotonic() + max(0.0, (sec + nsec / 1e9) - time.time())
    with linux_files.described(calls.files, mqdes) as desc:
        if desc is None or not isinstance(desc.anon, MQueueFd):
            return -EBADF
        if desc.anon.accmode == linux_files.O_RDONLY:
            return -EBADF
        q = desc.anon.queue
        if msg_len > q.msgsize:
            return -EMSGSIZE
        data = linux_files.memory.read(calls.root, msg_ptr, msg_len) if msg_len else b""
        if data is None:
            return -EFAULT
        while True:
            with q.lock:
                if len(q.messages) < q.maxmsg:
                    q.seq += 1
                    q.messages.append((msg_prio, q.seq, data))
                    q.messages.sort(key=lambda m: (-m[0], m[1]))
                    break
            if desc.flags & O_NONBLOCK:
                return -EAGAIN
            err = _mq_wait(calls, desc, lambda: len(q.messages) < q.maxmsg, deadline)
            if err:
                return err
        q.notify_all()
        return 0


def mq_timedreceive(calls, mqdes, msg_ptr, msg_len, prio_addr, timeout_addr):
    deadline = None
    if timeout_addr:
        raw_ts = linux_files.memory.read(calls.root, timeout_addr, 16)
        if raw_ts is None:
            return -EFAULT
        sec, nsec = struct.unpack("<qq", raw_ts)
        if sec < 0 or not (0 <= nsec < 1_000_000_000):
            return -EINVAL
        deadline = time.monotonic() + max(0.0, (sec + nsec / 1e9) - time.time())
    with linux_files.described(calls.files, mqdes) as desc:
        if desc is None or not isinstance(desc.anon, MQueueFd):
            return -EBADF
        if desc.anon.accmode == linux_files.O_WRONLY:
            return -EBADF
        q = desc.anon.queue
        if msg_len < q.msgsize:
            return -EMSGSIZE
        while True:
            with q.lock:
                if q.messages:
                    prio, _, data = q.messages.pop(0)
                    break
            if desc.flags & O_NONBLOCK:
                return -EAGAIN
            err = _mq_wait(calls, desc, lambda: bool(q.messages), deadline)
            if err:
                return err
        if data and not linux_files.memory.write(calls.root, msg_ptr, data):
            with q.lock:
                q.messages.insert(0, (prio, 0, data))
            return -EFAULT
        if prio_addr and not linux_files.memory.write(calls.root, prio_addr, struct.pack("<I", prio)):
            return -EFAULT
        q.notify_all()
        return len(data)


def mq_getsetattr(calls, mqdes, newattr_addr, oldattr_addr):
    new_flags = None
    if newattr_addr:
        raw = linux_files.memory.read(calls.root, newattr_addr, MQ_ATTR.size)
        if raw is None:
            return -EFAULT
        new_flags = MQ_ATTR.unpack(raw)[0]
    with linux_files.described(calls.files, mqdes) as desc:
        if desc is None or not isinstance(desc.anon, MQueueFd):
            return -EBADF
        q = desc.anon.queue
        with q.lock:
            cur_flags = O_NONBLOCK if (desc.flags & O_NONBLOCK) else 0
            old_data = MQ_ATTR.pack(cur_flags, q.maxmsg, q.msgsize, len(q.messages))
            if new_flags is not None:
                desc.flags = (desc.flags & ~O_NONBLOCK) | (O_NONBLOCK if (new_flags & O_NONBLOCK) else 0)
    if oldattr_addr and not linux_files.memory.write(calls.root, oldattr_addr, old_data):
        return -EFAULT
    return 0


INOTIFY_EVENT = struct.Struct("<iIII")
IN_ACCESS = 0x00000001
IN_MODIFY = 0x00000002
IN_ATTRIB = 0x00000004
IN_CLOSE_WRITE = 0x00000008
IN_CLOSE_NOWRITE = 0x00000010
IN_OPEN = 0x00000020
IN_MOVED_FROM = 0x00000040
IN_MOVED_TO = 0x00000080
IN_CREATE = 0x00000100
IN_DELETE = 0x00000200
IN_DELETE_SELF = 0x00000400
IN_MOVE_SELF = 0x00000800
IN_UNMOUNT = 0x00002000
IN_Q_OVERFLOW = 0x00004000
IN_IGNORED = 0x00008000
IN_ONLYDIR = 0x01000000
IN_DONT_FOLLOW = 0x02000000
IN_EXCL_UNLINK = 0x04000000
IN_MASK_CREATE = 0x10000000
IN_MASK_ADD = 0x20000000
IN_ISDIR = 0x40000000
IN_ONESHOT = 0x80000000
IN_ALL_EVENTS = 0x00000FFF
INOTIFY_MAX_QUEUE = limits.INOTIFY_EVENTS


def _pack_inotify_event(wd, mask, cookie, name_bytes):
    if name_bytes:
        raw = name_bytes + b"\0"
        pad = (-len(raw)) & 3
        if pad:
            raw += b"\0" * pad
    else:
        raw = b""
    return INOTIFY_EVENT.pack(wd, mask, cookie, len(raw)) + raw


class InotifyFd(Anon):
    kind = "anon_inode:inotify"

    def __init__(self, mnt_ns=None):
        super().__init__()
        self.mnt_ns = mnt_ns
        self._next_wd = 1
        self.watches = {}       # wd -> [path_str, mask, is_dir]
        self.by_path = {}       # path_str -> wd
        self.events = []        # list of packed bytes

    def ready(self):
        with self.lock:
            return EPOLLIN if self.events else 0

    def enqueue(self, wd, mask, cookie=0, name_bytes=b""):
        pkt = _pack_inotify_event(wd, mask, cookie, name_bytes)
        with self.lock:
            if len(self.events) >= INOTIFY_MAX_QUEUE:
                if not self.events or INOTIFY_EVENT.unpack_from(self.events[-1])[1] != IN_Q_OVERFLOW:
                    self.events.append(_pack_inotify_event(-1, IN_Q_OVERFLOW, 0, b""))
            else:
                self.events.append(pkt)
            desc = self.description
        if desc is not None:
            desc.rearm()

    def read(self, calls, description, count):
        while True:
            with self.lock:
                if self.events:
                    if len(self.events[0]) > count:
                        return -EINVAL
                    out = bytearray()
                    while self.events and len(out) + len(self.events[0]) <= count:
                        out.extend(self.events.pop(0))
                    return bytes(out)
            if description.flags & O_NONBLOCK:
                return -EAGAIN
            if not wait_for(calls, description, lambda: bool(self.events)):
                return -ERESTARTSYS

    def close(self):
        with inotify_lock:
            inotify_fds.discard(self)


def inotify_init1(calls, flags):
    if flags & ~(O_NONBLOCK | O_CLOEXEC):
        return -EINVAL
    mnt_ns = calls.ns.mnt if calls.ns is not None else None
    ino = InotifyFd(mnt_ns=mnt_ns)
    fd = install(calls, ino, bool(flags & O_NONBLOCK), bool(flags & O_CLOEXEC))
    if fd < 0:
        return fd
    with inotify_lock:
        inotify_fds.add(ino)
    return fd


class HostWatches(InotifyFd):
    """Host path watches of the guest VFS's instance k. Events go to the VFS."""

    def __init__(self, k, serial, mnt_ns=None):
        super().__init__(mnt_ns)
        self.k, self.serial = k, serial

    def enqueue(self, wd, mask, cookie=0, name_bytes=b""):
        client = linux_files.descriptor_client
        if not client.instance_alive(self.k, self.serial):
            with inotify_lock:
                inotify_fds.discard(self)
                host_watches.pop(self.serial, None)
            return
        client.post_event(self.serial, self.k, wd, mask, cookie, name_bytes)


host_watches = {}  # Instance serial -> HostWatches


def inotify_add_watch(calls, fd, pathname, mask):
    instance = getattr(calls.call, "notify_instance", None)
    if not (mask & IN_ALL_EVENTS):
        return -EINVAL
    if (mask & IN_MASK_ADD) and (mask & IN_MASK_CREATE):
        return -EINVAL
    follow = not bool(mask & IN_DONT_FOLLOW)
    found = calls.resolve(linux_files.AT_FDCWD, pathname, follow)
    if isinstance(found, int):
        return found
    parts, must_dir = found
    st = calls.fs.lstat(parts)
    if st is None:
        if linux_proc.inside(parts, calls.fs):
            node = linux_proc.lookup(parts)
            if node is None:
                return -ENOENT
            is_dir = bool(stat.S_ISDIR(node.stat().st_mode))
        else:
            return -ENOENT
    else:
        is_dir = bool(stat.S_ISDIR(st.st_mode))
    if (must_dir or (mask & IN_ONLYDIR)) and not is_dir:
        return -20  # ENOTDIR
    path_str = "/" + "/".join(parts)
    if instance is not None:
        serial, proposed, k = instance
        with inotify_lock:
            ino = host_watches.get(serial)
            if ino is None:
                ino = host_watches[serial] = HostWatches(k, serial, calls.ns.mnt if calls.ns is not None else None)
                inotify_fds.add(ino)
        ino._next_wd = proposed  # The VFS numbers every instance's watches.
        return add_to(ino, path_str, mask, is_dir)
    with linux_files.described(calls.files, fd) as desc:
        if desc is None:
            return -EBADF
        if not isinstance(desc.anon, InotifyFd):
            return -EINVAL
        return add_to(desc.anon, path_str, mask, is_dir)


def add_to(ino, path_str, mask, is_dir):
    with ino.lock:
        existing = ino.by_path.get(path_str)
        if existing is not None:
            if mask & IN_MASK_CREATE:
                return -EEXIST
            if mask & IN_MASK_ADD:
                ino.watches[existing][1] |= (mask & (IN_ALL_EVENTS | IN_ONESHOT))
            else:
                ino.watches[existing][1] = mask & (IN_ALL_EVENTS | IN_ONESHOT)
            return existing
        wd = ino._next_wd
        ino._next_wd += 1
        ino.watches[wd] = [path_str, mask & (IN_ALL_EVENTS | IN_ONESHOT), is_dir]
        ino.by_path[path_str] = wd
        return wd


def inotify_rm_watch(calls, fd, wd):
    instance = getattr(calls.call, "notify_instance", None)
    if instance is not None:
        with inotify_lock:
            ino = host_watches.get(instance[0])
        if ino is None:
            return -EINVAL
        with ino.lock:
            entry = ino.watches.pop(signed(wd, 32), None)
            if entry is None:
                return -EINVAL
            ino.by_path.pop(entry[0], None)
        ino.enqueue(signed(wd, 32), IN_IGNORED)
        return 0
    with linux_files.described(calls.files, fd) as desc:
        if desc is None:
            return -EBADF
        if not isinstance(desc.anon, InotifyFd):
            return -EINVAL
        ino = desc.anon
        with ino.lock:
            entry = ino.watches.pop(wd, None)
            if entry is None:
                return -EINVAL
            ino.by_path.pop(entry[0], None)
        ino.enqueue(wd, IN_IGNORED)
        return 0


def inotify_notify(path_str, mask, is_dir=False, cookie=0, mnt_ns=None):
    """Deliver an inotify event to any watcher on path_str or its parent dir."""
    if not inotify_fds or not path_str:
        return
    with inotify_lock:
        targets = list(inotify_fds)
    if not targets:
        return
    clean = "/" + path_str.strip("/") if path_str != "/" else "/"
    if clean == "/":
        parent_str, name_bytes = None, b""
    else:
        idx = clean.rfind("/")
        parent_str = clean[:idx] if idx > 0 else "/"
        name_bytes = os.fsencode(clean[idx + 1:])
    dir_bit = IN_ISDIR if is_dir else 0
    for ino in targets:
        if mnt_ns is not None and ino.mnt_ns is not None and ino.mnt_ns is not mnt_ns:
            continue
        to_fire = []
        with ino.lock:
            wd = ino.by_path.get(clean)
            if wd is not None:
                w = ino.watches.get(wd)
                if w is not None and (w[1] & mask):
                    to_fire.append((wd, (mask & w[1]) | dir_bit, cookie, b"", bool(w[1] & IN_ONESHOT)))
                    if w[1] & IN_ONESHOT:
                        ino.watches.pop(wd, None)
                        ino.by_path.pop(clean, None)
            if parent_str is not None:
                pwd = ino.by_path.get(parent_str)
                if pwd is not None:
                    pw = ino.watches.get(pwd)
                    if pw is not None and (pw[1] & mask):
                        to_fire.append((pwd, (mask & pw[1]) | dir_bit, cookie, name_bytes, bool(pw[1] & IN_ONESHOT)))
                        if pw[1] & IN_ONESHOT:
                            ino.watches.pop(pwd, None)
                            ino.by_path.pop(parent_str, None)
        for wd_i, ev_mask, ck, nb, oneshot in to_fire:
            ino.enqueue(wd_i, ev_mask, ck, nb)
            if oneshot:
                ino.enqueue(wd_i, IN_IGNORED)


def inotify_cookie():
    return next(_inotify_cookies) & 0xFFFFFFFF


# Syscall number -> (function, argument count). epoll_pwait and epoll_pwait2
# take a signal mask in their fifth argument, which the service applies.
SYSCALLS = {
    19: (eventfd2, 2), 20: (epoll_create1, 1), 21: (epoll_ctl, 4),
    22: (epoll_pwait, 4), 26: (inotify_init1, 1), 27: (inotify_add_watch, 3),
    28: (inotify_rm_watch, 2), 74: (signalfd4, 4), 85: (timerfd_create, 2),
    86: (timerfd_settime, 4), 87: (timerfd_gettime, 2), 180: (mq_open, 4),
    181: (mq_unlink, 1), 182: (mq_timedsend, 5), 183: (mq_timedreceive, 5),
    185: (mq_getsetattr, 3), 424: (pidfd_send_signal, 4),
    434: (pidfd_open, 2), 438: (pidfd_getfd, 3), 441: (epoll_pwait2, 4),
}


def handle(call, files, ns=None):
    function, count = SYSCALLS[call.number]
    return function(linux_files.Calls(call, files, ns=ns), *call.args[:count])
