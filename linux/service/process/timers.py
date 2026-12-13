"""Clocks and timers: the timer heap, timespecs and deadlines, interval and
POSIX timers, and sleeping calls Python still answers."""
import heapq
import struct
import threading
import time

from abi import EFAULT, EINTR, EINVAL
from fs import files as linux_files
from process.signals import SIGALRM, send_group, send_thread, siginfo

service = None  # The service's main module, set before it serves.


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

    def schedule(self, timer, deadline):
        self.add(deadline, lambda: timer.expire(deadline))

    def signal(self, timer, group, info):
        if timer.tid is None:
            return send_group(group, timer.sig, info)
        thread = service.threads.get(timer.tid)
        return send_thread(thread, timer.sig, info) if thread and thread.group is group else []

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
    data = service.memory.read(root, address, TIMESPEC.size)
    if data is None:
        return -EFAULT
    return decode_timespec(data)


def decode_timespec(data):
    seconds, nanoseconds = TIMESPEC.unpack(data)
    if seconds < 0 or not 0 <= nanoseconds < 1_000_000_000:
        return -EINVAL
    return seconds * 1_000_000_000 + nanoseconds


def monotonic_deadline(clock, nanoseconds, absolute):
    if not absolute:
        return time.monotonic_ns() + nanoseconds
    return nanoseconds - CLOCKS[clock]() + time.monotonic_ns()


class PosixTimer:
    """A process timer. Stale heap entries from rearming, exec or exit
    carry only the timer, never a reference to a dead address space."""
    def __init__(self, pid, identifier, clock, sig, value, tid):
        self.pid, self.identifier, self.clock = pid, identifier, clock
        self.sig, self.value, self.tid = sig, value, tid
        self.interval = self.deadline = self.overrun = 0

    def schedule(self, deadline):
        self.deadline = deadline
        service.timers.schedule(self, deadline)

    def expire(self, deadline):
        with service.records_lock:
            group = service.groups.get(self.pid)
            if not group or group.timers.get(self.identifier) is not self or deadline != self.deadline:
                return
            self.deadline = self.overrun = 0
            if self.interval:
                self.overrun = min(0x7fffffff, max(0, time.monotonic_ns() - deadline) // self.interval)
                self.schedule(deadline + (self.overrun + 1) * self.interval)
            if not self.sig:
                return
            info = siginfo(self.sig, -2, self.identifier, self.overrun, self.value, form="<iiQ")
            actions = service.timers.signal(self, group, info)
        service.run(actions)


def itimer(call, group):
    number = call.number
    which = linux_files.signed(call.args[0], 32)
    if which not in (0, 1, 2):
        return -EINVAL
    key = -(which + 1)
    if number == 103:
        raw = service.memory.read(call.root, call.args[1], 32)
        if raw is None:
            return -EFAULT
        isec, iusec, vsec, vusec = struct.unpack("<qqqq", raw)
        if isec < 0 or vsec < 0 or not (0 <= iusec < 1_000_000) or not (0 <= vusec < 1_000_000):
            return -EINVAL
        interval = isec * 10**9 + iusec * 1000
        value = vsec * 10**9 + vusec * 1000
    timer = group.timers.get(key)
    out_addr = call.args[1] if number == 102 else call.args[2]
    if out_addr or number == 102:
        if timer is not None and timer.deadline:
            rem = max(0, timer.deadline - time.monotonic_ns())
            old_int = timer.interval
        else:
            rem, old_int = 0, 0
        oi_s, oi_ns = divmod(old_int, 10**9)
        r_s, r_ns = divmod(rem, 10**9)
        if not service.memory.write(call.root, out_addr, struct.pack("<qqqq", oi_s, oi_ns // 1000, r_s, r_ns // 1000)):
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
            data = service.memory.read(call.root, arg, 64)
            if data is None:
                return -EFAULT
            value, sig, notify = struct.unpack_from("<Qii", data)
            if notify == 1:  # SIGEV_NONE
                sig = 0
            elif notify not in (0, 4) or not 1 <= sig <= 64:
                return -EINVAL
            elif notify == 4:  # SIGEV_THREAD_ID, used by musl for SIGEV_THREAD
                tid, = struct.unpack_from("<i", data, 16)
                if tid not in service.threads or service.threads[tid].group is not group:
                    return -EINVAL
        if not service.memory.write(call.root, new, struct.pack("<i", identifier)):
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
        data = service.memory.read(call.root, new, 32)
        if data is None:
            return -EFAULT
        interval = decode_timespec(data[:16])
        value = decode_timespec(data[16:])
        if min(interval, value) < 0:
            return min(interval, value)
    if number == 108 or old:
        remaining = max(0, timer.deadline - time.monotonic_ns())
        data = b"".join(TIMESPEC.pack(*divmod(n, 10**9)) for n in (timer.interval, remaining))
        if not service.memory.write(call.root, arg if number == 108 else old, data):
            return -EFAULT
    if number == 110:
        timer.interval, timer.deadline = interval, 0
        if value:
            timer.schedule(monotonic_deadline(timer.clock, value, arg & TIMER_ABSTIME))
    return 0


def sleep(call, deadline, remaining):
    """Replies at the deadline, or early with -EINTR for a signal, storing
    the time left at remaining if that is nonzero."""
    service.timers.add(deadline, lambda: call.reply(0))

    def interrupt():
        left = max(0, deadline - time.monotonic_ns())
        if remaining:
            if not service.memory.write(call.root, remaining, TIMESPEC.pack(*divmod(left, 1_000_000_000))):
                call.reply(-EFAULT)
                return
        call.reply(-EINTR)
    service.block(call, interrupt)
    return None
