"""Futexes Python still owns: shared futexes, non-private operations, and waits
the EL0 server hands over. See ARCHITECTURE.md, "Threads and futex"."""
import struct
import threading

from abi import EAGAIN, EFAULT, EINVAL, ENOSYS, ETIMEDOUT, NOTIFY
from core import shared as linux_shared
from process.signals import ERESTARTNOHAND, ERESTARTSYS, deliverable
from process.timers import CLOCK_MONOTONIC, CLOCK_REALTIME, monotonic_deadline, read_timespec

service = None  # The service's main module, set before it serves.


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
        physical = service.memory.locate(root, address)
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
            data = service.memory.read(call.root, address, 4)
            if data is None:
                return -EFAULT
            if struct.unpack("<I", data)[0] != expected:
                return -EAGAIN
            waiter = [call, bitset, key]
            self.waiters.setdefault(key, []).append(waiter)
        if deadline is not None:
            service.timers.add(deadline, lambda: self.cancel(waiter, -ETIMEDOUT))
        # Linux restarts an untimed wait after a handler with SA_RESTART.
        service.block(call, lambda: self.cancel(waiter, -ERESTARTNOHAND if deadline else -ERESTARTSYS))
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
                data = service.memory.read(call.root, address, 4)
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
            with service.records_lock:
                thread = service.threads.get(call.tid)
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
