"""Run one program under the Python dispatcher inside --no-linux-service.

The Rust supervisor boots this interpreter and continues to handle its
own syscalls. Selected calls from the entire child tree reach this loop.
"""
import ctypes
import os
import sys
import time

import main as service


# linux/supervisor/delegate.rs. syscall takes machine words, including
# pointers and negative Linux return values sent back to the child.
_syscall = ctypes.CDLL(None, use_errno=True).syscall
_syscall.restype = ctypes.c_long
PR_NANO = 0x4e414e4f
BIND, RECEIVE, REPLY, READ, WRITE, BIND_TREE, BIND_ASYNC, BIND_LIFECYCLE = range(1, 9)
CALL, FORK, EXIT, CANCEL, TIMEOUT, THREAD, THREAD_EXIT, EXEC = range(1, 9)


def control(op, pid, *args):
    result = _syscall(167, PR_NANO, op, pid, *(ctypes.c_long(x) for x in args))
    if result == -1:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    return result


class CallMemory:
    """Each supported call has at most one buffer in each direction.

    Rust selects the child's buffer from the original arguments. Copy
    immediately so handlers can check for faults before changing state.
    """

    def __init__(self, pid):
        self.pid = pid

    def copy(self, op, sequence, buffer):
        try:
            control(op, self.pid, sequence, ctypes.addressof(buffer), len(buffer))
        except OSError as error:
            if error.errno not in (service.EFAULT, service.ESRCH):
                raise
            return False
        return True

    def read(self, root, address, length, partial=False):
        buffer = ctypes.create_string_buffer(length)
        if self.copy(READ, root, buffer):
            return buffer.raw
        # The supervisor pads a terminated PR_SET_NAME input. A fault
        # before the terminator leaves no usable prefix.
        return b"" if partial else None

    def write(self, root, address, data):
        return self.copy(WRITE, root, ctypes.create_string_buffer(data, len(data)))


class GuestCall(service.Call):
    def __init__(self, pid, sequence, tid, number, args, tgid):
        super().__init__(sequence, tid, number, args, sequence, tgid, 0, 0)
        self.pid = pid

    def reply(self, result):
        if self.done:
            return
        self.done = True
        try:
            control(REPLY, self.pid, self.request, result)
        except ProcessLookupError:
            pass  # The supervisor already interrupted or revoked this call.


class GuestTimers:
    """Run sleep callbacks on the dispatcher thread. At most 256 calls
    can be pending, so scan the live timers and drop cancellations eagerly."""

    def __init__(self):
        self.pending = {}

    def add(self, deadline, action):
        self.pending[self.call.request] = (deadline, self.call.tgid, action)

    def next_deadline(self):
        now = time.monotonic_ns()
        for sequence, (deadline, _, action) in list(self.pending.items()):
            if deadline <= now:
                del self.pending[sequence]
                action()
        # Zero disables the receive timeout. Saturate very distant sleeps.
        return min((min(entry[0], (1 << 63) - 1) for entry in self.pending.values()), default=0)

    def exited(self, tgid):
        for sequence, (_, owner, _) in list(self.pending.items()):
            if owner == tgid:
                del self.pending[sequence]


def serve(pid):
    service.root_ns = service.linux_ns.Namespaces()
    service.groups[pid] = service.Group(pid)
    service.threads[pid] = service.Thread(pid, service.groups[pid])
    service.memory = CallMemory(pid)
    timers = service.timers = GuestTimers()
    status = None
    packet = (ctypes.c_ulong * 10)()
    while True:
        try:
            kind = control(RECEIVE, pid, ctypes.addressof(packet), timers.next_deadline())
        except InterruptedError:
            continue
        except ProcessLookupError:
            return status  # The last exit notice closed the binding.
        if kind == TIMEOUT:
            continue
        if kind == CANCEL:
            timers.pending.pop(packet[0], None)
            continue
        if kind == FORK:
            child, parent, creator = packet[1:4]
            group = service.groups[child] = service.Group(child, service.groups[parent], creator)
            service.threads[child] = service.lifecycle.inherit_thread(service.threads[creator], child, group)
            continue
        if kind == THREAD:
            tid, creator = packet[1:3]
            service.threads[tid] = service.lifecycle.inherit_thread(
                service.threads[creator], tid, service.groups[packet[9]])
            continue
        if kind == THREAD_EXIT:
            service.threads.pop(packet[1]).dead = True
            continue
        if kind == EXEC:
            thread = service.threads[packet[2]]
            timers.exited(thread.group.tgid)
            service.lifecycle.exec_threads(thread)
            # The guest dispatcher is single-threaded. Rust owns the image
            # and mappings, so only reset the Python bookkeeping here.
            service.lifecycle.exec_state(thread, bytes(packet)[24:40].rstrip(b"\0"))
            continue
        if kind == EXIT:
            group = service.groups.pop(packet[1])
            timers.exited(group.tgid)
            for thread in service.members(group):
                del service.threads[thread.tid]
            group.files.close_all()
            # PID 1 can adopt children that were already zombies at
            # their parent's exit. Drain all waitable statuses each time.
            while True:
                try:
                    child, result = os.waitpid(-1, os.WNOHANG)
                except ChildProcessError:
                    break
                if not child:
                    break
                if child == pid:
                    status = result
            continue
        if kind != CALL:
            raise RuntimeError(f"unexpected supervisor message {kind}")
        sequence, tid, number, *args, tgid = packet
        call = timers.call = GuestCall(pid, sequence, tid, number, args, tgid)
        result = service.dispatch(call)
        if result is not None:
            call.reply(result)


def run(argv):
    # Hold the child until BIND so even its loader sees the same chain.
    read, write = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(write)
        if not os.read(read, 1):
            os._exit(1)
        os.close(read)
        os.execvp(argv[0], argv)
    os.close(read)
    try:
        control(BIND_LIFECYCLE, pid)
        os.write(write, b'!')
    finally:
        os.close(write)
    result = serve(pid)
    status = os.waitstatus_to_exitcode(result if result is not None else os.waitpid(pid, 0)[1])
    return status if status >= 0 else 128 - status


if __name__ == '__main__':
    sys.exit(run(sys.argv[1:]))
