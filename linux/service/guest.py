"""Run one program under the Python dispatcher inside --no-linux-service.

The Rust supervisor boots this interpreter and continues to handle its
own syscalls. Only the direct child's selected calls reach this loop.
"""
import ctypes
import os
import sys

import main as service


# linux/supervisor/delegate.rs. syscall takes machine words, including
# pointers and negative Linux return values sent back to the child.
_syscall = ctypes.CDLL(None, use_errno=True).syscall
_syscall.restype = ctypes.c_long
PR_NANO = 0x4e414e4f
BIND, RECEIVE, REPLY, READ, WRITE = range(1, 6)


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

    def __init__(self, pid, sequence):
        self.pid = pid
        self.sequence = sequence

    def copy(self, op, buffer):
        try:
            control(op, self.pid, self.sequence, ctypes.addressof(buffer), len(buffer))
        except OSError as error:
            if error.errno not in (service.EFAULT, service.ESRCH):
                raise
            return False
        return True

    def read(self, root, address, length):
        buffer = ctypes.create_string_buffer(length)
        return buffer.raw if self.copy(READ, buffer) else None

    def write(self, root, address, data):
        return self.copy(WRITE, ctypes.create_string_buffer(data, len(data)))


def serve(pid):
    service.root_ns = service.linux_ns.Namespaces()
    packet = (ctypes.c_ulong * 9)()
    while True:
        try:
            if not control(RECEIVE, pid, ctypes.addressof(packet)):
                return
        except InterruptedError:
            continue
        except ProcessLookupError:
            return  # Child exited between receives.
        sequence, tid, number, *args = packet
        call = service.Call(sequence, tid, number, args, 0, pid, 0, 0)
        service.memory = CallMemory(pid, sequence)
        result = service.dispatch(call)
        try:
            control(REPLY, pid, sequence, result)
        except ProcessLookupError:
            continue  # A signal cancelled the call or the child exited.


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
        control(BIND, pid)
        os.write(write, b'!')
    finally:
        os.close(write)
    serve(pid)
    status = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    return status if status >= 0 else 128 - status


if __name__ == '__main__':
    sys.exit(run(sys.argv[1:]))
