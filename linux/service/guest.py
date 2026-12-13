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
BIND, RECEIVE, REPLY = 1, 2, 3


def control(op, pid, *args):
    result = _syscall(167, PR_NANO, op, pid, *(ctypes.c_long(x) for x in args))
    if result == -1:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    return result


class Output:
    """Stage getrusage's result. Rust checks the destination at reply."""

    def write(self, root, address, data):
        self.buffer = ctypes.create_string_buffer(data)
        return True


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
        service.memory = Output()
        result = service.dispatch(call)
        data = ctypes.addressof(service.memory.buffer) if number == 165 and result == 0 else 0
        try:
            control(REPLY, pid, sequence, result, data)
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
