"""The service's side of the nano ABI: Linux errno values, the request and
reply layout the runner forwards, completion operations and pseudo calls."""
import struct

from process import loader as linux_exec


# Linux errno values. Python's errno module has the host's, which differ
# (ENOSYS is 78 on macOS).
EPERM, EINTR, EBADF, EAGAIN, ENOMEM, EFAULT, EEXIST, EINVAL, EPIPE, ENOSYS = \
    1, 4, 9, 11, 12, 14, 17, 22, 32, 38
EIO, ESRCH, ENOTTY, ETIMEDOUT, ECHILD, EACCES = 5, 3, 25, 110, 10, 13

# request, thread ID, number, six args, root table, thread group ID, the ID
# the kernel set aside for a clone's new thread, the guest address of the
# thread's saved registers (its kernel bookkeeping page), and the continuation
# word the EL0 server passed with a forwarded call.
HEADER = struct.Struct("<14Q")
REPLY = struct.Struct("<QqQI")
OP = struct.Struct("<IIQQ")
EXITED = 0xFFFFFFFFFFFFFFFF  # Pseudo syscall number: the process is gone.
NOT_STARTED = 0xFFFFFFFFFFFFFFFF  # Its exit status when a fork failed in the kernel.
# Pseudo calls from the kernel: check a thread that was not in a call for
# signals, and report a synchronous exception (ESR and FAR as arguments).
CHECK, FAULTED = 0x1000, 0x1001
NUDGE = 0xFFFFFFFFFFFFFFFF  # Reply request ID that asks the kernel for a CHECK.
FAULT_STATUS = 256  # Kernel exit statuses from here up are deaths by signal.

# Address-space operations returned to the runner, which backs MAP with
# zeroed host pages. Flags use ELF PF_X (1), PF_W (2), PF_R (4).
UNMAP, MAP, PROTECT = 1, 2, 3
# Starts the clone's thread: stack as the address, thread pointer as the page
# count, and SET_TLS in the flags. FORK starts a child the same way on a copy
# of the address space. EXEC and LOAD come from linux_exec.
SPAWN, SET_TLS, FORK, VFORK_WAIT = 4, 1, 5, 2
LOAD, EXEC = linux_exec.LOAD, linux_exec.EXEC
# Ends the thread group as killed by the signal in the address word.
KILL = 8
# The EL0 identity handler receives the PID visible in the group's namespace.
CONTEXT = 10
# A separate subscription preserves the group's PID and filesystem bindings.
FILTER, CONTINUE = 13, 14
SECCOMP_HANDOFF = 0x5343 << 48
# A one-way notice to the EL0 server for the replying group: wake up to the
# page count of its private futex waiters at the address, with the flags as
# the bitset. See ARCHITECTURE.md, "Threads and futex".
NOTIFY = 11
