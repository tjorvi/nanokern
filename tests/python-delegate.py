import ctypes
import errno
import os

libc = ctypes.CDLL(None, use_errno=True)
# Bind a new child directly and exercise the supervisor's copy checks
# independently of the dispatcher. Never give the parent a raw token.
pr_nano = 0x4e414e4f
read, write = os.pipe()
pid = os.fork()
if not pid:
    os.close(write)
    assert os.read(read, 1)
    os._exit(0 if libc.syscall(161, b"test", 4) == 0 else 1)
os.close(read)
assert libc.syscall(167, pr_nano, 1, pid) == 0
os.write(write, b"!")
os.close(write)
packet = (ctypes.c_ulong * 9)()
assert libc.syscall(167, pr_nano, 2, pid, packet) == 1
sequence = ctypes.c_ulong(packet[0])
assert packet[2] == 161 and packet[5:] == [0] * 4
buffer = ctypes.create_string_buffer(5)
for op, size in ((5, 4), (4, 5), (4, 3)):
    assert libc.syscall(167, pr_nano, op, pid, sequence, buffer, size) == -1
    assert ctypes.get_errno() == errno.EINVAL
assert libc.syscall(167, pr_nano, 4, pid, sequence, buffer, 4) == 0
assert buffer.value == b"test"
assert libc.syscall(167, pr_nano, 3, pid, sequence, 0) == 0
assert libc.syscall(167, pr_nano, 4, pid, sequence, buffer, 4) == -1
assert ctypes.get_errno() == errno.ESRCH
assert os.waitpid(pid, 0) == (pid, 0)
print("delegate checks passed")
