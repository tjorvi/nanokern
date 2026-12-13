import ctypes
import errno
import os
import threading
import time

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

# Hold one sleep open while a second thread issues a priority query.
# Control the order with a pipe instead of relying on scheduler timing.
read, write = os.pipe()
pid = os.fork()
if not pid:
    os.close(write)
    assert os.read(read, 1)
    def sleeper():
        if libc.syscall(101, (ctypes.c_long * 2)(60, 0), None) != 0:
            os._exit(2)
    worker = threading.Thread(target=sleeper)
    worker.start()
    assert os.read(read, 1)
    assert libc.syscall(141, 0, 0) == 13
    worker.join()
    os._exit(0)
os.close(read)
assert libc.syscall(167, pr_nano, 7, pid) == 0
packet = (ctypes.c_ulong * 10)()
os.write(write, b"!")
assert libc.syscall(167, pr_nano, 2, pid, packet, 0) == 1
assert packet[2] == 101 and packet[9] == pid
sleep_id = ctypes.c_ulong(packet[0])
deadline = time.monotonic_ns() + 5_000_000
assert libc.syscall(167, pr_nano, 2, pid, packet, ctypes.c_ulong(deadline)) == 5
assert time.monotonic_ns() >= deadline
os.write(write, b"!")
os.close(write)
assert libc.syscall(167, pr_nano, 2, pid, packet, 0) == 1
assert packet[2] == 141 and packet[0] != sleep_id.value
assert libc.syscall(167, pr_nano, 3, pid, ctypes.c_ulong(packet[0]), 13) == 0
duration = (ctypes.c_long * 2)()
assert libc.syscall(167, pr_nano, 4, pid, sleep_id, duration, 16) == 0
assert tuple(duration) == (60, 0)
assert libc.syscall(167, pr_nano, 3, pid, sleep_id, 0) == 0
assert libc.syscall(167, pr_nano, 3, pid, sleep_id, 0) == -1 and ctypes.get_errno() == errno.ESRCH
assert libc.syscall(167, pr_nano, 2, pid, packet, 0) == 3
assert os.waitpid(pid, 0) == (pid, 0)
print("delegate checks passed")
