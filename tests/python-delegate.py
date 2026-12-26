import ctypes
import errno
import os
import socket
import struct
import threading
import time
import warnings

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
    # Older bindings have no thread lifecycle information.
    assert libc.syscall(167, 15, b"ignored") == -1 and ctypes.get_errno() == errno.ENOSYS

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

# Lifecycle notices include threads that never make a delegated call.
# Exec from a worker replaces the leader and invalidates its deferred sleep.
read, write = os.pipe()
pid = os.fork()
if not pid:
    os.close(write)
    assert os.read(read, 1)
    assert libc.syscall(167, 15, b"abc\0hidden", 1, 2, 3) == 0
    name = ctypes.create_string_buffer(16)
    assert libc.syscall(167, 16, name, 1, 2, 3) == 0 and name.value == b"reply"
    worker = threading.Thread(target=lambda: None)
    worker.start()
    worker.join()

    def replace():
        # Deliberately test fork from a worker. The child only calls _exit.
        with warnings.catch_warnings():
            warnings.filterwarnings("ignore", "This process .* is multi-threaded", DeprecationWarning)
            child = os.fork()
            if not child:
                os._exit(0)
        assert os.waitpid(child, 0) == (child, 0)
        try:
            os.execl("/missing", "missing")
        except FileNotFoundError:
            ready.set()
        assert os.read(read, 1)
        os.execl("/usr/bin/python3.12", "python3", "-c",
                 "import os; assert os.getpriority(0, 0) == 7")

    ready = threading.Event()
    threading.Thread(target=replace).start()
    ready.wait()
    libc.syscall(101, (ctypes.c_long * 2)(60, 0), None)
    os._exit(2)

os.close(read)
assert libc.syscall(167, pr_nano, 8, pid) == 0
os.write(write, b"!")


def receive(kind):
    deadline = ctypes.c_ulong(time.monotonic_ns() + 5_000_000_000)
    result = libc.syscall(167, pr_nano, 2, pid, packet, deadline)
    assert result == kind, (kind, result, packet[:])
    if kind not in (2, 3):
        assert packet[9] == pid
    return packet[1]


# Only the declared direction and exact length are available for each option.
for option, op, size in ((15, 4, 15), (16, 5, 16)):
    assert receive(1) == pid and packet[2:4] == [167, option] and packet[5:9] == [0] * 4
    sequence = ctypes.c_ulong(packet[0])
    buffer = ctypes.create_string_buffer(b"reply", 16)
    for wrong_op, length in ((9 - op, size), (op, size - 1), (op, size + 1)):
        assert libc.syscall(167, pr_nano, wrong_op, pid, sequence, buffer, length) == -1
        assert ctypes.get_errno() == errno.EINVAL
    assert libc.syscall(167, pr_nano, op, pid, sequence, buffer, size) == 0
    if option == 15:
        assert buffer.raw[:size] == b"abc".ljust(size, b"\0")
    assert libc.syscall(167, pr_nano, 3, pid, sequence, 0) == 0

first = receive(6)
assert first != pid and packet[2] == pid
assert receive(7) == first
worker = receive(6)
assert worker != pid and packet[2] == pid
child = receive(2)
assert packet[2:4] == [pid, worker]
assert receive(3) == child
assert receive(1) == pid and packet[2] == 101
sleep_id = ctypes.c_ulong(packet[0])
os.write(write, b"!")
os.close(write)
assert receive(8) == pid and packet[2] == worker
assert bytes(packet)[24:40] == b"python3.12".ljust(16, b"\0")
assert libc.syscall(167, pr_nano, 3, pid, sleep_id, 0) == -1 and ctypes.get_errno() == errno.ESRCH
while True:
    assert receive(1) == pid
    number = packet[2]
    assert number in (160, 163, 261, 141), number
    value = 13 if number == 141 else -errno.ENOSYS
    assert libc.syscall(167, pr_nano, 3, pid, ctypes.c_ulong(packet[0]), ctypes.c_long(value)) == 0
    if number == 141:
        break
assert receive(3) == pid
assert os.waitpid(pid, 0) == (pid, 0)
# The service binding carries readiness completions and selects each
# output independently. Use a timed poll so readiness is deterministic.
read, write = os.pipe()
pid = os.fork()
if not pid:
    os.close(write)
    assert os.read(read, 1)
    ids = (ctypes.c_uint * 3)()
    assert libc.syscall(148, *(ctypes.byref(ids, i * 4) for i in range(3))) == 0
    assert tuple(ids) == (11, 22, 33)
    assert libc.syscall(73, None, 0, (ctypes.c_long * 2)(0, 1_000_000), None, 8) == 0
    os._exit(0)

os.close(read)
assert libc.syscall(167, pr_nano, 9, pid) == 0
os.write(write, b"!")
os.close(write)
kind = libc.syscall(167, pr_nano, 2, pid, packet, 0)
if kind == 10:  # The pipe read was already blocked at bind.
    assert packet[2:4] == [63, 1]
    assert libc.syscall(167, pr_nano, 3, pid, ctypes.c_ulong(packet[0]), 1, 0) == 0
    kind = libc.syscall(167, pr_nano, 2, pid, packet, 0)
assert kind == 1 and packet[2] == 148
sequence = ctypes.c_ulong(packet[0])
for selector, length in ((0, 4), (1, 5), (4, 4)):
    size = ctypes.c_ulong(selector << 56 | length)
    assert libc.syscall(167, pr_nano, 5, pid, sequence, buffer, size) == -1 and ctypes.get_errno() == errno.EINVAL
for index in (3, 1, 2):
    size = ctypes.c_ulong(index << 56 | 4)
    assert libc.syscall(167, pr_nano, 5, pid, sequence, ctypes.byref(ctypes.c_uint(11 * index)), size) == 0
assert libc.syscall(167, pr_nano, 3, pid, sequence, 0, 0) == 0
assert receive(10) == pid and packet[2:4] == [73, 0]
assert libc.syscall(167, pr_nano, 3, pid, ctypes.c_ulong(packet[0]), 0, 0) == 0
assert receive(3) == pid and packet[3] == 0
assert os.waitpid(pid, 0) == (pid, 0)
# A sibling creates the socket and exits. A second child connects after
# exec and then execs the same file again, keeping the descriptor open.
left, right = socket.socketpair()
creator = os.fork()
if not creator:
    sock = socket.socket(type=socket.SOCK_DGRAM)
    socket.send_fds(right, [b"x"], [sock.fileno()])
    os._exit(0)
right.close()
assert os.waitpid(creator, 0) == (creator, 0)
fd, = socket.recv_fds(left, 1, 1)[1]
ready, signal = os.pipe()
read, write = os.pipe()
pid = os.fork()
if not pid:
    for number in (fd, signal, read):
        os.set_inheritable(number, True)
    python = "/usr/bin/python3.12"
    hold = f"import os; os.write({signal}, b'!'); os.read({read}, 1); os._exit(0)"
    os.execv(python, [python, "-c", f"""
import os, socket
s = socket.socket(fileno={fd})
s.connect(('127.0.0.1', 8080))
os.execv('{python}', ['{python}', '-c', {hold!r}])
"""])
os.close(signal)
os.close(fd)
assert os.read(ready, 1)


def origin(buffer=None, length=0):
    return libc.syscall(25, pid, 0x4e505243, 25, fd, buffer, length)


assert origin() == -1 and ctypes.get_errno() == errno.EPERM
assert libc.syscall(167, pr_nano, 9, pid) == 0
size = origin()
assert size > 0, (size, ctypes.get_errno())
raw = ctypes.create_string_buffer(size)
assert origin(raw, size) == size
records = struct.iter_unpack("<QQQQ", raw.raw)


def lineage():
    return list(iter(lambda: next(records), (0, 0, 0, 0)))


opened, connected, current = lineage(), lineage(), lineage()
assert not list(records)
assert opened[0][0] == creator and connected[0][0] == current[0][0] == pid
assert opened[1:] == connected[1:] == current[1:] and opened[1][0] == os.getpid()
assert 0 < connected[0][1] < current[0][1], (connected, current)
assert connected[0][2:] == current[0][2:] and all(current[0][2:]), current
os.write(write, b"!")
kind = libc.syscall(167, pr_nano, 2, pid, packet, 0)
if kind == 10:
    assert packet[2:4] == [63, 1]
    assert libc.syscall(167, pr_nano, 3, pid, ctypes.c_ulong(packet[0]), 1, 0) == 0
    kind = libc.syscall(167, pr_nano, 2, pid, packet, 0)
assert kind == 3 and os.waitpid(pid, 0) == (pid, 0)
print("delegate checks passed")
