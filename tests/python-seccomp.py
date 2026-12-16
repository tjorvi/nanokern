"""seccomp filters in guest Linux without the host service: every action,
who gets a filter from whom, and what happens when they run out.

./boot runs it as tests/python-cgroups.py, under linux/service/guest.py.
"""
import ctypes
import errno
import mmap
import os
import signal
import struct
import subprocess
import sys
import threading
import time

libc = ctypes.CDLL(None, use_errno=True)
ARCH = 0xC00000B7
ALLOW, LOG, TRACE, ERRNO, TRAP, KILL_THREAD, KILL_PROCESS = (
    0x7FFF0000, 0x7FFC0000, 0x7FF00000, 0x00050000, 0x00030000, 0, 0x80000000)
GETPPID, GETPGID, UNAME, YIELD, GETUID, GETTID, SECCOMP = 173, 155, 160, 124, 174, 178, 277
LOAD, EQUAL, RETURN = 0x20, 0x15, 0x06


def call(number, *args):
    ctypes.set_errno(0)
    result = libc.syscall(ctypes.c_long(number), *(ctypes.c_long(a) for a in args))
    return -ctypes.get_errno() if result == -1 else result


def install(*code, flags=0, prctl=False):
    program = b"".join(struct.pack("<HBBI", *i) for i in code)
    buffer = ctypes.create_string_buffer(program, len(program))
    header = ctypes.create_string_buffer(struct.pack("<H6xQ", len(code), ctypes.addressof(buffer)), 16)
    if prctl:
        return call(167, 22, 2, ctypes.addressof(header))
    return call(SECCOMP, 1, flags, ctypes.addressof(header))


def only(number, action, otherwise=ALLOW):
    return (LOAD, 0, 0, 0), (EQUAL, 0, 1, number), (RETURN, 0, 0, action), (RETURN, 0, 0, otherwise)


def child(body):
    """Runs body in a child and returns its wait status."""
    sys.stdout.flush()
    pid = os.fork()
    if not pid:
        try:
            body()
            os._exit(0)
        except BaseException:
            import traceback
            traceback.print_exc()
            sys.stderr.flush()
            os._exit(1)
    return os.waitpid(pid, 0)[1]


def passes(body):
    status = child(body)
    assert status == 0, (body.__name__, status)


def status(name):
    return next(l.split()[1] for l in open("/proc/self/status") if l.startswith(name + ":"))


def errors():
    assert status("Seccomp") == "0" and call(167, 21) == 0
    assert install(*only(GETPPID, ERRNO | errno.EPERM)) == 0
    assert status("Seccomp") == "2" and status("Seccomp_filters") == "1" and call(167, 21) == 2
    assert call(GETPPID) == -errno.EPERM and call(GETUID) == 0
    # One for each place that would have answered: the files, the kernel,
    # the supervisor and the dispatcher.
    buffer = ctypes.create_string_buffer(400)
    assert call(UNAME, ctypes.addressof(buffer)) == 0
    for k, number in enumerate((63, YIELD, GETTID, UNAME), 1):
        assert install(*only(number, ERRNO | k), prctl=k % 2 == 1) == 0
    assert [call(n, 0, 0, 0) for n in (63, YIELD, GETTID, UNAME)] == [-1, -2, -3, -4]


def arguments():
    """High and low words, arithmetic and memory, and where the call is."""
    assert install((LOAD, 0, 0, 0), (EQUAL, 0, 9, GETPGID), (LOAD, 0, 0, 4), (EQUAL, 0, 7, ARCH),
                   (LOAD, 0, 0, 20), (0x02, 0, 0, 3), (LOAD, 0, 0, 16), (0x61, 0, 0, 3),
                   (0x0C, 0, 0, 0), (EQUAL, 0, 1, 12), (RETURN, 0, 0, ERRNO | 77), (RETURN, 0, 0, ALLOW)) == 0
    assert call(GETPGID, 5 | 7 << 32) == -77 and call(GETPGID, 0) == os.getpgid(0)
    # A program that returns its accumulator: errno from the argument.
    assert install((LOAD, 0, 0, 0), (EQUAL, 0, 3, GETPPID), (LOAD, 0, 0, 16), (0x44, 0, 0, ERRNO), (0x16, 0, 0, 0),
                   (RETURN, 0, 0, ALLOW)) == 0
    assert [call(GETPPID, k) for k in (1, 40, 4095)] == [-1, -40, -4095]
    libraries = next(int(l.split("-")[0], 16) for l in open("/proc/self/maps") if "ld-musl" in l or "libc" in l)
    assert install((LOAD, 0, 0, 0), (EQUAL, 0, 3, GETUID), (LOAD, 0, 0, 12), (EQUAL, 0, 1, libraries >> 32),
                   (RETURN, 0, 0, ERRNO | 9), (RETURN, 0, 0, ALLOW)) == 0
    assert call(GETUID) == -9


def precedence():
    for action in (ERRNO | 5, LOG, ALLOW, ERRNO | 6):
        assert install(*only(GETPPID, action)) == 0
    assert call(GETPPID) == -6  # The latest of equals.
    assert install(*only(GETUID, TRACE)) == 0 and call(GETUID) == -errno.ENOSYS
    assert install(*only(GETTID, LOG)) == 0 and call(GETTID) == os.getpid()


def refused():
    assert install() == -errno.EINVAL
    assert install((LOAD, 0, 0, 0)) == -errno.EINVAL  # No return.
    assert install((LOAD, 0, 0, 2), (RETURN, 0, 0, ALLOW)) == -errno.EINVAL
    assert install((0x05, 0, 0, 9), (RETURN, 0, 0, ALLOW)) == -errno.EINVAL
    assert install((0x34, 0, 0, 0), (RETURN, 0, 0, ALLOW)) == -errno.EINVAL  # Divides by zero.
    assert install(*only(GETPPID, ALLOW), flags=1 << 20) == -errno.EINVAL
    assert call(SECCOMP, 1, 0, 0) == -errno.EFAULT and call(SECCOMP, 1, 0, 64) == -errno.EFAULT
    for action, expected in ((ERRNO, 0), (KILL_PROCESS, 0), (0x12340000, -errno.EOPNOTSUPP)):
        word = ctypes.c_uint(action)
        assert call(SECCOMP, 2, 0, ctypes.addressof(word)) == expected
    os.setuid(1000)
    assert install(*only(GETPPID, ERRNO | 1)) == -errno.EACCES
    assert call(167, 38, 1, 0, 0, 0) == 0
    assert install(*only(GETPPID, ERRNO | 1)) == 0 and call(GETPPID) == -1


def inherited():
    assert install(*only(GETPPID, ERRNO | 44)) == 0
    probe = "import ctypes; l = ctypes.CDLL(None, use_errno=True); print(l.syscall(173), ctypes.get_errno())"
    assert subprocess.check_output([sys.executable, "-c", probe]) == b"-1 44\n"
    found = []
    t = threading.Thread(target=lambda: found.append(call(GETPPID)))
    t.start()
    t.join()
    assert found == [-44]

    def lower():
        assert install(*only(GETUID, ERRNO | 45)) == 0
        assert (call(GETPPID), call(GETUID)) == (-44, -45)
    passes(lower)
    assert call(GETUID) == 0


def threads():
    """One thread's filter is its own, unless it shares it."""
    def other():
        while (order := orders.pop(0) if orders else None) != "stop":
            if order:
                answers.append(call(GETPPID))
            time.sleep(0.001)

    def ask():
        orders.append("ask")
        while not answers:
            time.sleep(0.001)
        return answers.pop()
    orders, answers, parent = [], [], os.getppid()
    t = threading.Thread(target=other)
    t.start()
    assert ask() == parent
    assert install(*only(GETPPID, ERRNO | 3)) == 0
    assert call(GETPPID) == -3 and ask() == parent
    # A fork from the thread without one.
    assert install(*only(GETPPID, ERRNO | 4), flags=1) == 0
    assert call(GETPPID) == -4 and ask() == -4
    orders.append("stop")
    t.join()


def trapped():
    """The handler learns which call it was, and can change its result."""
    seen = []
    LIBC = ctypes.CDLL(None)

    class Info(ctypes.Structure):
        _fields_ = [("signo", ctypes.c_int), ("errno", ctypes.c_int), ("code", ctypes.c_int), ("pad", ctypes.c_int),
                    ("address", ctypes.c_ulong), ("number", ctypes.c_int), ("arch", ctypes.c_uint)]

    @ctypes.CFUNCTYPE(None, ctypes.c_int, ctypes.POINTER(Info), ctypes.c_void_p)
    def handler(sig, info, context):
        i = info.contents
        seen.append((sig, i.code, i.number, i.arch, i.address != 0))
        # ucontext: the registers start at byte 184.
        ctypes.c_ulong.from_address(context + 184).value = 1234

    class Action(ctypes.Structure):
        _fields_ = [("handler", ctypes.c_void_p), ("mask", ctypes.c_ulong * 16), ("flags", ctypes.c_int),
                    ("restorer", ctypes.c_void_p)]
    action = Action(ctypes.cast(handler, ctypes.c_void_p), flags=4)
    assert LIBC.sigaction(signal.SIGSYS, ctypes.byref(action), None) == 0
    assert install(*only(GETPPID, TRAP)) == 0
    assert call(GETPPID) == 1234
    assert seen == [(signal.SIGSYS, 1, GETPPID, ARCH, True)], seen


def deadly():
    def run(action, extra=lambda: None):
        def body():
            extra()
            assert install(*only(GETPPID, action)) == 0
            call(GETPPID)
        return child(body) & 0x7F
    for action in (KILL_THREAD, KILL_PROCESS, TRAP):
        assert run(action) == signal.SIGSYS
    # A forced signal does not wait for its mask.
    assert run(TRAP, lambda: signal.pthread_sigmask(signal.SIG_BLOCK, [signal.SIGSYS])) == signal.SIGSYS

    def exits():
        assert install(*only(94, ERRNO | 1)) == 0
        os._exit(3)  # exit_group is refused, so the C library uses exit.
    assert os.waitstatus_to_exitcode(child(exits)) == 3


def strict():
    r, w = os.pipe()

    def body():
        assert call(167, 22, 1, 0) == 0
        os.write(w, b"ok")
        call(93, 7)
    assert os.waitstatus_to_exitcode(child(body)) == 7 and os.read(r, 2) == b"ok"

    def other():
        assert call(SECCOMP, 0, 0, 0) == 0
        call(GETPPID)
    assert child(other) & 0x7F == signal.SIGSYS


def waits():
    """Calls that block, fork or get interrupted go on as without one."""
    for k in range(3):
        assert install(*only(GETPPID, ERRNO | k + 1)) == 0
    r, w = os.pipe()
    pid = os.fork()
    if not pid:
        time.sleep(0.05)
        os.write(w, b"later")
        os._exit(5)
    assert os.read(r, 9) == b"later" and os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == 5
    ticks = []
    signal.signal(signal.SIGALRM, lambda *_: ticks.append(1))
    signal.setitimer(signal.ITIMER_REAL, 0.02, 0.02)
    start = time.monotonic()
    time.sleep(0.2)
    assert time.monotonic() - start >= 0.2 and len(ticks) > 3
    signal.setitimer(signal.ITIMER_REAL, 0)
    assert subprocess.run(["/bin/busybox", "sh", "-c", "echo $((6*7)) | /bin/busybox cat"],
                          capture_output=True).stdout == b"42\n"


def room():
    """Filters go with their processes; a process that takes all is told."""
    long = ((LOAD, 0, 0, 0),) * 3000

    def one():
        assert install(*long, (LOAD, 0, 0, 0), (EQUAL, 0, 1, GETPPID), (RETURN, 0, 0, ERRNO | 1 + k),
                       (RETURN, 0, 0, ALLOW)) == 0
        assert call(GETPPID) == -1 - k
    for k in range(60):
        passes(one)

    def all():
        results = []
        while not results or results[-1] == 0:
            results.append(install(*only(GETPPID, ERRNO | 1 + len(results))))
        assert results[-1] == -errno.ENOMEM and len(results) > 200, results[-3:]
        assert call(GETPPID) == 1 - len(results)
    passes(all)
    passes(all)


def cost():
    def rate():
        start = time.perf_counter()
        for _ in range(20000):
            libc.getppid()
        return (time.perf_counter() - start) / 20000 * 1e6
    before = rate()
    assert install(*only(GETPGID, ERRNO | 1)) == 0
    short = rate()
    assert install(*((LOAD, 0, 0, 0),) * 300, (RETURN, 0, 0, ALLOW)) == 0
    print(f"a call takes {before:.2f} us, with a filter {short:.2f}, with 300 instructions more {rate():.2f}", flush=True)


for check in (errors, arguments, precedence, refused, inherited, threads, trapped):
    passes(check)
deadly()
strict()
passes(waits)
room()
if "cost" in sys.argv:
    passes(cost)
print("seccomp checks passed")
