# Guest /proc, /dev/kmsg and pseudoterminals, without the host service.
import ctypes
import errno
import fcntl
import mmap
import os
import pty
import select
import signal
import socket
import stat
import struct
import termios
import threading
import time
import tty

libc = ctypes.CDLL(None, use_errno=True)
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
PAGE = os.sysconf("SC_PAGE_SIZE")


def fails(code, operation, *args):
    try:
        result = operation(*args)
    except OSError as error:
        assert error.errno == code, (error, operation, args)
    else:
        raise AssertionError((result, operation, args))


def put(path, data):
    fd = os.open(path, os.O_WRONLY)
    try:
        return os.write(fd, data)
    finally:
        os.close(fd)


def get(path):
    with open(path, "rb") as stream:
        return stream.read()


def in_child(work):
    """Runs work in a child, which must return normally."""
    pid = os.fork()
    if not pid:
        code = 1
        try:
            work()
            code = 0
        finally:
            os._exit(code)
    assert os.waitpid(pid, 0) == (pid, 0), work


def maps(pid="self"):
    rows = []
    for line in open(f"/proc/{pid}/maps"):
        span, perms, offset, device, ino, *name = line.split(maxsplit=5)
        start, end = (int(x, 16) for x in span.split("-"))
        rows.append((start, end, perms, int(offset, 16), device, int(ino), name[0].strip() if name else ""))
    return rows


def at(address):
    return next((row for row in maps() if row[0] <= address < row[1]), None)


def memory_maps():
    rows = maps()
    assert all(a[1] <= b[0] for a, b in zip(rows, rows[1:]))
    names = {row[6] for row in rows}
    assert {"[heap]", "[stack]", "[vdso]", "/usr/bin/python3.12"} <= names, names
    assert any("libc.so" in name or "ld-musl" in name for name in names), names
    local = ctypes.create_string_buffer(8)
    code = ctypes.cast(libc.getpid, ctypes.c_void_p).value
    assert at(code)[2] == "r-xp" and "w" in at(ctypes.addressof(local))[2]
    info = os.stat("/usr/bin/python3.12")
    row = next(row for row in rows if row[6] == "/usr/bin/python3.12")
    assert row[5] == info.st_ino
    assert row[4] == f"{os.major(info.st_dev):02x}:{os.minor(info.st_dev):02x}", row

    base = libc.mmap(None, 6 * PAGE, 3, 0x22, -1, 0)
    assert at(base)[2] == "rw-p"
    assert libc.mprotect(base + 2 * PAGE, PAGE, 1) == 0
    assert at(base + 2 * PAGE)[:3] == (base + 2 * PAGE, base + 3 * PAGE, "r--p")
    assert at(base + PAGE)[2] == at(base + 3 * PAGE)[2] == "rw-p"
    assert libc.munmap(base + 4 * PAGE, PAGE) == 0
    assert at(base + 4 * PAGE) is None and at(base + 5 * PAGE)
    assert libc.mprotect(base + 3 * PAGE, 3 * PAGE, 1) == -1 and ctypes.get_errno() == errno.ENOMEM
    assert libc.munmap(base + 1, PAGE) == -1 and ctypes.get_errno() == errno.EINVAL
    assert libc.munmap(base, 6 * PAGE) == 0 and at(base) is None
    # A reservation uses no memory until it is made accessible.
    size = 256 << 20
    base = libc.mmap(None, size, 0, 0x4022, -1, 0)
    assert base != ctypes.c_void_p(-1).value and at(base)[2] == "---p"
    assert libc.mprotect(base + PAGE, PAGE, 3) == 0
    ctypes.memmove(base + PAGE, b"backed", 6)
    assert ctypes.string_at(base + PAGE, 6) == b"backed"
    assert at(base + PAGE)[:3] == (base + PAGE, base + 2 * PAGE, "rw-p")
    assert libc.munmap(base, size) == 0

    with open("/tmp/mapped file", "w+b") as stream:
        stream.write(bytes(3 * PAGE))
        stream.flush()
        with mmap.mmap(stream.fileno(), PAGE, prot=mmap.PROT_READ, flags=mmap.MAP_PRIVATE, offset=PAGE):
            row = next(row for row in maps() if "mapped file" in row[6])
            assert row[3] == PAGE and row[6] == "/tmp/mapped file", row
            os.unlink("/tmp/mapped file")
            assert any(row[6] == "/tmp/mapped file (deleted)" for row in maps())
    assert not any("mapped file" in row[6] for row in maps())
    here = maps()
    in_child(lambda: None if {r[6] for r in maps()} >= {"[heap]", "[stack]"} else 1 / 0)
    assert maps(os.getpid())[0] == here[0]
    assert get("/proc/self/smaps").count(b"Rss:") == len(maps())


def writable():
    me = f"/proc/{os.getpid()}"
    assert put("/proc/self/comm", b"a much too long name\n") == 21
    assert get("/proc/self/comm") == b"a much too long\n"
    # A thread renames another of its process, and only its process may.
    names, ready, done = [], threading.Event(), threading.Event()

    def worker():
        names.append(threading.get_native_id())
        ready.set()
        done.wait()
        out = ctypes.create_string_buffer(16)
        libc.prctl(16, out)
        names.append(out.value)

    thread = threading.Thread(target=worker)
    thread.start()
    ready.wait()
    put(f"/proc/self/task/{names[0]}/comm", b"worker")
    done.set()
    thread.join()
    assert names[1] == b"worker" and get("/proc/self/comm") == b"a much too long\n"
    in_child(lambda: fails(errno.EINVAL, put, f"{me}/comm", b"other"))

    fd = os.open("/proc/self/oom_score_adj", os.O_RDWR | os.O_TRUNC)
    assert os.read(fd, 64) == b"0\n" and os.read(fd, 64) == b""
    assert os.pwrite(fd, b"250", 0) == 3 and os.pread(fd, 64, 0) == b"250\n"
    assert os.lseek(fd, 0, 0) == 0 and os.read(fd, 64) == b"250\n"
    fails(errno.EINVAL, os.write, fd, b"5000")
    fails(errno.EINVAL, os.write, fd, b"junk")
    os.close(fd)
    in_child(lambda: None if get("/proc/self/oom_score_adj") == b"250\n" else 1 / 0)
    with open("/proc/self/oom_score_adj", "w") as stream:
        stream.write("0")
    for path in ("/proc/version", "/proc/self/maps"):
        fails(errno.EACCES, os.open, path, os.O_WRONLY)
    fails(errno.EPERM, os.chmod, "/proc/version", 0o666)

    before = os.uname().nodename
    put("/proc/sys/kernel/hostname", b"renamed\nignored")
    assert os.uname().nodename == "renamed" and get("/proc/sys/kernel/hostname") == b"renamed\n"
    put("/proc/sys/kernel/domainname", b"example")
    assert get("/proc/sys/kernel/domainname") == b"example\n"

    # An open file shows its node's state as of each read from the start.
    status = os.open("/proc/self/comm", os.O_RDONLY)
    for name in (b"first", b"second"):
        put("/proc/self/comm", name)
        assert os.pread(status, 64, 0) == name + b"\n"
    os.close(status)
    directory = os.open("/proc", os.O_DIRECTORY)
    read, write = os.pipe()
    pid = os.fork()
    if not pid:
        os.close(write)
        os.read(read, 1)
        os._exit(0)
    os.close(read)
    assert str(pid) in os.listdir(directory)
    os.close(write)
    os.waitpid(pid, 0)
    os.lseek(directory, 0, 0)
    assert str(pid) not in os.listdir(directory)
    os.close(directory)

    # A descriptor outlives its process, and then reads fail.
    pid = os.fork()
    if not pid:
        signal.pause()
    fd = os.open(f"/proc/{pid}/comm", os.O_RDWR)
    os.read(fd, 64)
    os.kill(pid, signal.SIGKILL)
    os.waitpid(pid, 0)
    fails(errno.ESRCH, os.pread, fd, 64, 0)
    fails(errno.ESRCH, os.write, fd, b"late")
    os.close(fd)

    def unprivileged():
        os.setresgid(50, 50, 50)
        os.setresuid(50, 50, 50)
        fails(errno.EACCES, put, "/proc/sys/kernel/hostname", b"no")
        fails(errno.EACCES, put, f"{me}/oom_score_adj", b"1")
        fails(errno.EACCES, put, "/dev/kmsg", b"no")
        assert os.access("/proc/version", os.R_OK) and not os.access("/proc/sys/kernel/hostname", os.W_OK)
        assert get("/proc/sys/kernel/hostname") == b"renamed\n"
    in_child(unprivileged)
    put("/proc/sys/kernel/hostname", before.encode())


def network():
    assert os.readlink("/proc/net") == "self/net"
    assert {"dev", "route", "tcp", "tcp6", "udp", "unix"} <= set(os.listdir("/proc/net"))
    devices = get("/proc/net/dev").splitlines()
    assert len(devices) == 3 and len(devices[2].split()) == 17 and devices[2].split()[0] == b"lo:"
    assert get("/proc/net/tcp").count(b"\n") == 1 and get("/proc/net/route").startswith(b"Iface")
    a, b = socket.socketpair()
    inodes = {str(os.fstat(s.fileno()).st_ino).encode() for s in (a, b)}
    assert len(inodes) == 2
    assert inodes <= {line.split()[6] for line in get(f"/proc/{os.getpid()}/net/unix").splitlines()[1:]}
    for s in (a, b):
        assert os.readlink(f"/proc/self/fd/{s.fileno()}") == f"socket:[{os.fstat(s.fileno()).st_ino}]"
        s.close()
    assert not any(inode in get("/proc/net/unix") for inode in inodes)
    read, write = os.pipe()
    assert os.readlink(f"/proc/self/fd/{read}") == f"pipe:[{os.fstat(read).st_ino}]"
    assert os.fstat(read).st_ino == os.fstat(write).st_ino
    # Opening an end's link gives another end of the same pipe.
    again = os.open(f"/dev/fd/{read}", os.O_WRONLY)
    assert os.path.samestat(os.stat(f"/proc/self/fd/{read}"), os.fstat(again))
    os.close(write)
    os.write(again, b"reopened")
    os.close(again)
    assert os.read(read, 64) == b"reopened" and os.read(read, 64) == b""
    os.close(read)


def kernel_log():
    info = os.stat("/dev/kmsg")
    assert stat.S_ISCHR(info.st_mode) and info.st_rdev == os.makedev(1, 11)
    fd = os.open("/dev/kmsg", os.O_RDWR | os.O_NONBLOCK)
    assert os.fstat(fd).st_rdev == info.st_rdev and stat.S_ISCHR(os.fstat(fd).st_mode)
    assert b"Linux version" in os.read(fd, 8192)
    os.lseek(fd, 0, os.SEEK_END)
    fails(errno.EAGAIN, os.read, fd, 8192)
    poll = select.poll()
    poll.register(fd, select.POLLIN)
    assert poll.poll(0) == []
    assert os.write(fd, b"<3>one\n") == 7 and os.write(fd, b"tab\there") == 8
    assert poll.poll(0) == [(fd, select.POLLIN)]
    fails(errno.EINVAL, os.read, fd, 4)
    head, text = os.read(fd, 8192).split(b";")
    priority, sequence, stamp, flag = head.split(b",")
    assert (priority, flag, text) == (b"11", b"-", b"one\n") and int(stamp) > 0
    second = os.read(fd, 8192)
    assert second.startswith(b"12,%d," % (int(sequence) + 1)) and second.endswith(b";tab\\x09here\n")
    fails(errno.EINVAL, os.write, fd, b"x" * 993)
    # A blocked reader wakes for a new record.
    waiting = os.open("/dev/kmsg", os.O_RDONLY)
    os.lseek(waiting, 0, os.SEEK_END)
    timer = threading.Timer(0.05, os.write, (fd, b"wake"))
    timer.start()
    assert os.read(waiting, 8192).endswith(b";wake\n")
    timer.join()
    os.close(waiting)
    # A reader that falls behind learns of it once, and goes on.
    os.lseek(fd, 0, os.SEEK_SET)
    for n in range(600):
        os.write(fd, b"record %d" % n)
    fails(errno.EPIPE, os.read, fd, 8192)
    assert b";record " in os.read(fd, 8192)
    log = ctypes.create_string_buffer(65536)
    length = libc.klogctl(3, log, len(log))
    lines = log.raw[:length].splitlines()
    assert lines[-1].endswith(b"record 599") and lines[-1].startswith(b"<12>["), lines[-1]
    assert libc.klogctl(10, None, 0) >= 65536 and libc.klogctl(5, None, 0) == 0
    assert libc.klogctl(3, log, len(log)) == 0
    os.close(fd)


def settle(fd, want, seconds=10):
    """Reads until `want` shows up."""
    data, end = b"", time.monotonic() + seconds
    while want not in data:
        assert select.select([fd], [], [], max(0, end - time.monotonic()))[0], (want, data)
        try:
            data += os.read(fd, 4096)
        except OSError as error:
            raise AssertionError((want, data)) from error
    return data


def terminals():
    master, slave = os.openpty()
    name = os.ttyname(slave)
    assert name.startswith("/dev/pts/") and os.isatty(master) and os.isatty(slave)
    assert os.path.basename(name) in os.listdir("/dev/pts")
    assert os.readlink(f"/proc/self/fd/{slave}") == name
    info = os.stat(name)
    assert os.path.samestat(info, os.fstat(slave)) and os.major(info.st_rdev) == 136
    assert stat.S_IMODE(info.st_mode) == 0o620
    os.chmod(name, 0o600)
    os.chown(name, 50, 5)
    info = os.fstat(slave)
    assert (stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid) == (0o600, 50, 5)
    os.fchmod(slave, 0o620)
    assert stat.S_IMODE(os.stat(name).st_mode) == 0o620

    # Word and line erase, the literal key, and a short read of a line.
    for typed, line in ((b"one two\x17three\r", b"one three\n"), (b"gone\x15kept\r", b"kept\n"),
                        (b"a\x16\x03b\r", b"a\x03b\n")):
        os.write(master, typed)
        assert os.read(slave, 64) == line, (typed, line)
    os.write(master, b"split\r")
    assert os.read(slave, 2) == b"sp" and os.read(slave, 64) == b"lit\n"
    os.write(slave, b"x\ny")
    assert settle(master, b"x\r\ny")
    os.write(master, b"four\r")
    assert fcntl.ioctl(slave, termios.FIONREAD, struct.pack("i", 0)) == struct.pack("i", 5)
    termios.tcflush(slave, termios.TCIFLUSH)
    assert not select.select([slave], [], [], 0)[0]

    # Transfers larger than the buffers, both ways, with blocked writers.
    termios.tcflush(slave, termios.TCIOFLUSH)
    tty.setraw(slave)
    data = bytes(range(256)) * 4096
    for source, sink in ((slave, master), (master, slave)):
        writer = threading.Thread(target=lambda: [os.write(source, data[k:k + 100000])
                                                 for k in range(0, len(data), 100000)])
        writer.start()
        got = bytearray()
        while len(got) < len(data):
            got += os.read(sink, 65536)
        writer.join()
        assert got == data
    # A full buffer gives a short count, then EAGAIN.
    os.set_blocking(slave, False)
    assert 0 < os.write(slave, data) < len(data)
    fails(errno.EAGAIN, os.write, slave, b"x")
    assert select.select([], [slave], [], 0)[1] == []
    while select.select([master], [], [], 0)[0]:
        os.read(master, 65536)
    assert select.select([], [slave], [], 0)[1] == [slave]
    fails(errno.EAGAIN, os.read, slave, 1)
    os.set_blocking(slave, True)
    # A signal ends a blocked read and a partly done write.
    old = signal.signal(signal.SIGALRM, lambda *_: None)
    signal.setitimer(signal.ITIMER_REAL, 0.05)
    out = ctypes.create_string_buffer(1)
    assert libc.read(slave, out, 1) == -1 and ctypes.get_errno() == errno.EINTR
    signal.setitimer(signal.ITIMER_REAL, 0.05)
    assert 0 < libc.write(slave, data, len(data)) < len(data)
    signal.signal(signal.SIGALRM, old)
    while select.select([master], [], [], 0)[0]:
        os.read(master, 65536)
    # VMIN and VTIME.
    attrs = termios.tcgetattr(slave)
    attrs[6][termios.VMIN], attrs[6][termios.VTIME] = 3, 0
    termios.tcsetattr(slave, termios.TCSANOW, attrs)
    os.write(master, b"ab")
    assert not select.select([slave], [], [], 0)[0]
    timer = threading.Timer(0.05, os.write, (master, b"c"))
    timer.start()
    assert os.read(slave, 64) == b"abc"
    timer.join()
    attrs[6][termios.VMIN], attrs[6][termios.VTIME] = 0, 1
    termios.tcsetattr(slave, termios.TCSANOW, attrs)
    start = time.monotonic()
    assert os.read(slave, 64) == b"" and time.monotonic() - start >= 0.09
    # epoll, which keeps its own state across wakeups.
    epoll = select.epoll()
    epoll.register(master, select.EPOLLIN | select.EPOLLET)
    assert epoll.poll(0) == []
    for _ in range(2):
        os.write(slave, b"!")
        assert epoll.poll(1) == [(master, select.EPOLLIN)] and epoll.poll(0) == []
    os.read(master, 64)
    epoll.close()
    os.close(slave)
    fails(errno.EIO, os.read, master, 1)
    os.close(master)
    assert not os.path.exists(name)
    # Numbers are reused, and all of them can be.
    pairs = []
    while True:
        try:
            pairs.append(os.openpty())
        except OSError as error:
            assert error.errno in (errno.ENOSPC, errno.ENOENT), error
            break
    assert len(pairs) == 64 and len(os.listdir("/dev/pts")) == 65
    for pair in pairs:
        for fd in pair:
            os.close(fd)
    assert os.listdir("/dev/pts") == ["ptmx"]


def sessions():
    """Job control on a guest terminal, as a shell does it."""
    pid, master = pty.fork()
    if not pid:
        code = 1
        try:
            assert os.ttyname(0).startswith("/dev/pts/") and os.getpid() == os.tcgetpgrp(0)
            assert fcntl.ioctl(0, 0x5429, bytes(4)) == struct.pack("i", os.getpid())  # TIOCGSID
            control = os.open("/dev/tty", os.O_RDWR)
            assert os.tcgetpgrp(control) == os.getpid()
            fields = get("/proc/self/stat").rsplit(b") ", 1)[1].split()
            assert int(fields[4]) == os.fstat(0).st_rdev and int(fields[5]) == os.getpid()
            # A background reader stops, and reads once in the foreground.
            job = os.fork()
            if not job:
                os.setpgid(0, 0)
                os._exit(7 if os.read(0, 64) == b"typed\n" else 8)
            assert os.WSTOPSIG(os.waitpid(job, os.WUNTRACED)[1]) == signal.SIGTTIN
            signal.signal(signal.SIGTTOU, signal.SIG_IGN)
            os.tcsetpgrp(0, job)
            os.kill(job, signal.SIGCONT)
            os.write(1, b"ready\n")
            assert os.waitpid(job, 0)[1] == 7 << 8
            os.tcsetpgrp(0, os.getpid())
            # Writes stop a background group only with TOSTOP.
            attrs = termios.tcgetattr(0)
            attrs[3] |= termios.TOSTOP
            termios.tcsetattr(0, termios.TCSANOW, attrs)
            job = os.fork()
            if not job:
                signal.signal(signal.SIGTTOU, signal.SIG_DFL)
                os.setpgid(0, 0)
                os.write(1, b"resumed\n")
                os._exit(9)
            assert os.WSTOPSIG(os.waitpid(job, os.WUNTRACED)[1]) == signal.SIGTTOU
            attrs[3] &= ~termios.TOSTOP
            termios.tcsetattr(0, termios.TCSANOW, attrs)
            os.kill(job, signal.SIGCONT)
            assert os.waitpid(job, 0)[1] == 9 << 8
            # The keyboard's signals reach the foreground group alone.
            job = os.fork()
            if not job:
                signal.signal(signal.SIGINT, signal.SIG_DFL)
                os.setpgid(0, 0)
                os.tcsetpgrp(0, os.getpid())
                os.write(1, b"sleeping\n")
                while True:
                    signal.pause()
            for expected in (signal.SIGTSTP, signal.SIGINT):
                status = os.waitpid(job, os.WUNTRACED)[1]
                if os.WIFSTOPPED(status):
                    assert os.WSTOPSIG(status) == expected
                    os.kill(job, signal.SIGCONT)
                    os.write(1, b"continued\n")
                else:
                    assert os.WTERMSIG(status) == expected
            os.tcsetpgrp(0, os.getpid())
            # Blocked, so that a hangup right after this is not missed.
            signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGHUP})
            os.write(1, b"finished\n")
            signal.sigwait({signal.SIGHUP})
            os._exit(42)
        except BaseException:
            import traceback
            traceback.print_exc()
            time.sleep(0.2)
        finally:
            os._exit(code)
    settle(master, b"ready\r\n")
    os.write(master, b"typed\r")
    settle(master, b"resumed\r\n")
    settle(master, b"sleeping\r\n")
    os.write(master, b"\x1a")
    settle(master, b"continued\r\n")
    os.write(master, b"\x03")
    settle(master, b"finished\r\n")
    os.close(master)
    assert os.waitpid(pid, 0) == (pid, 42 << 8)
    # A shell run under a pty, and its exit seen as a hangup.
    pid, master = pty.fork()
    if not pid:
        os.execl("/bin/busybox", "sh", "-i")
    os.write(master, b"/bin/busybox tty; echo $((6*7))\r")
    shown = settle(master, b"42\r\n")
    assert b"/dev/pts/0\r\n" in shown and b"job control" not in shown, shown
    os.write(master, b"exit 5\r")
    try:
        while os.read(master, 4096):
            pass
    except OSError as error:
        assert error.errno == errno.EIO
    assert os.waitpid(pid, 0) == (pid, 5 << 8)
    os.close(master)


for check in (memory_maps, writable, network, kernel_log, terminals, sessions):
    check()
    print(check.__name__, "passed", flush=True)
