"""Self-contained Unix98 PTY subsystem: /dev/ptmx, /dev/pts/N, and /dev/tty.

Every terminal in the guest is a PTY with an in-service POSIX line discipline
(no host openpty or Darwin termios translation). In interactive mode the
launcher's raw byte stream and SIGWINCH events attach directly to /dev/pts/0.
"""
import collections
import os
import select
import signal
import stat
import struct
import termios
import threading
import time
import tty
import types

from fs import files as linux_files
from fs.files import (EAGAIN, EBADF, EFAULT, EINVAL, EIO, ENOENT, ENOTDIR, ENOTTY, EPERM,
                         ERESTARTSYS, O_CLOEXEC, O_DIRECTORY, O_NOCTTY, O_NONBLOCK, O_PATH,
                         O_RDWR, POLLHUP, S_IFCHR, Description, signed)

POLLIN, POLLOUT = select.POLLIN, select.POLLOUT
S_IFDIR = stat.S_IFDIR

ENXIO = 6
DEVPTS_DEV = 14
DEVPTS_SUPER_MAGIC = 0x1CD1
DEVPTS_STATFS = (DEVPTS_SUPER_MAGIC, 4096, 0, 0, 0, 0, 0, 0, 0, 255, 4096, 0x20)
PTY_MAJOR, TTYAUX_MAJOR = 136, 5

# Linux arm64 ioctl numbers (asm-generic/ioctls.h).
TCGETS, TCSETS, TCSETSW, TCSETSF = 0x5401, 0x5402, 0x5403, 0x5404
TCSBRK, TCXONC, TCFLSH = 0x5409, 0x540A, 0x540B
TIOCSCTTY, TIOCGPGRP, TIOCSPGRP, TIOCOUTQ = 0x540E, 0x540F, 0x5410, 0x5411
TIOCGWINSZ, TIOCSWINSZ, FIONREAD = 0x5413, 0x5414, 0x541B
TIOCPKT, TIOCNOTTY, TIOCGSID = 0x5420, 0x5422, 0x5429
TIOCGPTN, TIOCSPTLCK = 0x80045430, 0x40045431
TIOCGPKT, TIOCGPTLCK, TIOCGPTPEER = 0x80045438, 0x80045439, 0x5441

# Linux arm64 struct termios (asm-generic/termbits.h).
ATTR = struct.Struct("<IIIIB19s")
WINSZ = struct.Struct("<HHHH")

# c_iflag
ISTRIP, INLCR, IGNCR, ICRNL, IXON, IUTF8 = 0o00040, 0o00100, 0o00200, 0o00400, 0o02000, 0o40000
# c_oflag
OPOST, ONLCR, OCRNL, ONOCR, ONLRET = 0o00001, 0o00004, 0o00010, 0o00020, 0o00040
# c_cflag
B38400, CS8, CREAD = 0o00017, 0o00060, 0o00200
# c_lflag
ISIG, ICANON, ECHO, ECHOE, ECHOK = 0o00001, 0o00002, 0o00010, 0o00020, 0o00040
ECHONL, NOFLSH, TOSTOP, ECHOCTL, ECHOKE, IEXTEN = 0o00100, 0o00200, 0o00400, 0o01000, 0o04000, 0o100000
# c_cc indexes
VINTR, VQUIT, VERASE, VKILL, VEOF = 0, 1, 2, 3, 4
VTIME, VMIN, VSWTC, VSTART, VSTOP = 5, 6, 7, 8, 9
VSUSP, VEOL, VREPRINT, VDISCARD, VWERASE, VLNEXT, VEOL2 = 10, 11, 12, 13, 14, 15, 16

DEFAULT_CC = bytes([
    3,    # VINTR (^C)
    28,   # VQUIT (^\)
    127,  # VERASE (DEL)
    21,   # VKILL (^U)
    4,    # VEOF (^D)
    0,    # VTIME
    1,    # VMIN
    0,    # VSWTC
    17,   # VSTART (^Q)
    19,   # VSTOP (^S)
    26,   # VSUSP (^Z)
    0,    # VEOL
    18,   # VREPRINT (^R)
    15,   # VDISCARD (^O)
    23,   # VWERASE (^W)
    22,   # VLNEXT (^V)
    0,    # VEOL2
    0, 0,
])

SIGHUP, SIGINT, SIGQUIT, SIGCONT, SIGTSTP, SIGTTIN, SIGTTOU, SIGWINCH = 1, 2, 3, 18, 20, 21, 22, 28

service = None
console = None  # /dev/pts/0 when NANO_TTY=1, else None.
registry_lock = threading.Lock()
ptys = {}  # number -> Pty


def _stat(mode, ino, rdev=0, nlink=1):
    now = time.time_ns()
    return types.SimpleNamespace(
        st_dev=DEVPTS_DEV, st_ino=ino, st_mode=mode, st_nlink=nlink, st_rdev=rdev, st_size=0,
        st_blksize=4096, st_blocks=0, st_atime_ns=now, st_mtime_ns=now, st_ctime_ns=now)


def init(svc):
    global service
    service = svc


def _allocate(locked=True, host_out=None):
    with registry_lock:
        number = 0
        while number in ptys:
            number += 1
        pty = Pty(number, locked=locked, host_out=host_out)
        ptys[number] = pty
        return pty


def _remove(number, pty):
    with registry_lock:
        if ptys.get(number) is pty:
            del ptys[number]


def _lookup(number):
    with registry_lock:
        return ptys.get(number)


def attach_console(in_fd, out_fd):
    """Creates /dev/pts/0 backed by the runner's raw terminal stream."""
    global console
    signal.signal(signal.SIGTTOU, signal.SIG_IGN)
    signal.signal(signal.SIGTTIN, signal.SIG_IGN)
    try:
        fg = os.tcgetpgrp(in_fd)
        if fg > 0 and fg != os.getpgrp():
            os.setpgid(0, fg)
    except OSError:
        pass
    try:
        tty.setraw(in_fd)
    except termios.error:
        pass
    pty = _allocate(locked=False, host_out=out_fd)
    pty.sid = pty.foreground = 1
    try:
        rows, cols = termios.tcgetwinsize(in_fd)
        pty.winsize = (rows, cols, 0, 0)
    except OSError:
        pass
    console = pty

    winch_r, winch_w = os.pipe()
    os.set_blocking(winch_w, False)
    signal.set_wakeup_fd(winch_w)
    signal.signal(signal.SIGWINCH, lambda *_: None)
    signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGWINCH})

    def pump():
        poller = select.poll()
        poller.register(in_fd, select.POLLIN)
        poller.register(winch_r, select.POLLIN)
        while True:
            for fd, event in poller.poll():
                if fd == winch_r:
                    try:
                        os.read(winch_r, 64)
                    except OSError:
                        pass
                    try:
                        rows, cols = termios.tcgetwinsize(in_fd)
                        pty.set_winsize(rows, cols, 0, 0)
                    except OSError:
                        pass
                elif fd == in_fd:
                    try:
                        data = os.read(in_fd, 4096)
                    except OSError:
                        data = b""
                    if not data:
                        pty.master_closed()
                        return
                    pty.feed_input(data)

    threading.Thread(target=pump, daemon=True).start()
    return pty


class Pty:
    """One Unix98 pseudo-terminal with its own POSIX line discipline."""

    def __init__(self, number, locked=True, host_out=None):
        self.number = number
        self.locked = locked
        self.host_out = host_out  # Host stdout fd for /dev/pts/0, else None.
        self.lock = threading.Lock()
        self.sid = 0
        self.foreground = 0
        self.winsize = (24, 80, 0, 0)
        self.iflag = ICRNL | IXON | IUTF8
        self.oflag = OPOST | ONLCR
        self.cflag = B38400 | CS8 | CREAD
        self.lflag = ISIG | ICANON | ECHO | ECHOE | ECHOK | ECHOCTL | ECHOKE | IEXTEN
        self.line_disc = 0
        self.cc = bytearray(DEFAULT_CC)
        self.packet_mode = False
        self.line = bytearray()
        self.ready_input = collections.deque()  # bytes chunks; b"" is a canonical VEOF marker.
        self.to_master = bytearray()
        self.lnext = False
        self.master_open = True
        self.slave_opens = 0
        self.slave_ever_opened = False
        self.masters = set()
        self.slaves = set()

    def _notify(self, descriptions):
        for description in list(descriptions):
            description.notify()

    def notify_slaves(self):
        with self.lock:
            targets = list(self.slaves)
        self._notify(targets)

    def notify_masters(self):
        with self.lock:
            targets = list(self.masters)
        self._notify(targets)

    def _emit_output(self, data):
        """Output-processes bytes (caller holds self.lock). Returns bytes for host_out."""
        if not data:
            return b""
        oflag = self.oflag
        if not oflag & OPOST:
            out = bytes(data)
        elif oflag & (OCRNL | ONOCR | ONLRET) == 0:
            out = bytes(data).replace(b"\n", b"\r\n") if oflag & ONLCR else bytes(data)
        else:
            buf = bytearray()
            for b in data:
                if b == 0x0A:
                    if oflag & ONLCR:
                        buf += b"\r\n"
                    else:
                        buf.append(0x0A)
                elif b == 0x0D:
                    if oflag & ONLRET:
                        continue
                    buf.append(0x0A if oflag & OCRNL else 0x0D)
                else:
                    buf.append(b)
            out = bytes(buf)
        if self.host_out is not None:
            return out
        self.to_master += out
        return b""

    def _write_host(self, data):
        if not data or self.host_out is None:
            return
        view = memoryview(data)
        while view:
            try:
                written = os.write(self.host_out, view)
                view = view[written:]
            except OSError:
                return

    def _echo_byte(self, b):
        """Echoes one input byte under self.lock. Returns host_out bytes."""
        lflag = self.lflag
        if lflag & ECHO:
            if b == 0x0A:
                return self._emit_output(b"\n")
            if lflag & ECHOCTL and b < 0x20 and b != 0x09:
                return self._emit_output(bytes([0x5E, b + 0x40]))
            return self._emit_output(bytes([b]))
        if b == 0x0A and lflag & ECHONL:
            return self._emit_output(b"\n")
        return b""

    def _erase_one(self):
        """Pops one character from self.line under self.lock. Returns host_out bytes."""
        if not self.line:
            return b""
        if self.iflag & IUTF8:
            # Drop UTF-8 continuation bytes, then the lead byte.
            while len(self.line) > 1 and (self.line[-1] & 0xC0) == 0x80:
                self.line.pop()
        ch = self.line.pop()
        if self.lflag & ECHO and self.lflag & ECHOE:
            width = 2 if (self.lflag & ECHOCTL and ch < 0x20 and ch != 0x09) else 1
            return self._emit_output(b"\b \b" * width)
        return b""

    def feed_input(self, data):
        """Feeds bytes from the master side through the input line discipline."""
        signals = []
        host_bytes = bytearray()
        with self.lock:
            iflag, lflag, cc = self.iflag, self.lflag, self.cc
            raw_batch = bytearray()

            def flush_raw():
                if raw_batch:
                    self.ready_input.append(bytes(raw_batch))
                    raw_batch.clear()

            for b in data:
                if iflag & ISTRIP:
                    b &= 0x7F
                if self.lnext:
                    self.lnext = False
                    if lflag & ICANON:
                        self.line.append(b)
                    else:
                        raw_batch.append(b)
                    host_bytes += self._echo_byte(b)
                    continue
                if b == 0x0D:
                    if iflag & IGNCR:
                        continue
                    if iflag & ICRNL:
                        b = 0x0A
                elif b == 0x0A and iflag & INLCR:
                    b = 0x0D

                if lflag & ISIG:
                    sig = 0
                    if cc[VINTR] and b == cc[VINTR]:
                        sig = SIGINT
                    elif cc[VQUIT] and b == cc[VQUIT]:
                        sig = SIGQUIT
                    elif cc[VSUSP] and b == cc[VSUSP]:
                        sig = SIGTSTP
                    if sig:
                        flush_raw()
                        if lflag & ECHO and lflag & ECHOCTL:
                            host_bytes += self._emit_output(bytes([0x5E, b ^ 0x40]))
                        if not lflag & NOFLSH:
                            self.line.clear()
                            self.ready_input.clear()
                            self.to_master.clear()
                        signals.append(sig)
                        continue

                if lflag & ICANON:
                    if lflag & IEXTEN and cc[VLNEXT] and b == cc[VLNEXT]:
                        self.lnext = True
                        continue
                    if cc[VERASE] and b == cc[VERASE]:
                        host_bytes += self._erase_one()
                        continue
                    if cc[VKILL] and b == cc[VKILL]:
                        if self.line:
                            if lflag & ECHO:
                                if lflag & ECHOKE:
                                    while self.line:
                                        host_bytes += self._erase_one()
                                elif lflag & ECHOK:
                                    self.line.clear()
                                    host_bytes += self._emit_output(b"\n")
                                else:
                                    self.line.clear()
                            else:
                                self.line.clear()
                        continue
                    if lflag & IEXTEN and cc[VWERASE] and b == cc[VWERASE]:
                        while self.line and self.line[-1] in (0x20, 0x09):
                            host_bytes += self._erase_one()
                        while self.line and self.line[-1] not in (0x20, 0x09):
                            host_bytes += self._erase_one()
                        continue
                    if cc[VEOF] and b == cc[VEOF]:
                        self.ready_input.append(bytes(self.line))
                        self.line.clear()
                        continue
                    self.line.append(b)
                    host_bytes += self._echo_byte(b)
                    if (b == 0x0A
                            or (cc[VEOL] and b == cc[VEOL])
                            or (lflag & IEXTEN and cc[VEOL2] and b == cc[VEOL2])):
                        self.ready_input.append(bytes(self.line))
                        self.line.clear()
                else:
                    raw_batch.append(b)
                    host_bytes += self._echo_byte(b)

            flush_raw()
            slaves = list(self.slaves)
            masters = list(self.masters) if self.to_master else []

        self._write_host(bytes(host_bytes))
        self._notify(slaves)
        if masters:
            self._notify(masters)
        for sig in signals:
            self.send_foreground(sig)

    def send_foreground(self, sig):
        s = service
        with self.lock:
            sid, pgid = self.sid, self.foreground
        if not sid or not pgid:
            return
        actions = []
        with s.records_lock:
            for group in s.groups.values():
                if group.sid == sid and group.pgid == pgid:
                    actions += s.send_group(group, sig, s.siginfo(sig, 128, 0, 0))
        s.run(actions)

    def set_winsize(self, rows, cols, xpixel, ypixel):
        with self.lock:
            changed = self.winsize[:2] != (rows, cols)
            self.winsize = (rows, cols, xpixel, ypixel)
        if changed:
            self.send_foreground(SIGWINCH)

    def master_closed(self):
        with self.lock:
            if not self.master_open:
                return
            self.master_open = False
            slaves = list(self.slaves)
        _remove(self.number, self)
        self._notify(slaves)
        self.send_foreground(SIGHUP)
        self.send_foreground(SIGCONT)

    def detach_session(self, sid, hangup=True):
        """Detaches this PTY from sid (on session leader exit or TIOCNOTTY)."""
        s = service
        with self.lock:
            if self.sid != sid:
                return
            pgid = self.foreground
            self.sid = 0
            self.foreground = 0
        actions = []
        with s.records_lock:
            for group in s.groups.values():
                if group.sid == sid:
                    if group.ctty is self:
                        group.ctty = None
                    if hangup and pgid and group.pgid == pgid:
                        actions += s.send_group(group, SIGHUP, s.siginfo(SIGHUP, 128, 0, 0))
                        actions += s.send_group(group, SIGCONT, s.siginfo(SIGCONT, 128, 0, 0))
        s.run(actions)

    def check_io(self, call, reading):
        with self.lock:
            if not reading and not self.lflag & TOSTOP:
                return 0
        return self.background(call, SIGTTIN if reading else SIGTTOU)

    def background(self, call, sig):
        s = service
        with self.lock:
            sid, fg = self.sid, self.foreground
        with s.records_lock:
            thread = s.threads.get(call.tid)
            if not thread or thread.group.sid != sid or thread.group.pgid == fg:
                return 0
            if thread.signals.mask & s.bit(sig) or s.ignored(thread.group, sig):
                return -EIO if sig == SIGTTIN else 0
            pgid = thread.group.pgid
        actions = []
        with s.records_lock:
            for group in s.groups.values():
                if group.sid == sid and group.pgid == pgid:
                    actions += s.send_group(group, sig, s.siginfo(sig, 128, 0, 0))
        s.run(actions)
        return -s.ERESTARTSYS

    def _ready_bytes(self):
        """Total bytes queued in ready_input (caller holds self.lock)."""
        return sum(len(chunk) for chunk in self.ready_input)

    def _pop_raw(self, count):
        """Pops up to count bytes from ready_input in non-canonical mode (caller holds self.lock)."""
        out = bytearray()
        while self.ready_input and len(out) < count:
            chunk = self.ready_input[0]
            if not chunk:
                self.ready_input.popleft()
                continue
            need = count - len(out)
            if len(chunk) <= need:
                out += self.ready_input.popleft()
            else:
                out += chunk[:need]
                self.ready_input[0] = chunk[need:]
        return bytes(out)

    def _slave_can_read(self):
        """Whether a slave read would not block (caller holds self.lock)."""
        if not self.master_open:
            return True
        if self.lflag & ICANON:
            return bool(self.ready_input)
        vmin, vtime = self.cc[VMIN], self.cc[VTIME]
        if vmin == 0 and vtime == 0:
            return True
        avail = self._ready_bytes()
        return avail >= (vmin if vmin > 0 else 1)

    def ioctl(self, call, request, arg, is_master):
        s = service

        def put(data):
            return 0 if s.memory.write(call.root, arg, data) else -EFAULT

        def get(size):
            return s.memory.read(call.root, arg, size)

        if not is_master and request in (TCSETS, TCSETSW, TCSETSF, TIOCSPGRP, TCFLSH):
            denied = self.background(call, SIGTTOU)
            if denied:
                return denied

        if request == TIOCGPTN:
            return put(struct.pack("<I", self.number)) if is_master else -ENOTTY
        if request == TIOCSPTLCK:
            if not is_master:
                return -ENOTTY
            data = get(4)
            if data is None:
                return -EFAULT
            with self.lock:
                self.locked = struct.unpack("<i", data)[0] != 0
            return 0
        if request == TIOCGPTLCK:
            if not is_master:
                return -ENOTTY
            with self.lock:
                val = 1 if self.locked else 0
            return put(struct.pack("<i", val))
        if request == TIOCGPTPEER:
            if not is_master:
                return -ENOTTY
            with s.records_lock:
                group = s.groups.get(call.tgid)
            if group is None:
                return -EBADF
            return open_slave_fd(call, group, self, arg & 0xFFFFFFFF)
        if request == TIOCPKT:
            if not is_master:
                return -ENOTTY
            data = get(4)
            if data is None:
                return -EFAULT
            with self.lock:
                self.packet_mode = struct.unpack("<i", data)[0] != 0
            return 0
        if request == TIOCGPKT:
            if not is_master:
                return -ENOTTY
            with self.lock:
                val = 1 if self.packet_mode else 0
            return put(struct.pack("<i", val))

        if request == TIOCSCTTY:
            if is_master:
                return -ENOTTY
            steal = arg == 1
            with s.records_lock:
                group = s.groups.get(call.tgid)
                if group is None:
                    return -EPERM
                if group.ctty is self:
                    return 0
                if group.tgid != group.sid or group.ctty is not None:
                    return -EPERM
                with self.lock:
                    if self.sid != 0:
                        if not steal:
                            return -EPERM
                        old_sid = self.sid
                        for other in s.groups.values():
                            if other.sid == old_sid and other.ctty is self:
                                other.ctty = None
                    self.sid = group.sid
                    self.foreground = group.pgid
                group.ctty = self
            return 0

        if request == TIOCNOTTY:
            if is_master:
                return -ENOTTY
            with s.records_lock:
                group = s.groups.get(call.tgid)
                if group is None or group.ctty is not self:
                    return -ENOTTY
                is_leader = group.tgid == group.sid
                sid = group.sid
                if not is_leader:
                    group.ctty = None
                    return 0
            self.detach_session(sid, hangup=True)
            return 0

        if request in (TIOCGPGRP, TIOCSPGRP, TIOCGSID):
            with s.records_lock:
                group = s.groups.get(call.tgid)
                with self.lock:
                    sid, fg = self.sid, self.foreground
                if not is_master and (not group or group.sid != sid):
                    return -ENOTTY
                if is_master and sid == 0:
                    return -ENOTTY
                if request == TIOCGSID:
                    return put(struct.pack("<i", sid))
                if request == TIOCGPGRP:
                    return put(struct.pack("<i", fg))
                data = get(4)
                if data is None:
                    return -EFAULT
                pgid, = struct.unpack("<i", data)
                if pgid < 0:
                    return -EINVAL
                if not any(g.sid == sid and g.pgid == pgid for g in s.groups.values()):
                    return -EPERM
                with self.lock:
                    self.foreground = pgid
                return 0

        if request == TIOCGWINSZ:
            with self.lock:
                sz = self.winsize
            return put(WINSZ.pack(*sz))

        if request == TIOCSWINSZ:
            data = get(8)
            if data is None:
                return -EFAULT
            self.set_winsize(*WINSZ.unpack(data))
            return 0

        if request == FIONREAD:
            with self.lock:
                count = len(self.to_master) if is_master else self._ready_bytes()
            return put(struct.pack("<i", count))

        if request == TIOCOUTQ:
            with self.lock:
                count = len(self.to_master)
            return put(struct.pack("<i", count))

        if request in (TCSBRK, TCXONC):
            return 0

        if request == TCFLSH:
            with self.lock:
                if arg in (0, 2):
                    self.line.clear()
                    self.ready_input.clear()
                if arg in (1, 2):
                    self.to_master.clear()
            return 0

        if request == TCGETS:
            with self.lock:
                packed = ATTR.pack(self.iflag, self.oflag, self.cflag, self.lflag, self.line_disc, bytes(self.cc))
            return put(packed)

        if request in (TCSETS, TCSETSW, TCSETSF):
            data = get(ATTR.size)
            if data is None:
                return -EFAULT
            iflag, oflag, cflag, lflag, line_disc, cc = ATTR.unpack(data)
            with self.lock:
                was_canon = bool(self.lflag & ICANON)
                self.iflag, self.oflag, self.cflag, self.lflag, self.line_disc = (
                    iflag, oflag, cflag, lflag, line_disc)
                self.cc[:] = cc
                if request == TCSETSF:
                    self.line.clear()
                    self.ready_input.clear()
                elif was_canon and not lflag & ICANON and self.line:
                    self.ready_input.append(bytes(self.line))
                    self.line.clear()
                slaves = list(self.slaves)
            self._notify(slaves)
            return 0

        return -ENOTTY


class Master:
    """Master side of a PTY (/dev/ptmx)."""
    kind = "ptmx"

    def __init__(self, pty):
        self.pty = pty
        self.description = None

    def ready(self):
        with self.pty.lock:
            events = POLLOUT
            if self.pty.to_master:
                events |= POLLIN
            if self.pty.slave_ever_opened and self.pty.slave_opens == 0:
                events |= POLLHUP
            return events

    def read(self, calls, description, count):
        pty = self.pty
        while True:
            with pty.lock:
                if pty.to_master:
                    if pty.packet_mode:
                        n = min(len(pty.to_master), max(0, count - 1))
                        out = b"\x00" + bytes(pty.to_master[:n])
                        del pty.to_master[:n]
                        return out
                    out = bytes(pty.to_master[:count])
                    del pty.to_master[:count]
                    return out
                if pty.slave_ever_opened and pty.slave_opens == 0:
                    return -EIO
            if description.flags & O_NONBLOCK:
                description.rearm()
                return -EAGAIN
            condition = lambda: bool(pty.to_master) or (pty.slave_ever_opened and pty.slave_opens == 0)
            if linux_files.block(calls.call, select.poll(), None, [description], condition) is None:
                return -ERESTARTSYS

    def write(self, calls, description, data):
        self.pty.feed_input(data)
        return len(data)

    def ioctl(self, call, request, arg):
        return self.pty.ioctl(call, request, arg, is_master=True)

    def close(self):
        with self.pty.lock:
            self.pty.masters.discard(self.description)
            empty = not self.pty.masters
        if empty:
            self.pty.master_closed()

    def stat(self):
        return _stat(S_IFCHR | 0o666, 2, os.makedev(TTYAUX_MAJOR, 2))


class Slave:
    """Slave side of a PTY (/dev/pts/N or /dev/tty)."""
    kind = "pts"

    def __init__(self, pty):
        self.pty = pty
        self.description = None

    def ready(self):
        with self.pty.lock:
            events = POLLOUT if self.pty.master_open else POLLHUP
            if self.pty._slave_can_read():
                events |= POLLIN
            return events

    def read(self, calls, description, count):
        pty = self.pty
        denied = pty.check_io(calls.call, reading=True)
        if denied:
            return denied
        deadline = None
        first_seen = False
        while True:
            with pty.lock:
                if pty.lflag & ICANON:
                    if pty.ready_input:
                        chunk = pty.ready_input.popleft()
                        if len(chunk) > count:
                            pty.ready_input.appendleft(chunk[count:])
                            return chunk[:count]
                        return chunk
                    if not pty.master_open:
                        return b""
                    timeout_ms = None
                    condition = lambda: bool(pty.ready_input) or not pty.master_open
                else:
                    vmin, vtime = pty.cc[VMIN], pty.cc[VTIME]
                    target = min(vmin, count) if vmin > 0 else 0
                    avail = pty._ready_bytes()
                    if not pty.master_open:
                        return pty._pop_raw(count) if avail else b""
                    if description.flags & O_NONBLOCK:
                        if avail:
                            return pty._pop_raw(count)
                        description.rearm()
                        return -EAGAIN
                    if vmin == 0 and vtime == 0:
                        return pty._pop_raw(count) if avail else b""
                    if vmin > 0 and vtime == 0:
                        if avail >= target:
                            return pty._pop_raw(count)
                        timeout_ms = None
                        condition = lambda: pty._ready_bytes() >= target or not pty.master_open
                    elif vmin == 0 and vtime > 0:
                        if avail > 0:
                            return pty._pop_raw(count)
                        if deadline is None:
                            deadline = time.monotonic() + vtime * 0.1
                        remaining = (deadline - time.monotonic()) * 1000
                        if remaining <= 0:
                            return b""
                        timeout_ms = remaining
                        condition = lambda: pty._ready_bytes() > 0 or not pty.master_open
                    else:
                        if avail >= target:
                            return pty._pop_raw(count)
                        if avail > 0:
                            if not first_seen:
                                first_seen = True
                                deadline = time.monotonic() + vtime * 0.1
                            remaining = (deadline - time.monotonic()) * 1000
                            if remaining <= 0:
                                return pty._pop_raw(count)
                            timeout_ms = remaining
                            prev = avail
                            condition = lambda: pty._ready_bytes() > prev or not pty.master_open
                        else:
                            timeout_ms = None
                            condition = lambda: pty._ready_bytes() > 0 or not pty.master_open
            if description.flags & O_NONBLOCK:
                description.rearm()
                return -EAGAIN
            if linux_files.block(calls.call, select.poll(), timeout_ms, [description], condition) is None:
                return -ERESTARTSYS
            if first_seen:
                deadline = time.monotonic() + pty.cc[VTIME] * 0.1

    def write(self, calls, description, data):
        pty = self.pty
        denied = pty.check_io(calls.call, reading=False)
        if denied:
            return denied
        with pty.lock:
            if not pty.master_open:
                return -EIO
            host_bytes = pty._emit_output(data)
            masters = list(pty.masters)
        pty._write_host(host_bytes)
        pty._notify(masters)
        return len(data)

    def ioctl(self, call, request, arg):
        return self.pty.ioctl(call, request, arg, is_master=False)

    def close(self):
        with self.pty.lock:
            self.pty.slaves.discard(self.description)
            self.pty.slave_opens = max(0, self.pty.slave_opens - 1)
            masters = list(self.pty.masters) if self.pty.slave_opens == 0 else []
        if masters:
            self.pty._notify(masters)

    def stat(self):
        return _stat(S_IFCHR | 0o620, 100 + self.pty.number, os.makedev(PTY_MAJOR, self.pty.number))


def make_slave_description(pty, flags, path=None, refs=1):
    """Creates a Description for the slave side of pty."""
    slave = Slave(pty)
    host = os.open("/dev/null", os.O_RDONLY | os.O_CLOEXEC)
    description = Description(host, flags, path or f"/dev/pts/{pty.number}", False, refs=refs, anon=slave)
    slave.description = description
    with pty.lock:
        pty.slaves.add(description)
        pty.slave_opens += 1
        pty.slave_ever_opened = True
    return description


def _maybe_acquire(call, group, pty, flags):
    """Session leader opening a free slave without O_NOCTTY acquires it."""
    if flags & (O_NOCTTY | O_PATH) or group is None:
        return
    with service.records_lock:
        if group.tgid == group.sid and group.ctty is None:
            with pty.lock:
                if pty.sid == 0:
                    pty.sid = group.sid
                    pty.foreground = group.pgid
                    group.ctty = pty


def open_slave_fd(call, group, pty, flags):
    description = make_slave_description(pty, flags & linux_files.STATUS_FLAGS)
    _maybe_acquire(call, group, pty, flags)
    return group.files.install(description, bool(flags & O_CLOEXEC))


class PtsDir:
    """Virtual /dev/pts directory."""
    kind = "dir"

    def stat(self):
        return _stat(S_IFDIR | 0o755, 1, nlink=2)

    def listing(self):
        items = [(1, 4, b"."), (1, 4, b".."), (2, 2, b"ptmx")]
        with registry_lock:
            for number in sorted(ptys):
                items.append((100 + number, 2, str(number).encode()))
        return items


PTS_DIR = PtsDir()


def _strip_old_root(parts, mounts=None):
    old = getattr(mounts, "old_root", None) if mounts is not None else None
    if old and len(parts) > len(old) and tuple(parts[:len(old)]) == old:
        return parts[len(old):]
    return parts


def _devpts_rel(parts, mounts=None):
    rel = _strip_old_root(parts, mounts)
    if rel in (["dev", "ptmx"], ["dev", "tty"], ["dev", "pts"]) or (len(rel) == 3 and rel[:2] == ["dev", "pts"]):
        return rel
    if mounts is not None:
        _, fs, sub = mounts.resolve(parts)
        if fs is not None:
            pty_num = getattr(fs, "pty_number", None)
            if pty_num is not None and not sub:
                return ["dev", "pts", str(pty_num)]
            if getattr(fs, "magic", None) == DEVPTS_SUPER_MAGIC:
                if not sub:
                    return ["dev", "pts"]
                if len(sub) == 1:
                    return ["dev", "pts", sub[0]]
    return None


def slave_number(parts, mounts=None):
    """If parts refers to a PTY slave (/dev/pts/<N> or bind-mounted slave), returns N."""
    rel = _devpts_rel(parts, mounts)
    if rel is not None and len(rel) == 3 and rel[:2] == ["dev", "pts"] and rel[2].isdigit():
        return int(rel[2])
    return None


def handles(parts, mounts=None):
    """Whether path components belong to the virtual PTY device layer."""
    return _devpts_rel(parts, mounts) is not None


def stat_path(parts, must_dir, mounts=None):
    rel = _devpts_rel(parts, mounts)
    if rel is None:
        return -ENOENT
    if rel == ["dev", "pts"]:
        return PTS_DIR.stat()
    if must_dir:
        return -ENOTDIR
    if rel in (["dev", "ptmx"], ["dev", "pts", "ptmx"]):
        return _stat(S_IFCHR | 0o666, 2, os.makedev(TTYAUX_MAJOR, 2))
    if rel == ["dev", "tty"]:
        return _stat(S_IFCHR | 0o666, 3, os.makedev(TTYAUX_MAJOR, 0))
    if len(rel) == 3 and rel[:2] == ["dev", "pts"] and rel[2].isdigit():
        pty = _lookup(int(rel[2]))
        if pty is not None:
            return _stat(S_IFCHR | 0o620, 100 + pty.number, os.makedev(PTY_MAJOR, pty.number))
    return -ENOENT


class _StaticStat:
    """Minimal virtual stat holder for O_PATH handles on /dev/pts/ptmx and /dev/tty."""

    def __init__(self, ino, rdev):
        self._stat = _stat(S_IFCHR | 0o666, ino, rdev)

    def stat(self):
        return self._stat


PTMX_PATH = _StaticStat(2, os.makedev(TTYAUX_MAJOR, 2))
TTY_PATH = _StaticStat(3, os.makedev(TTYAUX_MAJOR, 0))


def open_path(calls, parts, flags, must_dir):
    rel = _devpts_rel(parts, calls.fs)
    if rel is None:
        return -ENOENT
    full_path = "/" + "/".join(parts)
    if rel == ["dev", "pts"]:
        if flags & linux_files.O_ACCMODE != linux_files.O_RDONLY and not flags & O_PATH:
            return -linux_files.EISDIR
        host = os.open("/var/empty", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        description = Description(host, flags & linux_files.STATUS_FLAGS, full_path, True, virtual=PTS_DIR)
        return calls.files.install(description, bool(flags & O_CLOEXEC))
    if must_dir or flags & O_DIRECTORY:
        return -ENOTDIR
    if rel in (["dev", "ptmx"], ["dev", "pts", "ptmx"]):
        if flags & O_PATH:
            host = os.open("/dev/null", os.O_RDONLY | os.O_CLOEXEC)
            description = Description(host, flags & linux_files.STATUS_FLAGS, full_path, False, virtual=PTMX_PATH)
            return calls.files.install(description, bool(flags & O_CLOEXEC))
        pty = _allocate(locked=True)
        master = Master(pty)
        host = os.open("/dev/null", os.O_RDONLY | os.O_CLOEXEC)
        description = Description(host, flags & linux_files.STATUS_FLAGS, full_path, False, anon=master)
        master.description = description
        with pty.lock:
            pty.masters.add(description)
        return calls.files.install(description, bool(flags & O_CLOEXEC))
    if rel == ["dev", "tty"]:
        if flags & O_PATH:
            host = os.open("/dev/null", os.O_RDONLY | os.O_CLOEXEC)
            description = Description(host, flags & linux_files.STATUS_FLAGS, full_path, False, virtual=TTY_PATH)
            return calls.files.install(description, bool(flags & O_CLOEXEC))
        with service.records_lock:
            group = service.groups.get(calls.call.tgid)
            pty = group.ctty if group else None
        if pty is None:
            return -ENXIO
        description = make_slave_description(pty, flags & linux_files.STATUS_FLAGS, path=full_path)
        return calls.files.install(description, bool(flags & O_CLOEXEC))
    if len(rel) == 3 and rel[:2] == ["dev", "pts"] and rel[2].isdigit():
        pty = _lookup(int(rel[2]))
        if pty is None:
            return -ENOENT
        with pty.lock:
            if pty.locked:
                return -EIO
        with service.records_lock:
            group = service.groups.get(calls.call.tgid)
        return open_slave_fd(calls.call, group, pty, flags)
    return -ENOENT


def is_devpts(description):
    return description.virtual in (PTS_DIR, PTMX_PATH) or isinstance(description.anon, (Slave, Master))
