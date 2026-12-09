"""One controlling terminal backed by the interactive runner's private pty."""
import fcntl
import os
import signal
import struct
import termios
import threading

from linux_files import EFAULT, EINVAL, EIO, ENOTTY, EPERM

TCGETS, TCSETS, TCSETSW, TCSETSF = 0x5401, 0x5402, 0x5403, 0x5404
TIOCGPGRP, TIOCSPGRP, TIOCGSID = 0x540f, 0x5410, 0x5429
TIOCGWINSZ, TIOCSWINSZ = 0x5413, 0x5414
SIGTTIN, SIGTTOU = 21, 22

# Linux arm64 termios differs from Darwin in flag values, control character
# indexes, and the size of tcflag_t. Leave unmapped host flags alone.
ATTR = struct.Struct("<IIIIB19s")
FLAGS = [
    "IGNBRK BRKINT IGNPAR PARMRK INPCK ISTRIP INLCR IGNCR ICRNL - IXON IXANY IXOFF IMAXBEL IUTF8",
    "OPOST - ONLCR OCRNL ONOCR ONLRET",
    "- - - - - - CSTOPB CREAD PARENB PARODD HUPCL CLOCAL",
    "ISIG ICANON - ECHO ECHOE ECHOK ECHONL NOFLSH TOSTOP ECHOCTL ECHOPRT ECHOKE - FLUSHO PENDIN IEXTEN",
]
BITS = [[(1 << i, getattr(termios, name, 0)) for i, name in enumerate(row.split())]
        for row in FLAGS]
CC = "VINTR VQUIT VERASE VKILL VEOF VTIME VMIN - VSTART VSTOP VSUSP VEOL VREPRINT VDISCARD VWERASE VLNEXT VEOL2"
CHARS = [(i, getattr(termios, name)) for i, name in enumerate(CC.split()) if hasattr(termios, name)]
HOST_SIGNALS = {signal.SIGINT: 2, signal.SIGQUIT: 3, signal.SIGTSTP: 20, signal.SIGWINCH: 28}


class Terminal:
    def __init__(self, service, fd):
        self.service, self.fd = service, fd
        self.sid = self.foreground = 1
        # The service owns the inner tty. Its line discipline generates
        # signals for us, never for the VM runner or the outer shell.
        signal.signal(signal.SIGTTOU, signal.SIG_IGN)
        if os.getpgrp() != os.getpid():
            os.setpgid(0, 0)
        os.tcsetpgrp(fd, os.getpgrp())
        reader, writer = os.pipe()
        os.set_blocking(writer, False)
        signal.set_wakeup_fd(writer)
        for sig in HOST_SIGNALS:
            signal.signal(sig, lambda *_: None)
        signal.pthread_sigmask(signal.SIG_UNBLOCK, HOST_SIGNALS)
        threading.Thread(target=self.listen, args=(reader,), daemon=True).start()

    def listen(self, reader):
        while data := os.read(reader, 128):
            for native in data:
                if native in HOST_SIGNALS:
                    self.send(self.foreground, HOST_SIGNALS[native])

    def send(self, pgid, sig):
        s = self.service
        actions = []
        with s.records_lock:
            for group in s.groups.values():
                if group.sid == self.sid and group.pgid == pgid:
                    actions += s.send_group(group, sig, s.siginfo(sig, 128, 0, 0))
        s.run(actions)

    def controls(self, call):
        with self.service.records_lock:
            group = self.service.groups.get(call.tgid)
            return group and group.sid == self.sid

    def check_io(self, call, reading):
        if not reading and not termios.tcgetattr(self.fd)[3] & termios.TOSTOP:
            return 0
        return self.background(call, SIGTTIN if reading else SIGTTOU)

    def background(self, call, sig):
        s = self.service
        with s.records_lock:
            thread = s.threads.get(call.tid)
            if not thread or thread.group.sid != self.sid or thread.group.pgid == self.foreground:
                return 0
            if thread.signals.mask & s.bit(sig) or s.ignored(thread.group, sig):
                return -EIO if sig == SIGTTIN else 0
            pgid = thread.group.pgid
        self.send(pgid, sig)
        return -s.ERESTARTSYS

    def ioctl(self, call, request, arg):
        s = self.service

        def put(data):
            return 0 if s.memory.write(call.root, arg, data) else -EFAULT

        if request in (TCSETS, TCSETSW, TCSETSF, TIOCSPGRP):
            result = self.background(call, SIGTTOU)
            if result:
                return result
        if request in (TIOCGPGRP, TIOCSPGRP, TIOCGSID):
            with s.records_lock:
                group = s.groups.get(call.tgid)
                if not group or group.sid != self.sid:
                    return -ENOTTY
                if request != TIOCSPGRP:
                    return put(struct.pack("<i", self.sid if request == TIOCGSID else self.foreground))
                data = s.memory.read(call.root, arg, 4)
                if data is None:
                    return -EFAULT
                pgid, = struct.unpack("<i", data)
                if pgid < 0:
                    return -EINVAL
                if not any(g.sid == self.sid and g.pgid == pgid for g in s.groups.values()):
                    return -EPERM
                self.foreground = pgid
                return 0
        if request == TIOCGWINSZ:
            return put(fcntl.ioctl(self.fd, termios.TIOCGWINSZ, bytes(8)))
        if request == TIOCSWINSZ:
            data = s.memory.read(call.root, arg, 8)
            if data is None:
                return -EFAULT
            fcntl.ioctl(self.fd, termios.TIOCSWINSZ, data)
            return 0
        if request not in (TCGETS, TCSETS, TCSETSW, TCSETSF):
            return -ENOTTY
        attrs = termios.tcgetattr(self.fd)
        if request == TCGETS:
            flags = [sum(bit for bit, native in row if attrs[i] & native) for i, row in enumerate(BITS)]
            flags[2] |= 0x3f  # CS8, B38400
            cc = bytearray(19)
            for i, index in CHARS:
                value = attrs[6][index]
                value = value if isinstance(value, int) else value[0]
                cc[i] = 0 if value == 255 and i not in (5, 6) else value
            return put(ATTR.pack(*flags, 0, cc))
        data = s.memory.read(call.root, arg, ATTR.size)
        if data is None:
            return -EFAULT
        flags = ATTR.unpack(data)
        for i, row in enumerate(BITS):
            for bit, native in row:
                attrs[i] = attrs[i] | native if flags[i] & bit else attrs[i] & ~native
        for i, index in CHARS:
            value = flags[5][i]
            attrs[6][index] = bytes([value if value or i in (5, 6) else 255])
        when = (termios.TCSANOW, termios.TCSADRAIN, termios.TCSAFLUSH)[request - TCSETS]
        termios.tcsetattr(self.fd, when, attrs)
        return 0
