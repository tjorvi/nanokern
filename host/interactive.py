"""Run nano on a private pty. The guest never changes the outer tty's settings."""
import errno
import os
import pty
import select
import signal
import sys
import termios
import tty


def copy(source, target):
    try:
        data = os.read(source, 8192)
    except OSError as error:
        if error.errno != errno.EIO:
            raise
        return False
    if not data:
        return False
    while data:
        data = data[os.write(target, data):]
    return True


saved = termios.tcgetattr(0)
pid, master = pty.fork()
if not pid:
    os.environ["NANO_TTY"] = "1"
    os.execv(sys.argv[1], sys.argv[1:])


def resize(*_):
    termios.tcsetwinsize(master, termios.tcgetwinsize(0))


try:
    signal.signal(signal.SIGWINCH, resize)
    resize()
    tty.setraw(0)
    while True:
        ready = select.select([master, 0], [], [])[0]
        if master in ready and not copy(master, 1):
            break
        if 0 in ready and not copy(0, master):
            break
finally:
    signal.signal(signal.SIGWINCH, signal.SIG_DFL)
    termios.tcsetattr(0, termios.TCSADRAIN, saved)
    os.close(master)
sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
