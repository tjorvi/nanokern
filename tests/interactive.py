"""Exercise the actual interactive launcher, including terminal restoration."""
import os
import pty
import select
import signal
import tempfile
import termios
import time
from pathlib import Path


class Shell:
    def __init__(self, master):
        self.master = master
        self.pending = b""

    def send(self, text):
        os.write(self.master, text.encode())

    def expect(self, text, timeout=15):
        deadline = time.monotonic() + timeout
        while text not in self.pending:
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([self.master], [], [], left)[0]:
                raise AssertionError((text, self.pending[-500:]))
            chunk = os.read(self.master, 8192)
            if not chunk:
                raise AssertionError(("unexpected EOF", self.pending[-500:]))
            self.pending += chunk
            if os.getenv("DEBUG_TTY"): print(repr(chunk), flush=True)
        before, _, self.pending = self.pending.partition(text)
        assert b"E1286:" not in before and b"no job control" not in before, before[-500:]

    def prompt(self):
        self.expect(b"# ")


def exercise(shell, path):
    shell.prompt()
    termios.tcsetwinsize(shell.master, (31, 97))
    shell.send("stty size < /dev/tty\r")
    shell.expect(b"31 97\r\n")
    shell.prompt()
    shell.send(f"vim -Nu NONE -i NONE -n {path}.c\r")
    shell.expect(b"[New]")
    shell.send('i#include <stdio.h>\rint main(void) { puts("RUNNING"); getchar(); puts("FINISHED"); }\x1b:wq\r')
    shell.expect(b"written")
    shell.prompt()
    shell.send(f"gcc {path}.c -o {path} && {path}\r")
    shell.expect(b"RUNNING\r\n", 30)
    shell.send("\x1a")
    shell.expect(b"Stopped")
    shell.prompt()
    shell.send("fg\r")
    shell.expect(path.encode())
    shell.send("\r")
    shell.expect(b"FINISHED\r\n")
    shell.prompt()
    shell.send("cat &\r")
    time.sleep(.2)
    shell.prompt()
    shell.send("jobs\r")
    shell.expect(b"Stopped")
    shell.prompt()
    shell.send("fg\r")
    shell.expect(b"cat\r\n")
    shell.send("readable\r")
    shell.expect(b"readable\r\n")
    shell.expect(b"readable\r\n")
    shell.send("\x03")
    shell.prompt()
    shell.send("seq 100 | less\r")
    shell.expect(b"20\r\n")
    shell.send("q")
    shell.prompt()
    shell.send("exit 17\r")
    shell.expect(b"back in kernel")


root = Path(os.environ.get("BUILD_DIR", "build")) / "interactive"
with tempfile.TemporaryDirectory(dir=root / "tmp") as directory:
    pid, master = pty.fork()
    if pid == 0:
        os.environ.update(TERM="xterm", NANO_ROOT=str(root))
        os.execv("./examples/interactive", ["./examples/interactive"])
    try:
        termios.tcsetwinsize(master, (24, 80))
        exercise(Shell(master), f"/tmp/{Path(directory).name}/probe")
        _, status = os.waitpid(pid, 0)
        assert os.waitstatus_to_exitcode(status) == 17, status
        assert termios.tcgetattr(master)[3] & termios.ICANON
    except BaseException:
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        raise
    finally:
        os.close(master)
print("interactive checks passed")
