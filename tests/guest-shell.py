"""Drive an interactive guest via a real PTY, including input after idle."""
import os
import pty
import select
import shlex
import subprocess
import sys
import termios
import time

master, slave = pty.openpty()
termios.tcsetwinsize(slave, (24, 80))
saved = termios.tcgetattr(slave)
vm = subprocess.Popen(sys.argv[1:], stdin=slave, stdout=slave, stderr=slave, process_group=0)
output = bytearray()


def expect(marker):
    end = time.monotonic() + 10
    while marker not in output:
        if not select.select([master], [], [], max(0, end - time.monotonic()))[0]:
            raise AssertionError((marker, bytes(output), vm.poll()))
        output.extend(os.read(master, 4096))
    del output[:output.index(marker) + len(marker)]


def guest_python(source):
    command = "python3 -c " + shlex.quote(f"exec({source!r})")
    os.write(master, command.encode() + b"\r")


try:
    expect(b"# ")
    os.write(master, b'ps | grep /bin/bash; test -t 0 && echo live >/dev/tty; echo quiet >/dev/null\r')
    expect(b"/bin/bash --noprofile")
    expect(b"live\r\n")
    expect(b"# ")
    time.sleep(0.2)
    os.write(master, b'test -t 0 && echo guest > /tmp/in; cat /tmp/in | tr a-z A-Z\r')
    expect(b"GUEST\r\n")
    expect(b"# ")
    guest_python("""
import os, signal, termios, time
assert termios.tcgetwinsize(0) == (24, 80)
termios.tcsetwinsize(0, (25, 81))
assert termios.tcgetwinsize(0) == (25, 81)
seen = []
signal.signal(signal.SIGWINCH, lambda *_: seen.append(termios.tcgetwinsize(0)))
print("watching", os.getpid(), flush=True)
while not seen:
    time.sleep(0.05)
print("resized", seen[0])
""")
    expect(b"watching ")
    termios.tcsetwinsize(slave, (37, 105))
    expect(b"resized (37, 105)")
    expect(b"# ")
    guest_python("""
import errno, os, signal, termios, time
attrs = termios.tcgetattr(0)
attrs[3] |= termios.TOSTOP
termios.tcsetattr(0, termios.TCSANOW, attrs)
pid = os.fork()
if not pid:
    os.readv(0, [bytearray(1)])
    os._exit(1)
# Move an already waiting reader to the background.
time.sleep(0.1)
os.setpgid(pid, pid)
status = os.waitpid(pid, os.WUNTRACED)[1]
assert os.WSTOPSIG(status) == signal.SIGTTIN
os.kill(pid, signal.SIGKILL)
os.waitpid(pid, 0)
pid = os.fork()
if not pid:
    os.setpgid(0, 0)
    signal.signal(signal.SIGTTIN, signal.SIG_IGN)
    try:
        os.read(0, 1)
        os._exit(2)
    except OSError as e:
        assert e.errno == errno.EIO
    signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTTOU})
    os.write(1, b"allowed ")
    signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGTTOU})
    os.write(1, b"unblocked ")
    os._exit(3)
status = os.waitpid(pid, os.WUNTRACED)[1]
assert os.WSTOPSIG(status) == signal.SIGTTOU
attrs[3] &= ~termios.TOSTOP
termios.tcsetattr(0, termios.TCSANOW, attrs)
os.kill(pid, signal.SIGCONT)
assert os.waitpid(pid, 0) == (pid, 3 << 8)
# Terminal mode changes require SIGTTOU even with TOSTOP off.
pid = os.fork()
if not pid:
    os.setpgid(0, 0)
    termios.tcsetattr(0, termios.TCSANOW, attrs)
    os._exit(4)
status = os.waitpid(pid, os.WUNTRACED)[1]
assert os.WSTOPSIG(status) == signal.SIGTTOU
os.kill(pid, signal.SIGKILL)
os.waitpid(pid, 0)
print("access", "passed")
""")
    expect(b"allowed unblocked access passed")
    expect(b"# ")
    # A shell on a terminal of its own inside this one, as script(1) runs it.
    os.write(master, b"python3 -c 'import pty; pty.spawn([\"/bin/bash\", \"--norc\", \"--noprofile\"])'\r")
    expect(b"# ")
    os.write(master, b"cat < <(echo from-$((1+1))); readlink /proc/self/fd/0; sleep 60\r")
    expect(b"from-2\r")
    expect(b"/dev/pts/0\r")
    time.sleep(0.2)
    os.write(master, b"\x03")
    expect(b"# ")
    os.write(master, b"echo inner=$?; exit\r")
    expect(b"inner=130\r")
    expect(b"# ")
    os.write(master, b"echo logged > /dev/kmsg; dmesg | tail -n 1; echo host > /proc/sys/kernel/hostname; uname -n\r")
    expect(b"] logged\r\n")
    expect(b"host\r\n")
    expect(b"# ")
    os.write(master, b"cat &\r")
    expect(b"# ")
    time.sleep(0.2)
    os.write(master, b"jobs\r")
    expect(b"Stopped")
    expect(b"# ")
    os.write(master, b"fg\r")
    expect(b"cat\r\n")
    time.sleep(0.2)
    os.write(master, b"\x04")
    expect(b"# ")
    os.write(master, b'sleep 60 | cat\r')
    expect(b"sleep 60")
    time.sleep(0.3)
    os.write(master, b"\x1a")
    expect(b"Stopped")
    expect(b"# ")
    os.write(master, b"bg\r")
    expect(b"sleep 60 | cat &")
    expect(b"# ")
    os.write(master, b"jobs\r")
    expect(b"Running")
    expect(b"# ")
    os.write(master, b"fg\r")
    expect(b"sleep 60")
    time.sleep(0.2)
    os.write(master, b"\x03")
    expect(b"# ")
    os.write(master, b'echo status=$?; exit 23\r')
    expect(b"status=130")
    end = time.monotonic() + 5
    while vm.poll() is None and time.monotonic() < end and select.select([master], [], [], 0.5)[0]:
        output.extend(os.read(master, 4096))
    assert vm.wait(timeout=5) == 23, output
    assert termios.tcgetattr(slave) == saved
finally:
    if vm.poll() is None:
        os.killpg(vm.pid, 9)
        vm.wait()
    os.close(slave)
    os.close(master)
