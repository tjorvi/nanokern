"""Drive an interactive guest via a real PTY, including input after idle."""
import os
import pty
import select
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


try:
    expect(b"# ")
    time.sleep(0.2)
    os.write(master, b'test -t 0 && echo guest > /tmp/in; cat /tmp/in | tr a-z A-Z\r')
    expect(b"GUEST\r\n")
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
