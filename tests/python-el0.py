# Alpine's CPython with no host service (tests/processes): the standard
# library, extension modules and their libraries come from a guest volume,
# and this exercises files on a guest tmpfs, threads, sleeps, random bytes,
# the wall clock, pipes, socketpairs and epoll under asyncio, fork,
# subprocess and asyncio's subprocesses, and signals: handlers, timeouts
# and kills, SIGPIPE in a pipeline, and process groups.
import asyncio
import datetime
import hashlib
import json
import os
import select
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import zlib

print(sys.version_info[:2] >= (3, 12), os.getcwd())
print(json.dumps({"a": [1, 2, {"b": None}]}, sort_keys=True))
with tempfile.TemporaryDirectory() as d:
    path = os.path.join(d, "f")
    with open(path, "w") as f:
        f.write("hello\n" * 3000)
    with open(path) as f:
        print(f.read().count("hello"), os.stat(path).st_size, os.listdir(d))
squares = []
threads = [threading.Thread(target=lambda i=i: squares.append(i * i)) for i in range(4)]
for t in threads:
    t.start()
for t in threads:
    t.join()
print(sorted(squares), hashlib.sha256(b"x").hexdigest()[:12])
start = time.monotonic()
time.sleep(0.02)
event = threading.Event()
print(event.wait(0.02), time.monotonic() - start >= 0.04)
print(len(set(os.urandom(16) for _ in range(8))), datetime.datetime.now().year >= 2025)
db = sqlite3.connect(":memory:")
db.execute("create table t(x)")
db.execute("insert into t values (42)")
print(db.execute("select x from t").fetchone(), len(zlib.compress(b"a" * 1000)))
read_end, write_end = os.pipe()
os.write(write_end, b"through a pipe")
print(os.read(read_end, 100))


async def produce(queue):
    for i in range(3):
        await queue.put(i)
        await asyncio.sleep(0.001)
    await queue.put(None)


async def main():
    queue = asyncio.Queue()
    asyncio.create_task(produce(queue))
    items = []
    while (item := await queue.get()) is not None:
        items.append(item)
    done = await asyncio.get_running_loop().run_in_executor(None, lambda: time.sleep(0.01) or "executor")
    ours, theirs = socket.socketpair()
    reader, _ = await asyncio.open_connection(sock=ours)
    theirs.sendall(b"a line\n")
    return items, done, await reader.readline()


print(asyncio.run(main()))

# Processes: fork and wait, subprocess with pipes, another interpreter,
# and BusyBox's shell.
pid = os.fork()
if pid == 0:
    os._exit(3)
print("forked", os.waitpid(pid, 0) == (pid, 3 << 8))
child = subprocess.run([sys.executable, "-c", "import os; print(os.getppid())"], capture_output=True, text=True)
print("interpreter", child.returncode, child.stdout.strip() == str(os.getpid()))
shell = subprocess.run("echo from sh; exit 4", shell=True, capture_output=True, text=True)
print("shell", shell.returncode, shell.stdout.strip())


async def spawn():
    process = await asyncio.create_subprocess_exec("/bin/busybox", "cat", stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    out, _ = await process.communicate(b"through asyncio")
    return out, await process.wait()


print(asyncio.run(spawn()))

# Signals: a Python handler, a timeout that kills its child, kill and
# terminate, a pipeline whose writer dies of SIGPIPE, and a process group.
caught = []
signal.signal(signal.SIGUSR1, lambda number, frame: caught.append(number))
os.kill(os.getpid(), signal.SIGUSR1)
signal.raise_signal(signal.SIGUSR1)
print("handled", caught == [signal.SIGUSR1] * 2)
try:
    subprocess.run(["/bin/busybox", "sleep", "10"], timeout=0.2)
    print("timeout missed")
except subprocess.TimeoutExpired:
    print("timeout", True)
sleeper = subprocess.Popen(["/bin/busybox", "sleep", "10"])
sleeper.kill()
terminated = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(10)"])
time.sleep(0.2)
terminated.terminate()
print("killed", sleeper.wait(), terminated.wait())
writer = subprocess.Popen(["/bin/busybox", "yes"], stdout=subprocess.PIPE)
writer.stdout.read(10)
writer.stdout.close()
pipeline = subprocess.run("/bin/busybox yes | /bin/busybox head -n 2", shell=True, capture_output=True, text=True)
print("pipe", writer.wait(), pipeline.stdout.split())
group = subprocess.Popen(["/bin/busybox", "sh", "-c", "/bin/busybox sleep 10 | /bin/busybox sleep 10"],
                         start_new_session=True)
time.sleep(0.2)
os.killpg(group.pid, signal.SIGTERM)
print("group", os.getpgid(group.pid) == group.pid, group.wait())
# Exercise both supervisor waits and the same waits under guest Python.
# A blocked SIGCONT still resumes the child. WNOWAIT leaves the event for
# waitpid, and neither transition consumes the final exit status.
reader, writer = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(reader)
    signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGCONT})
    os.kill(os.getpid(), signal.SIGSTOP)
    os.write(writer, b"resumed")
    while True:
        signal.pause()
os.close(writer)
event = os.waitid(os.P_PID, pid, os.WSTOPPED | os.WNOWAIT)
assert (event.si_pid, event.si_code, event.si_status) == (pid, os.CLD_STOPPED, signal.SIGSTOP)
assert os.waitpid(pid, os.WUNTRACED) == (pid, signal.SIGSTOP << 8 | 0x7f)
assert os.waitpid(pid, os.WUNTRACED | os.WNOHANG) == (0, 0)
assert not select.select([reader], [], [], 0.02)[0]
os.kill(pid, signal.SIGCONT)
assert os.read(reader, 7) == b"resumed"
os.close(reader)
event = os.waitid(os.P_PID, pid, os.WCONTINUED | os.WNOWAIT)
assert (event.si_pid, event.si_code, event.si_status) == (pid, os.CLD_CONTINUED, signal.SIGCONT)
assert os.waitpid(pid, os.WCONTINUED) == (pid, 0xffff)
os.kill(pid, signal.SIGSTOP)
assert os.WIFSTOPPED(os.waitpid(pid, os.WUNTRACED)[1])
os.kill(pid, signal.SIGKILL)
assert os.waitpid(pid, 0) == (pid, signal.SIGKILL)
print("python checks passed")
