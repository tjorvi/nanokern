# Alpine's CPython with no host service (tests/processes): the standard
# library, extension modules and their libraries come from a guest volume,
# and this exercises files on a guest tmpfs, threads, sleeps, random bytes,
# the wall clock, and pipes, socketpairs and epoll under asyncio.
import asyncio
import datetime
import hashlib
import json
import os
import socket
import sqlite3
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
print("python checks passed")
