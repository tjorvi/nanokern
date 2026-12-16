# Processes that never wait beside ones that do, with no host service: the
# ones that wait stay quick, and neither kind starves the other. The bounds
# are loose; a single first-in, first-out queue misses them many times over.
import os
import signal
import subprocess
import time


def start(work):
    pid = os.fork()
    if pid == 0:
        try:
            work()
        finally:
            os._exit(0)
    return pid


def spin():
    while True:
        pass


def stop(pids):
    for pid in pids:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)


def quick():
    busy = [start(spin) for _ in range(2)]
    time.sleep(0.1)
    request, ask = os.pipe()
    answer, reply = os.pipe()

    def echo():
        os.close(ask)
        while os.read(request, 1):
            os.write(reply, b"x")

    peer = start(echo)
    begin = time.perf_counter()
    for _ in range(100):
        os.write(ask, b"x")
        os.read(answer, 1)
    trip = (time.perf_counter() - begin) / 100
    assert trip < 0.005, f"pipe round trip {trip * 1000:.1f} ms"
    stop([peer])

    late = []
    for _ in range(50):
        begin = time.perf_counter()
        time.sleep(0.002)
        late.append(time.perf_counter() - begin - 0.002)
    assert sorted(late)[25] < 0.005, late

    begin = time.perf_counter()
    for _ in range(3):
        subprocess.run(["/bin/busybox", "true"], check=True)
    child = (time.perf_counter() - begin) / 3
    assert child < 0.3, f"child took {child * 1000:.0f} ms"
    stop(busy)


def shares(*loops):
    """What each loop gets done in the same half second."""
    begin = time.perf_counter() + 0.1
    ends = []
    pids = []
    for loop in loops:
        out, into = os.pipe()

        def work():
            count = 0
            while time.perf_counter() < begin:
                pass
            while time.perf_counter() < begin + 0.5:
                loop()
                count += 1
            os.write(into, str(count).encode())

        pids.append(start(work))
        os.close(into)
        ends.append(out)
    counts = [int(os.read(end, 32)) for end in ends]
    for pid, end in zip(pids, ends):
        os.waitpid(pid, 0)
        os.close(end)
    return counts


def count():
    pass


def fork():
    os.waitpid(start(count), 0)


def fair():
    file = os.open("/usr/bin/python3.12", os.O_RDONLY)

    def read():
        os.pread(file, 65536, 0)

    for loop, others in (count, 3), (read, 4), (fork, 4):
        alone = shares(count)[0], shares(loop)[0]
        got = shares(count, *[loop] * others)
        busy, rest = got[0] / alone[0], sum(got[1:]) / alone[1]
        assert busy > 0.08 and rest > 0.2, (loop.__name__, alone, got)
    os.close(file)


quick()
fair()
print("busy checks passed")
