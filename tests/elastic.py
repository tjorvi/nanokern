"""Exercise the real runner, CPU-limit protocol, service turns and launcher."""
import json
import os
from pathlib import Path
import select
import struct
import subprocess
import sys
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from share_cpus import BUILD, Guest, allocate

tmp = Path(sys.argv[1])
args = ["--cpus", "4", "--oversubscribe", BUILD / "kernel.bin", tmp / "linux-elastic"]


def line(vm, text):
    assert select.select([vm.process.stdout], [], [], 5)[0], "guest stalled"
    value = vm.process.stdout.readline().strip()
    if value != text:
        out, err = vm.process.communicate(timeout=5)
        raise AssertionError((text, value, out, err))


def finish(vm, text="elastic guest passed"):
    out, err = vm.process.communicate(timeout=8)
    assert vm.process.returncode == 0 and out.strip() == text, (vm.process.returncode, out, err)


def change(vm, width):
    limit, owners, _ = vm.request(width, timeout=.5)
    assert limit == width and owners >> width == 0, (width, limit, owners)


def expect(vm, width, running, queued):
    deadline = time.monotonic() + .5
    while True:
        sample = vm.request(timeout=.5)
        if sample == (width, running, queued):
            return
        assert time.monotonic() < deadline, (width, running, queued, sample)
        time.sleep(.002)


def busy():
    with Guest([*args, "--", "3800"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as vm:
        line(vm, "running")
        expect(vm, 4, 15, 0)
        for width in [5, 255]:
            try:
                vm.request(width, timeout=.5)
            except ValueError:
                continue
            raise AssertionError("accepted out-of-range limit")
        # Tag zero belongs to the runner, which uses it to restore full width.
        vm.control.send(struct.pack("<I", 1))
        assert vm.control.recv(8) == bytes(8)
        # Wrong packet sizes, including a valid-looking prefix, have no effect.
        for bad in [b"\x01", b"\x01\x01\0\0extra"]:
            vm.control.send(bad)
        expect(vm, 4, 15, 0)
        for width in [1, 3, 2, 4, 2, 1]:
            change(vm, width)
            expect(vm, width, (1 << width) - 1, 4-width)
        # Polling should retain the lease even after the first second.
        for _ in range(12):
            time.sleep(.1)
            expect(vm, 1, 1, 3)
        # If the coordinator stops, the runner must recover by itself.
        time.sleep(1.4)
        expect(vm, 4, 15, 0)
        finish(vm)


def lifecycle():
    path = tmp / "elastic.jsonl"
    with patch.dict(os.environ, {"NANO_METRICS": str(path)}), Guest(
            args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as vm:
        i = 0
        while not select.select([vm.process.stdout], [], [], .001)[0]:
            change(vm, (1, 4, 3, 2)[i % 4])
            i += 1
            assert i < 3000
        line(vm, "sleeping")
        assert i > 0
        # All threads are asleep, including CPU 0. Changing the limit
        # must preserve the last timer, and queries need no work in EL1.
        for width in [1, 4, 2, 1]:
            change(vm, width)
            expect(vm, width, 0, 0)
        finish(vm)
    regions = json.loads(path.read_text().splitlines()[-1])["regions"]
    stats = {r["owner"]: {e["name"]: e for e in r["entries"]} for r in regions}
    calls = stats["kernel.calls"]["getrandom"]["count"]
    assert stats["supervisor"]["serve.278"]["count"] > calls > 0


def one_cpu():
    # Multiple clients sharing the supervisor must still let the thread
    # that will cancel them run. Exercise the normal uncontrolled runner.
    result = subprocess.run([BUILD / "nano", BUILD / "kernel.bin",
                             tmp / "linux-elastic", "--", "single"],
                            capture_output=True, text=True, timeout=8)
    assert result.returncode == 0 and result.stdout.strip() == "elastic guest passed", result


def registers():
    with Guest([*args[:-1], tmp / "linux-fp-smp"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as vm:
        change(vm, 1)
        for width in [4, 2, 3, 1] * 10:
            if vm.process.poll() is not None:
                break
            try:
                change(vm, width)
            except OSError:
                # Exit can race the last datagram.
                vm.process.wait(timeout=.5)
                break
            time.sleep(.001)
        finish(vm, "fp state kept")


def invalid_control():
    # Reject descriptor mistakes before an application can run.
    bad = subprocess.run([BUILD / "nano", *args], stdin=subprocess.DEVNULL,
                         capture_output=True, text=True, timeout=5,
                         env=dict(os.environ, NANO_CAPACITY_FD="0"))
    assert bad.returncode != 0 and "connected local datagram socket" in bad.stderr, bad
    bad = subprocess.run(["./tools/share-cpus", "1", *args, ":::", *args],
                         capture_output=True, text=True, timeout=5)
    assert bad.returncode == 2 and "at least one CPU per VM" in bad.stderr, bad


def group():
    assert allocate(8, [6, 6], [6, 6]) == [4, 4]
    assert allocate(8, [6, 6], [3, 6]) == [3, 5]
    assert allocate(8, [6, 6], [0, 6]) == [6, 6]
    assert allocate(8, [1, 6, 6], [1, 8, 8]) == [1, 4, 3]
    pair = subprocess.run(["./tools/share-cpus", "--verbose", "4",
                           *args, "--", "1100", ":::", *args, "--", "450"],
                          capture_output=True, text=True, timeout=10)
    assert pair.returncode == 0 and pair.stdout.count("elastic guest passed") == 2, pair
    assert pair.stderr.count("active limit 4 -> 2") >= 2, pair.stderr
    assert "active limit 2 -> 4" in pair.stderr, pair.stderr


invalid_control()
busy()
lifecycle()
one_cpu()
registers()
group()
print("elastic scheduling passed")
