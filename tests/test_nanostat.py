"""Check the report used by nanostat, --from and --watch."""
import io
from pathlib import Path
import runpy

report = runpy.run_path(str(Path(__file__).resolve().parents[1] / "src/nanostat/nanostat"))["report"]


def sample(seconds, demand, running, threads, pid=42):
    return dict(seconds=seconds, regions=[], host_cpu=dict(
        pid=pid, runnable_ns=demand, running_ns=running, vcpu_ns=threads))


def render(new, old=None):
    out = io.StringIO()
    report(new, old, out=out)
    return " ".join(out.getvalue().split())


first = sample(1, 1_000_000_000, 1_000_000_000, {"0": 800_000_000})
last = sample(3, 5_000_000_000, 4_000_000_000, {"0": 2_000_000_000, "1": 1_800_000_000})
window = render(last, first)
assert "runner PID 42" in window and "requested 2.00 cores" in window, window
assert "received 1.50 cores" in window and "25.0% (1.000 CPU-seconds waiting)" in window
assert "vCPU 0 received 1.200 s (60.0% of one core)" in window
assert "vCPU 1" not in window  # No starting sample for this thread.
assert "host contention 20.0%" in render(last)
assert "vCPU 1 received 1.800 s" in render(last)
assert "host contention 0.0%" in render(sample(1, 990_000_000, 1_000_000_000, {}))
assert "host contention n/a" in render(sample(1, 0, 0, {}))
assert "host contention n/a" in render(sample(1, 500_000, 300_000, {}))
legacy = dict(seconds=1, regions=[])
assert "host CPU" not in render(legacy)
assert "host CPU" not in render(last, legacy)
assert "host CPU" not in render(last, last)
assert "host CPU" not in render(last, sample(1, 0, 0, {}, pid=99))
assert "host CPU" not in render(sample(2, 1, 1, {}), first)


def histogram(name, count, total, unit="ticks"):
    return dict(name=name, kind="histogram", unit=unit, count=count, total=total, max=total, buckets=[0, count])


def counted(*rows, host=0):
    runner = dict(owner="runner", hz=1_000_000_000, entries=[dict(name="python.host", kind="counter", unit="events", value=host)])
    return dict(seconds=2, regions=[runner, dict(owner="supervisor", hz=1000, entries=list(rows))])


# A runner that does not count must not read as a run without Python.
assert "python: not counted" in render(legacy)
assert "python: not touched" in render(counted(histogram("serve.64", 3, 30)))
assert "python: 0 turns" in render(counted(host=7)) and "7 calls to the host's" in render(counted(host=7))
early = counted(histogram("python.all", 2, 20), histogram("python.start", 1, 40), histogram("python.call.135", 2, 20))
late = counted(histogram("python.all", 12, 220), histogram("python.start", 1, 40), histogram("python.queue", 10, 5),
               histogram("python.call.135", 8, 100), histogram("python.pass.72", 4, 120))
text = render(late)
assert "python: 12 turns, 220 ms busy, 5 ms queued, 40 ms to start (pass.pselect6 4, call.rt_sigprocmask 8)" in text, text
assert "busy 11.0% of the time" in text and text.count("python.call.rt_sigprocmask") == 1, text
assert "python: 10 turns, 200 ms busy, 5 ms queued, 0 ms to start" in render(late, early)
print("nanostat checks passed")
