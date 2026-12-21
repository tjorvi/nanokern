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
print("nanostat host CPU checks passed")
