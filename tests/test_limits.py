"""Mirrors in the Linux extension, runner and tools must agree with limits.rs."""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src/nanolin/ext"))
import limits

with open(os.path.join(ROOT, "src/nanokern/limits.rs")) as f:
    rust = {}
    for name, value in re.findall(r"pub const (\w+): \w+ = ([\d_ *<]+);", f.read()):
        rust.setdefault(name, []).append(eval(value))

for name in ("DESCRIPTORS", "PROCESSES", "MOUNTS", "MOUNT_NAMESPACES", "EXEC_RECORD_BYTES"):
    assert rust[name] == [getattr(limits, name)], (name, rust[name], getattr(limits, name))
with open(os.path.join(ROOT, "tools/share_cpus.py")) as f:
    coordinator = f.read()
for name in ("CAPACITY_SAMPLE_MS", "CAPACITY_SAMPLES"):
    value = int(re.search(rf"^{name} = (\d+)$", coordinator, re.M).group(1))
    assert rust[name] == [value], (name, rust[name], value)
with open(os.path.join(ROOT, "src/runner/macos/Capacity.swift")) as f:
    lease = int(re.search(r"let leaseMs = (\d+)", f.read()).group(1))
assert rust["CAPACITY_LEASE_MS"] == [lease], (rust["CAPACITY_LEASE_MS"], lease)
with open(os.path.join(ROOT, "src/runner/macos/Diagnostics.swift")) as f:
    diagnostics = f.read()
    for name in ("HELLO_SAMPLE_SECONDS", "HELLO_TIMEOUT_SECONDS"):
        assert rust[name] == [int(re.search(rf"let {name} = (\d+)", diagnostics).group(1))]
with open(os.path.join(ROOT, "src/runner/macos/NanoFs.swift")) as f:
    for value, name in re.findall(r"static let \w+ = ([\d <]+) // limits::nanofs::(\w+)", f.read()):
        assert rust[name] == [eval(value)], (name, rust[name], value)
with open(os.path.join(ROOT, "src/nanostat/nanostat")) as f:
    demand = int(re.search(r"^MIN_DEMAND_NS = ([\d_]+)", f.read(), re.M).group(1))
assert rust["MIN_DEMAND_NS"] == [demand]
print("ok limits agree")
