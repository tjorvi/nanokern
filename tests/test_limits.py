"""limits.py repeats some of limits.rs; the two must agree."""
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
print("ok limits agree")
