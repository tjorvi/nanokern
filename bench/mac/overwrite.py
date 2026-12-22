"""Isolate first overwrite after CoW from provisioning, reads and reset."""
import json, os, random, subprocess, tempfile
from pathlib import Path

import python_use

root = Path(os.environ["D"]).resolve()
tool = root / "nanofs-tool"
rng = random.Random(421)
touched = []


def run(*args, env=None):
    p = subprocess.run(args, capture_output=True, text=True, timeout=60, env=env)
    if p.returncode:
        raise RuntimeError((args, p.returncode, p.stdout, p.stderr))
    return p.stdout.strip()


def flush(path):
    with path.open("r+b") as f:
        os.fsync(f.fileno())


def workload(path, native, stage):
    if native:
        return run(root / "overwrite-mac", path, str(stage))
    mode = "ro" if stage < 0 else "rw"
    with python_use.count() as (env, python):
        out = run(root / "nano", "--nanofs", f"{path}:/data:{mode}", root / "kernel.bin",
                  root / "overwrite", "--", "/data/file", str(stage), env=env)
        touched.append(python())
    return out


def trial(method, directory):
    native = method.startswith("native")
    source = directory / "base"
    # Rebuild independently. Cloning a template here would give every arm
    # an extra layer of APFS copy-on-write.
    if not native:
        run("python3", "src/nanofs/pack.py", "create", source, "1")
    workload(source, native, 0)
    flush(source)
    active = source
    if method.endswith("clone"):
        active = directory / "clone"
        run("cp", "-c", source, active)
    if method == "checkpoint":
        run(tool, "config", active, "--cow=on")
        checkpoint = run(tool, "checkpoint", active)
    flush(active)
    rows = []
    for stage in (1, 2):
        rows.append(json.loads(workload(active, native, stage)))
        flush(active)
    if method == "checkpoint":
        run(tool, "rollback", active, checkpoint)
    if method.endswith("clone") or method == "checkpoint":
        workload(source, native, -1)
    return rows


for block in range(-2, 10):
    jobs = ["plain", "clone", "checkpoint", "native", "native-clone"]
    rng.shuffle(jobs)
    for method in jobs:
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            touched.clear()
            first, repeat = trial(method, Path(tmp))
            use = {"target": "nano", "python": touched[-1]} if touched else {}
            print(json.dumps(dict(block=block, method=method, first=first, repeat=repeat, **use)), flush=True)
