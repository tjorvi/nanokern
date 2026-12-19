"""Reset a populated offline image after a verified small-file workload."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

root = Path(os.environ["D"]).resolve()
base = root / "base.nfs"
tool = root / "nanofs-tool"


def run(*args):
    return subprocess.check_output(args, text=True, timeout=60).strip()


def measure(row, key, fn, *args):
    start = time.monotonic_ns()
    value = fn(*args)
    row[key] = (time.monotonic_ns() - start) / 1e6
    return value


def mutate(image):
    # split starts with exclusive mkdirs, verifies all files and leaves
    # directories in place. Repeating it requires an actual reset.
    data = run(root / "nano", "--nanofs", f"{image}:/data:rw",
               root / "kernel.bin", root / "bin/load", "--", "split", "/data")
    assert [json.loads(line)["test"] for line in data.splitlines()] == ["small_write", "small_read"]


for block in range(-2, 10):
    for cow in (bool(block % 2), not bool(block % 2)):
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            image = Path(tmp) / "trial.nfs"
            row = dict(block=block, method="rollback" if cow else "reclone")
            measure(row, "clone", run, "cp", "-c", base, image)
            if cow:
                run(tool, "config", image, "--cow=on")
                checkpoint = measure(row, "checkpoint", run, tool, "checkpoint", image)
            measure(row, "mutate", mutate, image)
            if cow:
                measure(row, "reset", run, tool, "rollback", image, checkpoint)
            else:
                def replace():
                    image.unlink()
                    run("cp", "-c", base, image)
                measure(row, "reset", replace)
            measure(row, "rerun", mutate, image)
            print(json.dumps(row), flush=True)
