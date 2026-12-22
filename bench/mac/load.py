"""Randomized blocks of independently checked compute, storage and TCP trials."""
import json
import os
import random
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

import memory
import python_use

root = Path(os.environ["D"]).resolve()
binary = root / "bin/load"
output = Path(os.environ["RESULTS"])
images = {"container": "ubuntu:latest", "docker": "alpine:3.22"}
split = sys.argv[3:] == ["split"]
rng = random.Random(309)
runners = {"nano": root}  # As in run.py.
if "BEFORE" in os.environ:
    runners["before"] = Path(os.environ["BEFORE"]).resolve()


def run(runtime, workers):
    name = "nk-load-" + uuid.uuid4().hex[:12]
    # Storage is single-threaded. Measure it only with the one-worker configuration.
    disk = workers == 1
    workload = "split" if split else str(workers)
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        if runtime == "mac":
            args = [root / "mac", workload, tmp if disk else "-"]
        elif runtime in runners:
            args = [runners[runtime] / "nano", "--cpus", str(workers)]
            if disk:
                image = Path(tmp) / "data.nfs"
                subprocess.run(["cp", "-c", root / "empty.nfs", image], check=True)
                args += ["--nanofs", f"{image}:/data:rw"]
            args += [runners[runtime] / "kernel.bin", binary, "--", workload, "/data" if disk else "-"]
        else:
            args = [
                runtime, "run", "--rm", "--name", name, "--network", "none",
                "--cpus", str(workers), "-m", "2G", "-v", f"{binary.parent}:/fixture:ro",
                images[runtime], *(["/bin/sh", "-c", f'"$@" && echo MEMORY $(cat {memory.CGROUP})', "sh"] if runtime == "docker" else []),
                "/fixture/load", workload, "/" if disk else "-"
            ]
        with memory.measure(runtime) as meter, python_use.count() as (env, python):
            if runtime in runners and disk:
                meter.files = image
            with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env) as p:
                meter.watch(p.pid)
                try:
                    stdout, stderr = p.communicate(timeout=60)
                except subprocess.TimeoutExpired:
                    p.kill()
                    if runtime in images:
                        subprocess.run([runtime, "rm", "-f", name], check=False)
                    return {"error": "timeout"}
        meter.container_peak = sum(int(line[7:]) for line in stdout.splitlines() if line.startswith("MEMORY "))
        rows = [json.loads(line) for line in stdout.splitlines() if line.startswith("{")]
        expected = ["cpu", "write", "read", "small", "stream", "ping"] if disk else ["cpu", "stream", "ping"]
        if split:
            expected = ["small_write", "small_read"]
        result = {"rows": rows, "memory": meter.result()}
        if runtime in runners:
            result["python"] = python()
        if p.returncode or [r["test"] for r in rows] != expected or (not split and rows[0]["sum"] != 194567086931085):
            result["error"] = f"exit {p.returncode} " + (stdout+stderr)[-600:]
        return result


for block in range(int(sys.argv[1]), int(sys.argv[2])):
    jobs = [(r, n) for r in ("mac",*runners,"container","docker") for n in (1,4)
            if n==1 or (not split and r!="docker")]
    rng.shuffle(jobs)
    for runtime, workers in jobs:
        result = run(runtime, workers)
        with output.open("a") as f:
            print(json.dumps(dict(block=block,target=runtime,workers=workers,**result)),file=f)
        print(block, runtime, workers, result.get("error", "ok"), python_use.line(result["python"]) if "python" in result else "", flush=True)
