"""Invoke via mise exec uv -- uv run --no-project --offline bench/mac/run.py."""

import json, os, random, shutil, subprocess as sp, sys, time, uuid
from pathlib import Path
from contextlib import contextmanager

import memory
import python_use

D = Path(os.environ["D"]).resolve()
tag = (D / "tag").read_text().strip()
out = Path(os.environ["RESULTS"])
clock = time.monotonic
rng = random.Random(195)
# Runners and kernels of nanokern to measure. Set BEFORE to the build directory
# of another version to compare it as the target "before".
runners = {"nano": D}
if "BEFORE" in os.environ:
    runners["before"] = Path(os.environ["BEFORE"]).resolve()


def call(*args):
    sp.run(args, check=True, timeout=60)


def record(**data):
    with out.open("a") as f:
        print(json.dumps(data), file=f)


@contextmanager
def coord(image, directory, port=20591, mount=True):
    sock = directory / "sock"
    mnt = directory / "mnt"
    mnt.mkdir()
    with sp.Popen(
        [D / "nanofs-coord-bin", image, sock, "--nfs", f"127.0.0.1:{port}"]
    ) as p:
        mounted = False
        try:
            for _ in range(200):
                if sock.exists():
                    break
                time.sleep(0.01)
            if mount:
                call(
                    "mount_nfs",
                    "-o",
                    f"nolocks,vers=3,tcp,port={port},mountport={port},noresvport,actimeo=0",
                    "127.0.0.1:/",
                    mnt,
                )
                mounted = True
            yield sock, mnt, p.pid
        finally:
            if mounted:
                try:
                    call("umount", mnt)
                except sp.CalledProcessError:
                    call("umount", "-f", mnt)
            p.terminate()
            p.wait(timeout=5)


def cli(target, cpu, name, bind=None):
    args = [
        target,
        "run",
        "--rm",
        "--name",
        name,
        "--network",
        "none",
        "--cpus",
        str(cpu),
        "-m",
        "2G",
    ]
    if bind:
        args += ["-v", str(bind) + ":/edit"]
    return args + [tag]


def run(kind, target, cpu, block, rounds=1, strategy="auto", threads="1"):
    from contextlib import ExitStack

    key = dict(kind=kind, target=target, cpu=cpu, block=block, strategy=strategy, threads=threads)
    tmp = D / "run"
    name = tag + "-job-" + uuid.uuid4().hex[:8]
    tmp.mkdir()
    trial = tmp / "trial"
    live = kind == "live"
    mode = "clean" if kind == "clean" else "loop"
    results = []
    try:
        with ExitStack() as stack:
            meter = stack.enter_context(memory.measure(target))
            if target in runners or target in ("mac", "native"):
                meter.files = trial
            start = clock()
            if target in ("mac", "native"):
                if target == "native":
                    trial.mkdir()
                    call("cp", "-Rc", D / "base/project", trial / "project")
                    for part in ("store", "tool"):
                        (trial / part).symlink_to(D / "base" / part)
                    shutil.copy(D / "base/job.cjs", trial)
                else:
                    call("cp", "-Rc", D / "base", trial)
                project = trial / "project"
                if mode == "loop":
                    call("node", trial / "job.cjs", "setup", project)
                args = ["node", trial / "job.cjs", mode, project, str(rounds), strategy]
            else:
                root = "/work/base"
                project = "/edit" if live and target not in runners else root + "/project"
                env = f"export PATH=/usr/local/bin:/usr/bin:/bin HOME=/tmp IO_THREADS={threads} GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0={project}; "
                setup = (
                    f"node {root}/job.cjs setup {root}/project && "
                    if mode == "loop"
                    else ""
                )
                cmd = (
                    env
                    + setup
                    + ("" if target == "docker" else "exec ")
                    + f"node {root}/job.cjs {mode} {project} {rounds} {strategy}"
                )
                if target == "docker":
                    cmd += f" && echo MEMORY $(cat {memory.CGROUP})"
                if target in runners:
                    runner = runners[target]
                    call("cp", "-c", D / "base.nfs", trial)
                    mount = ["--nanofs", str(trial) + ":/:rw"]
                    if live:
                        sock, mnt, helper = stack.enter_context(coord(trial, tmp))
                        meter.watch(helper)
                        assert (mnt / "work/base/project/index.ts").exists()
                        mount = ["--nanofs-shared", f"{trial}:/:{sock}"]
                    args = [
                        runner / "nano",
                        "--cpus",
                        str(cpu),
                        *mount,
                        "--guest-tmpfs",
                        "/tmp",
                        runner / "kernel.bin",
                        "/usr/bin/python3",
                        "--",
                        "/linux/service/guest.py",
                        "/bin/sh",
                        "-c",
                        cmd,
                    ]
                else:
                    if live:
                        call("cp", "-Rc", D / "base/project", trial)
                    args = cli(target, cpu, name, trial if live else None) + [
                        "/bin/sh",
                        "-c",
                        cmd,
                    ]
            counting, python = stack.enter_context(python_use.count())
            launched = clock()
            with (
                (D / "stderr").open("w") as err,
                sp.Popen(
                    args,
                    stdout=sp.PIPE,
                    stderr=err,
                    text=True,
                    env={
                        **counting,
                        "IO_THREADS": threads,
                        **({"HOME": str(tmp)} if target in ("mac", "native") else {}),
                    },
                ) as p,
            ):
                meter.watch(p.pid)
                try:
                    for line in p.stdout:
                        if line.startswith("MEMORY "):
                            meter.container_peak = int(line[7:])
                        if line.startswith("RESULT "):
                            results.append(
                                dict(
                                    json.loads(line[7:]), wall=(clock() - start) * 1000
                                )
                            )
                    rc = p.wait(timeout=10)
                finally:
                    if p.poll() is None:
                        p.kill()
            if rc or len(results) != rounds:
                raise RuntimeError(
                    f"rc={rc} results={len(results)} "
                    + (D / "stderr").read_text()[-900:]
                )
            python_result = python()
            if live:
                path = mnt / "work/base/project" if target in runners else trial
                assert f"= {321 if rounds % 2 else 0};" in (path / "m0.ts").read_text()
        done = clock()
        used = meter.result()
        cleanup = clock()
        touched = python_result if target in runners else None
    finally:
        if not (tmp / "mnt").is_mount():
            shutil.rmtree(tmp)
    record(
        **key,
        prepare=(launched - start) * 1000,
        total=(done - start + clock() - cleanup) * 1000,
        memory=used,
        **({"python": touched} if target in runners else {}),
        rows=results,
    )
    print(kind, target, cpu, threads, block, round(results[0]["wall"]), used, python_use.line(touched) if target in runners else "", flush=True)


if __name__ == "__main__":
    kind = sys.argv[1]
    for block in range(int(sys.argv[2]), int(sys.argv[3])):
        jobs = [
            (t, c, n)
            for n in os.getenv("IO_THREADS", "1").split(",")
            for c in map(int, sys.argv[4].split(","))
            for t in sys.argv[5:]
            if (t not in ("mac", "native") or c == 1) and (t != "docker" or c <= 2)
        ]
        rng.shuffle(jobs)
        for target, cpu, threads in jobs:
            try:
                run(
                    kind,
                    target,
                    cpu,
                    block,
                    1 if kind == "clean" else 12,
                    os.getenv("STRATEGY", "auto"),
                    threads,
                )
            except Exception as e:
                record(kind=kind, target=target, cpu=cpu, block=block, threads=threads, error=str(e))
                print("FAIL", target, cpu, str(e), flush=True)
