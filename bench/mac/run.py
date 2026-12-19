"""Invoke via mise exec uv -- uv run --no-project --offline bench/mac/run.py."""

import json, os, random, shutil, subprocess as sp, sys, time, uuid
from pathlib import Path
from contextlib import contextmanager

D = Path(os.environ["D"]).resolve()
tag = (D / "tag").read_text().strip()
out = Path(os.environ["RESULTS"])
clock = time.monotonic
rng = random.Random(195)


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
            yield sock, mnt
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


def run(kind, target, cpu, block, rounds=1, strategy="auto"):
    from contextlib import ExitStack

    key = dict(kind=kind, target=target, cpu=cpu, block=block, strategy=strategy)
    tmp = D / "run"
    name = tag + "-job-" + uuid.uuid4().hex[:8]
    tmp.mkdir()
    trial = tmp / "trial"
    live = kind == "live"
    mode = "clean" if kind == "clean" else "loop"
    results = []
    try:
        with ExitStack() as stack:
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
                project = "/edit" if live and target != "nano" else root + "/project"
                env = f"export PATH=/usr/local/bin:/usr/bin:/bin HOME=/tmp GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0={project}; "
                setup = (
                    f"node {root}/job.cjs setup {root}/project && "
                    if mode == "loop"
                    else ""
                )
                cmd = (
                    env
                    + setup
                    + f"exec node {root}/job.cjs {mode} {project} {rounds} {strategy}"
                )
                if target == "nano":
                    call("cp", "-c", D / "base.nfs", trial)
                    mount = ["--nanofs", str(trial) + ":/:rw"]
                    if live:
                        sock, mnt = stack.enter_context(coord(trial, tmp))
                        assert (mnt / "work/base/project/index.ts").exists()
                        mount = ["--nanofs-shared", f"{trial}:/:{sock}"]
                    args = [
                        D / "nano",
                        "--cpus",
                        str(cpu),
                        *mount,
                        "--guest-tmpfs",
                        "/tmp",
                        D / "kernel.bin",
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
            launched = clock()
            with (
                (D / "stderr").open("w") as err,
                sp.Popen(
                    args,
                    stdout=sp.PIPE,
                    stderr=err,
                    text=True,
                    env={
                        **os.environ,
                        **({"HOME": str(tmp)} if target in ("mac", "native") else {}),
                    },
                ) as p,
            ):
                try:
                    for line in p.stdout:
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
            if live:
                path = mnt / "work/base/project" if target == "nano" else trial
                assert f"= {321 if rounds % 2 else 0};" in (path / "m0.ts").read_text()
    finally:
        if not (tmp / "mnt").is_mount():
            shutil.rmtree(tmp)
    record(
        **key,
        prepare=(launched - start) * 1000,
        total=(clock() - start) * 1000,
        rows=results,
    )
    print(kind, target, cpu, block, round(results[0]["wall"]), flush=True)


if __name__ == "__main__":
    kind = sys.argv[1]
    for block in range(int(sys.argv[2]), int(sys.argv[3])):
        jobs = [
            (t, c)
            for c in map(int, sys.argv[4].split(","))
            for t in sys.argv[5:]
            if (t not in ("mac", "native") or c == 1) and (t != "docker" or c <= 2)
        ]
        rng.shuffle(jobs)
        for target, cpu in jobs:
            try:
                run(
                    kind,
                    target,
                    cpu,
                    block,
                    1 if kind == "clean" else 12,
                    os.getenv("STRATEGY", "auto"),
                )
            except Exception as e:
                record(kind=kind, target=target, cpu=cpu, block=block, error=str(e))
                print("FAIL", target, cpu, str(e), flush=True)
