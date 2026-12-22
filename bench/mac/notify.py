"""Paired save/verify/reply across macOS and VM workers."""

from run import D, tag, cli, record, coord, call, out
import json
from contextlib import ExitStack
import subprocess as sp
import shutil, sys, random, uuid

import python_use


def session(target, peer, style, method, n, block):
    key = dict(
        target=target, peer=peer, style=style, method=method, block=block, requested=n
    )
    if out.exists():
        for line in out.read_text().splitlines():
            row = json.loads(line)
            if all(row.get(k) == v for k, v in key.items()):
                return not row["error"]
    tmp = D / ("saves-" + uuid.uuid4().hex[:8])
    tmp.mkdir()
    image = tmp / "data.nfs"

    try:
        with ExitStack() as stack:
            work = tmp
            if target == "nano":
                call(
                    "python3",
                    "src/nanofs/pack.py",
                    "create",
                    image,
                    "1",
                    str(D / "save-linux") + ":/bin/save",
                )
                sock, work, _ = stack.enter_context(
                    coord(image, tmp, 20592, peer == "mac")
                )
            elif target != "mac":
                shutil.copy(D / "save-linux", work / "save")

            def cmd(kind, role):
                if kind == "mac":
                    prefix = [D / "save-mac", work]
                elif kind == "nano":
                    prefix = [
                        D / "nano",
                        "--nanofs-shared",
                        f"{image}:/:{sock}",
                        D / "kernel.bin",
                        "/bin/save",
                        "--",
                        "/",
                    ]
                else:
                    name = tag + "-" + role + "-" + uuid.uuid4().hex[:8]
                    prefix = cli(kind, 1, name, work) + ["/edit/save", "/edit"]
                return prefix + [role, style, method, str(n)]

            # Allow time for the second VM to start before arming the reader.
            sending, sent = stack.enter_context(python_use.count())
            watching, watched = stack.enter_context(python_use.count())
            with sp.Popen(
                cmd(peer, "send"), stdout=sp.PIPE, stderr=sp.PIPE, text=True, env=sending
            ) as sender:
                try:
                    with sp.Popen(
                        cmd(target, "watch"), stdout=sp.PIPE, stderr=sp.PIPE, text=True, env=watching
                    ) as reader:
                        try:
                            stdout, stderr = sender.communicate(timeout=40)
                            trace, err = reader.communicate(timeout=20)
                        finally:
                            if reader.poll() is None:
                                reader.kill()
                finally:
                    if sender.poll() is None:
                        sender.kill()
            err += trace + "".join(
                line + "\n" for line in stdout.splitlines() if not line[:1].isdigit()
            )
            samples = [
                list(map(int, line.split()))
                for line in stdout.splitlines()
                if line[:1].isdigit()
            ]
            record(
                **key,
                writer=sender.returncode,
                reader=reader.returncode,
                samples=samples,
                **({"python": watched()} if target == "nano" else {}),
                **({"python_sender": sent()} if peer == "nano" else {}),
                error=(stderr + " " + err)[-350:]
                if len(samples) != n or sender.returncode or reader.returncode
                else "",
            )
            print(key, len(samples), sender.returncode, reader.returncode,
                  python_use.line(watched()) if target == "nano" else "", flush=True)
            return len(samples) == n and not reader.returncode and not sender.returncode
    finally:
        if not (tmp / "mnt").is_mount():
            shutil.rmtree(tmp)


if __name__ == "__main__":
    rng = random.Random(87)
    failed = set()
    for b in range(int(sys.argv[1])):
        jobs = [
            (t, p, s)
            for t in sys.argv[3:]
            for p in (["mac"] if t == "mac" else ["mac", t])
            for s in ["rename", "write"]
        ]
        rng.shuffle(jobs)
        for t, p, s in jobs:
            if (t, p, s) not in failed or b == 3 or t == "nano":
                if session(t, p, s, "event", int(sys.argv[2]), b):
                    continue
                failed.add((t, p, s))
            # Bind-mount replacement can take around a second to become visible.
            n = int(sys.argv[2])
            if s == "rename" or p == "container":
                n = min(n, 6)
            session(t, p, s, "poll", n, b)
