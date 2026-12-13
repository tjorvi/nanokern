"""One sparse file through live writes, recovery and read-only reopen."""
from pathlib import Path
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "linux" / "service"))
from fs import diskfs as disk


def write(path):
    fs = disk.DiskFS(path)
    f, _ = fs.open(["big"], disk.O_CREAT | disk.O_RDWR, 0o644, False)
    # Cross a data stripe and grow the WAL past its first stripe.
    for n in range(256):
        assert f.write(bytes([n]) * disk.PAGE) == disk.PAGE
    f.close()
    assert path.is_file() and list(path.parent.iterdir()) == [path]
    try:
        disk.DiskFS(path)
    except BlockingIOError:
        pass
    else:
        raise AssertionError("second writer allowed")
    os._exit(0)  # skip checkpoint and close


if len(sys.argv) > 1:
    write(Path(sys.argv[1]))

with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp) / "disk.img"
    subprocess.run([sys.executable, __file__, path], check=True)
    assert list(path.parent.iterdir()) == [path]
    try:
        disk.DiskFS(path, read_only=True)
    except ValueError as e:
        assert "recovery" in str(e)
    else:
        raise AssertionError("read-only mount ignored an uncheckpointed WAL")
    fs = disk.DiskFS(path)
    f, _ = fs.open(["big"], disk.O_RDWR, 0, False)
    for n in range(256):
        assert f.read(disk.PAGE) == bytes([n]) * disk.PAGE
    assert f.truncate(0) == 0
    assert f.write(b"end", offset=100000 * disk.PAGE) == 3
    f.close()
    # Exercise SQLite pages in multiple metadata stripes.
    for n in range(2500):
        assert fs.mkdir([str(n)], 0o755) == 0
    fs.close()
    assert path.stat().st_blocks * 512 < path.stat().st_size
    assert list(path.parent.iterdir()) == [path]
    copy = Path(tmp) / "copy.img"
    shutil.copyfile(path, copy)
    fs = disk.DiskFS(copy, read_only=True)
    assert fs._conn.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    assert fs.lstat(["2499"]) is not None
    f, _ = fs.open(["big"], disk.O_RDONLY, 0, False)
    assert f.read(5, offset=100000 * disk.PAGE - 2) == b"\0\0end"
    f.close()
    fs.close()
    assert set(path.parent.iterdir()) == {path, copy}

    # Produce an offline legacy fixture using the same schema. Its only live
    # extent is a recycled page backing the end of a large sparse file.
    legacy = Path(tmp) / "legacy"
    legacy.mkdir()
    fs = disk.DiskFS(path, read_only=True)
    old = sqlite3.connect(legacy / "meta.sqlite")
    fs._conn.backup(old)
    old.close()
    page, = fs._conn.execute("SELECT dev_page FROM extents").fetchone()
    fs.close()
    with (legacy / "data.img").open("wb") as out:
        out.seek(page * disk.PAGE)
        out.write(b"end" + bytes(disk.PAGE - 3))
    original = {p.name: p.read_bytes() for p in legacy.iterdir()}
    target = Path(tmp) / "converted.img"
    command = ["./diskfs/convert", legacy, target]
    subprocess.run(command, check=True)
    assert subprocess.run(command, capture_output=True).returncode != 0
    assert original == {p.name: p.read_bytes() for p in legacy.iterdir()}
    fs = disk.DiskFS(target, read_only=True)
    f, _ = fs.open(["big"], disk.O_RDONLY, 0, False)
    assert f.read(5, offset=100000 * disk.PAGE - 2) == b"\0\0end"
    f.close()
    fs.close()
print("single-image DiskFS passed")
