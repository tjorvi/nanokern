"""Exercise the native virtio-blk driver and the SQLite worker."""
from pathlib import Path
import os
import socket
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path("linux/service").resolve()))
from fs import diskfs as disk


def check_loader(path):
    image = Path("build/disk-el0/disk.nano").read_bytes()
    phoff, = struct.unpack_from("<Q", image, 32)
    bad = path / "broken.nano"
    for offset, field, value, reason in (
        (32, "Q", len(image), b"invalid native program headers"),
        (phoff + 4, "I", 7, b"invalid native load segment"),
        (phoff + 16, "Q", 0x20008000, b"invalid native load segment"),
        (phoff + 32, "Q", len(image) + 1, b"invalid native load segment"),
    ):
        data = bytearray(image)
        struct.pack_into("<" + field, data, offset, value)
        bad.write_bytes(data)
        result = subprocess.run(["build/nano", "build/kernel.bin", bad],
                                capture_output=True, timeout=5)
        assert result.returncode == 1 and reason in result.stderr, result.stderr
    bad.unlink()


def populate(path):
    fs = disk.DiskFS(path)
    for directory, data in (("nested", b"hello"), ("other", b"world")):
        assert fs.mkdir([directory], 0o755) == 0
        f, _ = fs.open([directory, "file"], disk.O_CREAT | disk.O_RDWR, 0o644, False)
        assert f.write(data) == len(data)
        f.close()
    f, _ = fs.open(["sparse"], disk.O_CREAT | disk.O_RDWR, 0o644, False)
    assert f.write(b"end", offset=32768) == 3
    f.close()
    f, _ = fs.open(["retired"], disk.O_CREAT | disk.O_RDWR, 0o600, False)
    assert f.write(b"z" * disk.PAGE) == disk.PAGE
    f.close()
    assert fs.unlink(["retired"], False) == 0
    fs.close()


def run(image, driver, apps, expected, words):
    host, runner = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    with host, runner:
        result = subprocess.run(
            ["build/nano", "--virtio-blk", f"{driver}={image}", "build/kernel.bin", *apps],
            env=dict(os.environ, NANO_MESSAGE_FD=str(runner.fileno())),
            pass_fds=(runner.fileno(),), stdout=subprocess.PIPE, timeout=10, check=True,
        )
        assert result.stdout == expected, result.stdout
        if not words:
            return
        host.settimeout(1)
        sender, *times = struct.unpack("<Q" + "Q"*words, host.recv(264))
        assert sender == 1
        return [ns / 1000 for ns in times]


with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp)
    check_loader(path)
    image = path / "volume.img"
    populate(image)
    assert list(path.iterdir()) == [image]
    lookup, read = run(image, "disk", ["build/disk-client.bin", "disk=build/disk-el0/disk.nano"],
                       b"DiskFS EL0 passed\n", 2)
    print(f"Mean warm lookup {lookup:.2f} µs, 5-byte read {read:.2f} µs")
    # Reserve sparse capacity for data and WAL growth on a fixed-size device.
    os.truncate(image, 64 << 20)
    for mode in ("write", "recover", "verify"):
        device = str(image) + (":ro" if mode == "verify" else ":rw")
        run(device, "disk", [f"build/disk-{mode}.bin", "disk=build/disk-el0/disk.nano"],
            b"persisted\n", 0)
        with image.open("rb") as stream:
            _, _, wal, journal = struct.unpack("<8sQQQ", stream.read(32))
            assert bool(wal) == (mode == "write") and not journal, (mode, wal, journal)
    fs = disk.DiskFS(image, read_only=True)
    assert fs._conn.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    assert fs._conn.execute("SELECT count(*) FROM free_pages").fetchone() == (0,)
    f, _ = fs.open(["sparse"], disk.O_RDONLY, 0, False)
    assert f.read(8, offset=16380) == b"\0\0bulk\0\0"
    assert f.read(5, offset=65535) == b"\0tail"
    f.close()
    fs.close()
    print("EL0 write, WAL recovery, checkpoint and host reopen passed")
    raw = path / "raw.img"
    raw.write_bytes(bytes(i % 251 for i in range(131072 + 512)))
    run(raw, "probe", ["probe=build/block.bin"], b"block passed\n", 6)
    times = run(str(raw) + ":rw", "probe", ["probe=build/block.bin"], b"block passed\n", 6)
    assert raw.read_bytes()[510:] == b"\x08bulk" + b"\xa5" * (131072 - 3)
    for size, read, write in zip((4, 16, 128), times, times[3:]):
        print(f"{size} KiB mean read {read:.2f} µs, write {write:.2f} µs")
print("DiskFS EL0 passed")
