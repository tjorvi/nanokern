"""An offline DiskFS fixture and a byte-range server for the native worker."""
from pathlib import Path
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path("host").resolve()))
import linux_diskfs as disk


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
    fs.close()


def run(files):
    host, runner = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    with host, runner, subprocess.Popen(
        ["build/nano", "build/kernel.bin", "build/disk-client.bin", "disk=build/disk-el0/disk.nano"],
        env=dict(os.environ, NANO_MESSAGE_FD=str(runner.fileno())),
        pass_fds=(runner.fileno(),), stdout=subprocess.PIPE,
    ) as vm:
        runner.close()
        host.settimeout(0.1)
        counts = [0, 0]
        report = None
        deadline = time.monotonic() + 10
        try:
            while report is None or vm.poll() is None:
                if time.monotonic() >= deadline:
                    raise TimeoutError("DiskFS guest stalled")
                try:
                    packet = host.recv(264)
                except TimeoutError:
                    if vm.poll() is not None:
                        break
                    continue
                if len(packet) == 24:
                    client, lookup, read = struct.unpack("<QQQ", packet)
                    assert client == 1
                    report = (lookup, read)
                    continue
                sender, index, offset, count = struct.unpack("<QBQH", packet)
                assert 0 <= count <= 256
                assert sender != 1
                counts[index] += 1
                fd = files[index].fileno()
                data = os.pread(fd, count, offset) if count else struct.pack("<Q", os.fstat(fd).st_size)
                host.send(struct.pack("<Q", sender) + data)
            assert vm.returncode == 0, vm.returncode
            assert vm.stdout.read() == b"DiskFS EL0 passed\n"
            assert report and all(counts)
            print(f"Mean warm lookup {lookup / 1000:.2f} µs, 5-byte read {read / 1000:.2f} µs")
            print(f"Storage requests including mount: metadata {counts[0]}, data {counts[1]}")
        finally:
            if vm.poll() is None:
                vm.kill()


with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp)
    check_loader(path)
    populate(path)
    with (path / "meta.sqlite").open("rb") as db, (path / "data.img").open("rb") as data:
        run([db, data])
print("DiskFS EL0 passed")
