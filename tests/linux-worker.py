"""Linux VFS and descriptor integration with the in-VM filesystem worker."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path("host").resolve()))
import linux_diskfs as disk

with tempfile.TemporaryDirectory() as tmp:
    image = Path(tmp) / "volume"
    fs = disk.DiskFS(image)
    app, _ = fs.open(["test"], disk.O_RDWR | disk.O_CREAT, 0o755, False)
    binary = Path("build/linux-diskfs").read_bytes()
    assert app.write(binary) == len(binary)
    app.close()
    fs.close()
    os.truncate(image, 64 << 20)
    for phase, mode in (("write", "rw"), ("verify", "ro")):
        result = subprocess.run(
            ["build/nano", "--disk-el0", f"{image}:/data:{mode}", "build/kernel.bin",
             "/data/test", "--", phase], env=dict(os.environ, NANO_TRACE="0"),
            stdout=subprocess.PIPE, timeout=20, check=True)
        assert result.stdout == f"diskfs {phase} phase passed\n".encode(), result.stdout
        print(result.stdout.decode(), end="")
    assert [image] == list(image.parent.iterdir())
    fs = disk.DiskFS(image, read_only=True)
    assert fs._conn.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    assert not fs._conn.execute("SELECT 1 FROM inodes WHERE nlink=0").fetchone()
    fs.close()

# Guest-owned mounts answer file calls in the VM: none reaches the host
# service. Proxy mounts share the guest VFS descriptor table.
PROCESS = {"rt_sigprocmask", "set_tid_address", "exit_group", "wait4", "clone"}
with tempfile.TemporaryDirectory() as tmp:
    image, bin_dir = Path(tmp) / "volume", Path(tmp) / "bin"
    bin_dir.mkdir()
    (bin_dir / "guest-io").write_bytes(Path("build/guest-io").read_bytes())
    (bin_dir / "guest-io").chmod(0o755)
    (bin_dir / "todata").symlink_to("/data/linked")
    (bin_dir / "mnt").mkdir()
    host_dir = Path(tmp) / "hw"
    host_dir.mkdir()
    disk.DiskFS(image).close()
    os.truncate(image, 64 << 20)
    more = "paths passed\nmappings passed\nexec passed\nlocks passed\npoll and redirection passed"
    spaces = "host links passed\nbind mounts passed\nprivate namespace passed\nchroot passed\npivot_root passed"
    for mode, expected in (("io", "guest io passed"), ("mixed", "mixed descriptors passed"), ("more", more),
                           ("namespaces", spaces),
                           ("notify", "guest events passed\nwaiting for events passed\nhost events passed")):
        result = subprocess.run(
            ["build/nano", "--mount", f"{bin_dir}:/t:ro", "--mount", f"{host_dir}:/hw:rw", "--guest-disk", f"{image}:/data:rw",
             "--guest-tmpfs", "/ram", "build/kernel.bin", "/t/guest-io", "--", mode],
            env=dict(os.environ, NANO_TRACE="1"), capture_output=True, timeout=30, check=True)
        assert result.stdout == f"{expected}\n".encode(), result.stdout
        if mode == "io":
            calls = [line.split()[4].split("[")[0] for line in result.stderr.decode().splitlines()
                     if line.startswith("linux pid=")]
            host = [c for c in calls if c not in PROCESS | {"ioctl", "writev"}]
            assert calls and not host, host
        print(expected)
