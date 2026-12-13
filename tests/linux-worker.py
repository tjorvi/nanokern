"""Linux VFS and descriptor integration with the in-VM filesystem worker."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path("linux/service").resolve()))
from fs import diskfs as disk
from test_overlay import make_tar_bytes, write_docker_layout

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
    (bin_dir / "base").mkdir()
    (bin_dir / "base/a").write_bytes(b"abc")
    (bin_dir / "base/large").write_bytes(bytes(i%251+1 for i in range(262161)))
    host_dir = Path(tmp) / "hw"
    host_dir.mkdir()
    disk.DiskFS(image).close()
    os.truncate(image, 64 << 20)
    more = "paths passed\nproc fd links passed\nguest sockets, fifos and devices passed\ncgroups passed\nthread mount namespaces passed\nmappings passed\nexec passed\nlocks passed\npoll and redirection passed"
    spaces = "host links passed\nbind mounts passed\nprivate namespace passed\nchroot passed\npivot_root passed"
    for mode, expected in (("io", "guest io passed"), ("runtime", "runtime tmpfs passed"),
                           ("overlay", "guest overlay passed"), ("deep", "deep overlay passed"), ("mixed", "mixed descriptors passed"),
                           ("more", more), ("filtered", "filtered guest io passed"),
                           ("namespaces", spaces), ("host", "host backend passed"), ("layers", "mixed overlay passed"),
                           ("notify", "guest events passed\nwaiting for events passed\nhost events passed")):
        result = subprocess.run(
            ["build/nano", "--mount", f"{bin_dir}:/t:ro", "--mount", f"{host_dir}:/hw:rw", "--guest-disk", f"{image}:/data:rw",
             "--guest-tmpfs", "/ram", "build/kernel.bin", "/t/guest-io", "--", mode],
            env=dict(os.environ, NANO_TRACE="1"), capture_output=True, timeout=30, check=True)
        assert result.stdout == f"{expected}\n".encode(), result.stdout
        calls = [line.split(" backend=")[1] if " backend=" in line else line.split()[4].split("[")[0]
                 for line in result.stderr.decode().splitlines()
                 if line.startswith("linux pid=")]
        host = {c for c in calls if c not in PROCESS | {"ioctl", "writev"}}
        if mode in ("io", "runtime", "overlay", "deep"):
            assert calls and not host, host
        if mode == "layers":
            assert (bin_dir / "base/a").read_bytes() == b"abc"
            assert {"fs.lookup", "fs.list", "fs.read", "fs.publish", "fs.create"} <= host <= {
                "fs.lookup", "fs.info", "fs.list", "fs.open", "fs.read", "fs.close", "fs.mkdir", "fs.remove", "fs.resolve",
                "fs.publish", "fs.create", "fs.write"}, host
        if mode == "host":
            assert {"fs.mkdir", "fs.open", "fs.write", "fs.read", "fs.stat", "fs.rename", "fs.remove", "fs.close"} <= set(calls), calls
            assert all(c.startswith("fs.") for c in host), host
        print(expected)
    # A clean exit of the initial process folds the WAL into the database.
    assert int.from_bytes(image.read_bytes()[16:24], "little") == 0

# Writeback: kill the VM after a mix of synced and unsynced changes, then
# recover the volume in the VFS.
with tempfile.TemporaryDirectory() as tmp:
    image, bin_dir = Path(tmp) / "volume", Path(tmp) / "bin"
    bin_dir.mkdir()
    (bin_dir / "guest-io").write_bytes(Path("build/guest-io").read_bytes())
    (bin_dir / "guest-io").chmod(0o755)
    disk.DiskFS(image).close()
    os.truncate(image, 64 << 20)
    for mode, status, expected in (("crash", 128 + 11, "crash prepared"), ("recovered", 0, "crash recovery passed")):
        result = subprocess.run(
            ["build/nano", "--mount", f"{bin_dir}:/t:ro", "--guest-disk", f"{image}:/data:rw",
             "build/kernel.bin", "/t/guest-io", "--", mode],
            env=dict(os.environ, NANO_TRACE="0"), capture_output=True, timeout=30)
        assert (result.returncode, result.stdout) == (status, f"{expected}\n".encode()), (result, result.stderr[-2000:])
        print(expected)
    fs = disk.DiskFS(image, read_only=True)
    assert fs._conn.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    fs.close()

# Both startup syntaxes feed the same EL0 view as mount(2). The initial
# executable itself lives below a writable layer. A hole skips that layer.

with tempfile.TemporaryDirectory() as tmp:
    base, image, top, layers = (Path(tmp) / name for name in ("base", "image", "top", "layers"))
    for root in (base, top):
        (root / "bypass").mkdir(parents=True)
        (root / "opaque").mkdir()
    (base / "bypass/lower").touch()
    (base / "opaque/child").touch()
    (top / "bypass/upper").touch()
    (top / "opaque/.wh..wh..opq").touch()
    (base / "hidden").touch()
    (top / ".wh.hidden").touch()
    write_docker_layout(image, [make_tar_bytes([
        ("guest-io", "file", Path("build/guest-io").read_bytes(), 0o755),
        ("base", "file", b"old", 0o644)])])
    layers.mkdir()
    (layers / "bottom").touch()
    args = ["build/nano", "--mount", f"{base}:/t:ro", "--overlay-image", f"{image}:/t",
            "--overlay", f"{top}:/t:rw", "--hole", "/t/bypass", "--guest-tmpfs", "/ram",
            "--mount", f"{layers}:/deep:ro"]
    for i in range(1000):
        layer = layers / str(i)
        layer.mkdir()
        args.extend(["--overlay", f"{layer}:/deep:ro"])
    (layer / "top").touch()
    result = subprocess.run(args + ["build/kernel.bin", "/t/guest-io", "--", "startup"],
                            env=dict(os.environ, NANO_TRACE="0"), stdout=subprocess.PIPE, timeout=30)
    assert (result.returncode, result.stdout) == (0, b"startup overlays passed\n")
    assert (top / "link").read_bytes() == b"old" and (top / ".wh.base").is_file()
    print(result.stdout.decode(), end="")
