"""Switch to a fresh overlay of the Docker image, without launcher mounts."""
import ctypes
import errno
import os
import subprocess
from pathlib import Path

libc = ctypes.CDLL(None, use_errno=True)

def check(ret):
    if ret < 0:
        raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))

ca = Path("/certs/ca.pem").read_bytes()
check(libc.unshare(0x20000))  # CLONE_NEWNS
for path in ("payload", "upper", "work"):
    os.mkdir("/tmp/" + path)
check(libc.mount(b"overlay", b"/tmp/payload", b"overlay", 0,
                 b"lowerdir=/,upperdir=/tmp/upper,workdir=/tmp/work"))
store = Path("/tmp/payload/etc/ssl/certs")
assert not (store / "nanogate.crt").exists()
original_names = set(os.listdir(store))
original = (store / "ca-certificates.crt").read_bytes()
assert original and original != ca
os.chdir("/tmp/payload")
check(libc.syscall(41, b".", b"."))  # arm64 pivot_root
check(libc.umount2(b"/", 2))  # MNT_DETACH
os.chdir("/")
store = Path("/etc/ssl/certs")
assert Path("/certs/ca.pem").read_bytes() == ca
assert (store / "ca-certificates.crt").read_bytes() == original
assert (store / "nanogate.crt").read_bytes() == ca
assert (store / "bd13c675.0").read_bytes() == ca
names = os.listdir(store)
assert len(names) == len(set(names))
assert original_names <= set(names) and "nanogate.crt" in names
try:
    (store / "nanogate.crt").write_bytes(b"changed")
except OSError as error:
    assert error.errno == errno.EROFS
else:
    raise AssertionError("gateway certificate is writable")
local = store / "payload-local.crt"
local.write_bytes(original)
assert local.read_bytes() == original and local.name in os.listdir(store)
local.unlink()
answer = subprocess.check_output(["/usr/bin/curl", "-fsS", "https://registry.npmjs.org/file/-/1000.tgz"], env={})
assert len(answer) == 1000
print("ok Docker root after pivot, merged trust and HTTPS with no environment")

# A second mount namespace and a chroot with no pre-existing trust paths.
os.mkdir("/work/empty-root")
check(libc.unshare(0x20000))
os.chroot("/work/empty-root")
os.chdir("/")
assert Path("/certs/ca.pem").read_bytes() == ca
assert (store / "nanogate.crt").read_bytes() == ca
assert "nanogate.crt" in os.listdir(store)
fd = os.open(store, os.O_DIRECTORY)
try:
    item = os.open("nanogate.crt", os.O_RDONLY, dir_fd=fd)
    with os.fdopen(item, "rb") as stream:
        assert stream.read() == ca
finally:
    os.close(fd)
print("ok nested mount namespace and empty chroot")
