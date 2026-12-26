"""Boot a fresh one-node cluster. Only verified upstream files survive the run."""
import hashlib
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from threading import Timer

CACHE = Path("build/k8s")
TAR = "/usr/bin/tar"


def verify(path, expected):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest() == expected


def fetch(entry):
    digest, name, url = entry
    path = CACHE / name
    if path.exists() and verify(path, digest):
        return path
    print("Fetching", name, flush=True)
    with tempfile.NamedTemporaryFile(dir=CACHE, delete=False) as file:
        tmp = Path(file.name)
    try:
        subprocess.run(["curl", "--proto", "=https", "-fsSL", "--retry", "3",
                        "--connect-timeout", "20", "--max-time", "300", "-o", tmp, url], check=True)
        if not verify(tmp, digest):
            raise SystemExit(f"{name}: SHA-256 mismatch for {url}")
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)
    return path


def extract(root, file, *args):
    # macOS bsdtar reads both APK's concatenated streams and Debian's ar files.
    if file.suffix == ".deb":
        data = subprocess.check_output([TAR, "-xOf", file, "data.tar.xz"])
        if file.name == "iptables.deb":
            # APFS commonly folds case. libxt_MARK.so implements a target,
            # libxt_mark.so a match. Merge them only on case-sensitive NanoFS.
            targets = "./usr/lib/aarch64-linux-gnu/xtables/*_[A-Z]*.so"
            upper = root.parent / "targets"
            upper.mkdir()
            subprocess.run([TAR, "-xf", "-", "-C", upper, targets], input=data, check=True)
            args = ("--exclude", targets)
        subprocess.run([TAR, "-xf", "-", "-C", root, "--exclude", "./usr/share",
                        "--exclude", "./etc", "--exclude", "./var", *args], input=data, check=True)
    else:
        subprocess.run([TAR, "-xf", file, "-C", root, *args], check=True)


def assemble(root, files):
    for directory in ("opt/cni/bin", "pki", "etc", "lib", "usr/bin", "usr/sbin"):
        (root / directory).mkdir(parents=True, exist_ok=True)
    for file in files:
        if file.suffix == ".apk":
            extract(root, file, "--exclude", ".*", "--exclude", "usr/share", "--exclude", "usr/include")
        elif file.suffix == ".deb":
            extract(root, file)
        elif file.name == "etcd.tar.gz":
            extract(root, file, "--strip-components=1", "etcd-v3.5.16-linux-arm64/etcd")
        elif file.name == "cni.tgz":
            extract(root / "opt/cni/bin", file, "./loopback", "./bridge", "./portmap", "./host-local")
        elif file.name == "containerd.tgz":
            extract(root / "usr", file, "bin/containerd", "bin/ctr", "bin/containerd-shim-runc-v2")
        elif file.name in ("dns.tgz", "pause.tgz"):
            extract(root, file, "coredns" if file.name == "dns.tgz" else "pause")
        else:
            target = root / ("usr/bin/runc" if file.name == "runc.arm64" else file.name)
            shutil.copyfile(file, target)
            target.chmod(0o755)

    # Alpine supplies musl and Python. Debian's tools use its glibc loader
    # and expect the links normally installed by usrmerge and alternatives.
    for name in ("ld-linux-aarch64.so.1", "aarch64-linux-gnu"):
        (root / "lib" / name).symlink_to("../usr/lib/" + name)
    for name in ("iptables", "ip6tables"):
        for suffix in ("", "-save", "-restore"):
            (root / "usr/sbin" / (name + suffix)).symlink_to("xtables-nft-multi")
    (root / "etc/hosts").write_text("127.0.0.1 localhost nano\n::1 localhost\n")
    key = root / "pki/sa.key"
    subprocess.run(["openssl", "genrsa", "-out", key, "2048"], check=True)
    subprocess.run(["openssl", "rsa", "-in", key, "-pubout", "-out", key.with_suffix(".pub")], check=True)


def run_node(disk):
    command = ["build/nano", "--nanofs", f"{disk}:/:rw", "--guest-tmpfs", "/tmp",
               "build/kernel.bin", "python3=/usr/bin/python3.12", "--",
               "/linux/service/guest.py", "/usr/bin/python3.12", "-u", "/test.py", "/data"]
    # Failed pods may leave shims alive after the guest test exits. Stop
    # this VM as soon as the guest has printed its failure diagnostics.
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True, errors="replace") as vm:
        timeout = Timer(600, vm.kill)
        timeout.start()
        passed = False
        try:
            for line in vm.stdout:
                print(line, end="", flush=True)
                if line.strip() == "node checks failed":
                    raise SystemExit("Kubernetes node test failed")
                if line.strip() == "node checks passed":
                    passed = True
            if vm.wait() or not passed:
                raise SystemExit(f"Guest exited without a successful node test (status {vm.returncode})")
        finally:
            timeout.cancel()
            if vm.poll() is None:
                vm.kill()


def main():
    os.chdir(Path(__file__).resolve().parents[1])
    CACHE.mkdir(parents=True, exist_ok=True)
    entries = [line.split() for line in Path("tests/k8s.lock").read_text().splitlines()
               if line and not line.startswith("#")]
    with ThreadPoolExecutor() as pool:
        files = list(pool.map(fetch, entries))
    with tempfile.TemporaryDirectory(dir="build", prefix="node-") as work:
        root, disk = Path(work) / "root", Path(work) / "node.nfs"
        print("Preparing Kubernetes guest", flush=True)
        assemble(root, files)
        subprocess.run([sys.executable, "src/nanofs/pack.py", "create", disk, "4", f"{root}:/",
                        f"{work}/targets:/", "src/nanolin/ext:/linux/service", "tests/kubernetes.py:/kubernetes.py",
                        "tests/python-node.py:/test.py"], check=True)
        run_node(disk)


if __name__ == "__main__":
    main()
