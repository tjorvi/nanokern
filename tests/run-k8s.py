"""Test managed networking or boot a fresh one-node cluster using pinned guest files."""
import argparse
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


def assemble(root, files, *, netns=False):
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

    (root / "etc/hosts").write_text("127.0.0.1 localhost nano\n::1 localhost\n")
    if netns:
        return

    # Alpine supplies musl and Python. Debian's tools use its glibc loader
    # and expect the links normally installed by usrmerge and alternatives.
    for name in ("ld-linux-aarch64.so.1", "aarch64-linux-gnu"):
        (root / "lib" / name).symlink_to("../usr/lib/" + name)
    for name in ("iptables", "ip6tables"):
        for suffix in ("", "-save", "-restore"):
            (root / "usr/sbin" / (name + suffix)).symlink_to("xtables-nft-multi")
    key = root / "pki/sa.key"
    subprocess.run(["openssl", "genrsa", "-out", key, "2048"], check=True)
    subprocess.run(["openssl", "rsa", "-in", key, "-pubout", "-out", key.with_suffix(".pub")], check=True)


def run_node(disk):
    command = ["build/nano", "--scoped-network", "--nanofs", f"{disk}:/:rw", "--guest-tmpfs", "/tmp",
               "build/kernel.bin", "withnetwork=/bin/withnetwork", "--",
               "/bin/withnetns", "/usr/bin/python3.12", "-u", "/test.py", "/data"]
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


def run_networks(disk):
    python = "/usr/bin/python3"
    interpreter = ["python3=" + python, "--"]
    stack = ["withnetwork=/bin/withnetwork", "--"]
    managed = [*stack, "/bin/withnetns"]
    for cpu in ("1", "4"):
        machine = ["build/nano", "--cpus", cpu, "--nanofs", f"{disk}:/:ro", "--guest-tmpfs", "/tmp"]
        scoped = [*machine, "--scoped-network", "build/kernel.bin"]
        automatic = [*machine, "build/kernel.bin", *interpreter]
        print(f"Testing managed stacks on {cpu} vCPU(s)", flush=True)
        missing = subprocess.run([*scoped, *interpreter, "/bin/withnetns", python, "/inet.py"],
                                 capture_output=True, text=True, timeout=30)
        if missing.returncode == 0 or "withnetns needs the stack" not in missing.stderr + missing.stdout:
            raise SystemExit(f"Unexpected result without a worker: {missing}")
        # The probe checks the direct and fallback syscall counts itself.
        subprocess.run([*scoped, *managed, "/bin/probe", "bench", "verify", "0"], check=True, timeout=30)
        for command, expected in (
            ([*scoped, *interpreter, "/managed.py", "siblings"], "managed sibling isolation"),
            ([*scoped, *stack, python, "/managed.py", "inherited"], "inherited networking without control"),
            ([*scoped, *stack, python, "/managed.py", "manager"], "network process and exec provenance"),
            ([*scoped, *managed, python, "-W", "ignore", "/networks.py"], "network checks"),
            ([*scoped, *managed, python, "/inet.py"], "inet checks"),
            ([*scoped, *stack, python, "/inet.py"], "inet checks"),
            ([*automatic, "/linux/service/guest.py", python, "-W", "ignore", "/networks.py"], "network checks"),
            ([*automatic, "/networks.py", "launch"], "private network checks"),
        ):
            result = subprocess.run(command, stdout=subprocess.PIPE, text=True, timeout=90)
            print(result.stdout, end="", flush=True)
            if result.returncode or expected + " passed" not in result.stdout.splitlines():
                raise SystemExit(f"Guest failed {expected} (status {result.returncode}): {command}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--netns", action="store_true", help="test only the network services with Alpine")
    args = parser.parse_args()
    os.chdir(Path(__file__).resolve().parents[1])
    if not Path("build/network.nano").is_file():
        raise SystemExit("These guest tests require the network worker. Run with NANO_INTERNET=1.")
    CACHE.mkdir(parents=True, exist_ok=True)
    entries = [line.split() for line in Path("tests/k8s.lock").read_text().splitlines()
               if line and not line.startswith("#")]
    if args.netns:
        entries = [entry for entry in entries if entry[1].endswith(".apk")]
    with ThreadPoolExecutor() as pool:
        files = list(pool.map(fetch, entries))
    with tempfile.TemporaryDirectory(dir="build", prefix="node-") as work:
        root, disk = Path(work) / "root", Path(work) / "node.nfs"
        common = [f"{root}:/", "build/withnetwork:/bin/withnetwork", "build/withnetns:/bin/withnetns",
                  "src/nanolin/ext:/linux/service"]
        print("Preparing network guest" if args.netns else "Preparing Kubernetes guest", flush=True)
        assemble(root, files, netns=args.netns)
        if args.netns:
            subprocess.run(["mise", "exec", "--", "zig", "cc", "-target", "aarch64-linux-musl",
                            "-static", "-Os", "-s", "tests/el0-network/probe.c", "-o", f"{work}/probe"], check=True)
            extra = [f"{work}/probe:/bin/probe", "tests/el0-network/managed.py:/managed.py",
                     "tests/python-networks.py:/networks.py", "tests/python-inet.py:/inet.py"]
        else:
            extra = [f"{work}/targets:/", "tests/kubernetes.py:/kubernetes.py", "tests/python-node.py:/test.py"]
        subprocess.run([sys.executable, "src/nanofs/pack.py", "create", disk, "1" if args.netns else "4",
                        *common, *extra], check=True)
        if args.netns:
            run_networks(disk)
        else:
            run_node(disk)


if __name__ == "__main__":
    main()
