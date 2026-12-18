# Containers without the host service: runc by itself, then containerd, which
# imports an image, unpacks it on an overlay and starts runc through its shim.
# Each container has a loopback of its own, and two are put on a bridge.
# Not part of tests/processes, as it needs the programs (Linux, arm64; runc
# 1.1.13 and containerd 1.7.18 are known to work) and glibc with libseccomp
# where runc is linked to them. With the bridge, ptp and host-local network
# plugins (v1.10.0 of github.com/containernetworking/plugins) in /opt/cni/bin
# it tries those too, and masquerading if there is an iptables (nft, 1.8.11):
#
#   ./diskfs/pack containers.img --size 2G build/python-root:/ \
#       src/nanolin/ext:/linux/service diskfs/image.py:/diskfs/image.py hosts:/etc/hosts \
#       runc:/usr/bin/runc containerd:/usr/bin/containerd ctr:/usr/bin/ctr \
#       containerd-shim-runc-v2:/usr/bin/containerd-shim-runc-v2 \
#       tests/python-containers.py:/test.py
#   build/nano --no-linux-service --guest-disk containers.img:/ --guest-tmpfs /tmp \
#       build/kernel.bin python3=/usr/bin/python3.12 -- \
#       /linux/service/guest.py /usr/bin/python3.12 /test.py
import ctypes, hashlib, io, json, os, shutil, socket, subprocess, tarfile, time
os.environ["PATH"] = "/usr/bin:/bin:/usr/sbin:/sbin"
BUNDLE, ROOT, OUTPUT = "/bundle", "/bundle/rootfs", "/tmp/output"
IMAGE = "docker.io/library/test:1"


def run(*args, code=0):
    # To a file, and a new one each time: a detached container keeps its
    # output open and may still write to it.
    if os.path.exists(OUTPUT): os.unlink(OUTPUT)
    with open(OUTPUT, "w") as f:
        done = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=f, stderr=f, timeout=60)
    text = open(OUTPUT).read()
    assert done.returncode == code, (args, done.returncode, text[-1500:])
    return text


def until(what, work, seconds=20):
    end = time.monotonic() + seconds
    while not work():
        assert time.monotonic() < end, what
        time.sleep(0.05)


def step(work):
    start = time.monotonic()
    work()
    print(f"{work.__name__.replace('_', ' ')} ({time.monotonic() - start:.1f} s)", flush=True)


def prepare():
    for path in ("/run", "/var/lib", "/root", f"{ROOT}/bin", f"{ROOT}/lib"): os.makedirs(path, exist_ok=True)
    assert ctypes.CDLL(None).mount(b"tmpfs", b"/run", b"tmpfs", 0, None) == 0
    with open("/etc/resolv.conf", "w") as f: f.write("nameserver 127.0.0.1\n")
    shutil.copy("/lib/ld-musl-aarch64.so.1", f"{ROOT}/lib")
    shutil.copy("/bin/busybox", f"{ROOT}/bin")
    for name in ("sh", "ps", "id", "cat", "hostname", "sleep", "mount", "touch", "ip", "nc"): os.symlink("busybox", f"{ROOT}/bin/{name}")
    os.chdir(BUNDLE)
    run("runc", "spec")


def bundle(script):
    with open("config.json") as f: config = json.load(f)
    config["process"].update(terminal=False, args=["/bin/sh", "-c", script])
    with open("config.json", "w") as f: json.dump(config, f)


def status(name): return json.loads(run("runc", "state", name))["status"]


def container():
    bundle("echo hello; id -u; hostname; cat /proc/self/cgroup; ps; mount; touch /x || exit 7")
    text = run("runc", "run", "one", code=7)
    assert text.startswith("hello\n0\nrunc\n0::/\n"), text
    assert "    1 0 " in text and "/dev/root on / type ext4 (ro)" in text, text
    # Files of /proc to hide that are not there stay that way.
    assert "/proc/kcore" not in text and "Read-only file system" in text, text


def running_container():
    bundle("trap 'echo stopped; exit 3' TERM; echo up; while :; do sleep 0.1; done")
    run("runc", "run", "--detach", "--pid-file", "/tmp/pid", "two")
    assert status("two") == "running"
    assert os.path.isdir(f"/proc/{open('/tmp/pid').read()}")
    text = run("runc", "exec", "--env", "A=b", "--cwd", "/bin", "two", "/bin/sh", "-c", "pwd; echo $A; ps; exit 5", code=5)
    assert text.startswith("/bin\nb\n") and "    1 0 " in text, text
    run("runc", "update", "--pids-limit", "20", "two")
    assert run("runc", "exec", "two", "/bin/cat", "/sys/fs/cgroup/pids.max") == "20\n"
    run("runc", "kill", "two", "TERM")
    until("two stopped", lambda: status("two") == "stopped")
    run("runc", "delete", "two")


def created_container():
    bundle("sleep 100")
    run("runc", "create", "three")
    assert status("three") == "created"
    run("runc", "start", "three")
    assert status("three") == "running"
    run("runc", "kill", "three", "KILL")
    until("three stopped", lambda: status("three") == "stopped")
    run("runc", "delete", "three")
    assert os.listdir("/run/runc") == []


SERVE = "echo $0 | nc -l -p 8080 & sleep 1; nc 127.0.0.1 8080 </dev/null; wait"


def networks():
    # Both have port 8080, and so does somebody out here.
    with socket.create_server(("127.0.0.1", 8080)):
        for name in ("six", "seven"):
            bundle("until test -e /sys/fs/cgroup/never; do sleep 1; done")
            run("runc", "run", "--detach", name)
            text = run("runc", "exec", name, "/bin/ip", "addr")
            assert "lo: <LOOPBACK,UP,LOWER_UP>" in text and "inet 127.0.0.1/8 scope host lo" in text, text
        exec = [subprocess.Popen(["runc", "exec", name, "/bin/sh", "-c", SERVE, name], stdout=subprocess.PIPE, text=True)
                for name in ("six", "seven")]
        assert [e.communicate(timeout=30)[0] for e in exec] == ["six\n", "seven\n"]
    for name in ("six", "seven"): run("runc", "delete", "--force", name)


def inside(netns, *commands):
    """Runs ip in a network namespace."""
    fd = os.open(netns, os.O_RDONLY)
    for command in commands:
        subprocess.run(["/bin/busybox", "ip", *command], check=True,
                       preexec_fn=lambda: ctypes.CDLL(None).setns(fd, 0) and 1 / 0)
    os.close(fd)


def bridged_containers():
    """Two pods and their node, set up with ip as a network plugin does."""
    def ip(*args): return run("/bin/busybox", "ip", *args)
    ip("link", "add", "cni0", "type", "bridge")
    ip("addr", "add", "10.1.0.1/24", "dev", "cni0")
    ip("link", "set", "cni0", "up")
    bundle("until test -e /sys/fs/cgroup/never; do sleep 1; done")
    for k, name in enumerate(("eight", "nine"), 2):
        run("runc", "run", "--detach", "--pid-file", "/tmp/pid", name)
        pid = open("/tmp/pid").read()
        ip("link", "add", f"veth{k}", "type", "veth")
        # This ip has no way to name the other end.
        peer = ip("link").split(f"veth{k}@")[1].split(":")[0]
        ip("link", "set", peer, "netns", pid)
        ip("link", "set", f"veth{k}", "master", "cni0")
        ip("link", "set", f"veth{k}", "up")
        inside(f"/proc/{pid}/ns/net", ("link", "set", peer, "name", "eth0"), ("addr", "add", f"10.1.0.{k}/24", "dev", "eth0"),
               ("link", "set", "eth0", "up"), ("route", "add", "default", "via", "10.1.0.1"))
    server = subprocess.Popen(["runc", "exec", "nine", "/bin/sh", "-c", "for k in 1 2; do echo from nine | nc -l -p 80; done"])
    time.sleep(1)
    assert run("runc", "exec", "eight", "/bin/sh", "-c", "nc 10.1.0.3 80 </dev/null") == "from nine\n"
    time.sleep(0.5)
    with socket.create_connection(("10.1.0.3", 80), timeout=5) as node:
        assert node.getsockname()[0] == "10.1.0.1" and node.makefile().read() == "from nine\n"
    assert server.wait(20) == 0
    assert "default via 10.1.0.1" in run("runc", "exec", "eight", "/bin/ip", "route")
    for name in ("eight", "nine"): run("runc", "delete", "--force", name)
    until("the links went with the containers", lambda: "veth" not in ip("link"))
    ip("link", "del", "cni0")


PLUGINS = "/opt/cni/bin"


def plugin(command, name, config, netns):
    """Calls a network plugin as a container runtime does."""
    env = dict(os.environ, CNI_COMMAND=command, CNI_CONTAINERID=name, CNI_NETNS=netns, CNI_IFNAME="eth0", CNI_PATH=PLUGINS)
    done = subprocess.run([f"{PLUGINS}/{config['type']}"], env=env, input=json.dumps(config), capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, (command, done.returncode, done.stdout[-1500:], done.stderr[-1500:])
    return json.loads(done.stdout) if done.stdout.strip() else None


def plugged_containers():
    """Two pods on the standard bridge plugin's network, then on ptp's, where
    the node routes between them. Both have IPv4 and IPv6."""
    ipam = {"type": "host-local", "dataDir": "/run/cni", "ranges": [[{"subnet": "10.2.0.0/24"}], [{"subnet": "fd00:2::/64"}]]}
    everywhere = {"routes": [{"dst": "0.0.0.0/0"}, {"dst": "::/0"}]}
    bundle("until test -e /sys/fs/cgroup/never; do sleep 1; done")
    pods = {}
    for name in ("ten", "eleven"):
        run("runc", "run", "--detach", "--pid-file", "/tmp/pid", name)
        pods[name] = f"/proc/{open('/tmp/pid').read()}/ns/net"
    # Masquerading is iptables' work, if it is there.
    masquerade = {"ipMasq": os.path.exists("/usr/sbin/iptables")}
    if not masquerade["ipMasq"]: print("no iptables to masquerade with")
    rules = lambda: run("iptables", "-t", "nat", "-S") if masquerade["ipMasq"] else ""
    ip = lambda *args: run("/bin/busybox", "ip", *args)
    # Somewhere for packets to leave to, which does not know the pods.
    run("runc", "run", "--detach", "--pid-file", "/tmp/pid", "world")
    ip("link", "add", "out", "type", "veth")
    peer = ip("link").split("out@")[1].split(":")[0]
    ip("link", "set", peer, "netns", open("/tmp/pid").read())
    ip("addr", "add", "192.168.0.1/24", "dev", "out")
    ip("link", "set", "out", "up")
    ip("route", "add", "default", "via", "192.168.0.2")
    inside(f"/proc/{open('/tmp/pid').read()}/ns/net", ("addr", "add", "192.168.0.2/24", "dev", peer), ("link", "set", peer, "up"))
    for network in ({"type": "bridge", "bridge": "cni0", "isDefaultGateway": True, "hairpinMode": True, "ipam": ipam},
                    {"type": "ptp", "ipam": ipam | everywhere}):
        network |= {"cniVersion": "1.0.0", "name": network["type"]} | masquerade
        results = {}
        for name, netns in pods.items():
            results[name] = plugin("ADD", name, network, netns)
            plugin("CHECK", name, network | {"prevResult": results[name]}, netns)
        assert [[ip["address"].split("/")[0] for ip in result["ips"]] for result in results.values()] \
            == [["10.2.0.2", "fd00:2::2"], ["10.2.0.3", "fd00:2::3"]]
        assert "default via 10.2.0.1" in run("runc", "exec", "ten", "/bin/ip", "route")
        server = subprocess.Popen(["runc", "exec", "eleven", "/bin/sh", "-c", "for k in 1 2 3; do echo from eleven | nc -l -p 80; done"])
        time.sleep(1)
        assert run("runc", "exec", "ten", "/bin/sh", "-c", "nc 10.2.0.3 80 </dev/null") == "from eleven\n"
        for address, own in (("10.2.0.3", "10.2.0.1"), ("fd00:2::3", "fd00:2::1")):
            time.sleep(0.5)
            with socket.create_connection((address, 80), timeout=5) as node:
                assert node.getsockname()[0] == own and node.makefile().read() == "from eleven\n"
        assert server.wait(20) == 0
        if masquerade["ipMasq"]:
            assert rules().count("MASQUERADE") == 2
            server = subprocess.Popen(["runc", "exec", "world", "/bin/sh", "-c", "echo from world | nc -l -p 80"])
            time.sleep(0.5)
            assert run("runc", "exec", "ten", "/bin/sh", "-c", "nc 192.168.0.2 80 </dev/null") == "from world\n"
            assert server.wait(20) == 0
        for name, netns in pods.items():
            plugin("DEL", name, network | {"prevResult": results[name]}, netns)
            assert "eth0" not in run("runc", "exec", name, "/bin/ip", "link")
        assert "veth" not in ip("link") and "MASQUERADE" not in rules()
        assert not [f for f in os.listdir(f"/run/cni/{network['name']}") if f[0].isdigit()]
    for name in (*pods, "world"): run("runc", "delete", "--force", name)
    ip("link", "del", "cni0")


def image():
    """A docker archive with the bundle's root as its only layer."""
    layer = io.BytesIO()
    with tarfile.open(fileobj=layer, mode="w") as tar: tar.add(ROOT, arcname=".")
    layer = layer.getvalue()
    config = {"architecture": "arm64", "os": "linux", "config": {"Env": ["PATH=/bin"], "Cmd": ["/bin/sh"]},
              "rootfs": {"type": "layers", "diff_ids": [f"sha256:{hashlib.sha256(layer).hexdigest()}"]}}
    manifest = [{"Config": "config.json", "RepoTags": [IMAGE], "Layers": ["layer.tar"]}]
    with tarfile.open("/tmp/image.tar", "w") as tar:
        for name, data in (("config.json", json.dumps(config).encode()), ("layer.tar", layer),
                           ("manifest.json", json.dumps(manifest).encode())):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))


def import_image():
    image()
    run("ctr", "images", "import", "/tmp/image.tar")
    assert IMAGE in run("ctr", "images", "ls", "--quiet")


def containerd_container():
    text = run("ctr", "run", "--rm", IMAGE, "four", "/bin/sh", "-c", "echo hello; mount; ip link; touch /x && cat /x; ps")
    assert text.startswith("hello\noverlay on / type overlay (rw)\n") and "    1 0 " in text and "lo: <LOOPBACK,UP," in text, text


def containerd_task():
    run("ctr", "run", "--detach", "--net-host", IMAGE, "five", "/bin/sleep", "100")
    assert "RUNNING" in run("ctr", "tasks", "ls")
    assert "/bin/sleep 100" in run("ctr", "tasks", "exec", "--exec-id", "x", "five", "/bin/ps")
    run("ctr", "tasks", "kill", "--signal", "KILL", "five")
    until("five stopped", lambda: "STOPPED" in run("ctr", "tasks", "ls"))
    assert "137" in run("ctr", "tasks", "rm", "five")
    run("ctr", "containers", "rm", "five")
    assert run("ctr", "containers", "ls", "--quiet") == ""


for work in (prepare, container, running_container, created_container, networks, bridged_containers): step(work)
if os.path.exists(PLUGINS): step(plugged_containers)
else: print("no network plugins to try")
with open("/tmp/containerd.log", "w") as log:
    daemon = subprocess.Popen(["containerd"], stdin=subprocess.DEVNULL, stdout=log, stderr=log)
try:
    until("containerd's socket", lambda: os.path.exists("/run/containerd/containerd.sock"))
    for work in (import_image, containerd_container, containerd_task): step(work)
except BaseException:
    print(open("/tmp/containerd.log").read()[-3000:])
    raise
daemon.terminate()
assert daemon.wait(20) == 0
print("container checks passed")
