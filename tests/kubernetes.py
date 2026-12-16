"""What tests/python-control.py and tests/python-node.py share: a Kubernetes
control plane in guest Linux, and kubectl."""
import json, os, signal, ssl, subprocess, sys, time, urllib.request
data = sys.argv[1] if len(sys.argv) > 1 else "/tmp/etcd"
SERVER = "https://127.0.0.1:6443"
KEYS = "/tmp/keys"
os.makedirs(KEYS, exist_ok=True)
CONFIG = "/tmp/kubeconfig"
with open(f"{KEYS}/tokens", "w") as f: f.write('smoke-test,admin,admin,"system:masters"\n')
with open(CONFIG, "w") as f:
    json.dump({"apiVersion": "v1", "kind": "Config", "current-context": "guest",
               "clusters": [{"name": "guest", "cluster": {"server": SERVER, "insecure-skip-tls-verify": True}}],
               "users": [{"name": "admin", "user": {"token": "smoke-test"}}],
               "contexts": [{"name": "guest", "context": {"cluster": "guest", "user": "admin"}}]}, f)
LOG_TAIL = 2500  # Characters of each log that a failure shows
logs, children = {}, {}


def start(name, *args):
    logs[name] = f"/tmp/{name}.log"
    children[name] = subprocess.Popen([f"/{name}" if os.path.exists(f"/{name}") else name, *args], stdout=open(logs[name], "ab"), stderr=subprocess.STDOUT)


def kubectl(*args, ok=True, **more):
    r = subprocess.run(["/kubectl", f"--kubeconfig={CONFIG}", "--cache-dir=/tmp/kubectl", *args],
                       capture_output=True, text=True, timeout=90, **more)
    assert (r.returncode == 0) == ok, (args, r.stdout[-500:], r.stderr[-500:])
    return r.stdout if ok else r.stderr


def get(*args): return json.loads(kubectl("get", *args, "-o", "json"))


def apply(*objects):
    kubectl("apply", "-f", "-", input=json.dumps({"apiVersion": "v1", "kind": "List", "items": objects}))


def until(what, work, seconds=60):
    end = time.monotonic() + seconds
    while True:
        for name, child in children.items(): assert child.poll() is None, f"{name} exited {child.returncode}"
        try: result = work()
        except (AssertionError, KeyError, IndexError) as error: result, last = None, error
        else: last = result
        if result: return result
        assert time.monotonic() < end, f"{what}: {last}"
        time.sleep(0.2)


def etcd():
    start("etcd", "--data-dir", data, "--log-level", "warn", "--listen-client-urls=http://127.0.0.1:2379",
          "--advertise-client-urls=http://127.0.0.1:2379", "--listen-peer-urls=http://127.0.0.1:2380",
          "--initial-advertise-peer-urls=http://127.0.0.1:2380", "--initial-cluster=default=http://127.0.0.1:2380")


def apiserver():
    start("kube-apiserver", "--etcd-servers=http://127.0.0.1:2379", f"--cert-dir={KEYS}",
          "--service-account-issuer=https://kubernetes.default.svc", "--service-account-key-file=/pki/sa.pub",
          "--service-account-signing-key-file=/pki/sa.key", "--service-cluster-ip-range=10.96.0.0/16",
          "--kubelet-preferred-address-types=InternalIP", "--authorization-mode=RBAC", f"--token-auth-file={KEYS}/tokens",
          "--bind-address=0.0.0.0", "--advertise-address=192.0.2.1")
    until("API server ready", lambda: kubectl("get", "--raw", "/readyz") == "ok")


def step(name, work):
    t = time.monotonic()
    result = work()
    print(f"{name} ({time.monotonic() - t:.1f} s)" + (f": {result}" if result else ""), flush=True)


def labelled(kind, name, spec, **more):
    return {"apiVersion": "v1", "kind": kind, "metadata": {"name": name, "labels": {"app": name}}, **spec, **more}


def controllers():
    start("kube-controller-manager", f"--kubeconfig={CONFIG}", "--service-account-private-key-file=/pki/sa.key",
          "--use-service-account-credentials", "--bind-address=127.0.0.1", "--leader-elect=false",
          f"--root-ca-file={KEYS}/apiserver.crt")
    start("kube-scheduler", f"--kubeconfig={CONFIG}", "--bind-address=127.0.0.1", "--leader-elect=false")
    until("default service account", lambda: get("serviceaccount", "default"))


def visit(url):
    """What a GET in a process of its own gets; a failure is an OSError."""
    tls = ssl._create_unverified_context()
    request = urllib.request.Request(url, headers={"Authorization": "Bearer smoke-test"})
    return urllib.request.urlopen(request, timeout=5, context=tls if url.startswith("https") else None).read().decode()


def ip(*args): return subprocess.run(["/bin/busybox", "ip", *args], check=True, capture_output=True, text=True).stdout


def control_plane():
    step("etcd and the API server", lambda: (etcd(), apiserver())[1])
    step("controller manager and scheduler", controllers)


def check(work, name, clean=lambda: None):
    """Runs the checks and ends the programs; if one fails, shows their logs."""
    try:
        work()
        memory = [int(line.split()[1]) // 1024 for c in children.values() for line in open(f"/proc/{c.pid}/status") if line.startswith("VmRSS")]
        print("resident MB:", dict(zip(children, memory)))
        for child in reversed(children.values()):
            child.send_signal(signal.SIGTERM)
            child.wait(60)
        print(f"{name} checks passed")
    except BaseException:
        for log_name, log in logs.items(): print(f"== {log_name}\n" + open(log, errors="replace").read()[-LOG_TAIL:])
        for child in children.values(): child.kill()
        clean()
        raise
