# A Kubernetes control plane without the host service: etcd, the API server,
# the controller manager and the scheduler, driven by kubectl. Objects,
# permissions, custom resources, deployments whose pods get bound to a node
# that does not exist, watches, and recovery after all four are killed. With a
# kube-proxy at /kube-proxy and iptables (nft) in /usr/sbin, also services in
# front of two pods, which are only web servers in network namespaces. Not
# part of tests/processes, as it needs the Kubernetes programs (Linux, arm64;
# 1.31.2 is known to work) and takes a minute:
#
#   openssl genrsa -out sa.key 2048 && openssl rsa -in sa.key -pubout -out sa.pub
#   ./diskfs/pack control.img --size 4G build/python-root:/ \
#       linux/service:/linux/service diskfs/image.py:/diskfs/image.py hosts:/etc/hosts \
#       sa.key:/pki/sa.key sa.pub:/pki/sa.pub etcd:/etcd kubectl:/kubectl \
#       kube-apiserver:/kube-apiserver kube-scheduler:/kube-scheduler \
#       kube-controller-manager:/kube-controller-manager tests/python-control.py:/test.py
#   build/nano --no-linux-service --guest-disk control.img:/ --guest-tmpfs /tmp \
#       build/kernel.bin python3=/usr/bin/python3.12 -- \
#       /linux/service/guest.py /usr/bin/python3.12 /test.py /data
#
# The argument is etcd's data directory: one under /tmp keeps it in memory.
import http.server, json, os, signal, ssl, subprocess, sys, time, urllib.error, urllib.request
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
logs, children, pods = {}, {}, []


def start(name, *args):
    logs[name] = f"/tmp/{name}.log"
    children[name] = subprocess.Popen([f"/{name}", *args], stdout=open(logs[name], "ab"), stderr=subprocess.STDOUT)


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
          "--authorization-mode=RBAC", f"--token-auth-file={KEYS}/tokens",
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


def objects():
    apply(labelled("ConfigMap", "settings", {"data": {"colour": "blue"}}))
    apply(labelled("ConfigMap", "settings", {"data": {"colour": "green"}}))
    assert get("configmap", "settings")["data"] == {"colour": "green"}
    kubectl("patch", "configmap", "settings", "--type=merge", "-p", '{"data":{"size":"2"}}')
    assert get("configmap", "settings")["data"] == {"colour": "green", "size": "2"}
    kubectl("create", "secret", "generic", "hidden", "--from-literal=word=xyzzy")
    assert get("secret", "hidden")["data"]["word"] == "eHl6enk="
    assert "NotFound" in kubectl("get", "configmap", "missing", ok=False)
    assert "invalid" in kubectl("create", "configmap", "Bad_Name", ok=False).lower()


def permissions():
    kubectl("create", "serviceaccount", "reader")
    kubectl("create", "role", "reads", "--verb=get,list", "--resource=configmaps")
    kubectl("create", "rolebinding", "reads", "--role=reads", "--serviceaccount=default:reader")
    token = kubectl("create", "token", "reader").strip()
    r = lambda *a: subprocess.run(["/kubectl", f"--server={SERVER}", "--insecure-skip-tls-verify", f"--token={token}",
                                   "--kubeconfig=/dev/null", "--cache-dir=/tmp/reader", *a], capture_output=True, text=True)
    assert r("get", "configmap", "settings").returncode == 0
    assert "Forbidden" in r("get", "secrets").stderr


def custom():
    apply({"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition", "metadata": {"name": "toys.example.com"},
           "spec": {"group": "example.com", "scope": "Namespaced", "names": {"plural": "toys", "singular": "toy", "kind": "Toy"},
                    "versions": [{"name": "v1", "served": True, "storage": True, "schema": {"openAPIV3Schema": {
                        "type": "object", "properties": {"spec": {"type": "object", "properties": {"wheels": {"type": "integer"}}}}}}}]}})
    kubectl("wait", "--for=condition=Established", "crd/toys.example.com", "--timeout=30s")
    toy = {"apiVersion": "example.com/v1", "kind": "Toy", "metadata": {"name": "car"}, "spec": {"wheels": 4}}
    until("custom resource", lambda: apply(toy) or True)
    assert get("toy", "car")["spec"]["wheels"] == 4
    toy["spec"]["wheels"] = "four"
    kubectl("apply", "-f", "-", ok=False, input=json.dumps(toy))


def scheduling():
    # A node nobody runs: its pods get bound, and never start.
    apply({"apiVersion": "v1", "kind": "Node", "metadata": {"name": "paper"}})
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    size = {"cpu": "8", "memory": "8Gi", "pods": "110"}
    kubectl("patch", "node", "paper", "--subresource=status", "--type=merge", "-p", json.dumps({"status": {
        "capacity": size, "allocatable": size, "addresses": [{"type": "InternalIP", "address": "192.0.2.1"}],
        "conditions": [{"type": "Ready", "status": "True", "reason": "Paper", "lastHeartbeatTime": now, "lastTransitionTime": now}]}}))
    until("node taint to go", lambda: not get("node", "paper")["spec"].get("taints"))
    kubectl("create", "deployment", "web", "--image=example/web", "--replicas=3")
    bound = lambda: [p["spec"].get("nodeName") for p in get("pods", "-l", "app=web")["items"]]
    until("3 bound pods", lambda: bound() == ["paper"] * 3)
    kubectl("scale", "deployment", "web", "--replicas=5")
    until("5 bound pods", lambda: bound() == ["paper"] * 5)
    kubectl("expose", "deployment", "web", "--port=80")
    assert get("service", "web")["spec"]["clusterIP"].startswith("10.96.")


def visit(url):
    """What a GET in a process of its own gets; a failure is an OSError."""
    tls = ssl._create_unverified_context()
    request = urllib.request.Request(url, headers={"Authorization": "Bearer smoke-test"})
    return urllib.request.urlopen(request, timeout=5, context=tls if url.startswith("https") else None).read().decode()


class Pod:
    """A network namespace on the node's bridge with a web server that says
    its name and who asks. Stands in for a pod, as there is no kubelet."""
    def __init__(self, k, name):
        self.address = f"10.1.0.{k}"
        ready, go = os.pipe(), os.pipe()
        self.pid = os.fork()
        if not self.pid:
            os.unshare(os.CLONE_NEWNET)
            os.write(ready[1], b".")
            os.read(go[0], 1)
            ip("link", "set", "lo", "up")
            peer = ip("link").split("@")[0].split()[-1]
            ip("link", "set", peer, "name", "eth0")
            ip("addr", "add", f"{self.address}/24", "dev", "eth0")
            ip("link", "set", "eth0", "up")
            ip("route", "add", "default", "via", "10.1.0.1")

            class Handler(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(f"{name} {self.client_address[0]}".encode())
                def log_message(self, *args): pass
            server = http.server.ThreadingHTTPServer(("0.0.0.0", 8080), Handler)
            os.write(ready[1], b".")
            server.serve_forever()
        os.read(ready[0], 1)
        ip("link", "add", f"veth{k}", "type", "veth")
        peer = ip("link").split(f"veth{k}@")[1].split(":")[0]
        ip("link", "set", peer, "netns", str(self.pid))
        ip("link", "set", f"veth{k}", "master", "cni0")
        ip("link", "set", f"veth{k}", "up")
        os.write(go[1], b".")
        assert os.read(ready[0], 1)

    def visit(self, url):
        """visit() from inside, or None."""
        r, w = os.pipe()
        pid = os.fork()
        if not pid:
            os.setns(os.open(f"/proc/{self.pid}/ns/net", os.O_RDONLY), os.CLONE_NEWNET)
            try: os.write(w, visit(url).encode())
            except OSError: pass
            os._exit(0)
        os.close(w)
        answer = open(r).read()
        os.waitpid(pid, 0)
        return answer or None


def ip(*args): return subprocess.run(["/bin/busybox", "ip", *args], check=True, capture_output=True, text=True).stdout


def services():
    if not (os.path.exists("/kube-proxy") and os.path.exists("/usr/sbin/iptables")): return "no kube-proxy and iptables"
    ip("link", "add", "eth0", "type", "dummy")
    ip("addr", "add", "192.0.2.1/24", "dev", "eth0")
    ip("link", "set", "eth0", "up")
    ip("route", "add", "default", "via", "192.0.2.254")
    ip("link", "add", "cni0", "type", "bridge")
    ip("addr", "add", "10.1.0.1/24", "dev", "cni0")
    ip("link", "set", "cni0", "up")
    open("/proc/sys/net/ipv4/ip_forward", "w").write("1")
    start("kube-proxy", f"--kubeconfig={CONFIG}", "--hostname-override=paper", "--proxy-mode=iptables", "--cluster-cidr=10.1.0.0/16",
          "--bind-address=192.0.2.1", "--conntrack-max-per-core=0", "--conntrack-min=0",
          "--conntrack-tcp-timeout-established=0", "--conntrack-tcp-timeout-close-wait=0")
    kubectl("create", "deployment", "pair", "--image=example/pair", "--replicas=2")
    kubectl("expose", "deployment", "pair", "--port=80", "--target-port=8080", "--type=NodePort")
    kubectl("create", "service", "clusterip", "nobody", "--tcp=80:80")
    bound = lambda: [p["metadata"]["name"] for p in get("pods", "-l", "app=pair")["items"] if p["spec"].get("nodeName")]
    until("2 bound pods", lambda: len(bound()) == 2)
    names = bound()
    pods.extend(Pod(k, name) for k, name in enumerate(names, 2))

    def status(k, ready):
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        kubectl("patch", "pod", names[k], "--subresource=status", "--type=merge", "-p", json.dumps({"status": {
            "phase": "Running", "podIP": pods[k].address, "podIPs": [{"ip": pods[k].address}],
            "conditions": [{"type": "Ready", "status": str(ready), "lastTransitionTime": now}]}}))
    for k in 0, 1: status(k, True)
    spec = get("service", "pair")["spec"]
    service, port = f"http://{spec['clusterIP']}", spec["ports"][0]["nodePort"]

    def answers(work, url):
        """Who answers, and whom they saw asking."""
        found = [work(url) for _ in range(12)]
        return {tuple(a.split()) for a in found} if all(found) else set()

    def here(url):
        try: return visit(url)
        except OSError: return None
    both = lambda seen: lambda found: {name for name, _ in found} == set(names) and {who for _, who in found} <= seen
    logs["rules"] = "/tmp/rules"
    until("rules", lambda: "pair" in show())
    until("both pods from the first", lambda: both({pods[0].address, "10.1.0.1"})(answers(pods[0].visit, service)))
    until("both pods from the node", lambda: both({"10.1.0.1", "192.0.2.1"})(answers(here, service)))
    until("both pods at the node's port", lambda: both({"10.1.0.1", "192.0.2.1"})(answers(here, f"http://192.0.2.1:{port}")))
    # The API server, by the address that every pod gets for it.
    assert pods[1].visit("https://10.96.0.1/readyz") == "ok"
    nobody = get("service", "nobody")["spec"]["clusterIP"]
    until("a refusal where nobody serves", lambda: refused(f"http://{nobody}"))
    # A pod that is no longer ready gets no more visitors.
    status(0, False)
    until("one pod", lambda: {name for name, _ in answers(pods[1].visit, service)} == {names[1]})
    kubectl("delete", "service", "pair")
    until("the service to go", lambda: here(service) is None)
    child = children.pop("kube-proxy")
    child.terminate()
    child.wait(30)
    for pod in pods:
        os.kill(pod.pid, signal.SIGKILL)
        os.waitpid(pod.pid, 0)
    pods.clear()
    kubectl("delete", "deployment", "pair")


def show():
    """The rules, also for the report if a check fails."""
    rules = subprocess.run(["/usr/sbin/iptables-save"], check=True, capture_output=True, text=True).stdout
    with open(logs["rules"], "w") as f: f.write(rules)
    return rules


def refused(url):
    try: visit(url)
    except urllib.error.URLError as error: return isinstance(error.reason, ConnectionRefusedError)


def watching():
    w = subprocess.Popen(["/kubectl", f"--kubeconfig={CONFIG}", "--cache-dir=/tmp/kubectl", "get", "configmaps",
                          "--watch-only", "-o", "name"], stdout=subprocess.PIPE, text=True)
    time.sleep(2)
    for k in range(3): kubectl("create", "configmap", f"seen{k}")
    got = [w.stdout.readline().strip() for _ in range(3)]
    w.kill(); w.wait()
    assert got == [f"configmap/seen{k}" for k in range(3)], got


def many():
    apply(*[labelled("ConfigMap", f"bulk{k}", {"data": {"text": "x" * 2000}}) for k in range(200)])
    assert len(get("configmaps")["items"]) >= 200


def namespace():
    kubectl("create", "namespace", "brief")
    kubectl("create", "configmap", "gone", "-n", "brief")
    kubectl("delete", "namespace", "brief", "--timeout=60s")
    kubectl("get", "namespace", "brief", ok=False)


def restart():
    # Everything killed, then back from etcd's files.
    for name in ("kube-scheduler", "kube-controller-manager", "kube-apiserver", "etcd"):
        child = children.pop(name)
        child.kill()
        child.wait()
    etcd()
    apiserver()
    controllers()
    assert get("configmap", "settings")["data"] == {"colour": "green", "size": "2"}
    kubectl("delete", "deployment", "web")
    until("pods to go", lambda: all("deletionTimestamp" in p["metadata"] for p in get("pods", "-l", "app=web")["items"]))


try:
    step("etcd and the API server", lambda: (etcd(), apiserver())[1])
    step("controller manager and scheduler", controllers)
    for work in (objects, permissions, custom, scheduling, services, watching, many, namespace, restart): step(work.__name__, work)
    memory = [int(line.split()[1]) // 1024 for name, c in children.items() for line in open(f"/proc/{c.pid}/status") if line.startswith("VmRSS")]
    print("resident MB:", dict(zip(children, memory)))
    for child in reversed(children.values()):
        child.send_signal(signal.SIGTERM)
        child.wait(60)
    print("control plane checks passed")
except BaseException:
    for name, log in logs.items(): print(f"== {name}\n" + open(log, errors="replace").read()[-2500:])
    for child in children.values(): child.kill()
    for pod in pods: os.kill(pod.pid, signal.SIGKILL)
    raise
