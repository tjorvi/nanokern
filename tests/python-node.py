# A Kubernetes node without the host service: the control plane of
# tests/python-control.py, with a kubelet that runs pods through containerd and
# runc on a bridge network. Pods with probes, configuration, secrets and a
# token, one that fails, and their removal; then CoreDNS and a deployment
# behind a service, found by name, scaled and replaced. Not part of
# tests/processes, as it needs all these programs (Linux, arm64) and takes two
# minutes. Known to work are Kubernetes 1.31.2, CoreDNS 1.11.3, containerd
# 1.7.18, runc 1.1.13 and the network plugins 1.10.0. Pack them as that test
# says, at 4 GB, and add
#
#   kubelet:/kubelet kube-proxy:/kube-proxy coredns:/coredns pause:/pause
#   containerd, containerd-shim-runc-v2, ctr and runc in /usr/bin
#   bridge, host-local, loopback and portmap in /opt/cni/bin
#   iptables (nft) in /usr/sbin, and the glibc and libseccomp these link to
#   build/python-root/lib/ld-musl-aarch64.so.1:/lib/ld-musl-aarch64.so.1
#
# The images are made in the guest, so nothing is fetched.
import hashlib, io, tarfile, threading
from kubernetes import *
os.environ["PATH"] = "/usr/bin:/bin:/usr/sbin:/sbin"
NODE = "guest"
SOCKET = "/run/containerd/containerd.sock"
REGISTRY = "registry.k8s.io"


def run(*args): 
    done = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, (args, done.stdout[-1000:], done.stderr[-1000:])
    return done.stdout


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f: f.write(text)


def prepare():
    for path in ("/run", "/var/lib/kubelet", "/var/log", "/root", "/sbin", "/etc/cni/net.d"): os.makedirs(path, exist_ok=True)
    for name in ("mount", "umount", "sh", "ip"):
        if not os.path.lexists(f"/bin/{name}"): os.symlink("busybox", f"/bin/{name}")
    run("mount", "-t", "tmpfs", "tmpfs", "/run")
    write("/etc/resolv.conf", "nameserver 127.0.0.1\n")
    ip("link", "add", "eth0", "type", "dummy")
    ip("addr", "add", "192.0.2.1/24", "dev", "eth0")
    ip("link", "set", "eth0", "up")
    ip("route", "add", "default", "via", "192.0.2.254")


def image(name, files, command):
    """Imports an image of one layer: {path in it: path here}."""
    layer = io.BytesIO()
    with tarfile.open(fileobj=layer, mode="w") as tar:
        for to, at in files.items():
            if at.startswith("->"):
                link = tarfile.TarInfo(to)
                link.type, link.linkname = tarfile.SYMTYPE, at[2:]
                tar.addfile(link)
            else: tar.add(at, arcname=to)
    layer = layer.getvalue()
    config = {"architecture": "arm64", "os": "linux", "config": {"Env": ["PATH=/bin"], "Cmd": command},
              "rootfs": {"type": "layers", "diff_ids": [f"sha256:{hashlib.sha256(layer).hexdigest()}"]}}
    manifest = [{"Config": "config.json", "RepoTags": [name], "Layers": ["layer.tar"]}]
    with tarfile.open("/tmp/image.tar", "w") as tar:
        for at, content in (("config.json", json.dumps(config).encode()), ("layer.tar", layer),
                            ("manifest.json", json.dumps(manifest).encode())):
            info = tarfile.TarInfo(at)
            info.size = len(content)
            tar.addfile(info, io.BytesIO(content))
    run("ctr", "--namespace=k8s.io", "images", "import", "/tmp/image.tar")
    os.unlink("/tmp/image.tar")


def runtime():
    write("/etc/containerd/config.toml", f"""version = 2
[plugins."io.containerd.grpc.v1.cri"]
  sandbox_image = "{REGISTRY}/pause:3.10"
  tolerate_missing_hugetlb_controller = true
""")
    write("/etc/cni/net.d/10-pods.conflist", json.dumps({"cniVersion": "1.0.0", "name": "pods", "plugins": [
        {"type": "bridge", "bridge": "cni0", "isGateway": True, "ipMasq": True, "hairpinMode": True,
         "ipam": {"type": "host-local", "ranges": [[{"subnet": "10.1.0.0/24"}]], "routes": [{"dst": "0.0.0.0/0"}]}}]}))
    start("containerd")
    until("containerd's socket", lambda: os.path.exists(SOCKET))
    image(f"{REGISTRY}/pause:3.10", {"pause": "/pause"}, ["/pause"])
    image("example/busybox:1", {"bin/busybox": "/bin/busybox", "lib/ld-musl-aarch64.so.1": "/lib/ld-musl-aarch64.so.1",
          **{f"bin/{n}": "->busybox" for n in ("sh", "cat", "ls", "sleep", "nc", "wget", "nslookup", "ip", "hostname", "env", "id")}}, ["/bin/sh"])


def kubelet():
    write("/etc/kubelet.json", json.dumps({
        "apiVersion": "kubelet.config.k8s.io/v1beta1", "kind": "KubeletConfiguration",
        "authentication": {"anonymous": {"enabled": True}, "webhook": {"enabled": False}},
        "authorization": {"mode": "AlwaysAllow"}, "cgroupDriver": "cgroupfs", "failSwapOn": False,
        "clusterDNS": ["10.96.0.10"], "clusterDomain": "cluster.local",
        "containerRuntimeEndpoint": f"unix://{SOCKET}",
        "evictionHard": {"imagefs.available": "0%", "nodefs.available": "0%", "nodefs.inodesFree": "0%"},
        "imageGCHighThresholdPercent": 100}))
    start("kubelet", "--config=/etc/kubelet.json", f"--kubeconfig={CONFIG}", f"--hostname-override={NODE}", "--node-ip=192.0.2.1")
    until("a ready node", lambda: any(c["type"] == "Ready" and c["status"] == "True" for c in get("node", NODE)["status"]["conditions"]), 60)


def pod(name, script, **spec):
    container = {"name": "main", "image": "example/busybox:1", "imagePullPolicy": "Never", "command": ["/bin/sh", "-c", script]}
    container.update({k: spec.pop(k) for k in ("env", "volumeMounts", "readinessProbe", "livenessProbe", "resources", "lifecycle") if k in spec})
    return labelled("Pod", name, {"spec": {"containers": [container], "terminationGracePeriodSeconds": 2, **spec}})


def ready(name):
    return any(c["type"] == "Ready" and c["status"] == "True" for c in get("pod", name)["status"].get("conditions", []))


def one_pod():
    apply(pod("first", "echo started; trap 'exit 0' TERM; sleep 1000 & wait"))
    until("a running pod", lambda: ready("first"))
    status = get("pod", "first")["status"]
    assert status["podIP"].startswith("10.1.0.") and status["hostIP"] == "192.0.2.1", status
    assert kubectl("logs", "first") == "started\n"
    assert kubectl("exec", "first", "--", "/bin/hostname") == "first\n"
    assert status["podIP"] in kubectl("exec", "first", "--", "/bin/ip", "addr")
    assert kubectl("exec", "-i", "first", "--", "/bin/cat", input="through\n") == "through\n"


def settings():
    """Environment, configuration, secrets, a token and a shared directory."""
    kubectl("create", "configmap", "settings", "--from-literal=colour=green")
    kubectl("create", "secret", "generic", "hidden", "--from-literal=word=xyzzy")
    apply(pod("second", "cat /settings/colour; echo; echo $WORD; ls /var/run/secrets/kubernetes.io/serviceaccount; cat /scratch/note; echo $MINE",
              restartPolicy="Never",
              env=[{"name": "WORD", "valueFrom": {"secretKeyRef": {"name": "hidden", "key": "word"}}},
                   {"name": "MINE", "valueFrom": {"fieldRef": {"fieldPath": "metadata.name"}}}],
              initContainers=[{"name": "before", "image": "example/busybox:1", "imagePullPolicy": "Never",
                               "command": ["/bin/sh", "-c", "echo note > /scratch/note"],
                               "volumeMounts": [{"name": "scratch", "mountPath": "/scratch"}]}],
              volumeMounts=[{"name": "settings", "mountPath": "/settings"}, {"name": "scratch", "mountPath": "/scratch"}],
              volumes=[{"name": "settings", "configMap": {"name": "settings"}}, {"name": "scratch", "emptyDir": {}}]))
    until("the pod to finish", lambda: get("pod", "second")["status"]["phase"] == "Succeeded")
    assert kubectl("logs", "second").split() == ["green", "xyzzy", "ca.crt", "namespace", "token", "note", "second"], kubectl("logs", "second")


def failures():
    """A container that exits is started again, as is one whose probe fails."""
    apply(pod("broken", "echo try; exit 3"),
          pod("stuck", "sleep 1000", livenessProbe={"exec": {"command": ["/bin/cat", "/nothing"]}, "periodSeconds": 1, "failureThreshold": 1}))
    state = lambda name: get("pod", name)["status"]["containerStatuses"][0]
    until("restarts", lambda: state("broken")["restartCount"] > 0 and state("stuck")["restartCount"] > 0)
    assert state("broken")["lastState"]["terminated"]["exitCode"] == 3


def deletion():
    kubectl("delete", "pod", "first", "second", "broken", "stuck", "--timeout=60s")
    until("no containers", lambda: run("ctr", "--namespace=k8s.io", "tasks", "ls", "--quiet") == "")
    until("no links", lambda: "veth" not in ip("link"))


def proxy():
    start("kube-proxy", f"--kubeconfig={CONFIG}", f"--hostname-override={NODE}", "--proxy-mode=iptables", "--cluster-cidr=10.1.0.0/24",
          "--conntrack-max-per-core=0", "--conntrack-tcp-timeout-established=0", "--conntrack-tcp-timeout-close-wait=0")


def deployment(name, replicas, template):
    return {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": name, "namespace": template["metadata"].get("namespace", "default")},
            "spec": {"replicas": replicas, "selector": {"matchLabels": {"app": name}}, "template": template}}


def dns():
    """CoreDNS as clusters run it: it watches services and pods through the
    API server's own service, with its account's token."""
    image("example/coredns:1", {"coredns": "/coredns"}, ["/coredns"])
    meta = lambda name: {"name": name, "namespace": "kube-system"}
    rules = [{"apiGroups": [""], "resources": ["endpoints", "services", "pods", "namespaces"], "verbs": ["list", "watch"]},
             {"apiGroups": ["discovery.k8s.io"], "resources": ["endpointslices"], "verbs": ["list", "watch"]}]
    role = {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "dns"}
    ports = [{"name": "dns", "port": 53, "protocol": "UDP"}, {"name": "dns-tcp", "port": 53, "protocol": "TCP"}]
    template = {"metadata": {"labels": {"app": "dns"}, "namespace": "kube-system"}, "spec": {
        "serviceAccountName": "dns", "dnsPolicy": "Default",
        "containers": [{"name": "main", "image": "example/coredns:1", "imagePullPolicy": "Never", "args": ["/coredns", "-conf", "/etc/coredns/Corefile"],
                        "resources": {"limits": {"memory": "170Mi"}, "requests": {"cpu": "100m", "memory": "70Mi"}},
                        "volumeMounts": [{"name": "config", "mountPath": "/etc/coredns", "readOnly": True}],
                        "readinessProbe": {"httpGet": {"path": "/ready", "port": 8181}, "periodSeconds": 1},
                        "livenessProbe": {"httpGet": {"path": "/health", "port": 8080}, "initialDelaySeconds": 20},
                        "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                            "capabilities": {"add": ["NET_BIND_SERVICE"], "drop": ["ALL"]}}}],
        "volumes": [{"name": "config", "configMap": {"name": "dns"}}]}}
    apply({"apiVersion": "v1", "kind": "ServiceAccount", "metadata": meta("dns")},
          {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole", "metadata": {"name": "dns"}, "rules": rules},
          {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding", "metadata": {"name": "dns"}, "roleRef": role,
           "subjects": [{"kind": "ServiceAccount", **meta("dns")}]},
          {"apiVersion": "v1", "kind": "ConfigMap", "metadata": meta("dns"), "data": {"Corefile":
              ".:53 {\n errors\n health\n ready\n kubernetes cluster.local in-addr.arpa {\n  pods insecure\n }\n cache 30\n}\n"}},
          deployment("dns", 1, template),
          {"apiVersion": "v1", "kind": "Service", "metadata": meta("dns"),
           "spec": {"clusterIP": "10.96.0.10", "selector": {"app": "dns"}, "ports": ports}})
    until("CoreDNS", lambda: get("deployment", "--namespace=kube-system", "dns")["status"].get("readyReplicas") == 1)


def workload():
    """Two web servers behind a service, found by name from another pod."""
    page = "while read line && [ ${#line} -gt 1 ]; do :; done; echo HTTP/1.0 200 OK; echo; hostname"
    web = pod("web", f"echo '{page}' > /page; exec nc -lk -p 8080 -e /bin/sh /page",
              resources={"limits": {"memory": "64Mi", "cpu": "200m"}, "requests": {"cpu": "50m"}},
              readinessProbe={"httpGet": {"path": "/", "port": 8080}, "periodSeconds": 1})
    del web["spec"]["terminationGracePeriodSeconds"], web["apiVersion"], web["kind"], web["metadata"]["name"]
    web["spec"]["terminationGracePeriodSeconds"] = 2
    apply(deployment("web", 2, web), labelled("Service", "web", {"spec": {
              "type": "NodePort", "selector": {"app": "web"}, "ports": [{"port": 80, "targetPort": 8080, "nodePort": 30080}]}}),
          pod("client", "sleep 1000 & trap 'exit 0' TERM; wait"))
    until("the web servers", lambda: get("deployment", "web")["status"].get("readyReplicas") == 2)
    until("the client", lambda: ready("client"))
    servers = lambda: {p["metadata"]["name"] for p in get("pods", "--selector=app=web")["items"]}
    fetch = lambda url: kubectl("exec", "client", "--", "/bin/wget", "-q", "-T", "5", "-O", "-", url).strip()

    def all_answer(url, visit=fetch):
        seen = set()
        until(f"both behind {url}", lambda: seen.add(visit(url).strip()) or seen == servers())
    all_answer("http://web/")
    all_answer("http://web.default.svc.cluster.local/")
    all_answer("http://192.0.2.1:30080/", visit)
    assert "10.96.0.1" in kubectl("exec", "client", "--", "/bin/nslookup", "kubernetes.default.svc.cluster.local")
    # One more server, then new ones in place of all.
    kubectl("scale", "deployment", "web", "--replicas=3")
    until("a third", lambda: get("deployment", "web")["status"].get("readyReplicas") == 3)
    all_answer("http://web/")
    before = servers()
    kubectl("rollout", "restart", "deployment/web")
    kubectl("rollout", "status", "deployment/web", "--timeout=80s")
    until("the old ones to go", lambda: not before & servers())
    all_answer("http://web/")
    # Nothing left that would hold up the end.
    kubectl("delete", "deployment", "web")
    kubectl("delete", "--namespace=kube-system", "deployment", "dns")
    kubectl("delete", "pod", "client")
    until("no containers", lambda: run("ctr", "--namespace=k8s.io", "tasks", "ls", "--quiet") == "")


def checks():
    step("prepare", prepare)
    control_plane()
    step("containerd", runtime)
    step("kubelet", kubelet)
    for work in (one_pod, settings, failures, deletion, proxy, dns, workload): step(work.__name__.replace("_", " "), work)


check(checks, "node")
