# etcd without the host service: puts, transactions, watches, leases, load,
# compaction, and recovery from being killed. Not part of tests/processes,
# as it needs etcd and etcdctl (Linux, arm64) and takes 90 seconds:
#
#   ./diskfs/pack etcd.img --size 2G build/python-root:/ \
#       src/nanolin/ext:/linux/service diskfs/image.py:/diskfs/image.py \
#       etcd:/etcd etcdctl:/etcdctl tests/python-etcd.py:/test.py hosts:/etc/hosts
#   build/nano --no-linux-service --guest-disk etcd.img:/ --guest-tmpfs /tmp \
#       build/kernel.bin python3=/usr/bin/python3.12 -- \
#       /linux/service/guest.py /usr/bin/python3.12 /test.py /data
#
# The hosts file has to name localhost, which etcd listens on. The argument
# is the data directory: one under /tmp keeps it in memory.
import json, os, signal, subprocess, sys, time
dir = sys.argv[1]; ctl = "/etcdctl"
log = open("/tmp/etcd.log", "ab")
def start():
    t = time.time()
    p = subprocess.Popen(["/etcd", "--data-dir", dir, "--log-level", "warn"], stdout=log, stderr=log)
    while True:
        r = subprocess.run([ctl, "endpoint", "health"], capture_output=True, text=True)
        if r.returncode == 0: break
        assert p.poll() is None, "etcd died"
        assert time.time() - t < 30, r.stderr
        time.sleep(0.1)
    print(f"healthy after {time.time()-t:.2f} s", flush=True)
    return p
def run(*a, **k):
    r = subprocess.run([ctl, *a], capture_output=True, text=True, timeout=60, **k)
    assert r.returncode == 0, (a, r.stderr)
    return r.stdout
def step(name, f):
    t = time.time(); r = f(); print(f"{name}: {r if r is not None else 'ok'} ({time.time()-t:.2f} s)", flush=True)
try:
    p = start()
    def basics():
        for k in range(20): run("put", f"key{k:03}", f"value{k}")
        assert run("get", "key007", "--print-value-only").strip() == "value7"
        assert len(run("get", "key", "--prefix", "--keys-only").split()) == 20
        assert run("del", "key019").strip() == "1"
    step("put, get, delete", basics)
    def txn():
        assert "SUCCESS" in run("txn", input='value("key001") = "value1"\n\nput key001 swapped\n\n\n')
        assert "FAILURE" in run("txn", input='value("key001") = "value1"\n\nput key001 bad\n\n\n')
    step("transactions", txn)
    def watch():
        w = subprocess.Popen([ctl, "watch", "seen", "--prefix"], stdout=subprocess.PIPE, text=True)
        time.sleep(1); run("put", "seen/a", "1"); run("put", "seen/b", "2")
        got = [w.stdout.readline().strip() for _ in range(6)]; w.kill(); w.wait()
        assert got == ["PUT", "seen/a", "1", "PUT", "seen/b", "2"], got
    step("watch", watch)
    def lease():
        id = run("lease", "grant", "2").split()[1]; run("put", "gone", "x", f"--lease={id}")
        assert run("get", "gone"); time.sleep(4); assert not run("get", "gone")
    step("lease expiry", lease)
    step("check perf (small load)", lambda: [l for l in subprocess.run([ctl, "check", "perf", "--load", "s"], capture_output=True, text=True, timeout=100).stdout.replace("\r", "\n").splitlines() if l.startswith(("PASS", "FAIL"))])
    big = "x" * 100000
    def large():
        for k in range(30): run("put", f"big{k}", input=big)
        assert len(run("get", "big17", "--print-value-only").strip()) == 100000
    step("3 MB of large values", large)
    def compact():
        rev = json.loads(run("endpoint", "status", "-w", "json"))[0]["Status"]["header"]["revision"]
        run("compact", str(rev)); before = json.loads(run("endpoint", "status", "-w", "json"))[0]["Status"]["dbSize"]
        run("defrag"); return f'{before} -> {json.loads(run("endpoint", "status", "-w", "json"))[0]["Status"]["dbSize"]} bytes'
    step("compact, defrag", compact)
    h = run("endpoint", "hashkv", "-w", "json"); h = json.loads(h)[0]["HashKV"]["hash"]
    for sig in (signal.SIGKILL, signal.SIGTERM):
        p.send_signal(sig); print("stopped by", sig.name, p.wait(), flush=True); p = start()
        assert run("get", "key001", "--print-value-only").strip() == "swapped"
        now = json.loads(run("endpoint", "hashkv", "-w", "json"))[0]["HashKV"]["hash"]
        assert now == h, (now, h)
    p.terminate(); p.wait()
    print("etcd checks passed")
finally:
    print(open("/tmp/etcd.log", errors="replace").read()[-3000:])
