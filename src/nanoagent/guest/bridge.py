"""Linux-side turn driver and stdio MCP adapter. No host credentials."""
import ctypes
import http.client
import json
import os
import subprocess
import sys


def rpc(op, **fields):
    conn = http.client.HTTPConnection("nanoagent.invalid")
    try:
        conn.request("POST", "/rpc", json.dumps(dict(op=op, **fields)))
        response = conn.getresponse()
        if response.status != 200:
            raise RuntimeError(response.status)
        return json.load(response)
    finally:
        conn.close()


def serve():
    for line in sys.stdin:
        req = json.loads(line)
        if "id" not in req:
            continue
        method = req["method"]
        params = req.get("params", {})
        reply = {"jsonrpc": "2.0", "id": req["id"]}
        if method == "initialize":
            result = {"protocolVersion": params["protocolVersion"], "capabilities": {"tools": {}},
                      "serverInfo": {"name": "parent", "version": "0.1.14"}}
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = rpc("list")
        elif method == "tools/call":
            result = rpc("call", name=params["name"], arguments=params.get("arguments", {}))
        else:
            reply["error"] = {"code": -32601, "message": "unknown method"}
        if "error" not in reply:
            reply["result"] = result
        print(json.dumps(reply), flush=True)


def mount_root(targets):
    # Move only the granted mounts into the new root before the pivot.
    libc = ctypes.CDLL(None, use_errno=True)

    def check(result, path):
        if result:
            raise OSError(ctypes.get_errno(), "mount failed", path)

    root = b"/tmp"
    options = b"lowerdir=/,upperdir=/nano-state/upper,workdir=/nano-state/work"
    check(libc.mount(b"overlay", root, b"overlay", 0, options), root)
    for spec in ["/proc", "/dev", "/sys", "/opt/nanoagent", *targets]:
        kind, _, path = spec.rpartition(":")
        source = os.fsencode(path)
        target = root + source
        os.makedirs(target, exist_ok=True)
        if kind == "tmpfs":
            check(libc.mount(b"tmpfs", target, b"tmpfs", 0, None), path)
        elif kind == "overlay":
            # Keep the lower host export read-only, even before the pivot.
            scratch = b"/nano-state" + source
            os.makedirs(scratch + b"/upper")
            os.makedirs(scratch + b"/work")
            opts = b"lowerdir=" + source + b",upperdir=" + scratch + b"/upper,workdir=" + scratch + b"/work"
            check(libc.mount(b"overlay", target, b"overlay", 0, opts), path)
        else:
            check(libc.mount(source, target, None, 8192, None), path)  # MS_MOVE
    check(libc.syscall(41, root, root), root)  # arm64 pivot_root
    os.chdir("/")
    check(libc.umount2(b"/", 2), root)  # MNT_DETACH
    # CLI scratch space must be owned by the guest UID.
    os.makedirs("/tmp", exist_ok=True)
    check(libc.mount(b"tmpfs", b"/tmp", b"tmpfs", 0, b"mode=1777"), "/tmp")


def run(profile):
    targets = sys.argv[2:]
    mount_root(targets)
    os.chdir("/work")
    for spec in targets:
        path = spec.rpartition(":")[2]
        if path.startswith("/mnt/"):
            os.stat(path)
            os.symlink(path, os.path.basename(path))
    tools = rpc("list")["tools"]
    first = True
    failed = False
    while True:
        turn = rpc("next")
        if turn.get("finish"):
            sys.exit(1 if failed else 0)
        if "task" not in turn:
            continue
        text = turn["task"]
        if profile == "probe":
            if tools:
                answer = rpc("call", name=tools[0]["name"], arguments={"question": text})
                text = answer["content"][0]["text"]
                error = answer.get("isError", False)
            else:
                error = False
            failed = error
            rpc("message", text=text, is_error=error, mounts=sorted(os.listdir("/work")))
            continue
        if profile == "claude":
            os.environ["ENABLE_TOOL_SEARCH"] = "false"
            server = {"command": "/usr/bin/python3", "args": [__file__, "mcp"]}
            config = json.dumps({"mcpServers": {"parent": server}})
            cmd = ["claude", "-p", "--strict-mcp-config", "--mcp-config", config,
                   "--disallowedTools", "WebSearch", "WebFetch", "--output-format", "text", "--dangerously-skip-permissions"]
            if not first:
                cmd.append("--continue")
        else:
            cmd = ["/opt/codex/codex", "exec", "--skip-git-repo-check",
                   "--dangerously-bypass-approvals-and-sandbox",
                   "-c", 'model_provider="nano"',
                   "-c", "mcp_servers.parent.required=true",
                   "-c", 'model_providers.nano={name="OpenAI",base_url="https://chatgpt.com/backend-api/codex",env_key="NANO_CODEX_TOKEN",wire_api="responses"}',
                   "-c", 'mcp_servers.parent.command="/usr/bin/python3"',
                   "-c", 'mcp_servers.parent.args=["/opt/nanoagent/bridge.py","mcp"]']
            if not first:
                cmd.extend(["resume", "--last"])
            cmd.append("-")
        result = subprocess.run(cmd, input=text, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        failed = result.returncode != 0
        first = first and failed
        rpc("message", text=result.stdout or result.stderr or f"{profile} exited {result.returncode}",
            is_error=result.returncode != 0)


if __name__ == "__main__":
    if sys.argv[1] == "mcp":
        serve()
    else:
        run(sys.argv[1])
