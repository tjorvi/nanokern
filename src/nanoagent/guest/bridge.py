"""Linux-side turn driver and stdio MCP adapter. No host credentials."""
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
                      "serverInfo": {"name": "parent", "version": "0.1.5"}}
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


def run(profile):
    os.chdir("/work")
    for name in sys.argv[2:]:
        os.stat("/mnt/" + name)
        os.symlink("/mnt/" + name, name)
    tools = rpc("list")["tools"]
    first = True
    while True:
        turn = rpc("next")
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
        first = first and result.returncode != 0
        rpc("message", text=result.stdout or result.stderr or f"{profile} exited {result.returncode}",
            is_error=result.returncode != 0)


if __name__ == "__main__":
    if sys.argv[1] == "mcp":
        serve()
    else:
        run(sys.argv[1])
