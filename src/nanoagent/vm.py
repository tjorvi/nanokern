"""Launch one isolated VM and route only its own private mailbox."""
import asyncio
import json
import os
from pathlib import Path
import re
import runpy
import signal
import tempfile
import tomllib
from typing import Literal

from pydantic import BaseModel, ConfigDict

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
limits = runpy.run_path(str(ROOT / "src/nanolin/ext/limits.py"))


class Mount(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source: str
    target: str
    mode: Literal["ro"] = "ro"


def settings():
    path = os.environ.get("NANOAGENT_CONFIG")
    return tomllib.loads(Path(path).read_text()) if path else {}


def plan(profile, network_policy, mounts):
    config = settings()
    options = []
    if network_policy == "offline" and profile != "probe":
        raise ValueError("offline only supports probe")
    if profile == "probe":
        if network_policy != "offline":
            raise ValueError("probe requires offline policy")
    else:
        policy = config.get("network", {}).get(network_policy)
        if not policy or policy["agent"] != profile:
            raise ValueError("network policy unavailable for this profile")
        options.extend(["--agent", profile])
        for name, path in policy.get("layers", {}).items():
            if name == "default" or "=" in name or not name:
                raise ValueError("invalid network layer")
            options.extend(["--policy", f"{name}={Path(path).resolve(strict=True)}"])
    exports = []
    targets = set()
    for mount in mounts:
        path = config.get("mounts", {}).get(mount.source)
        target = Path(mount.target)
        if (not path or target.parent != Path("/work") or not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*", target.name)
                or str(target) != mount.target or target in targets):
            raise ValueError("unknown mount or invalid /work/<name> target")
        source = Path(path).resolve(strict=True)
        if not source.is_dir() or ":" in str(source):
            raise ValueError("invalid source directory")
        targets.add(target)
        exports.extend(["--mount", f"{source}:/mnt/{target.name}:ro"])
    if profile == "codex":
        if not all((ROOT / "build/nanoagent" / binary).is_file() for binary in ("codex", "codex-code-mode-host")):
            raise ValueError("run src/nanoagent/build-codex first")
        exports.extend(["--mount", f"{ROOT}/build/nanoagent:/opt/codex:ro"])
    return options, exports, sorted(t.name for t in targets)


async def dispatch(agent, request):
    op = request["op"]
    if op == "list":
        agent.booted.set()
        return {"tools": [t.model_dump(exclude_none=True, by_alias=True) for t in agent.tools.values()]}
    if op == "call":
        try:
            result = await agent.invoke(request["name"], request["arguments"])
            return result.model_dump(exclude_none=True, by_alias=True)
        except Exception:
            return {"isError": True, "content": [{"type": "text", "text": "invalid or expired parent call"}]}
    if op == "next":
        try:
            async with asyncio.timeout(limits["AGENT_WAIT_SECONDS"]):
                return {"task": await agent.inbox.get()}
        except TimeoutError:
            return {}
    if op == "message" and isinstance(request["text"], str):
        if len(json.dumps(request["text"])) > limits["AGENT_MESSAGE_BYTES"]:
            await agent.emit("message", text="agent output too large", is_error=True)
            return {}
        await agent.emit("message", text=request["text"], is_error=bool(request["is_error"]),
                         mounts=request.get("mounts", []))
        return {}
    raise ValueError("invalid operation")


async def run(agent, profile, options, exports, mounts):
    connections = set()
    size = limits["AGENT_FRAME_BYTES"]

    async def handle(reader, writer):
        task = asyncio.current_task()
        connections.add(task)
        try:
            async with asyncio.timeout(limits["AGENT_IO_SECONDS"]):
                body = bytearray()
                while chunk := await reader.read(size):
                    body.extend(chunk)
                    if len(body) > size:
                        return
                response = await dispatch(agent, json.loads(body))
                data = json.dumps(response).encode()
                if len(data) <= size:
                    writer.write(data)
                    await writer.drain()
        except (TimeoutError, ValueError, TypeError, KeyError, OSError, RecursionError):
            pass
        finally:
            writer.close()
            connections.discard(task)

    try:
        with tempfile.TemporaryDirectory(dir="/tmp") as directory:
            socket = directory + "/agent.sock"
            async with await asyncio.start_unix_server(handle, socket, limit=size):
                process = await asyncio.create_subprocess_exec(
                    "build/borderguard/release/nano-borderguard", *options,
                    "--capture", "off", "--sessions", "build/agent-sessions", "--agent-socket", socket,
                    "gateway", "build/nano", "--nanofs", "build/agent.nfs:/:overlay",
                    "--guest-tmpfs", "/tmp", "--mount", f"{HERE}/guest:/opt/nanoagent:ro",
                    *exports, "build/kernel.bin", "build/gateway", "--", "HOME=/root", "IS_SANDBOX=1",
                    "/usr/bin/python3", "/linux/service/guest.py", "/usr/bin/python3",
                    "/opt/nanoagent/bridge.py", profile, *mounts, cwd=ROOT, start_new_session=True,
                    stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.DEVNULL)
                try:
                    async with asyncio.timeout(limits["AGENT_VM_SECONDS"]):
                        status = await process.wait()
                finally:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    await process.wait()
                    for task in list(connections):
                        task.cancel()
        await agent.emit("exited", status=status)
    except TimeoutError:
        await agent.emit("failed", text="VM lifetime expired")
    except OSError as exc:
        await agent.emit("failed", text=str(exc))
    finally:
        for task in list(connections):
            task.cancel()
        await asyncio.gather(*connections, return_exceptions=True)
