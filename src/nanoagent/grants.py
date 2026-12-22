"""Refresh a dedicated Codex login through the host CLI, outside guest I/O."""
import asyncio
import fcntl
import json
import os
from pathlib import Path
import tempfile
import time

from vm import limits


def home():
    config = Path(os.getenv("XDG_CONFIG_HOME") or Path.home() / ".config")
    return Path(os.getenv("BORDERGUARD_AGENTS_DIR") or config / "borderguard/agents") / "codex"


async def refresh():
    directory = home().resolve(strict=True)
    grant = directory / "auth.json"

    def stale():
        return time.time() - grant.stat().st_mtime >= limits["AGENT_REFRESH_SECONDS"]

    if not stale():
        return
    with (directory / ".nanoagent-refresh").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("another session is refreshing Codex, retry shortly") from None
        if not stale():
            return
        with tempfile.TemporaryDirectory() as tmp:
            proc = await asyncio.create_subprocess_exec(
                os.getenv("NANOAGENT_CODEX", "codex"), "app-server", "-c", 'cli_auth_credentials_store="file"',
                cwd=tmp, env=dict(os.environ, CODEX_HOME=str(directory)),
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL, limit=limits["AGENT_FRAME_BYTES"])
            try:
                async def request(method, params, identifier=None):
                    data = dict(method=method, params=params)
                    if identifier is not None:
                        data["id"] = identifier
                    proc.stdin.write(json.dumps(data).encode() + b"\n")
                    await proc.stdin.drain()
                    if identifier is not None:
                        async for line in proc.stdout:
                            reply = json.loads(line)
                            if reply.get("id") == identifier:
                                return reply.get("result")
                        raise ValueError("Codex login service closed")

                await request("initialize", {"clientInfo": {"name": "nanoagent", "version": "0.1.0"}}, 1)
                await request("initialized", {})
                result = await request("account/read", {"refreshToken": True}, 2)
                if not result or not result.get("account") or stale():
                    raise ValueError("refresh the dedicated host Codex login")
            finally:
                if proc.returncode is None:
                    proc.kill()
                await proc.wait()
