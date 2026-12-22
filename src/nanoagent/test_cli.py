"""Exercise the Linux CLI behind Borderguard with only a loopback stand-in."""
import asyncio
import json
import os
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

import server
import vm


async def exercise(profile, port, restricted=False):
    options, exports, targets = vm.plan(profile, "restricted" if restricted else profile, [])
    options.extend(["--stand-in", f"127.0.0.1:{port}"])
    tool = server.Definition(name="ask", description="Ask the parent", inputSchema={
        "type": "object", "properties": {"question": {"type": "string"}}, "required": ["question"]})
    agent = server.Agent([tool])
    agent.inbox.put_nowait("Use the ask tool to ask which branch.")
    server.agents[agent.id] = agent
    agent.task = asyncio.create_task(vm.run(agent, profile, options, exports, targets))
    turns = calls = 0
    try:
        async with asyncio.timeout(90):
            while True:
                event = await server.wait()
                print(event, flush=True)
                if event["type"] == "idle":
                    continue
                if restricted:
                    assert event["type"] == "message" and event["is_error"] and "471" in event["text"]
                    break
                if event["type"] == "tool_call":
                    calls += 1
                    assert event["tool"] == "ask" and event["arguments"] == {"question": "Which branch?"}
                    await server.respond(agent.id, event["call_id"], "main")
                    continue
                assert event["type"] == "message" and not event["is_error"]
                assert event["text"].strip() == ("it printed main" if profile == "claude" else "codex replied")
                turns += 1
                if turns == 2:
                    assert calls == 1, "expected the same conversation to include the prior tool result"
                    break
                await server.send(agent.id, "Repeat the previous result.")
    finally:
        await server.cancel(agent.id)


async def filesystem(port, root):
    shared = root / "shared"
    shared.mkdir()
    (shared / "notes.txt").write_text("from host")
    (root / "outside.txt").write_text("private")
    (shared / "escape").symlink_to("../outside.txt")
    with (root / "config.toml").open("a") as file:
        file.write(f'[mounts]\nfixture="{shared}"\n')
    original = vm.plan

    def local_plan(*args):
        options, exports, targets = original(*args)
        options.extend(["--stand-in", f"127.0.0.1:{port}"])
        return options, exports, targets

    with patch.object(vm, "plan", local_plan):
        mount = vm.Mount(source="fixture", target="/work/sample")
        for mounts, expected in [([mount], "read only"), ([], "isolated")]:
            session = await server.start_session("claude", "Check files", "claude", mounts, [])
            try:
                event = await server.wait()
                print(event, flush=True)
                assert event["agent_id"] == session["agent_id"]
                assert event["type"] == "message" and event["text"].strip() == "it printed " + expected
            finally:
                await server.cancel(**session)
    assert (shared / "notes.txt").read_text() == "from host"
    assert {p.name for p in shared.iterdir()} == {"notes.txt", "escape"}
    assert (root / "outside.txt").read_text() == "private"


async def main():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        config = root / "config.toml"
        config.write_text('[network.claude]\nagent="claude"\n[network.codex]\nagent="codex"\n')
        layer = root / "restricted.egress.bg"
        layer.write_text('allow settings { action anthropic.claude_code.settings.read where { resource.service == "claude" } }')
        with config.open("a") as file:
            file.write(f'[network.restricted]\nagent="claude"\n[network.restricted.layers]\nreview="{layer}"\n')
        for name in ("claude", "codex"):
            (root / name).mkdir()
            token = {"access_token": "stand-in-access", "refresh_token": "stand-in-refresh", "expires_at": 4102444800000}
            auth = root / name / "auth.json"
            auth.write_text(json.dumps(token if name == "claude" else {"tokens": token}))
            auth.chmod(0o600)
        with patch.dict(os.environ, BORDERGUARD_AGENTS_DIR=tmp, NANOAGENT_CONFIG=str(config)):
            upstream = await asyncio.create_subprocess_exec(sys.executable, vm.ROOT / "tests/borderguard-upstream.py", "--nanoagent-files",
                                                            stdout=asyncio.subprocess.PIPE)
            try:
                port = int(await upstream.stdout.readline())
                for profile in sys.argv[1:] or ["claude", "codex"]:
                    await exercise(profile, port)
                    if profile == "claude":
                        await exercise(profile, port, restricted=True)
                        await filesystem(port, root)
            finally:
                upstream.terminate()
                await upstream.wait()


if __name__ == "__main__":
    asyncio.run(main())
