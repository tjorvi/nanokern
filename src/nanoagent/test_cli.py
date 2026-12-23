"""Exercise the Linux CLI behind Borderguard with only a loopback stand-in."""
import asyncio
import json
import os
import sys
import tempfile
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parents[2]


async def call(client, name, **args):
    result = await client.call_tool(name, args)
    assert not result.isError, result.content
    return result.structuredContent


async def exercise(client, root, profile, restricted=False, network=None):
    tool = dict(name="ask", description="Ask the parent", inputSchema={
        "type": "object", "properties": {"question": {"type": "string"}}, "required": ["question"]})
    options = {}
    if not network and not restricted:
        options["model"] = "claude-sonnet-4-6" if profile == "claude" else "gpt-6-astra"
    if restricted == "session":
        options["network"] = dict(policy='allow settings { action anthropic.claude_code.settings.read where { resource.service == "claude" } }')
    session = await call(client, "start_session", profile=profile, task="Use the ask tool to ask which branch.",
                         network_policy="restricted" if restricted == "review" else network or profile, mounts=[], tools=[tool], **options)
    turns = calls = 0
    denials = set()
    try:
        async with asyncio.timeout(90):
            while True:
                event = await call(client, "wait")
                print(event, flush=True)
                if event["type"] == "idle":
                    continue
                if event["type"] == "access_denied":
                    if network == "bedrock" and event.get("action") == "anthropic.messages.create":
                        assert event["authority"] == "bedrock-runtime.us-east-1.amazonaws.com"
                        assert event["path"] == "/anthropic/v1/messages"
                    assert event["path"] and event["denied_by"]
                    denials.update(event["denied_by"])
                    continue
                if restricted:
                    assert restricted in denials, denials
                    assert event["type"] == "message" and event["is_error"] and "471" in event["text"]
                    break
                if event["type"] == "tool_call":
                    calls += 1
                    assert event["tool"] == "ask" and event["arguments"] == {"question": "Which branch?"}
                    await call(client, "respond", **session, call_id=event["call_id"], result="main")
                    continue
                assert event["type"] == "message" and not event["is_error"]
                assert event["text"].strip() == ("it printed main" if profile == "claude" else "codex replied")
                turns += 1
                if turns == 2:
                    assert calls == 1, "expected the same conversation to include the prior tool result"
                    break
                await call(client, "send", **session, text="Repeat the previous result.")
    finally:
        await call(client, "cancel", **session)

    if not restricted:
        history = ".claude/projects" if profile == "claude" else ".codex/sessions"
        home = root / "states" / event["name"] / "upper/root"
        assert any(b"Repeat the previous result." in f.read_bytes()
                   for f in (home / history).rglob("*.jsonl")), history


async def filesystem(client, root):
    shared = root / "shared"
    shared.mkdir()
    (shared / "notes.txt").write_text("from host")
    (root / "outside.txt").write_text("private")
    (shared / "escape").symlink_to("../outside.txt")
    with (root / "config.toml").open("a") as file:
        file.write(f'[mounts]\nfixture="{shared}"\n')
    mount = dict(source="fixture", target="/work/sample")
    for mounts, expected in [([mount], "read only"), ([], "isolated")]:
        session = await call(client, "start_session", profile="claude", task="Check files",
                             network_policy="claude", mounts=mounts, tools=[])
        try:
            event = await call(client, "wait")
            print(event, flush=True)
            while event["type"] == "access_denied":
                event = await call(client, "wait")
            assert event["agent_id"] == session["agent_id"]
            assert event["type"] == "message" and event["text"].strip() == "it printed " + expected
        finally:
            await call(client, "cancel", **session)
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
            file.write('[network.bedrock]\nagent="claude"\nbedrock={region="us-east-1",model="us.anthropic.claude-sonnet-4-6"}\n')
            file.write(f'[network.restricted]\nagent="claude"\n[network.restricted.layers]\nreview="{layer}"\n')
        for name in ("claude", "codex"):
            (root / name).mkdir()
            token = {"access_token": "stand-in-access", "refresh_token": "stand-in-refresh", "expires_at": 4102444800000}
            auth = root / name / "auth.json"
            auth.write_text(json.dumps(token if name == "claude" else {"tokens": token}))
            auth.chmod(0o600)
        upstream = await asyncio.create_subprocess_exec(sys.executable, ROOT / "tests/borderguard-upstream.py", "--nanoagent-files",
                                                        stdout=asyncio.subprocess.PIPE)
        try:
            port = int(await upstream.stdout.readline())
            command = StdioServerParameters(command=os.getenv("NANOAGENT_TEST_BIN", str(ROOT / "build/bin/nanoagent")),
                args=["mcp", "--overlay-dir", str(root / "states"), "--stand-in", f"127.0.0.1:{port}"],
                env={"NANOAGENT_CONFIG": str(config), "BORDERGUARD_AGENTS_DIR": tmp,
                     "AWS_BEARER_TOKEN_BEDROCK": "stand-in-bedrock", "NANOKERN_DATA_HOME": str(ROOT / "build")})
            async with stdio_client(command) as streams, ClientSession(*streams) as client:
                await client.initialize()
                for profile in sys.argv[1:] or ["claude", "codex"]:
                    if profile in ("bedrock", "claude"):
                        (root / "claude/auth.json").rename(root / "saved")
                        await exercise(client, root, "claude", network="bedrock")
                        await exercise(client, root, "claude", network="bedrock", restricted="session")
                        (root / "saved").rename(root / "claude/auth.json")
                    if profile == "bedrock":
                        continue
                    await exercise(client, root, profile)
                    if profile == "claude":
                        await exercise(client, root, profile, restricted="review")
                        await exercise(client, root, profile, restricted="session")
                        await filesystem(client, root)
        finally:
            upstream.terminate()
            await upstream.wait()


if __name__ == "__main__":
    asyncio.run(main())
