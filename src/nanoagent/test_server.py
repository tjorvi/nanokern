"""End-to-end test over the same stdio interface as a desktop spawner."""
import asyncio
from pathlib import Path
import json
import os
import unittest
import tempfile

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


class Desktop(unittest.IsolatedAsyncioTestCase):
    async def test_manual_tools(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        config = Path(tmp.name) / "grants.toml"
        config.write_text(f'[mounts]\nexample = "{tmp.name}"\n')
        command = StdioServerParameters(
            env={"NANOAGENT_CONFIG": str(config), "NANOKERN_DATA_HOME": str(Path(__file__).resolve().parents[2] / "build")},
            command=os.getenv("NANOAGENT_TEST_BIN", str(Path(__file__).resolve().parents[2] / "build/bin/nanoagent")), args=["mcp", "--overlay-dir", str(Path(tmp.name) / "states")])
        async with asyncio.timeout(60), stdio_client(command) as streams, ClientSession(*streams) as client:
            await client.initialize()
            self.assertEqual({t.name for t in (await client.list_tools()).tools},
                             {"capabilities", "start_session", "list_sessions", "send", "wait", "respond", "cancel"})

            async def call(method, error=False, **args):
                result = await client.call_tool(method, args)
                self.assertEqual(result.isError, error, result.content)
                return result.structuredContent

            tool = dict(name="ask", description="Ask parent", inputSchema={
                "type": "object", "properties": {"question": {"type": "string"}}, "required": ["question"]})
            start = dict(profile="probe", network_policy="offline", mounts=[], task="Which branch?")
            await call("start_session", error=True, **start, tools=[tool, tool])
            await call("start_session", error=True, **start, tools=None)
            await call("wait", error=True, timeout_seconds=0)
            await call("start_session", error=True, **start, tools=[dict(tool, inputSchema={
                "type": "object", "$ref": "https://example.org"})])
            self.assertEqual((await call("capabilities"))["mounts"], ["example"])
            for invalid in [dict(source="/", target="/work/example"), dict(source="example", target="/etc"),
                            dict(source="example", target="/work/path", mode="rw"),
                            dict(source="example", target="/work/path", extra=True)]:
                await call("start_session", error=True, **dict(start, mounts=[invalid]), tools=[])
            await call("start_session", error=True, **dict(start, network_policy="open"), tools=[])
            mounted = dict(start, mounts=[dict(source="example", target="/work/sample")])
            self.assertEqual(await call("list_sessions"), {"sessions": []})
            for invalid in ("", "../review", "bad name", "x" * 65):
                await call("start_session", error=True, **mounted, name=invalid, tools=[tool])
            a = await call("start_session", **mounted, name="probe-1", tools=[tool])
            self.assertEqual(a.pop("name"), "probe-1")
            await call("start_session", error=True, **start, name="probe-1", tools=[])
            event = await call("wait")
            self.assertEqual(event["name"], "probe-1")
            self.assertEqual(event["arguments"], {"question": start["task"]})
            self.assertEqual(event["tool"], "ask")
            self.assertEqual(event["agent_id"], a["agent_id"])
            b = await call("start_session", **start, tools=[dict(tool, name="decide")])
            other = await call("wait")
            self.assertEqual(other["name"], "probe-2")
            self.assertCountEqual((await call("list_sessions"))["sessions"], [
                dict(a, name="probe-1", profile="probe", stopped=False),
                dict(b, name="probe-2", profile="probe", stopped=False)])
            self.assertEqual(other["tool"], "decide")
            # Queue work while a tool call is still pending. Other sessions must progress.
            await call("send", **a, text="Again?\n雪")
            await call("respond", error=True, **b, call_id=event["call_id"], result="wrong")
            await call("respond", **a, call_id=event["call_id"], result={"branch": "main"})
            await call("respond", error=True, **a, call_id=event["call_id"], result="duplicate")
            message = await call("wait")
            self.assertIn("sample", message["mounts"])
            self.assertEqual(json.loads(message["text"]), {"branch": "main"})
            followup = await call("wait")
            self.assertEqual(followup["arguments"], {"question": "Again?\n雪"})

            await call("respond", **b, call_id=other["call_id"], result="ok")
            self.assertNotIn("sample", (await call("wait"))["mounts"])
            await call("respond", **a, call_id=followup["call_id"], result="denied", is_error=True)
            denied = await call("wait")
            self.assertEqual(denied["agent_id"], a["agent_id"])
            self.assertTrue(denied["is_error"])
            self.assertEqual(denied["text"], "denied")
            await call("send", **b, text="Pending")
            other = await call("wait")
            await call("cancel", **b)
            await call("respond", error=True, **b, call_id=other["call_id"], result="late")
            self.assertFalse((await call("cancel", **b))["cancelled"])
            await call("send", error=True, **b, text="after cancel")
            await call("start_session", error=True, **start, name="probe-2", tools=[])
            replacement = await call("start_session", **start, name="probe-3", tools=[])
            self.assertNotEqual(replacement["agent_id"], b["agent_id"])
            self.assertFalse((await call("cancel", **b))["cancelled"])
            self.assertEqual((await call("wait"))["agent_id"], replacement["agent_id"])
            await call("cancel", agent_id=replacement["agent_id"])
            self.assertEqual(await call("wait", timeout_seconds=0.01), {"type": "idle"})


if __name__ == "__main__":
    unittest.main()
