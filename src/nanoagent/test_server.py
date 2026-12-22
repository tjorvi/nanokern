"""End-to-end test over the same stdio interface as a desktop spawner."""
import asyncio
from pathlib import Path
import sys
import unittest
import tempfile
from unittest.mock import patch

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


class Desktop(unittest.IsolatedAsyncioTestCase):
    async def test_manual_tools(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        config = Path(tmp.name) / "grants.toml"
        config.write_text(f'[mounts]\nexample = "{tmp.name}"\n')
        command = StdioServerParameters(env={"NANOAGENT_CONFIG": str(config)}, command=sys.executable, args=[str(Path(__file__).with_name("server.py"))])
        async with asyncio.timeout(60), stdio_client(command) as streams, ClientSession(*streams) as client:
            await client.initialize()
            self.assertEqual({t.name for t in (await client.list_tools()).tools},
                             {"capabilities", "start_session", "send", "wait", "respond", "cancel"})

            async def call(name, error=False, **args):
                result = await client.call_tool(name, args)
                self.assertEqual(result.isError, error, result.content)
                return result.structuredContent

            tool = dict(name="ask", description="Ask parent", inputSchema={
                "type": "object", "properties": {"question": {"type": "string"}}, "required": ["question"]})
            start = dict(profile="probe", network_policy="offline", mounts=[], task="Which branch?")
            await call("start_session", error=True, **start, tools=[tool, tool])
            await call("start_session", error=True, **start, tools=[dict(tool, inputSchema={
                "type": "object", "$ref": "https://example.org"})])
            self.assertEqual((await call("capabilities"))["mounts"], ["example"])
            for invalid in [dict(source="/", target="/work/example"), dict(source="example", target="/etc"),
                            dict(source="example", target="/work/path", mode="rw")]:
                await call("start_session", error=True, **dict(start, mounts=[invalid]), tools=[])
            await call("start_session", error=True, **dict(start, network_policy="open"), tools=[])
            mounted = dict(start, mounts=[dict(source="example", target="/work/sample")])
            a = await call("start_session", **mounted, tools=[tool])
            event = await call("wait")
            self.assertEqual(event["arguments"], {"question": start["task"]})
            self.assertEqual(event["tool"], "ask")
            self.assertEqual(event["agent_id"], a["agent_id"])
            b = await call("start_session", **start, tools=[dict(tool, name="decide")])
            other = await call("wait")
            self.assertEqual(other["tool"], "decide")
            # Queue work while a tool call is still pending. Other sessions must progress.
            await call("send", **a, text="Again?\n雪")
            await call("respond", error=True, **b, call_id=event["call_id"], result="wrong")
            await call("respond", **a, call_id=event["call_id"], result={"branch": "main"})
            await call("respond", error=True, **a, call_id=event["call_id"], result="duplicate")
            message = await call("wait")
            self.assertIn("sample", message["mounts"])
            self.assertEqual(message["text"], '{"branch": "main"}')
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
            self.assertEqual(await call("wait", timeout_seconds=0.01), {"type": "idle"})


class Lifecycle(unittest.IsolatedAsyncioTestCase):
    async def test_events(self):
        import server
        import vm

        tool = server.Definition(name="ask", description="Ask parent", inputSchema={"type": "object"})
        with patch.dict(vm.limits, AGENT_REPLY_SECONDS=1, AGENT_VM_SECONDS=3):
            session = await server.start_session("probe", "Timeout?", "offline", [], [tool])
            try:
                pending = await server.wait()
                self.assertEqual(pending["type"], "tool_call")
                expired = await server.wait()
                self.assertEqual(expired["type"], "message")
                self.assertTrue(expired["is_error"])
                with self.assertRaises(ValueError):
                    await server.respond(**session, call_id=pending["call_id"], result="late")
                failed = await server.wait()
                self.assertEqual(failed["type"], "failed")
                self.assertEqual(failed["text"], "VM lifetime expired")
                with self.assertRaises(ValueError):
                    await server.send(**session, text="after timeout")
            finally:
                await server.cancel(**session)

        # Substitute a one-shot guest driver, leaving the real nanogate and runner in place.
        with tempfile.TemporaryDirectory() as tmp:
            guest = Path(tmp) / "guest"
            guest.mkdir()
            driver = (vm.HERE / "guest/bridge.py").read_text().split('if __name__ == "__main__":')[0]
            (guest / "bridge.py").write_text(driver + 'rpc("list")\nrpc("next")\nsys.exit(42)\n')
            with patch.object(vm, "HERE", Path(tmp)):
                session = await server.start_session("probe", "Exit", "offline", [], [])
                try:
                    self.assertEqual(await server.wait(), dict(type="exited", status=42, **session))
                finally:
                    await server.cancel(**session)


if __name__ == "__main__":
    unittest.main()
