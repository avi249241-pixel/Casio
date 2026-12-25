import importlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import casio_voice_mcp as bridge

ROOT = Path(__file__).resolve().parent.parent


class VoiceInboxTests(unittest.TestCase):
    def test_wake_opens_one_bounded_followup(self):
        clock = [1]
        listener = bridge.mic_listener.CasioMicListener(time_fn=lambda: clock[0])
        def say(text):
            with patch.object(listener, "_transcribe_samples", return_value=text):
                return listener.process_frame([0.3] * 3072, src_rate=16000)
        self.assertFalse(say("Hey Casio.")["command"])
        self.assertEqual(say("Check status.")["action"], "command")
        self.assertFalse(say("more")["activated"])
        say("Hey Casio")
        clock[0] += 13
        self.assertFalse(say("late")["activated"])
        say("Hey Casio")
        self.assertFalse(say("cancel")["activated"])
        self.assertFalse(say("more")["activated"])

    @patch.object(bridge.mic_listener, "get_voice_commands")
    def test_latest_pending_across_sources_without_consuming(self, read):
        rows = [{"ts": 1, "command": "old", "status": "pending"}] * 10000
        rows.extend([
            {"ts": 8, "command": "latest", "status": "pending", "path": "private"},
            {"ts": 9, "command": "done", "status": "done"},
            {"ts": 6, "command": "earlier", "status": "pending"},
            {"ts": True, "command": "bad-bool-ts", "status": "pending"},
            {"ts": float("nan"), "command": "bad-nan-ts", "status": "pending"},
        ])
        read.side_effect = lambda limit, clear: {"commands": rows[:limit]}
        result = bridge.casio_get_voice_commands(limit=1, since=5)
        self.assertTrue(result["ok"])
        self.assertEqual(result["commands"], [
            {"ts": 8, "command": "latest", "status": "pending"}
        ])
        self.assertFalse(read.call_args.kwargs["clear"])
        self.assertEqual(bridge.casio_get_voice_commands(since=10)["count"], 0)

    @patch.object(bridge.mic_listener, "get_voice_commands")
    def test_invalid_limit_and_since_do_not_read(self, read):
        for limit in (0, 51, True, False):
            with self.assertRaises(ValueError):
                bridge.casio_get_voice_commands(limit=limit)
        for since in (float("nan"), float("inf"), float("-inf"), True):
            with self.assertRaises(ValueError):
                bridge.casio_get_voice_commands(since=since)
        read.assert_not_called()

    @patch.object(bridge.mic_listener, "get_voice_commands", side_effect=OSError("USB unplugged"))
    def test_inbox_oserror_returns_structured_error(self, _read):
        result = bridge.casio_get_voice_commands()
        self.assertFalse(result["ok"])
        self.assertEqual(result["error_code"], "INBOX_UNAVAILABLE")
        self.assertEqual(result["commands"], [])
        self.assertEqual(result["count"], 0)

    def test_callable_when_fastmcp_returns_non_callable_function_tool(self):
        """Reproduces fastmcp 2.x where @mcp.tool() returns a non-callable FunctionTool."""
        class _FakeFunctionTool:
            def __init__(self, fn):
                self.fn = fn

        registered = []

        class _FakeFastMCP:
            def __init__(self, _name):
                pass

            def tool(self):
                def register(fn):
                    tool = _FakeFunctionTool(fn)
                    registered.append(tool)
                    return tool
                return register

        with patch("fastmcp.FastMCP", _FakeFastMCP):
            reloaded = importlib.reload(bridge)
            try:
                self.assertTrue(callable(reloaded.casio_voice_status))
                self.assertTrue(callable(reloaded.casio_get_voice_commands))
                self.assertEqual(len(registered), 2)
                self.assertTrue(reloaded.casio_voice_status()["ok"])
                with patch.object(reloaded.mic_listener, "get_voice_commands", return_value={"commands": []}):
                    self.assertEqual(reloaded.casio_get_voice_commands()["count"], 0)
            finally:
                importlib.reload(bridge)

    def test_real_stdio_mcp_invocation(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            handoffs = root / "handoffs"
            handoffs.mkdir(parents=True)
            inbox = handoffs / "voice_inbox.jsonl"
            inbox.write_text(
                json.dumps({"ts": 100.0, "command": "draft release notes", "status": "pending"}) + "\n",
                encoding="utf-8",
            )
            env = {
                **os.environ,
                "CASIO_ROOT": str(root),
                "LOCALAPPDATA": str(root),
                "TEMP": str(root),
                "PYTHONDONTWRITEBYTECODE": "1",
            }
            err_path = root / "mcp.err"
            err_fh = err_path.open("w", encoding="utf-8")
            proc = subprocess.Popen(
                [sys.executable, "-B", str(ROOT / "casio_voice_mcp.py")],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=err_fh,
                text=True,
                encoding="utf-8",
                cwd=str(root),
                env=env,
            )
            try:
                def send(msg):
                    proc.stdin.write(json.dumps(msg) + "\n")
                    proc.stdin.flush()

                def recv(expected_id):
                    while True:
                        line = proc.stdout.readline()
                        err_text = err_path.read_text(encoding="utf-8") if err_path.is_file() else ""
                        self.assertTrue(line, f"MCP exited early: {err_text}")
                        data = json.loads(line)
                        if data.get("id") == expected_id:
                            return data

                send({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {},
                        "clientInfo": {"name": "test", "version": "1.0"},
                    },
                })
                init_resp = recv(1)
                self.assertIn("result", init_resp)
                send({"jsonrpc": "2.0", "method": "notifications/initialized"})

                send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
                tools_resp = recv(2)
                names = {t["name"] for t in tools_resp["result"]["tools"]}
                self.assertEqual(names, {"casio_voice_status", "casio_get_voice_commands"})

                send({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "casio_voice_status", "arguments": {}},
                })
                status_resp = recv(3)
                self.assertNotIn("error", status_resp)
                status_data = status_resp["result"].get("structuredContent") or json.loads(
                    status_resp["result"]["content"][0]["text"]
                )
                self.assertTrue(status_data["ok"])
                self.assertIn("receipt", status_data)

                send({
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "casio_get_voice_commands", "arguments": {"limit": 5, "since": 0}},
                })
                cmd_resp = recv(4)
                self.assertNotIn("error", cmd_resp)
                cmd_data = cmd_resp["result"].get("structuredContent") or json.loads(
                    cmd_resp["result"]["content"][0]["text"]
                )
                self.assertTrue(cmd_data["ok"])
                self.assertEqual(cmd_data["count"], 1)
                self.assertEqual(cmd_data["commands"][0]["command"], "draft release notes")
                # Confirm read-only: inbox record is still present
                self.assertIn("draft release notes", inbox.read_text(encoding="utf-8"))
            finally:
                for stream in (proc.stdin, proc.stdout):
                    if stream is not None:
                        try:
                            stream.close()
                        except OSError:
                            pass
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
                err_fh.close()
