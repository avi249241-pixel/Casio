"""Stdlib-only reliability and integration regression tests for Casio."""

from __future__ import annotations

import ast
import json
import logging
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import casio_actions
import context_store
import fast_path
import hidden_desktop
import hud_app
import mic_listener
import security_policy
import skydive_daemon
import voice_engine


class TestCasioReliability(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._env = mock.patch.dict(os.environ, {
            "CASIO_ROOT": self._tmp.name,
            "LOCALAPPDATA": str(Path(self._tmp.name) / "local"),
            "TEMP": str(Path(self._tmp.name) / "temp"),
        })
        self._env.start()
        (Path(self._tmp.name) / "local").mkdir(exist_ok=True)
        (Path(self._tmp.name) / "temp").mkdir(exist_ok=True)

    def tearDown(self) -> None:
        self._env.stop()
        self._tmp.cleanup()

    def test_fast_path_accepts_casio_prefixes(self) -> None:
        self.assertEqual(fast_path.parse_fast_path("Hey Casio, mute")["intent"], "mute")
        self.assertEqual(fast_path.parse_fast_path("ok casio status")["intent"], "status")
        res = fast_path.parse_fast_path("Casio, switch to Notepad")
        self.assertTrue(res["matched"])
        self.assertEqual(res["intent"], "switch_app")
        self.assertEqual(res["target"], "notepad")

    def test_user_mute_and_peak_zeroing(self) -> None:
        listener = mic_listener.CasioMicListener()
        listener._peak = 0.7
        self.assertTrue(listener.set_muted(True)["muted"])
        self.assertEqual(listener.take_peak(), 0.0)
        res = listener.process_frame([0.5] * 1024, src_rate=16000)
        self.assertTrue(res["muted"])
        self.assertEqual(res["action"], "user_muted")
        self.assertFalse(listener.set_muted(False)["muted"])

    def test_mic_disconnect_detection_and_reconnect_recovery(self) -> None:
        opened = []
        attempts = [0]

        class _FlakyStream:
            def __init__(self, **kwargs):
                attempts[0] += 1
                if attempts[0] in (2, 3):
                    raise OSError("Device still unplugged")
                self.active = True
                self.closed = False
                self.idx = len(opened)
                opened.append(self)

            def start(self):
                pass

            def stop(self):
                self.active = False

            def close(self):
                self.closed = True
                self.active = False

        clock = [0.0]
        listener = mic_listener.CasioMicListener(
            stream_factory=_FlakyStream,
            device_query_fn=lambda kind="input": {"default_samplerate": 16000, "max_input_channels": 1},
            time_fn=lambda: clock[0],
        )
        self.assertTrue(listener.start()["ok"])
        self.assertEqual(len(opened), 1)
        # Simulate unplug / inactive stream; first two reopen attempts fail, third succeeds
        opened[0].active = False
        deadline = time.monotonic() + 3.0
        while len(opened) < 2 and time.monotonic() < deadline:
            clock[0] += 20.0
            time.sleep(0.05)
        self.assertGreaterEqual(attempts[0], 4, "Listener did not keep retrying after failed reconnect attempts")
        self.assertGreaterEqual(len(opened), 2, "Listener did not recover after failed reconnect attempts")
        self.assertTrue(opened[0].closed)
        self.assertTrue(listener.get_status()["mic_available"])
        self.assertTrue(listener.stop()["ok"])

    def test_bom_prefixed_emergency_stop_signal_parsed(self) -> None:
        sig_path = hidden_desktop.get_emergency_stop_signal_path()
        sig_path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps({"ts": time.time() + 5.0, "source": "hud_stop", "pid": 1})
        sig_path.write_text(payload, encoding="utf-8-sig")

        ws = hidden_desktop.HiddenDesktopWorkspace()
        parsed_ts = ws._read_signal_ts(sig_path)
        self.assertIsNotNone(parsed_ts)
        self.assertGreater(parsed_ts, 0)

        voice = mock.Mock()
        voice.get_speaking_event.return_value = threading.Event()
        mic = mock.Mock()
        mic.start.return_value = {"ok": True, "sample_rate": 16000, "channels": 1}
        mic.get_status.return_value = {"muted": False, "model_loaded": False, "last_error": None, "mic_available": True}
        mic.take_peak.return_value = 0.0
        with (
            mock.patch.dict(sys.modules, {"voice_engine": voice, "mic_listener": mock.Mock(CasioMicListener=lambda **kw: mic, append_voice_command=mock.Mock(), _DEFAULT_LISTENER=mic)}),
            mock.patch.object(sys, "argv", ["skydive_daemon.py", "--voice", "--max-seconds", "3"]),
            mock.patch.object(skydive_daemon, "DoubleEscKillSwitch") as hook,
        ):
            hook.return_value.start.return_value = {"ok": True}
            hook.return_value.stop.return_value = {"ok": True}
            self.assertEqual(skydive_daemon.main(), 0)
        mic.stop.assert_called_once()
        voice.stop_speaking.assert_called()

    def test_double_esc_waits_for_emergency_stop_before_exit(self) -> None:
        events: list[str] = []

        def fake_stop(**_kwargs):
            time.sleep(0.08)
            events.append("emergency_stop_done")
            return {"ok": True}

        voice = mock.Mock()
        mic = mock.Mock()
        with (
            mock.patch.dict(sys.modules, {"voice_engine": voice, "mic_listener": mic}),
            mock.patch.object(sys, "argv", ["skydive_daemon.py", "--max-seconds", "2"]),
            mock.patch.object(skydive_daemon, "DoubleEscKillSwitch") as hook,
            mock.patch.object(skydive_daemon, "emergency_stop", side_effect=fake_stop),
            mock.patch("builtins.print"),
        ):
            def start_hook():
                on_stop = hook.call_args.args[0]
                threading.Thread(target=on_stop, daemon=True).start()
                return {"ok": True}

            hook.return_value.start.side_effect = start_hook
            hook.return_value.stop.return_value = {"ok": True}
            self.assertEqual(skydive_daemon.main(), 0)
            events.append("main_returned")
        self.assertEqual(events, ["emergency_stop_done", "main_returned"])

    def test_append_voice_command_fails_over_on_oserror(self) -> None:
        real_write = mic_listener._write_inbox_record
        calls = []

        def flaky(path, record):
            calls.append(path)
            if len(calls) == 1:
                raise OSError("Simulated USB pull mid-write")
            return real_write(path, record)

        with mock.patch.object(mic_listener, "_write_inbox_record", side_effect=flaky):
            res = mic_listener.append_voice_command("check build logs")
        self.assertTrue(res["ok"])
        self.assertTrue(res["fallback"])
        got = mic_listener.get_voice_commands(limit=5, clear=True)
        self.assertEqual(got["commands"][0]["command"], "check build logs")

    def test_usb_unmounted_fallback_across_stores(self) -> None:
        missing_drive = r"Q:\CasioMissing"
        with mock.patch.dict(os.environ, {"CASIO_ROOT": missing_drive}):
            mem = context_store.memory_append("short_term", "offline note")
            self.assertTrue(mem["ok"])
            self.assertTrue(mem.get("fallback"))
            self.assertIn("offline note", context_store.memory_read("short_term")["content"])

            audit = security_policy.append_audit("test_event", {"msg": "secret sk-1234567890abcdefghijklmnop"})
            self.assertTrue(audit.is_file())
            self.assertNotIn("sk-1234567890", audit.read_text(encoding="utf-8"))

            sig = hidden_desktop.write_emergency_stop_signal("test_stop")
            self.assertTrue(sig["ok"])
            self.assertTrue(Path(sig["signal_path"]).is_file())

    def test_shortcuts_rich_actions_and_secret_scrubbing(self) -> None:
        muted = []
        router = casio_actions.Shortcuts(threading.Event(), on_mute=muted.append)
        enqueue = mock.Mock(return_value={"ok": True})

        self.assertEqual(router.handle("what date is it", enqueue)["kind"], "success")
        self.assertEqual(router.handle("mute", enqueue)["kind"], "muted")
        self.assertEqual(muted, [True])
        self.assertEqual(router.handle("unmute", enqueue)["kind"], "success")
        self.assertEqual(muted, [True, False])

        res_note = router.handle("remember token sk-1234567890abcdefghijklmnop", enqueue)
        self.assertEqual(res_note["kind"], "blocked")
        self.assertNotIn("sk-1234567890", context_store.memory_read("short_term").get("content", ""))
        res_safe_note = router.handle("remember buy milk tomorrow", enqueue)
        self.assertEqual(res_safe_note["kind"], "success")
        self.assertIn("buy milk tomorrow", context_store.memory_read("short_term").get("content", ""))

        context_store.update_active_context("Finish release check", active_task="Casio polish")
        res_ctx = router.handle("last context", enqueue)
        self.assertIn("Casio polish", res_ctx["message"])

        res_inbox = router.handle("open casio inbox", enqueue)
        self.assertEqual(res_inbox["kind"], "confirm")
        self.assertIn("Casio Inbox", res_inbox["message"])
        with mock.patch("casio_actions.subprocess.Popen") as popen:
            self.assertEqual(router.handle("yes", enqueue)["kind"], "success")
            popen.assert_called_once()
            self.assertIn("launch.py", " ".join(popen.call_args.args[0]))

        with mock.patch.object(
            casio_actions,
            "_try_focus_window",
            return_value={"ok": True, "window": {"title": "Notepad - test.txt"}},
        ):
            res_sw = router.handle("switch to notepad", enqueue)
            self.assertEqual(res_sw["kind"], "success")
            self.assertIn("Notepad", res_sw["message"])

        with mock.patch.object(
            casio_actions,
            "_try_focus_window",
            return_value={"ok": False, "error": "OPTIONAL_DEPENDENCY_MISSING"},
        ):
            res_sw_fb = router.handle("switch to browser", enqueue)
            self.assertEqual(res_sw_fb["kind"], "queued")
            enqueue.assert_called_once()

    def test_hud_state_phases_and_message_id(self) -> None:
        state = hud_app.CasioHudState()
        live = Path(os.environ["TEMP"]) / "casio_live_state.json"
        live.write_text(json.dumps({
            "ts": time.time(),
            "rms": 0.0,
            "muted": False,
            "mic_available": False,
            "fallback_active": True,
            "last_error": "MIC_DISCONNECTED",
            "message": "Cancelled",
            "hint": "Ready",
            "message_id": 7,
            "state": "error",
        }), encoding="utf-8")
        self.assertTrue(state.poll_live_state())
        self.assertEqual(state.phase, "error")
        self.assertEqual(state.message_id, 7)
        self.assertTrue(state.fallback_active)
        self.assertFalse(state.mic_available)

    def test_daemon_log_filter_scrubs_secrets_and_state_mapping(self) -> None:
        flt = skydive_daemon._SecretScrubFilter()
        rec = logging.LogRecord("casio", logging.INFO, "", 0, "key=%s", ("sk-1234567890abcdefghijklmnop",), None)
        self.assertTrue(flt.filter(rec))
        self.assertNotIn("sk-1234567890", rec.getMessage())

        self.assertEqual(skydive_daemon._telemetry_state({"muted": True}, "", "idle", 0.5), "muted")
        self.assertEqual(skydive_daemon._telemetry_state({"muted": False, "last_error": "MIC_DISCONNECTED"}, "", "idle", 0.0), "error")
        self.assertEqual(skydive_daemon._telemetry_state({"muted": False, "mic_available": True}, "Done", "success", 0.0), "success")
        self.assertEqual(skydive_daemon._telemetry_state({"muted": False, "mic_available": True}, "", "idle", 0.0), "idle")

    def test_voice_engine_lock_fallback_on_missing_drive(self) -> None:
        eng = voice_engine.CasioVoiceEngine()
        with mock.patch.dict(os.environ, {"CASIO_ROOT": r"Q:\CasioMissing"}):
            eng._write_lock_file(True, until_offset_s=1.0)
            fb = eng._fallback_lock_file()
            self.assertTrue(fb.is_file())
            eng._write_lock_file(False)
            self.assertFalse(fb.is_file())

    def test_no_duplicate_top_level_defs_and_server_guards(self) -> None:
        for path in sorted(ROOT.glob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            names = [
                n.name for n in tree.body
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
            ]
            self.assertEqual(len(names), len(set(names)), f"Duplicate top-level defs in {path.name}: {names}")
        server_src = (ROOT / "server.py").read_text(encoding="utf-8")
        self.assertIn("_require_module", server_src)
        self.assertIn("OPTIONAL_DEPENDENCY_MISSING", server_src)


if __name__ == "__main__":
    unittest.main()
