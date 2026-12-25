"""Hardware-free stdlib-only unit tests for Casio Slice 4: HUD, overlay, kill switch, integrity.

Zero third-party top-level imports, zero live GUI/hook/mic/USB calls.
DO NOT execute automatically until approved after static review.
"""

from __future__ import annotations

import json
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

import hidden_desktop
import hud_app
import overlay_canvas
import skydive_daemon
import usb_integrity


class TestSlice04HudAndKillSwitch(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._prev_root = os.environ.get("CASIO_ROOT")
        os.environ["CASIO_ROOT"] = self._tmp.name

    def tearDown(self) -> None:
        if self._prev_root is None:
            os.environ.pop("CASIO_ROOT", None)
        else:
            os.environ["CASIO_ROOT"] = self._prev_root
        self._tmp.cleanup()

    def test_daemon_main_passes_voice_module_on_emergency_stop(self) -> None:
        voice = mock.Mock()
        mic = mock.Mock()
        with (
            mock.patch.dict(sys.modules, {"voice_engine": voice, "mic_listener": mic}),
            mock.patch.object(sys, "argv", ["skydive_daemon.py", "--max-seconds", "0"]),
            mock.patch.object(skydive_daemon, "DoubleEscKillSwitch") as hook,
            mock.patch.object(skydive_daemon, "emergency_stop", return_value={"ok": True}) as stop,
            mock.patch("builtins.print"),
        ):
            hook.return_value.start.side_effect = lambda: (hook.call_args.args[0](), {"ok": True})[1]
            hook.return_value.stop.return_value = {"ok": True}
            self.assertEqual(skydive_daemon.main(), 0)
        stop.assert_called_once_with(voice=voice, mic=mic._DEFAULT_LISTENER, source="double_esc")
        hook.return_value.stop.assert_called_once_with()

    def test_physical_double_esc_triggers_and_injected_esc_ignored(self) -> None:
        clock = [10.0]
        fired: list[str] = []
        ks = skydive_daemon.DoubleEscKillSwitch(
            on_trigger=lambda: fired.append("kill"),
            window_ms=600,
            clock_fn=lambda: clock[0],
        )

        # Injected Esc presses must never trigger or prime the kill switch.
        self.assertFalse(ks.handle_key_event(skydive_daemon.VK_ESCAPE, skydive_daemon.LLKHF_INJECTED))
        clock[0] = 10.1
        self.assertFalse(ks.handle_key_event(skydive_daemon.VK_ESCAPE, skydive_daemon.LLKHF_INJECTED))
        self.assertEqual(fired, [])

        # Two physical Esc presses within 600 ms fire once.
        clock[0] = 11.0
        self.assertFalse(ks.handle_key_event(skydive_daemon.VK_ESCAPE, 0))
        self.assertFalse(ks.handle_key_event(skydive_daemon.VK_ESCAPE, 0))
        self.assertFalse(ks.handle_key_event(skydive_daemon.VK_ESCAPE, 0, skydive_daemon.WM_KEYUP))
        self.assertEqual(fired, [])
        self.assertFalse(ks.handle_key_event(skydive_daemon.VK_ESCAPE, skydive_daemon.LLKHF_LOWER_IL_INJECTED))
        clock[0] = 11.3
        self.assertTrue(ks.handle_key_event(skydive_daemon.VK_ESCAPE, 0))
        self.assertEqual(fired, ["kill"])

    def test_emergency_stop_tears_down_workspace_voice_mic_and_audits_under_2s(self) -> None:
        ws = mock.Mock()
        ws.ws_stop.return_value = {"ok": True}
        voice = mock.Mock()
        voice.stop_speaking.return_value = {"ok": True}
        mic = mock.Mock()
        mic.stop.return_value = {"ok": True}

        res = skydive_daemon.emergency_stop(workspace=ws, voice=voice, mic=mic)
        self.assertTrue(res["ok"])
        self.assertLessEqual(res["elapsed_s"], 2.0)
        ws.ws_stop.assert_called_once()
        voice.stop_speaking.assert_called_once()
        mic.stop.assert_called_once()

        audit_path = Path(self._tmp.name) / "logs" / "audit.jsonl"
        self.assertTrue(audit_path.is_file())
        self.assertIn("EMERGENCY_STOP", audit_path.read_text(encoding="utf-8"))

    def test_bottom_center_uses_available_geometry(self) -> None:
        area = mock.Mock()
        area.x.return_value = -100
        area.y.return_value = 40
        area.width.return_value = 1000
        area.height.return_value = 700
        self.assertEqual(hud_app.bottom_center_position(area, 148, 40), (326, 682))
        self.assertEqual(hud_app.bottom_center_position(area, 340, 112), (230, 610))

    def test_hud_clamps_dragged_drawer_to_current_work_area(self) -> None:
        area = mock.Mock()
        area.x.return_value = -1200
        area.y.return_value = 40
        area.width.return_value = 1200
        area.height.return_value = 860
        self.assertEqual(hud_app.clamp_hud_position(area, -1300, -10, 340, 112), (-1200, 40))
        self.assertEqual(hud_app.clamp_hud_position(area, -80, 890, 340, 112), (-340, 788))
        self.assertEqual(hud_app.clamp_hud_position(area, -600, 300, 340, 112), (-600, 300))

    def test_hud_background_release_distinguishes_click_from_drag(self) -> None:
        self.assertTrue(hud_app.is_background_click(False, 2, 10, True))
        self.assertFalse(hud_app.is_background_click(False, 10, 10, True))
        self.assertFalse(hud_app.is_background_click(True, 0, 10, True))
        self.assertFalse(hud_app.is_background_click(False, 0, 10, False))

    def test_hud_waveform_uses_fresh_daemon_telemetry_only(self) -> None:
        state = hud_app.CasioHudState()
        temp_dir = Path(self._tmp.name) / "temp_telemetry"
        temp_dir.mkdir()
        mic_path = temp_dir / "casio_live_state.json"
        mic_path.write_text(json.dumps({"ts": 10, "rms": 0.2, "muted": False}), encoding="utf-8")
        with mock.patch.dict(os.environ, {"TEMP": str(temp_dir)}):
            with mock.patch.object(hud_app.time, "time", return_value=10.5):
                self.assertTrue(state.poll_live_state())
                self.assertGreater(max(state.waveform_bars()), 0)
            with mock.patch.object(hud_app.time, "time", return_value=12):
                self.assertFalse(state.poll_live_state())
                self.assertEqual(state.waveform_bars(), [0.0] * 16)

    def test_poll_live_state_uses_shared_task_and_real_rms(self) -> None:
        state = hud_app.CasioHudState()
        empty_temp = Path(self._tmp.name) / "empty_temp"
        empty_temp.mkdir()
        with (
            mock.patch.dict(os.environ, {"TEMP": str(empty_temp)}),
            mock.patch.object(hud_app.context_store, "read_active_context", return_value={
                "task_queue": {"active_task": "Review patch"}
            }),
            mock.patch.object(hud_app.context_store, "read_skydive_state", side_effect=[
                {"state": "IDLE", "rms": 0.9},
                {"state": "THINKING", "rms": 0.4},
                {"state": "AWAITING_AVI", "rms": float("nan")},
            ]),
        ):
            self.assertFalse(state.poll_live_state())
            self.assertEqual(state.waveform_bars(), [0.0] * 16)
            self.assertTrue(state.poll_live_state())
            self.assertEqual(state.timeline[0], "Review patch")
            self.assertTrue(any(state.waveform_bars()))
            self.assertTrue(state.poll_live_state())
            self.assertTrue(state.escalation_active)
            self.assertEqual(state.waveform_bars(), [0.0] * 16)

    def test_hud_spec_view_only_no_approve_and_zero_idle_waveform(self) -> None:
        self.assertEqual(hud_app.HUD_SPEC["capsule_width"], 148)
        self.assertEqual(hud_app.HUD_SPEC["capsule_height"], 40)
        self.assertEqual(hud_app.HUD_SPEC["drawer_width"], 340)
        self.assertEqual(hud_app.HUD_SPEC["controls"], ("stop",))
        self.assertTrue(hud_app.HUD_SPEC["view_only"])
        self.assertEqual(hud_app.compute_waveform_bars(0.0, 16), [0.0] * 16)
        self.assertEqual(hud_app.compute_waveform_bars(-0.5, 16), [0.0] * 16)

        state = hud_app.CasioHudState(mode="IDLE_SLEEP", rms=0.8)
        self.assertEqual(state.waveform_bars(), [0.0] * 16)
        state.mode = "LISTENING"
        self.assertTrue(any(v > 0.0 for v in state.waveform_bars()))

    def test_overlay_win32_flags_exclude_from_capture_and_corner_brackets(self) -> None:
        user32 = mock.MagicMock()
        user32.SetProcessDpiAwarenessContext.return_value = True
        user32.SetWindowDisplayAffinity.return_value = True
        user32.GetWindowLongPtrW.return_value = 0

        res = overlay_canvas.apply_overlay_window_flags(1234, user32=user32)
        self.assertTrue(res["ok"])
        self.assertTrue(res["exclude_from_capture"])
        self.assertEqual(res["affinity_flag"], overlay_canvas.WDA_EXCLUDEFROMCAPTURE)
        self.assertEqual(res["ex_style"] & overlay_canvas.OVERLAY_EX_STYLE, overlay_canvas.OVERLAY_EX_STYLE)

        user32.SetWindowLongPtrW.return_value = 0
        with mock.patch.object(overlay_canvas.ctypes, "get_last_error", side_effect=[0, 5]):
            failure = overlay_canvas.apply_overlay_window_flags(1234, user32=user32)
        self.assertFalse(failure["ok"])
        self.assertEqual(failure["style_error"], 5)

        brackets = overlay_canvas.compute_corner_brackets(10, 20, 100, 50)
        self.assertEqual(brackets["arm_px"], 14)
        self.assertEqual(brackets["stroke_px"], 2)
        self.assertEqual(brackets["corners"], 4)
        self.assertEqual(len(brackets["segments"]), 8)

    def test_teardown_continues_after_workspace_and_audit_exceptions(self) -> None:
        ws, voice, mic = mock.Mock(), mock.Mock(), mock.Mock()
        ws.ws_stop.side_effect = OSError("workspace failure")
        with mock.patch.object(skydive_daemon.security_policy, "append_audit", side_effect=OSError):
            result = skydive_daemon.emergency_stop(ws, voice, mic)
        voice.stop_speaking.assert_called_once()
        mic.stop.assert_called_once()
        self.assertFalse(result["ok"])
        self.assertIn("WORKSPACE_STOP_EXCEPTION", result["errors"])
        self.assertIn("AUDIT_STOP_EXCEPTION", result["errors"])

    def test_nonfinite_waveform_and_empty_brackets(self) -> None:
        for level in (float("nan"), float("inf"), -float("inf")):
            self.assertEqual(hud_app.compute_waveform_bars(level, 4), [0.0] * 4)
        self.assertEqual(overlay_canvas.compute_corner_brackets(0, 0, 0, 10)["segments"], [])
        self.assertFalse(overlay_canvas.annotate_target(0, 0, 10, -1)["ok"])

    def test_manifest_rejects_empty_and_out_of_scope_entries(self) -> None:
        root = Path(self._tmp.name)
        manifest = root / "integrity.json"
        for files in ({}, {"../outside.py": "0" * 64}):
            manifest.write_text(json.dumps({"algorithm": "sha256", "files": files}),
                                encoding="utf-8")
            with mock.patch.object(usb_integrity, "_sha256_file") as hash_file:
                self.assertFalse(usb_integrity.verify_manifest(root, manifest)["ok"])
                hash_file.assert_not_called()

    def test_hud_graceful_error_when_qt_dll_is_blocked(self) -> None:
        actual_import = __import__

        def blocked(name, *args, **kwargs):
            if name == "PySide6":
                raise OSError("DLL load blocked")
            return actual_import(name, *args, **kwargs)

        with mock.patch("builtins.__import__", side_effect=blocked):
            self.assertEqual(hud_app.launch_hud()["error_code"], "PYSIDE6_LOAD_FAILED")

    def test_no_legacy_skydive_paths_and_no_banned_ui_stacks(self) -> None:
        for fname in ("hud_app.py", "overlay_canvas.py", "skydive_daemon.py", "usb_integrity.py"):
            src = (ROOT / fname).read_text(encoding="utf-8")
            self.assertNotIn("SkydiveLocal", src)
            self.assertNotIn("QWebEngineView", src)
            self.assertNotIn("tkinter", src)
            self.assertNotIn("Approve", src)

    def test_cross_process_signal_stops_running_workspace_under_2s(self) -> None:
        user32 = mock.MagicMock()
        kernel32 = mock.MagicMock()
        gdi32 = mock.MagicMock()
        user32.CreateDesktopW.return_value = 101
        user32.CloseDesktop.return_value = True
        kernel32.CreateJobObjectW.return_value = 202
        kernel32.SetInformationJobObject.return_value = True
        kernel32.TerminateJobObject.return_value = True
        kernel32.CloseHandle.return_value = True

        ws = hidden_desktop.HiddenDesktopWorkspace(
            win32_apis=(user32, kernel32, gdi32),
            stop_poll_interval_s=0.02,
        )
        self.assertTrue(ws.start()["ok"])
        try:
            res = skydive_daemon.emergency_stop(source="double_esc")
            self.assertTrue(res["ok"], f"emergency_stop failed: {res}")
            self.assertTrue(res["results"]["signal"]["ok"])
            deadline = time.monotonic() + 2.0
            while ws.hjob is not None and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertIsNone(ws.hjob, f"watcher_error={ws._watcher_error!r}")
            self.assertIsNone(ws.hdesk)
            kernel32.TerminateJobObject.assert_called_once()
            user32.CloseDesktop.assert_called_once()
        finally:
            ws.stop()

    def test_live_state_temp_telemetry_and_stale_drop(self) -> None:
        temp_dir = Path(self._tmp.name) / "temp_cache"
        temp_dir.mkdir(parents=True, exist_ok=True)
        live_file = temp_dir / "casio_live_state.json"
        with mock.patch.dict(os.environ, {"TEMP": str(temp_dir)}):
            # Fresh telemetry activates RMS
            live_file.write_text(json.dumps({"ts": time.time(), "rms": 0.42, "muted": False}), encoding="utf-8")
            state = hud_app.CasioHudState()
            state.poll_live_state()
            self.assertAlmostEqual(state.rms, 0.42, places=3)
            self.assertTrue(any(v > 0.0 for v in state.waveform_bars()))

            # Stale telemetry (>1.5 s old) drops RMS strictly to 0.0
            live_file.write_text(json.dumps({"ts": time.time() - 2.5, "rms": 0.85, "muted": False}), encoding="utf-8")
            state.poll_live_state()
            self.assertEqual(state.rms, 0.0)
            self.assertEqual(state.waveform_bars(), [0.0] * 16)

    def test_hud_default_stop_triggers_cross_process_emergency_stop(self) -> None:
        state = hud_app.CasioHudState(mode="LISTENING", rms=0.6)
        res = state.trigger_stop()
        self.assertTrue(res["ok"])
        self.assertEqual(state.mode, "STOPPED")
        self.assertEqual(state.rms, 0.0)
        sig_path = Path(self._tmp.name) / "emergency_stop.signal"
        self.assertTrue(sig_path.is_file())
        payload = json.loads(sig_path.read_text(encoding="utf-8"))
        self.assertEqual(payload["source"], "hud_stop")

    def test_hud_graceful_error_when_pyside6_missing(self) -> None:
        real_import = __import__

        def _block_pyside6(name: str, *args: object, **kwargs: object) -> object:
            if name == "PySide6" or name.startswith("PySide6."):
                raise ImportError("No module named 'PySide6'")
            return real_import(name, *args, **kwargs)

        with mock.patch("builtins.__import__", side_effect=_block_pyside6):
            res = hud_app.launch_hud()
        self.assertFalse(res["ok"])
        self.assertEqual(res["error_code"], "PYSIDE6_NOT_INSTALLED")


if __name__ == "__main__":
    unittest.main()
