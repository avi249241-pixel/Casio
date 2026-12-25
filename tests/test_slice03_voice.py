"""Hardware-free mocked unit tests for Casio Slice 3: voice_engine.py and mic_listener.py.

Zero live mic capture, zero real COM/SAPI playback, zero network calls, zero F:\\ access.
DO NOT execute automatically until approved after static review.
"""

from __future__ import annotations

import ast
import inspect
import math
import os
import sys
import tempfile
import threading
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import mic_listener
import voice_engine


class _FakeVoice:
    def __init__(self) -> None:
        self.calls: list[tuple[str, int]] = []

    def Speak(self, text: str, flags: int) -> None:
        self.calls.append((text, flags))

    def WaitUntilDone(self, timeout: int) -> bool:
        return True


class _FakeSegment:
    def __init__(self, text: str) -> None:
        self.text = text


class _FakeWhisper:
    def __init__(self, text: str = "hey casio check status") -> None:
        self._text = text

    def transcribe(self, audio: object, language: str = "en", beam_size: int = 1, vad_filter: bool = False):
        return [_FakeSegment(self._text)], None


class TestSlice03Voice(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._local = mock.patch.dict(os.environ, {"LOCALAPPDATA": self._tmp.name})
        self._local.start()
        self.addCleanup(self._local.stop)
        self._prev_root = os.environ.get("CASIO_ROOT")
        os.environ["CASIO_ROOT"] = self._tmp.name

    def tearDown(self) -> None:
        if self._prev_root is None:
            os.environ.pop("CASIO_ROOT", None)
        else:
            os.environ["CASIO_ROOT"] = self._prev_root
        self._tmp.cleanup()

    def test_comtypes_backend_lifecycle_stays_on_worker(self) -> None:
        calls = []
        main_thread = threading.get_ident()

        def record(operation, result=None):
            def fake(*args):
                calls.append((operation, threading.get_ident(), args))
                return result
            return fake

        backend = types.ModuleType("comtypes")
        client = types.ModuleType("comtypes.client")
        backend.client = client
        backend.CoInitialize = record("init")
        backend.CoUninitialize = record("uninit")
        voice = types.SimpleNamespace(Speak=record("speak"), WaitUntilDone=record("poll", True))
        client.CreateObject = record("create", voice)
        with mock.patch.dict(sys.modules, {"comtypes": backend, "comtypes.client": client, "pythoncom": None}):
            eng = voice_engine.CasioVoiceEngine()
            try:
                self.assertTrue(eng.speak("Testing COM", wait=True)["ok"])
                self.assertFalse(eng.is_speaking())
            finally:
                self.assertTrue(eng.shutdown()["ok"])
        self.assertEqual([operation for operation, _, _ in calls], ["init", "create", "speak", "poll", "uninit"])
        self.assertEqual(calls[1][2], ("SAPI.SpVoice",))
        worker_ids = {ident for _, ident, _ in calls}
        self.assertEqual(len(worker_ids), 1)
        self.assertNotIn(main_thread, worker_ids)

    def test_missing_com_backends_return_structured_error(self) -> None:
        with mock.patch.dict(sys.modules, {"comtypes": None, "pythoncom": None}):
            eng = voice_engine.CasioVoiceEngine()
            try:
                result = eng.speak("Testing missing backend")
                self.assertFalse(result["ok"])
                self.assertEqual(result["error_code"], "TTS_BACKEND_MISSING")
                self.assertEqual(result["detail"], "Install pure-Python comtypes for Windows SAPI speech.")
                self.assertFalse(eng.is_speaking())
            finally:
                self.assertTrue(eng.shutdown()["ok"])

    def test_status_poll_accepts_property_and_method(self) -> None:
        status = types.SimpleNamespace(RunningState=2)
        property_voice = types.SimpleNamespace(Status=status)
        method_voice = types.SimpleNamespace(Status=lambda: status)
        for voice in (property_voice, method_voice):
            status.RunningState = 2
            self.assertTrue(voice_engine._is_voice_speaking(voice))
            status.RunningState = 1
            self.assertFalse(voice_engine._is_voice_speaking(voice))

    def test_stereo_nonfinite_and_invalid_rate(self) -> None:
        self.assertEqual(mic_listener.resample_to_16k([], 16000), [])
        self.assertEqual(mic_listener.resample_to_16k([0.5], 0), [])
        self.assertEqual(mic_listener.resample_to_16k([[0.25, 0.75], [float("nan"), 0.0]], 16000),
                         [0.5, 0.0])

    def test_async_playback_gate_survives_speak_return_and_stop_purges(self) -> None:
        voice = _FakeVoice()
        voice.WaitUntilDone = mock.Mock(return_value=False)
        eng = voice_engine.CasioVoiceEngine(voice_factory=lambda: voice)
        try:
            self.assertTrue(eng.speak("Audio pending")["ok"])
            self.assertTrue(eng.is_speaking())
            self.assertTrue(eng.stop_speaking()["ok"])
            self.assertFalse(eng.is_speaking())
            self.assertEqual(voice.calls[-1][0], "")
        finally:
            eng.shutdown()

    def test_stop_prevents_reload_and_clears_rms(self) -> None:
        loader = mock.Mock(return_value=_FakeWhisper())
        listener = mic_listener.CasioMicListener(stt_loader=loader)
        self.assertTrue(listener.stop()["ok"])
        self.assertEqual(listener.process_frame([0.5])["error_code"], "MIC_STOPPED")
        self.assertEqual(listener.get_rms_level(), 0.0)
        loader.assert_not_called()

    def test_resample_48k_to_16k_length_and_range(self) -> None:
        samples = [math.sin(2.0 * math.pi * 440.0 * i / 48000.0) for i in range(4800)]
        out = mic_listener.resample_to_16k(samples, 48000)
        self.assertEqual(len(out), 1600)
        self.assertTrue(all(-1.0 <= x <= 1.0 for x in out))

    def test_mic_silent_zero_fails_loudly(self) -> None:
        listener = mic_listener.CasioMicListener(zero_frame_limit=3)
        zeros = [0.0] * 1536
        self.assertTrue(listener.process_frame(zeros)["ok"])
        self.assertTrue(listener.process_frame(zeros)["ok"])
        third = listener.process_frame(zeros)
        self.assertFalse(third["ok"])
        self.assertEqual(third["error_code"], "MIC_SILENT_ZERO")

    def test_half_duplex_mutes_mic_while_speaking_and_zeros_rms(self) -> None:
        speaking = threading.Event()
        speaking.set()
        listener = mic_listener.CasioMicListener(speaking_event=speaking)
        loud = [0.5] * 1536
        res = listener.process_frame(loud)
        self.assertTrue(res["ok"])
        self.assertTrue(res["muted"])
        self.assertEqual(res["rms"], 0.0)
        self.assertEqual(listener.get_rms_level(), 0.0)

    def test_sapi_tts_flags_and_secret_redaction_before_speak(self) -> None:
        fake_voice = _FakeVoice()
        eng = voice_engine.CasioVoiceEngine(
            voice_factory=lambda: fake_voice,
            com_uninit=lambda: None,
        )
        try:
            res = eng.speak("Use token sk-1234567890abcdefghijklmnop now", interrupt=True, wait=True)
            self.assertTrue(res["ok"])
            self.assertEqual(res.get("warning_code"), "SECRET_BLOCKED")
            self.assertEqual(len(fake_voice.calls), 1)
            spoken, flags = fake_voice.calls[0]
            self.assertNotIn("sk-1234567890", spoken)
            self.assertEqual(flags, voice_engine.SVSFlagsAsync | voice_engine.SVSFPurgeBeforeSpeak)
        finally:
            eng.shutdown()

    def test_casio_ask_avi_speaks_exact_phrase_and_audits(self) -> None:
        fake_voice = _FakeVoice()
        eng = voice_engine.CasioVoiceEngine(
            voice_factory=lambda: fake_voice,
            com_uninit=lambda: None,
        )
        try:
            res = eng.casio_ask_avi("Approve Slice 3?")
            self.assertTrue(res["ok"])
            self.assertEqual(res["phrase"], "Hey Avi, I need your opinion on this.")
            spoken, _ = fake_voice.calls[0]
            self.assertEqual(spoken, "Hey Ahvee, I need your opinion on this. Approve Slice 3?")
            self.assertEqual(res["tts"]["spoken_text"], "Hey Avi, I need your opinion on this. Approve Slice 3?")
            audit_path = Path(self._tmp.name) / "logs" / "audit.jsonl"
            self.assertTrue(audit_path.is_file())
            audit = audit_path.read_text(encoding="utf-8")
            self.assertIn("casio_ask_avi", audit)
            self.assertIn("Hey Avi, I need your opinion on this.", audit)
            self.assertNotIn("Ahvee", audit)
        finally:
            eng.shutdown()

    def test_wake_phrase_and_ptt_activation(self) -> None:
        loud = [0.2] * 1536
        wake_listener = mic_listener.CasioMicListener(
            vad_fn=lambda _: True,
            stt_loader=lambda: _FakeWhisper("Hey Casio, open status"),
        )
        res_wake = wake_listener.process_frame(loud)
        self.assertTrue(res_wake["ok"])
        self.assertTrue(res_wake["activated"])

        ptt_listener = mic_listener.CasioMicListener(
            vad_fn=lambda _: False,
            stt_loader=lambda: _FakeWhisper("run quick note"),
        )
        ptt_listener.trigger_ptt()
        res_ptt = ptt_listener.process_frame(loud)
        self.assertTrue(res_ptt["ok"])
        self.assertTrue(res_ptt["activated"])
        ptt_listener.release_ptt()

    def test_whisper_auto_unloads_after_idle_timeout(self) -> None:
        clock = [100.0]
        listener = mic_listener.CasioMicListener(
            vad_fn=lambda _: True,
            stt_loader=lambda: _FakeWhisper("hey casio hi"),
            idle_unload_s=60.0,
            time_fn=lambda: clock[0],
        )
        listener.process_frame([0.2] * 1536)
        self.assertTrue(listener.is_model_loaded())
        clock[0] = 161.0
        unloaded = listener.maybe_unload_idle_model()
        self.assertTrue(unloaded)
        self.assertFalse(listener.is_model_loaded())

    def test_wasapi_capture_worker_start_feeds_frames_and_stops_cleanly(self) -> None:
        captured_kwargs: dict[str, object] = {}
        processed = threading.Event()
        transcripts: list[str] = []

        class _FakeStream:
            def __init__(self, **kwargs: object) -> None:
                captured_kwargs.update(kwargs)
                self.started = False
                self.aborted = False
                self.stopped = False
                self.closed = False

            def start(self) -> None:
                self.started = True
                cb = captured_kwargs["callback"]
                samples = [0.25] * 1536
                cb(samples, len(samples), None, None)

            def abort(self) -> None:
                self.aborted = True

            def stop(self) -> None:
                self.stopped = True

            def close(self) -> None:
                self.closed = True

        fake_stream_holder: list[_FakeStream] = []

        def _fake_factory(**kwargs: object) -> _FakeStream:
            st = _FakeStream(**kwargs)
            fake_stream_holder.append(st)
            return st

        def _fake_vad(window: list[float]) -> bool:
            processed.set()
            return True

        def _fake_stt_loader() -> _FakeWhisper:
            model = _FakeWhisper("hey casio status")
            transcripts.append("loaded")
            return model

        listener = mic_listener.CasioMicListener(
            vad_fn=_fake_vad,
            stt_loader=_fake_stt_loader,
            stream_factory=_fake_factory,
            device_query_fn=lambda kind="input": {"default_samplerate": 48000, "max_input_channels": 1},
        )
        started = listener.start()
        self.assertTrue(started["ok"])
        self.assertEqual(started["sample_rate"], 48000)
        self.assertEqual(captured_kwargs["samplerate"], 48000)
        self.assertTrue(processed.wait(timeout=2.0))
        self.assertTrue(fake_stream_holder[0].started)

        stopped = listener.stop()
        self.assertTrue(stopped["ok"])
        self.assertEqual(stopped["rms"], 0.0)
        self.assertTrue(fake_stream_holder[0].closed)
        self.assertFalse(listener.is_model_loaded())

    def test_wake_prefix_and_sensitive_command(self) -> None:
        for phrase in ("they casio begin", "hey casino", "I said hey casio earlier"):
            self.assertFalse(mic_listener.match_wake_phrase(phrase)[0])
        matched, command = mic_listener.match_wake_phrase("Hey, Casio! API_KEY=unusual-value")
        self.assertTrue(matched)
        self.assertEqual(command, "API_KEY=unusual-value")
        self.assertNotIn("unusual-value", mic_listener.append_voice_command(command)["record"]["command"])

    def test_inbox_partial_drain_preserves_pending_commands(self) -> None:
        with mock.patch.dict(os.environ, {"LOCALAPPDATA": self._tmp.name}):
            for command in ("first", "second", "third"):
                mic_listener.append_voice_command(command)
            one = mic_listener.get_voice_commands(limit=1, clear=True)
            self.assertEqual([r["command"] for r in one["commands"]], ["first"])
            rest = mic_listener.get_voice_commands()
            self.assertEqual([r["command"] for r in rest["commands"]], ["second", "third"])

    def test_mcp_reads_daemon_mic_status(self) -> None:
        with mock.patch.dict(os.environ, {"TEMP": self._tmp.name}):
            path = Path(self._tmp.name) / "casio_live_state.json"
            path.write_text('{"ts":10,"rms":0.24,"muted":false,"wake_acknowledgements":2}')
            with mock.patch.object(mic_listener.time, "time", return_value=11):
                self.assertEqual(mic_listener.get_mic_status()["wake_acknowledgements"], 2)
            with mock.patch.object(mic_listener.time, "time", return_value=15):
                self.assertEqual(mic_listener.get_mic_status()["rms"], 0.0)

    def test_fuzzy_wake_phrase_variants_and_inbox_failover(self) -> None:
        for variant in (
            "Hey Casio open browser",
            "hey cassio, run status",
            "Hey cashio check memory",
            "hey casi! list windows",
            "hey casios stop",
            "ok casio help me",
            "okay casio summarize",
        ):
            matched, cmd = mic_listener.match_wake_phrase(variant)
            self.assertTrue(matched, f"Failed to match variant: {variant!r}")
            self.assertTrue(len(cmd) > 0)

        # Primary inbox write with secret scrubbing
        res = mic_listener.append_voice_command("send token sk-1234567890abcdefghijklmnop")
        self.assertTrue(res["ok"])
        self.assertFalse(res["fallback"])
        self.assertEqual(res.get("warning_code"), "SECRET_BLOCKED")
        got = mic_listener.get_voice_commands(limit=5, clear=True)
        self.assertTrue(got["ok"])
        self.assertEqual(got["count"], 1)
        self.assertNotIn("sk-1234567890", got["commands"][0]["command"])

        # Fallback when CASIO_ROOT is missing
        missing_root = str(Path(self._tmp.name) / "unplugged_usb")
        fallback_dir = Path(self._tmp.name) / "local_fallback"
        with mock.patch.dict(os.environ, {"CASIO_ROOT": missing_root, "LOCALAPPDATA": str(fallback_dir)}):
            fb = mic_listener.append_voice_command("ping casio")
            self.assertTrue(fb["ok"])
            self.assertTrue(fb["fallback"])
            got_fb = mic_listener.get_voice_commands(limit=5, clear=True)
            self.assertEqual(got_fb["count"], 1)
            self.assertEqual(got_fb["commands"][0]["command"], "ping casio")

    def test_no_legacy_skydive_paths_and_server_signatures_match(self) -> None:
        for fname in ("voice_engine.py", "mic_listener.py"):
            src = (ROOT / fname).read_text(encoding="utf-8")
            self.assertNotIn("SkydiveLocal", src)

        tree = ast.parse((ROOT / "server.py").read_text(encoding="utf-8"))
        funcs: dict[str, ast.FunctionDef] = {
            node.name: node
            for node in tree.body
            if isinstance(node, ast.FunctionDef)
        }
        for name in ("casio_speak", "casio_ask_avi", "casio_voice_status"):
            self.assertIn(name, funcs)

        def _sig_info(fn_node: ast.FunctionDef) -> tuple[list[str], list[object]]:
            arg_names = [a.arg for a in fn_node.args.args]
            defaults = [ast.literal_eval(d) for d in fn_node.args.defaults]
            return arg_names, defaults

        speak_names, speak_defaults = _sig_info(funcs["casio_speak"])
        self.assertEqual(speak_names, ["text", "interrupt"])
        self.assertEqual(speak_defaults, [True])
        ve_speak_params = inspect.signature(voice_engine.speak).parameters
        for name in speak_names:
            self.assertIn(name, ve_speak_params)
        self.assertEqual(ve_speak_params["interrupt"].default, True)

        ask_names, ask_defaults = _sig_info(funcs["casio_ask_avi"])
        self.assertEqual(ask_names, ["question"])
        self.assertEqual(ask_defaults, [""])
        ve_ask_params = inspect.signature(voice_engine.casio_ask_avi).parameters
        self.assertEqual(list(ve_ask_params.keys()), ask_names)
        self.assertEqual(ve_ask_params["question"].default, "")

        status_names, status_defaults = _sig_info(funcs["casio_voice_status"])
        self.assertEqual(status_names, [])
        self.assertEqual(status_defaults, [])
        self.assertTrue(callable(voice_engine.get_voice_status))
        self.assertTrue(callable(mic_listener.get_mic_status))


if __name__ == "__main__":
    unittest.main()
