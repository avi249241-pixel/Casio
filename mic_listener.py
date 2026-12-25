"""Casio WASAPI-safe mic listener with energy-based speech gate, wake word, and auto-unloading STT.

Features:
- Captures at native WASAPI shared-mode sample rate (e.g., 48000 Hz) and resamples
  to 16000 Hz mono float32.
- Loud dead-mic detection: consecutive all-zero frames emit MIC_SILENT_ZERO.
- Half-duplex mute: drops frames and reports RMS 0.0 while speaking_event is set.
- Live RMS telemetry strictly from real audio (0.0 when idle/stopped/muted).
- Energy-based voice detection (512 samples / 32 ms @ 16 kHz, injectable for tests).
- Dual activation: wake phrase ("hey casio") and Push-to-Talk (trigger_ptt/release_ptt).
- Auto-unloading faster-whisper (tiny.en, int8) after idle_unload_s.
- Zero import-time audio/model side effects.
"""

from __future__ import annotations

import argparse
import gc
import json
import math
import os
import queue
import re
from contextlib import contextmanager
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable

import context_store
import security_policy

TARGET_SAMPLE_RATE = 16000
NATIVE_SAMPLE_RATE = 48000
VAD_WINDOW_SAMPLES = 512  # 32 ms @ 16 kHz
TAIL_GUARD_MS = 300
DEFAULT_IDLE_UNLOAD_S = 60.0
DEFAULT_ZERO_FRAME_LIMIT = 5
WAKE_PHRASE = "hey casio"
WAKE_PHRASES: tuple[str, ...] = (
    "hey casio",
    "hey cassio",
    "hey cashio",
    "hey casi",
    "hey casios",
    "ok casio",
    "okay casio",
)


def match_wake_phrase(transcript: str) -> tuple[bool, str]:
    """Match fuzzy Whisper variants of 'Hey Casio' and return (matched, stripped_command)."""
    # Strip only the prefix. Normalizing the payload destroys token delimiters.
    for phrase in WAKE_PHRASES:
        prefix = r"^\W*" + r"\W+".join(phrase.split()) + r"\b[\s,.:;!?-]*"
        match = re.match(prefix, transcript or "", re.IGNORECASE)
        if match:
            return True, transcript[match.end():].strip()
    return False, ""


@contextmanager
def _inbox_lock(path: Path):
    import msvcrt
    with path.with_suffix(".lock").open("a+b") as lock:
        lock.seek(0)
        msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
        try:
            yield
        finally:
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)


def _resolve_voice_inbox_path() -> tuple[Path, bool]:
    """Return (inbox_path, used_fallback) for voice_inbox.jsonl."""
    primary_root = context_store.get_casio_root()
    try:
        if primary_root.exists():
            return primary_root / "handoffs" / "voice_inbox.jsonl", False
    except OSError:
        pass
    local_base = Path(os.environ.get("LOCALAPPDATA") or tempfile.gettempdir())
    return local_base / "Casio" / "fallback" / "voice_inbox.jsonl", True


def _write_inbox_record(path: Path, record: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with _inbox_lock(path):
        existing = path.read_text(encoding="utf-8") if path.is_file() else ""
        line = json.dumps(record, ensure_ascii=False) + "\n"
        context_store._atomic_write_text(path, existing + line)


def append_voice_command(command: str, raw_transcript: str = "") -> dict[str, Any]:
    """Atomically append a secret-scrubbed voice command record to voice_inbox.jsonl."""
    cleaned_cmd, report = security_policy.redact_secrets_with_report(str(command or "").strip())
    if not cleaned_cmd and raw_transcript:
        cleaned_cmd, report = security_policy.redact_secrets_with_report(str(raw_transcript).strip())
    if not cleaned_cmd:
        return {"ok": False, "error_code": "EMPTY_COMMAND"}

    path, used_fallback = _resolve_voice_inbox_path()
    record = {
        "ts": time.time(),
        "command": cleaned_cmd,
        "status": "pending",
    }
    try:
        _write_inbox_record(path, record)
    except OSError:
        if used_fallback:
            return {"ok": False, "error_code": "INBOX_WRITE_FAILED", "path": str(path)}
        local_base = Path(os.environ.get("LOCALAPPDATA") or tempfile.gettempdir())
        path = local_base / "Casio" / "fallback" / "voice_inbox.jsonl"
        used_fallback = True
        try:
            _write_inbox_record(path, record)
        except OSError:
            return {"ok": False, "error_code": "INBOX_WRITE_FAILED", "path": str(path)}
    out: dict[str, Any] = {
        "ok": True,
        "path": str(path),
        "fallback": used_fallback,
        "record": record,
    }
    if report.get("secret_blocked"):
        out["warning_code"] = "SECRET_BLOCKED"
        out["redacted_count"] = report["redacted_count"]
    return out


def get_voice_commands(limit: int = 10, clear: bool = False) -> dict[str, Any]:
    """Read pending voice commands from voice_inbox.jsonl (with fallback check)."""
    max_items = max(1, int(limit))
    primary_root = context_store.get_casio_root()
    local_base = Path(os.environ.get("LOCALAPPDATA") or tempfile.gettempdir())
    candidates = [
        primary_root / "handoffs" / "voice_inbox.jsonl",
        local_base / "Casio" / "fallback" / "voice_inbox.jsonl",
    ]
    commands: list[dict[str, Any]] = []
    sources: list[str] = []
    for path in candidates:
        try:
            exists = path.is_file()
        except OSError:
            continue
        if not exists:
            continue
        if len(commands) >= max_items:
            break
        with _inbox_lock(path):
            if not path.is_file():
                continue
            sources.append(str(path))
            retained = []
            for line in path.read_text(encoding="utf-8").splitlines(keepends=True):
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    retained.append(line)
                    continue
                if isinstance(rec, dict) and len(commands) < max_items:
                    commands.append(rec)
                else:
                    retained.append(line)
            if clear:
                context_store._atomic_write_text(path, "".join(retained))
    return {
        "ok": True,
        "count": len(commands[-max_items:]),
        "commands": commands[-max_items:],
        "sources": sources,
        "cleared": bool(clear),
    }


def get_runtime_dir() -> Path:
    return context_store.get_casio_root() / ".runtime"


def get_speaking_lock_file() -> Path:
    return get_runtime_dir() / "is_speaking.lock"


SPEAKING_LOCK_FILE = get_speaking_lock_file()


def normalize_transcript(text: str) -> str:
    return " ".join(
        "".join(ch.lower() if ch.isalnum() or ch.isspace() else " " for ch in str(text or "")).split()
    )


def _mono_sample(frame: Any) -> float:
    if hasattr(frame, "__iter__"):
        channels = [_mono_sample(channel) for channel in frame]
        return sum(channels) / len(channels) if channels else 0.0
    sample = float(frame)
    return sample if math.isfinite(sample) else 0.0


def resample_to_16k(samples: list[float], src_rate: int) -> list[float]:
    """Linearly resample mono float samples from src_rate to 16000 Hz."""
    rate = int(src_rate)
    if rate <= 0 or len(samples) == 0:
        return []
    samples = [_mono_sample(frame) for frame in samples]
    if rate == TARGET_SAMPLE_RATE:
        return [max(-1.0, min(1.0, float(x))) for x in samples]

    n_in = len(samples)
    n_out = max(1, int(round(n_in * (TARGET_SAMPLE_RATE / float(rate)))))
    if n_out == 1:
        return [max(-1.0, min(1.0, float(samples[0])))]

    ratio = (n_in - 1) / float(n_out - 1)
    out: list[float] = []
    for i in range(n_out):
        pos = i * ratio
        idx = int(pos)
        frac = pos - idx
        if idx + 1 < n_in:
            val = float(samples[idx]) * (1.0 - frac) + float(samples[idx + 1]) * frac
        else:
            val = float(samples[idx])
        out.append(max(-1.0, min(1.0, val)))
    return out


def compute_rms(samples: list[float]) -> float:
    """Compute real RMS energy clamped to [0.0, 1.0]."""
    if not samples:
        return 0.0
    mean_sq = sum(float(s) * float(s) for s in samples) / float(len(samples))
    return min(1.0, max(0.0, math.sqrt(mean_sq)))


def is_echo_locked(
    lock_file: Path | None = None,
    tail_guard_ms: int = TAIL_GUARD_MS,
) -> bool:
    """Return True if speaking lock file exists (plus tail guard)."""
    target = lock_file if lock_file is not None else get_speaking_lock_file()
    if not target.is_file():
        return False
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
        until_ts = float(data.get("until", 0.0)) + (tail_guard_ms / 1000.0)
        return time.time() < until_ts
    except (OSError, ValueError, json.JSONDecodeError):
        return True


def transition_state(current_state: str, transcript: str) -> tuple[str, str]:
    """Wake/command state transition helper using fuzzy 'hey casio' wake phrases."""
    norm = normalize_transcript(transcript)
    if not norm:
        return current_state, "ignored"
    matched, _ = match_wake_phrase(norm)
    if current_state == "SLEEPING":
        if matched:
            return "LISTENING", "wake"
        return "SLEEPING", "ignored"
    if current_state == "LISTENING":
        if "stop casio" in norm or "sleep casio" in norm:
            return "SLEEPING", "sleep"
        return "LISTENING", "command"
    return current_state, "ignored"


def _default_whisper_loader() -> Any:
    from faster_whisper import WhisperModel

    return WhisperModel("tiny.en", device="cpu", compute_type="int8", local_files_only=True)


class CasioMicListener:
    """Persistent audio processor with dead-mic detection, VAD gate, PTT, and auto-unload STT."""

    def __init__(
        self,
        speaking_event: threading.Event | None = None,
        vad_fn: Callable[[list[float]], bool] | None = None,
        stt_loader: Callable[[], Any] | None = None,
        idle_unload_s: float = DEFAULT_IDLE_UNLOAD_S,
        zero_frame_limit: int = DEFAULT_ZERO_FRAME_LIMIT,
        src_sample_rate: int = NATIVE_SAMPLE_RATE,
        time_fn: Callable[[], float] | None = None,
        stream_factory: Callable[..., Any] | None = None,
        device_query_fn: Callable[..., Any] | None = None,
        on_result: Callable[[dict[str, Any]], None] | None = None,
        capture_seconds: float = 0.0,
    ) -> None:
        self._speaking_event = speaking_event or threading.Event()
        self._vad_fn = vad_fn
        self._stt_loader = stt_loader or _default_whisper_loader
        self._idle_unload_s = float(idle_unload_s)
        self._zero_frame_limit = max(1, int(zero_frame_limit))
        self._src_sample_rate = int(src_sample_rate)
        self._time_fn = time_fn or time.monotonic
        self._stream_factory = stream_factory
        self._device_query_fn = device_query_fn
        self._on_result = on_result
        self._capture_seconds = capture_seconds
        self._follow_until = float("-inf")
        self._peak = 0.0

        self._lock = threading.Lock()
        self._stopped = threading.Event()
        self._model_lock = threading.Lock()
        self._frame_queue: queue.Queue[tuple[list[Any], int] | None] = queue.Queue(maxsize=32)
        self._stream: Any = None
        self._capture_thread: threading.Thread | None = None
        self._ptt_active = False
        self._user_muted = False
        self._rms = 0.0
        self._consecutive_zero = 0
        self._model: Any = None
        self._last_stt_ts = 0.0
        self._last_error: str | None = None
        self._last_callback_status: str = ""
        self._stream_disconnect_flag = False
        self._mic_available = True
        self._reconnect_attempts = 0
        self._last_frame_ts = 0.0
        self._state = "SLEEPING"

    def set_muted(self, muted: bool) -> dict[str, Any]:
        """Toggle user-initiated microphone mute without altering echo-gate speaking_event."""
        with self._lock:
            self._user_muted = bool(muted)
            if self._user_muted:
                self._rms = 0.0
                self._peak = 0.0
                self._state = "MUTED"
            elif self._state == "MUTED":
                self._state = "SLEEPING"
            return {"ok": True, "muted": self._user_muted, "state": self._state}

    def is_muted(self) -> bool:
        return self._user_muted or self._speaking_event.is_set()

    def get_rms_level(self) -> float:
        """Return live RMS in [0.0, 1.0]; strictly 0.0 when muted/idle."""
        if self._stopped.is_set() or self._user_muted or self._speaking_event.is_set() or is_echo_locked():
            return 0.0
        return self._rms

    def trigger_ptt(self) -> dict[str, Any]:
        with self._lock:
            self._ptt_active = True
            self._state = "LISTENING"
        return {"ok": True, "ptt_active": True, "state": "LISTENING"}

    def release_ptt(self) -> dict[str, Any]:
        with self._lock:
            self._ptt_active = False
            self._state = "SLEEPING"
        return {"ok": True, "ptt_active": False, "state": "SLEEPING"}

    def is_model_loaded(self) -> bool:
        return self._model is not None

    def _ensure_model(self) -> Any:
        if self._model is None:
            self._model = self._stt_loader()
        self._last_stt_ts = self._time_fn()
        return self._model

    def maybe_unload_idle_model(self) -> bool:
        """Unload faster-whisper model if idle longer than idle_unload_s."""
        with self._model_lock:
            if self._model is None or self._time_fn() - self._last_stt_ts < self._idle_unload_s:
                return False
            self._model = None
        gc.collect()
        return True

    def _default_vad(self, frame_16k: list[float]) -> bool:
        return compute_rms(frame_16k) >= 0.012

    def _transcribe_samples(self, audio_16k: list[float]) -> str:
        with self._model_lock:
            if self._stopped.is_set() or self._speaking_event.is_set():
                return ""
            model = self._ensure_model()
            if self._stt_loader is _default_whisper_loader:
                import numpy

                audio_16k = numpy.asarray(audio_16k, dtype=numpy.float32)
            try:
                options = {"language": "en", "beam_size": 1, "vad_filter": False}
                if self._stt_loader is _default_whisper_loader:
                    options.update(initial_prompt="Hey Casio,", beam_size=3, condition_on_previous_text=False)
                segments, _ = model.transcribe(audio_16k, **options)
                return " ".join(seg.text.strip() for seg in segments if seg.text.strip()).strip()
            finally:
                self._last_stt_ts = self._time_fn()
                if self._stopped.is_set():
                    self._model = None

    def expect_confirmation(self, deadline: float) -> None:
        self._follow_until = deadline

    def process_frame(self, samples: list[float], src_rate: int | None = None) -> dict[str, Any]:
        """Process one audio frame (native rate -> 16 kHz) with echo, zero-frame, VAD, and STT gates."""
        if self._user_muted:
            self._rms = 0.0
            self._consecutive_zero = 0
            return {"ok": True, "muted": True, "rms": 0.0, "action": "user_muted"}

        if self._speaking_event.is_set() or is_echo_locked():
            self._rms = 0.0
            self._consecutive_zero = 0
            return {"ok": True, "muted": True, "rms": 0.0, "action": "dropped_echo"}

        if self._stopped.is_set():
            return {"ok": False, "error_code": "MIC_STOPPED", "rms": 0.0}
        if len(samples) == 0:
            self._rms = 0.0
            return {"ok": True, "muted": False, "rms": 0.0, "action": "empty_frame"}

        peak = max(abs(_mono_sample(s)) for s in samples)
        if peak == 0.0:
            self._rms = 0.0
            self._consecutive_zero += 1
            if self._consecutive_zero >= self._zero_frame_limit:
                self._last_error = "MIC_SILENT_ZERO"
                return {
                    "ok": False,
                    "error_code": "MIC_SILENT_ZERO",
                    "consecutive_zero_frames": self._consecutive_zero,
                    "rms": 0.0,
                }
            return {"ok": True, "rms": 0.0, "action": "silent_frame"}

        self._consecutive_zero = 0
        rate = self._src_sample_rate if src_rate is None else int(src_rate)
        audio_16k = resample_to_16k(samples, rate)
        if not audio_16k:
            self._rms = 0.0
            return {"ok": False, "error_code": "INVALID_SAMPLE_RATE", "rms": 0.0}
        rms = compute_rms(audio_16k)
        self._rms = rms

        vad_fn = self._vad_fn or self._default_vad
        is_speech = self._ptt_active or any(
            vad_fn(audio_16k[i:i + VAD_WINDOW_SAMPLES])
            for i in range(0, len(audio_16k), VAD_WINDOW_SAMPLES)
        )
        if not is_speech:
            self.maybe_unload_idle_model()
            return {"ok": True, "rms": rms, "speech": False, "action": "ignored"}

        transcript = self._transcribe_samples(audio_16k)
        if self._stopped.is_set() or self._speaking_event.is_set():
            return {"ok": True, "muted": True, "rms": 0.0, "action": "dropped_echo"}
        matched_wake, stripped_command = match_wake_phrase(transcript)
        now = self._time_fn()
        follow = now < self._follow_until and bool(transcript.strip())
        if matched_wake or follow or self._ptt_active:
            self._follow_until = float("-inf")
        if matched_wake and not stripped_command:
            self._follow_until = now + 12
        if follow and not matched_wake and transcript.lower().strip(" .!?") in ("cancel", "stop"):
            return {"ok": True, "activated": False, "action": "cancelled"}
        activated = self._ptt_active or matched_wake or follow
        if activated:
            self._state = "LISTENING"
        return {
            "ok": True,
            "rms": rms,
            "speech": True,
            "transcript": transcript,
            "command": stripped_command if matched_wake else (transcript.strip() if follow else normalize_transcript(transcript)),
            "activated": activated,
            "wake_matched": matched_wake,
            "ptt_active": self._ptt_active,
            "state": self._state,
            "action": "command" if activated else "ignored",
        }

    def take_peak(self) -> float:
        peak, self._peak = self._peak, 0.0
        if self._stopped.is_set() or self._user_muted or self._speaking_event.is_set() or is_echo_locked():
            return 0.0
        return peak

    def get_status(self) -> dict[str, Any]:
        return {
            "ok": True,
            "state": self._state,
            "ptt_active": self._ptt_active,
            "rms": self.get_rms_level(),
            "model_loaded": self.is_model_loaded(),
            "muted": self._user_muted or self._speaking_event.is_set(),
            "user_muted": self._user_muted,
            "mic_available": self._mic_available,
            "reconnect_attempts": self._reconnect_attempts,
            "last_error": self._last_error,
        }

    def _resolve_native_input(self) -> tuple[int, int]:
        """Query default input device native sample rate and channel count (fallback 48000 Hz, 1 ch)."""
        query_fn = self._device_query_fn
        if query_fn is None:
            import sounddevice as sd

            query_fn = sd.query_devices
        try:
            info = query_fn(kind="input")
        except TypeError:
            info = query_fn()
        if isinstance(info, dict):
            raw_rate = info.get("default_samplerate")
            raw_ch = info.get("max_input_channels")
        else:
            raw_rate = getattr(info, "default_samplerate", None)
            raw_ch = getattr(info, "max_input_channels", None)
        rate = int(round(float(raw_rate))) if raw_rate else NATIVE_SAMPLE_RATE
        if rate <= 0:
            rate = NATIVE_SAMPLE_RATE
        channels = max(1, int(raw_ch)) if raw_ch else 1
        return rate, min(channels, 2)

    def _close_stream_quietly(self, stream: Any) -> None:
        if stream is None:
            return
        for meth in ("abort", "stop", "close"):
            fn = getattr(stream, meth, None)
            if callable(fn):
                try:
                    fn()
                except Exception:
                    pass

    def _open_input_stream(self) -> tuple[Any, int, int] | dict[str, Any]:
        stream_factory = self._stream_factory
        stream_options: dict[str, Any] = {}
        try:
            if stream_factory is None:
                import sounddevice as sd

                stream_factory = sd.InputStream
                for host in sd.query_hostapis():
                    if "WASAPI" in host["name"] and host["default_input_device"] >= 0:
                        device = host["default_input_device"]
                        stream_options["device"] = device
                        info = sd.query_devices(device, "input")
                        native_rate = round(info["default_samplerate"])
                        channels = min(2, info["max_input_channels"])
                        break
                else:
                    native_rate, channels = self._resolve_native_input()
            else:
                native_rate, channels = self._resolve_native_input()
        except Exception as exc:
            self._mic_available = False
            self._last_error = "MIC_OPEN_FAILED"
            return {"ok": False, "error_code": "MIC_OPEN_FAILED", "detail": str(exc)}

        def _callback(indata: Any, frames: int, time_info: Any, status: Any) -> None:
            if self._stopped.is_set():
                return
            if status:
                text = str(status)
                self._last_callback_status = text
                low = text.lower()
                if any(tok in low for tok in ("unplug", "disconnect", "invalid", "device", "stopped")):
                    self._stream_disconnect_flag = True
            if self._user_muted or self._speaking_event.is_set():
                self._peak = 0.0
                return
            if hasattr(indata, "size") and indata.size:
                self._peak = max(self._peak, float((indata ** 2).mean() ** 0.5))
            chunk = indata.tolist() if hasattr(indata, "tolist") else list(indata)
            try:
                self._frame_queue.put_nowait((chunk, native_rate))
            except queue.Full:
                pass

        stream = None
        try:
            stream = stream_factory(
                samplerate=native_rate,
                channels=channels,
                dtype="float32",
                callback=_callback,
                **stream_options,
            )
            if hasattr(stream, "start"):
                stream.start()
        except Exception as exc:
            self._mic_available = False
            self._last_error = "MIC_OPEN_FAILED"
            self._close_stream_quietly(stream)
            return {"ok": False, "error_code": "MIC_OPEN_FAILED", "detail": str(exc)}

        self._mic_available = True
        self._stream_disconnect_flag = False
        self._last_frame_ts = self._time_fn()
        return stream, native_rate, channels

    def reconnect(self) -> dict[str, Any]:
        """Attempt to recover from a disconnected or stalled microphone stream."""
        if self._stopped.is_set():
            return {"ok": False, "error_code": "MIC_STOPPED"}
        with self._lock:
            old_stream = self._stream
            self._stream = None
            self._reconnect_attempts += 1
        self._close_stream_quietly(old_stream)
        opened = self._open_input_stream()
        if isinstance(opened, dict):
            self._stream_disconnect_flag = True
            self._last_error = opened.get("error_code") or "MIC_RECONNECT_FAILED"
            return opened
        stream, native_rate, channels = opened
        with self._lock:
            if self._stopped.is_set():
                self._close_stream_quietly(stream)
                return {"ok": False, "error_code": "MIC_STOPPED"}
            self._stream = stream
            self._src_sample_rate = native_rate
            self._stream_disconnect_flag = False
            self._last_error = None
            self._reconnect_attempts = 0
        return {"ok": True, "status": "reconnected", "sample_rate": native_rate, "channels": channels}

    def _capture_worker(self) -> None:
        buffered: list[float] = []
        voiced = False
        quiet = 0
        next_reconnect_at = 0.0
        while not self._stopped.is_set():
            stream = self._stream
            stream_dead = self._stream_disconnect_flag or (
                stream is not None and hasattr(stream, "active") and not bool(stream.active)
            )
            if stream_dead:
                self._stream_disconnect_flag = True
                self._mic_available = False
                self._last_error = "MIC_DISCONNECTED"
                self._rms = 0.0
                self._peak = 0.0
                buffered.clear()
                voiced = False
                quiet = 0
                now = self._time_fn()
                if now >= next_reconnect_at:
                    res = self.reconnect()
                    if not res.get("ok"):
                        backoff = min(15.0, float(2 ** min(self._reconnect_attempts, 4)))
                        next_reconnect_at = self._time_fn() + backoff
                    else:
                        next_reconnect_at = 0.0
                self._stopped.wait(0.25)
                continue
            try:
                item = self._frame_queue.get(timeout=0.1)
            except queue.Empty:
                self._rms = 0.0
                continue
            if item is None:
                break
            frames, src_rate = item
            if self._stopped.is_set():
                break
            self._last_frame_ts = self._time_fn()
            if self._user_muted or self._speaking_event.is_set() or is_echo_locked():
                buffered.clear()
                voiced = False
                quiet = 0
                self._rms = 0.0
                self._consecutive_zero = 0
                continue
            mono = [_mono_sample(frame) for frame in frames]
            self._rms = compute_rms(mono)
            buffered.extend(mono)
            if self._capture_seconds > 0:
                if self._rms >= (0.005 if voiced else 0.012):
                    voiced = True
                    quiet = 0
                else:
                    quiet += len(mono)
                if not voiced:
                    del buffered[:-int(src_rate * 0.25)]
                    self.maybe_unload_idle_model()
                    continue
                if quiet < src_rate * 0.90 and len(buffered) < src_rate * self._capture_seconds:
                    continue
                if quiet > src_rate * 0.4:
                    del buffered[-(quiet - int(src_rate * 0.4)):]
                quiet = 0
                voiced = False
            try:
                result = self.process_frame(buffered, src_rate=src_rate)
                self._last_error = result.get("error_code")
                if self._on_result is not None and not self._stopped.is_set():
                    self._on_result(result)
            except Exception as exc:
                self._last_error = type(exc).__name__
            finally:
                buffered.clear()

    def start(self) -> dict[str, Any]:
        """Open WASAPI shared-mode stream at native rate and start capture worker thread."""
        with self._lock:
            if self._stream is not None and self._capture_thread is not None and self._capture_thread.is_alive():
                return {"ok": True, "status": "already_running", "sample_rate": self._src_sample_rate}

        self._stopped.clear()
        self._last_error = None
        self._reconnect_attempts = 0
        opened = self._open_input_stream()
        if isinstance(opened, dict):
            self._stopped.set()
            return opened
        stream, native_rate, channels = opened

        self._stopped.clear()
        self._src_sample_rate = native_rate
        worker = threading.Thread(
            target=self._capture_worker,
            name="casio-mic-capture",
            daemon=True,
        )
        with self._lock:
            self._stream = stream
            self._capture_thread = worker
        worker.start()
        return {
            "ok": True,
            "status": "started",
            "sample_rate": native_rate,
            "channels": channels,
        }

    def stop(self) -> dict[str, Any]:
        """Clear RMS, abort/close capture stream, join worker, and unload STT model."""
        self._stopped.set()
        try:
            self._frame_queue.put_nowait(None)
        except queue.Full:
            pass
        with self._lock:
            self._ptt_active = False
            self._rms = 0.0
            stream = self._stream
            worker = self._capture_thread
            self._stream = None
            self._capture_thread = None
        self._close_stream_quietly(stream)
        if worker is not None and worker.is_alive():
            worker.join(timeout=1.5)
        if not self._model_lock.acquire(timeout=1.9):
            return {"ok": False, "error_code": "MIC_STOP_PENDING", "rms": 0.0}
        try:
            self._model = None
        finally:
            self._model_lock.release()
        return {"ok": True, "model_loaded": False, "rms": 0.0}


_DEFAULT_LISTENER = CasioMicListener()


def get_mic_status() -> dict[str, Any]:
    status = _DEFAULT_LISTENER.get_status()
    path = Path(os.environ.get("TEMP") or tempfile.gettempdir()) / "casio_live_state.json"
    try:
        live = json.loads(path.read_text(encoding="utf-8"))
        if 0 <= time.time() - float(live["ts"]) <= 1.5:
            level = float(live["rms"])
            muted = bool(live["muted"])
            status.update(
                state=str(live.get("state") or ("MUTED" if muted else "LISTENING")).upper(),
                muted=muted,
                rms=0.0 if muted or not math.isfinite(level) else min(1.0, max(0.0, level)),
                model_loaded=bool(live.get("model_loaded")),
                mic_available=bool(live.get("mic_available", True)),
                wake_acknowledgements=int(live.get("wake_acknowledgements", 0)),
                last_error=live.get("last_error"),
            )
    except (OSError, ValueError, KeyError, TypeError):
        return status
    return status


def run_check_lock() -> int:
    locked = is_echo_locked()
    payload = {
        "ok": True,
        "lock_file": str(get_speaking_lock_file()),
        "lock_exists": get_speaking_lock_file().is_file(),
        "echo_locked": locked,
        "tail_guard_ms": TAIL_GUARD_MS,
    }
    print(json.dumps(payload))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Casio WASAPI-safe mic listener")
    parser.add_argument("--check-lock", action="store_true", help="Report echo-gate lock status and exit")
    args = parser.parse_args()
    if args.check_lock:
        return run_check_lock()
    print(json.dumps({"ok": True, "status": "idle", "note": "Live capture requires explicit start."}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
