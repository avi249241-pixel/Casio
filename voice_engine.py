"""Casio low-latency persistent STA COM TTS engine with half-duplex echo gate.

Uses a single persistent STA worker thread hosting SAPI.SpVoice
(SVSFlagsAsync = 1, SVSFPurgeBeforeSpeak = 2). All text is scrubbed via
security_policy.redact_secrets_with_report() before speech synthesis.

Zero import-time COM/audio side effects; supports injectable voice factories
for hardware-free unit tests.
"""

from __future__ import annotations

import json
import os
import queue
import re
import threading
import time
from pathlib import Path
from typing import Any, Callable

import context_store
import security_policy

SVSFlagsAsync = 1
SVSFPurgeBeforeSpeak = 2
TAIL_GUARD_MS = 300
ASK_AVI_PHRASE = "Hey Avi, I need your opinion on this."


def get_runtime_dir() -> Path:
    return context_store.get_casio_root() / ".runtime"


def get_speaking_lock_file() -> Path:
    return get_runtime_dir() / "is_speaking.lock"


# Backward-compatible attribute for callers checking lock path directly.
SPEAKING_LOCK_FILE = get_speaking_lock_file()


_BACKEND_MISSING_DETAIL = "Install pure-Python comtypes for Windows SAPI speech."


class _SapiBackendMissing(ImportError):
    pass


def _load_sapi_backend() -> tuple[Any, Callable[[str], Any]]:
    """Select the COM backend on the worker, before COM object activation."""
    try:
        import comtypes
        from comtypes.client import CreateObject
    except ImportError:
        try:
            import pythoncom
            from win32com.client import Dispatch
        except ImportError as exc:
            raise _SapiBackendMissing(_BACKEND_MISSING_DETAIL) from exc
        return pythoncom, Dispatch
    return comtypes, CreateObject


def _is_voice_speaking(voice: Any) -> bool:
    wait = getattr(voice, "WaitUntilDone", None)
    if callable(wait):
        return not bool(wait(0))
    status = voice.Status
    if callable(status) and not hasattr(status, "RunningState"):
        status = status()
    return int(status.RunningState) != 1


class CasioVoiceEngine:
    """Persistent STA COM SAPI.SpVoice engine with half-duplex speaking_event gate."""

    def __init__(
        self,
        voice_factory: Callable[[], Any] | None = None,
        com_uninit: Callable[[], None] | None = None,
        tail_guard_ms: int = TAIL_GUARD_MS,
    ) -> None:
        self._voice_factory = voice_factory
        self._com_uninit = com_uninit
        self._tail_guard_ms = max(0, int(tail_guard_ms))
        self._speaking_event = threading.Event()
        self._lock = threading.Lock()
        self._cmd_queue: queue.Queue[dict[str, Any] | None] = queue.Queue()
        self._worker: threading.Thread | None = None
        self._voice: Any = None
        self._last_error: str | None = None
        self._started = False

    def get_speaking_event(self) -> threading.Event:
        """Return shared threading.Event set while TTS is speaking (half-duplex gate)."""
        return self._speaking_event

    def is_speaking(self) -> bool:
        return self._speaking_event.is_set()

    def _ensure_worker(self) -> None:
        with self._lock:
            if self._worker is not None and self._worker.is_alive():
                return
            self._worker = threading.Thread(
                target=self._worker_loop,
                name="casio-sapi-sta",
                daemon=True,
            )
            self._started = True
            self._worker.start()

    def _fallback_lock_file(self) -> Path:
        import tempfile

        return Path(os.environ.get("TEMP") or tempfile.gettempdir()) / "casio_is_speaking.lock"

    def _write_lock_file(self, active: bool, until_offset_s: float = 0.0) -> None:
        lock_file = get_speaking_lock_file()
        fallback = self._fallback_lock_file()
        if active:
            payload = json.dumps({
                "pid": os.getpid(),
                "started": time.time(),
                "until": time.time() + max(0.05, until_offset_s),
            })
            try:
                lock_file.parent.mkdir(parents=True, exist_ok=True)
                tmp = lock_file.with_suffix(".lock.tmp")
                tmp.write_text(payload, encoding="utf-8")
                os.replace(tmp, lock_file)
            except OSError:
                fallback.parent.mkdir(parents=True, exist_ok=True)
                tmp = fallback.with_suffix(".lock.tmp")
                tmp.write_text(payload, encoding="utf-8")
                os.replace(tmp, fallback)
        else:
            for candidate in (lock_file, fallback):
                try:
                    candidate.unlink(missing_ok=True)
                except OSError:
                    pass

    def _worker_loop(self) -> None:
        backend_uninit: Callable[[], None] | None = None
        active = False
        waiters = []
        refresh_at = 0.0
        try:
            while True:
                try:
                    item = self._cmd_queue.get(timeout=0.02 if active else None)
                except queue.Empty:
                    try:
                        if _is_voice_speaking(self._voice):
                            now = time.monotonic()
                            if now >= refresh_at:
                                self._write_lock_file(True, until_offset_s=2.0)
                                refresh_at = now + 0.5
                            continue
                        result = None
                    except Exception as exc:
                        self._last_error = security_policy.redact_secrets(str(exc))
                        result = {"ok": False, "error_code": "TTS_PLAYBACK_FAILED"}
                        try:
                            self._voice.Speak("", SVSFlagsAsync | SVSFPurgeBeforeSpeak)
                        except Exception:
                            # Keep the gate closed when playback state and purge are both uncertain.
                            self._last_error = "TTS_PLAYBACK_AND_PURGE_FAILED"
                            continue
                    active = False
                    self._speaking_event.clear()
                    try:
                        self._write_lock_file(False)
                    except OSError:
                        self._last_error = "TTS_LOCK_CLEANUP_FAILED"
                    for waiter in waiters:
                        if result is not None:
                            waiter["result"] = result
                        waiter["done"].set()
                    waiters.clear()
                    continue
                if item is None:
                    if active and self._voice is not None:
                        try:
                            self._voice.Speak("", SVSFlagsAsync | SVSFPurgeBeforeSpeak)
                        except Exception:
                            pass
                    break
                op = item.get("op")
                done_evt: threading.Event | None = item.get("done")
                try:
                    if op == "speak":
                        text = item["text"]
                        flags = int(item["flags"])
                        if self._voice is None:
                            if self._voice_factory is not None:
                                self._voice = self._voice_factory()
                            else:
                                backend, create_voice = _load_sapi_backend()
                                if backend_uninit is None:
                                    backend.CoInitialize()
                                    backend_uninit = backend.CoUninitialize
                                self._voice = create_voice("SAPI.SpVoice")
                        voice = self._voice
                        self._speaking_event.set()
                        self._write_lock_file(True, until_offset_s=2.0)
                        refresh_at = time.monotonic() + 0.5
                        voice.Speak(re.sub(r"\bAvi\b", "Ahvee", text), flags)
                        active = True
                        if item.get("wait"):
                            waiters.append(item)
                        self._last_error = None
                        item["result"] = {"ok": True, "flags": flags, "chars": len(text)}
                    elif op == "stop":
                        if self._voice is not None:
                            self._voice.Speak("", SVSFlagsAsync | SVSFPurgeBeforeSpeak)
                        active = False
                        self._speaking_event.clear()
                        self._write_lock_file(False)
                        for waiter in waiters:
                            waiter["result"] = {"ok": False, "error_code": "TTS_INTERRUPTED"}
                            waiter["done"].set()
                        waiters.clear()
                        item["result"] = {"ok": True, "interrupted": True, "is_speaking": False}
                except Exception as exc:
                    self._last_error = security_policy.redact_secrets(str(exc))
                    if not active:
                        self._speaking_event.clear()
                        try:
                            self._write_lock_file(False)
                        except OSError:
                            self._last_error = "TTS_LOCK_CLEANUP_FAILED"
                    item["result"] = {
                        "ok": False,
                        "error_code": "TTS_BACKEND_MISSING" if isinstance(exc, _SapiBackendMissing) else "TTS_SPEAK_FAILED",
                        "detail": self._last_error,
                    }
                finally:
                    if done_evt is not None and item not in waiters:
                        done_evt.set()
        finally:
            for waiter in waiters:
                waiter["result"] = {"ok": False, "error_code": "TTS_SHUTDOWN"}
                waiter["done"].set()
            self._speaking_event.clear()
            self._voice = None
            try:
                if backend_uninit is not None:
                    backend_uninit()
            finally:
                if self._com_uninit is not None:
                    self._com_uninit()

    def speak(self, text: str, interrupt: bool = True, wait: bool = False) -> dict[str, Any]:
        """Scrub text for secrets and speak via persistent SAPI.SpVoice worker."""
        clean_raw = str(text or "").strip()
        if not clean_raw:
            return {"ok": False, "error_code": "EMPTY_TEXT", "detail": "No text provided to speak."}

        redacted, report = security_policy.redact_secrets_with_report(clean_raw)
        redacted = " ".join(redacted.split())[:1200]
        flags = SVSFlagsAsync | (SVSFPurgeBeforeSpeak if interrupt else 0)

        self._ensure_worker()
        done_evt = threading.Event()
        item: dict[str, Any] = {
            "op": "speak",
            "text": redacted,
            "flags": flags,
            "wait": bool(wait),
            "done": done_evt,
            "result": {},
        }
        self._speaking_event.set()
        self._cmd_queue.put(item)
        if not done_evt.wait(timeout=5.0):
            if not self._worker or not self._worker.is_alive():
                self._speaking_event.clear()
            return {"ok": False, "error_code": "TTS_TIMEOUT", "detail": "TTS worker timed out."}

        res = dict(item.get("result") or {})
        res["is_speaking"] = self.is_speaking()
        res["spoken_text"] = redacted
        if report.get("secret_blocked"):
            res["warning_code"] = "SECRET_BLOCKED"
            res["redacted_count"] = report["redacted_count"]
        return res

    def stop_speaking(self) -> dict[str, Any]:
        """Immediately purge active TTS playback and clear speaking_event."""
        if self._worker is None or not self._worker.is_alive():
            self._write_lock_file(False)
            return {"ok": True, "interrupted": False, "is_speaking": False}

        done_evt = threading.Event()
        item: dict[str, Any] = {"op": "stop", "done": done_evt, "result": {}}
        self._cmd_queue.put(item)
        if not done_evt.wait(timeout=2.0):
            return {"ok": False, "error_code": "TTS_STOP_TIMEOUT", "is_speaking": self.is_speaking()}
        return dict(item.get("result") or {"ok": True, "interrupted": True, "is_speaking": False})

    def casio_ask_avi(self, question: str = "") -> dict[str, Any]:
        """Always announce ASK_AVI_PHRASE (plus scrubbed short question) and log audit event."""
        q_raw = str(question or "").strip()
        if q_raw:
            q_clean, q_report = security_policy.redact_secrets_with_report(q_raw)
            q_clean = " ".join(q_clean.split())[:200]
            utterance = f"{ASK_AVI_PHRASE} {q_clean}"
        else:
            q_clean = ""
            q_report = {"secret_blocked": False, "redacted_count": 0, "redacted_labels": []}
            utterance = ASK_AVI_PHRASE

        security_policy.append_audit(
            "casio_ask_avi",
            {"phrase": ASK_AVI_PHRASE, "question": q_clean, "secret_blocked": bool(q_report.get("secret_blocked"))},
            tier=1,
            ok=True,
        )
        tts_res = self.speak(utterance, interrupt=True)
        out: dict[str, Any] = {
            "ok": bool(tts_res.get("ok")),
            "status": "awaiting_avi",
            "phrase": ASK_AVI_PHRASE,
            "question": q_clean,
            "tts": tts_res,
        }
        if q_report.get("secret_blocked") or tts_res.get("warning_code") == "SECRET_BLOCKED":
            out["warning_code"] = "SECRET_BLOCKED"
        return out

    def get_status(self) -> dict[str, Any]:
        return {
            "ok": True,
            "is_speaking": self.is_speaking(),
            "worker_alive": bool(self._worker is not None and self._worker.is_alive()),
            "last_error": self._last_error,
            "lock_file": str(get_speaking_lock_file()),
        }

    def shutdown(self, timeout_s: float = 2.0) -> dict[str, Any]:
        worker = self._worker
        if worker is not None and worker.is_alive():
            self._cmd_queue.put(None)
            worker.join(timeout=timeout_s)
        if worker is not None and worker.is_alive():
            return {"ok": False, "error_code": "TTS_SHUTDOWN_TIMEOUT", "worker_alive": True}
        self._speaking_event.clear()
        self._write_lock_file(False)
        return {"ok": True, "worker_alive": False}


_DEFAULT_ENGINE = CasioVoiceEngine()


def get_speaking_event() -> threading.Event:
    return _DEFAULT_ENGINE.get_speaking_event()


def is_speaking() -> bool:
    return _DEFAULT_ENGINE.is_speaking()


def stop_speaking() -> dict[str, Any]:
    return _DEFAULT_ENGINE.stop_speaking()


def speak(
    text: str,
    interrupt: bool = True,
    wait: bool = False,
    rate: int = 1,
    tail_guard_ms: int = TAIL_GUARD_MS,
) -> dict[str, Any]:
    return _DEFAULT_ENGINE.speak(text=text, interrupt=interrupt, wait=wait)


def casio_ask_avi(question: str = "") -> dict[str, Any]:
    return _DEFAULT_ENGINE.casio_ask_avi(question=question)


def get_voice_status() -> dict[str, Any]:
    return _DEFAULT_ENGINE.get_status()
