"""Casio daemon orchestrator and physical-only double-Esc kill switch.

Monitors low-level keyboard events (WH_KEYBOARD_LL) and triggers emergency_stop()
ONLY when two physical VK_ESCAPE presses (flags & LLKHF_INJECTED == 0) occur
within window_ms. Injected/synthetic events are strictly ignored.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import logging
from logging.handlers import RotatingFileHandler
import os
import tempfile
from ctypes import wintypes
from pathlib import Path
import sys
import threading
import time
from typing import Any, Callable

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import context_store
import hidden_desktop
import security_policy

from context_store import (
    detect_project_from_title,
    read_active_context,
    switch_project_context,
    update_active_context,
    write_skydive_state,
)

WH_KEYBOARD_LL = 13
WM_KEYDOWN = 0x0100
WM_KEYUP = 0x0101
WM_SYSKEYDOWN = 0x0104
WM_SYSKEYUP = 0x0105
WM_QUIT = 0x0012
LLKHF_LOWER_IL_INJECTED = 0x02
HHOOK = wintypes.HANDLE
VK_ESCAPE = 0x1B
LLKHF_INJECTED = 0x10

LRESULT = ctypes.c_ssize_t
WPARAM = ctypes.c_size_t
LPARAM = ctypes.c_ssize_t


class KBDLLHOOKSTRUCT(ctypes.Structure):
    _fields_ = [
        ("vkCode", wintypes.DWORD),
        ("scanCode", wintypes.DWORD),
        ("flags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ctypes.c_void_p),
    ]


def configure_hook_win32_apis(user32: Any) -> None:
    """Apply explicit 64-bit-safe argtypes/restype for low-level keyboard hook APIs."""
    hook_proc = ctypes.WINFUNCTYPE(LRESULT, ctypes.c_int, WPARAM, LPARAM)
    user32.SetWindowsHookExW.argtypes = [ctypes.c_int, hook_proc, wintypes.HINSTANCE, wintypes.DWORD]
    user32.SetWindowsHookExW.restype = HHOOK
    user32.CallNextHookEx.argtypes = [HHOOK, ctypes.c_int, WPARAM, LPARAM]
    user32.CallNextHookEx.restype = LRESULT
    user32.UnhookWindowsHookEx.argtypes = [HHOOK]
    user32.UnhookWindowsHookEx.restype = wintypes.BOOL


class DoubleEscKillSwitch:
    """Fires on_trigger() only on two physical VK_ESCAPE presses within window_ms."""

    def __init__(
        self,
        on_trigger: Callable[[], Any],
        window_ms: int = 600,
        clock_fn: Callable[[], float] | None = None,
    ) -> None:
        self._on_trigger = on_trigger
        self._window_s = max(0.05, float(window_ms) / 1000.0)
        self._clock_fn = clock_fn or time.monotonic
        self._last_esc_ts: float | None = None
        self._lock = threading.Lock()
        self.trigger_count = 0
        self._esc_down = False
        self._hook_thread = None
        self._thread_id = None
        self._hook_api = None
        self._hook_ready = threading.Event()
        self._hook_stop = threading.Event()
        self._hook_error = None

    def handle_key_event(self, vk_code: int, flags: int, message: int = WM_KEYDOWN,
                         *, defer_trigger: bool = False) -> bool:
        """Count distinct physical Escape presses and use releases only to rearm."""
        if int(flags) & (LLKHF_INJECTED | LLKHF_LOWER_IL_INJECTED) or int(vk_code) != VK_ESCAPE:
            return False
        fire = False
        with self._lock:
            if message in (WM_KEYUP, WM_SYSKEYUP):
                self._esc_down = False
                return False
            if message not in (WM_KEYDOWN, WM_SYSKEYDOWN) or self._esc_down:
                return False
            self._esc_down = True
            now = float(self._clock_fn())
            if self._last_esc_ts is not None and (now - self._last_esc_ts) <= self._window_s:
                self._last_esc_ts = None
                self.trigger_count += 1
                fire = True
            else:
                self._last_esc_ts = now

        if fire:
            if defer_trigger:
                threading.Thread(target=self._on_trigger, name="casio-emergency-stop", daemon=True).start()
            else:
                self._on_trigger()
        return fire


    def start(self) -> dict[str, Any]:
        with self._lock:
            if self._hook_thread is not None and self._hook_thread.is_alive():
                return {"ok": False, "error_code": "HOOK_ALREADY_RUNNING"}
            self._esc_down = False
            self._last_esc_ts = None
            self._hook_error = None
            self._hook_ready.clear()
            self._hook_stop.clear()
            self._hook_thread = threading.Thread(target=self._pump_hook, name="casio-escape-hook", daemon=True)
            self._hook_thread.start()
        if not self._hook_ready.wait(2.0):
            self.stop()
            return {"ok": False, "error_code": "HOOK_START_TIMEOUT"}
        return {"ok": not self._hook_error, "error_code": self._hook_error}

    def stop(self) -> dict[str, Any]:
        self._hook_stop.set()
        thread = self._hook_thread
        if thread is not None and thread.is_alive():
            if self._thread_id is not None:
                self._hook_api.PostThreadMessageW(self._thread_id, WM_QUIT, 0, 0)
            thread.join(timeout=2.0)
            if thread.is_alive():
                return {"ok": False, "error_code": "HOOK_STOP_TIMEOUT"}
        return {"ok": not self._hook_error, "error_code": self._hook_error}

    def _pump_hook(self) -> None:
        hook = None
        try:
            api = ctypes.WinDLL("user32", use_last_error=True)
            kernel = ctypes.WinDLL("kernel32", use_last_error=True)
            configure_hook_win32_apis(api)
            callback_type = api.SetWindowsHookExW.argtypes[1]
            msg_ptr = ctypes.POINTER(wintypes.MSG)
            api.PeekMessageW.argtypes = [msg_ptr, wintypes.HWND, wintypes.UINT, wintypes.UINT, wintypes.UINT]
            api.PeekMessageW.restype = wintypes.BOOL
            api.GetMessageW.argtypes = [msg_ptr, wintypes.HWND, wintypes.UINT, wintypes.UINT]
            api.GetMessageW.restype = ctypes.c_int
            api.PostThreadMessageW.argtypes = [wintypes.DWORD, wintypes.UINT, WPARAM, LPARAM]
            api.PostThreadMessageW.restype = wintypes.BOOL
            kernel.GetCurrentThreadId.argtypes = []
            kernel.GetCurrentThreadId.restype = wintypes.DWORD
            kernel.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
            kernel.GetModuleHandleW.restype = wintypes.HMODULE

            @callback_type
            def callback(code, message, data):
                if code == 0 and data and message in (WM_KEYDOWN, WM_SYSKEYDOWN, WM_KEYUP, WM_SYSKEYUP):
                    key = ctypes.cast(data, ctypes.POINTER(KBDLLHOOKSTRUCT)).contents
                    if key.vkCode == VK_ESCAPE and not self._hook_stop.is_set():
                        self.handle_key_event(key.vkCode, key.flags, message, defer_trigger=True)
                return api.CallNextHookEx(None, code, message, data)

            msg = wintypes.MSG()
            api.PeekMessageW(ctypes.byref(msg), None, 0, 0, 0)
            self._hook_api = api
            self._thread_id = kernel.GetCurrentThreadId()
            hook = api.SetWindowsHookExW(WH_KEYBOARD_LL, callback, kernel.GetModuleHandleW(None), 0)
            if not hook:
                self._hook_error = "HOOK_INSTALL_FAILED"
                return
            self._hook_ready.set()
            while not self._hook_stop.is_set():
                result = api.GetMessageW(ctypes.byref(msg), None, 0, 0)
                if result <= 0:
                    if result < 0:
                        self._hook_error = "HOOK_MESSAGE_FAILED"
                    break
        except (AttributeError, OSError):
            self._hook_error = "HOOK_API_UNAVAILABLE"
        finally:
            if hook and not api.UnhookWindowsHookEx(hook):
                self._hook_error = "HOOK_UNINSTALL_FAILED"
            self._thread_id = None
            self._hook_ready.set()


def emergency_stop(
    workspace: Any | None = None,
    voice: Any | None = None,
    mic: Any | None = None,
    source: str = "manual",
) -> dict[str, Any]:
    """Emit cross-process stop signal, tear down workspace/TTS/mic, and audit EMERGENCY_STOP."""
    t0 = time.monotonic()
    errors: list[str] = []
    results: dict[str, Any] = {}

    try:
        sig_res = hidden_desktop.write_emergency_stop_signal(source=source)
        results["signal"] = sig_res
        if not sig_res.get("ok", True):
            errors.append("SIGNAL_WRITE_FAILED")
    except Exception:
        errors.append("SIGNAL_WRITE_EXCEPTION")
        results["signal"] = {"ok": False, "error_code": "SIGNAL_WRITE_EXCEPTION"}

    operations = (
        ("workspace", workspace, lambda: workspace.ws_stop() if hasattr(workspace, "ws_stop") else workspace.stop()),
        ("voice", voice, lambda: voice.stop_speaking()),
        ("mic", mic, lambda: mic.stop()),
    )
    for name, component, operation in operations:
        if component is None:
            continue
        try:
            result = operation()
            results[name] = result
            if isinstance(result, dict) and not result.get("ok", True):
                errors.append(f"{name.upper()}_STOP_FAILED")
        except Exception:
            code = f"{name.upper()}_STOP_EXCEPTION"
            errors.append(code)
            results[name] = {"ok": False, "error_code": code}

    try:
        security_policy.append_audit(
            "EMERGENCY_STOP",
            {"elapsed_s": round(time.monotonic() - t0, 4), "errors": list(errors),
             "components": list(results)},
            tier=2,
            ok=not errors,
        )
    except Exception:
        errors.append("AUDIT_STOP_EXCEPTION")
        results["audit"] = {"ok": False, "error_code": "AUDIT_STOP_EXCEPTION"}
    elapsed_s = round(time.monotonic() - t0, 4)
    if elapsed_s > 2.0:
        errors.append("EMERGENCY_STOP_DEADLINE_EXCEEDED")
    return {
        "ok": not errors,
        "status": "emergency_stopped",
        "elapsed_s": elapsed_s,
        "errors": errors,
        "results": results,
    }


class _SecretScrubFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            record.msg = security_policy.redact_secrets(record.getMessage())
            record.args = ()
        except Exception:
            pass
        return True


def _configure_logger() -> logging.Logger:
    logger = logging.getLogger("casio.daemon")
    if logger.handlers:
        return logger
    logger.setLevel(logging.INFO)
    logger.propagate = False
    base = Path(os.environ.get("LOCALAPPDATA") or tempfile.gettempdir()) / "Casio" / "logs"
    try:
        base.mkdir(parents=True, exist_ok=True)
        handler = RotatingFileHandler(
            base / "casio.log",
            maxBytes=2 * 1024 * 1024,
            backupCount=3,
            encoding="utf-8",
        )
        handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
        handler.addFilter(_SecretScrubFilter())
        logger.addHandler(handler)
    except OSError:
        pass
    return logger


def _telemetry_state(status: dict[str, Any], message: str, kind: str, rms: float) -> str:
    if status.get("muted"):
        return "muted"
    if status.get("last_error") or not status.get("mic_available", True):
        return "error"
    if message:
        mapping = {
            "starting": "starting",
            "loading_model": "loading_model",
            "ready": "ready",
            "listening": "listening",
            "transcribing": "transcribing",
            "thinking": "thinking",
            "clarifying": "clarifying",
            "confirming": "confirming",
            "confirm": "confirming",
            "executing": "executing",
            "success": "success",
            "failed": "failed",
            "error": "error",
            "cancelled": "idle",
            "queued": "success",
            "status": "success",
            "muted": "muted",
            "model_unavailable": "model_unavailable",
        }
        return mapping.get(kind, "listening")
    if rms >= 0.005:
        return "listening"
    return "idle"


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the Casio emergency-stop monitor")
    parser.add_argument("--no-greet", action="store_true")
    parser.add_argument("--no-voice-reply", action="store_true", help="Disable spoken acknowledgement replies")
    parser.add_argument("--no-qwen", action="store_true", help="Disable local Qwen runtime initialization")
    parser.add_argument("--voice", action="store_true", help="Enable offline microphone and voice acknowledgement")
    parser.add_argument("--max-seconds", type=float)
    args = parser.parse_args()
    import mic_listener
    import voice_engine

    logger = _configure_logger()
    logger.info("Daemon starting pid=%s voice=%s reply=%s qwen=%s", os.getpid(), args.voice, not args.no_voice_reply, not args.no_qwen)
    session_start = time.time()
    completed = threading.Event()
    listener = mic_listener._DEFAULT_LISTENER
    telemetry = None
    wake_acknowledgements = 0
    last_spoken_at = float("-inf")
    last_route = ""
    last_intent = ""
    qwen_loading = False
    runtime = None
    brain = None

    def _on_mute(flag: bool) -> None:
        if hasattr(listener, "set_muted"):
            listener.set_muted(flag)

    def _maybe_speak(text: str, *, cooldown_s: float = 0.8) -> None:
        nonlocal last_spoken_at
        if args.no_voice_reply or not text or completed.is_set():
            return
        now = time.monotonic()
        if now - last_spoken_at < cooldown_s:
            return
        try:
            res = voice_engine.speak(text, interrupt=False)
            if isinstance(res, dict) and res.get("ok"):
                last_spoken_at = now
        except Exception as exc:
            logger.warning("Spoken reply failed: %s", type(exc).__name__)

    if args.voice:
        import casio_brain
        import qwen_runtime

        telemetry = Path(os.environ.get("TEMP") or tempfile.gettempdir()) / "casio_live_state.json"
        if not args.no_qwen:
            runtime = qwen_runtime.QwenRuntime()
            qwen_loading = True

            def _load_qwen() -> None:
                nonlocal qwen_loading
                try:
                    res = runtime.start()
                    if res.get("ok"):
                        logger.info("Local Qwen ready backend=%s cold_start_ms=%s", res.get("backend"), res.get("cold_start_ms"))
                    else:
                        logger.warning("Local Qwen unavailable code=%s detail=%s", res.get("error_code"), res.get("detail"))
                finally:
                    qwen_loading = False

            threading.Thread(target=_load_qwen, name="casio-qwen-loader", daemon=True).start()

        brain = casio_brain.CasioBrain(runtime=runtime, on_mute=_on_mute, stopped=completed)

        def acknowledge(result: dict[str, Any]) -> None:
            nonlocal wake_acknowledgements, last_route, last_intent
            if result.get("action") == "cancelled":
                outcome = brain.handle_input("cancel", origin_is_voice=True, wake_matched=False)
                last_route = (outcome.get("diagnostic") or {}).get("route", "control")
                last_intent = "cancel_action"
                if outcome.get("speak"):
                    _maybe_speak(outcome["speak"], cooldown_s=0.3)
                logger.info("Voice follow-up cancelled")
                return
            if result.get("activated") and not completed.is_set():
                cmd_text = str(result.get("command") or "").strip()
                wake_acknowledgements += 1
                outcome = brain.handle_input(
                    cmd_text,
                    origin_is_voice=True,
                    wake_matched=bool(result.get("wake_matched", True)),
                )
                diag = outcome.get("diagnostic") or {}
                last_route = str(diag.get("route") or "")
                last_intent = str((diag.get("proposal") or {}).get("intent") or diag.get("intent") or "")
                if outcome.get("kind") == "confirm" and outcome.get("expires_at") and hasattr(listener, "expect_confirmation"):
                    listener.expect_confirmation(float(outcome["expires_at"]))
                if outcome.get("speak"):
                    _maybe_speak(outcome["speak"], cooldown_s=0.4)
                logger.info(
                    "Voice turn route=%s intent=%s kind=%s ok=%s",
                    last_route, last_intent, outcome.get("kind", ""), outcome.get("ok"),
                )

        listener = mic_listener.CasioMicListener(
            speaking_event=voice_engine.get_speaking_event(), on_result=acknowledge, capture_seconds=7.0,
            idle_unload_s=300,
        )

    def on_stop() -> None:
        try:
            logger.warning("Emergency stop triggered via double_esc")
            if runtime is not None:
                try:
                    runtime.cancel()
                except Exception:
                    pass
            print(json.dumps(emergency_stop(voice=voice_engine, mic=listener, source="double_esc")))
        finally:
            completed.set()

    switch = DoubleEscKillSwitch(on_stop)
    started = switch.start()
    if not started["ok"]:
        logger.error("Kill switch failed to start: %s", started.get("error_code"))
        print(json.dumps(started))
        return 1
    try:
        if telemetry is None:
            completed.wait(args.max_seconds)
        elif not completed.is_set():
            started = listener.start()
            if not started["ok"]:
                logger.error("Microphone failed to start: %s", started.get("error_code"))
                print(json.dumps(started))
                return 1
            logger.info("Microphone started sample_rate=%s channels=%s", started.get("sample_rate"), started.get("channels"))
            deadline = None if args.max_seconds is None else time.monotonic() + args.max_seconds
            last_error_logged: str | None = None
            while not completed.wait(0.15):
                try:
                    signal = json.loads(hidden_desktop.get_emergency_stop_signal_path().read_text(encoding="utf-8-sig"))
                    if float(signal["ts"]) >= session_start and signal.get("source") == "hud_stop":
                        logger.info("Received hud_stop signal; shutting down cleanly")
                        completed.set()
                        listener.stop()
                        voice_engine.stop_speaking()
                        break
                except (OSError, ValueError, KeyError, TypeError):
                    pass
                status = listener.get_status()
                cur_err = status.get("last_error")
                if cur_err != last_error_logged:
                    if cur_err:
                        logger.warning("Mic status error: %s (available=%s)", cur_err, status.get("mic_available", True))
                    elif last_error_logged:
                        logger.info("Mic status recovered")
                    last_error_logged = cur_err
                message, hint, expires = brain.display if brain is not None else ("", "", 0.0)
                kind = brain.phase if brain is not None else "idle"
                if time.monotonic() >= expires:
                    message = hint = ""
                    kind = "loading_model" if qwen_loading else "idle"
                peak = listener.take_peak()
                try:
                    usb_ok = context_store.get_casio_root().exists()
                except OSError:
                    usb_ok = False
                rt_status = runtime.status() if runtime is not None else {"ready": False, "backend": "disabled", "error_code": None}
                state_label = _telemetry_state(status, message, kind, peak)
                if state_label == "idle" and qwen_loading:
                    state_label = "loading_model"
                try:
                    context_store._atomic_write_text(telemetry, json.dumps({
                        "ts": time.time(),
                        "rms": peak,
                        "muted": bool(status["muted"]),
                        "model_loaded": bool(status["model_loaded"]),
                        "mic_available": bool(status.get("mic_available", True)),
                        "fallback_active": not usb_ok,
                        "last_error": cur_err,
                        "wake_acknowledgements": wake_acknowledgements,
                        "message_id": brain.message_id if brain is not None else 0,
                        "message": message,
                        "hint": hint,
                        "state": state_label,
                        "qwen_ready": bool(rt_status.get("ready")),
                        "qwen_loading": bool(qwen_loading),
                        "qwen_backend": rt_status.get("backend"),
                        "qwen_error": rt_status.get("error_code"),
                        "last_route": last_route,
                        "last_intent": last_intent,
                    }))
                except PermissionError:
                    pass
                except OSError as exc:
                    logger.warning("Telemetry write failed: %s", type(exc).__name__)
                if deadline is not None and time.monotonic() >= deadline:
                    break
    except KeyboardInterrupt:
        logger.info("Daemon interrupted via KeyboardInterrupt")
    finally:
        if runtime is not None:
            try:
                runtime.stop()
            except Exception:
                pass
        result = switch.stop()
        if telemetry is not None:
            if not completed.is_set():
                listener.stop()
            telemetry.unlink(missing_ok=True)
        try:
            voice_engine.stop_speaking()
        except Exception:
            pass
        logger.info("Daemon exited ok=%s", result["ok"])
        for handler in list(logger.handlers):
            try:
                handler.close()
            finally:
                logger.removeHandler(handler)
    return 0 if result["ok"] else 1


__all__ = [
    "DoubleEscKillSwitch",
    "KBDLLHOOKSTRUCT",
    "LLKHF_INJECTED",
    "VK_ESCAPE",
    "WH_KEYBOARD_LL",
    "WM_KEYDOWN",
    "WM_KEYUP",
    "WM_SYSKEYDOWN",
    "LLKHF_LOWER_IL_INJECTED",
    "configure_hook_win32_apis",
    "detect_project_from_title",
    "emergency_stop",
    "read_active_context",
    "switch_project_context",
    "update_active_context",
    "write_skydive_state",
]


if __name__ == "__main__":
    raise SystemExit(main())
