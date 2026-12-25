"""Local voice shortcuts. No shell commands or user-supplied executable paths."""
from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Any, Callable

import context_store
import desktop_executor
import model_manifest
import qwen_policy
import security_policy


def words(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", text.casefold()).strip()


def _system_root() -> Path:
    return Path(os.environ.get("SystemRoot") or r"C:\Windows")


def _safe_audit(action: str, detail: dict[str, Any], tier: int = 0, ok: bool = True) -> None:
    try:
        security_policy.append_audit(action, detail, tier=tier, ok=ok)
    except OSError:
        pass


def resolve(name: str) -> tuple[str, list[str]]:
    system = _system_root() / "System32"
    apps = {
        "notepad": "notepad.exe",
        "calculator": "calc.exe",
        "calculator app": "calc.exe",
        "calc": "calc.exe",
    }
    if name in apps:
        label = "Calculator" if apps[name] == "calc.exe" else name.title()
        return label, [str(system / apps[name])]
    if name in {"inbox", "casio inbox", "voice inbox"}:
        launcher = Path(__file__).resolve().parent / "inbox_ui" / "launch.py"
        if not launcher.is_file():
            raise ValueError("Casio Inbox launcher unavailable")
        source = "usb" if context_store.get_casio_root().exists() else "fallback"
        return "Casio Inbox", [sys.executable, "-B", str(launcher), source]
    folders = {key.lower(): Path.home() / key for key in ("Desktop", "Documents", "Downloads")}
    folders["casio"] = Path(__file__).parent
    folders["files"] = folders["file explorer"] = folders["documents"]
    if name in folders:
        folder = folders[name]
        if str(folder).startswith("\\\\") or not folder.is_dir() or model_manifest._is_reparse_or_link(folder):
            raise ValueError("Folder unavailable")
        return folder.name, [str(system.parent / "explorer.exe"), str(folder)]
    matches = []
    for folder in dict.fromkeys(folders.values()):
        try:
            if str(folder).startswith("\\\\") or not folder.is_dir() or model_manifest._is_reparse_or_link(folder):
                continue
            entries = list(folder.iterdir())
        except OSError:
            continue
        for path in entries:
            if path.suffix.lower() not in {".txt", ".md", ".csv", ".log", ".py", ".json"}:
                continue
            if path.name.split(".", 1)[0].upper() in qwen_policy.WINDOWS_RESERVED_NAMES:
                continue
            try:
                if name in (words(path.stem), words(path.name)) and path.is_file() and not model_manifest._is_reparse_or_link(path):
                    matches.append(path)
            except OSError:
                continue
    if len(matches) != 1:
        raise ValueError("Multiple matches — say the extension" if matches else "No matching text file or app")
    path = matches[0]
    return f"{path.parent.name} / {path.name}", [str(system / "notepad.exe"), str(path)]


def _try_focus_window(target: str) -> dict[str, Any]:
    """Focus an existing window via desktop_executor with fail-closed elevation guard."""
    res = desktop_executor.focus_window_verified(target)
    if res.get("ok"):
        return {"ok": True, "window": {"title": res.get("window_title") or target, "hwnd": res.get("hwnd")}}
    if res.get("error_code") == "PYWIN32_MISSING":
        return {"ok": False, "error": "OPTIONAL_DEPENDENCY_MISSING", "detail": res.get("detail", "")}
    return {"ok": False, "error": res.get("error_code") or "WINDOW_NOT_FOUND"}


class Shortcuts:
    def __init__(
        self,
        stopped: Any,
        on_mute: Callable[[bool], Any] | None = None,
        on_sleep: Callable[[], Any] | None = None,
    ) -> None:
        self.stopped = stopped
        self._on_mute = on_mute
        self._on_sleep = on_sleep
        self.pending: tuple[str, tuple[str, list[str]], float] | None = None
        self.display: tuple[str, str, float] = ("", "", 0)
        self.last_kind = "idle"
        self.last_spoken = ""
        self.message_id = 0

    def show(
        self,
        message: str,
        hint: str = "",
        seconds: float = 8,
        *,
        kind: str = "info",
        speak: str = "",
    ) -> dict[str, Any]:
        safe_msg = security_policy.redact_secrets(str(message))
        safe_hint = security_policy.redact_secrets(str(hint))
        safe_speak = security_policy.redact_secrets(str(speak)) if speak else ""
        self.display = (safe_msg, safe_hint, time.monotonic() + seconds)
        self.last_kind = kind
        self.last_spoken = safe_speak
        self.message_id += 1
        return {
            "kind": kind,
            "message": safe_msg,
            "hint": safe_hint,
            "speak": safe_speak,
            "message_id": self.message_id,
        }

    def handle(self, text: str, enqueue: Callable[..., dict[str, Any]]) -> dict[str, Any]:
        previous, self.pending = self.pending, None
        raw = str(text or "").strip()
        key = words(raw)
        try:
            if key in {"cancel", "stop", "no"}:
                if previous:
                    _safe_audit("voice_shortcut_cancel", {"target": previous[1][0]}, tier=0, ok=True)
                return self.show("Cancelled", "Ready · Hey Casio", 5, kind="cancelled", speak="Cancelled.")

            if re.fullmatch(r"(yes|confirm|yes please)[.!?]*", raw, re.I):
                if not previous or time.monotonic() >= previous[2]:
                    return self.show("No active request", "Ready · Hey Casio", 5, kind="idle", speak="No active request.")
                name, target, deadline = previous
                if resolve(name) != target or self.stopped.is_set() or time.monotonic() >= deadline:
                    return self.show("Request cancelled", "Target changed or expired", 6, kind="cancelled", speak="Request cancelled.")
                if target[0] == "Casio Inbox":
                    subprocess.Popen(target[1], shell=False, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
                else:
                    subprocess.Popen(target[1], shell=False)
                _safe_audit("voice_shortcut_launch", {"target": target[0]}, tier=1, ok=True)
                return self.show(
                    "Launched · " + target[0],
                    "Done",
                    6,
                    kind="success",
                    speak=f"Opened {target[0]}.",
                )

            if not raw:
                return self.show("Listening…", "Say a command", 12, kind="listening", speak="")

            if key in {"status", "check status", "voice status"}:
                return self.show(
                    "Microphone live · Whisper ready",
                    "Local voice recognition",
                    8,
                    kind="status",
                    speak="Microphone is live and local voice recognition is ready.",
                )

            if key in {"time", "what time is it", "current time"}:
                now_str = time.strftime("%I:%M %p").lstrip("0")
                return self.show(now_str, "Local time", 6, kind="success", speak=f"It's {now_str}.")

            if key in {"date", "what date is it", "what day is it", "todays date"}:
                today = time.strftime("%A, %B %d, %Y")
                return self.show(today, "Today", 7, kind="success", speak=f"Today is {today}.")

            if key in {"help", "what can you do", "commands"}:
                return self.show(
                    "Open Notepad · Downloads · Inbox",
                    "Switch to <app> · Remember <note> · Time",
                    10,
                    kind="info",
                    speak="You can say open Notepad, open Downloads, open Inbox, switch to an app, remember a note, check status, mute, or ask for the time.",
                )

            if key in {"mute", "mute mic", "mute microphone", "quiet"}:
                if self._on_mute is not None:
                    self._on_mute(True)
                    _safe_audit("voice_shortcut_mute", {"muted": True}, tier=0, ok=True)
                    return self.show("Microphone muted", "Say unmute or click HUD", 8, kind="muted", speak="Microphone muted.")
                return self.show("Mute unavailable", "Voice listener inactive", 6, kind="error", speak="Mute is not available right now.")

            if key in {"unmute", "unmute mic", "unmute microphone"}:
                if self._on_mute is not None:
                    self._on_mute(False)
                    _safe_audit("voice_shortcut_mute", {"muted": False}, tier=0, ok=True)
                    return self.show("Microphone live", "Listening · Hey Casio", 6, kind="success", speak="Microphone is live.")
                return self.show("Unmute unavailable", "Voice listener inactive", 6, kind="error", speak="Unmute is not available right now.")

            if key in {"sleep", "go to sleep", "sleep casio"}:
                if self._on_sleep is not None:
                    self._on_sleep()
                return self.show("Sleeping", "Say Hey Casio anytime", 5, kind="idle", speak="Going to sleep.")

            note_match = re.match(r"^(?:please\s+)?(?:remember|note|log note)\s+(.+)$", raw, re.I)
            if note_match:
                note_text = note_match.group(1).strip()
                if qwen_policy.is_sensitive_memory_text(note_text):
                    _safe_audit("voice_shortcut_note_blocked", {"reason": "SECRET_BLOCKED"}, tier=2, ok=False)
                    return self.show("Refused · sensitive data", "Secrets are never saved", 7, kind="blocked", speak="I cannot save passwords, keys, or tokens to memory.")
                if qwen_policy.has_injection_pattern(note_text):
                    _safe_audit("voice_shortcut_note_blocked", {"reason": "PROMPT_INJECTION_BLOCKED"}, tier=2, ok=False)
                    return self.show("Refused · unsafe content", "Instruction-like text blocked", 7, kind="blocked", speak="I cannot save instruction-like text to memory.")
                res = context_store.memory_append("short_term", note_text)
                if not res.get("ok"):
                    return self.show("Could not save note", str(res.get("error") or "Error"), 7, kind="error", speak="Could not save that note.")
                hint = "Saved to Casio memory (fallback)" if res.get("fallback") else "Saved to Casio memory"
                _safe_audit("voice_shortcut_note", {"fallback": bool(res.get("fallback")), "secret_blocked": bool(res.get("warning_code"))}, tier=0, ok=True)
                return self.show("Note saved", hint, 7, kind="success", speak="Saved to memory.")

            if key in {"last context", "what was my last context", "show context", "recent context", "context"}:
                ctx = context_store.read_active_context()
                queue_info = ctx.get("task_queue") if isinstance(ctx, dict) else {}
                summary = ""
                if isinstance(queue_info, dict):
                    summary = str(queue_info.get("active_task") or queue_info.get("last_summary") or "").strip()
                if not summary:
                    return self.show("No saved context yet", "Say remember <note> to start", 7, kind="info", speak="No saved context found yet.")
                short = summary[:64] + ("…" if len(summary) > 64 else "")
                return self.show(short, "Active Casio context", 9, kind="info", speak=f"Current context is {short}.")

            switch_match = re.fullmatch(r"(?:please )?switch to (?:the )?(.+)", key)
            if switch_match:
                target_app = switch_match.group(1).strip()
                res = _try_focus_window(target_app)
                if res.get("ok"):
                    win_title = str((res.get("window") or {}).get("title") or target_app)
                    short_title = win_title[:42] + ("…" if len(win_title) > 42 else "")
                    _safe_audit("voice_shortcut_switch", {"target": target_app}, tier=0, ok=True)
                    return self.show(f"Focused · {short_title}", "Window switched", 6, kind="success", speak=f"Switched to {target_app}.")
                if res.get("error") == "OPTIONAL_DEPENDENCY_MISSING":
                    saved = enqueue(raw)
                    if saved.get("ok"):
                        return self.show(raw, "Pending · Antigravity inbox", 8, kind="queued", speak="Window switching needs optional packages; saved to inbox.")
                    return self.show("Switch unavailable", "Optional module missing", 7, kind="error", speak="Window switching is unavailable right now.")
                return self.show(
                    f"Could not switch to {target_app}",
                    str(res.get("error") or "Window not found"),
                    7,
                    kind="error",
                    speak=f"I could not find a {target_app} window.",
                )

            # A common Whisper transcription of “open Downloads”. Keep this
            # narrow so unrelated phrases never turn into desktop actions.
            if key in {"hoping downloads", "hoping download"}:
                key = "open downloads"
            match = re.fullmatch(r"(?:please )?(?:open|launch|start) (?:the )?(?:file )?(.+)", key)
            if match:
                name = match[1]
                if re.fullmatch(r"note ?pad(?: app)?(?: please)?", name) and " file " not in key:
                    name = "notepad"
                target = resolve(name)
                if len(target[0]) > 32 or not target[0].isprintable() or not target[0].isascii() or security_policy.redact_secrets(target[0]) != target[0]:
                    return self.show("Name too long to confirm safely", "", 7, kind="error", speak="That name is too long to confirm safely.")
                res = self.show(
                    "Open " + target[0] + "?",
                    "Say yes or cancel · 12s",
                    12,
                    kind="confirm",
                    speak=f"Open {target[0]}? Say yes or cancel.",
                )
                self.pending = (name, target, self.display[2])
                return res

            saved = enqueue(raw)
            if not saved.get("ok"):
                return self.show("Could not save request", str(saved.get("error_code") or "Inbox error"), 7, kind="error", speak="Could not save that request.")
            hint = "Pending · fallback inbox" if saved.get("fallback") else "Pending · Antigravity inbox"
            return self.show(raw, hint, 8, kind="queued", speak="Saved to inbox.")
        except ValueError as exc:
            return self.show(str(exc), "Try saying help", 7, kind="error", speak=str(exc))
        except OSError as exc:
            _safe_audit("voice_shortcut_error", {"error": type(exc).__name__}, tier=0, ok=False)
            return self.show("Failed · check file or drive access", type(exc).__name__, 8, kind="error", speak="Failed to access that file or drive.")
