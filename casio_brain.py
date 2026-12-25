"""Casio hybrid intelligence layer: Fast path + Local Qwen + Validator + Verified Executor.

Pipeline:
1. Emergency cancel / stop / confirm controls (instant, deterministic, highest priority).
2. Deterministic fast path for unmistakable single commands (<5 ms).
3. Local Qwen runtime (`qwen_runtime`) for paraphrases, follow-ups, ambiguity,
   multi-step plans, and offline conversation.
4. Independent schema, allowlist, security & permission validator (`qwen_policy`).
5. Verified Windows executor (`desktop_executor`) with independent readback checks.
6. Bounded RAM-only session state + secret-scrubbed persistent memory.
7. Privacy-conscious per-turn diagnostic trace (zero raw audio).
"""

from __future__ import annotations

from collections import deque
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
import time
from typing import Any, Callable

import context_store
import desktop_executor
import qwen_policy
import qwen_runtime
import security_policy

CONFIRM_TTL_S = 12.0


def _norm_words(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", (text or "").casefold()).strip()


def _safe_audit(event: str, detail: dict[str, Any], tier: int = 0, ok: bool = True) -> None:
    try:
        security_policy.append_audit(event, detail, tier=tier, ok=ok)
    except OSError:
        pass


class CasioBrain:
    """Thread-safe controller connecting Qwen proposals to safe, verified Windows actions."""

    def __init__(
        self,
        runtime: qwen_runtime.QwenRuntime | None = None,
        *,
        on_mute: Callable[[bool], Any] | None = None,
        on_sleep: Callable[[], Any] | None = None,
        stopped: threading.Event | None = None,
        allow_immediate_low_risk: bool | None = None,
        notes_dir: Path | None = None,
        executor: Any = desktop_executor,
    ) -> None:
        self.runtime = runtime
        self._on_mute = on_mute
        self._on_sleep = on_sleep
        self.stopped = stopped or threading.Event()
        self._allow_immediate_low_risk = allow_immediate_low_risk
        self._notes_dir = notes_dir
        self._exec = executor
        self._lock = threading.Lock()

        # Bounded RAM-only session state
        self.history: deque[dict[str, str]] = deque(maxlen=12)
        self.current_app: str | None = None
        self.previous_app: str | None = None
        self.last_user_command: str = ""
        self.last_result: dict[str, Any] = {}
        self.pending_clarification: str | None = None
        self.pending_confirmation: dict[str, Any] | None = None
        self.diagnostics: deque[dict[str, Any]] = deque(maxlen=50)
        self.display: tuple[str, str, float] = ("", "", 0.0)
        self.phase: str = "idle"
        self.message_id: int = 0

    def _set_display(self, message: str, hint: str = "", *, phase: str = "ready", seconds: float = 8.0) -> None:
        self.display = (
            security_policy.redact_secrets(str(message)),
            security_policy.redact_secrets(str(hint)),
            time.monotonic() + seconds,
        )
        self.phase = phase
        self.message_id += 1

    def _session_summary(self) -> str:
        parts = []
        if self.current_app:
            parts.append(f"current_app={self.current_app}")
        if self.previous_app:
            parts.append(f"previous_app={self.previous_app}")
        if self.last_user_command:
            parts.append(f"last_user_command={self.last_user_command[:80]}")
        if self.pending_clarification:
            parts.append(f"awaiting_clarification={self.pending_clarification[:80]}")
        return "; ".join(parts)

    def _push_history(self, user_text: str, assistant_text: str) -> None:
        self.history.append({"role": "user", "content": security_policy.redact_secrets(user_text[:300])})
        if assistant_text:
            self.history.append({"role": "assistant", "content": security_policy.redact_secrets(assistant_text[:300])})

    def _fast_path(self, text: str) -> qwen_policy.ValidatedProposal | None:
        """Unmistakable single commands only — paraphrases & ambiguity go to Qwen."""
        key = _norm_words(text)
        if not key:
            return None
        exact: dict[str, tuple[str, dict[str, Any]]] = {
            "open notepad": ("open_application", {"application": "notepad"}),
            "launch notepad": ("open_application", {"application": "notepad"}),
            "open calculator": ("open_application", {"application": "calculator"}),
            "open calc": ("open_application", {"application": "calculator"}),
            "open explorer": ("open_application", {"application": "explorer"}),
            "open file explorer": ("open_application", {"application": "explorer"}),
            "open downloads": ("open_folder", {"folder": "downloads"}),
            "open documents": ("open_folder", {"folder": "documents"}),
            "open desktop": ("open_folder", {"folder": "desktop"}),
            "open casio": ("open_folder", {"folder": "casio"}),
            "open inbox": ("open_inbox", {}),
            "open casio inbox": ("open_inbox", {}),
            "list windows": ("list_windows", {}),
            "time": ("get_time", {}),
            "what time is it": ("get_time", {}),
            "date": ("get_date", {}),
            "what date is it": ("get_date", {}),
            "what day is it": ("get_date", {}),
            "status": ("get_status", {}),
            "check status": ("get_status", {}),
            "help": ("show_help", {}),
            "what can you do": ("show_help", {}),
            "mute": ("mute_mic", {}),
            "mute mic": ("mute_mic", {}),
            "mute microphone": ("mute_mic", {}),
            "unmute": ("unmute_mic", {}),
            "unmute mic": ("unmute_mic", {}),
            "unmute microphone": ("unmute_mic", {}),
            "sleep": ("sleep_assistant", {}),
            "go to sleep": ("sleep_assistant", {}),
            "what did i just ask": ("chat", {}),
            "what did i just ask you": ("chat", {}),
        }
        if key in exact:
            intent, args = exact[key]
            if intent == "chat":
                if self.last_user_command:
                    return qwen_policy.validate_proposal(
                        {"intent": "chat", "arguments": {}, "reply": f'You last asked: "{self.last_user_command[:120]}"'},
                        source="fast_path",
                    )
                return qwen_policy.validate_proposal(
                    {"intent": "chat", "arguments": {}, "reply": "You haven't asked a command in this session yet."},
                    source="fast_path",
                )
            return qwen_policy.validate_proposal({"intent": intent, "arguments": args, "reply": ""}, source="fast_path")
        m_prev = key in {"go back", "previous app", "switch back", "go back to the previous app", "back to previous app"}
        if m_prev and self.previous_app:
            return qwen_policy.validate_proposal(
                {"intent": "switch_window", "arguments": {"target": self.previous_app}, "reply": ""},
                source="fast_path",
            )
        return None

    def _record_diag(self, trace: dict[str, Any]) -> dict[str, Any]:
        safe, _ = security_policy.sanitize_value(trace)
        self.diagnostics.append(safe)
        return safe

    def _cancel_pending(self) -> dict[str, Any]:
        had = self.pending_confirmation is not None or self.pending_clarification is not None
        prev_desc = self.pending_confirmation["proposal"].describe() if self.pending_confirmation else ""
        self.pending_confirmation = None
        self.pending_clarification = None
        if self.runtime is not None:
            self.runtime.cancel()
        msg = "Cancelled" if had else "Nothing pending to cancel"
        self._set_display(msg, "Ready · Hey Casio", phase="ready", seconds=5.0)
        if had and prev_desc:
            _safe_audit("brain_cancel", {"action": prev_desc}, tier=0, ok=True)
        return {"ok": True, "kind": "cancelled", "message": msg, "speak": msg + ".", "had_pending": had}

    def _execute_proposal(self, proposal: qwen_policy.ValidatedProposal, *, target_hwnd: int | None = None) -> dict[str, Any]:
        if self.stopped.is_set():
            return {"ok": False, "verified": False, "error_code": "STOPPED", "message": "Cancelled", "speak": "Cancelled."}

        intent = proposal.intent
        args = proposal.arguments

        if intent == "open_application":
            res = self._exec.open_application(args["application"])
            if res.get("ok") and res.get("verified"):
                self._update_app_focus(args["application"])
                label = res.get("label") or args["application"].title()
                return {**res, "message": f"Opened · {label}", "speak": f"Opened {label}."}
            return {**res, "message": f"Failed to verify {args['application']}", "speak": f"I could not verify that {args['application']} opened."}

        if intent == "open_folder":
            res = self._exec.open_folder(args["folder"])
            if res.get("ok") and res.get("verified"):
                self._update_app_focus("explorer")
                return {**res, "message": f"Opened · {args['folder'].title()}", "speak": f"Opened {args['folder']}."}
            return {**res, "message": f"Could not open {args['folder']}", "speak": f"I could not open {args['folder']}."}

        if intent == "switch_window":
            res = self._exec.focus_window_verified(args["target"])
            if res.get("ok") and res.get("verified"):
                self._update_app_focus(args["target"])
                title = str(res.get("window_title") or args["target"])[:40]
                return {**res, "message": f"Switched · {title}", "speak": f"Switched to {args['target']}."}
            return {**res, "message": f"Could not switch to {args['target']}", "speak": f"I could not switch to {args['target']}."}

        if intent == "list_windows":
            res = self._exec.list_windows(include_minimized=False)
            if not res.get("ok"):
                return {**res, "message": "Cannot list windows", "speak": "I could not list open windows."}
            names = [w["title"][:28] for w in res.get("windows", [])[:5]]
            summary = ", ".join(names) if names else "No visible windows"
            return {**res, "verified": True, "message": summary[:64], "speak": f"Open windows: {summary}."}

        if intent == "open_file":
            res = self._exec.open_file(args["filename"])
            if res.get("ok") and res.get("verified"):
                self._update_app_focus("notepad")
                return {**res, "message": f"Opened · {Path(res['path']).name}", "speak": f"Opened {Path(res['path']).name}."}
            return {**res, "message": f"File error: {res.get('error_code')}", "speak": "I could not open that file."}

        if intent == "open_inbox":
            launcher = Path(__file__).resolve().parent / "inbox_ui" / "launch.py"
            if not launcher.is_file():
                return {"ok": False, "verified": False, "error_code": "INBOX_MISSING", "message": "Casio Inbox missing", "speak": "Casio Inbox launcher is missing."}
            source = "usb" if context_store.get_casio_root().exists() else "fallback"
            try:
                proc = subprocess.Popen(
                    [sys.executable, "-B", str(launcher), source],
                    shell=False,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                time.sleep(0.2)
                if proc.poll() is not None:
                    return {"ok": False, "verified": False, "error_code": "INBOX_EXITED", "message": "Casio Inbox exited", "speak": "Casio Inbox exited on startup."}
                return {"ok": True, "verified": False, "verification_method": "process_alive_only", "message": "Launched · Casio Inbox", "speak": "Launched Casio Inbox."}
            except OSError as exc:
                return {"ok": False, "verified": False, "error_code": type(exc).__name__, "message": "Failed to open Inbox", "speak": "Could not open Casio Inbox."}

        if intent == "type_text":
            target = target_hwnd if target_hwnd is not None else (args.get("target") or self.current_app)
            res = self._exec.type_text(args["text"], target=target)
            if res.get("ok"):
                if res.get("verified"):
                    return {**res, "message": "Typed & verified", "speak": "Typed and verified."}
                return {**res, "message": "Typed (unverified readback)", "speak": "Text sent, though I could not read it back to confirm."}
            return {**res, "message": f"Type failed: {res.get('error_code')}", "speak": "I could not type into that window."}

        if intent == "create_note_file":
            res = self._exec.create_note_file(args["filename"], args["content"], base_dir=self._notes_dir)
            if res.get("ok") and res.get("verified"):
                return {**res, "message": f"Saved · {Path(res['path']).name}", "speak": f"Saved {Path(res['path']).name}."}
            return {**res, "message": f"Note failed: {res.get('error_code')}", "speak": "Could not save that note file."}

        if intent == "remember_memory":
            entry = f"[{args['kind']}] {args['text']}"
            res = context_store.memory_append("short_term", entry)
            if res.get("ok"):
                return {**res, "verified": True, "message": "Saved to memory", "speak": "Saved to memory."}
            return {**res, "verified": False, "message": "Memory write failed", "speak": "Could not save to memory."}

        if intent == "recall_memory":
            mem = context_store.memory_read("short_term")
            if not mem.get("ok"):
                return {**mem, "ok": True, "verified": True, "message": "No saved memories yet", "speak": "No saved memories yet."}
            lines = [ln.strip() for ln in mem.get("content", "").splitlines() if ln.strip().startswith("-")]
            query = (args.get("query") or "").lower()
            if query:
                lines = [ln for ln in lines if query in ln.lower()]
            if not lines:
                return {"ok": True, "verified": True, "message": "No matching memory", "speak": "I found no matching memory."}
            latest = lines[-1][:90]
            return {"ok": True, "verified": True, "matches": lines[-5:], "message": latest[:64], "speak": latest}

        if intent == "forget_memory":
            topic = (args.get("topic") or "").casefold()
            mem_path = context_store.get_memory_path("short_term")
            if not mem_path.is_file():
                return {"ok": True, "verified": True, "removed": 0, "message": "No memories to remove", "speak": "No memories matched."}
            lines = mem_path.read_text(encoding="utf-8", errors="replace").splitlines()
            kept = [ln for ln in lines if not (ln.strip().startswith("-") and topic in ln.casefold())]
            removed = len(lines) - len(kept)
            context_store._atomic_write_text(mem_path, "\n".join(kept) + "\n")
            return {"ok": True, "verified": True, "removed": removed, "message": f"Removed {removed} memories", "speak": f"Removed {removed} matching memories."}

        if intent == "clear_memory":
            mem_path = context_store.get_memory_path("short_term")
            context_store._atomic_write_text(mem_path, "# Casio short_term memory\n")
            return {"ok": True, "verified": True, "message": "Cleared short-term memory", "speak": "Cleared short-term memory."}

        if intent == "get_time":
            now_str = time.strftime("%I:%M %p").lstrip("0")
            return {"ok": True, "verified": True, "message": now_str, "speak": f"It's {now_str}."}

        if intent == "get_date":
            today = time.strftime("%A, %B %d, %Y")
            return {"ok": True, "verified": True, "message": today, "speak": f"Today is {today}."}

        if intent == "get_status":
            rt = self.runtime.status() if self.runtime else {"ready": False, "backend": "unavailable"}
            ai_label = f"Qwen ready ({rt['backend']})" if rt.get("ready") else "Qwen offline"
            return {"ok": True, "verified": True, "runtime": rt, "message": f"Mic live · {ai_label}", "speak": f"Microphone is live. {ai_label}."}

        if intent == "show_help":
            msg = "Open Notepad · Calculator · Downloads"
            return {"ok": True, "verified": True, "message": msg, "speak": "You can ask me to open Notepad, Calculator, or Downloads, switch apps, type text, remember notes, check time, or mute."}

        if intent == "mute_mic":
            if self._on_mute is not None:
                self._on_mute(True)
                return {"ok": True, "verified": True, "phase": "muted", "message": "Microphone muted", "speak": "Microphone muted."}
            return {"ok": False, "verified": False, "error_code": "MUTE_UNAVAILABLE", "message": "Mute unavailable", "speak": "Mute is unavailable."}

        if intent == "unmute_mic":
            if self._on_mute is not None:
                self._on_mute(False)
                return {"ok": True, "verified": True, "message": "Microphone live", "speak": "Microphone is live."}
            return {"ok": False, "verified": False, "error_code": "UNMUTE_UNAVAILABLE", "message": "Unmute unavailable", "speak": "Unmute is unavailable."}

        if intent == "sleep_assistant":
            if self._on_sleep is not None:
                self._on_sleep()
            return {"ok": True, "verified": True, "phase": "ready", "message": "Sleeping", "speak": "Going to sleep."}

        if intent == "multi_step":
            step_results = []
            last_hwnd: int | None = None
            for idx, step in enumerate(proposal.steps):
                if self.stopped.is_set():
                    return {"ok": False, "verified": False, "error_code": "CANCELLED", "steps": step_results, "message": "Cancelled mid-task", "speak": "Cancelled."}
                step_hwnd = last_hwnd if step.intent == "type_text" and "target" not in step.arguments else None
                s_res = self._execute_proposal(step, target_hwnd=step_hwnd)
                if s_res.get("ok") and isinstance(s_res.get("hwnd"), int):
                    last_hwnd = s_res["hwnd"]
                step_results.append({"step": idx + 1, "intent": step.intent, **s_res})
                if not s_res.get("ok"):
                    return {
                        "ok": False,
                        "verified": False,
                        "error_code": s_res.get("error_code") or "STEP_FAILED",
                        "steps": step_results,
                        "message": f"Step {idx + 1} failed",
                        "speak": f"Step {idx + 1} failed. {s_res.get('speak', '')}",
                    }
            all_verified = all(bool(r.get("verified")) for r in step_results)
            return {
                "ok": True,
                "verified": all_verified,
                "steps": step_results,
                "message": f"Done · {proposal.describe()}"[:64],
                "speak": f"Done. {proposal.describe()}.",
            }

        return {"ok": False, "verified": False, "error_code": "UNHANDLED_INTENT", "message": "Unsupported action", "speak": "That action is not supported."}

    def _capture_fg_snapshot(self) -> dict[str, Any] | None:
        fn = getattr(self._exec, "get_foreground_snapshot", None)
        if callable(fn):
            try:
                return fn()
            except Exception:
                return None
        return None

    def _update_app_focus(self, app_name: str) -> None:
        clean = (app_name or "").strip().lower()
        if not clean:
            return
        if self.current_app and self.current_app != clean:
            self.previous_app = self.current_app
        self.current_app = clean

    def handle_input(
        self,
        text: str,
        *,
        origin_is_voice: bool = True,
        wake_matched: bool = True,
        confirm_via_ui: bool = False,
    ) -> dict[str, Any]:
        """Process one user utterance or typed command through the full safe pipeline."""
        t0 = time.monotonic()
        raw = str(text or "").strip()
        key = _norm_words(raw)
        trace: dict[str, Any] = {
            "ts": time.time(),
            "transcript": security_policy.redact_secrets(raw[:200]),
            "normalized": key[:200],
            "wake_matched": wake_matched,
            "origin": "voice" if origin_is_voice else "typed",
            "route": "unknown",
        }

        with self._lock:
            # 1. Cancel / Stop always take absolute priority
            if key in {"cancel", "stop", "cancel that", "never mind", "nevermind", "stop what you re doing", "no", "nope"}:
                out = self._cancel_pending()
                trace.update(route="control", intent="cancel_action", ok=True, latency_ms=round((time.monotonic() - t0) * 1000, 1))
                out["diagnostic"] = self._record_diag(trace)
                return out

            # 2. Single-use expiring confirmation (bound strictly to the exact validated proposal + live foreground snapshot)
            if re.fullmatch(r"(?:yes|yeah|yep|confirm|go ahead|do it|yes please)[.!?]*", raw, re.I):
                pending = self.pending_confirmation
                self.pending_confirmation = None
                if not pending or time.monotonic() >= pending["expires_at"] or self.stopped.is_set():
                    self._set_display("No active confirmation", "Ready · Hey Casio", phase="ready", seconds=5.0)
                    trace.update(route="control", intent="confirm_expired_or_missing", ok=False, latency_ms=round((time.monotonic() - t0) * 1000, 1))
                    return {"ok": False, "kind": "no_pending", "message": "No active confirmation", "speak": "Nothing is waiting for confirmation.", "diagnostic": self._record_diag(trace)}
                live_fg = self._capture_fg_snapshot()
                if pending.get("context_app") != self.current_app or live_fg != pending.get("fg_snapshot"):
                    self._set_display("Confirmation invalidated", "Active app changed", phase="ready", seconds=6.0)
                    trace.update(route="control", intent="confirm_context_changed", ok=False, latency_ms=round((time.monotonic() - t0) * 1000, 1))
                    return {"ok": False, "kind": "context_changed", "message": "Confirmation invalidated", "speak": "Active context changed; please repeat the request.", "diagnostic": self._record_diag(trace)}
                if pending.get("require_ui_approval") and not confirm_via_ui:
                    self.pending_confirmation = pending
                    self._set_display("Confirm in UI required", "Voice alone cannot approve high-risk actions", phase="confirming", seconds=10.0)
                    trace.update(route="control", intent="confirm_blocked_voice", ok=False, latency_ms=round((time.monotonic() - t0) * 1000, 1))
                    return {"ok": False, "kind": "require_ui_approval", "message": "UI approval required", "speak": "That high-risk action cannot be approved by voice alone.", "diagnostic": self._record_diag(trace)}
                # Re-validate canonical proposal before execution
                proposal = pending["proposal"]
                if not proposal.ok or proposal.canonical_key() != pending["canonical_key"]:
                    self._set_display("Confirmation invalid", "Action changed", phase="failed", seconds=6.0)
                    return {"ok": False, "kind": "invalid_confirmation", "message": "Confirmation invalidated", "speak": "Confirmation invalidated."}
                self._set_display("Executing…", proposal.describe(), phase="executing", seconds=10.0)
                exec_res = self._execute_proposal(proposal)
                self.last_result = exec_res
                phase = exec_res.get("phase") or ("success" if exec_res.get("ok") else "failed")
                self._set_display(exec_res.get("message", "Done"), "Verified" if exec_res.get("verified") else "Check result", phase=phase, seconds=7.0)
                _safe_audit("brain_execute", {"intent": proposal.intent, "ok": exec_res.get("ok"), "verified": exec_res.get("verified"), "risk": proposal.risk}, tier=1, ok=bool(exec_res.get("ok")))
                trace.update(route="confirm", intent=proposal.intent, risk=proposal.risk, execution=exec_res, ok=bool(exec_res.get("ok")), latency_ms=round((time.monotonic() - t0) * 1000, 1))
                return {**exec_res, "kind": "executed", "diagnostic": self._record_diag(trace)}

            # Any new non-confirm command clears any stale confirmation
            self.pending_confirmation = None

            if not raw:
                self._set_display("Listening…", "Say a command", phase="listening", seconds=12.0)
                return {"ok": True, "kind": "listening", "message": "Listening…", "speak": ""}

            # 3. Deterministic fast path for unmistakable single commands
            proposal = self._fast_path(raw)
            if proposal is not None:
                trace["route"] = "fast_path"
            else:
                # 4. Route natural language to local Qwen runtime
                if self.runtime is None or not self.runtime.status().get("ready"):
                    rt_status = self.runtime.status() if self.runtime else {"error_code": "MODEL_UNAVAILABLE", "detail": "No local Qwen runtime configured."}
                    self._set_display(
                        "Local Qwen offline",
                        str(rt_status.get("error_code") or "Unavailable"),
                        phase="model_unavailable",
                        seconds=9.0,
                    )
                    trace.update(route="unavailable", ok=False, error_code=rt_status.get("error_code"), latency_ms=round((time.monotonic() - t0) * 1000, 1))
                    return {
                        "ok": False,
                        "kind": "model_unavailable",
                        "error_code": rt_status.get("error_code"),
                        "message": "Local Qwen offline",
                        "detail": rt_status.get("detail", ""),
                        "speak": "My local language model is currently offline, so I can only run exact commands like open Notepad.",
                        "diagnostic": self._record_diag(trace),
                    }

                self._set_display("Thinking…", raw[:48], phase="thinking", seconds=25.0)
                inf = self.runtime.propose_intent(
                    raw,
                    session_summary=self._session_summary(),
                    history=list(self.history),
                )
                trace["route"] = "qwen"
                trace["inference_metrics"] = inf.get("metrics")
                if not inf.get("ok"):
                    err = inf.get("error_code") or "INFERENCE_FAILED"
                    self._set_display("Thinking failed", err, phase="failed", seconds=7.0)
                    trace.update(ok=False, error_code=err, latency_ms=round((time.monotonic() - t0) * 1000, 1))
                    return {"ok": False, "kind": "error", "error_code": err, "message": "Model error", "speak": "I had trouble understanding that locally.", "diagnostic": self._record_diag(trace)}

                proposal = qwen_policy.validate_proposal(inf.get("raw"), source="qwen")

            trace["proposal"] = {"intent": proposal.intent, "arguments": proposal.arguments, "ok": proposal.ok, "error_code": proposal.error_code}
            trace["risk"] = proposal.risk

            # 5. Independent permission gate (fail closed on any policy error)
            try:
                perm = qwen_policy.permission_decision(
                    proposal,
                    allow_immediate_low_risk=self._allow_immediate_low_risk,
                    origin_is_voice=origin_is_voice,
                )
            except Exception as exc:
                perm = {"decision": "deny", "risk": qwen_policy.RISK_BLOCKED, "reason": f"POLICY_ERROR:{type(exc).__name__}"}
            trace["permission"] = perm

            if perm["decision"] == "deny":
                msg = proposal.reply or "Request blocked by security policy."
                self._set_display("Blocked", msg[:48], phase="failed", seconds=7.0)
                _safe_audit("brain_blocked", {"error_code": proposal.error_code, "route": trace["route"]}, tier=2, ok=False)
                trace.update(ok=False, latency_ms=round((time.monotonic() - t0) * 1000, 1))
                return {"ok": False, "kind": "blocked", "error_code": proposal.error_code, "message": msg, "speak": msg, "diagnostic": self._record_diag(trace)}

            if perm["decision"] == "respond":
                reply = proposal.reply
                if proposal.intent == "clarify":
                    self.pending_clarification = raw
                    phase = "clarifying"
                else:
                    self.pending_clarification = None
                    phase = "ready"
                self._set_display(reply[:64], "Casio · Local" if trace["route"] == "qwen" else "Ready", phase=phase, seconds=9.0)
                self._push_history(raw, reply)
                trace.update(ok=True, latency_ms=round((time.monotonic() - t0) * 1000, 1))
                return {"ok": True, "kind": proposal.intent, "message": reply, "speak": reply, "diagnostic": self._record_diag(trace)}

            self.last_user_command = raw
            self.pending_clarification = None

            if perm["decision"] in {"confirm_voice_or_ui", "require_ui_approval"}:
                desc = proposal.describe()
                require_ui = perm["decision"] == "require_ui_approval"
                hint = "Approve in UI · 12s" if require_ui else "Say yes or cancel · 12s"
                self.pending_confirmation = {
                    "proposal": proposal,
                    "canonical_key": proposal.canonical_key(),
                    "context_app": self.current_app,
                    "fg_snapshot": self._capture_fg_snapshot(),
                    "expires_at": time.monotonic() + CONFIRM_TTL_S,
                    "require_ui_approval": require_ui,
                }
                self._set_display(f"Confirm: {desc}?", hint, phase="confirming", seconds=CONFIRM_TTL_S)
                speak = f"This requires approval in the Casio interface." if require_ui else f"Confirm: {desc}? Say yes or cancel."
                trace.update(ok=True, latency_ms=round((time.monotonic() - t0) * 1000, 1))
                return {
                    "ok": True,
                    "kind": "confirm",
                    "require_ui_approval": require_ui,
                    "expires_at": self.pending_confirmation["expires_at"],
                    "message": f"Confirm: {desc}?",
                    "speak": speak,
                    "diagnostic": self._record_diag(trace),
                }

            # Immediate allowed LOW-risk action
            self._set_display("Executing…", proposal.describe(), phase="executing", seconds=8.0)
            exec_res = self._execute_proposal(proposal)
            self.last_result = exec_res
            self._push_history(raw, exec_res.get("speak") or exec_res.get("message", ""))
            phase = exec_res.get("phase") or ("success" if exec_res.get("ok") else "failed")
            self._set_display(exec_res.get("message", "Done"), "Verified" if exec_res.get("verified") else "Check result", phase=phase, seconds=7.0)
            _safe_audit("brain_execute", {"intent": proposal.intent, "ok": exec_res.get("ok"), "verified": exec_res.get("verified"), "risk": proposal.risk, "route": trace["route"]}, tier=0, ok=bool(exec_res.get("ok")))
            trace.update(ok=bool(exec_res.get("ok")), execution=exec_res, latency_ms=round((time.monotonic() - t0) * 1000, 1))
            return {**exec_res, "kind": "executed", "diagnostic": self._record_diag(trace)}
