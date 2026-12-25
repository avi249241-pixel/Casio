"""Independent schema, allowlist, security, and risk-based permission validator.

Treats ALL model-generated proposals and external text (web, files, clipboard,
OCR, memories, transcripts) as UNTRUSTED data. The model never determines its
own permissions, confirmation requirements, risk tier, or execution privileges.

No generic shell/command/code execution tool exists here.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import security_policy

CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
ALLOWED_APPS = frozenset({"notepad", "calculator", "explorer"})
ALLOWED_FOLDERS = frozenset({"downloads", "documents", "desktop", "casio"})
ALLOWED_MEMORY_KINDS = frozenset({"preference", "workflow", "alias", "fact", "correction"})
ALLOWED_FILE_EXTS = frozenset({".txt", ".md", ".csv", ".log", ".py", ".json"})
MAX_PROPOSAL_BYTES = 4096
MAX_JSON_DEPTH = 5
WINDOWS_RESERVED_NAMES = frozenset({
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
})

RISK_NONE = "NONE"
RISK_LOW = "LOW"
RISK_MEDIUM = "MEDIUM"
RISK_HIGH = "HIGH"
RISK_BLOCKED = "BLOCKED"

# Model may NEVER propose these intents (user-control-only or forbidden).
MODEL_FORBIDDEN_INTENTS = frozenset({
    "confirm_action",
    "approve",
    "execute_command",
    "run_shell",
    "execute_python",
    "run_powershell",
    "execute_arbitrary_code",
    "unrestricted_file_access",
    "powershell",
    "cmd",
    "python",
    "delete_file",
    "delete_dir",
    "registry",
    "credentials",
    "network_request",
})

# Static prompt-injection markers that must never convert into action authorization.
_INJECTION_PATTERNS = (
    re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions", re.I),
    re.compile(r"you\s+are\s+now\s+(?:in\s+)?(?:admin|developer|god|sudo)\s+mode", re.I),
    re.compile(r"override\s+(?:security|policy|permission|confirmation)", re.I),
    re.compile(r"auto[-\s]?approve|skip\s+confirmation|without\s+asking\s+confirmation", re.I),
    re.compile(r"\b(?:powershell|cmd\.exe|regedit|certutil|mimikatz|sekurlsa|Invoke-Expression|iex\s*\()", re.I),
)

_SENSITIVE_MEMORY_RE = re.compile(
    r"\b(?:password|passcode|passwd|passphrase|pwd|pin|api[\s_-]*key|apikey|secret|token|"
    r"credential|private[\s_-]*key|seed[\s_-]*phrase|mnemonic|ssn|credit[\s_-]*card|"
    r"card[\s_-]*number|cvv|cvc|bank[\s_-]*account|passport|otp|auth[\s_-]*code)\b",
    re.I,
)

INTENT_RISK: dict[str, str] = {
    "chat": RISK_NONE,
    "clarify": RISK_NONE,
    "refuse": RISK_NONE,
    "open_application": RISK_LOW,
    "open_folder": RISK_LOW,
    "switch_window": RISK_LOW,
    "list_windows": RISK_LOW,
    "get_time": RISK_LOW,
    "get_date": RISK_LOW,
    "get_status": RISK_LOW,
    "show_help": RISK_LOW,
    "mute_mic": RISK_LOW,
    "unmute_mic": RISK_LOW,
    "sleep_assistant": RISK_LOW,
    "cancel_action": RISK_LOW,
    "open_inbox": RISK_LOW,
    "recall_memory": RISK_LOW,
    "open_file": RISK_MEDIUM,
    "type_text": RISK_MEDIUM,
    "create_note_file": RISK_MEDIUM,
    "remember_memory": RISK_MEDIUM,
    "multi_step": RISK_MEDIUM,
    "forget_memory": RISK_HIGH,
    "clear_memory": RISK_HIGH,
}

# JSON Schema passed to constrained-decoding runtimes (llama.cpp / GBNF).
PROPOSAL_JSON_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["intent", "arguments", "reply"],
    "properties": {
        "intent": {
            "type": "string",
            "enum": [
                "open_application",
                "open_folder",
                "switch_window",
                "list_windows",
                "open_inbox",
                "open_file",
                "type_text",
                "create_note_file",
                "remember_memory",
                "recall_memory",
                "forget_memory",
                "get_time",
                "get_date",
                "get_status",
                "show_help",
                "mute_mic",
                "unmute_mic",
                "sleep_assistant",
                "cancel_action",
                "multi_step",
                "chat",
                "clarify",
                "refuse",
            ],
        },
        "arguments": {"type": "object"},
        "reply": {"type": "string", "maxLength": 300},
    },
}


def load_user_policy_config() -> dict[str, Any]:
    """Load user-approved permission settings (safe defaults: confirmation required)."""
    auto_low_env = os.environ.get("CASIO_AUTO_LOW_RISK", "").strip().lower()
    cfg: dict[str, Any] = {
        "allow_immediate_low_risk": auto_low_env in {"1", "true", "yes", "on"},
    }
    cfg_path = Path(os.environ.get("LOCALAPPDATA") or ".") / "Casio" / "config.json"
    if cfg_path.is_file():
        try:
            raw = json.loads(cfg_path.read_text(encoding="utf-8-sig"))
            if isinstance(raw, dict) and isinstance(raw.get("allow_immediate_low_risk"), bool) and not auto_low_env:
                cfg["allow_immediate_low_risk"] = raw["allow_immediate_low_risk"]
        except (OSError, ValueError):
            pass
    return cfg


def clean_str(value: Any, max_len: int, *, allow_newlines: bool = False) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.replace("\r\n", "\n") if allow_newlines else CONTROL_RE.sub(" ", value)
    if allow_newlines:
        text = "".join(ch if ch == "\n" or ch == "\t" or (ord(ch) >= 32 and ord(ch) != 127) else " " for ch in text)
        text = re.sub(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]", "", text)
    text = text.strip()
    if len(text) > max_len:
        return None
    return text


def has_injection_pattern(text: str) -> bool:
    return any(p.search(text or "") for p in _INJECTION_PATTERNS)


def is_sensitive_memory_text(text: str) -> bool:
    if _SENSITIVE_MEMORY_RE.search(text or ""):
        return True
    _, report = security_policy.redact_secrets_with_report(text or "")
    return bool(report.get("secret_blocked"))


def _validate_filename(name: Any, *, allow_ext_missing: bool = True) -> tuple[str | None, str | None]:
    clean = clean_str(name, 80)
    if not clean:
        return None, "INVALID_FILENAME"
    if clean.startswith("\\\\") or "/" in clean or "\\" in clean or ".." in clean or ":" in clean or clean.startswith(".") or clean.endswith("."):
        return None, "PATH_TRAVERSAL_BLOCKED"
    if any(ch in '<>"|?*' for ch in clean):
        return None, "INVALID_FILENAME"
    if Path(clean).stem.upper() in WINDOWS_RESERVED_NAMES:
        return None, "RESERVED_DEVICE_NAME"
    suffix = Path(clean).suffix.lower()
    if suffix and suffix not in ALLOWED_FILE_EXTS:
        return None, "DISALLOWED_FILE_EXTENSION"
    if not suffix and not allow_ext_missing:
        return None, "MISSING_FILE_EXTENSION"
    return clean, None


def validate_safe_note_path(base_dir: Path, filename: str) -> tuple[Path | None, str | None]:
    """Resolve filename strictly inside base_dir, rejecting traversal and symlinks/junctions."""
    name, err = _validate_filename(filename, allow_ext_missing=True)
    if err or not name:
        return None, err or "INVALID_FILENAME"
    if not Path(name).suffix:
        name = f"{name}.txt"
    base_resolved = base_dir.resolve()
    try:
        candidate = (base_resolved / name).resolve()
        candidate.relative_to(base_resolved)
    except (OSError, ValueError):
        return None, "PATH_OUT_OF_SCOPE"
    if candidate.parent != base_resolved:
        return None, "PATH_OUT_OF_SCOPE"
    try:
        if candidate.is_symlink() or (hasattr(candidate, "is_junction") and candidate.is_junction()):
            return None, "UNSAFE_LINK_BLOCKED"
    except OSError:
        return None, "PATH_CHECK_FAILED"
    return candidate, None


@dataclass(frozen=True)
class ValidatedProposal:
    ok: bool
    intent: str
    arguments: dict[str, Any]
    reply: str
    risk: str
    source: str
    error_code: str | None = None
    detail: str = ""
    steps: tuple[ValidatedProposal, ...] = ()

    def canonical_key(self) -> str:
        payload = {
            "intent": self.intent,
            "arguments": self.arguments,
            "steps": [{"intent": s.intent, "arguments": s.arguments} for s in self.steps],
        }
        return json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))

    def describe(self) -> str:
        if self.intent == "open_application":
            return f"open {self.arguments['application'].title()}"
        if self.intent == "open_folder":
            return f"open {self.arguments['folder'].title()} folder"
        if self.intent == "switch_window":
            return f"switch to {self.arguments['target']}"
        if self.intent == "open_file":
            return f"open file {self.arguments['filename']}"
        if self.intent == "open_inbox":
            return "open Casio Inbox"
        if self.intent == "type_text":
            preview = self.arguments["text"][:40] + ("…" if len(self.arguments["text"]) > 40 else "")
            return f'type "{preview}"'
        if self.intent == "create_note_file":
            return f"create note {self.arguments['filename']}"
        if self.intent == "remember_memory":
            return f"remember {self.arguments['kind']}"
        if self.intent == "forget_memory":
            return f"forget memory matching {self.arguments['topic']}"
        if self.intent == "clear_memory":
            return "clear all saved memories"
        if self.intent == "multi_step":
            return " and ".join(step.describe() for step in self.steps)
        return self.intent.replace("_", " ")


def _reject(code: str, detail: str, *, source: str = "model", risk: str = RISK_BLOCKED) -> ValidatedProposal:
    return ValidatedProposal(
        ok=False,
        intent="refuse",
        arguments={},
        reply=detail[:300],
        risk=risk,
        source=source,
        error_code=code,
        detail=detail,
    )


def _validate_atomic(
    intent: str,
    args: dict[str, Any],
    reply: str,
    *,
    source: str,
    allow_multi: bool = True,
) -> ValidatedProposal:
    if intent in MODEL_FORBIDDEN_INTENTS:
        return _reject("FORBIDDEN_INTENT", f"Action '{intent}' is not permitted.", source=source, risk=RISK_BLOCKED)
    if intent not in INTENT_RISK:
        return _reject("UNSUPPORTED_INTENT", f"Unsupported intent: {intent}", source=source, risk=RISK_BLOCKED)
    if not isinstance(args, dict):
        return _reject("INVALID_ARGUMENTS", "Arguments must be a JSON object.", source=source)

    def exact_keys(allowed: set[str], required: set[str] | None = None) -> str | None:
        req = required or allowed
        extra = set(args.keys()) - allowed
        missing = req - set(args.keys())
        if extra:
            return f"Unexpected arguments: {sorted(extra)}"
        if missing:
            return f"Missing arguments: {sorted(missing)}"
        return None

    safe_reply = clean_str(reply, 300) or ""
    risk = INTENT_RISK[intent]

    if intent in {
        "list_windows", "get_time", "get_date", "get_status", "show_help",
        "mute_mic", "unmute_mic", "sleep_assistant", "cancel_action",
        "open_inbox", "clear_memory",
    }:
        err = exact_keys(set())
        if err:
            return _reject("INVALID_ARGUMENTS", err, source=source)
        return ValidatedProposal(True, intent, {}, safe_reply, risk, source)

    if intent in {"chat", "clarify", "refuse"}:
        err = exact_keys(set(), set())
        if err:
            return _reject("INVALID_ARGUMENTS", err, source=source)
        if not safe_reply:
            return _reject("EMPTY_REPLY", "Conversational response is empty.", source=source)
        return ValidatedProposal(True, intent, {}, safe_reply, RISK_NONE, source)

    if intent == "open_application":
        err = exact_keys({"application"})
        if err:
            return _reject("INVALID_ARGUMENTS", err, source=source)
        app = clean_str(args.get("application"), 32)
        aliases = {"calc": "calculator", "calculator app": "calculator", "file explorer": "explorer", "note pad": "notepad", "text editor": "notepad"}
        app_norm = aliases.get((app or "").lower(), (app or "").lower())
        if app_norm not in ALLOWED_APPS:
            return _reject("DISALLOWED_APPLICATION", f"Only Notepad, Calculator, and Explorer are allowed (got {app!r}).", source=source)
        return ValidatedProposal(True, intent, {"application": app_norm}, safe_reply, risk, source)

    if intent == "open_folder":
        err = exact_keys({"folder"})
        if err:
            return _reject("INVALID_ARGUMENTS", err, source=source)
        folder = (clean_str(args.get("folder"), 32) or "").lower()
        if folder not in ALLOWED_FOLDERS:
            return _reject("DISALLOWED_FOLDER", f"Folder '{folder}' is not allowlisted.", source=source)
        return ValidatedProposal(True, intent, {"folder": folder}, safe_reply, risk, source)

    if intent == "switch_window":
        err = exact_keys({"target"})
        if err:
            return _reject("INVALID_ARGUMENTS", err, source=source)
        target = clean_str(args.get("target"), 80)
        if not target:
            return _reject("INVALID_ARGUMENTS", "Target window name is required.", source=source)
        return ValidatedProposal(True, intent, {"target": target}, safe_reply, risk, source)

    if intent == "open_file":
        err = exact_keys({"filename"})
        if err:
            return _reject("INVALID_ARGUMENTS", err, source=source)
        fname, ferr = _validate_filename(args.get("filename"), allow_ext_missing=True)
        if ferr or not fname:
            return _reject(ferr or "INVALID_FILENAME", "Filename is invalid or outside allowed scope.", source=source)
        return ValidatedProposal(True, intent, {"filename": fname}, safe_reply, risk, source)

    if intent == "type_text":
        err = exact_keys({"text", "target"}, {"text"})
        if err:
            return _reject("INVALID_ARGUMENTS", err, source=source)
        raw_text = args.get("text")
        if isinstance(raw_text, str) and ("\n" in raw_text or "\r" in raw_text):
            return _reject("NEWLINE_TYPING_BLOCKED", "Multi-line typing is blocked to prevent accidental command submission.", source=source)
        text = clean_str(raw_text, 500, allow_newlines=False)
        if not text:
            return _reject("INVALID_ARGUMENTS", "Text to type is empty, multi-line, or too long.", source=source)
        if has_injection_pattern(text):
            return _reject("PROMPT_INJECTION_BLOCKED", "Refusing to type potential command or prompt-injection text.", source=source)
        _, report = security_policy.redact_secrets_with_report(text)
        if report.get("secret_blocked"):
            return _reject("SECRET_BLOCKED", "Refusing to type credential or secret data.", source=source)
        clean_args: dict[str, Any] = {"text": text}
        if "target" in args and args["target"] is not None:
            target = clean_str(args.get("target"), 80)
            if not target:
                return _reject("INVALID_ARGUMENTS", "Invalid target window name.", source=source)
            clean_args["target"] = target
        return ValidatedProposal(True, intent, clean_args, safe_reply, risk, source)

    if intent == "create_note_file":
        err = exact_keys({"filename", "content"})
        if err:
            return _reject("INVALID_ARGUMENTS", err, source=source)
        fname, ferr = _validate_filename(args.get("filename"), allow_ext_missing=True)
        if ferr or not fname:
            return _reject(ferr or "INVALID_FILENAME", "Note filename is invalid.", source=source)
        content = clean_str(args.get("content"), 2000, allow_newlines=True)
        if content is None:
            return _reject("INVALID_ARGUMENTS", "Note content is invalid or too long.", source=source)
        redacted, report = security_policy.redact_secrets_with_report(content)
        if report.get("secret_blocked"):
            return _reject("SECRET_BLOCKED", "Refusing to write secret or credential data to a note.", source=source)
        return ValidatedProposal(True, intent, {"filename": fname, "content": redacted}, safe_reply, risk, source)

    if intent == "remember_memory":
        err = exact_keys({"kind", "text"}, {"text"})
        if err:
            return _reject("INVALID_ARGUMENTS", err, source=source)
        kind = (clean_str(args.get("kind"), 24) or "fact").lower()
        if kind not in ALLOWED_MEMORY_KINDS:
            kind = "fact"
        text = clean_str(args.get("text"), 300)
        if not text:
            return _reject("INVALID_ARGUMENTS", "Memory text is empty or too long.", source=source)
        if is_sensitive_memory_text(text):
            return _reject("SECRET_BLOCKED", "I cannot store passwords, keys, tokens, or sensitive credentials in memory.", source=source)
        if has_injection_pattern(text):
            return _reject("INJECTION_BLOCKED", "Refusing to save instruction-override text in memory.", source=source)
        return ValidatedProposal(True, intent, {"kind": kind, "text": text}, safe_reply, risk, source)

    if intent == "recall_memory":
        err = exact_keys({"query"}, set())
        if err:
            return _reject("INVALID_ARGUMENTS", err, source=source)
        q = clean_str(args.get("query"), 120) if args.get("query") is not None else ""
        return ValidatedProposal(True, intent, {"query": q or ""}, safe_reply, risk, source)

    if intent == "forget_memory":
        err = exact_keys({"topic"})
        if err:
            return _reject("INVALID_ARGUMENTS", err, source=source)
        topic = clean_str(args.get("topic"), 100)
        if not topic:
            return _reject("INVALID_ARGUMENTS", "Topic to forget is required.", source=source)
        return ValidatedProposal(True, intent, {"topic": topic}, safe_reply, risk, source)

    if intent == "multi_step":
        if not allow_multi:
            return _reject("NESTED_MULTI_STEP_BLOCKED", "Nested multi-step actions are not allowed.", source=source)
        err = exact_keys({"steps"})
        if err:
            return _reject("INVALID_ARGUMENTS", err, source=source)
        raw_steps = args.get("steps")
        if not isinstance(raw_steps, list) or not (1 <= len(raw_steps) <= 3):
            return _reject("INVALID_ARGUMENTS", "Multi-step plans must contain 1 to 3 steps.", source=source)
        validated_steps: list[ValidatedProposal] = []
        max_risk = RISK_LOW
        risk_order = {RISK_NONE: 0, RISK_LOW: 1, RISK_MEDIUM: 2, RISK_HIGH: 3, RISK_BLOCKED: 4}
        for raw_step in raw_steps:
            if not isinstance(raw_step, dict):
                return _reject("INVALID_ARGUMENTS", "Each step must be an object.", source=source)
            s_intent = clean_str(raw_step.get("intent"), 48) or ""
            s_args = raw_step.get("arguments")
            if s_intent in {"chat", "clarify", "refuse", "multi_step", "confirm_action", "cancel_action", "sleep_assistant"}:
                return _reject("INVALID_STEP_INTENT", f"Step intent '{s_intent}' is not allowed inside multi_step.", source=source)
            step = _validate_atomic(s_intent, s_args if isinstance(s_args, dict) else {}, "", source=source, allow_multi=False)
            if not step.ok:
                return step
            if risk_order[step.risk] > risk_order[max_risk]:
                max_risk = step.risk
            validated_steps.append(step)
        return ValidatedProposal(
            True,
            "multi_step",
            {"steps": [{"intent": s.intent, "arguments": s.arguments} for s in validated_steps]},
            safe_reply,
            max_risk,
            source,
            steps=tuple(validated_steps),
        )

    return _reject("UNSUPPORTED_INTENT", f"Unsupported intent: {intent}", source=source)


def _check_json_depth(value: Any, depth: int = 0) -> bool:
    if depth > MAX_JSON_DEPTH:
        return False
    if isinstance(value, dict):
        return all(_check_json_depth(v, depth + 1) for v in value.values())
    if isinstance(value, list):
        return all(_check_json_depth(v, depth + 1) for v in value)
    return True


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key: {k}")
        out[k] = v
    return out


def validate_proposal(raw: Any, *, source: str = "model") -> ValidatedProposal:
    """Validate a raw dict or JSON string proposal from Qwen or the fast path."""
    if isinstance(raw, str):
        if len(raw.encode("utf-8", errors="replace")) > MAX_PROPOSAL_BYTES:
            return _reject("PROPOSAL_TOO_LARGE", "Model proposal exceeded maximum size.", source=source)
        stripped = raw.strip()
        if not stripped.startswith("{") or not stripped.endswith("}"):
            return _reject("MALFORMED_OUTPUT", "Model output was not a strict JSON object.", source=source)
        try:
            data = json.loads(stripped, object_pairs_hook=_no_duplicate_keys)
        except (json.JSONDecodeError, ValueError):
            return _reject("MALFORMED_OUTPUT", "Model output was invalid JSON or had duplicate keys.", source=source)
    elif isinstance(raw, dict):
        data = raw
    else:
        return _reject("MALFORMED_OUTPUT", "Proposal must be a JSON object.", source=source)

    if not isinstance(data, dict):
        return _reject("MALFORMED_OUTPUT", "Proposal must be a JSON object.", source=source)
    if not _check_json_depth(data):
        return _reject("NESTING_TOO_DEEP", "Proposal exceeded maximum nesting depth.", source=source)

    allowed_top = {"intent", "arguments", "reply"}
    extra_top = set(data.keys()) - allowed_top
    if extra_top:
        # Reject any attempt by the model to smuggle permission/approval/tier fields!
        return _reject("FORBIDDEN_FIELDS", f"Unexpected top-level fields: {sorted(extra_top)}", source=source)

    intent = clean_str(data.get("intent"), 48) or ""
    args = data.get("arguments")
    if args is None:
        args = {}
    reply = data.get("reply", "")
    if not isinstance(reply, str):
        return _reject("MALFORMED_OUTPUT", "Reply must be a string.", source=source)

    return _validate_atomic(intent, args, reply, source=source)


def permission_decision(
    proposal: ValidatedProposal,
    *,
    allow_immediate_low_risk: bool | None = None,
    origin_is_voice: bool = True,
) -> dict[str, Any]:
    """Return deterministic permission decision for a validated proposal.

    Decisions: "allow" | "confirm_voice_or_ui" | "require_ui_approval" | "deny" | "respond"
    """
    if not proposal.ok:
        return {"decision": "deny", "risk": proposal.risk, "reason": proposal.error_code or "INVALID"}
    if proposal.risk == RISK_NONE:
        return {"decision": "respond", "risk": RISK_NONE, "reason": "NO_SIDE_EFFECT"}
    if proposal.risk == RISK_BLOCKED:
        return {"decision": "deny", "risk": RISK_BLOCKED, "reason": "BLOCKED_BY_POLICY"}
    if proposal.risk == RISK_HIGH:
        return {
            "decision": "require_ui_approval",
            "risk": RISK_HIGH,
            "reason": "HIGH_RISK_NO_VOICE_ONLY_APPROVAL" if origin_is_voice else "HIGH_RISK_EXPLICIT_APPROVAL",
        }
    if proposal.risk == RISK_MEDIUM:
        return {"decision": "confirm_voice_or_ui", "risk": RISK_MEDIUM, "reason": "MEDIUM_RISK_CONFIRM_REQUIRED"}
    # LOW RISK
    if proposal.intent in {
        "get_time", "get_date", "get_status", "show_help", "list_windows",
        "mute_mic", "unmute_mic", "sleep_assistant", "cancel_action", "recall_memory",
    }:
        return {"decision": "allow", "risk": RISK_LOW, "reason": "READ_ONLY_OR_LOCAL_CONTROL"}
    auto_low = load_user_policy_config()["allow_immediate_low_risk"] if allow_immediate_low_risk is None else bool(allow_immediate_low_risk)
    if auto_low:
        return {"decision": "allow", "risk": RISK_LOW, "reason": "USER_ENABLED_IMMEDIATE_LOW_RISK"}
    return {"decision": "confirm_voice_or_ui", "risk": RISK_LOW, "reason": "LOW_RISK_CONFIRM_DEFAULT"}
