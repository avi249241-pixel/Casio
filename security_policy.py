"""Quiet 3-tier security policy, secret redaction, and Casio USB audit logging."""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def get_casio_root() -> Path:
    return Path(os.environ.get("CASIO_ROOT", r"F:\Casio"))


def get_audit_log_path() -> Path:
    return get_casio_root() / "logs" / "audit.jsonl"


AUDIT_LOG_PATH = get_audit_log_path()

_TIER2_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\brm\s+-[a-z]*r[a-z]*f|\brm\s+-[a-z]*f[a-z]*r", re.I), "destructive rm -rf"),
    (re.compile(r"\bdel\s+/[a-z]*f", re.I), "destructive del /f"),
    (re.compile(r"\brd\s+/[a-z]*s|\brmdir\s+/[a-z]*s", re.I), "destructive rd /s"),
    (re.compile(r"\bformat\s+[a-z]:", re.I), "disk format command"),
    (re.compile(r"\bshutdown\b|\brestart-computer\b", re.I), "system shutdown/restart"),
    (re.compile(r"\bgit\s+push\s+(?:--force|-f|--force-with-lease)\b", re.I), "force push"),
    (re.compile(r"\bgit\s+reset\s+--hard\b", re.I), "hard git reset"),
    (re.compile(r"\bdrop\s+table\b", re.I), "SQL DROP TABLE"),
    (re.compile(r"\b(?:curl|wget|iwr|invoke-webrequest)\b[^|]*\|\s*(?:sh|bash|pwsh|powershell|iex)\b", re.I), "remote pipe-to-shell"),
]

_TIER2_ACTIONS = {
    "external_send",
    "send_email",
    "send_message",
    "credential_edit",
    "edit_credentials",
    "secret_write",
    "destructive_shell",
    "delete_file",
    "delete_dir",
}

_TIER1_ACTIONS = {
    "background_worker",
    "spawn_worker",
    "codex",
    "opencode",
    "agy",
    "lane_b_takeover",
    "cursor_takeover",
    "close_window",
    "kill_process",
}

_TIER1_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\b(?:codex|opencode|agy)\b", re.I), "background worker invocation"),
    (re.compile(r"\bclose[_\s]?window\b", re.I), "closing window"),
    (re.compile(r"\blane[_\s]?b\b|\bcursor[_\s]?takeover\b", re.I), "Lane B cursor takeover"),
]

_TIER0_ACTIONS = {
    "read",
    "read_only",
    "read_file",
    "list_windows",
    "read_active_context",
    "annotate_target",
    "speak",
    "fast_path",
    "fast_path_switch",
    "unit_test",
    "test",
    "status",
    "inspect",
}

_SECRET_PATTERNS: list[tuple[re.Pattern[str], str, str]] = [
    (re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b"), "[REDACTED_API_KEY]", "sk_api_key"),
    (re.compile(r"\byk_[A-Za-z0-9_\-]{12,}\b"), "[REDACTED_YK_KEY]", "yk_key"),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{20,}\b"), "[REDACTED_GOOGLE_KEY]", "google_aiza_key"),
    (re.compile(r"\bghp_[0-9A-Za-z]{20,}\b"), "[REDACTED_GITHUB_TOKEN]", "github_ghp_token"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]", "aws_akia_key"),
    (re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9\-._~+/]+=*"), r"\1[REDACTED_BEARER]", "bearer_token"),
    # .env-style KEY=VALUE assignments (plain, export-prefixed, quoted, whitespace around '=').
    # Covers common credential/secret names plus generic uppercase .env assignment lines.
    # Matched values are replaced in place and never included in the report metadata.
    (
        re.compile(
            r"(?im)^([ \t]*(?:export[ \t]+)?[A-Z][A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|PWD|CREDENTIAL|AUTH|DSN|WEBHOOK)[A-Z0-9_]*[ \t]*=[ \t]*)([^\r\n]+)"
        ),
        r"\1[REDACTED_ENV_VALUE]",
        "env_secret_assignment",
    ),
    (
        re.compile(
            r"(?m)^([ \t]*(?:export[ \t]+)?[A-Z][A-Z0-9_]{2,}[ \t]*=[ \t]*)([^\r\n]+)"
        ),
        r"\1[REDACTED_ENV_VALUE]",
        "env_assignment",
    ),
    (
        re.compile(r"(?i)\b(password|passwd|pwd|secret|api_key|apikey|token|access_token)\s*([:=])\s*['\"]?([^\s'\";,]+)['\"]?"),
        r"\1\2[REDACTED]",
        "kv_secret_assignment",
    ),
    (re.compile(r"\b(?:\d[ -]*?){13,19}\b"), "[REDACTED_CARD]", "card_number"),
]


def _make_decision(tier: int, reason: str) -> dict[str, Any]:
    if tier == 2:
        return {
            "tier": 2,
            "label": "Tier 2 (Hard block + 4-digit code)",
            "requires_toast": True,
            "requires_code4": True,
            "reason": reason,
        }
    if tier == 1:
        return {
            "tier": 1,
            "label": "Tier 1 (5s HUD toast + approve)",
            "requires_toast": True,
            "requires_code4": False,
            "reason": reason,
        }
    return {
        "tier": 0,
        "label": "Tier 0 (Silent)",
        "requires_toast": False,
        "requires_code4": False,
        "reason": reason,
    }


def classify_action(action_type: str, command_or_detail: str = "") -> dict[str, Any]:
    """Classify an action into Tier 0 (silent), Tier 1 (toast), or Tier 2 (4-digit code)."""
    action = (action_type or "").strip().lower()
    detail = str(command_or_detail or "")

    # Check Tier 2 destructive patterns first (always wins even if action_type looks benign)
    for pattern, reason in _TIER2_PATTERNS:
        if pattern.search(detail):
            return _make_decision(2, f"Matched {reason}")

    if action in _TIER2_ACTIONS:
        return _make_decision(2, f"High-risk action: {action}")

    # Tier 1 checks
    if action in _TIER1_ACTIONS:
        return _make_decision(1, f"Interactive/worker action: {action}")

    for pattern, reason in _TIER1_PATTERNS:
        if pattern.search(detail):
            return _make_decision(1, f"Matched {reason}")

    # Tier 0 explicit allowlist
    if action in _TIER0_ACTIONS:
        return _make_decision(0, f"Read-only/silent action: {action}")

    # Default to Tier 0 for unknown benign read-like names, else Tier 1
    if action.startswith(("read_", "list_", "get_", "check_", "verify_")):
        return _make_decision(0, f"Read-only prefix: {action}")

    return _make_decision(1, f"Unclassified action defaults to toast: {action or 'unknown'}")


def redact_secrets_with_report(text: str) -> tuple[str, dict[str, Any]]:
    """Scrub secrets and return (redacted_text, report_without_secret_values)."""
    if not text:
        return "", {"secret_blocked": False, "redacted_count": 0, "redacted_labels": []}
    redacted = str(text)
    labels: list[str] = []
    total = 0
    for pattern, replacement, label in _SECRET_PATTERNS:
        redacted, count = pattern.subn(replacement, redacted)
        if count:
            total += count
            labels.append(label)
    return redacted, {
        "secret_blocked": total > 0,
        "redacted_count": total,
        "redacted_labels": labels,
    }


def redact_secrets(text: str) -> str:
    """Scrub API keys, bearer tokens, .env secrets, password/secret assignments, and card-like numbers."""
    redacted, _ = redact_secrets_with_report(text)
    return redacted


def sanitize_value(value: Any) -> tuple[Any, dict[str, Any]]:
    """Recursively sanitize nested dicts, lists, and strings without leaking secret values."""
    total = 0
    labels: list[str] = []

    def _walk(item: Any) -> Any:
        nonlocal total
        if isinstance(item, str):
            redacted, rep = redact_secrets_with_report(item)
            if rep.get("secret_blocked"):
                total += int(rep.get("redacted_count", 0))
                for lbl in rep.get("redacted_labels", []):
                    if lbl not in labels:
                        labels.append(lbl)
            return redacted
        if isinstance(item, dict):
            cleaned: dict[Any, Any] = {}
            for k, v in item.items():
                sk = _walk(str(k)) if isinstance(k, str) else k
                if isinstance(k, str) and v is not None and re.search(
                    r"(?i)(?:^|[_-])(?:password|passwd|pwd|secret|token|credential|authorization|api[_-]?key)(?:$|[_-])",
                    k,
                ):
                    cleaned[sk] = "[REDACTED_FIELD]"
                    total += 1
                    if "credential_field" not in labels:
                        labels.append("credential_field")
                else:
                    cleaned[sk] = _walk(v)
            return cleaned
        if isinstance(item, list):
            return [_walk(v) for v in item]
        if item is None or isinstance(item, (bool, int, float)):
            return item
        return _walk(str(item))

    sanitized = _walk(value)
    return sanitized, {
        "secret_blocked": total > 0,
        "redacted_count": total,
        "redacted_labels": labels,
    }


def append_audit(
    event_type: str,
    detail: Any,
    tier: int = 0,
    ok: bool = True,
    audit_path: Path | str | None = None,
) -> Path:
    """Append a redacted JSON line to the Casio USB audit log (with local fallback)."""
    import tempfile

    safe_detail, _ = sanitize_value(detail)
    record = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "event_type": redact_secrets(str(event_type)),
        "tier": int(tier),
        "ok": bool(ok),
        "detail": safe_detail if isinstance(safe_detail, str) else json.dumps(safe_detail, ensure_ascii=False),
    }
    line = json.dumps(record, ensure_ascii=False) + os.linesep
    target = Path(audit_path) if audit_path is not None else get_audit_log_path()
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("a", encoding="utf-8") as fh:
            fh.write(line)
        return target
    except OSError:
        if audit_path is not None:
            raise
        fallback = Path(os.environ.get("LOCALAPPDATA") or tempfile.gettempdir()) / "Casio" / "fallback" / "logs" / "audit.jsonl"
        fallback.parent.mkdir(parents=True, exist_ok=True)
        with fallback.open("a", encoding="utf-8") as fh:
            fh.write(line)
        return fallback
