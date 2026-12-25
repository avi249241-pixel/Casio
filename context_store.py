"""Casio USB memory, private clipboard, and Codex handoff store.

Root directory is read from environment variable CASIO_ROOT (default: F:\\Casio).
All writes are atomic (same-directory temp file + os.replace) and secret-scrubbed
via security_policy.redact_secrets_with_report().
"""

from __future__ import annotations

import json
import os
import tempfile
import time
from pathlib import Path
from typing import Any

import security_policy

MAX_CLIPBOARD_BYTES = 64 * 1024  # 64 KiB hard cap

_PROJECT_ALIASES: dict[str, tuple[str, ...]] = {
    "VibeDiet": ("vibediet", "vibe diet", "vibe-diet"),
    "SwarmBench": ("swarmbench", "swarm bench", "swarm-bench"),
    "SkydiveLocal": ("skydivelocal", "skydive local", "skydive-local", "skydive mode", "skydive"),
    "MythosStage": ("mythosstage", "mythos stage", "mythos-stage", "mythos"),
}


def detect_project_from_title(title: str) -> str | None:
    """Detect a known project name from an active window or tab title."""
    low = (title or "").strip().lower()
    if not low:
        return None
    for canonical, aliases in _PROJECT_ALIASES.items():
        if any(alias in low for alias in aliases):
            return canonical
    return None


def get_task_queue_path() -> Path:
    return get_memory_dir() / "task_queue.json"


def get_casio_root() -> Path:
    return Path(os.environ.get("CASIO_ROOT", r"F:\Casio"))


def get_fallback_root() -> Path:
    return Path(os.environ.get("LOCALAPPDATA") or tempfile.gettempdir()) / "Casio" / "fallback"


def _root_with_fallback() -> tuple[Path, bool]:
    """Return primary CASIO_ROOT if its drive/anchor exists, else local fallback."""
    primary = get_casio_root()
    try:
        anchor = Path(primary.anchor) if primary.anchor else primary
        if anchor.exists():
            return primary, False
    except OSError:
        pass
    return get_fallback_root(), True


def get_memory_dir() -> Path:
    root, _ = _root_with_fallback()
    return root / "memory"


def get_handoffs_dir() -> Path:
    root, _ = _root_with_fallback()
    return root / "handoffs"


def get_clipboard_path() -> Path:
    root, _ = _root_with_fallback()
    return root / "clipboard.txt"


def get_memory_path(kind: str) -> Path:
    normalized = (kind or "").strip().lower()
    if normalized == "active":
        return get_memory_dir() / "active_memory.md"
    if normalized in ("short_term", "short", "fast"):
        return get_memory_dir() / "short_term_fast.md"
    raise ValueError(f"INVALID_MEMORY_KIND: expected 'active' or 'short_term', got {kind!r}")


def _atomic_write_text(target: Path, content: str) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, target)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def _scrub(text: str) -> tuple[str, dict[str, Any]]:
    redacted, report = security_policy.redact_secrets_with_report(text)
    return redacted, report


def memory_read(kind: str = "active") -> dict[str, Any]:
    """Read active_memory.md or short_term_fast.md from <CASIO_ROOT>\\memory\\."""
    try:
        path = get_memory_path(kind)
    except ValueError as exc:
        return {"ok": False, "error": "INVALID_MEMORY_KIND", "detail": str(exc)}

    if not path.is_file():
        return {
            "ok": False,
            "error": "MEMORY_FILE_MISSING",
            "kind": kind,
            "path": str(path),
        }

    text = path.read_text(encoding="utf-8", errors="replace")
    return {
        "ok": True,
        "kind": kind,
        "path": str(path),
        "content": text,
        "bytes": len(text.encode("utf-8")),
    }


def memory_append(kind: str, entry: str) -> dict[str, Any]:
    """Atomically append a secret-scrubbed timestamped entry to Casio memory."""
    try:
        path = get_memory_path(kind)
    except ValueError as exc:
        return {"ok": False, "error": "INVALID_MEMORY_KIND", "detail": str(exc)}

    clean_entry, secret_report = _scrub(str(entry or "").strip())
    if not clean_entry:
        return {"ok": False, "error": "EMPTY_ENTRY", "kind": kind}

    now = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    block = f"\n- [{now}] {clean_entry}\n"
    existing = path.read_text(encoding="utf-8", errors="replace") if path.is_file() else f"# Casio {kind} memory\n"
    assembled, doc_report = _scrub(existing + block)
    _atomic_write_text(path, assembled)

    merged_count = int(secret_report.get("redacted_count", 0)) + int(doc_report.get("redacted_count", 0))
    merged_labels = list(dict.fromkeys(list(secret_report.get("redacted_labels", [])) + list(doc_report.get("redacted_labels", []))))
    _, used_fallback = _root_with_fallback()
    result: dict[str, Any] = {
        "ok": True,
        "kind": kind,
        "path": str(path),
        "updated_at": now,
    }
    if used_fallback:
        result["fallback"] = True
    if secret_report.get("secret_blocked") or doc_report.get("secret_blocked"):
        result["warning_code"] = "SECRET_BLOCKED"
        result["redacted_count"] = merged_count
        result["redacted_labels"] = merged_labels
    return result


def memory_compact(max_entries: int = 40) -> dict[str, Any]:
    """Trim old unpinned entries from short_term_fast.md while preserving pinned lines."""
    path = get_memory_path("short_term")
    if not path.is_file():
        return {"ok": False, "error": "MEMORY_FILE_MISSING", "path": str(path)}

    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    header_lines: list[str] = []
    pinned_lines: list[str] = []
    entry_lines: list[str] = []

    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("#"):
            header_lines.append(line)
        elif "[PINNED]" in stripped or stripped.upper().startswith("- [PINNED]"):
            pinned_lines.append(line)
        else:
            entry_lines.append(line)

    keep = max(1, int(max_entries))
    dropped = max(0, len(entry_lines) - keep)
    kept_entries = entry_lines[-keep:]

    rebuilt_parts = header_lines + pinned_lines + kept_entries
    rebuilt = "\n".join(rebuilt_parts) + "\n"
    redacted, secret_report = _scrub(rebuilt)
    _atomic_write_text(path, redacted)

    result: dict[str, Any] = {
        "ok": True,
        "path": str(path),
        "kept_entries": len(kept_entries),
        "preserved_pinned": len(pinned_lines),
        "dropped_entries": dropped,
    }
    if secret_report.get("secret_blocked"):
        result["warning_code"] = "SECRET_BLOCKED"
        result["redacted_count"] = secret_report["redacted_count"]
    return result


def ws_clipboard_set(text: str) -> dict[str, Any]:
    """Write private file-backed clipboard (<CASIO_ROOT>\\clipboard.txt), max 64 KiB."""
    raw = str(text if text is not None else "")
    raw_bytes = len(raw.encode("utf-8"))
    if raw_bytes > MAX_CLIPBOARD_BYTES:
        return {
            "ok": False,
            "error": "CLIPBOARD_TOO_LARGE",
            "stage": "raw",
            "bytes": raw_bytes,
            "max_bytes": MAX_CLIPBOARD_BYTES,
        }

    redacted, secret_report = _scrub(raw)
    encoded = redacted.encode("utf-8")
    if len(encoded) > MAX_CLIPBOARD_BYTES:
        return {
            "ok": False,
            "error": "CLIPBOARD_TOO_LARGE",
            "stage": "redacted",
            "bytes": len(encoded),
            "max_bytes": MAX_CLIPBOARD_BYTES,
        }

    path = get_clipboard_path()
    _atomic_write_text(path, redacted)
    result: dict[str, Any] = {
        "ok": True,
        "path": str(path),
        "bytes": len(encoded),
    }
    if secret_report.get("secret_blocked"):
        result["warning_code"] = "SECRET_BLOCKED"
        result["redacted_count"] = secret_report["redacted_count"]
        result["redacted_labels"] = secret_report["redacted_labels"]
    return result


def ws_clipboard_get() -> dict[str, Any]:
    """Read private file-backed clipboard (<CASIO_ROOT>\\clipboard.txt), capped at 64 KiB."""
    path = get_clipboard_path()
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_CLIPBOARD_BYTES + 1)
    except FileNotFoundError:
        return {"ok": True, "has_text": False, "text": "", "path": str(path)}
    if len(raw) > MAX_CLIPBOARD_BYTES:
        return {"ok": False, "error": "CLIPBOARD_TOO_LARGE", "bytes": len(raw),
                "max_bytes": MAX_CLIPBOARD_BYTES, "path": str(path)}
    text = raw.decode("utf-8", errors="replace")
    encoded_len = len(text.encode("utf-8"))
    if encoded_len > MAX_CLIPBOARD_BYTES:
        return {
            "ok": False,
            "error": "CLIPBOARD_TOO_LARGE",
            "bytes": encoded_len,
            "max_bytes": MAX_CLIPBOARD_BYTES,
            "path": str(path),
        }
    return {
        "ok": True,
        "has_text": bool(text),
        "text": text,
        "path": str(path),
        "bytes": encoded_len,
    }


def handoff_write_for_codex(branch: str, summary: str) -> dict[str, Any]:
    """Write secret-scrubbed HANDOFF.md for Codex/Astra read-only review."""
    raw_branch = str(branch or "").strip() or "unknown"
    raw_summary = str(summary or "").strip()
    now = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    rendered = (
        "# Casio Handoff for Codex / Astra Review\n\n"
        f"- **Branch:** `{raw_branch}`\n"
        f"- **Updated:** `{now}`\n\n"
        "## Summary\n"
        f"{raw_summary}\n"
    )
    clean_doc, secret_report = _scrub(rendered)
    clean_branch, _ = _scrub(raw_branch)
    path = get_handoffs_dir() / "HANDOFF.md"
    _atomic_write_text(path, clean_doc)
    result: dict[str, Any] = {
        "ok": True,
        "branch": clean_branch,
        "path": str(path),
        "updated_at": now,
    }
    if secret_report.get("secret_blocked"):
        result["warning_code"] = "SECRET_BLOCKED"
        result["redacted_count"] = secret_report["redacted_count"]
        result["redacted_labels"] = secret_report["redacted_labels"]
    return result


def _load_task_queue() -> dict[str, Any]:
    qpath = get_task_queue_path()
    if not qpath.is_file():
        return {"version": 1, "tasks": []}
    data = json.loads(qpath.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("TASK_QUEUE_CORRUPT: expected JSON object")
    return data


# Compatibility helpers for existing callers.
def read_active_context() -> dict[str, Any]:
    mem = memory_read("active")
    now = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    try:
        queue_data = _load_task_queue()
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return {
            "ok": False,
            "error": "TASK_QUEUE_CORRUPT",
            "detail": str(exc),
            "active_context": "",
            "task_queue": {},
            "updated_at": now,
        }
    if not mem.get("ok"):
        return {
            **mem,
            "active_context": "",
            "task_queue": queue_data,
            "updated_at": now,
        }
    return {
        "ok": True,
        "context_dir": str(get_memory_dir()),
        "active_context_path": mem["path"],
        "active_context": mem["content"],
        "content": mem["content"],
        "task_queue": queue_data,
        "updated_at": now,
    }


def update_active_context(
    summary: str,
    next_steps: list[str] | str = "",
    status: str = "active",
    active_task: str = "",
    blockers: list[str] | str = "",
) -> dict[str, Any]:
    if isinstance(next_steps, str):
        steps_list = [s.strip() for s in next_steps.splitlines() if s.strip()]
    else:
        steps_list = [str(s).strip() for s in next_steps if str(s).strip()]

    if isinstance(blockers, str):
        blockers_list = [b.strip() for b in blockers.splitlines() if b.strip()]
    else:
        blockers_list = [str(b).strip() for b in blockers if str(b).strip()]

    parts = [f"[{status.strip() or 'active'}]"]
    if active_task.strip():
        parts.append(active_task.strip())
    if summary.strip():
        parts.append(summary.strip())
    if steps_list:
        parts.append("Next steps: " + "; ".join(steps_list))
    if blockers_list:
        parts.append("Blockers: " + "; ".join(blockers_list))

    mem_res = memory_append("active", " | ".join(parts))

    now = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    queue_data = _load_task_queue()
    queue_data["updated"] = now
    queue_data["status"] = status.strip() or "active"
    if active_task.strip():
        queue_data["active_task"] = active_task.strip()
    elif summary.strip():
        queue_data["active_task"] = summary.strip().splitlines()[0][:120]
    queue_data["last_summary"] = summary.strip()[:400]
    queue_data["next_steps"] = steps_list
    queue_data["blockers"] = blockers_list

    clean_queue, q_report = security_policy.sanitize_value(queue_data)
    _atomic_write_text(get_task_queue_path(), json.dumps(clean_queue, indent=2))
    if q_report.get("secret_blocked"):
        mem_res["warning_code"] = "SECRET_BLOCKED"
    mem_res["task_queue_path"] = str(get_task_queue_path())
    return mem_res


def switch_project_context(project_name: str) -> dict[str, Any]:
    return memory_append("short_term", f"Switched project context to: {project_name}")


def read_skydive_state() -> dict[str, Any]:
    path = get_memory_dir() / "casio_state.json"
    if not path.is_file():
        return {"state": "IDLE", "muted": False, "last_message": ""}
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("STATE_FILE_CORRUPT: expected JSON object")
    return data


def _scrub_state_dict(data: dict[str, Any]) -> dict[str, Any]:
    sanitized, _ = security_policy.sanitize_value(data)
    return sanitized if isinstance(sanitized, dict) else {}


def write_skydive_state(
    state: str,
    muted: bool | None = None,
    last_message: str | None = None,
    active_task: str | None = None,
) -> dict[str, Any]:
    cur = read_skydive_state()
    cur["state"] = str(state or "IDLE").strip().upper()
    cur["updated"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    if muted is not None:
        cur["muted"] = bool(muted)
    if last_message is not None:
        cur["last_message"] = str(last_message)[:240]
    if active_task is not None:
        cur["active_task"] = str(active_task)[:140]
    sanitized = _scrub_state_dict(cur)
    path = get_memory_dir() / "casio_state.json"
    _atomic_write_text(path, json.dumps(sanitized, indent=2))
    return sanitized
