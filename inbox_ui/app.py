#!/usr/bin/env python3
"""Standalone read-only companion web UI for Casio for Windows voice_inbox.jsonl.

Uses Python 3.13 standard library only. Never modifies, consumes, or executes
commands from the source inbox file.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import html
import json
import math
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

APP_DIR = Path(__file__).resolve().parent
DEMO_INBOX_PATH = APP_DIR / "demo_inbox.jsonl"
DEFAULT_DEMO_DB_PATH = APP_DIR / "demo_state.sqlite3"
DEFAULT_PORT = 8791
MAX_INBOX_BYTES = 50 * 1024 * 1024  # 50 MiB safety cap
MAX_BODY_BYTES = 16 * 1024  # 16 KiB POST body cap
MAX_SNIPPET_CHARS = 240
MIN_TS_SECONDS = -62135596800.0  # 0001-01-01T00:00:00Z
MAX_TS_SECONDS = 253402300799.0  # 9999-12-31T23:59:59Z

ITEM_ID_RE = re.compile(r"^[0-9a-f]{32}$")
BIDI_CONTROL_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c]")
UNSAFE_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

VALID_FILTERS = {"all", "pending", "reviewed", "issues"}
VALID_SORTS = {"newest", "oldest", "file"}


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant: {token}")


def _is_valid_number(value: Any) -> bool:
    if isinstance(value, bool):
        return False
    if not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def _format_iso_utc(ts: float | None) -> str | None:
    if ts is None:
        return None
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat().replace("+00:00", "Z")
    except (OSError, OverflowError, ValueError):
        return None


def _sanitize_snippet(text: str, limit: int = MAX_SNIPPET_CHARS) -> str:
    cleaned = UNSAFE_CONTROL_RE.sub(lambda m: f"\\x{ord(m.group(0)):02x}", text)
    cleaned = BIDI_CONTROL_RE.sub(lambda m: f"\\u{ord(m.group(0)):04x}", cleaned)
    if len(cleaned) > limit:
        return cleaned[:limit] + "…"
    return cleaned


def _sanitize_command_display(text: str) -> tuple[str, bool]:
    has_special = False
    if UNSAFE_CONTROL_RE.search(text):
        has_special = True
        text = UNSAFE_CONTROL_RE.sub(lambda m: f"\\x{ord(m.group(0)):02x}", text)
    if BIDI_CONTROL_RE.search(text):
        has_special = True
        text = BIDI_CONTROL_RE.sub(lambda m: f"\\u{ord(m.group(0)):04x}", text)
    return text, has_special


def _canonical_field_token(obj: dict[str, Any], key: str) -> str:
    if key not in obj:
        return "<missing>"
    return json.dumps(obj[key], ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _compute_item_id(base_key: str, occurrence_zero_based: int) -> str:
    payload = f"casio-inbox-v1\x00{base_key}\x00{occurrence_zero_based}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


def _make_base_key(obj: dict[str, Any]) -> str:
    return "\x1f".join(
        (
            _canonical_field_token(obj, "ts"),
            _canonical_field_token(obj, "command"),
            _canonical_field_token(obj, "status"),
        )
    )


@dataclass
class ParseResult:
    ok: bool
    items: list[dict[str, Any]]
    issues: list[dict[str, Any]]
    error: str | None = None
    error_message: str | None = None
    file_size: int = 0
    file_mtime: float | None = None
    line_count: int = 0
    duplicate_records: int = 0


def read_inbox_file(inbox_path: Path) -> ParseResult:
    """Read and parse voice_inbox.jsonl strictly read-only.

    Never creates, modifies, truncates, or locks the source file for writing.
    """
    try:
        st = inbox_path.stat()
    except FileNotFoundError:
        return ParseResult(
            ok=False,
            items=[],
            issues=[],
            error="inbox_missing",
            error_message=f"Inbox file not found: {inbox_path.name}",
        )
    except PermissionError:
        return ParseResult(
            ok=False,
            items=[],
            issues=[],
            error="inbox_unreadable",
            error_message=f"Permission denied reading inbox file: {inbox_path.name}",
        )
    except OSError as exc:
        return ParseResult(
            ok=False,
            items=[],
            issues=[],
            error="inbox_io_error",
            error_message=f"Could not access inbox file ({exc.__class__.__name__}).",
        )

    if not inbox_path.is_file():
        return ParseResult(
            ok=False,
            items=[],
            issues=[],
            error="inbox_not_file",
            error_message=f"Inbox path is not a regular file: {inbox_path.name}",
        )

    if st.st_size > MAX_INBOX_BYTES:
        return ParseResult(
            ok=False,
            items=[],
            issues=[],
            error="inbox_too_large",
            error_message=(
                f"Inbox file exceeds the {MAX_INBOX_BYTES // (1024 * 1024)} MiB safety limit."
            ),
            file_size=st.st_size,
            file_mtime=st.st_mtime,
        )

    try:
        with inbox_path.open("rb") as fh:
            raw_bytes = fh.read(MAX_INBOX_BYTES + 1)
    except PermissionError:
        return ParseResult(
            ok=False,
            items=[],
            issues=[],
            error="inbox_unreadable",
            error_message=f"Permission denied reading inbox file: {inbox_path.name}",
        )
    except OSError as exc:
        return ParseResult(
            ok=False,
            items=[],
            issues=[],
            error="inbox_io_error",
            error_message=f"Could not read inbox file ({exc.__class__.__name__}).",
        )

    if len(raw_bytes) > MAX_INBOX_BYTES:
        return ParseResult(
            ok=False,
            items=[],
            issues=[],
            error="inbox_too_large",
            error_message=(
                f"Inbox file exceeds the {MAX_INBOX_BYTES // (1024 * 1024)} MiB safety limit."
            ),
            file_size=len(raw_bytes),
            file_mtime=st.st_mtime,
        )

    raw_lines = raw_bytes.split(b"\n")
    if raw_lines and raw_lines[-1] == b"":
        raw_lines.pop()
    items: list[dict[str, Any]] = []
    issues: list[dict[str, Any]] = []
    occurrence_counts: dict[str, int] = {}

    for line_no, raw_line in enumerate(raw_lines, start=1):
        if raw_line.endswith(b"\r"):
            raw_line = raw_line[:-1]
        # Strip UTF-8 BOM if present on the first line.
        if line_no == 1 and raw_line.startswith(b"\xef\xbb\xbf"):
            raw_line = raw_line[3:]

        if not raw_line.strip():
            continue

        try:
            text = raw_line.decode("utf-8")
        except UnicodeDecodeError:
            fallback = raw_line.decode("utf-8", errors="replace")
            issues.append(
                {
                    "line": line_no,
                    "reason": "invalid_utf8",
                    "label": "Invalid UTF-8 bytes",
                    "snippet": _sanitize_snippet(fallback),
                }
            )
            continue

        if not text.strip():
            continue

        try:
            parsed = json.loads(text, parse_constant=_reject_json_constant)
        except (json.JSONDecodeError, ValueError) as exc:
            reason_msg = getattr(exc, "msg", str(exc))
            issues.append(
                {
                    "line": line_no,
                    "reason": "malformed_json",
                    "label": f"Malformed JSON ({reason_msg})",
                    "snippet": _sanitize_snippet(text),
                }
            )
            continue

        if not isinstance(parsed, dict):
            issues.append(
                {
                    "line": line_no,
                    "reason": "not_object",
                    "label": f"Expected JSON object, got {type(parsed).__name__}",
                    "snippet": _sanitize_snippet(text),
                }
            )
            continue

        has_known_key = any(k in parsed for k in ("ts", "command", "status"))
        if not has_known_key:
            issues.append(
                {
                    "line": line_no,
                    "reason": "missing_fields",
                    "label": "Object missing ts, command, and status fields",
                    "snippet": _sanitize_snippet(text),
                }
            )
            continue

        warnings: list[str] = []

        # Timestamp handling
        ts_val: float | None = None
        ts_iso: str | None = None
        if "ts" not in parsed or parsed["ts"] is None:
            warnings.append("missing_ts")
        elif _is_valid_number(parsed["ts"]):
            try:
                candidate = float(parsed["ts"])
            except OverflowError:
                candidate = None
            if candidate is not None and MIN_TS_SECONDS <= candidate <= MAX_TS_SECONDS:
                ts_val = candidate
                ts_iso = _format_iso_utc(candidate)
                if ts_iso is None:
                    ts_val = None
                    warnings.append("invalid_ts")
            else:
                warnings.append("invalid_ts")
        else:
            warnings.append("invalid_ts")

        # Command handling
        command_text = ""
        has_special_chars = False
        if "command" not in parsed or parsed["command"] is None:
            warnings.append("missing_command")
        elif not isinstance(parsed["command"], str):
            warnings.append("invalid_command")
            command_text, has_special_chars = _sanitize_command_display(
                json.dumps(parsed["command"], ensure_ascii=False)
            )
        else:
            raw_cmd = parsed["command"]
            if not raw_cmd.strip():
                warnings.append("empty_command")
            command_text, has_special_chars = _sanitize_command_display(raw_cmd)

        if has_special_chars:
            warnings.append("special_chars")

        # Source status handling
        source_status: str | None = None
        if "status" not in parsed or parsed["status"] is None:
            warnings.append("missing_status")
        elif not isinstance(parsed["status"], str):
            warnings.append("invalid_status")
            source_status = _sanitize_snippet(str(parsed["status"]), limit=48)
        elif not parsed["status"].strip():
            warnings.append("empty_status")
        else:
            source_status, status_special = _sanitize_command_display(parsed["status"].strip())
            if status_special:
                warnings.append("special_chars")

        try:
            base_key = _make_base_key(parsed)
            occ = occurrence_counts.get(base_key, 0)
            item_id = _compute_item_id(base_key, occ)
        except UnicodeEncodeError:
            issues.append(
                {
                    "line": line_no,
                    "reason": "invalid_unicode",
                    "label": "Invalid Unicode (lone surrogate)",
                    "snippet": _sanitize_snippet(text),
                }
            )
            continue
        occurrence_counts[base_key] = occ + 1

        items.append(
            {
                "id": item_id,
                "_base_key": base_key,
                "line": line_no,
                "ts": ts_val,
                "ts_iso": ts_iso,
                "command": command_text,
                "source_status": source_status,
                "occurrence": occ + 1,
                "duplicate_count": 1,
                "warnings": warnings,
                "reviewed": False,
                "reviewed_at": None,
                "reviewed_at_iso": None,
            }
        )

    duplicate_records = 0
    for item in items:
        total = occurrence_counts[item.pop("_base_key")]
        item["duplicate_count"] = total
        if total > 1 and item["occurrence"] > 1:
            duplicate_records += 1

    return ParseResult(
        ok=True,
        items=items,
        issues=issues,
        file_size=len(raw_bytes),
        file_mtime=st.st_mtime,
        line_count=len(raw_lines),
        duplicate_records=duplicate_records,
    )


class ReviewStore:
    """Thread-safe local SQLite store tracking reviewed item identities."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), timeout=5.0, check_same_thread=False)
        self._conn.execute("PRAGMA busy_timeout = 5000")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS reviews (
                item_id TEXT PRIMARY KEY,
                reviewed_at REAL NOT NULL
            )
            """
        )
        self._conn.commit()

    def get_all(self) -> dict[str, float]:
        with self._lock:
            rows = self._conn.execute("SELECT item_id, reviewed_at FROM reviews").fetchall()
        return {row[0]: float(row[1]) for row in rows}

    def mark_reviewed(self, item_id: str, reviewed_at: float | None = None) -> float:
        ts = time.time() if reviewed_at is None else float(reviewed_at)
        with self._lock:
            self._conn.execute(
                "INSERT OR IGNORE INTO reviews (item_id, reviewed_at) VALUES (?, ?)",
                (item_id, ts),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT reviewed_at FROM reviews WHERE item_id = ?", (item_id,)
            ).fetchone()
        return float(row[0]) if row else ts

    def unmark_reviewed(self, item_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM reviews WHERE item_id = ?", (item_id,))
            self._conn.commit()
            return cur.rowcount > 0

    def has(self, item_id: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM reviews WHERE item_id = ?", (item_id,)
            ).fetchone()
        return row is not None

    def close(self) -> None:
        with self._lock:
            self._conn.close()


def _item_matches_query(item: dict[str, Any], query_lower: str) -> bool:
    if not query_lower:
        return True
    haystacks = [
        item["command"],
        item["source_status"] or "",
        item["ts_iso"] or "",
        item["id"],
        f"line {item['line']}",
        f"#{item['line']}",
        " ".join(item["warnings"]),
    ]
    return any(query_lower in h.lower() for h in haystacks)


def _issue_matches_query(issue: dict[str, Any], query_lower: str) -> bool:
    if not query_lower:
        return True
    haystacks = [
        issue["label"],
        issue["reason"],
        issue["snippet"],
        f"line {issue['line']}",
        f"#{issue['line']}",
    ]
    return any(query_lower in h.lower() for h in haystacks)


def _sort_items(items: list[dict[str, Any]], sort_mode: str) -> list[dict[str, Any]]:
    if sort_mode == "oldest":
        return sorted(
            items,
            key=lambda x: (x["ts"] is None, x["ts"] if x["ts"] is not None else 0.0, x["line"]),
        )
    if sort_mode == "file":
        return sorted(items, key=lambda x: x["line"])
    # Default: newest first, missing timestamps last, ties broken by later line first.
    return sorted(
        items,
        key=lambda x: (
            x["ts"] is None,
            -(x["ts"] if x["ts"] is not None else 0.0),
            -x["line"],
        ),
    )


def build_inbox_payload(
    inbox_path: Path,
    store: ReviewStore,
    mode: str,
    filter_name: str = "all",
    query: str = "",
    sort_mode: str = "newest",
) -> dict[str, Any]:
    if filter_name not in VALID_FILTERS:
        filter_name = "all"
    if sort_mode not in VALID_SORTS:
        sort_mode = "newest"
    query_trimmed = query.strip()[:200]
    query_lower = query_trimmed.lower()

    parsed = read_inbox_file(inbox_path)
    reviews = store.get_all()

    pending_count = 0
    reviewed_count = 0
    duplicate_groups_items = 0
    missing_data_count = 0

    for item in parsed.items:
        reviewed_at = reviews.get(item["id"])
        if reviewed_at is not None:
            item["reviewed"] = True
            item["reviewed_at"] = reviewed_at
            item["reviewed_at_iso"] = _format_iso_utc(reviewed_at)
            reviewed_count += 1
        else:
            pending_count += 1
        if item["duplicate_count"] > 1:
            duplicate_groups_items += 1
        if any(w != "special_chars" for w in item["warnings"]):
            missing_data_count += 1

    if filter_name == "pending":
        filtered_items = [i for i in parsed.items if not i["reviewed"]]
    elif filter_name == "reviewed":
        filtered_items = [i for i in parsed.items if i["reviewed"]]
    elif filter_name == "issues":
        filtered_items = []
    else:
        filtered_items = list(parsed.items)

    if query_lower:
        filtered_items = [i for i in filtered_items if _item_matches_query(i, query_lower)]
        filtered_issues = [iss for iss in parsed.issues if _issue_matches_query(iss, query_lower)]
    else:
        filtered_issues = list(parsed.issues)

    filtered_items = _sort_items(filtered_items, sort_mode)

    now_ts = time.time()
    return {
        "ok": parsed.ok,
        "mode": mode,
        "source_name": inbox_path.name,
        "error": parsed.error,
        "error_message": parsed.error_message,
        "refreshed_at": now_ts,
        "refreshed_at_iso": _format_iso_utc(now_ts),
        "file_size": parsed.file_size,
        "file_mtime_iso": _format_iso_utc(parsed.file_mtime),
        "line_count": parsed.line_count,
        "counts": {
            "total": len(parsed.items),
            "pending": pending_count,
            "reviewed": reviewed_count,
            "issues": len(parsed.issues),
            "duplicates": parsed.duplicate_records,
            "duplicate_items": duplicate_groups_items,
            "missing_data": missing_data_count,
        },
        "query": query_trimmed,
        "filter": filter_name,
        "sort": sort_mode,
        "items": filtered_items,
        "issues": filtered_issues,
    }


HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="csrf-token" content="__CSRF_TOKEN__">
  <meta name="color-scheme" content="light dark">
  <title>Casio Inbox</title>
  <link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%230F5C6E'/%3E%3Cpath d='M8 16h3l2.5-6 4 12 2.5-6H24' fill='none' stroke='%23FFFFFF' stroke-width='2.4' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E">
  <style nonce="__NONCE__">
    :root {
      --bg: #f6f6f3;
      --surface: #ffffff;
      --surface-subtle: #efefe9;
      --surface-hover: #fafaf7;
      --border: #e2e2db;
      --border-strong: #c8c8be;
      --text: #171714;
      --text-secondary: #565650;
      --text-muted: #76766e;
      --accent: #0f5c6e;
      --accent-hover: #0b4a58;
      --accent-soft: #e6f2f5;
      --accent-text: #ffffff;
      --pending: #9a5b13;
      --pending-dot: #d9822b;
      --pending-soft: #fdf3e3;
      --pending-border: #efd3a8;
      --reviewed: #1b6540;
      --reviewed-dot: #2a8c5b;
      --reviewed-soft: #e8f5ee;
      --reviewed-border: #b8dfc9;
      --issue: #9e2a2b;
      --issue-dot: #c93b3b;
      --issue-soft: #fceaea;
      --issue-border: #ecc1c1;
      --focus-ring: #0f5c6e;
      --shadow-sm: 0 1px 2px rgba(23, 23, 20, 0.04);
      --shadow-md: 0 8px 24px rgba(23, 23, 20, 0.12);
      --radius-sm: 6px;
      --radius-md: 10px;
      --radius-lg: 12px;
      --font-sans: "Segoe UI Variable", "Segoe UI", system-ui, -apple-system, sans-serif;
      --font-mono: "Cascadia Mono", ui-monospace, SFMono-Regular, Consolas, monospace;
    }

    @media (prefers-color-scheme: dark) {
      :root:not([data-theme="light"]) {
        --bg: #111315;
        --surface: #181b1f;
        --surface-subtle: #20242a;
        --surface-hover: #1d2126;
        --border: #2a2f37;
        --border-strong: #3d4450;
        --text: #ededeb;
        --text-secondary: #a8adb5;
        --text-muted: #7f858f;
        --accent: #53b8cc;
        --accent-hover: #6cc7d9;
        --accent-soft: #143038;
        --accent-text: #0c1417;
        --pending: #f0b15a;
        --pending-dot: #e09634;
        --pending-soft: #2a2114;
        --pending-border: #553f1e;
        --reviewed: #68cb94;
        --reviewed-dot: #3ea56e;
        --reviewed-soft: #14281e;
        --reviewed-border: #244f39;
        --issue: #f08586;
        --issue-dot: #df5b5c;
        --issue-soft: #2d1818;
        --issue-border: #5a2b2b;
        --focus-ring: #53b8cc;
        --shadow-sm: 0 1px 2px rgba(0, 0, 0, 0.35);
        --shadow-md: 0 12px 32px rgba(0, 0, 0, 0.55);
      }
    }

    :root[data-theme="dark"] {
      --bg: #111315;
      --surface: #181b1f;
      --surface-subtle: #20242a;
      --surface-hover: #1d2126;
      --border: #2a2f37;
      --border-strong: #3d4450;
      --text: #ededeb;
      --text-secondary: #a8adb5;
      --text-muted: #7f858f;
      --accent: #53b8cc;
      --accent-hover: #6cc7d9;
      --accent-soft: #143038;
      --accent-text: #0c1417;
      --pending: #f0b15a;
      --pending-dot: #e09634;
      --pending-soft: #2a2114;
      --pending-border: #553f1e;
      --reviewed: #68cb94;
      --reviewed-dot: #3ea56e;
      --reviewed-soft: #14281e;
      --reviewed-border: #244f39;
      --issue: #f08586;
      --issue-dot: #df5b5c;
      --issue-soft: #2d1818;
      --issue-border: #5a2b2b;
      --focus-ring: #53b8cc;
      --shadow-sm: 0 1px 2px rgba(0, 0, 0, 0.35);
      --shadow-md: 0 12px 32px rgba(0, 0, 0, 0.55);
    }

    *, *::before, *::after { box-sizing: border-box; }

    html, body {
      margin: 0;
      padding: 0;
      background: var(--bg);
      color: var(--text);
      font-family: var(--font-sans);
      font-size: 14px;
      line-height: 1.45;
      -webkit-font-smoothing: antialiased;
    }

    .skip-link {
      position: absolute;
      left: -9999px;
      top: 8px;
      background: var(--accent);
      color: var(--accent-text);
      padding: 8px 14px;
      border-radius: var(--radius-sm);
      font-weight: 600;
      z-index: 100;
      text-decoration: none;
    }
    .skip-link:focus { left: 12px; }

    :focus-visible {
      outline: 2px solid var(--focus-ring);
      outline-offset: 2px;
    }

    .shell {
      max-width: 980px;
      margin: 0 auto;
      padding: 20px 20px 48px;
    }

    /* Header */
    .header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      padding-bottom: 18px;
      border-bottom: 1px solid var(--border);
      flex-wrap: wrap;
    }

    .brand {
      display: flex;
      align-items: center;
      gap: 12px;
      min-width: 0;
    }

    .brand-mark {
      width: 36px;
      height: 36px;
      flex-shrink: 0;
      border-radius: 9px;
      background: var(--accent);
      display: grid;
      place-items: center;
      color: var(--accent-text);
      box-shadow: var(--shadow-sm);
    }

    .brand-text h1 {
      margin: 0;
      font-size: 18px;
      font-weight: 650;
      letter-spacing: -0.02em;
      line-height: 1.2;
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
    }

    .brand-sub {
      margin: 2px 0 0;
      font-size: 12.5px;
      color: var(--text-secondary);
    }

    .pill {
      display: inline-flex;
      align-items: center;
      gap: 5px;
      font-size: 11px;
      font-weight: 600;
      letter-spacing: 0.02em;
      padding: 2px 7px;
      border-radius: 999px;
      border: 1px solid var(--border);
      background: var(--surface-subtle);
      color: var(--text-secondary);
      white-space: nowrap;
      line-height: 1.4;
    }
    .pill-demo {
      background: var(--accent-soft);
      border-color: transparent;
      color: var(--accent);
      text-transform: uppercase;
    }
    .pill-readonly {
      text-transform: uppercase;
      font-size: 10.5px;
    }
    .pill-pending {
      background: var(--pending-soft);
      border-color: var(--pending-border);
      color: var(--pending);
    }
    .pill-reviewed {
      background: var(--reviewed-soft);
      border-color: var(--reviewed-border);
      color: var(--reviewed);
    }
    .pill-issue {
      background: var(--issue-soft);
      border-color: var(--issue-border);
      color: var(--issue);
    }
    .pill-mono {
      font-family: var(--font-mono);
      font-weight: 500;
      font-size: 11px;
      letter-spacing: 0;
    }

    .header-actions {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
    }

    button, select, input {
      font-family: inherit;
      font-size: inherit;
      color: inherit;
    }

    .btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
      height: 34px;
      padding: 0 12px;
      border-radius: var(--radius-sm);
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--text);
      font-size: 13px;
      font-weight: 550;
      cursor: pointer;
      transition: background 120ms ease, border-color 120ms ease, color 120ms ease;
      white-space: nowrap;
      box-shadow: var(--shadow-sm);
    }
    .btn:hover:not(:disabled) {
      background: var(--surface-subtle);
      border-color: var(--border-strong);
    }
    .btn:disabled {
      opacity: 0.55;
      cursor: not-allowed;
    }
    .btn-icon {
      width: 34px;
      padding: 0;
    }
    .btn-primary {
      background: var(--accent);
      border-color: var(--accent);
      color: var(--accent-text);
    }
    .btn-primary:hover:not(:disabled) {
      background: var(--accent-hover);
      border-color: var(--accent-hover);
    }
    .btn-toggle[aria-pressed="true"] {
      background: var(--accent-soft);
      border-color: var(--accent);
      color: var(--accent);
    }
    .btn-sm {
      height: 30px;
      padding: 0 10px;
      font-size: 12.5px;
    }
    .btn-review {
      border-color: var(--border-strong);
    }
    .btn-review:hover:not(:disabled) {
      background: var(--reviewed-soft);
      border-color: var(--reviewed-border);
      color: var(--reviewed);
    }
    .btn-undo {
      background: transparent;
      box-shadow: none;
      color: var(--text-secondary);
    }
    .btn-undo:hover:not(:disabled) {
      background: var(--pending-soft);
      border-color: var(--pending-border);
      color: var(--pending);
    }

    kbd {
      display: inline-block;
      padding: 1px 5px;
      font-family: var(--font-mono);
      font-size: 10.5px;
      line-height: 1.4;
      color: var(--text-muted);
      background: var(--surface-subtle);
      border: 1px solid var(--border);
      border-radius: 4px;
    }

    /* Stats */
    .stats {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 10px;
      margin: 18px 0 16px;
    }

    .stat-card {
      text-align: left;
      display: flex;
      flex-direction: column;
      gap: 4px;
      padding: 13px 14px;
      border-radius: var(--radius-md);
      border: 1px solid var(--border);
      background: var(--surface);
      cursor: pointer;
      transition: border-color 120ms ease, background 120ms ease, transform 80ms ease;
      box-shadow: var(--shadow-sm);
    }
    .stat-card:hover {
      border-color: var(--border-strong);
      background: var(--surface-hover);
    }
    .stat-card[aria-pressed="true"] {
      border-color: var(--accent);
      box-shadow: 0 0 0 1px var(--accent);
    }

    .stat-label {
      display: flex;
      align-items: center;
      gap: 7px;
      font-size: 12px;
      font-weight: 550;
      color: var(--text-secondary);
    }

    .dot {
      width: 8px;
      height: 8px;
      border-radius: 50%;
      flex-shrink: 0;
    }
    .dot-pending { background: var(--pending-dot); }
    .dot-reviewed { background: var(--reviewed-dot); }
    .dot-total { background: var(--accent); }
    .dot-issue { background: var(--issue-dot); }
    .dot-muted { background: var(--border-strong); }

    .stat-value {
      font-size: 26px;
      font-weight: 680;
      letter-spacing: -0.025em;
      line-height: 1.1;
      font-variant-numeric: tabular-nums;
      color: var(--text);
    }

    .stat-hint {
      font-size: 11.5px;
      color: var(--text-muted);
      font-variant-numeric: tabular-nums;
    }

    /* Alert banners */
    .banner {
      display: flex;
      align-items: flex-start;
      justify-content: space-between;
      gap: 12px;
      padding: 11px 14px;
      border-radius: var(--radius-md);
      border: 1px solid var(--issue-border);
      background: var(--issue-soft);
      color: var(--issue);
      margin-bottom: 14px;
      font-size: 13px;
    }
    .banner-warn {
      border-color: var(--pending-border);
      background: var(--pending-soft);
      color: var(--pending);
    }
    .banner strong { font-weight: 650; }
    .banner-body { min-width: 0; flex: 1; }
    .banner-title { font-weight: 650; }
    .banner-sub { opacity: 0.92; margin-top: 1px; font-size: 12.5px; }

    /* Toolbar */
    .toolbar {
      display: flex;
      align-items: center;
      gap: 10px;
      margin-bottom: 14px;
      flex-wrap: wrap;
    }

    .tabs {
      display: inline-flex;
      padding: 3px;
      border-radius: var(--radius-sm);
      border: 1px solid var(--border);
      background: var(--surface-subtle);
      gap: 2px;
    }

    .tab {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      height: 28px;
      padding: 0 11px;
      border-radius: 5px;
      border: 1px solid transparent;
      background: transparent;
      color: var(--text-secondary);
      font-size: 12.5px;
      font-weight: 550;
      cursor: pointer;
      white-space: nowrap;
    }
    .tab:hover { color: var(--text); }
    .tab[aria-selected="true"] {
      background: var(--surface);
      border-color: var(--border);
      color: var(--text);
      box-shadow: var(--shadow-sm);
    }
    .tab-count {
      font-size: 11px;
      font-variant-numeric: tabular-nums;
      color: var(--text-muted);
      font-weight: 600;
    }
    .tab[aria-selected="true"] .tab-count {
      color: var(--accent);
    }

    .search-wrap {
      position: relative;
      flex: 1;
      min-width: 190px;
    }
    .search-icon {
      position: absolute;
      left: 10px;
      top: 50%;
      transform: translateY(-50%);
      color: var(--text-muted);
      pointer-events: none;
      display: flex;
    }
    .search-input {
      width: 100%;
      height: 36px;
      padding: 0 34px 0 32px;
      border-radius: var(--radius-sm);
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--text);
      font-size: 13px;
      box-shadow: var(--shadow-sm);
    }
    .search-input::placeholder { color: var(--text-muted); }
    .search-input:hover { border-color: var(--border-strong); }
    .search-clear {
      position: absolute;
      right: 6px;
      top: 50%;
      transform: translateY(-50%);
      width: 24px;
      height: 24px;
      border-radius: 4px;
      border: none;
      background: transparent;
      color: var(--text-muted);
      cursor: pointer;
      display: grid;
      place-items: center;
    }
    .search-clear:hover {
      background: var(--surface-subtle);
      color: var(--text);
    }

    .sort-select {
      height: 36px;
      padding: 0 10px;
      border-radius: var(--radius-sm);
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--text);
      font-size: 12.5px;
      font-weight: 550;
      cursor: pointer;
      box-shadow: var(--shadow-sm);
    }
    .sort-select:hover { border-color: var(--border-strong); }

    /* Inbox list */
    .list {
      display: flex;
      flex-direction: column;
      gap: 8px;
      list-style: none;
      margin: 0;
      padding: 0;
    }

    .row {
      display: flex;
      align-items: flex-start;
      gap: 12px;
      padding: 14px 16px;
      border-radius: var(--radius-md);
      border: 1px solid var(--border);
      border-left: 3px solid var(--pending-dot);
      background: var(--surface);
      box-shadow: var(--shadow-sm);
      transition: border-color 120ms ease, background 120ms ease;
    }
    .row:hover {
      border-color: var(--border-strong);
      border-left-color: var(--pending-dot);
      background: var(--surface-hover);
    }
    .row.is-reviewed {
      border-left-color: var(--reviewed-dot);
      background: var(--surface);
    }
    .row.is-reviewed:hover {
      border-left-color: var(--reviewed-dot);
      background: var(--surface-hover);
    }
    .row.is-issue {
      border-left-color: var(--issue-dot);
    }
    .row.is-selected {
      box-shadow: 0 0 0 2px var(--focus-ring);
      border-color: var(--focus-ring);
    }

    .row-main {
      flex: 1;
      min-width: 0;
    }

    .row-command {
      margin: 0;
      font-size: 14.5px;
      font-weight: 550;
      line-height: 1.45;
      color: var(--text);
      overflow-wrap: anywhere;
      white-space: pre-wrap;
    }
    .row.is-reviewed .row-command {
      color: var(--text-secondary);
    }
    .row-command-missing {
      color: var(--text-muted);
      font-style: italic;
      font-weight: 450;
    }

    .row-meta {
      display: flex;
      align-items: center;
      flex-wrap: wrap;
      gap: 6px 8px;
      margin-top: 8px;
      font-size: 12px;
      color: var(--text-muted);
      font-variant-numeric: tabular-nums;
    }

    .meta-time {
      color: var(--text-secondary);
      font-weight: 500;
    }

    .row-actions {
      display: flex;
      align-items: center;
      gap: 6px;
      flex-shrink: 0;
      padding-top: 1px;
    }

    .issue-snippet {
      margin: 8px 0 0;
      padding: 8px 10px;
      border-radius: var(--radius-sm);
      background: var(--surface-subtle);
      border: 1px solid var(--border);
      font-family: var(--font-mono);
      font-size: 12px;
      color: var(--text-secondary);
      overflow-wrap: anywhere;
      white-space: pre-wrap;
    }

    /* Empty state */
    .empty {
      padding: 46px 24px;
      text-align: center;
      border-radius: var(--radius-lg);
      border: 1px dashed var(--border-strong);
      background: var(--surface);
    }
    .empty-icon {
      width: 42px;
      height: 42px;
      margin: 0 auto 12px;
      border-radius: 50%;
      background: var(--surface-subtle);
      color: var(--text-muted);
      display: grid;
      place-items: center;
    }
    .empty-icon.ok {
      background: var(--reviewed-soft);
      color: var(--reviewed);
    }
    .empty-icon.err {
      background: var(--issue-soft);
      color: var(--issue);
    }
    .empty h2 {
      margin: 0 0 4px;
      font-size: 15px;
      font-weight: 650;
    }
    .empty p {
      margin: 0 auto 14px;
      max-width: 420px;
      font-size: 13px;
      color: var(--text-secondary);
    }

    /* Footer */
    .footer {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
      margin-top: 20px;
      padding-top: 14px;
      border-top: 1px solid var(--border);
      font-size: 12px;
      color: var(--text-muted);
      font-variant-numeric: tabular-nums;
    }
    .footer-hints {
      display: flex;
      align-items: center;
      gap: 10px;
      flex-wrap: wrap;
    }
    .hint-pair {
      display: inline-flex;
      align-items: center;
      gap: 4px;
    }

    /* Toast */
    .toast {
      position: fixed;
      right: 20px;
      bottom: 20px;
      display: flex;
      align-items: center;
      gap: 12px;
      max-width: min(420px, calc(100vw - 40px));
      padding: 10px 14px;
      border-radius: var(--radius-md);
      background: var(--text);
      color: var(--surface);
      font-size: 13px;
      box-shadow: var(--shadow-md);
      z-index: 60;
    }
    .toast-btn {
      background: transparent;
      border: 1px solid rgba(255, 255, 255, 0.28);
      color: inherit;
      height: 26px;
      padding: 0 9px;
      border-radius: 5px;
      font-size: 12px;
      font-weight: 600;
      cursor: pointer;
    }
    :root[data-theme="dark"] .toast-btn {
      border-color: rgba(0, 0, 0, 0.25);
    }
    .toast-btn:hover { opacity: 0.85; }

    /* Modal */
    .modal-backdrop {
      position: fixed;
      inset: 0;
      background: rgba(17, 19, 21, 0.48);
      display: grid;
      place-items: center;
      padding: 16px;
      z-index: 80;
    }
    .modal {
      width: 100%;
      max-width: 440px;
      border-radius: var(--radius-lg);
      border: 1px solid var(--border);
      background: var(--surface);
      box-shadow: var(--shadow-md);
      padding: 18px 20px;
    }
    .modal-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      margin-bottom: 12px;
    }
    .modal-head h2 {
      margin: 0;
      font-size: 15.5px;
      font-weight: 650;
    }
    .shortcut-grid {
      display: grid;
      grid-template-columns: auto 1fr;
      gap: 8px 16px;
      align-items: center;
      font-size: 13px;
      color: var(--text-secondary);
    }

    .hidden { display: none !important; }
    .sr-only {
      position: absolute;
      width: 1px;
      height: 1px;
      padding: 0;
      margin: -1px;
      overflow: hidden;
      clip: rect(0, 0, 0, 0);
      white-space: nowrap;
      border: 0;
    }

    .spin {
      animation: spin 0.7s linear infinite;
    }
    @keyframes spin {
      to { transform: rotate(360deg); }
    }

    @media (prefers-reduced-motion: reduce) {
      *, *::before, *::after {
        transition-duration: 0.01ms !important;
        animation-duration: 0.01ms !important;
      }
    }

    @media (max-width: 720px) {
      .shell { padding: 14px 12px 40px; }
      .stats { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      .row { flex-direction: column; gap: 10px; }
      .row-actions { width: 100%; justify-content: flex-end; padding-top: 0; }
      .footer-hints { display: none; }
      .tabs { width: 100%; overflow-x: auto; }
      .tab { flex: 1; justify-content: center; }
    }

    @media (max-width: 420px) {
      .stat-value { font-size: 22px; }
      .header-actions { width: 100%; }
      .header-actions .btn-refresh { flex: 1; }
    }
  </style>
</head>
<body>
  <a href="#main-content" class="skip-link">Skip to inbox</a>
  <div class="shell">
    <header class="header">
      <div class="brand">
        <div class="brand-mark" aria-hidden="true">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M3 12h3.5l2.5-6.5L13 18.5l2.5-6.5H21"/>
          </svg>
        </div>
        <div class="brand-text">
          <h1>
            Casio Inbox
            <span id="mode-pill" class="pill pill-demo">__MODE_LABEL__</span>
            <span class="pill pill-readonly" title="Source inbox file is opened read-only and commands are never executed">Read-only</span>
          </h1>
          <p class="brand-sub">Voice command companion &mdash; review and triage captured entries safely</p>
        </div>
      </div>

      <div class="header-actions">
        <button id="autopoll-btn" class="btn btn-toggle" type="button" aria-pressed="false" title="Toggle auto-refresh every 5 seconds">
          <span id="autopoll-dot" class="dot dot-muted" aria-hidden="true"></span>
          Auto
        </button>
        <button id="refresh-btn" class="btn btn-refresh" type="button" title="Refresh inbox (r)">
          <svg id="refresh-icon" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M21 12a9 9 0 1 1-2.64-6.36"/>
            <polyline points="21 3 21 9 15 9"/>
          </svg>
          Refresh
        </button>
        <button id="shortcuts-btn" class="btn btn-icon" type="button" aria-label="Keyboard shortcuts" title="Keyboard shortcuts (?)">
          <span aria-hidden="true">?</span>
        </button>
        <button id="theme-btn" class="btn btn-icon" type="button" aria-label="Toggle color theme" title="Toggle light/dark theme">
          <svg id="theme-icon" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>
          </svg>
        </button>
      </div>
    </header>

    <main id="main-content">
      <section class="stats" aria-label="Inbox summary">
        <button class="stat-card" type="button" data-filter="pending" aria-pressed="false">
          <span class="stat-label"><span class="dot dot-pending" aria-hidden="true"></span>Pending</span>
          <span id="stat-pending" class="stat-value">&ndash;</span>
          <span id="stat-pending-hint" class="stat-hint">Awaiting review</span>
        </button>
        <button class="stat-card" type="button" data-filter="reviewed" aria-pressed="false">
          <span class="stat-label"><span class="dot dot-reviewed" aria-hidden="true"></span>Reviewed</span>
          <span id="stat-reviewed" class="stat-value">&ndash;</span>
          <span id="stat-reviewed-hint" class="stat-hint">Saved in SQLite</span>
        </button>
        <button class="stat-card" type="button" data-filter="all" aria-pressed="true">
          <span class="stat-label"><span class="dot dot-total" aria-hidden="true"></span>Total valid</span>
          <span id="stat-total" class="stat-value">&ndash;</span>
          <span id="stat-total-hint" class="stat-hint">0 duplicates</span>
        </button>
        <button class="stat-card" type="button" data-filter="issues" aria-pressed="false">
          <span class="stat-label"><span id="stat-issue-dot" class="dot dot-muted" aria-hidden="true"></span>Parse issues</span>
          <span id="stat-issues" class="stat-value">&ndash;</span>
          <span id="stat-issues-hint" class="stat-hint">Skipped rows</span>
        </button>
      </section>

      <div id="error-banner" class="banner hidden" role="alert">
        <div class="banner-body">
          <div id="error-title" class="banner-title"></div>
          <div id="error-sub" class="banner-sub"></div>
        </div>
        <button id="error-retry-btn" class="btn btn-sm" type="button">Retry</button>
      </div>

      <div id="issues-banner" class="banner banner-warn hidden" role="status">
        <div class="banner-body">
          <div id="issues-banner-text" class="banner-title"></div>
          <div class="banner-sub">Valid commands remain unaffected. Inspect skipped lines without altering the inbox file.</div>
        </div>
        <button id="view-issues-btn" class="btn btn-sm" type="button">View issues</button>
      </div>

      <div class="toolbar">
        <div class="tabs" role="tablist" aria-label="Filter inbox items">
          <button class="tab" type="button" role="tab" data-filter="all" aria-selected="true">
            All <span id="tab-count-all" class="tab-count">0</span>
          </button>
          <button class="tab" type="button" role="tab" data-filter="pending" aria-selected="false">
            Pending <span id="tab-count-pending" class="tab-count">0</span>
          </button>
          <button class="tab" type="button" role="tab" data-filter="reviewed" aria-selected="false">
            Reviewed <span id="tab-count-reviewed" class="tab-count">0</span>
          </button>
          <button class="tab" type="button" role="tab" data-filter="issues" aria-selected="false">
            Issues <span id="tab-count-issues" class="tab-count">0</span>
          </button>
        </div>

        <div class="search-wrap">
          <span class="search-icon" aria-hidden="true">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
              <circle cx="11" cy="11" r="8"/>
              <line x1="21" y1="21" x2="16.65" y2="16.65"/>
            </svg>
          </span>
          <input id="search-input" class="search-input" type="search" placeholder="Search commands, status, line… (/)" aria-label="Search inbox" autocomplete="off" spellcheck="false">
          <button id="search-clear" class="search-clear hidden" type="button" aria-label="Clear search" title="Clear search">
            <span aria-hidden="true">&times;</span>
          </button>
        </div>

        <select id="sort-select" class="sort-select" aria-label="Sort order">
          <option value="newest">Newest first</option>
          <option value="oldest">Oldest first</option>
          <option value="file">File order</option>
        </select>
      </div>

      <section aria-live="polite" aria-label="Inbox entries">
        <div id="list-summary" class="sr-only"></div>
        <ul id="inbox-list" class="list"></ul>
        <div id="empty-state" class="empty hidden"></div>
      </section>
    </main>

    <footer class="footer">
      <div id="footer-meta">Source: __SOURCE_NAME__</div>
      <div class="footer-hints" aria-hidden="true">
        <span class="hint-pair"><kbd>/</kbd> Search</span>
        <span class="hint-pair"><kbd>j</kbd><kbd>k</kbd> Move</span>
        <span class="hint-pair"><kbd>Enter</kbd> Review/Undo</span>
        <span class="hint-pair"><kbd>z</kbd> Undo last</span>
        <span class="hint-pair"><kbd>r</kbd> Refresh</span>
        <span class="hint-pair"><kbd>?</kbd> Keys</span>
      </div>
    </footer>
  </div>

  <div id="toast" class="toast hidden" role="status" aria-live="polite">
    <span id="toast-text"></span>
    <button id="toast-undo" class="toast-btn hidden" type="button">Undo</button>
  </div>

  <div id="shortcuts-modal" class="modal-backdrop hidden" role="dialog" aria-modal="true" aria-labelledby="shortcuts-title">
    <div class="modal">
      <div class="modal-head">
        <h2 id="shortcuts-title">Keyboard shortcuts</h2>
        <button id="shortcuts-close" class="btn btn-icon btn-sm" type="button" aria-label="Close dialog">&times;</button>
      </div>
      <div class="shortcut-grid">
        <kbd>/</kbd><span>Focus search box</span>
        <kbd>r</kbd><span>Refresh from inbox file</span>
        <kbd>1</kbd><span>Show all valid entries</span>
        <kbd>2</kbd><span>Show pending entries</span>
        <kbd>3</kbd><span>Show reviewed entries</span>
        <kbd>4</kbd><span>Show parse issues</span>
        <kbd>j / &darr;</kbd><span>Select next entry</span>
        <kbd>k / &uarr;</kbd><span>Select previous entry</span>
        <kbd>Enter / Space</kbd><span>Toggle reviewed on selected entry</span>
        <kbd>z</kbd><span>Undo last review action</span>
        <kbd>Esc</kbd><span>Clear search or close dialog</span>
      </div>
    </div>
  </div>

  <script nonce="__NONCE__">
    (() => {
      "use strict";

      const csrfMeta = document.querySelector('meta[name="csrf-token"]');
      const CSRF_TOKEN = csrfMeta ? csrfMeta.getAttribute("content") || "" : "";

      const state = {
        filter: "all",
        query: "",
        sort: "newest",
        data: null,
        selectedId: null,
        lastAction: null,
        autoPoll: false,
        pollTimer: null,
        toastTimer: null,
        searchTimer: null,
        fetchSeq: 0,
        fetchController: null,
        mutationSeq: 0,
        inFlightIds: new Set(),
        loading: false,
      };

      const el = {
        modePill: document.getElementById("mode-pill"),
        autopollBtn: document.getElementById("autopoll-btn"),
        autopollDot: document.getElementById("autopoll-dot"),
        refreshBtn: document.getElementById("refresh-btn"),
        refreshIcon: document.getElementById("refresh-icon"),
        shortcutsBtn: document.getElementById("shortcuts-btn"),
        themeBtn: document.getElementById("theme-btn"),
        statPending: document.getElementById("stat-pending"),
        statPendingHint: document.getElementById("stat-pending-hint"),
        statReviewed: document.getElementById("stat-reviewed"),
        statReviewedHint: document.getElementById("stat-reviewed-hint"),
        statTotal: document.getElementById("stat-total"),
        statTotalHint: document.getElementById("stat-total-hint"),
        statIssues: document.getElementById("stat-issues"),
        statIssuesHint: document.getElementById("stat-issues-hint"),
        statIssueDot: document.getElementById("stat-issue-dot"),
        tabCountAll: document.getElementById("tab-count-all"),
        tabCountPending: document.getElementById("tab-count-pending"),
        tabCountReviewed: document.getElementById("tab-count-reviewed"),
        tabCountIssues: document.getElementById("tab-count-issues"),
        errorBanner: document.getElementById("error-banner"),
        errorTitle: document.getElementById("error-title"),
        errorSub: document.getElementById("error-sub"),
        errorRetryBtn: document.getElementById("error-retry-btn"),
        issuesBanner: document.getElementById("issues-banner"),
        issuesBannerText: document.getElementById("issues-banner-text"),
        viewIssuesBtn: document.getElementById("view-issues-btn"),
        searchInput: document.getElementById("search-input"),
        searchClear: document.getElementById("search-clear"),
        sortSelect: document.getElementById("sort-select"),
        list: document.getElementById("inbox-list"),
        listSummary: document.getElementById("list-summary"),
        empty: document.getElementById("empty-state"),
        footerMeta: document.getElementById("footer-meta"),
        toast: document.getElementById("toast"),
        toastText: document.getElementById("toast-text"),
        toastUndo: document.getElementById("toast-undo"),
        modal: document.getElementById("shortcuts-modal"),
        modalClose: document.getElementById("shortcuts-close"),
      };

      const WARNING_LABELS = {
        missing_ts: "Missing timestamp",
        invalid_ts: "Invalid timestamp",
        missing_command: "Missing command",
        empty_command: "Empty command",
        invalid_command: "Non-string command",
        missing_status: "Missing status",
        empty_status: "Empty status",
        invalid_status: "Non-string status",
        special_chars: "Escaped control chars",
      };

      function node(tag, props, ...children) {
        const element = document.createElement(tag);
        if (props) {
          for (const [k, v] of Object.entries(props)) {
            if (v === null || v === undefined || v === false) continue;
            if (k === "className") {
              element.className = v;
            } else if (k === "text") {
              element.textContent = v;
            } else if (k.startsWith("on") && typeof v === "function") {
              element.addEventListener(k.slice(2).toLowerCase(), v);
            } else {
              element.setAttribute(k, v === true ? "" : String(v));
            }
          }
        }
        for (const child of children) {
          if (child === null || child === undefined || child === false) continue;
          if (typeof child === "string") {
            element.appendChild(document.createTextNode(child));
          } else {
            element.appendChild(child);
          }
        }
        return element;
      }

      function svgIcon(paths, size = 14) {
        const ns = "http://www.w3.org/2000/svg";
        const svg = document.createElementNS(ns, "svg");
        svg.setAttribute("width", String(size));
        svg.setAttribute("height", String(size));
        svg.setAttribute("viewBox", "0 0 24 24");
        svg.setAttribute("fill", "none");
        svg.setAttribute("stroke", "currentColor");
        svg.setAttribute("stroke-width", "2.1");
        svg.setAttribute("stroke-linecap", "round");
        svg.setAttribute("stroke-linejoin", "round");
        svg.setAttribute("aria-hidden", "true");
        for (const d of paths) {
          const p = document.createElementNS(ns, "path");
          p.setAttribute("d", d);
          svg.appendChild(p);
        }
        return svg;
      }

      function formatTimestamp(iso) {
        if (!iso) return "No timestamp";
        const dt = new Date(iso);
        if (Number.isNaN(dt.getTime())) return iso;
        return new Intl.DateTimeFormat(undefined, {
          year: "numeric",
          month: "short",
          day: "numeric",
          hour: "2-digit",
          minute: "2-digit",
          second: "2-digit",
        }).format(dt);
      }

      function formatRelative(iso) {
        if (!iso) return "";
        const dt = new Date(iso);
        if (Number.isNaN(dt.getTime())) return "";
        const diffSec = Math.round((dt.getTime() - Date.now()) / 1000);
        const abs = Math.abs(diffSec);
        if (abs < 45) return diffSec <= 0 ? "just now" : "in a moment";
        if (abs < 3600) {
          const m = Math.round(abs / 60);
          return diffSec <= 0 ? `${m}m ago` : `in ${m}m`;
        }
        if (abs < 86400) {
          const h = Math.round(abs / 3600);
          return diffSec <= 0 ? `${h}h ago` : `in ${h}h`;
        }
        const d = Math.round(abs / 86400);
        return diffSec <= 0 ? `${d}d ago` : `in ${d}d`;
      }

      function formatBytes(bytes) {
        if (!bytes) return "0 B";
        if (bytes < 1024) return `${bytes} B`;
        if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
        return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
      }

      function showToast(message, undoItem) {
        if (state.toastTimer) clearTimeout(state.toastTimer);
        el.toastText.textContent = message;
        if (undoItem) {
          el.toastUndo.classList.remove("hidden");
          el.toastUndo.onclick = () => {
            if (state.inFlightIds.has(undoItem.id)) return;
            el.toast.classList.add("hidden");
            if (state.lastAction && state.lastAction.id === undoItem.id) {
              state.lastAction = null;
            }
            setReviewed(undoItem.id, undoItem.prevReviewed, false);
          };
        } else {
          el.toastUndo.classList.add("hidden");
          el.toastUndo.onclick = null;
        }
        el.toast.classList.remove("hidden");
        state.toastTimer = setTimeout(() => {
          el.toast.classList.add("hidden");
        }, undoItem ? 6000 : 3200);
      }

      function applyTheme(theme) {
        if (theme === "dark" || theme === "light") {
          document.documentElement.setAttribute("data-theme", theme);
        } else {
          document.documentElement.removeAttribute("data-theme");
        }
      }

      function initTheme() {
        try {
          const saved = localStorage.getItem("casio-inbox-theme");
          if (saved === "dark" || saved === "light") applyTheme(saved);
        } catch (_) {
          // ignore storage errors
        }
      }

      function toggleTheme() {
        const current = document.documentElement.getAttribute("data-theme");
        const prefersDark = window.matchMedia("(prefers-color-scheme: dark)").matches;
        const isDark = current ? current === "dark" : prefersDark;
        const next = isDark ? "light" : "dark";
        applyTheme(next);
        try {
          localStorage.setItem("casio-inbox-theme", next);
        } catch (_) {
          // ignore storage errors
        }
      }

      function updateFilterButtons() {
        document.querySelectorAll(".tab[data-filter]").forEach((btn) => {
          const active = btn.getAttribute("data-filter") === state.filter;
          btn.setAttribute("aria-selected", active ? "true" : "false");
        });
        document.querySelectorAll(".stat-card[data-filter]").forEach((btn) => {
          const active = btn.getAttribute("data-filter") === state.filter;
          btn.setAttribute("aria-pressed", active ? "true" : "false");
        });
      }

      function renderEmpty(iconType, iconPaths, title, body, actionLabel, onAction) {
        el.list.replaceChildren();
        el.empty.classList.remove("hidden");
        const iconCls = iconType ? `empty-icon ${iconType}` : "empty-icon";
        const children = [
          node("div", { className: iconCls }, svgIcon(iconPaths, 20)),
          node("h2", { text: title }),
          node("p", { text: body }),
        ];
        if (actionLabel && onAction) {
          children.push(node("button", { className: "btn btn-sm", type: "button", text: actionLabel, onClick: onAction }));
        }
        el.empty.replaceChildren(...children);
      }

      function copyText(text) {
        if (navigator.clipboard && window.isSecureContext) {
          navigator.clipboard.writeText(text).then(
            () => showToast("Command copied", null),
            () => fallbackCopy(text)
          );
          return;
        }
        fallbackCopy(text);
      }

      function fallbackCopy(text) {
        const area = document.createElement("textarea");
        area.value = text;
        area.setAttribute("readonly", "");
        area.style.position = "fixed";
        area.style.left = "-9999px";
        document.body.appendChild(area);
        area.select();
        try {
          document.execCommand("copy");
          showToast("Command copied", null);
        } catch (_) {
          showToast("Could not copy command", null);
        }
        document.body.removeChild(area);
      }

      function renderItemRow(item) {
        const isReviewed = Boolean(item.reviewed);
        const isSelected = state.selectedId === item.id;
        const isBusy = state.inFlightIds.has(item.id);
        const rowClass = [
          "row",
          isReviewed ? "is-reviewed" : "",
          isSelected ? "is-selected" : "",
        ].filter(Boolean).join(" ");

        const commandEl = item.command
          ? node("p", { className: "row-command", text: item.command })
          : node("p", { className: "row-command row-command-missing", text: "[Missing command text]" });

        const metaChildren = [];
        const timeText = item.ts_iso ? formatTimestamp(item.ts_iso) : "No timestamp";
        const rel = item.ts_iso ? formatRelative(item.ts_iso) : "";
        metaChildren.push(
          node("span", {
            className: "meta-time",
            title: item.ts_iso ? `${item.ts_iso} (unix: ${item.ts})` : "Timestamp missing or invalid",
            text: rel ? `${timeText} · ${rel}` : timeText,
          })
        );

        if (item.source_status) {
          const statusCls = item.source_status.toLowerCase() === "pending" ? "pill pill-pending" : "pill";
          metaChildren.push(node("span", { className: statusCls, title: "Source status in voice_inbox.jsonl", text: item.source_status }));
        }

        if (isReviewed) {
          const revLabel = item.reviewed_at_iso ? `Reviewed · ${formatRelative(item.reviewed_at_iso)}` : "Reviewed";
          metaChildren.push(
            node("span", {
              className: "pill pill-reviewed",
              title: item.reviewed_at_iso ? `Reviewed at ${formatTimestamp(item.reviewed_at_iso)}` : "Marked reviewed",
              text: revLabel,
            })
          );
        }

        if (item.duplicate_count > 1) {
          metaChildren.push(
            node("span", {
              className: "pill",
              title: "Identical row appears multiple times; each copy has its own distinct review identity",
              text: `Duplicate ${item.occurrence}/${item.duplicate_count}`,
            })
          );
        }

        for (const w of item.warnings || []) {
          if (w === "missing_command" && !item.command) continue;
          const label = WARNING_LABELS[w] || w;
          metaChildren.push(node("span", { className: "pill pill-issue", text: label }));
        }

        metaChildren.push(node("span", { className: "pill pill-mono", text: `Line ${item.line}` }));
        metaChildren.push(
          node("span", {
            className: "pill pill-mono",
            title: `Stable identity: ${item.id}`,
            text: `#${item.id.slice(0, 8)}`,
          })
        );

        const toggleBtn = node(
          "button",
          {
            className: isReviewed ? "btn btn-sm btn-undo" : "btn btn-sm btn-review",
            type: "button",
            disabled: isBusy,
            "aria-label": isReviewed ? `Undo review for line ${item.line}` : `Mark line ${item.line} reviewed`,
            onClick: (ev) => {
              ev.stopPropagation();
              state.selectedId = item.id;
              setReviewed(item.id, !isReviewed, true);
            },
          },
          isReviewed
            ? svgIcon(["M9 14L4 9l5-5", "M20 20v-7a4 4 0 0 0-4-4H4"], 13)
            : svgIcon(["M20 6L9 17l-5-5"], 13),
          isBusy ? "Saving…" : isReviewed ? "Undo" : "Mark reviewed"
        );

        const copyBtn = node(
          "button",
          {
            className: "btn btn-icon btn-sm",
            type: "button",
            title: "Copy command text",
            "aria-label": `Copy command text from line ${item.line}`,
            disabled: !item.command,
            onClick: (ev) => {
              ev.stopPropagation();
              copyText(item.command);
            },
          },
          svgIcon(["M9 9h11v11H9z", "M5 15H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v1"], 13)
        );

        return node(
          "li",
          {
            className: rowClass,
            "data-item-id": item.id,
            tabIndex: "0",
            onClick: () => {
              state.selectedId = item.id;
              updateSelectionHighlight();
            },
          },
          node("div", { className: "row-main" }, commandEl, node("div", { className: "row-meta" }, ...metaChildren)),
          node("div", { className: "row-actions" }, toggleBtn, copyBtn)
        );
      }

      function renderIssueRow(issue) {
        return node(
          "li",
          { className: "row is-issue" },
          node(
            "div",
            { className: "row-main" },
            node(
              "div",
              { className: "row-meta", style: "margin-top:0" },
              node("span", { className: "pill pill-issue", text: issue.label }),
              node("span", { className: "pill pill-mono", text: `Line ${issue.line}` })
            ),
            node("pre", { className: "issue-snippet", text: issue.snippet })
          )
        );
      }

      function updateSelectionHighlight() {
        el.list.querySelectorAll(".row[data-item-id]").forEach((row) => {
          row.classList.toggle("is-selected", row.getAttribute("data-item-id") === state.selectedId);
        });
      }

      function render() {
        updateFilterButtons();
        const data = state.data;
        if (!data) return;

        el.modePill.textContent = data.mode === "demo" ? "Demo" : "Live file";
        el.modePill.className = data.mode === "demo" ? "pill pill-demo" : "pill";

        const c = data.counts;
        el.statPending.textContent = String(c.pending);
        el.statReviewed.textContent = String(c.reviewed);
        el.statTotal.textContent = String(c.total);
        el.statIssues.textContent = String(c.issues);

        el.statPendingHint.textContent = c.pending === 0 && c.total > 0 ? "All caught up" : "Awaiting review";
        el.statReviewedHint.textContent = c.total > 0 ? `${Math.round((c.reviewed / c.total) * 100)}% reviewed` : "Saved in SQLite";
        el.statTotalHint.textContent = c.duplicates > 0 ? `${c.duplicates} duplicate${c.duplicates === 1 ? "" : "s"}` : "No duplicates";
        el.statIssuesHint.textContent = c.issues > 0 ? "Skipped safely" : "Clean JSONL";
        el.statIssueDot.className = c.issues > 0 ? "dot dot-issue" : "dot dot-muted";

        el.tabCountAll.textContent = String(c.total);
        el.tabCountPending.textContent = String(c.pending);
        el.tabCountReviewed.textContent = String(c.reviewed);
        el.tabCountIssues.textContent = String(c.issues);

        if (!data.ok) {
          el.errorBanner.classList.remove("hidden");
          el.errorTitle.textContent = data.error_message || "Could not read inbox file.";
          el.errorSub.textContent = "The companion stays read-only and will reconnect automatically on retry.";
          el.issuesBanner.classList.add("hidden");
          renderEmpty(
            "err",
            ["M12 9v4", "M12 17h.01", "M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"],
            "Inbox unavailable",
            data.error_message || "Check that the inbox path exists and is readable.",
            "Retry now",
            () => fetchInbox()
          );
          updateFooter(data);
          return;
        }

        el.errorBanner.classList.add("hidden");

        if (c.issues > 0 && state.filter !== "issues") {
          el.issuesBanner.classList.remove("hidden");
          el.issuesBannerText.textContent = `${c.issues} malformed or skipped line${c.issues === 1 ? "" : "s"} detected in ${data.source_name}.`;
        } else {
          el.issuesBanner.classList.add("hidden");
        }

        if (state.filter === "issues") {
          if (data.issues.length === 0) {
            renderEmpty(
              "ok",
              ["M20 6L9 17l-5-5"],
              state.query ? "No matching parse issues" : "No parse issues",
              state.query
                ? `No skipped lines matched "${state.query}".`
                : "Every non-blank line in the inbox file parsed as a valid record.",
              state.query ? "Clear search" : null,
              state.query ? clearSearch : null
            );
          } else {
            el.empty.classList.add("hidden");
            el.list.replaceChildren(...data.issues.map(renderIssueRow));
          }
          el.listSummary.textContent = `${data.issues.length} parse issue${data.issues.length === 1 ? "" : "s"} shown`;
        } else {
          const items = data.items || [];
          if (items.length === 0) {
            if (state.query) {
              renderEmpty(
                "",
                ["M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16z", "M21 21l-4.35-4.35"],
                "No matching commands",
                `Nothing in this view matched "${state.query}".`,
                "Clear search",
                clearSearch
              );
            } else if (state.filter === "pending" && c.reviewed > 0) {
              renderEmpty(
                "ok",
                ["M20 6L9 17l-5-5"],
                "Inbox zero",
                `All ${c.reviewed} captured command${c.reviewed === 1 ? "" : "s"} have been reviewed.`,
                "Show reviewed",
                () => setFilter("reviewed")
              );
            } else if (state.filter === "reviewed") {
              renderEmpty(
                "",
                ["M9 11l3 3L22 4", "M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"],
                "No reviewed commands yet",
                "Mark commands reviewed to store their status safely in local SQLite.",
                "Show pending",
                () => setFilter("pending")
              );
            } else {
              renderEmpty(
                "",
                ["M22 12h-4l-3 9L9 3l-3 9H2"],
                "Inbox is empty",
                "No voice commands were found. New lines appended to the inbox file appear on refresh.",
                "Refresh",
                () => fetchInbox()
              );
            }
          } else {
            el.empty.classList.add("hidden");
            if (state.selectedId && !items.some((i) => i.id === state.selectedId)) {
              state.selectedId = null;
            }
            el.list.replaceChildren(...items.map(renderItemRow));
          }
          el.listSummary.textContent = `${items.length} command${items.length === 1 ? "" : "s"} shown`;
        }

        updateFooter(data);
      }

      function updateFooter(data) {
        const parts = [`Source: ${data.source_name}`];
        if (data.file_size) parts.push(formatBytes(data.file_size));
        if (data.line_count) parts.push(`${data.line_count} line${data.line_count === 1 ? "" : "s"}`);
        if (data.refreshed_at_iso) parts.push(`Refreshed ${formatTimestamp(data.refreshed_at_iso)}`);
        el.footerMeta.textContent = parts.join(" · ");
      }

      function cancelPendingSearch() {
        if (state.searchTimer) {
          clearTimeout(state.searchTimer);
          state.searchTimer = null;
        }
      }

      function flushPendingSearch() {
        if (!state.searchTimer) return false;
        cancelPendingSearch();
        const nextQuery = el.searchInput.value.trim();
        const changed = nextQuery !== state.query;
        state.query = nextQuery;
        el.searchClear.classList.toggle("hidden", !el.searchInput.value);
        return changed;
      }

      function reloadInbox() {
        flushPendingSearch();
        fetchInbox();
      }

      async function fetchInbox() {
        const seq = ++state.fetchSeq;
        if (state.fetchController) {
          state.fetchController.abort();
        }
        const controller = typeof AbortController === "function" ? new AbortController() : null;
        state.fetchController = controller;
        state.loading = true;
        el.refreshIcon.classList.add("spin");
        const params = new URLSearchParams({
          filter: state.filter,
          sort: state.sort,
        });
        if (state.query) params.set("q", state.query);
        try {
          const fetchOpts = {
            headers: { Accept: "application/json" },
            cache: "no-store",
          };
          if (controller) fetchOpts.signal = controller.signal;
          const resp = await fetch(`/api/inbox?${params.toString()}`, fetchOpts);
          if (seq !== state.fetchSeq) return;
          if (!resp.ok) {
            throw new Error(`Server returned HTTP ${resp.status}`);
          }
          const payload = await resp.json();
          if (seq !== state.fetchSeq) return;
          state.data = payload;
          render();
        } catch (err) {
          if (seq !== state.fetchSeq) return;
          if (err && err.name === "AbortError") return;
          el.errorBanner.classList.remove("hidden");
          el.errorTitle.textContent = "Failed to load inbox";
          el.errorSub.textContent = err instanceof Error ? err.message : "Network error talking to local server.";
        } finally {
          if (seq === state.fetchSeq) {
            state.fetchController = null;
            state.loading = false;
            el.refreshIcon.classList.remove("spin");
          }
        }
      }

      async function setReviewed(itemId, reviewed, trackUndo) {
        if (state.inFlightIds.has(itemId)) return;
        const mutationSeq = ++state.mutationSeq;
        state.inFlightIds.add(itemId);
        render();
        try {
          const resp = await fetch("/api/review", {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "X-CSRF-Token": CSRF_TOKEN,
              Accept: "application/json",
            },
            body: JSON.stringify({ id: itemId, reviewed }),
          });
          const body = await resp.json().catch(() => ({}));
          if (!resp.ok) {
            const msg = body.error_message || `Could not save review state (HTTP ${resp.status}).`;
            showToast(msg, null);
            return;
          }
          if (mutationSeq === state.mutationSeq) {
            if (trackUndo) {
              state.lastAction = { id: itemId, prevReviewed: !reviewed };
              showToast(reviewed ? "Marked reviewed" : "Moved back to pending", state.lastAction);
            } else {
              if (state.lastAction && state.lastAction.id === itemId) {
                state.lastAction = null;
              }
              showToast(reviewed ? "Restored as reviewed" : "Review undone", null);
            }
          }
        } catch (_) {
          showToast("Connection error saving review state", null);
        } finally {
          state.inFlightIds.delete(itemId);
          flushPendingSearch();
          await fetchInbox();
          if (state.selectedId && document.activeElement === document.body) {
            const row = el.list.querySelector(`.row[data-item-id="${state.selectedId}"]`);
            if (row) row.focus({ preventScroll: true });
          }
        }
      }

      function setFilter(filter) {
        const flushed = flushPendingSearch();
        if (state.filter === filter && !flushed) return;
        state.filter = filter;
        state.selectedId = null;
        updateFilterButtons();
        fetchInbox();
      }

      function clearSearch() {
        cancelPendingSearch();
        state.query = "";
        el.searchInput.value = "";
        el.searchClear.classList.add("hidden");
        fetchInbox();
      }

      function toggleAutoPoll() {
        state.autoPoll = !state.autoPoll;
        el.autopollBtn.setAttribute("aria-pressed", state.autoPoll ? "true" : "false");
        el.autopollDot.className = state.autoPoll ? "dot dot-reviewed" : "dot dot-muted";
        if (state.pollTimer) {
          clearInterval(state.pollTimer);
          state.pollTimer = null;
        }
        if (state.autoPoll) {
          state.pollTimer = setInterval(() => {
            if (document.visibilityState === "visible" && !state.searchTimer) fetchInbox();
          }, 5000);
          showToast("Auto-refresh enabled (every 5s)", null);
        } else {
          showToast("Auto-refresh paused", null);
        }
      }

      function moveSelection(delta) {
        if (!state.data || state.filter === "issues") return;
        const items = state.data.items || [];
        if (items.length === 0) return;
        const idx = items.findIndex((i) => i.id === state.selectedId);
        let nextIdx = idx < 0 ? (delta > 0 ? 0 : items.length - 1) : idx + delta;
        nextIdx = Math.max(0, Math.min(items.length - 1, nextIdx));
        state.selectedId = items[nextIdx].id;
        updateSelectionHighlight();
        const row = el.list.querySelector(`.row[data-item-id="${state.selectedId}"]`);
        if (row) {
          row.focus({ preventScroll: false });
          row.scrollIntoView({ block: "nearest" });
        }
      }

      function openModal() {
        el.modal.classList.remove("hidden");
        el.modalClose.focus();
      }
      function closeModal() {
        el.modal.classList.add("hidden");
      }

      // Wire events
      document.querySelectorAll("[data-filter]").forEach((btn) => {
        btn.addEventListener("click", () => setFilter(btn.getAttribute("data-filter")));
      });
      el.viewIssuesBtn.addEventListener("click", () => setFilter("issues"));
      el.refreshBtn.addEventListener("click", () => reloadInbox());
      el.errorRetryBtn.addEventListener("click", () => reloadInbox());
      el.autopollBtn.addEventListener("click", toggleAutoPoll);
      el.themeBtn.addEventListener("click", toggleTheme);
      el.shortcutsBtn.addEventListener("click", openModal);
      el.modalClose.addEventListener("click", closeModal);
      el.modal.addEventListener("click", (ev) => {
        if (ev.target === el.modal) closeModal();
      });

      el.sortSelect.addEventListener("change", () => {
        flushPendingSearch();
        state.sort = el.sortSelect.value;
        fetchInbox();
      });

      el.searchInput.addEventListener("input", () => {
        const val = el.searchInput.value;
        el.searchClear.classList.toggle("hidden", !val);
        cancelPendingSearch();
        state.searchTimer = setTimeout(() => {
          state.searchTimer = null;
          state.query = el.searchInput.value.trim();
          fetchInbox();
        }, 120);
      });

      el.searchClear.addEventListener("click", () => {
        clearSearch();
        el.searchInput.focus();
      });

      document.addEventListener("keydown", (ev) => {
        const tag = ev.target && ev.target.tagName ? ev.target.tagName.toLowerCase() : "";
        const isInput = tag === "input" || tag === "textarea" || tag === "select";

        if (ev.key === "Escape") {
          if (!el.modal.classList.contains("hidden")) {
            closeModal();
            return;
          }
          if (tag === "input" && (el.searchInput.value || state.query || state.searchTimer)) {
            clearSearch();
            return;
          }
          if (isInput) {
            ev.target.blur();
            return;
          }
          state.selectedId = null;
          updateSelectionHighlight();
          return;
        }

        if (ev.ctrlKey || ev.metaKey || ev.altKey) return;
        if (!el.modal.classList.contains("hidden")) return;

        if (isInput) return;

        if (ev.key === "/") {
          ev.preventDefault();
          el.searchInput.focus();
          el.searchInput.select();
        } else if (ev.key === "r" || ev.key === "R") {
          reloadInbox();
        } else if (ev.key === "1") {
          setFilter("all");
        } else if (ev.key === "2") {
          setFilter("pending");
        } else if (ev.key === "3") {
          setFilter("reviewed");
        } else if (ev.key === "4") {
          setFilter("issues");
        } else if (ev.key === "j" || ev.key === "ArrowDown") {
          ev.preventDefault();
          moveSelection(1);
        } else if (ev.key === "k" || ev.key === "ArrowUp") {
          ev.preventDefault();
          moveSelection(-1);
        } else if (ev.key === "z" || ev.key === "Z") {
          if (state.lastAction && !state.inFlightIds.has(state.lastAction.id)) {
            const action = state.lastAction;
            state.lastAction = null;
            setReviewed(action.id, action.prevReviewed, false);
          }
        } else if (ev.key === "?") {
          openModal();
        } else if (
          (ev.key === "Enter" || ev.key === " ") &&
          tag !== "button" &&
          state.selectedId &&
          state.data &&
          state.filter !== "issues"
        ) {
          const item = (state.data.items || []).find((i) => i.id === state.selectedId);
          if (item) {
            ev.preventDefault();
            setReviewed(item.id, !item.reviewed, true);
          }
        }
      });

      initTheme();
      fetchInbox();
    })();
  </script>
</body>
</html>
"""


def render_html(mode: str, source_name: str, csrf_token: str, nonce: str) -> bytes:
    mode_label = "Demo" if mode == "demo" else "Live file"
    page = (
        HTML_TEMPLATE.replace("__CSRF_TOKEN__", html.escape(csrf_token, quote=True))
        .replace("__NONCE__", html.escape(nonce, quote=True))
        .replace("__MODE_LABEL__", html.escape(mode_label, quote=True))
        .replace("__SOURCE_NAME__", html.escape(source_name, quote=True))
    )
    return page.encode("utf-8")


class InboxHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        inbox_path: Path,
        store: ReviewStore,
        mode: str,
        csrf_token: str | None = None,
    ) -> None:
        self.inbox_path = inbox_path
        self.store = store
        self.mode = mode
        self.csrf_token = csrf_token or secrets.token_urlsafe(32)
        super().__init__(server_address, InboxRequestHandler)
        self.bound_port = int(self.server_address[1])
        self.allowed_hosts = {
            f"127.0.0.1:{self.bound_port}",
            f"localhost:{self.bound_port}",
        }
        self.allowed_origins = {
            f"http://127.0.0.1:{self.bound_port}",
            f"http://localhost:{self.bound_port}",
        }

    def handle_error(self, request: Any, client_address: Any) -> None:
        exc = sys.exc_info()[1]
        if isinstance(exc, (BrokenPipeError, ConnectionResetError, ConnectionAbortedError)):
            return
        super().handle_error(request, client_address)


class InboxRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: InboxHTTPServer

    def version_string(self) -> str:
        return "CasioInbox/1.0"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # Keep logs concise and avoid leaking query strings or tokens.
        pass

    def _send_security_headers(self, csp: str, content_type: str, length: int) -> None:
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Content-Security-Policy", csp)

    def _send_bytes(
        self,
        status: HTTPStatus,
        body: bytes,
        content_type: str,
        csp: str = "default-src 'none'; frame-ancestors 'none'",
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self._send_security_headers(csp, content_type, len(body))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_json(self, status: HTTPStatus, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self._send_bytes(status, body, "application/json; charset=utf-8")

    def _send_error_json(self, status: HTTPStatus, code: str, message: str) -> None:
        self._send_json(status, {"ok": False, "error": code, "error_message": message})

    def _check_host(self) -> bool:
        hosts = self.headers.get_all("Host") or []
        if len(hosts) != 1:
            self._send_error_json(
                HTTPStatus.BAD_REQUEST, "invalid_host", "Missing or duplicate Host header."
            )
            return False
        host = hosts[0].strip().lower()
        if host not in self.server.allowed_hosts:
            self._send_error_json(
                HTTPStatus.FORBIDDEN, "forbidden_host", "Unexpected Host header."
            )
            return False
        return True

    def _check_sec_fetch_same_origin(self) -> bool:
        sec_values = self.headers.get_all("Sec-Fetch-Site") or []
        if len(sec_values) > 1:
            self._send_error_json(
                HTTPStatus.FORBIDDEN, "cross_origin", "Invalid Sec-Fetch-Site header."
            )
            return False
        if sec_values:
            val = sec_values[0].strip().lower()
            if val not in {"same-origin", "none"}:
                self._send_error_json(
                    HTTPStatus.FORBIDDEN, "cross_origin", "Cross-origin request blocked."
                )
                return False
        return True

    def _check_origin_header(self) -> bool:
        origins = self.headers.get_all("Origin") or []
        if len(origins) > 1:
            self._send_error_json(
                HTTPStatus.FORBIDDEN, "cross_origin", "Multiple Origin headers rejected."
            )
            return False
        if origins:
            origin = origins[0].strip().lower()
            if origin not in self.server.allowed_origins:
                self._send_error_json(
                    HTTPStatus.FORBIDDEN, "cross_origin", "Cross-origin request blocked."
                )
                return False
        return True

    def _check_referer_header(self) -> bool:
        referers = self.headers.get_all("Referer") or []
        if len(referers) > 1:
            self._send_error_json(
                HTTPStatus.FORBIDDEN, "cross_origin", "Multiple Referer headers rejected."
            )
            return False
        if referers:
            ref = referers[0].strip().lower()
            if not any(
                ref == allowed or ref.startswith(allowed + "/")
                for allowed in self.server.allowed_origins
            ):
                self._send_error_json(
                    HTTPStatus.FORBIDDEN, "cross_origin", "Cross-origin Referer blocked."
                )
                return False
        return True

    def _check_write_guards(self) -> bool:
        if not self._check_sec_fetch_same_origin():
            return False
        if not self._check_origin_header():
            return False
        if not self._check_referer_header():
            return False

        ct_values = self.headers.get_all("Content-Type") or []
        if len(ct_values) != 1:
            self._send_error_json(
                HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
                "invalid_content_type",
                "Expected Content-Type: application/json.",
            )
            return False
        media_type = ct_values[0].split(";", 1)[0].strip().lower()
        if media_type != "application/json":
            self._send_error_json(
                HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
                "invalid_content_type",
                "Expected Content-Type: application/json.",
            )
            return False

        tokens = self.headers.get_all("X-CSRF-Token") or []
        if len(tokens) != 1 or not hmac.compare_digest(tokens[0], self.server.csrf_token):
            self._send_error_json(
                HTTPStatus.FORBIDDEN,
                "invalid_csrf",
                "Missing or invalid CSRF token. Refresh the page and retry.",
            )
            return False
        return True

    def _read_json_body(self) -> dict[str, Any] | None:
        if self.headers.get("Transfer-Encoding"):
            self._send_error_json(
                HTTPStatus.BAD_REQUEST,
                "unsupported_encoding",
                "Chunked transfer encoding is not supported.",
            )
            return None
        lengths = self.headers.get_all("Content-Length") or []
        if len(lengths) != 1:
            self._send_error_json(
                HTTPStatus.LENGTH_REQUIRED, "missing_length", "Valid Content-Length required."
            )
            return None
        try:
            length = int(lengths[0].strip())
        except ValueError:
            self._send_error_json(
                HTTPStatus.BAD_REQUEST, "invalid_length", "Invalid Content-Length header."
            )
            return None
        if length < 0 or length > MAX_BODY_BYTES:
            self._send_error_json(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                "body_too_large",
                "Request body exceeds size limit.",
            )
            return None

        raw = self.rfile.read(length)
        if len(raw) != length:
            self._send_error_json(
                HTTPStatus.BAD_REQUEST, "incomplete_body", "Incomplete request body."
            )
            return None
        try:
            parsed = json.loads(raw.decode("utf-8"), parse_constant=_reject_json_constant)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
            self._send_error_json(
                HTTPStatus.BAD_REQUEST, "invalid_json", "Body must be valid UTF-8 JSON."
            )
            return None
        if not isinstance(parsed, dict):
            self._send_error_json(
                HTTPStatus.BAD_REQUEST, "invalid_json", "JSON body must be an object."
            )
            return None
        return parsed

    def do_GET(self) -> None:  # noqa: N802
        if not self._check_host():
            return

        parsed_url = urlsplit(self.path)
        path = parsed_url.path

        if path == "/" or path == "/index.html":
            nonce = secrets.token_urlsafe(18)
            body = render_html(
                mode=self.server.mode,
                source_name=self.server.inbox_path.name,
                csrf_token=self.server.csrf_token,
                nonce=nonce,
            )
            csp = (
                "default-src 'none'; "
                f"script-src 'nonce-{nonce}'; "
                f"style-src 'nonce-{nonce}'; "
                "img-src 'self' data:; "
                "connect-src 'self'; "
                "base-uri 'none'; "
                "form-action 'none'; "
                "frame-ancestors 'none'"
            )
            self._send_bytes(HTTPStatus.OK, body, "text/html; charset=utf-8", csp=csp)
            return

        if path == "/api/inbox":
            if not self._check_sec_fetch_same_origin() or not self._check_origin_header():
                return
            params = parse_qs(parsed_url.query, keep_blank_values=False)
            filter_name = (params.get("filter") or ["all"])[0].strip().lower()
            query = (params.get("q") or [""])[0]
            sort_mode = (params.get("sort") or ["newest"])[0].strip().lower()
            payload = build_inbox_payload(
                inbox_path=self.server.inbox_path,
                store=self.server.store,
                mode=self.server.mode,
                filter_name=filter_name,
                query=query,
                sort_mode=sort_mode,
            )
            self._send_json(HTTPStatus.OK, payload)
            return

        self._send_error_json(HTTPStatus.NOT_FOUND, "not_found", "Not found.")

    def do_HEAD(self) -> None:  # noqa: N802
        self.do_GET()

    def do_POST(self) -> None:  # noqa: N802
        if not self._check_host():
            return

        parsed_url = urlsplit(self.path)
        if parsed_url.path != "/api/review":
            self._send_error_json(HTTPStatus.NOT_FOUND, "not_found", "Not found.")
            return

        if not self._check_write_guards():
            return

        body = self._read_json_body()
        if body is None:
            return

        item_id = body.get("id")
        reviewed = body.get("reviewed")
        if not isinstance(item_id, str) or not ITEM_ID_RE.fullmatch(item_id):
            self._send_error_json(
                HTTPStatus.BAD_REQUEST, "invalid_id", "A valid 32-char hex item id is required."
            )
            return
        if not isinstance(reviewed, bool):
            self._send_error_json(
                HTTPStatus.BAD_REQUEST, "invalid_reviewed", "'reviewed' must be a boolean."
            )
            return

        parsed_inbox = read_inbox_file(self.server.inbox_path)
        known_ids = {item["id"] for item in parsed_inbox.items}

        if reviewed:
            if not parsed_inbox.ok:
                self._send_error_json(
                    HTTPStatus.CONFLICT,
                    parsed_inbox.error or "inbox_unavailable",
                    parsed_inbox.error_message or "Inbox file is currently unavailable.",
                )
                return
            if item_id not in known_ids:
                self._send_error_json(
                    HTTPStatus.NOT_FOUND, "unknown_item", "Item id not found in current inbox."
                )
                return
            reviewed_at = self.server.store.mark_reviewed(item_id)
            reviewed_at_iso = _format_iso_utc(reviewed_at)
        else:
            if item_id not in known_ids and not self.server.store.has(item_id):
                self._send_error_json(
                    HTTPStatus.NOT_FOUND, "unknown_item", "Item id not found."
                )
                return
            self.server.store.unmark_reviewed(item_id)
            reviewed_at = None
            reviewed_at_iso = None

        reviews = self.server.store.get_all()
        reviewed_count = sum(1 for item in parsed_inbox.items if item["id"] in reviews)
        pending_count = len(parsed_inbox.items) - reviewed_count

        self._send_json(
            HTTPStatus.OK,
            {
                "ok": True,
                "id": item_id,
                "reviewed": reviewed,
                "reviewed_at": reviewed_at,
                "reviewed_at_iso": reviewed_at_iso,
                "counts": {
                    "total": len(parsed_inbox.items),
                    "pending": pending_count,
                    "reviewed": reviewed_count,
                    "issues": len(parsed_inbox.issues),
                },
            },
        )

    def _method_not_allowed(self) -> None:
        if not self._check_host():
            return
        self._send_bytes(
            HTTPStatus.METHOD_NOT_ALLOWED,
            json.dumps(
                {"ok": False, "error": "method_not_allowed", "error_message": "Method not allowed."}
            ).encode("utf-8"),
            "application/json; charset=utf-8",
            extra_headers={"Allow": "GET, HEAD, POST"},
        )

    def do_PUT(self) -> None:  # noqa: N802
        self._method_not_allowed()

    def do_PATCH(self) -> None:  # noqa: N802
        self._method_not_allowed()

    def do_DELETE(self) -> None:  # noqa: N802
        self._method_not_allowed()

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._method_not_allowed()


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="inbox_ui/app.py",
        description="Read-only local web companion for Casio for Windows voice_inbox.jsonl.",
    )
    source_group = parser.add_mutually_exclusive_group(required=True)
    source_group.add_argument(
        "--demo",
        action="store_true",
        help="Serve the bundled synthetic demo inbox (never touches real Casio files).",
    )
    source_group.add_argument(
        "--inbox",
        type=str,
        metavar="PATH",
        help="Path to a voice_inbox.jsonl file (opened read-only).",
    )
    parser.add_argument(
        "--db",
        type=str,
        metavar="PATH",
        help="Path to local SQLite review-state database (required with --inbox).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        metavar="N",
        help=f"Loopback port on 127.0.0.1 (default: {DEFAULT_PORT}; use 0 for ephemeral).",
    )
    args = parser.parse_args(argv)

    if args.port < 0 or args.port > 65535:
        parser.error("--port must be between 0 and 65535.")

    if args.inbox is not None and not args.db:
        parser.error("--db PATH is required when using --inbox.")

    if args.demo:
        inbox_path = DEMO_INBOX_PATH
        db_path = Path(args.db) if args.db else DEFAULT_DEMO_DB_PATH
        mode = "demo"
    else:
        inbox_path = Path(args.inbox)
        db_path = Path(args.db)
        mode = "inbox"

    # Resolve paths safely to guarantee DB can never overwrite the source inbox file.
    try:
        resolved_inbox = inbox_path.expanduser().resolve(strict=False)
        resolved_db = db_path.expanduser().resolve(strict=False)
    except OSError as exc:
        parser.error(f"Invalid path: {exc}")

    if resolved_inbox == resolved_db:
        parser.error("--db path must not be the same as the inbox file path.")

    args.inbox_path = resolved_inbox
    args.db_path = resolved_db
    args.mode = mode
    return args


def create_server(
    inbox_path: Path,
    db_path: Path,
    port: int,
    mode: str,
    csrf_token: str | None = None,
) -> InboxHTTPServer:
    store = ReviewStore(db_path)
    try:
        return InboxHTTPServer(
            ("127.0.0.1", port),
            inbox_path=inbox_path,
            store=store,
            mode=mode,
            csrf_token=csrf_token,
        )
    except Exception:
        store.close()
        raise


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    server = create_server(
        inbox_path=args.inbox_path,
        db_path=args.db_path,
        port=args.port,
        mode=args.mode,
    )
    url = f"http://127.0.0.1:{server.bound_port}/"
    print(
        f"Casio Inbox ({args.mode}) listening on {url}\n"
        f"  Inbox (read-only): {args.inbox_path}\n"
        f"  Review DB (SQLite): {args.db_path}\n"
        "Press Ctrl+C to stop.",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping Casio Inbox.", flush=True)
    finally:
        server.server_close()
        server.store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
