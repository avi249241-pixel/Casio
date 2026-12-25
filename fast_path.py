"""Sub-50ms deterministic fast-path parser for instant Skydive voice commands.

Handles:
- "switch to <app>"
- "mute"
- "unmute"
- "status"
- "stop"
- "sleep"
"""

from __future__ import annotations

import re
import time
from typing import Any

_PREFIX_RE = re.compile(
    r"^(?:hey\s+casio\s+|ok(?:ay)?\s+casio\s+|casio\s+|hey\s+skydive\s+|skydive\s+|please\s+)+",
    re.IGNORECASE,
)
_SWITCH_RE = re.compile(r"^switch\s+to\s+(.+)$", re.IGNORECASE)

_EXACT_INTENTS = {
    "mute": "mute",
    "unmute": "unmute",
    "status": "status",
    "stop": "stop",
    "sleep": "sleep",
}


def parse_fast_path(text: str) -> dict[str, Any]:
    """Parse an utterance in <50ms using deterministic rules only."""
    t0 = time.perf_counter()
    raw = str(text or "")
    cleaned = re.sub(r"[.!?,;:\"'()\[\]{}]+", " ", raw)
    cleaned = " ".join(cleaned.split()).strip().lower()
    cleaned = _PREFIX_RE.sub("", cleaned).strip()

    if cleaned in _EXACT_INTENTS:
        return {
            "matched": True,
            "intent": _EXACT_INTENTS[cleaned],
            "target": None,
            "raw": raw,
            "normalized": cleaned,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 3),
        }

    m = _SWITCH_RE.match(cleaned)
    if m:
        app = m.group(1).strip()
        if app:
            return {
                "matched": True,
                "intent": "switch_app",
                "target": app,
                "raw": raw,
                "normalized": cleaned,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000, 3),
            }

    return {
        "matched": False,
        "intent": None,
        "target": None,
        "raw": raw,
        "normalized": cleaned,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000, 3),
    }


if __name__ == "__main__":
    import sys

    query = " ".join(sys.argv[1:]) if len(sys.argv) > 1 else "status"
    print(parse_fast_path(query))
