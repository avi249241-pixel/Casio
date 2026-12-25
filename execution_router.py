"""Complexity router classifying natural-language commands into Lane A vs Lane B.

- lane_a: Command / CLI / UIA / CDP (zero focus steal).
  Examples: "switch to notepad", "run codex fix test", "status", "open calculator".
- lane_b: Complex Visual GUI (agent_cursor mode).
  Examples: "drag slider to 50%", "click canvas icon at 400,300".
"""

from __future__ import annotations

import re
import time
from typing import Any

# Lane B indicators: explicit visual/coordinate/pointer manipulation.
_LANE_B_PATTERNS = (
    re.compile(r"\b(?:drag|drop|swipe|scroll\s+to|hover\s+over|draw|sketch|paint|resize\s+by)\b", re.IGNORECASE),
    re.compile(r"\b(?:slider|knob|canvas|pixel|sprite|bounding\s+box|region|screenshot)\b", re.IGNORECASE),
    re.compile(r"\bat\s*\(?\s*\d{2,5}\s*,\s*\d{2,5}\s*\)?", re.IGNORECASE),
    re.compile(r"\b(?:x\s*=?\s*\d+|y\s*=?\s*\d+)\b", re.IGNORECASE),
    re.compile(r"\b(?:double[\s-]?click|right[\s-]?click)\s+(?:on\s+)?(?:the\s+)?(?:icon|image|canvas|node|chart)\b", re.IGNORECASE),
)

# Lane A indicators: deterministic app switching, CLI, UIA, status, window control.
_LANE_A_PATTERNS = (
    re.compile(r"\b(?:switch\s+to|focus|open|launch|close|minimize|maximize|mute|unmute|status|stop|sleep)\b", re.IGNORECASE),
    re.compile(r"\b(?:run|exec|execute|git|pytest|python|codex|npm|pip|powershell|terminal|cmd|cli)\b", re.IGNORECASE),
    re.compile(r"\b(?:list\s+windows|find\s+window|read\s+clipboard|copy|paste|type\s+into)\b", re.IGNORECASE),
)


def route_request(text: str) -> dict[str, Any]:
    """Classify a natural-language request into 'lane_a' or 'lane_b'."""
    t0 = time.perf_counter()
    raw = str(text or "").strip()
    norm = " ".join(raw.split()).lower()

    if not norm:
        return {
            "lane": "lane_a",
            "mode": "zero_focus_steal",
            "reason": "empty_input_default",
            "confidence": 0.5,
            "raw": raw,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 3),
        }

    for pat in _LANE_B_PATTERNS:
        m = pat.search(norm)
        if m:
            return {
                "lane": "lane_b",
                "mode": "agent_cursor",
                "reason": f"visual_gui_pattern:{m.group(0)}",
                "confidence": 0.9,
                "raw": raw,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000, 3),
            }

    for pat in _LANE_A_PATTERNS:
        m = pat.search(norm)
        if m:
            return {
                "lane": "lane_a",
                "mode": "zero_focus_steal",
                "reason": f"command_uia_pattern:{m.group(0)}",
                "confidence": 0.9,
                "raw": raw,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000, 3),
            }

    # Default to Lane A (zero focus steal) unless visual GUI action is requested.
    return {
        "lane": "lane_a",
        "mode": "zero_focus_steal",
        "reason": "default_lane_a",
        "confidence": 0.6,
        "raw": raw,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000, 3),
    }


if __name__ == "__main__":
    import sys

    query = " ".join(sys.argv[1:]) if len(sys.argv) > 1 else "status"
    print(route_request(query))
