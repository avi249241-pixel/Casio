"""Casio Surface B click-through target reticle overlay.

Provides explicit 64-bit-safe Win32 ctypes setup for capture exclusion
(WDA_EXCLUDEFROMCAPTURE), Per-Monitor V2 DPI awareness, and click-through
non-activating window styles, plus corner-bracket reticle geometry.
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import json
import time
from pathlib import Path
from typing import Any

import context_store

GWL_EXSTYLE = -20
WS_EX_LAYERED = 0x00080000
WS_EX_TRANSPARENT = 0x00000020
WS_EX_TOPMOST = 0x00000008
WS_EX_NOACTIVATE = 0x08000000
WS_EX_TOOLWINDOW = 0x00000080
SW_SHOWNOACTIVATE = 4

OVERLAY_EX_STYLE = (
    WS_EX_LAYERED
    | WS_EX_TRANSPARENT
    | WS_EX_TOPMOST
    | WS_EX_NOACTIVATE
    | WS_EX_TOOLWINDOW
)

WDA_EXCLUDEFROMCAPTURE = 0x00000011
DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4


def get_runtime_dir() -> Path:
    return context_store.get_casio_root() / ".runtime"


def get_overlay_cmd_file() -> Path:
    return get_runtime_dir() / "overlay_cmd.jsonl"


def configure_overlay_win32_apis(user32: Any) -> None:
    """Apply explicit 64-bit-safe argtypes/restype for overlay Win32 calls."""
    user32.SetWindowDisplayAffinity.argtypes = [wintypes.HWND, wintypes.DWORD]
    user32.SetWindowDisplayAffinity.restype = wintypes.BOOL
    user32.SetProcessDpiAwarenessContext.argtypes = [ctypes.c_void_p]
    user32.SetProcessDpiAwarenessContext.restype = wintypes.BOOL
    user32.GetWindowLongPtrW.argtypes = [wintypes.HWND, ctypes.c_int]
    user32.GetWindowLongPtrW.restype = ctypes.c_ssize_t
    user32.SetWindowLongPtrW.argtypes = [wintypes.HWND, ctypes.c_int, ctypes.c_ssize_t]
    user32.SetWindowLongPtrW.restype = ctypes.c_ssize_t


def apply_overlay_window_flags(hwnd: int, user32: Any | None = None) -> dict[str, Any]:
    """Enable Per-Monitor V2 DPI, capture exclusion, and click-through non-activating style."""
    api = user32 if user32 is not None else ctypes.WinDLL("user32", use_last_error=True)
    configure_overlay_win32_apis(api)

    dpi_ok = bool(api.SetProcessDpiAwarenessContext(ctypes.c_void_p(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2)))
    affinity_ok = bool(api.SetWindowDisplayAffinity(wintypes.HWND(int(hwnd)), wintypes.DWORD(WDA_EXCLUDEFROMCAPTURE)))
    window = wintypes.HWND(int(hwnd))
    ctypes.set_last_error(0)
    prev_style = int(api.GetWindowLongPtrW(window, GWL_EXSTYLE))
    style_error = ctypes.get_last_error() if prev_style == 0 else 0
    new_style = prev_style | OVERLAY_EX_STYLE
    if not style_error:
        ctypes.set_last_error(0)
        previous = api.SetWindowLongPtrW(window, GWL_EXSTYLE, ctypes.c_ssize_t(new_style))
        style_error = ctypes.get_last_error() if previous == 0 else 0

    return {
        "ok": affinity_ok and not style_error,
        "style_error": style_error,
        "hwnd": int(hwnd),
        "dpi_v2": dpi_ok,
        "exclude_from_capture": affinity_ok,
        "affinity_flag": WDA_EXCLUDEFROMCAPTURE,
        "ex_style": new_style,
    }


def compute_corner_brackets(
    x: int,
    y: int,
    w: int,
    h: int,
    arm_px: int = 14,
    stroke_px: int = 2,
) -> dict[str, Any]:
    """Return the 4 corner L-bracket line segments around target rectangle."""
    x1 = int(x)
    y1 = int(y)
    x2 = x1 + max(0, int(w))
    y2 = y1 + max(0, int(h))
    stroke = max(1, int(stroke_px))
    if int(w) <= 0 or int(h) <= 0:
        return {"arm_px": 0, "stroke_px": stroke, "corners": 0, "segments": []}
    arm = min(max(1, int(arm_px)), int(w), int(h))
    segments = [
        # Top-left
        ((x1, y1), (x1 + arm, y1)),
        ((x1, y1), (x1, y1 + arm)),
        # Top-right
        ((x2, y1), (x2 - arm, y1)),
        ((x2, y1), (x2, y1 + arm)),
        # Bottom-left
        ((x1, y2), (x1 + arm, y2)),
        ((x1, y2), (x1, y2 - arm)),
        # Bottom-right
        ((x2, y2), (x2 - arm, y2)),
        ((x2, y2), (x2, y2 - arm)),
    ]
    return {
        "arm_px": arm,
        "stroke_px": stroke,
        "corners": 4,
        "segments": segments,
    }


def _emit_cmd(payload: dict[str, Any]) -> None:
    cmd_file = get_overlay_cmd_file()
    cmd_file.parent.mkdir(parents=True, exist_ok=True)
    payload.setdefault("ts", time.time())
    with cmd_file.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(payload) + "\n")


def annotate_target(
    x: int,
    y: int,
    width: int,
    height: int,
    label: str = "",
    shape: str = "box",
    duration_s: float = 3.0,
) -> dict[str, Any]:
    """Queue a corner-bracket reticle annotation on the click-through overlay."""
    brackets = compute_corner_brackets(x, y, width, height)
    if not brackets["segments"]:
        return {"ok": False, "error_code": "INVALID_OVERLAY_DIMENSIONS"}
    cmd = {
        "kind": "annotate",
        "x": int(x),
        "y": int(y),
        "width": int(width),
        "height": int(height),
        "label": str(label),
        "shape": str(shape).lower(),
        "duration_s": max(0.2, float(duration_s)),
        "brackets": brackets,
    }
    _emit_cmd(cmd)
    return {"ok": True, **cmd}


def show_cursor_marker(x: int, y: int, ripple: bool = False) -> dict[str, Any]:
    """Queue a cursor marker annotation on the overlay."""
    cmd = {
        "kind": "cursor",
        "x": int(x),
        "y": int(y),
        "ripple": bool(ripple),
        "duration_s": 1.2,
    }
    _emit_cmd(cmd)
    return {"ok": True, **cmd}
