"""Smooth cubic-Bezier agent cursor via Win32 SendInput with instant user-yield.

Features:
- Cubic-Bezier eased trajectory with slow / default / fast speed profiles.
- Snapshots original cursor (x, y) before moving and restores it when
  restore_cursor=True and the action was uninterrupted.
- Polls physical mouse deviation during each glide step and aborts/yields
  immediately (<20ms) if the user moves the mouse, double-taps Esc, or sets
  the abort flag / .runtime/STOP file.
- Enforces foreground window check against target_hwnd when provided
  (returns error="FOREGROUND_MISMATCH" if wrong window is focused).
- Supports actions: glide_only, click, double_click, right_click, drag.
"""

from __future__ import annotations

import ctypes
import math
import random
import threading
import time
from ctypes import wintypes
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
RUNTIME_DIR = ROOT / ".runtime"
STOP_FILE = RUNTIME_DIR / "STOP"

# Win32 constants
INPUT_MOUSE = 0
MOUSEEVENTF_MOVE = 0x0001
MOUSEEVENTF_LEFTDOWN = 0x0002
MOUSEEVENTF_LEFTUP = 0x0004
MOUSEEVENTF_RIGHTDOWN = 0x0008
MOUSEEVENTF_RIGHTUP = 0x0010
MOUSEEVENTF_VIRTUALDESK = 0x4000
MOUSEEVENTF_ABSOLUTE = 0x8000

SM_XVIRTUALSCREEN = 76
SM_YVIRTUALSCREEN = 77
SM_CXVIRTUALSCREEN = 78
SM_CYVIRTUALSCREEN = 79

VK_ESCAPE = 0x1B

SPEED_PROFILES: dict[str, dict[str, float]] = {
    "slow": {"min_s": 0.48, "max_s": 0.90, "px_per_s": 680.0, "step_ms": 8.0},
    "default": {"min_s": 0.22, "max_s": 0.46, "px_per_s": 1500.0, "step_ms": 7.0},
    "fast": {"min_s": 0.10, "max_s": 0.22, "px_per_s": 3200.0, "step_ms": 5.0},
}

DEVIATION_THRESHOLD_PX = 18

_user32 = ctypes.windll.user32
_ABORT_EVENT = threading.Event()
_ESC_LAST_DOWN = 0.0
_ESC_WAS_DOWN = False


class MOUSEINPUT(ctypes.Structure):
    _fields_ = [
        ("dx", wintypes.LONG),
        ("dy", wintypes.LONG),
        ("mouseData", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ctypes.POINTER(wintypes.ULONG)),
    ]


class _INPUT_UNION(ctypes.Union):
    _fields_ = [("mi", MOUSEINPUT)]


class INPUT(ctypes.Structure):
    _anonymous_ = ("u",)
    _fields_ = [
        ("type", wintypes.DWORD),
        ("u", _INPUT_UNION),
    ]


class POINT(ctypes.Structure):
    _fields_ = [("x", wintypes.LONG), ("y", wintypes.LONG)]


def set_abort(flag: bool = True) -> None:
    if flag:
        _ABORT_EVENT.set()
    else:
        _ABORT_EVENT.clear()


def clear_abort() -> None:
    _ABORT_EVENT.clear()


def get_cursor_pos() -> tuple[int, int]:
    pt = POINT()
    if _user32.GetCursorPos(ctypes.byref(pt)):
        return int(pt.x), int(pt.y)
    return 0, 0


def _check_escape_double_tap() -> bool:
    global _ESC_LAST_DOWN, _ESC_WAS_DOWN
    state = _user32.GetAsyncKeyState(VK_ESCAPE)
    is_down = bool(state & 0x8000)
    triggered = False
    if is_down and not _ESC_WAS_DOWN:
        now = time.monotonic()
        if now - _ESC_LAST_DOWN <= 0.65:
            triggered = True
        _ESC_LAST_DOWN = now
    _ESC_WAS_DOWN = is_down
    return triggered


def _should_abort() -> str | None:
    if _ABORT_EVENT.is_set():
        return "ABORT_FLAG"
    if STOP_FILE.exists():
        return "STOP_FILE"
    if _check_escape_double_tap():
        return "ESC_X2"
    return None


def _to_absolute(x: int, y: int) -> tuple[int, int]:
    vx = _user32.GetSystemMetrics(SM_XVIRTUALSCREEN)
    vy = _user32.GetSystemMetrics(SM_YVIRTUALSCREEN)
    vw = max(1, _user32.GetSystemMetrics(SM_CXVIRTUALSCREEN) - 1)
    vh = max(1, _user32.GetSystemMetrics(SM_CYVIRTUALSCREEN) - 1)
    ax = int(round((x - vx) * 65535.0 / vw))
    ay = int(round((y - vy) * 65535.0 / vh))
    return max(0, min(65535, ax)), max(0, min(65535, ay))


def _send_mouse(flags: int, x: int | None = None, y: int | None = None) -> None:
    dx, dy = 0, 0
    if x is not None and y is not None:
        dx, dy = _to_absolute(x, y)
        flags |= MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK
    inp = INPUT(
        type=INPUT_MOUSE,
        mi=MOUSEINPUT(dx=dx, dy=dy, mouseData=0, dwFlags=flags, time=0, dwExtraInfo=None),
    )
    _user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(INPUT))


def _cubic_bezier(
    t: float,
    p0: tuple[float, float],
    p1: tuple[float, float],
    p2: tuple[float, float],
    p3: tuple[float, float],
) -> tuple[float, float]:
    u = 1.0 - t
    x = (u**3) * p0[0] + 3 * (u**2) * t * p1[0] + 3 * u * (t**2) * p2[0] + (t**3) * p3[0]
    y = (u**3) * p0[1] + 3 * (u**2) * t * p1[1] + 3 * u * (t**2) * p2[1] + (t**3) * p3[1]
    return x, y


def _ease_in_out_cubic(t: float) -> float:
    return 4 * t * t * t if t < 0.5 else 1 - ((-2 * t + 2) ** 3) / 2


def _make_control_points(
    start: tuple[int, int],
    end: tuple[int, int],
) -> tuple[tuple[float, float], tuple[float, float]]:
    sx, sy = float(start[0]), float(start[1])
    ex, ey = float(end[0]), float(end[1])
    dx, dy = ex - sx, ey - sy
    dist = math.hypot(dx, dy)
    if dist < 2.0:
        return (sx, sy), (ex, ey)
    # Subtle natural arc perpendicular to line segment.
    nx, ny = -dy / dist, dx / dist
    arc = min(48.0, dist * 0.16) * (1.0 if random.random() >= 0.5 else -1.0)
    p1 = (sx + dx * 0.28 + nx * arc, sy + dy * 0.28 + ny * arc)
    p2 = (sx + dx * 0.72 + nx * arc * 0.65, sy + dy * 0.72 + ny * arc * 0.65)
    return p1, p2


def _notify_overlay(x: int, y: int, ripple: bool = False) -> None:
    try:
        from overlay_canvas import show_cursor_marker

        show_cursor_marker(int(x), int(y), ripple=ripple)
    except Exception:
        pass


def _check_fg(target_hwnd: int | None) -> dict[str, Any] | None:
    if not target_hwnd:
        return None
    fg = int(_user32.GetForegroundWindow())
    if fg != int(target_hwnd):
        return {
            "ok": False,
            "error": "FOREGROUND_MISMATCH",
            "expected_hwnd": int(target_hwnd),
            "actual_hwnd": fg,
        }
    return None


def _glide_to(
    target_x: int,
    target_y: int,
    mouse_speed: str = "default",
    target_hwnd: int | None = None,
    emit_overlay: bool = False,
) -> dict[str, Any]:
    prof = SPEED_PROFILES.get(mouse_speed.lower(), SPEED_PROFILES["default"])
    start = get_cursor_pos()
    dist = math.hypot(target_x - start[0], target_y - start[1])
    duration = max(prof["min_s"], min(prof["max_s"], dist / max(1.0, prof["px_per_s"])))
    step_s = prof["step_ms"] / 1000.0
    steps = max(4, int(math.ceil(duration / step_s)))

    p0 = (float(start[0]), float(start[1]))
    p3 = (float(target_x), float(target_y))
    p1, p2 = _make_control_points(start, (target_x, target_y))

    expected_x, expected_y = start
    t0 = time.monotonic()

    for i in range(1, steps + 1):
        reason = _should_abort()
        if reason:
            return {"ok": False, "aborted": True, "reason": reason, "steps_done": i - 1}

        fg_err = _check_fg(target_hwnd)
        if fg_err:
            return fg_err

        # Detect physical user mouse deviation from last commanded point.
        cur_x, cur_y = get_cursor_pos()
        if math.hypot(cur_x - expected_x, cur_y - expected_y) > DEVIATION_THRESHOLD_PX:
            return {
                "ok": False,
                "aborted": True,
                "reason": "USER_MOUSE_DEVIATION",
                "deviation_px": round(math.hypot(cur_x - expected_x, cur_y - expected_y), 1),
                "steps_done": i - 1,
            }

        raw_t = i / steps
        eased = _ease_in_out_cubic(raw_t)
        nx_f, ny_f = _cubic_bezier(eased, p0, p1, p2, p3)
        nx, ny = int(round(nx_f)), int(round(ny_f))
        _send_mouse(MOUSEEVENTF_MOVE, nx, ny)
        expected_x, expected_y = nx, ny

        if emit_overlay and (i % 4 == 0 or i == steps):
            _notify_overlay(nx, ny, ripple=False)

        target_time = t0 + (duration * raw_t)
        sleep_s = target_time - time.monotonic()
        if sleep_s > 0:
            time.sleep(sleep_s)

    return {"ok": True, "aborted": False, "from": start, "to": (target_x, target_y), "steps": steps}


def move_and_act(
    x: int,
    y: int,
    action: str = "glide_only",
    mouse_speed: str = "default",
    restore_cursor: bool = True,
    target_hwnd: int | None = None,
    drag_to: tuple[int, int] | None = None,
    emit_overlay: bool = False,
) -> dict[str, Any]:
    """Move cursor smoothly along a cubic-Bezier curve and perform action.

    action: "glide_only" | "click" | "double_click" | "right_click" | "drag"
    """
    t0 = time.monotonic()
    act = action.lower().strip()
    if act not in {"glide_only", "click", "double_click", "right_click", "drag"}:
        return {"ok": False, "error": "INVALID_ACTION", "action": action}

    fg_err = _check_fg(target_hwnd)
    if fg_err:
        return fg_err

    origin = get_cursor_pos()
    glide_res = _glide_to(int(x), int(y), mouse_speed=mouse_speed, target_hwnd=target_hwnd, emit_overlay=emit_overlay)
    if not glide_res.get("ok"):
        glide_res["origin"] = origin
        glide_res["restored"] = False
        glide_res["elapsed_ms"] = round((time.monotonic() - t0) * 1000.0, 1)
        return glide_res

    fg_err = _check_fg(target_hwnd)
    if fg_err:
        return fg_err

    if act == "click":
        _notify_overlay(int(x), int(y), ripple=True)
        _send_mouse(MOUSEEVENTF_LEFTDOWN)
        time.sleep(0.025)
        _send_mouse(MOUSEEVENTF_LEFTUP)
    elif act == "double_click":
        _notify_overlay(int(x), int(y), ripple=True)
        for _ in range(2):
            _send_mouse(MOUSEEVENTF_LEFTDOWN)
            time.sleep(0.02)
            _send_mouse(MOUSEEVENTF_LEFTUP)
            time.sleep(0.055)
    elif act == "right_click":
        _notify_overlay(int(x), int(y), ripple=True)
        _send_mouse(MOUSEEVENTF_RIGHTDOWN)
        time.sleep(0.025)
        _send_mouse(MOUSEEVENTF_RIGHTUP)
    elif act == "drag":
        if drag_to is None:
            return {"ok": False, "error": "MISSING_DRAG_TO"}
        _send_mouse(MOUSEEVENTF_LEFTDOWN)
        time.sleep(0.03)
        drag_res = _glide_to(
            int(drag_to[0]),
            int(drag_to[1]),
            mouse_speed=mouse_speed,
            target_hwnd=target_hwnd,
            emit_overlay=emit_overlay,
        )
        _send_mouse(MOUSEEVENTF_LEFTUP)
        if not drag_res.get("ok"):
            drag_res["origin"] = origin
            drag_res["restored"] = False
            drag_res["elapsed_ms"] = round((time.monotonic() - t0) * 1000.0, 1)
            return drag_res

    restored = False
    if restore_cursor and not _should_abort():
        _send_mouse(MOUSEEVENTF_MOVE, origin[0], origin[1])
        restored = True

    return {
        "ok": True,
        "action": act,
        "mouse_speed": mouse_speed,
        "origin": origin,
        "target": (int(x), int(y)),
        "drag_to": drag_to,
        "restored": restored,
        "final_pos": get_cursor_pos(),
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 1),
    }


def glide_to(
    x: int,
    y: int,
    mouse_speed: str = "default",
    restore_cursor: bool = True,
    target_hwnd: int | None = None,
) -> dict[str, Any]:
    return move_and_act(
        x=x,
        y=y,
        action="glide_only",
        mouse_speed=mouse_speed,
        restore_cursor=restore_cursor,
        target_hwnd=target_hwnd,
    )
