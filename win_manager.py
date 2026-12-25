"""Win32 DPI initialization, window enumeration, HWND caching, focusing, and app launch."""

from __future__ import annotations

import ctypes
import shlex
import subprocess
import time
from typing import Any

import win32con
import win32gui
import win32process

from safety import is_hwnd_elevated

_DWMWA_EXTENDED_FRAME_BOUNDS = 9
_DWMWA_CLOAKED = 14
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_HWND_CACHE: dict[str, int] = {}
_DPI_MODE: str = "uninitialized"


def init_dpi_awareness() -> str:
    """Enable true Per-Monitor V2 DPI awareness once at process startup."""
    global _DPI_MODE
    if _DPI_MODE != "uninitialized":
        return _DPI_MODE

    try:
        res = ctypes.windll.user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))
        if res:
            _DPI_MODE = "per_monitor_v2"
            return _DPI_MODE
    except Exception:
        pass

    try:
        hr = ctypes.windll.shcore.SetProcessDpiAwareness(2)
        if hr in (0, -2147024891):  # S_OK or E_ACCESSDENIED (already set)
            _DPI_MODE = "per_monitor_v2_shcore" if hr == 0 else "already_set"
            return _DPI_MODE
    except Exception:
        pass

    try:
        ctypes.windll.user32.SetProcessDPIAware()
        _DPI_MODE = "system_aware_legacy"
    except Exception:
        _DPI_MODE = "failed"
    return _DPI_MODE


def get_dpi_mode() -> str:
    return _DPI_MODE


def is_window_cloaked(hwnd: int) -> bool:
    """Return True for DWM-cloaked windows (e.g. hidden UWP CoreWindow hosts)."""
    try:
        cloaked = ctypes.c_int(0)
        hr = ctypes.windll.dwmapi.DwmGetWindowAttribute(
            ctypes.c_void_p(hwnd),
            ctypes.c_uint(_DWMWA_CLOAKED),
            ctypes.byref(cloaked),
            ctypes.sizeof(cloaked),
        )
        return hr == 0 and cloaked.value != 0
    except Exception:
        return False


def get_window_rect(hwnd: int) -> dict[str, int]:
    """Return extended DWM frame bounds (no invisible shadow border) or GetWindowRect fallback."""
    rect = (ctypes.c_long * 4)()
    hr = ctypes.windll.dwmapi.DwmGetWindowAttribute(
        ctypes.c_void_p(hwnd),
        ctypes.c_uint(_DWMWA_EXTENDED_FRAME_BOUNDS),
        ctypes.byref(rect),
        ctypes.sizeof(rect),
    )
    if hr == 0:
        left, top, right, bottom = rect[0], rect[1], rect[2], rect[3]
    else:
        left, top, right, bottom = win32gui.GetWindowRect(hwnd)
    return {
        "left": int(left),
        "top": int(top),
        "right": int(right),
        "bottom": int(bottom),
        "width": max(0, int(right - left)),
        "height": max(0, int(bottom - top)),
    }


def _get_process_name(pid: int) -> str:
    if not pid:
        return ""
    hproc = ctypes.windll.kernel32.OpenProcess(
        _PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid)
    )
    if not hproc:
        return ""
    try:
        size = ctypes.c_ulong(512)
        buf = ctypes.create_unicode_buffer(size.value)
        ok = ctypes.windll.kernel32.QueryFullProcessImageNameW(
            hproc, 0, buf, ctypes.byref(size)
        )
        if not ok:
            return ""
        path = buf.value
        return path.rsplit("\\", 1)[-1] if "\\" in path else path
    except Exception:
        return ""
    finally:
        ctypes.windll.kernel32.CloseHandle(hproc)


def get_window_info(hwnd: int, fg_hwnd: int | None = None) -> dict[str, Any]:
    if fg_hwnd is None:
        fg_hwnd = win32gui.GetForegroundWindow()
    title = win32gui.GetWindowText(hwnd)
    _, pid = win32process.GetWindowThreadProcessId(hwnd)
    rect = get_window_rect(hwnd)
    return {
        "hwnd": int(hwnd),
        "title": title,
        "process": _get_process_name(pid),
        "pid": int(pid),
        "rect": rect,
        "is_active": int(hwnd) == int(fg_hwnd),
        "is_minimized": bool(win32gui.IsIconic(hwnd)),
        "is_elevated": is_hwnd_elevated(hwnd),
    }


def list_windows(
    include_minimized: bool = False, filter_text: str = ""
) -> list[dict[str, Any]]:
    fg = win32gui.GetForegroundWindow()
    needle = filter_text.strip().lower()
    results: list[dict[str, Any]] = []

    def _enum(hwnd: int, _extra: Any) -> bool:
        if not win32gui.IsWindowVisible(hwnd):
            return True
        if is_window_cloaked(hwnd):
            return True
        is_min = bool(win32gui.IsIconic(hwnd))
        if is_min and not include_minimized:
            return True
        title = win32gui.GetWindowText(hwnd).strip()
        if not title:
            return True
        info = get_window_info(hwnd, fg_hwnd=fg)
        if not is_min and (info["rect"]["width"] < 20 or info["rect"]["height"] < 20):
            return True
        if needle:
            hay = f"{title} {info['process']}".lower()
            if needle not in hay:
                return True
        results.append(info)
        return True

    win32gui.EnumWindows(_enum, None)
    results.sort(key=lambda w: (not w["is_active"], w["is_minimized"], -(w["rect"]["width"] * w["rect"]["height"])))
    return results


def resolve_window(target: str | int) -> dict[str, Any] | None:
    if isinstance(target, int) or (isinstance(target, str) and target.strip().isdigit()):
        hwnd = int(target)
        if win32gui.IsWindow(hwnd):
            return get_window_info(hwnd)
        return None

    key = target.strip().lower()
    if not key:
        return None

    cached = _HWND_CACHE.get(key)
    if cached and win32gui.IsWindow(cached) and win32gui.IsWindowVisible(cached):
        info = get_window_info(cached)
        if key in info["title"].lower() or key in info["process"].lower():
            return info
        _HWND_CACHE.pop(key, None)

    wins = list_windows(include_minimized=True)
    exact = [w for w in wins if w["title"].lower() == key or w["process"].lower() == key]
    candidates = exact or [w for w in wins if key in w["title"].lower() or key in w["process"].lower()]
    if not candidates:
        return None

    candidates.sort(
        key=lambda w: (
            w["process"].lower() != "applicationframehost.exe"
            and any(c["process"].lower() == "applicationframehost.exe" for c in candidates),
            not w["is_active"],
            w["is_minimized"],
            -(w["rect"]["width"] * w["rect"]["height"]),
        )
    )
    chosen = candidates[0]
    _HWND_CACHE[key] = chosen["hwnd"]
    return chosen


def focus_window(target: str | int, timeout_s: float = 1.5) -> dict[str, Any]:
    info = resolve_window(target)
    if not info:
        return {"ok": False, "error": "WINDOW_NOT_FOUND", "detail": f"No window matching {target!r}."}

    hwnd = info["hwnd"]
    if info["is_elevated"]:
        return {
            "ok": False,
            "error": "ELEVATED_WINDOW_BLOCKED",
            "detail": f"Window {info['title']!r} is elevated (admin).",
            "window": info,
        }

    try:
        if win32gui.IsIconic(hwnd):
            win32gui.ShowWindow(hwnd, win32con.SW_RESTORE)
        else:
            win32gui.ShowWindow(hwnd, win32con.SW_SHOW)

        fg_hwnd = win32gui.GetForegroundWindow()
        if fg_hwnd != hwnd:
            cur_tid = ctypes.windll.kernel32.GetCurrentThreadId()
            fg_tid = ctypes.windll.user32.GetWindowThreadProcessId(fg_hwnd, None) if fg_hwnd else 0
            tgt_tid = ctypes.windll.user32.GetWindowThreadProcessId(hwnd, None)

            attached_fg = False
            attached_tgt = False
            try:
                if fg_tid and fg_tid != cur_tid:
                    attached_fg = bool(ctypes.windll.user32.AttachThreadInput(cur_tid, fg_tid, True))
                if tgt_tid and tgt_tid != cur_tid:
                    attached_tgt = bool(ctypes.windll.user32.AttachThreadInput(cur_tid, tgt_tid, True))
                win32gui.BringWindowToTop(hwnd)
                win32gui.SetForegroundWindow(hwnd)
            except Exception:
                # Harmless Alt press/release fallback to satisfy Windows foreground lock.
                ctypes.windll.user32.keybd_event(0x12, 0, 0, 0)
                ctypes.windll.user32.keybd_event(0x12, 0, 2, 0)
                try:
                    win32gui.SetForegroundWindow(hwnd)
                except Exception:
                    pass
            finally:
                if attached_tgt:
                    ctypes.windll.user32.AttachThreadInput(cur_tid, tgt_tid, False)
                if attached_fg:
                    ctypes.windll.user32.AttachThreadInput(cur_tid, fg_tid, False)

        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if win32gui.GetForegroundWindow() == hwnd:
                return {"ok": True, "window": get_window_info(hwnd)}
            time.sleep(0.03)

        fg_after = win32gui.GetForegroundWindow()
        return {
            "ok": False,
            "error": "FOCUS_FAILED",
            "detail": f"Could not bring HWND {hwnd} ({info['title']!r}) to foreground (current fg={fg_after}).",
            "window": get_window_info(hwnd),
        }
    except Exception as exc:
        return {"ok": False, "error": "FOCUS_EXCEPTION", "detail": str(exc), "window": info}


def launch_app(
    command: str, wait_title: str = "", timeout_s: float = 5.0
) -> dict[str, Any]:
    cmd_str = command.strip()
    if not cmd_str:
        return {"ok": False, "error": "INVALID_COMMAND", "detail": "Command is empty."}

    t0 = time.monotonic()
    before_hwnds = {w["hwnd"] for w in list_windows(include_minimized=True)}
    try:
        args = shlex.split(cmd_str, posix=False)
        proc = subprocess.Popen(
            args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
        )
    except FileNotFoundError:
        return {"ok": False, "error": "APP_NOT_FOUND", "detail": f"Executable not found: {cmd_str}"}
    except Exception as exc:
        return {"ok": False, "error": "LAUNCH_FAILED", "detail": str(exc)}

    deadline = time.monotonic() + timeout_s
    needle = wait_title.strip().lower()
    while time.monotonic() < deadline:
        wins = list_windows(include_minimized=False)
        if needle:
            matches = [w for w in wins if needle in w["title"].lower() or needle in w["process"].lower()]
            if matches:
                matches.sort(key=lambda w: w["hwnd"] not in before_hwnds)
                return {
                    "ok": True,
                    "pid": proc.pid,
                    "window": matches[0],
                    "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
                }
        else:
            new_wins = [w for w in wins if w["hwnd"] not in before_hwnds or w["pid"] == proc.pid]
            if new_wins:
                return {
                    "ok": True,
                    "pid": proc.pid,
                    "window": new_wins[0],
                    "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
                }
        time.sleep(0.08)

    return {
        "ok": True,
        "pid": proc.pid,
        "window": None,
        "warning": f"Process started (pid={proc.pid}), no matching window appeared within {timeout_s}s.",
        "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
    }
