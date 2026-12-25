"""Safety guards, elevation checks, capture pruning, and global abort state."""

from __future__ import annotations

import ctypes
import threading
from pathlib import Path
from typing import Any

import pyautogui
import win32con
import win32gui
import win32security

pyautogui.FAILSAFE = True
pyautogui.PAUSE = 0.01

_abort_event = threading.Event()
_TOKEN_QUERY = 0x0008
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_TOKEN_ELEVATION = 20


def reset_abort() -> None:
    _abort_event.clear()


def trigger_abort() -> None:
    _abort_event.set()


def is_aborted() -> bool:
    return _abort_event.is_set()


def is_current_process_elevated() -> bool:
    try:
        token = win32security.OpenProcessToken(
            ctypes.windll.kernel32.GetCurrentProcess(), _TOKEN_QUERY
        )
        try:
            elev = win32security.GetTokenInformation(token, _TOKEN_ELEVATION)
            return bool(elev)
        finally:
            token.Close()
    except Exception:
        return False


def is_hwnd_elevated(hwnd: int) -> bool:
    """Return True if the owning process is elevated and this process is not."""
    if not hwnd or not win32gui.IsWindow(hwnd):
        return False
    if is_current_process_elevated():
        return False

    pid = ctypes.c_ulong(0)
    ctypes.windll.user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
    if pid.value == 0:
        return False

    hproc = ctypes.windll.kernel32.OpenProcess(
        _PROCESS_QUERY_LIMITED_INFORMATION, False, pid.value
    )
    if not hproc:
        # Access denied on a limited-query open usually indicates higher integrity.
        return ctypes.GetLastError() == 5

    try:
        htok = ctypes.c_void_p()
        if not ctypes.windll.advapi32.OpenProcessToken(
            hproc, _TOKEN_QUERY, ctypes.byref(htok)
        ):
            return ctypes.GetLastError() == 5
        try:
            elev = ctypes.c_ulong(0)
            ret_len = ctypes.c_ulong(0)
            ok = ctypes.windll.advapi32.GetTokenInformation(
                htok,
                _TOKEN_ELEVATION,
                ctypes.byref(elev),
                ctypes.sizeof(elev),
                ctypes.byref(ret_len),
            )
            return bool(ok and elev.value)
        finally:
            ctypes.windll.kernel32.CloseHandle(htok)
    finally:
        ctypes.windll.kernel32.CloseHandle(hproc)


def check_foreground(target_hwnd: int) -> dict[str, Any]:
    """Verify target window exists, is not UIPI-blocked, and holds foreground focus."""
    if is_aborted():
        return {"ok": False, "error": "ABORTED", "detail": "Abort flag is set."}
    if not target_hwnd or not win32gui.IsWindow(target_hwnd):
        return {
            "ok": False,
            "error": "WINDOW_NOT_FOUND",
            "detail": f"HWND {target_hwnd} is not a valid window.",
        }
    if is_hwnd_elevated(target_hwnd):
        return {
            "ok": False,
            "error": "ELEVATED_WINDOW_BLOCKED",
            "detail": "Target window is running elevated (admin); non-elevated input is blocked by UIPI.",
        }
    fg = win32gui.GetForegroundWindow()
    if fg != target_hwnd:
        fg_title = win32gui.GetWindowText(fg) if fg else ""
        tgt_title = win32gui.GetWindowText(target_hwnd)
        return {
            "ok": False,
            "error": "FOREGROUND_MISMATCH",
            "detail": f"Expected HWND {target_hwnd} ({tgt_title!r}), got foreground HWND {fg} ({fg_title!r}).",
            "expected_hwnd": target_hwnd,
            "actual_hwnd": fg,
            "actual_title": fg_title,
        }
    return {"ok": True, "hwnd": target_hwnd}


def prune_captures(captures_dir: Path, max_files: int = 10) -> int:
    """Keep at most max_files image captures in captures_dir, deleting oldest first."""
    if not captures_dir.exists():
        return 0
    files = [
        p
        for p in captures_dir.iterdir()
        if p.is_file() and p.suffix.lower() in {".jpg", ".jpeg", ".png"}
    ]
    files.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    removed = 0
    for old in files[max_files:]:
        try:
            old.unlink()
            removed += 1
        except OSError:
            pass
    return removed


def get_window_state_snapshot(hwnd: int) -> dict[str, Any]:
    fg = win32gui.GetForegroundWindow()
    title = win32gui.GetWindowText(hwnd) if hwnd and win32gui.IsWindow(hwnd) else ""
    fg_title = win32gui.GetWindowText(fg) if fg else ""
    is_min = bool(win32gui.IsIconic(hwnd)) if hwnd and win32gui.IsWindow(hwnd) else False
    return {
        "hwnd": hwnd,
        "title": title,
        "is_active": fg == hwnd,
        "is_minimized": is_min,
        "foreground_hwnd": fg,
        "foreground_title": fg_title,
    }


def is_win32_window(hwnd: int) -> bool:
    return bool(hwnd and win32gui.IsWindow(hwnd) and win32gui.IsWindowVisible(hwnd))
