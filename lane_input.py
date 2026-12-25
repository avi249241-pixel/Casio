"""Mouse, keyboard, scroll, and safe CF_UNICODETEXT clipboard paste primitives."""

from __future__ import annotations

import time
from typing import Any

import pyautogui
import win32clipboard
import win32con

from safety import check_foreground
from win_manager import get_window_rect


def _read_unicode_clipboard() -> tuple[bool, str | None]:
    """Read clipboard text ONLY if CF_UNICODETEXT is available (never clobber images/files)."""
    try:
        win32clipboard.OpenClipboard()
        try:
            if not win32clipboard.IsClipboardFormatAvailable(win32con.CF_UNICODETEXT):
                return False, None
            data = win32clipboard.GetClipboardData(win32con.CF_UNICODETEXT)
            return True, str(data) if data is not None else ""
        finally:
            win32clipboard.CloseClipboard()
    except Exception:
        return False, None


def _write_unicode_clipboard(text: str) -> bool:
    for _ in range(3):
        try:
            win32clipboard.OpenClipboard()
            try:
                win32clipboard.EmptyClipboard()
                win32clipboard.SetClipboardData(win32con.CF_UNICODETEXT, text)
                return True
            finally:
                win32clipboard.CloseClipboard()
        except Exception:
            time.sleep(0.03)
    return False


def click_xy(
    hwnd: int,
    x: int,
    y: int,
    relative: bool = True,
    button: str = "left",
) -> dict[str, Any]:
    t0 = time.monotonic()
    guard = check_foreground(hwnd)
    if not guard["ok"]:
        return guard

    if relative:
        rect = get_window_rect(hwnd)
        sx = rect["left"] + int(x)
        sy = rect["top"] + int(y)
    else:
        sx, sy = int(x), int(y)

    btn = button.lower()
    if btn == "double":
        pyautogui.doubleClick(sx, sy)
    elif btn == "right":
        pyautogui.rightClick(sx, sy)
    else:
        pyautogui.click(sx, sy, button="left")

    return {
        "ok": True,
        "screen_x": sx,
        "screen_y": sy,
        "button": btn,
        "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
    }


def type_text(
    hwnd: int,
    text: str,
    method: str = "paste",
    press_enter: bool = False,
    settle_ms: int = 180,
) -> dict[str, Any]:
    t0 = time.monotonic()
    guard = check_foreground(hwnd)
    if not guard["ok"]:
        return guard

    used = method.lower()
    restored = False
    if used == "paste":
        had_text, prev_text = _read_unicode_clipboard()
        if not _write_unicode_clipboard(text):
            return {"ok": False, "error": "CLIPBOARD_WRITE_FAILED", "detail": "Could not write clipboard text."}
        pyautogui.hotkey("ctrl", "v")
        if settle_ms > 0:
            time.sleep(settle_ms / 1000.0)
        if had_text and prev_text is not None:
            restored = _write_unicode_clipboard(prev_text)
    else:
        pyautogui.write(text, interval=0.005)
        used = "keys"

    if press_enter:
        guard2 = check_foreground(hwnd)
        if not guard2["ok"]:
            return guard2
        pyautogui.press("enter")

    return {
        "ok": True,
        "method": used,
        "chars": len(text),
        "clipboard_restored": restored,
        "press_enter": press_enter,
        "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
    }


def press_hotkey(hwnd: int, keys: list[str]) -> dict[str, Any]:
    t0 = time.monotonic()
    guard = check_foreground(hwnd)
    if not guard["ok"]:
        return guard
    norm = [k.strip().lower() for k in keys if k and k.strip()]
    if not norm:
        return {"ok": False, "error": "INVALID_KEYS", "detail": "No keys provided."}
    if len(norm) == 1:
        pyautogui.press(norm[0])
    else:
        pyautogui.hotkey(*norm)
    return {
        "ok": True,
        "keys": norm,
        "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
    }


def scroll(
    hwnd: int,
    amount: int,
    x: int | None = None,
    y: int | None = None,
    relative: bool = True,
) -> dict[str, Any]:
    t0 = time.monotonic()
    guard = check_foreground(hwnd)
    if not guard["ok"]:
        return guard
    if x is not None and y is not None:
        if relative:
            rect = get_window_rect(hwnd)
            sx, sy = rect["left"] + int(x), rect["top"] + int(y)
        else:
            sx, sy = int(x), int(y)
        pyautogui.scroll(int(amount), x=sx, y=sy)
    else:
        pyautogui.scroll(int(amount))
    return {
        "ok": True,
        "amount": int(amount),
        "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
    }
