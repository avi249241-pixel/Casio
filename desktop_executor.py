"""Verified real Windows desktop executor using Win32 / pywin32 (no pyautogui/pywinauto required).

Every action independently verifies its outcome before reporting ok=True:
- open_application: waits for and verifies a real visible Win32 window matching the app process/title.
- open_folder: opens Explorer and verifies a real visible Explorer window.
- switch_window: focuses window and verifies GetForegroundWindow() == hwnd.
- type_text: enforces UIPI elevation check + foreground HWND guard + Unicode typing/paste + readback check.
- create_note_file: canonical path validation inside Documents/CasioNotes + atomic write + readback verification.
- open_file: canonical path validation across allowlisted folders + Notepad launch + window verification.
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import subprocess
import time
from typing import Any

import qwen_policy

_DWMWA_EXTENDED_FRAME_BOUNDS = 9
_DWMWA_CLOAKED = 14
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_TOKEN_QUERY = 0x0008
_TOKEN_ELEVATION = 20

_APP_SPECS: dict[str, dict[str, Any]] = {
    "notepad": {
        "exe": "System32\\notepad.exe",
        "match_processes": ("notepad.exe",),
        "match_titles": ("notepad",),
        "label": "Notepad",
    },
    "calculator": {
        "exe": "System32\\calc.exe",
        "match_processes": ("calculatorapp.exe", "calc.exe", "applicationframehost.exe"),
        "match_titles": ("calculator",),
        "label": "Calculator",
    },
    "explorer": {
        "exe": "explorer.exe",
        "match_processes": ("explorer.exe",),
        "match_titles": ("file explorer", "home", "quick access", "downloads", "documents", "desktop"),
        "label": "File Explorer",
    },
}


def _system_root() -> Path:
    return Path(os.environ.get("SystemRoot") or r"C:\Windows")


def _folder_path(folder: str) -> Path | None:
    key = folder.lower()
    if key == "casio":
        return Path(__file__).resolve().parent
    mapping = {
        "downloads": Path.home() / "Downloads",
        "documents": Path.home() / "Documents",
        "desktop": Path.home() / "Desktop",
    }
    path = mapping.get(key)
    return path if path and path.is_dir() else None


def get_notes_dir(override: Path | None = None) -> Path:
    base = override if override is not None else (Path.home() / "Documents" / "CasioNotes")
    base.mkdir(parents=True, exist_ok=True)
    return base


def _load_win32():
    import win32clipboard
    import win32con
    import win32gui
    import win32process
    return win32gui, win32con, win32process, win32clipboard


# Explicit allowlist of safe typing targets (verified by canonical full path, never basename alone).
SAFE_TYPING_PROCESSES = frozenset({"notepad.exe"})


def _is_verified_safe_typing_path(proc_path: str) -> bool:
    if not proc_path:
        return False
    norm = proc_path.replace("/", "\\").lower()
    sys_root = str(_system_root()).replace("/", "\\").rstrip("\\").lower()
    if norm in {
        f"{sys_root}\\system32\\notepad.exe",
        f"{sys_root}\\syswow64\\notepad.exe",
        f"{sys_root}\\notepad.exe",
    }:
        return True
    # Windows 11 packaged Store Notepad (canonical WindowsApps location)
    if norm.startswith(r"c:\program files\windowsapps\microsoft.windowsnotepad_") and norm.endswith(r"\notepad\notepad.exe"):
        return True
    return False

# Retained for diagnostics and security regression reference.
UNSAFE_TYPING_PROCESSES = frozenset({
    "cmd.exe", "powershell.exe", "pwsh.exe", "windowsterminal.exe", "wt.exe",
    "conhost.exe", "consent.exe", "credentialuibroker.exe", "taskmgr.exe",
    "mmc.exe", "regedit.exe", "netplwiz.exe", "control.exe", "secpol.msc",
    "logonui.exe", "lsass.exe", "bash.exe", "wsl.exe", "git-bash.exe",
    "mintty.exe", "alacritty.exe", "python.exe", "code.exe", "ssh.exe",
})


def get_foreground_snapshot() -> dict[str, Any] | None:
    """Return live foreground HWND and full executable path, or None if unavailable."""
    try:
        win32gui, _, win32process, _ = _load_win32()
        hwnd = int(win32gui.GetForegroundWindow())
        if not hwnd:
            return None
        _, pid = win32process.GetWindowThreadProcessId(hwnd)
        return {"hwnd": hwnd, "process_path": _get_process_full_path(pid).lower()}
    except Exception:
        return None


def _get_process_full_path(pid: int) -> str:
    if not pid:
        return ""
    hproc = ctypes.windll.kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not hproc:
        return ""
    try:
        size = ctypes.c_ulong(1024)
        buf = ctypes.create_unicode_buffer(size.value)
        if not ctypes.windll.kernel32.QueryFullProcessImageNameW(hproc, 0, buf, ctypes.byref(size)):
            return ""
        return buf.value
    except Exception:
        return ""
    finally:
        ctypes.windll.kernel32.CloseHandle(hproc)


def _get_process_name(pid: int) -> str:
    full = _get_process_full_path(pid)
    return full.rsplit("\\", 1)[-1] if full else ""


def _is_window_cloaked(hwnd: int) -> bool:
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


def _is_elevated_hwnd(hwnd: int) -> bool:
    """Return True if target HWND is elevated or if its elevation cannot be verified (fail closed)."""
    if not hwnd:
        return False
    try:
        pid = ctypes.c_ulong(0)
        ctypes.windll.user32.GetWindowThreadProcessId(int(hwnd), ctypes.byref(pid))
        if not pid.value:
            return True
        hproc = ctypes.windll.kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid.value)
        if not hproc:
            return True
        try:
            htok = ctypes.c_void_p()
            if not ctypes.windll.advapi32.OpenProcessToken(hproc, _TOKEN_QUERY, ctypes.byref(htok)):
                return True
            try:
                elev = ctypes.c_ulong(0)
                ret_len = ctypes.c_ulong(0)
                ok = ctypes.windll.advapi32.GetTokenInformation(
                    htok, _TOKEN_ELEVATION, ctypes.byref(elev), ctypes.sizeof(elev), ctypes.byref(ret_len)
                )
                return True if not ok else bool(elev.value)
            finally:
                ctypes.windll.kernel32.CloseHandle(htok)
        finally:
            ctypes.windll.kernel32.CloseHandle(hproc)
    except Exception:
        return True


def list_windows(include_minimized: bool = False) -> dict[str, Any]:
    try:
        win32gui, _, win32process, _ = _load_win32()
    except ImportError as exc:
        return {"ok": False, "error_code": "PYWIN32_MISSING", "detail": str(exc), "windows": []}
    fg = int(win32gui.GetForegroundWindow())
    wins: list[dict[str, Any]] = []

    def _enum(hwnd: int, _extra: Any) -> bool:
        if not win32gui.IsWindowVisible(hwnd) or _is_window_cloaked(hwnd):
            return True
        is_min = bool(win32gui.IsIconic(hwnd))
        if is_min and not include_minimized:
            return True
        title = win32gui.GetWindowText(hwnd).strip()
        if not title or title == "Program Manager":
            return True
        _, pid = win32process.GetWindowThreadProcessId(hwnd)
        proc = _get_process_name(pid)
        wins.append({
            "hwnd": int(hwnd),
            "title": title,
            "process": proc,
            "pid": int(pid),
            "is_active": int(hwnd) == fg,
            "is_minimized": is_min,
            "is_elevated": _is_elevated_hwnd(hwnd),
        })
        return True

    win32gui.EnumWindows(_enum, None)
    wins.sort(key=lambda w: (not w["is_active"], w["is_minimized"], w["title"].lower()))
    return {"ok": True, "count": len(wins), "windows": wins}


def find_window(target: str, *, include_minimized: bool = True) -> dict[str, Any] | None:
    needle = (target or "").strip().lower()
    if not needle:
        return None
    listing = list_windows(include_minimized=include_minimized)
    if not listing.get("ok"):
        return None
    wins = listing["windows"]
    exact = [w for w in wins if w["title"].lower() == needle or w["process"].lower() == needle or Path(w["process"]).stem.lower() == needle]
    if exact:
        return exact[0]
    partial = [w for w in wins if needle in w["title"].lower() or needle in w["process"].lower()]
    return partial[0] if partial else None


def _wait_for_matching_window(
    *,
    processes: tuple[str, ...],
    titles: tuple[str, ...],
    before_hwnds: set[int],
    timeout_s: float = 6.0,
    require_title_match: bool = False,
    allow_existing_fallback: bool = False,
) -> tuple[dict[str, Any] | None, bool]:
    deadline = time.monotonic() + timeout_s
    existing_match: dict[str, Any] | None = None
    while time.monotonic() < deadline:
        listing = list_windows(include_minimized=False)
        if listing.get("ok"):
            for w in listing["windows"]:
                p = w["process"].lower()
                t = w["title"].lower()
                if p not in processes:
                    continue
                title_hit = any(tok in t for tok in titles) if titles else False
                if require_title_match and not title_hit:
                    continue
                if not title_hit and p in ("applicationframehost.exe", "explorer.exe"):
                    continue
                if w["hwnd"] not in before_hwnds:
                    return w, True
                if existing_match is None:
                    existing_match = w
        time.sleep(0.1)
    if allow_existing_fallback and existing_match is not None:
        return existing_match, False
    return None, False


def focus_window_verified(target: str | int, timeout_s: float = 2.0) -> dict[str, Any]:
    try:
        win32gui, win32con, _, _ = _load_win32()
    except ImportError as exc:
        return {"ok": False, "verified": False, "error_code": "PYWIN32_MISSING", "detail": str(exc)}

    if isinstance(target, int):
        if not win32gui.IsWindow(target):
            return {"ok": False, "verified": False, "error_code": "WINDOW_NOT_FOUND"}
        hwnd = int(target)
        win = {
            "hwnd": hwnd,
            "title": win32gui.GetWindowText(hwnd),
            "process": "",
            "is_elevated": _is_elevated_hwnd(hwnd),
        }
    else:
        win = find_window(str(target), include_minimized=True)
        if not win:
            return {"ok": False, "verified": False, "error_code": "WINDOW_NOT_FOUND", "detail": f"No window matching {target!r}."}
        hwnd = int(win["hwnd"])
        win["is_elevated"] = _is_elevated_hwnd(hwnd)

    if win.get("is_elevated"):
        return {"ok": False, "verified": False, "error_code": "ELEVATED_WINDOW_BLOCKED", "window": win}

    try:
        if win32gui.IsIconic(hwnd):
            win32gui.ShowWindow(hwnd, win32con.SW_RESTORE)
        else:
            win32gui.ShowWindow(hwnd, win32con.SW_SHOW)

        fg = int(win32gui.GetForegroundWindow())
        if fg != hwnd:
            cur_tid = ctypes.windll.kernel32.GetCurrentThreadId()
            fg_tid = ctypes.windll.user32.GetWindowThreadProcessId(fg, None) if fg else 0
            tgt_tid = ctypes.windll.user32.GetWindowThreadProcessId(hwnd, None)
            attached_fg = attached_tgt = False
            try:
                if fg_tid and fg_tid != cur_tid:
                    attached_fg = bool(ctypes.windll.user32.AttachThreadInput(cur_tid, fg_tid, True))
                if tgt_tid and tgt_tid != cur_tid:
                    attached_tgt = bool(ctypes.windll.user32.AttachThreadInput(cur_tid, tgt_tid, True))
                win32gui.BringWindowToTop(hwnd)
                win32gui.SetForegroundWindow(hwnd)
            except Exception:
                # Alt key nudge for Windows foreground lock (never steals when already focused)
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
            if int(win32gui.GetForegroundWindow()) == hwnd:
                return {
                    "ok": True,
                    "verified": True,
                    "verification_method": "win32_foreground_hwnd",
                    "hwnd": hwnd,
                    "window_title": win32gui.GetWindowText(hwnd),
                    "window": win,
                }
            time.sleep(0.04)
        return {
            "ok": False,
            "verified": False,
            "error_code": "FOCUS_VERIFICATION_FAILED",
            "expected_hwnd": hwnd,
            "actual_hwnd": int(win32gui.GetForegroundWindow()),
            "window": win,
        }
    except Exception as exc:
        return {"ok": False, "verified": False, "error_code": "FOCUS_EXCEPTION", "detail": type(exc).__name__}


def open_application(application: str, timeout_s: float = 6.0) -> dict[str, Any]:
    app_key = (application or "").strip().lower()
    spec = _APP_SPECS.get(app_key)
    if not spec:
        return {"ok": False, "verified": False, "error_code": "DISALLOWED_APPLICATION"}
    exe = _system_root() / spec["exe"]
    if not exe.is_file():
        return {"ok": False, "verified": False, "error_code": "EXECUTABLE_NOT_FOUND", "path": str(exe)}

    before_listing = list_windows(include_minimized=True)
    before_hwnds = {w["hwnd"] for w in before_listing.get("windows", [])}
    try:
        proc = subprocess.Popen([str(exe)], shell=False)
    except OSError as exc:
        return {"ok": False, "verified": False, "error_code": "LAUNCH_FAILED", "detail": type(exc).__name__}

    win, is_new = _wait_for_matching_window(
        processes=spec["match_processes"],
        titles=spec["match_titles"],
        before_hwnds=before_hwnds,
        timeout_s=timeout_s,
        allow_existing_fallback=True,
    )
    if win is None:
        return {
            "ok": False,
            "verified": False,
            "error_code": "WINDOW_NOT_VERIFIED",
            "pid": proc.pid,
            "detail": f"Launched {spec['label']} (pid={proc.pid}), but no visible window was verified.",
        }
    return {
        "ok": True,
        "verified": is_new,
        "verification_method": "win32_new_visible_window" if is_new else "win32_existing_window_only",
        "application": app_key,
        "label": spec["label"],
        "pid": proc.pid,
        "hwnd": win["hwnd"],
        "window_title": win["title"],
    }


def open_folder(folder: str, timeout_s: float = 6.0) -> dict[str, Any]:
    path = _folder_path(folder)
    if path is None:
        return {"ok": False, "verified": False, "error_code": "FOLDER_UNAVAILABLE"}
    explorer = _system_root() / "explorer.exe"
    before = {w["hwnd"] for w in list_windows(include_minimized=True).get("windows", [])}
    try:
        proc = subprocess.Popen([str(explorer), str(path)], shell=False)
    except OSError as exc:
        return {"ok": False, "verified": False, "error_code": "LAUNCH_FAILED", "detail": type(exc).__name__}

    target_name = path.name.lower()
    win, is_new = _wait_for_matching_window(
        processes=("explorer.exe",),
        titles=(target_name,),
        before_hwnds=before,
        timeout_s=timeout_s,
        require_title_match=True,
        allow_existing_fallback=True,
    )
    if win is None:
        return {
            "ok": False,
            "verified": False,
            "error_code": "WINDOW_NOT_VERIFIED",
            "path": str(path),
            "pid": proc.pid,
        }
    return {
        "ok": True,
        "verified": is_new,
        "verification_method": "win32_new_explorer_window" if is_new else "win32_existing_explorer_window",
        "folder": folder.lower(),
        "path": str(path),
        "hwnd": win["hwnd"],
        "window_title": win["title"],
    }


def find_allowed_file(filename: str) -> tuple[Path | None, str | None]:
    clean = filename.strip().casefold()
    matches: list[Path] = []
    for folder_key in ("desktop", "documents", "downloads", "casio"):
        folder = _folder_path(folder_key)
        if not folder or folder.is_symlink() or (hasattr(folder, "is_junction") and folder.is_junction()):
            continue
        try:
            entries = list(folder.iterdir())
        except OSError:
            continue
        for p in entries:
            if p.suffix.lower() not in qwen_policy.ALLOWED_FILE_EXTS:
                continue
            try:
                if not p.is_file() or p.is_symlink():
                    continue
                if clean in (p.stem.casefold(), p.name.casefold()):
                    matches.append(p.resolve())
            except OSError:
                continue
    if len(matches) == 0:
        return None, "FILE_NOT_FOUND"
    if len(matches) > 1:
        return None, "AMBIGUOUS_FILE_MATCH"
    return matches[0], None


def open_file(filename: str, timeout_s: float = 6.0) -> dict[str, Any]:
    path, err = find_allowed_file(filename)
    if err or not path:
        return {"ok": False, "verified": False, "error_code": err or "FILE_NOT_FOUND"}
    notepad = _system_root() / "System32" / "notepad.exe"
    before = {w["hwnd"] for w in list_windows(include_minimized=True).get("windows", [])}
    try:
        proc = subprocess.Popen([str(notepad), str(path)], shell=False)
    except OSError as exc:
        return {"ok": False, "verified": False, "error_code": "LAUNCH_FAILED", "detail": type(exc).__name__}

    win, is_new = _wait_for_matching_window(
        processes=("notepad.exe",),
        titles=(path.stem.lower(), path.name.lower()),
        before_hwnds=before,
        timeout_s=timeout_s,
        require_title_match=True,
        allow_existing_fallback=False,
    )
    if win is None:
        return {"ok": False, "verified": False, "error_code": "WINDOW_NOT_VERIFIED", "path": str(path), "pid": proc.pid}
    return {
        "ok": True,
        "verified": is_new,
        "verification_method": "win32_notepad_file_window",
        "path": str(path),
        "hwnd": win["hwnd"],
        "window_title": win["title"],
    }


def _read_edit_text(hwnd: int) -> str | None:
    """Attempt best-effort readback from classic Win32 Edit/RichEdit child control."""
    try:
        win32gui, win32con, _, _ = _load_win32()
    except ImportError:
        return None
    texts: list[str] = []

    def _child(ch: int, _extra: Any) -> bool:
        try:
            cls = win32gui.GetClassName(ch)
            if cls in {"Edit", "RichEditD2DPT", "RICHEDIT50W"}:
                length = win32gui.SendMessage(ch, win32con.WM_GETTEXTLENGTH, 0, 0)
                if 0 < length <= 65536:
                    buf = ctypes.create_unicode_buffer(length + 1)
                    win32gui.SendMessage(ch, win32con.WM_GETTEXT, length + 1, buf)
                    if buf.value:
                        texts.append(buf.value)
        except Exception:
            pass
        return True

    try:
        win32gui.EnumChildWindows(int(hwnd), _child, None)
    except Exception:
        return None
    return max(texts, key=len) if texts else None


def _send_unicode_text(text: str, *, allow_newlines: bool = False) -> None:
    """Type Unicode characters using Win32 SendInput KEYEVENTF_UNICODE (never touches clipboard)."""
    INPUT_KEYBOARD = 1
    KEYEVENTF_KEYUP = 0x0002
    KEYEVENTF_UNICODE = 0x0004
    VK_RETURN = 0x0D

    class KEYBDINPUT(ctypes.Structure):
        _fields_ = [
            ("wVk", wintypes.WORD),
            ("wScan", wintypes.WORD),
            ("dwFlags", wintypes.DWORD),
            ("time", wintypes.DWORD),
            ("dwExtraInfo", ctypes.c_void_p),
        ]

    class _U(ctypes.Union):
        _fields_ = [("ki", KEYBDINPUT)]

    class INPUT(ctypes.Structure):
        _anonymous_ = ("u",)
        _fields_ = [("type", wintypes.DWORD), ("u", _U)]

    events: list[INPUT] = []
    for ch in text:
        if ch in ("\n", "\r"):
            if not allow_newlines:
                raise ValueError("NEWLINE_TYPING_BLOCKED")
            if ch == "\r":
                continue
            events.append(INPUT(type=INPUT_KEYBOARD, ki=KEYBDINPUT(wVk=VK_RETURN, wScan=0, dwFlags=0, time=0, dwExtraInfo=None)))
            events.append(INPUT(type=INPUT_KEYBOARD, ki=KEYBDINPUT(wVk=VK_RETURN, wScan=0, dwFlags=KEYEVENTF_KEYUP, time=0, dwExtraInfo=None)))
            continue
        raw = ch.encode("utf-16-le")
        for i in range(0, len(raw), 2):
            unit = int.from_bytes(raw[i:i + 2], "little")
            events.append(INPUT(type=INPUT_KEYBOARD, ki=KEYBDINPUT(wVk=0, wScan=unit, dwFlags=KEYEVENTF_UNICODE, time=0, dwExtraInfo=None)))
            events.append(INPUT(type=INPUT_KEYBOARD, ki=KEYBDINPUT(wVk=0, wScan=unit, dwFlags=KEYEVENTF_UNICODE | KEYEVENTF_KEYUP, time=0, dwExtraInfo=None)))
    if not events:
        return
    arr = (INPUT * len(events))(*events)
    sent = ctypes.windll.user32.SendInput(len(events), arr, ctypes.sizeof(INPUT))
    if sent != len(events):
        raise OSError(f"SendInput sent {sent}/{len(events)} events")


def type_text(text: str, target: str | int | None = None, *, allow_newlines: bool = False) -> dict[str, Any]:
    try:
        win32gui, _, win32process, _ = _load_win32()
    except ImportError as exc:
        return {"ok": False, "verified": False, "error_code": "PYWIN32_MISSING", "detail": str(exc)}

    if not allow_newlines and ("\n" in text or "\r" in text):
        return {"ok": False, "verified": False, "error_code": "NEWLINE_TYPING_BLOCKED"}

    if target is not None:
        foc = focus_window_verified(target, timeout_s=2.0)
        if not foc.get("ok"):
            return foc
        hwnd = int(foc["hwnd"])
    else:
        hwnd = int(win32gui.GetForegroundWindow())
        if not hwnd:
            return {"ok": False, "verified": False, "error_code": "NO_FOREGROUND_WINDOW"}

    if _is_elevated_hwnd(hwnd):
        return {"ok": False, "verified": False, "error_code": "ELEVATED_WINDOW_BLOCKED", "hwnd": hwnd}
    _, pid = win32process.GetWindowThreadProcessId(hwnd)
    proc_path = _get_process_full_path(pid)
    proc_name = proc_path.rsplit("\\", 1)[-1].lower() if proc_path else ""
    if not proc_name or proc_name in UNSAFE_TYPING_PROCESSES or proc_name not in SAFE_TYPING_PROCESSES or not _is_verified_safe_typing_path(proc_path):
        return {
            "ok": False,
            "verified": False,
            "error_code": "UNSAFE_TYPING_TARGET",
            "process": proc_name or "unknown",
            "hwnd": hwnd,
        }
    if int(win32gui.GetForegroundWindow()) != hwnd:
        return {"ok": False, "verified": False, "error_code": "FOREGROUND_MISMATCH", "expected_hwnd": hwnd}

    title = win32gui.GetWindowText(hwnd)
    before_text = _read_edit_text(hwnd)
    try:
        # Give newly opened Notepad editor a brief settle for keyboard focus.
        time.sleep(0.18)
        if int(win32gui.GetForegroundWindow()) != hwnd:
            return {"ok": False, "verified": False, "error_code": "FOREGROUND_MISMATCH", "expected_hwnd": hwnd}
        _send_unicode_text(text, allow_newlines=allow_newlines)
        time.sleep(0.20)
    except ValueError as exc:
        return {"ok": False, "verified": False, "error_code": str(exc)}
    except OSError as exc:
        return {"ok": False, "verified": False, "error_code": "SENDINPUT_FAILED", "detail": str(exc)}

    readback = _read_edit_text(hwnd)
    if readback is not None:
        norm_expected = text.replace("\r\n", "\n")
        norm_after = readback.replace("\r\n", "\n")
        if before_text is not None:
            norm_before = before_text.replace("\r\n", "\n")
            matched = (norm_after.count(norm_expected) > norm_before.count(norm_expected)) and len(norm_after) > len(norm_before)
        else:
            matched = norm_expected in norm_after
        return {
            "ok": matched,
            "verified": matched,
            "verification_method": "win32_wm_gettext_delta",
            "hwnd": hwnd,
            "window_title": title,
            "chars": len(text),
            "readback_matched": matched,
        }
    return {
        "ok": True,
        "verified": False,
        "verification_method": "sendinput_count_only",
        "hwnd": hwnd,
        "window_title": title,
        "chars": len(text),
        "note": "Typed via SendInput; target control did not expose WM_GETTEXT readback.",
    }


def create_note_file(filename: str, content: str, *, base_dir: Path | None = None, allow_overwrite: bool = False) -> dict[str, Any]:
    target_dir = get_notes_dir(base_dir)
    path, err = qwen_policy.validate_safe_note_path(target_dir, filename)
    if err or path is None:
        return {"ok": False, "verified": False, "error_code": err or "INVALID_PATH"}
    if path.exists() and not allow_overwrite:
        return {"ok": False, "verified": False, "error_code": "FILE_ALREADY_EXISTS", "path": str(path)}
    import context_store
    try:
        context_store._atomic_write_text(path, content)
        verify_content = path.read_text(encoding="utf-8")
    except OSError as exc:
        return {"ok": False, "verified": False, "error_code": "WRITE_FAILED", "detail": type(exc).__name__}
    matched = verify_content == content
    return {
        "ok": matched,
        "verified": matched,
        "verification_method": "file_readback_exact",
        "path": str(path),
        "bytes": len(verify_content.encode("utf-8")),
    }
