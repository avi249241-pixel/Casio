"""Hidden Win32 desktop workspace engine for Casio (Slice 2).

Runs background terminal commands, isolated Edge/Chrome browser instances, and
PrintWindow captures on a dedicated non-visible Win32 desktop contained inside
a Windows Job Object (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE).

Zero foreground focus theft, zero OS clipboard APIs, zero global screen grabs.
All Win32 ctypes bindings are declared with explicit 64-bit-safe argtypes/restype.
"""

from __future__ import annotations

import base64
import ctypes
from ctypes import wintypes
import json
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

import context_store
import security_policy

# Desktop rights (least-privilege: intentionally omits DESKTOP_SWITCHDESKTOP)
DESKTOP_READOBJECTS = 0x0001
DESKTOP_CREATEWINDOW = 0x0002
DESKTOP_CREATEMENU = 0x0004
DESKTOP_HOOKCONTROL = 0x0008
DESKTOP_ENUMERATE = 0x0040
DESKTOP_WRITEOBJECTS = 0x0080
DESKTOP_HIDDEN_RIGHTS = (
    DESKTOP_READOBJECTS
    | DESKTOP_CREATEWINDOW
    | DESKTOP_CREATEMENU
    | DESKTOP_HOOKCONTROL
    | DESKTOP_ENUMERATE
    | DESKTOP_WRITEOBJECTS
)

JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
JobObjectExtendedLimitInformation = 9
PW_RENDERFULLCONTENT = 0x00000002
CREATE_NO_WINDOW = 0x08000000
CREATE_SUSPENDED = 0x00000004
STARTF_USESHOWWINDOW = 0x00000001
SW_HIDE = 0
WAIT_OBJECT_0 = 0x00000000
WAIT_TIMEOUT = 0x00000102
INFINITE = 0xFFFFFFFF
BI_RGB = 0
DIB_RGB_COLORS = 0

MAX_SCREENSHOT_BYTES = 4 * 1024 * 1024  # 4 MiB hard cap
DEFAULT_DESKTOP_NAME = "CasioHiddenDesktop"
ALLOWED_TERMINAL_BINARIES = frozenset({"git", "python", "pytest", "node", "npm", "npx"})


class STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("lpReserved", wintypes.LPWSTR),
        ("lpDesktop", wintypes.LPWSTR),
        ("lpTitle", wintypes.LPWSTR),
        ("dwX", wintypes.DWORD),
        ("dwY", wintypes.DWORD),
        ("dwXSize", wintypes.DWORD),
        ("dwYSize", wintypes.DWORD),
        ("dwXCountChars", wintypes.DWORD),
        ("dwYCountChars", wintypes.DWORD),
        ("dwFillAttribute", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("wShowWindow", wintypes.WORD),
        ("cbReserved2", wintypes.WORD),
        ("lpReserved2", ctypes.POINTER(wintypes.BYTE)),
        ("hStdInput", wintypes.HANDLE),
        ("hStdOutput", wintypes.HANDLE),
        ("hStdError", wintypes.HANDLE),
    ]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", wintypes.HANDLE),
        ("hThread", wintypes.HANDLE),
        ("dwProcessId", wintypes.DWORD),
        ("dwThreadId", wintypes.DWORD),
    ]


class IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        (name, ctypes.c_ulonglong)
        for name in (
            "ReadOperationCount",
            "WriteOperationCount",
            "OtherOperationCount",
            "ReadTransferCount",
            "WriteTransferCount",
            "OtherTransferCount",
        )
    ]


class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_longlong),
        ("PerJobUserTimeLimit", ctypes.c_longlong),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class BITMAPINFOHEADER(ctypes.Structure):
    _fields_ = [
        ("biSize", wintypes.DWORD),
        ("biWidth", wintypes.LONG),
        ("biHeight", wintypes.LONG),
        ("biPlanes", wintypes.WORD),
        ("biBitCount", wintypes.WORD),
        ("biCompression", wintypes.DWORD),
        ("biSizeImage", wintypes.DWORD),
        ("biXPelsPerMeter", wintypes.LONG),
        ("biYPelsPerMeter", wintypes.LONG),
        ("biClrUsed", wintypes.DWORD),
        ("biClrImportant", wintypes.DWORD),
    ]


class BITMAPINFO(ctypes.Structure):
    _fields_ = [
        ("bmiHeader", BITMAPINFOHEADER),
        ("bmiColors", wintypes.DWORD * 3),
    ]


def configure_win32_apis(user32: Any, kernel32: Any, gdi32: Any) -> None:
    """Apply explicit 64-bit-safe argtypes/restype to every Win32 ctypes function used."""
    user32.CreateDesktopW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
    ]
    user32.CreateDesktopW.restype = wintypes.HANDLE
    user32.CloseDesktop.argtypes = [wintypes.HANDLE]
    user32.CloseDesktop.restype = wintypes.BOOL
    user32.PrintWindow.argtypes = [wintypes.HWND, wintypes.HDC, wintypes.UINT]
    user32.PrintWindow.restype = wintypes.BOOL
    user32.GetWindowRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
    user32.GetWindowRect.restype = wintypes.BOOL
    user32.GetDC.argtypes = [wintypes.HWND]
    user32.GetDC.restype = wintypes.HDC
    user32.ReleaseDC.argtypes = [wintypes.HWND, wintypes.HDC]
    user32.ReleaseDC.restype = ctypes.c_int
    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    user32.GetWindowThreadProcessId.restype = wintypes.DWORD

    kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    kernel32.SetInformationJobObject.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    kernel32.SetInformationJobObject.restype = wintypes.BOOL
    kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
    kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel32.TerminateJobObject.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.CreateProcessW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPWSTR,
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.BOOL,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.LPCWSTR,
        ctypes.POINTER(STARTUPINFOW),
        ctypes.POINTER(PROCESS_INFORMATION),
    ]
    kernel32.CreateProcessW.restype = wintypes.BOOL
    kernel32.ResumeThread.argtypes = [wintypes.HANDLE]
    kernel32.ResumeThread.restype = wintypes.DWORD
    kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel32.TerminateProcess.restype = wintypes.BOOL
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.GetExitCodeProcess.restype = wintypes.BOOL

    gdi32.CreateCompatibleDC.argtypes = [wintypes.HDC]
    gdi32.CreateCompatibleDC.restype = wintypes.HDC
    gdi32.CreateCompatibleBitmap.argtypes = [wintypes.HDC, ctypes.c_int, ctypes.c_int]
    gdi32.CreateCompatibleBitmap.restype = wintypes.HBITMAP
    gdi32.SelectObject.argtypes = [wintypes.HDC, wintypes.HGDIOBJ]
    gdi32.SelectObject.restype = wintypes.HGDIOBJ
    gdi32.DeleteObject.argtypes = [wintypes.HGDIOBJ]
    gdi32.DeleteObject.restype = wintypes.BOOL
    gdi32.DeleteDC.argtypes = [wintypes.HDC]
    gdi32.DeleteDC.restype = wintypes.BOOL
    gdi32.GetDIBits.argtypes = [
        wintypes.HDC,
        wintypes.HBITMAP,
        wintypes.UINT,
        wintypes.UINT,
        ctypes.c_void_p,
        ctypes.POINTER(BITMAPINFO),
        wintypes.UINT,
    ]
    gdi32.GetDIBits.restype = ctypes.c_int


def _load_default_win32() -> tuple[Any, Any, Any]:
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    gdi32 = ctypes.WinDLL("gdi32", use_last_error=True)
    configure_win32_apis(user32, kernel32, gdi32)
    return user32, kernel32, gdi32


def _validate_cdp_url(url: str) -> dict[str, Any]:
    """Ensure CDP transport is strictly loopback-only (127.0.0.1)."""
    try:
        parsed = urllib.parse.urlparse(str(url or "").strip())
        port = parsed.port
        if parsed.username is not None or parsed.password is not None or port == 0:
            raise ValueError("Invalid CDP authority")
    except ValueError:
        return {"ok": False, "error": "CDP_NON_LOOPBACK", "detail": "Malformed CDP URL."}
    if parsed.scheme.lower() != "http":
        return {"ok": False, "error": "CDP_NON_LOOPBACK", "detail": f"Disallowed CDP scheme: {parsed.scheme!r}."}
    host = (parsed.hostname or "").strip().lower()
    if host != "127.0.0.1":
        return {
            "ok": False,
            "error": "CDP_NON_LOOPBACK",
            "detail": f"CDP host must be 127.0.0.1, got {host!r}.",
        }
    return {"ok": True, "url": url}


class _RejectCDPRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "CDP redirect blocked", headers, fp)


def _find_browser_exe() -> str | None:
    for candidate in ("msedge.exe", "msedge", "chrome.exe", "chrome"):
        found = shutil.which(candidate)
        if found:
            return found
    common_paths = (
        Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
        Path(r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"),
        Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
    )
    for path in common_paths:
        if path.is_file():
            return str(path)
    return None


def _pick_ephemeral_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _get_browser_profile_dir() -> Path:
    root, _ = context_store._root_with_fallback()
    return root / "browser_profile"


def get_emergency_stop_signal_path() -> Path:
    root, _ = context_store._root_with_fallback()
    return root / "emergency_stop.signal"


def write_emergency_stop_signal(source: str = "unknown") -> dict[str, Any]:
    """Atomically write cross-process emergency_stop.signal under CASIO_ROOT."""
    path = get_emergency_stop_signal_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "ts": time.time(),
        "source": str(source or "unknown"),
        "pid": os.getpid(),
    }
    raw = json.dumps(payload, indent=2)
    fd, tmp_name = tempfile.mkstemp(prefix=".emergency_stop.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise
    return {"ok": True, "signal_path": str(path), "ts": payload["ts"], "source": payload["source"]}


class HiddenDesktopWorkspace:
    """Manages a hidden Win32 desktop, Job Object, headless terminal, and loopback CDP browser."""

    def __init__(
        self,
        name: str = DEFAULT_DESKTOP_NAME,
        win32_apis: tuple[Any, Any, Any] | None = None,
        stop_poll_interval_s: float = 0.1,
    ) -> None:
        self.name = name
        self._lock = threading.Lock()
        self._win32 = win32_apis
        self._stop_poll_interval_s = max(0.01, float(stop_poll_interval_s))
        self._started_ts = 0.0
        self._signal_path: Path | None = None
        self._watcher_stop = threading.Event()
        self._watcher_thread: threading.Thread | None = None
        self._watcher_error: str | None = None
        self.hdesk: Any = None
        self.hjob: Any = None
        self._cdp_port: int | None = None
        self._cdp_url: str | None = None
        self._owned_pids: set[int] = set()

    def _read_signal_ts(self, path: Path) -> float | None:
        if not path.is_file():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig"))
            if isinstance(data, dict) and "ts" in data:
                return float(data["ts"])
        except (OSError, ValueError, json.JSONDecodeError):
            return None
        return None

    def _clear_stale_signal(self, started_ts: float, path: Path) -> None:
        sig_ts = self._read_signal_ts(path)
        if sig_ts is not None and sig_ts < started_ts:
            try:
                path.unlink(missing_ok=True)
            except OSError as exc:
                self._watcher_error = f"SIGNAL_CLEAR_FAILED:{exc}"

    def _stop_watcher_loop(self) -> None:
        while not self._watcher_stop.wait(self._stop_poll_interval_s):
            path = self._signal_path or get_emergency_stop_signal_path()
            sig_ts = self._read_signal_ts(path)
            if sig_ts is not None and sig_ts >= self._started_ts:
                # Stop the workspace FIRST so a transient Windows unlink error can never abort teardown.
                self.stop()
                try:
                    path.unlink(missing_ok=True)
                except OSError as exc:
                    self._watcher_error = f"SIGNAL_UNLINK_FAILED:{exc}"
                return

    def _apis(self) -> tuple[Any, Any, Any]:
        if self._win32 is None:
            self._win32 = _load_default_win32()
        return self._win32

    def _is_started(self) -> bool:
        return bool(self.hdesk and self.hjob)

    def start(self) -> dict[str, Any]:
        """Create the hidden desktop and Job Object with KILL_ON_JOB_CLOSE."""
        with self._lock:
            if self._is_started():
                return {"ok": True, "desktop": self.name, "status": "already_running"}

            user32, kernel32, _ = self._apis()
            hdesk = user32.CreateDesktopW(self.name, None, None, 0, DESKTOP_HIDDEN_RIGHTS, None)
            if not hdesk:
                return {
                    "ok": False,
                    "error": "CREATE_DESKTOP_FAILED",
                    "win_error": ctypes.get_last_error(),
                }

            hjob = kernel32.CreateJobObjectW(None, None)
            if not hjob:
                err = ctypes.get_last_error()
                closed = bool(user32.CloseDesktop(hdesk))
                res: dict[str, Any] = {
                    "ok": False,
                    "error": "CREATE_JOB_FAILED",
                    "win_error": err,
                }
                if not closed:
                    res["cleanup_error"] = "CLOSE_DESKTOP_FAILED"
                return res

            info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            ok_set = kernel32.SetInformationJobObject(
                hjob,
                JobObjectExtendedLimitInformation,
                ctypes.byref(info),
                ctypes.sizeof(info),
            )
            if not ok_set:
                err = ctypes.get_last_error()
                cleanup_errors: list[str] = []
                if not kernel32.CloseHandle(hjob):
                    cleanup_errors.append("CLOSE_JOB_FAILED")
                if not user32.CloseDesktop(hdesk):
                    cleanup_errors.append("CLOSE_DESKTOP_FAILED")
                res = {
                    "ok": False,
                    "error": "SET_JOB_LIMIT_FAILED",
                    "win_error": err,
                }
                if cleanup_errors:
                    res["cleanup_errors"] = cleanup_errors
                return res

            self.hdesk = hdesk
            self.hjob = hjob
            self._started_ts = time.time()
            self._signal_path = get_emergency_stop_signal_path()
            self._watcher_error = None
            self._clear_stale_signal(self._started_ts, self._signal_path)
            self._watcher_stop.clear()
            watcher = threading.Thread(
                target=self._stop_watcher_loop,
                name="casio-stop-watcher",
                daemon=True,
            )
            self._watcher_thread = watcher
            watcher.start()
            return {"ok": True, "desktop": self.name, "status": "started"}

    def stop(self) -> dict[str, Any]:
        """Terminate the Job Object and close desktop/job handles, surfacing any cleanup errors."""
        self._watcher_stop.set()
        with self._lock:
            watcher = self._watcher_thread
            self._watcher_thread = None
            cleanup_errors: list[str] = []
            if self.hjob or self.hdesk:
                user32, kernel32, _ = self._apis()
                if self.hjob:
                    if not kernel32.TerminateJobObject(self.hjob, 0):
                        cleanup_errors.append(f"TERMINATE_JOB_FAILED:{ctypes.get_last_error()}")
                    if not kernel32.CloseHandle(self.hjob):
                        cleanup_errors.append(f"CLOSE_JOB_FAILED:{ctypes.get_last_error()}")
                    self.hjob = None
                if self.hdesk:
                    if not user32.CloseDesktop(self.hdesk):
                        cleanup_errors.append(f"CLOSE_DESKTOP_FAILED:{ctypes.get_last_error()}")
                    self.hdesk = None

            self._cdp_port = None
            self._cdp_url = None
            self._owned_pids.clear()
        if watcher is not None and watcher.is_alive() and watcher is not threading.current_thread():
            watcher.join(timeout=1.0)
        if cleanup_errors:
            return {
                "ok": False,
                "desktop": self.name,
                "error": "STOP_CLEANUP_FAILED",
                "cleanup_errors": cleanup_errors,
            }
        return {"ok": True, "desktop": self.name, "status": "stopped"}

    def _assign_process(self, proc: Any) -> dict[str, Any]:
        _, kernel32, _ = self._apis()
        handle = wintypes.HANDLE(int(proc._handle))
        if not kernel32.AssignProcessToJobObject(self.hjob, handle):
            err = ctypes.get_last_error()
            proc.terminate()
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2.0)
            return {
                "ok": False,
                "error": "ASSIGN_JOB_FAILED",
                "win_error": err,
            }
        return {"ok": True}

    def launch_on_hidden(
        self,
        args: list[str],
        cwd: str | None = None,
        stdout: Any = subprocess.DEVNULL,
        stderr: Any = subprocess.DEVNULL,
    ) -> dict[str, Any]:
        """Launch a process suspended on the hidden desktop, assign to Job Object, then resume."""
        with self._lock:
            if not self._is_started():
                return {"ok": False, "error": "WORKSPACE_NOT_STARTED"}
            if not isinstance(args, list) or not args or not all(isinstance(a, str) for a in args):
                return {"ok": False, "error_code": "INVALID_COMMAND", "detail": "args must be a non-empty list[str]."}

            _, kernel32, _ = self._apis()
            cmdline = subprocess.list2cmdline(args)
            cmdline_buf = ctypes.create_unicode_buffer(cmdline)

            si = STARTUPINFOW()
            si.cb = ctypes.sizeof(STARTUPINFOW)
            si.lpDesktop = self.name
            si.dwFlags = STARTF_USESHOWWINDOW
            si.wShowWindow = SW_HIDE
            pi = PROCESS_INFORMATION()

            flags = CREATE_SUSPENDED | CREATE_NO_WINDOW
            ok_create = kernel32.CreateProcessW(
                None,
                cmdline_buf,
                None,
                None,
                False,
                flags,
                None,
                cwd,
                ctypes.byref(si),
                ctypes.byref(pi),
            )
            if not ok_create:
                return {
                    "ok": False,
                    "error": "LAUNCH_FAILED",
                    "win_error": ctypes.get_last_error(),
                }

            h_proc = pi.hProcess
            h_thread = pi.hThread
            pid = int(pi.dwProcessId)

            if not kernel32.AssignProcessToJobObject(self.hjob, h_proc):
                err = ctypes.get_last_error()
                kernel32.TerminateProcess(h_proc, 1)
                kernel32.CloseHandle(h_thread)
                kernel32.CloseHandle(h_proc)
                return {
                    "ok": False,
                    "error": "ASSIGN_JOB_FAILED",
                    "win_error": err,
                }

            resumed = kernel32.ResumeThread(h_thread)
            kernel32.CloseHandle(h_thread)
            if resumed == 0xFFFFFFFF:
                err = ctypes.get_last_error()
                kernel32.TerminateProcess(h_proc, 1)
                kernel32.CloseHandle(h_proc)
                return {
                    "ok": False,
                    "error": "RESUME_THREAD_FAILED",
                    "win_error": err,
                }

            self._owned_pids.add(pid)
            return {
                "ok": True,
                "pid": pid,
                "h_process": h_proc,
                "desktop": self.name,
                "creation_flags": flags,
            }

    def run_terminal(self, args: list[str], timeout: float = 30.0) -> dict[str, Any]:
        """Run an allowlisted command (shell=False) on the hidden desktop inside the Job Object."""
        if not isinstance(args, list) or not args or not all(isinstance(a, str) and a for a in args):
            return {"ok": False, "error_code": "INVALID_COMMAND", "detail": "args must be a non-empty list[str]."}

        stem = Path(args[0]).stem.lower()
        if stem not in ALLOWED_TERMINAL_BINARIES:
            return {
                "ok": False,
                "error_code": "DISALLOWED_COMMAND",
                "binary": stem,
                "allowed": sorted(ALLOWED_TERMINAL_BINARIES),
            }

        launched = self.launch_on_hidden(args)
        if not launched.get("ok"):
            return launched

        _, kernel32, _ = self._apis()
        h_proc = launched["h_process"]
        timeout_ms = max(1, int(float(timeout) * 1000))
        try:
            wait_res = kernel32.WaitForSingleObject(h_proc, timeout_ms)
            if wait_res == WAIT_TIMEOUT:
                kernel32.TerminateProcess(h_proc, 1)
                return {
                    "ok": False,
                    "error": "JOB_TIMEOUT",
                    "timeout_s": float(timeout),
                    "pid": launched["pid"],
                }
            if wait_res != WAIT_OBJECT_0:
                return {
                    "ok": False,
                    "error": "WAIT_FAILED",
                    "win_error": ctypes.get_last_error(),
                }
            exit_code = wintypes.DWORD(0)
            if not kernel32.GetExitCodeProcess(h_proc, ctypes.byref(exit_code)):
                return {
                    "ok": False,
                    "error": "GET_EXIT_CODE_FAILED",
                    "win_error": ctypes.get_last_error(),
                }
            code = int(exit_code.value)
            return {
                "ok": code == 0,
                "exit_code": code,
                "pid": launched["pid"],
                "stdout": "",
                "stderr": "",
                "desktop": self.name,
            }
        finally:
            kernel32.CloseHandle(h_proc)

    def open_browser(self, url: str, cdp_url: str | None = None) -> dict[str, Any]:
        """Launch isolated Edge/Chrome on the hidden desktop using loopback-only CDP."""
        with self._lock:
            if not self._is_started():
                return {"ok": False, "error": "WORKSPACE_NOT_STARTED"}

        target_url = str(url or "").strip()
        if not target_url:
            return {"ok": False, "error": "EMPTY_URL"}
        try:
            target = urllib.parse.urlsplit(target_url)
            if target.scheme not in ("http", "https") or not target.hostname:
                raise ValueError("Invalid browser URL")
            if target.username is not None or target.password is not None or target.port == 0:
                raise ValueError("Invalid browser authority")
        except ValueError:
            return {"ok": False, "error": "INVALID_BROWSER_URL"}

        if cdp_url is not None:
            check = _validate_cdp_url(cdp_url)
            if not check.get("ok"):
                return check
            parsed = urllib.parse.urlparse(cdp_url)
            port = int(parsed.port or 9222)
            base_cdp = f"http://127.0.0.1:{port}"
        else:
            port = _pick_ephemeral_port()
            base_cdp = f"http://127.0.0.1:{port}"

        exe = _find_browser_exe()
        if not exe:
            return {"ok": False, "error": "BROWSER_NOT_FOUND"}

        profile_dir = _get_browser_profile_dir()
        profile_dir.mkdir(parents=True, exist_ok=True)
        args = [
            exe,
            f"--user-data-dir={profile_dir}",
            "--remote-debugging-address=127.0.0.1",
            f"--remote-debugging-port={port}",
            "--no-first-run",
            "--no-default-browser-check",
            target_url,
        ]
        launched = self.launch_on_hidden(args)
        if not launched.get("ok"):
            return launched

        with self._lock:
            self._cdp_port = port
            self._cdp_url = base_cdp

        return {
            "ok": True,
            "pid": launched["pid"],
            "desktop": self.name,
            "cdp_url": base_cdp,
            "profile_dir": str(profile_dir),
        }

    def _cdp_request(self, endpoint: str, method: str = "GET", payload: dict[str, Any] | None = None) -> dict[str, Any]:
        with self._lock:
            if not self._is_started():
                return {"ok": False, "error": "WORKSPACE_NOT_STARTED"}
            base_url = self._cdp_url
        if not base_url:
            return {"ok": False, "error": "BROWSER_NOT_STARTED"}

        url = f"{base_url.rstrip('/')}/{endpoint.lstrip('/')}"
        check = _validate_cdp_url(url)
        if not check.get("ok"):
            return check

        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(
            url,
            data=data,
            headers={"Content-Type": "application/json"} if data is not None else {},
            method=method,
        )
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _RejectCDPRedirect())
            with opener.open(req, timeout=10.0) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return {"ok": True, "data": json.loads(raw) if raw.strip() else {}}
        except urllib.error.HTTPError as exc:
            return {"ok": False, "error": "CDP_HTTP_ERROR", "status_code": exc.code}
        except urllib.error.URLError as exc:
            return {"ok": False, "error": "CDP_NETWORK_ERROR", "detail": str(exc.reason)}
        except json.JSONDecodeError:
            return {"ok": False, "error": "CDP_INVALID_JSON"}

    def browser_snapshot(self, cdp_url: str | None = None) -> dict[str, Any]:
        """Return secret-scrubbed snapshot text from the loopback CDP target list."""
        if cdp_url is not None:
            check = _validate_cdp_url(cdp_url)
            if not check.get("ok"):
                return check
            with self._lock:
                self._cdp_url = cdp_url

        res = self._cdp_request("/json/list")
        if not res.get("ok"):
            return res
        raw_text = json.dumps(res["data"], ensure_ascii=False)
        redacted, report = security_policy.redact_secrets_with_report(raw_text)
        out: dict[str, Any] = {
            "ok": True,
            "snapshot": redacted,
            "desktop": self.name,
        }
        if report.get("secret_blocked"):
            out["warning_code"] = "SECRET_BLOCKED"
            out["redacted_count"] = report["redacted_count"]
        return out

    def browser_click(self, selector: str) -> dict[str, Any]:
        """Dispatch a selector click command to the loopback CDP bridge."""
        sel = str(selector or "").strip()
        if not sel:
            return {"ok": False, "error": "EMPTY_SELECTOR"}
        return self._cdp_request("/json/click", method="POST", payload={"selector": sel})

    def browser_type(self, selector: str, text: str) -> dict[str, Any]:
        """Dispatch a selector type command to the loopback CDP bridge."""
        sel = str(selector or "").strip()
        if not sel:
            return {"ok": False, "error": "EMPTY_SELECTOR"}
        return self._cdp_request("/json/type", method="POST", payload={"selector": sel, "text": str(text)})

    def screenshot(self, hwnd: int) -> dict[str, Any]:
        """Capture a workspace-owned window on the hidden desktop via PrintWindow(PW_RENDERFULLCONTENT)."""
        with self._lock:
            if not self._is_started():
                return {"ok": False, "error": "WORKSPACE_NOT_STARTED"}
            owned_pids = set(self._owned_pids)

        target_hwnd = int(hwnd)
        user32, _, gdi32 = self._apis()
        owner_pid = wintypes.DWORD(0)
        user32.GetWindowThreadProcessId(target_hwnd, ctypes.byref(owner_pid))
        if int(owner_pid.value) not in owned_pids:
            return {
                "ok": False,
                "error_code": "HWND_NOT_IN_WORKSPACE",
                "hwnd": target_hwnd,
                "pid": int(owner_pid.value),
            }

        rect = wintypes.RECT()
        if not user32.GetWindowRect(target_hwnd, ctypes.byref(rect)):
            return {
                "ok": False,
                "error": "GET_WINDOW_RECT_FAILED",
                "win_error": ctypes.get_last_error(),
            }

        width = int(rect.right - rect.left)
        height = int(rect.bottom - rect.top)
        if width <= 0 or height <= 0:
            return {"ok": False, "error": "INVALID_WINDOW_DIMENSIONS", "width": width, "height": height}

        raw_bytes_needed = width * height * 4
        if raw_bytes_needed > MAX_SCREENSHOT_BYTES:
            return {
                "ok": False,
                "error": "SCREENSHOT_TOO_LARGE",
                "bytes": raw_bytes_needed,
                "max_bytes": MAX_SCREENSHOT_BYTES,
            }

        hdc_win = user32.GetDC(target_hwnd)
        if not hdc_win:
            return {"ok": False, "error": "GET_DC_FAILED", "win_error": ctypes.get_last_error()}

        mem_dc = None
        bitmap = None
        old_obj = None
        try:
            mem_dc = gdi32.CreateCompatibleDC(hdc_win)
            if not mem_dc:
                return {"ok": False, "error": "CREATE_DC_FAILED", "win_error": ctypes.get_last_error()}

            bitmap = gdi32.CreateCompatibleBitmap(hdc_win, width, height)
            if not bitmap:
                return {"ok": False, "error": "CREATE_BITMAP_FAILED", "win_error": ctypes.get_last_error()}

            old_obj = gdi32.SelectObject(mem_dc, bitmap)
            if not user32.PrintWindow(target_hwnd, mem_dc, PW_RENDERFULLCONTENT):
                return {"ok": False, "error": "PRINT_WINDOW_FAILED", "win_error": ctypes.get_last_error()}

            bmi = BITMAPINFO()
            bmi.bmiHeader.biSize = ctypes.sizeof(BITMAPINFOHEADER)
            bmi.bmiHeader.biWidth = width
            bmi.bmiHeader.biHeight = -height  # top-down DIB
            bmi.bmiHeader.biPlanes = 1
            bmi.bmiHeader.biBitCount = 32
            bmi.bmiHeader.biCompression = BI_RGB

            buf = ctypes.create_string_buffer(raw_bytes_needed)
            rows = gdi32.GetDIBits(mem_dc, bitmap, 0, height, buf, ctypes.byref(bmi), DIB_RGB_COLORS)
            if rows <= 0:
                return {"ok": False, "error": "GET_DIBITS_FAILED", "win_error": ctypes.get_last_error()}

            raw = buf.raw
            return {
                "ok": True,
                "hwnd": target_hwnd,
                "width": width,
                "height": height,
                "bytes": len(raw),
                "format": "bgra32",
                "data_b64": base64.b64encode(raw).decode("ascii"),
            }
        finally:
            if old_obj and mem_dc:
                gdi32.SelectObject(mem_dc, old_obj)
            if bitmap:
                gdi32.DeleteObject(bitmap)
            if mem_dc:
                gdi32.DeleteDC(mem_dc)
            user32.ReleaseDC(target_hwnd, hdc_win)


_DEFAULT_WORKSPACE = HiddenDesktopWorkspace()


def ws_start() -> dict[str, Any]:
    return _DEFAULT_WORKSPACE.start()


def ws_stop() -> dict[str, Any]:
    return _DEFAULT_WORKSPACE.stop()


def ws_run_terminal(args: list[str], timeout: float = 30.0) -> dict[str, Any]:
    return _DEFAULT_WORKSPACE.run_terminal(args=args, timeout=timeout)


def ws_open_browser(url: str, cdp_url: str | None = None) -> dict[str, Any]:
    return _DEFAULT_WORKSPACE.open_browser(url=url, cdp_url=cdp_url)


def ws_browser_snapshot(cdp_url: str | None = None) -> dict[str, Any]:
    return _DEFAULT_WORKSPACE.browser_snapshot(cdp_url=cdp_url)


def ws_browser_click(selector: str) -> dict[str, Any]:
    return _DEFAULT_WORKSPACE.browser_click(selector=selector)


def ws_browser_type(selector: str, text: str) -> dict[str, Any]:
    return _DEFAULT_WORKSPACE.browser_type(selector=selector, text=text)


def ws_screenshot(hwnd: int) -> dict[str, Any]:
    return _DEFAULT_WORKSPACE.screenshot(hwnd=hwnd)
