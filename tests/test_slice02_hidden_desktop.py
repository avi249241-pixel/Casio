"""Fully mocked unit tests for Casio Slice 2: hidden_desktop.py.

Zero live Win32 desktop calls, zero real subprocess launches, zero network calls,
zero F:\\ access. Uses tempfile.TemporaryDirectory() as CASIO_ROOT.
DO NOT execute automatically until approved after static review.
"""

from __future__ import annotations

import ctypes
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import hidden_desktop


def _make_fake_win32(
    *,
    create_desktop_ok: bool = True,
    create_job_ok: bool = True,
    set_job_ok: bool = True,
    assign_job_ok: bool = True,
    hwnd_pid: int = 4321,
    call_order: list[str] | None = None,
) -> tuple[mock.MagicMock, mock.MagicMock, mock.MagicMock]:
    user32 = mock.MagicMock()
    kernel32 = mock.MagicMock()
    gdi32 = mock.MagicMock()
    order = call_order if call_order is not None else []

    def _get_wnd_pid(hwnd: int, pid_ptr: mock.MagicMock) -> int:
        pid_ptr._obj.value = hwnd_pid
        return 1

    def _create_process(*args: object) -> int:
        order.append("CreateProcessW")
        pi = args[-1]._obj
        pi.hProcess = 7001
        pi.hThread = 7002
        pi.dwProcessId = 4321
        pi.dwThreadId = 4322
        return 1

    def _assign_job(hjob: object, hproc: object) -> int:
        order.append("AssignProcessToJobObject")
        return 1 if assign_job_ok else 0

    def _resume_thread(hthread: object) -> int:
        order.append("ResumeThread")
        return 1

    user32.CreateDesktopW.return_value = 101 if create_desktop_ok else 0
    user32.CloseDesktop.return_value = True
    user32.GetWindowThreadProcessId.side_effect = _get_wnd_pid
    user32.GetWindowRect.return_value = True
    user32.GetDC.return_value = 303
    user32.PrintWindow.return_value = True
    user32.ReleaseDC.return_value = 1

    kernel32.CreateJobObjectW.return_value = 202 if create_job_ok else 0
    kernel32.SetInformationJobObject.return_value = bool(set_job_ok)
    kernel32.CreateProcessW.side_effect = _create_process
    kernel32.AssignProcessToJobObject.side_effect = _assign_job
    kernel32.ResumeThread.side_effect = _resume_thread
    kernel32.TerminateProcess.return_value = True
    kernel32.WaitForSingleObject.return_value = hidden_desktop.WAIT_OBJECT_0
    kernel32.GetExitCodeProcess.return_value = True
    kernel32.TerminateJobObject.return_value = True
    kernel32.CloseHandle.return_value = True

    gdi32.CreateCompatibleDC.return_value = 404
    gdi32.CreateCompatibleBitmap.return_value = 505
    gdi32.SelectObject.return_value = 606
    gdi32.GetDIBits.return_value = 10
    gdi32.DeleteObject.return_value = True
    gdi32.DeleteDC.return_value = True
    return user32, kernel32, gdi32


class TestSlice02HiddenDesktop(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._prev_root = os.environ.get("CASIO_ROOT")
        os.environ["CASIO_ROOT"] = self._tmp.name
        self._order: list[str] = []
        self._apis = _make_fake_win32(call_order=self._order)
        self._ws = hidden_desktop.HiddenDesktopWorkspace(win32_apis=self._apis)
        self._orig_default = hidden_desktop._DEFAULT_WORKSPACE
        hidden_desktop._DEFAULT_WORKSPACE = self._ws

    def tearDown(self) -> None:
        hidden_desktop._DEFAULT_WORKSPACE = self._orig_default
        if self._prev_root is None:
            os.environ.pop("CASIO_ROOT", None)
        else:
            os.environ["CASIO_ROOT"] = self._prev_root
        self._tmp.cleanup()

    def test_a_start_stop_lifecycle_and_job_termination(self) -> None:
        started = hidden_desktop.ws_start()
        self.assertTrue(started["ok"])
        self.assertEqual(started["status"], "started")

        stopped = hidden_desktop.ws_stop()
        self.assertTrue(stopped["ok"])
        self.assertEqual(stopped["status"], "stopped")
        self._apis[1].TerminateJobObject.assert_called_once()
        self._apis[1].CloseHandle.assert_called_once()
        self._apis[0].CloseDesktop.assert_called_once()

    def test_b_partial_start_and_assign_failure_cleanup(self) -> None:
        apis_job_fail = _make_fake_win32(create_job_ok=False)
        ws_fail = hidden_desktop.HiddenDesktopWorkspace(win32_apis=apis_job_fail)
        res = ws_fail.start()
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"], "CREATE_JOB_FAILED")
        apis_job_fail[0].CloseDesktop.assert_called_once()

        apis_assign_fail = _make_fake_win32(assign_job_ok=False)
        ws_assign = hidden_desktop.HiddenDesktopWorkspace(win32_apis=apis_assign_fail)
        self.assertTrue(ws_assign.start()["ok"])
        lres = ws_assign.launch_on_hidden(["git", "status"])
        self.assertFalse(lres["ok"])
        self.assertEqual(lres["error"], "ASSIGN_JOB_FAILED")
        apis_assign_fail[1].TerminateProcess.assert_called_once_with(7001, 1)
        apis_assign_fail[1].ResumeThread.assert_not_called()

    def test_c_create_suspended_assign_then_resume_order(self) -> None:
        self.assertTrue(hidden_desktop.ws_start()["ok"])
        res = hidden_desktop.ws_run_terminal(["git", "status"])
        self.assertTrue(res["ok"])
        self.assertEqual(
            self._order,
            ["CreateProcessW", "AssignProcessToJobObject", "ResumeThread"],
        )
        create_args = self._apis[1].CreateProcessW.call_args.args
        creation_flags = create_args[5]
        self.assertEqual(
            creation_flags,
            hidden_desktop.CREATE_SUSPENDED | hidden_desktop.CREATE_NO_WINDOW,
        )
        si = create_args[8]._obj
        self.assertEqual(si.lpDesktop, "CasioHiddenDesktop")

    def test_d_calls_before_start_return_workspace_not_started(self) -> None:
        term = hidden_desktop.ws_run_terminal(["git", "status"])
        self.assertFalse(term["ok"])
        self.assertEqual(term["error"], "WORKSPACE_NOT_STARTED")

        shot = hidden_desktop.ws_screenshot(12345)
        self.assertFalse(shot["ok"])
        self.assertEqual(shot["error"], "WORKSPACE_NOT_STARTED")

    def test_e_disallowed_commands_rejected(self) -> None:
        self.assertTrue(hidden_desktop.ws_start()["ok"])
        for bad in (["powershell", "-Command", "dir"], ["pwsh", "-c", "ls"], ["cmd", "/c", "echo hi"]):
            res = hidden_desktop.ws_run_terminal(bad)
            self.assertFalse(res["ok"])
            self.assertEqual(res["error_code"], "DISALLOWED_COMMAND")
        self._apis[1].CreateProcessW.assert_not_called()

    def test_f_hwnd_not_in_workspace_rejected(self) -> None:
        apis_foreign = _make_fake_win32(hwnd_pid=99999)
        ws_foreign = hidden_desktop.HiddenDesktopWorkspace(win32_apis=apis_foreign)
        self.assertTrue(ws_foreign.start()["ok"])
        shot = ws_foreign.screenshot(12345)
        self.assertFalse(shot["ok"])
        self.assertEqual(shot["error_code"], "HWND_NOT_IN_WORKSPACE")
        apis_foreign[0].PrintWindow.assert_not_called()

    def test_g_non_loopback_cdp_rejected(self) -> None:
        self.assertTrue(hidden_desktop.ws_start()["ok"])
        res = hidden_desktop.ws_open_browser("https://example.com", cdp_url="http://10.0.0.5:9222")
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"], "CDP_NON_LOOPBACK")

        snap = hidden_desktop.ws_browser_snapshot(cdp_url="ws://evil.example.com:9222")
        self.assertFalse(snap["ok"])
        self.assertEqual(snap["error"], "CDP_NON_LOOPBACK")

    def test_h_secret_redaction_snapshot(self) -> None:
        self.assertTrue(hidden_desktop.ws_start()["ok"])
        fake_resp = mock.MagicMock()
        fake_resp.read.return_value = json.dumps(
            [{"title": "page", "url": "https://example.com?k=AIzaSyA12345678901234567890"}]
        ).encode("utf-8")
        fake_resp.__enter__.return_value = fake_resp
        with mock.patch("urllib.request.build_opener") as build_opener:
            build_opener.return_value.open.return_value = fake_resp
            snap = hidden_desktop.ws_browser_snapshot(cdp_url="http://127.0.0.1:9222")
            self.assertTrue(snap["ok"])
            self.assertEqual(snap.get("warning_code"), "SECRET_BLOCKED")
            self.assertNotIn("AIzaSyA1234567890", snap["snapshot"])

    def test_rejects_file_url_and_cdp_userinfo_before_launch(self) -> None:
        self.assertTrue(hidden_desktop.ws_start()["ok"])
        result = hidden_desktop.ws_open_browser("file:///C:/private.txt")
        self.assertEqual(result["error"], "INVALID_BROWSER_URL")
        result = hidden_desktop.ws_open_browser(
            "https://example.com", cdp_url="http://user@127.0.0.1:9222"
        )
        self.assertEqual(result["error"], "CDP_NON_LOOPBACK")
        self._apis[1].CreateProcessW.assert_not_called()

    def test_i_no_win32clipboard_in_hidden_desktop(self) -> None:
        source = (ROOT / "hidden_desktop.py").read_text(encoding="utf-8")
        self.assertNotIn("win32clipboard", source)
        self.assertNotIn("import mss", source)


if __name__ == "__main__":
    unittest.main()
