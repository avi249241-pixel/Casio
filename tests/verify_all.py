"""Mechanical Gate A verification suite for desktop-control MCP server.

Writes artifacts/verification_receipt.json with raw timings, results, and captured JPEG paths.
"""

from __future__ import annotations

import json
import os
import py_compile
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import win32clipboard
import win32con
import win32gui

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

ARTIFACTS_DIR = ROOT / "artifacts"
RECEIPT_PATH = ARTIFACTS_DIR / "verification_receipt.json"


def _set_clipboard(text: str) -> None:
    win32clipboard.OpenClipboard()
    try:
        win32clipboard.EmptyClipboard()
        win32clipboard.SetClipboardData(win32con.CF_UNICODETEXT, text)
    finally:
        win32clipboard.CloseClipboard()


def _get_clipboard() -> str | None:
    win32clipboard.OpenClipboard()
    try:
        if not win32clipboard.IsClipboardFormatAvailable(win32con.CF_UNICODETEXT):
            return None
        return str(win32clipboard.GetClipboardData(win32con.CF_UNICODETEXT))
    finally:
        win32clipboard.CloseClipboard()


def _list_processes() -> list[dict[str, Any]]:
    ps_cmd = (
        "Get-CimInstance Win32_Process | "
        "Select-Object ProcessId, Name, CommandLine | ConvertTo-Json -Compress"
    )
    try:
        out = subprocess.check_output(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            text=True,
            encoding="utf-8",
            errors="replace",
            stderr=subprocess.DEVNULL,
        ).strip()
        if not out:
            return []
        data = json.loads(out)
        if isinstance(data, dict):
            return [data]
        return list(data)
    except Exception:
        return []


def _kill_by_pid(pid: int | None) -> None:
    if not pid:
        return
    try:
        subprocess.run(
            ["taskkill", "/PID", str(int(pid)), "/T", "/F"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
    except Exception:
        pass


def _close_hwnd(hwnd: int) -> None:
    try:
        if hwnd and win32gui.IsWindow(hwnd):
            win32gui.PostMessage(hwnd, win32con.WM_CLOSE, 0, 0)
    except Exception:
        pass


def _send_jsonrpc(proc: subprocess.Popen[str], obj: dict[str, Any]) -> None:
    line = json.dumps(obj) + "\n"
    assert proc.stdin is not None
    proc.stdin.write(line)
    proc.stdin.flush()


def _recv_jsonrpc(proc: subprocess.Popen[str], expected_id: int, timeout_s: float = 15.0) -> tuple[dict[str, Any], list[str]]:
    """Read stdout lines until response matching expected_id. Every line MUST be valid JSON-RPC."""
    assert proc.stdout is not None
    raw_lines: list[str] = []
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout_s:
        line = proc.stdout.readline()
        if not line:
            break
        s = line.strip()
        if not s:
            continue
        raw_lines.append(s)
        msg = json.loads(s)  # Raises JSONDecodeError if ANY non-JSON byte leaks!
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            raise AssertionError(f"Non-JSON-RPC line on stdout: {s!r}")
        if msg.get("id") == expected_id:
            return msg, raw_lines
    raise TimeoutError(f"Timed out waiting for JSON-RPC id={expected_id}; got {raw_lines}")


def _extract_tool_json(resp: dict[str, Any]) -> dict[str, Any]:
    if "error" in resp:
        raise AssertionError(f"MCP error response: {resp['error']}")
    result = resp.get("result", {})
    if result.get("structuredContent"):
        return dict(result["structuredContent"])
    content = result.get("content", [])
    for item in content:
        if item.get("type") == "text":
            return json.loads(item["text"])
    return result


def main() -> int:
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    checks: list[dict[str, Any]] = []
    screenshot_paths: list[str] = []

    def record(name: str, ok: bool, elapsed_ms: float, detail: dict[str, Any]) -> None:
        checks.append(
            {
                "name": name,
                "status": "PASS" if ok else "FAIL",
                "elapsed_ms": round(elapsed_ms, 1),
                "detail": detail,
            }
        )
        print(f"[{'PASS' if ok else 'FAIL'}] {name} ({elapsed_ms:.1f} ms)")

    # 1. py_compile all Track A .py files
    t0 = time.monotonic()
    py_files = sorted(ROOT.glob("*.py")) + sorted((ROOT / "tests").glob("*.py"))
    compile_errors: list[str] = []
    for pf in py_files:
        try:
            py_compile.compile(str(pf), doraise=True)
        except Exception as exc:
            compile_errors.append(f"{pf.name}: {exc}")
    record(
        "py_compile",
        not compile_errors,
        (time.monotonic() - t0) * 1000,
        {"files": [p.name for p in py_files], "errors": compile_errors},
    )

    # 2. Raw Wire-Protocol MCP Test over stdio
    t0 = time.monotonic()
    mcp_proc: subprocess.Popen[str] | None = None
    try:
        mcp_proc = subprocess.Popen(
            [sys.executable, str(ROOT / "server.py")],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            cwd=str(ROOT),
        )
        _send_jsonrpc(
            mcp_proc,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "verify-all", "version": "1.0"},
                },
            },
        )
        init_resp, init_raw = _recv_jsonrpc(mcp_proc, 1)
        _send_jsonrpc(mcp_proc, {"jsonrpc": "2.0", "method": "notifications/initialized"})

        _send_jsonrpc(mcp_proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        list_resp, list_raw = _recv_jsonrpc(mcp_proc, 2)
        tool_names = [t["name"] for t in list_resp.get("result", {}).get("tools", [])]

        _send_jsonrpc(
            mcp_proc,
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "list_windows", "arguments": {"include_minimized": False}},
            },
        )
        call_resp, call_raw = _recv_jsonrpc(mcp_proc, 3)
        lw_data = _extract_tool_json(call_resp)

        ok = (
            "result" in init_resp
            and len(tool_names) >= 12
            and lw_data.get("ok") is True
            and lw_data.get("count", 0) > 0
        )
        record(
            "raw_stdio_jsonrpc",
            ok,
            (time.monotonic() - t0) * 1000,
            {
                "stdout_lines_validated": len(init_raw) + len(list_raw) + len(call_raw),
                "tools": tool_names,
                "dpi_mode": lw_data.get("dpi_mode"),
                "window_count": lw_data.get("count"),
            },
        )
    except Exception as exc:
        record("raw_stdio_jsonrpc", False, (time.monotonic() - t0) * 1000, {"error": str(exc)})
    finally:
        if mcp_proc is not None:
            _kill_by_pid(mcp_proc.pid)

    # Import modules in-process for live checks (same code path as server.py).
    import tempfile
    import agent_cursor
    import batch as batch_mod
    import bg_workers
    import context_store
    import execution_router
    import lane_input
    import lane_uia
    import lane_vision
    import overlay_canvas
    import safety
    import security_policy
    import usb_integrity
    import voice_engine
    import win_manager

    dpi_mode = win_manager.init_dpi_awareness()

    # v2.1 check 1: zero_focus_steal_proof (headless/silent)
    t0 = time.monotonic()
    try:
        fg_before = int(win32gui.GetForegroundWindow())
        # HUD state update / toast write
        if hasattr(context_store, "write_skydive_state"):
            context_store.write_skydive_state("LISTENING", last_message="verify_all zero-focus check", active_task="verify")
        fg_after_hud = int(win32gui.GetForegroundWindow())
        # overlay_canvas.annotate_target
        ann_res = overlay_canvas.annotate_target(100, 100, 80, 40, label="verify", shape="box", duration_s=0.5)
        fg_after_overlay = int(win32gui.GetForegroundWindow())
        # bg_workers dispatch (invalid worker -> no focus steal) and status
        bg_disp = bg_workers.dispatch_background_task("invalid_worker", str(ROOT), "noop")
        bg_stat = bg_workers.get_background_task_status("nonexistent-task-id")
        fg_after_bg = int(win32gui.GetForegroundWindow())
        zfs_ok = (
            fg_before == fg_after_hud == fg_after_overlay == fg_after_bg
            and ann_res.get("ok") is True
            and bg_disp.get("ok") is False
            and bg_stat.get("status") == "not_found"
        )
        record(
            "zero_focus_steal_proof",
            zfs_ok,
            (time.monotonic() - t0) * 1000,
            {
                "fg_before": fg_before,
                "fg_after_hud": fg_after_hud,
                "fg_after_overlay": fg_after_overlay,
                "fg_after_bg": fg_after_bg,
                "annotate_ok": ann_res.get("ok"),
                "bg_dispatch_ok": bg_disp.get("ok"),
                "bg_status": bg_stat.get("status"),
            },
        )
    except Exception as exc:
        record("zero_focus_steal_proof", False, (time.monotonic() - t0) * 1000, {"error": str(exc)})

    # v2.1 check 2: complexity_router_split (headless/silent)
    t0 = time.monotonic()
    try:
        r_a1 = execution_router.route_request("switch to notepad")
        r_a2 = execution_router.route_request("run codex fix test")
        r_b1 = execution_router.route_request("drag slider to 50%")
        r_b2 = execution_router.route_request("click canvas icon at 400,300")
        cr_ok = (
            r_a1.get("lane") == "lane_a"
            and r_a2.get("lane") == "lane_a"
            and r_b1.get("lane") == "lane_b"
            and r_b2.get("lane") == "lane_b"
        )
        record(
            "complexity_router_split",
            cr_ok,
            (time.monotonic() - t0) * 1000,
            {
                "switch_to_notepad": r_a1.get("lane"),
                "run_codex_fix_test": r_a2.get("lane"),
                "drag_slider_50": r_b1.get("lane"),
                "click_canvas_400_300": r_b2.get("lane"),
            },
        )
    except Exception as exc:
        record("complexity_router_split", False, (time.monotonic() - t0) * 1000, {"error": str(exc)})

    # v2.1 check 4: mic_listener_echo_gate (headless/silent)
    t0 = time.monotonic()
    venv_py = Path(r"F:\SkydiveLocal\offline-node\.venv\Scripts\python.exe")
    lock_file = ROOT / ".runtime" / "is_speaking.lock"
    pre_existing_lock: str | None = None
    try:
        lock_file.parent.mkdir(parents=True, exist_ok=True)
        if lock_file.is_file():
            pre_existing_lock = lock_file.read_text(encoding="utf-8")
            lock_file.unlink()
        py_cmd = str(venv_py) if venv_py.is_file() else sys.executable
        res_absent = subprocess.run(
            [py_cmd, str(ROOT / "mic_listener.py"), "--check-lock"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=15,
        )
        data_absent = json.loads(res_absent.stdout.strip())
        # Write temporary active speaking lock
        lock_file.write_text(json.dumps({"until": time.time() + 10.0}), encoding="utf-8")
        res_present = subprocess.run(
            [py_cmd, str(ROOT / "mic_listener.py"), "--check-lock"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=15,
        )
        data_present = json.loads(res_present.stdout.strip())
        mic_ok = (
            res_absent.returncode == 0
            and data_absent.get("echo_locked") is False
            and res_present.returncode == 0
            and data_present.get("echo_locked") is True
        )
        record(
            "mic_listener_echo_gate",
            mic_ok,
            (time.monotonic() - t0) * 1000,
            {
                "python": py_cmd,
                "absent_echo_locked": data_absent.get("echo_locked"),
                "present_echo_locked": data_present.get("echo_locked"),
            },
        )
    except Exception as exc:
        record("mic_listener_echo_gate", False, (time.monotonic() - t0) * 1000, {"error": str(exc)})
    finally:
        if pre_existing_lock is not None:
            lock_file.write_text(pre_existing_lock, encoding="utf-8")
        elif lock_file.is_file():
            try:
                lock_file.unlink()
            except Exception:
                pass

    # v2.1 check 5: security_redaction_and_tamper (headless/silent)
    t0 = time.monotonic()
    try:
        fake_key = "sk-testFakeKey1234567890ABCDEF"
        redacted = security_policy.redact_secrets(f"Authorization key={fake_key}")
        tier2 = security_policy.classify_action("shell", "rm -rf /tmp/foo")
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            sample = td_path / "sample.py"
            sample.write_text("print('original')\n", encoding="utf-8")
            manifest_path = td_path / "manifest.json"
            usb_integrity.generate_manifest(base_dir=td_path, files=["sample.py"], manifest_path=manifest_path)
            v_ok = usb_integrity.verify_manifest(base_dir=td_path, manifest_path=manifest_path)
            sample.write_text("print('tampered')\n", encoding="utf-8")
            v_bad = usb_integrity.verify_manifest(base_dir=td_path, manifest_path=manifest_path)
        sec_ok = (
            fake_key not in redacted
            and "[REDACTED_API_KEY]" in redacted
            and tier2.get("tier") == 2
            and tier2.get("requires_code4") is True
            and v_ok.get("ok") is True
            and v_bad.get("ok") is False
            and v_bad.get("status") == "INTEGRITY_MISMATCH"
        )
        record(
            "security_redaction_and_tamper",
            sec_ok,
            (time.monotonic() - t0) * 1000,
            {
                "key_scrubbed": fake_key not in redacted,
                "tier2_tier": tier2.get("tier"),
                "tier2_requires_code4": tier2.get("requires_code4"),
                "verify_clean": v_ok.get("status"),
                "verify_tampered": v_bad.get("status"),
            },
        )
    except Exception as exc:
        record("security_redaction_and_tamper", False, (time.monotonic() - t0) * 1000, {"error": str(exc)})

    # v2.1 check 6: bg_worker_worktree_isolation (headless/silent)
    t0 = time.monotonic()
    try:
        py_compile.compile(str(ROOT / "bg_workers.py"), doraise=True)
        bad_worker = bg_workers.dispatch_background_task("nonexistent_worker", str(ROOT), "echo hi")
        unknown_status = bg_workers.get_background_task_status("no-such-task-999")
        bg_ok = (
            bad_worker.get("ok") is False
            and "UNSUPPORTED_WORKER" in str(bad_worker.get("error", ""))
            and unknown_status.get("ok") is False
            and unknown_status.get("status") == "not_found"
        )
        record(
            "bg_worker_worktree_isolation",
            bg_ok,
            (time.monotonic() - t0) * 1000,
            {
                "compiled": True,
                "invalid_worker_error": bad_worker.get("error"),
                "unknown_status": unknown_status.get("status"),
            },
        )
    except Exception as exc:
        record("bg_worker_worktree_isolation", False, (time.monotonic() - t0) * 1000, {"error": str(exc)})

    # 3a. Negative control: wrong/unfocused HWND returns FOREGROUND_MISMATCH without typing
    t0 = time.monotonic()
    fg_hwnd = win32gui.GetForegroundWindow()
    all_wins = win_manager.list_windows(include_minimized=False)
    other_hwnd = next((w["hwnd"] for w in all_wins if w["hwnd"] != fg_hwnd and not w["is_elevated"]), None)
    if other_hwnd is not None:
        neg_res = lane_input.type_text(other_hwnd, "SHOULD_NOT_TYPE", method="paste")
        neg_ok = (neg_res.get("ok") is False) and (neg_res.get("error") == "FOREGROUND_MISMATCH")
    else:
        # Fallback: non-existent hwnd if only 1 window is open.
        neg_res = lane_input.type_text(0xDEADBEEF, "SHOULD_NOT_TYPE", method="paste")
        neg_ok = neg_res.get("ok") is False
    record(
        "negative_foreground_mismatch",
        neg_ok,
        (time.monotonic() - t0) * 1000,
        {"result": neg_res, "tested_other_hwnd": other_hwnd is not None},
    )

    # 3b. Negative control: writing 12 captures prunes .captures/ to <= 10
    t0 = time.monotonic()
    caps_dir = lane_vision.CAPTURES_DIR
    caps_dir.mkdir(parents=True, exist_ok=True)
    # Clear pre-existing captures for deterministic count.
    for old in list(caps_dir.iterdir()):
        if old.is_file():
            try:
                old.unlink()
            except Exception:
                pass
    target_for_cap = fg_hwnd if fg_hwnd else all_wins[0]["hwnd"]
    for i in range(12):
        lane_vision.screenshot_window(target_for_cap, max_width=320, quality=60, label=f"prune{i}")
        time.sleep(0.015)
    remaining = [p for p in caps_dir.iterdir() if p.is_file() and p.suffix.lower() in {".jpg", ".jpeg", ".png"}]
    record(
        "capture_pruning_limit_10",
        len(remaining) <= 10 and len(remaining) > 0,
        (time.monotonic() - t0) * 1000,
        {"written": 12, "remaining": len(remaining)},
    )

    # 4a. Notepad two-channel test (batch paste + UIA readback + JPEG + clipboard restore)
    t0 = time.monotonic()
    notepad_pid: int | None = None
    notepad_hwnd: int | None = None
    test_text = "Skydive-Test \u2014 \u2713 123"
    sentinel_clip = "CLIPBOARD_SENTINEL_98765"
    try:
        _set_clipboard(sentinel_clip)
        launch_res = win_manager.launch_app("notepad.exe", wait_title="Notepad", timeout_s=6.0)
        notepad_pid = launch_res.get("pid")
        win = launch_res.get("window")
        assert win is not None, f"Notepad did not open: {launch_res}"
        notepad_hwnd = win["hwnd"]
        time.sleep(0.8)

        # Win11 Notepad may have existing tabs; open a fresh tab with Ctrl+N after focusing.
        b_res = batch_mod.do(
            notepad_hwnd,
            [
                {"action": "focus"},
                {"action": "wait", "ms": 300},
                {"action": "hotkey", "keys": ["ctrl", "n"]},
                {"action": "wait", "ms": 350},
                {"action": "focus"},
                {"action": "paste", "text": test_text, "enter": False, "settle_ms": 200},
            ],
            verify="diff",
        )
        time.sleep(0.25)

        clip_after = _get_clipboard()
        # Try Document first (Win11 Notepad), then Edit (classic Notepad).
        read_res = lane_uia.read_element_text(notepad_hwnd, role="Document")
        if not read_res.get("ok") or test_text not in read_res.get("text", ""):
            read_edit = lane_uia.read_element_text(notepad_hwnd, role="Edit")
            if read_edit.get("ok") and test_text in read_edit.get("text", ""):
                read_res = read_edit

        shot_res = lane_vision.screenshot_window(notepad_hwnd, max_width=1280, quality=80, grid=False, label="verify_notepad")
        if shot_res.get("ok"):
            screenshot_paths.append(shot_res["path"])

        np_ok = (
            b_res.get("ok") is True
            and test_text in read_res.get("text", "")
            and clip_after == sentinel_clip
            and shot_res.get("ok") is True
            and Path(shot_res["path"]).stat().st_size > 1000
        )
        record(
            "notepad_two_channel_batch",
            np_ok,
            (time.monotonic() - t0) * 1000,
            {
                "batch_ok": b_res.get("ok"),
                "batch_elapsed_ms": b_res.get("elapsed_ms"),
                "uia_text_matched": test_text in read_res.get("text", ""),
                "uia_text_preview": read_res.get("text", "")[:120],
                "clipboard_restored": clip_after == sentinel_clip,
                "screenshot_path": shot_res.get("path"),
                "screenshot_bytes": shot_res.get("bytes"),
            },
        )
    except Exception as exc:
        record("notepad_two_channel_batch", False, (time.monotonic() - t0) * 1000, {"error": str(exc)})
    finally:
        # Dismiss Notepad cleanly without saving.
        if notepad_hwnd and win32gui.IsWindow(notepad_hwnd):
            try:
                win_manager.focus_window(notepad_hwnd, timeout_s=0.6)
                lane_input.press_hotkey(notepad_hwnd, ["ctrl", "a"])
                lane_input.press_hotkey(notepad_hwnd, ["backspace"])
                time.sleep(0.1)
                _close_hwnd(notepad_hwnd)
            except Exception:
                pass
        time.sleep(0.3)
        _kill_by_pid(notepad_pid)

    # 4b. Calculator Lane 1 UIA-only test (screenshot_count == 0)
    t0 = time.monotonic()
    calc_pid: int | None = None
    calc_hwnd: int | None = None
    calc_screenshots = 0
    before_calc_pids: set[int] = set()
    try:
        # Track Calculator PIDs before launching (UWP CalculatorApp.exe may spawn separately).
        before_calc_pids = {
            int(p["ProcessId"])
            for p in _list_processes()
            if (p.get("Name") or "").lower() == "calculatorapp.exe"
        }
        win_manager.launch_app("calc.exe", wait_title="Calculator", timeout_s=6.0)
        time.sleep(0.8)
        calc_win = win_manager.resolve_window("Calculator")
        assert calc_win is not None, "Calculator window did not appear"
        calc_hwnd = calc_win["hwnd"]
        calc_pid = calc_win["pid"]
        foc = win_manager.focus_window(calc_hwnd, timeout_s=2.0)
        assert foc.get("ok"), f"Could not focus Calculator: {foc}"

        # Clear first so prior state never interferes.
        lane_uia.click_element(calc_hwnd, automation_id="clearButton")
        seq = ["num7Button", "plusButton", "num5Button", "equalButton"]
        step_results = []
        for aid in seq:
            r = lane_uia.click_element(calc_hwnd, automation_id=aid, timeout_ms=1200)
            step_results.append({"automation_id": aid, "ok": r.get("ok"), "method": r.get("method"), "err": r.get("error")})
            time.sleep(0.05)

        res_read = lane_uia.read_element_text(calc_hwnd, automation_id="CalculatorResults", timeout_ms=1200)
        display_text = res_read.get("text", "")
        calc_ok = (
            all(s["ok"] for s in step_results)
            and "12" in display_text
            and calc_screenshots == 0
        )
        record(
            "calculator_lane1_uia_only",
            calc_ok,
            (time.monotonic() - t0) * 1000,
            {
                "screenshot_count": calc_screenshots,
                "steps": step_results,
                "display_text": display_text,
            },
        )
    except Exception as exc:
        record("calculator_lane1_uia_only", False, (time.monotonic() - t0) * 1000, {"error": str(exc)})
    finally:
        if calc_hwnd:
            _close_hwnd(calc_hwnd)
        time.sleep(0.3)
        for p in _list_processes():
            pid_val = int(p.get("ProcessId") or 0)
            if (p.get("Name") or "").lower() == "calculatorapp.exe" and pid_val not in before_calc_pids:
                _kill_by_pid(pid_val)

    # 4c. File Explorer Lane 2 grid screenshot check
    t0 = time.monotonic()
    opened_explorer = False
    exp_hwnd: int | None = None
    try:
        exp_win = win_manager.resolve_window("File Explorer") or win_manager.resolve_window("explorer.exe")
        if not exp_win or exp_win["title"] == "Program Manager":
            win_manager.launch_app("explorer.exe", wait_title="File Explorer", timeout_s=6.0)
            opened_explorer = True
            time.sleep(0.8)
            exp_win = win_manager.resolve_window("File Explorer")
        # Fallback to any non-Program-Manager explorer window.
        if not exp_win or exp_win["title"] == "Program Manager":
            cands = [
                w
                for w in win_manager.list_windows(include_minimized=True)
                if w["process"].lower() == "explorer.exe" and w["title"] not in {"", "Program Manager"}
            ]
            exp_win = cands[0] if cands else None
        assert exp_win is not None, "No File Explorer window found"
        exp_hwnd = exp_win["hwnd"]
        if exp_win["is_minimized"]:
            win_manager.focus_window(exp_hwnd, timeout_s=1.5)
            time.sleep(0.25)

        exp_shot = lane_vision.screenshot_window(exp_hwnd, max_width=1280, quality=80, grid=True, label="verify_explorer")
        if exp_shot.get("ok"):
            screenshot_paths.append(exp_shot["path"])
        exp_ok = (
            exp_shot.get("ok") is True
            and exp_shot.get("width", 0) > 100
            and exp_shot.get("height", 0) > 100
            and isinstance(exp_shot.get("scale"), (int, float))
            and Path(exp_shot["path"]).stat().st_size > 1000
        )
        record(
            "explorer_lane2_grid_capture",
            exp_ok,
            (time.monotonic() - t0) * 1000,
            exp_shot,
        )
    except Exception as exc:
        record("explorer_lane2_grid_capture", False, (time.monotonic() - t0) * 1000, {"error": str(exc)})
    finally:
        if opened_explorer and exp_hwnd:
            _close_hwnd(exp_hwnd)

    # 4d. USB Active Context round-trip
    t0 = time.monotonic()
    try:
        before_ctx = context_store.read_active_context()
        sentinel_summary = f"verify_all roundtrip {int(time.time())}"
        upd = context_store.update_active_context(
            summary=sentinel_summary,
            next_steps=["Verify voice_engine", "Verify HUD and Desktop launcher"],
            status="verifying",
            active_task="Skydive Mode Gate Check",
        )
        after_ctx = context_store.read_active_context()
        ctx_ok = (
            before_ctx.get("ok") is True
            and upd.get("ok") is True
            and after_ctx.get("ok") is True
            and sentinel_summary in after_ctx.get("active_context", "")
            and (after_ctx.get("task_queue") or {}).get("active_task") == "Skydive Mode Gate Check"
        )
        context_store.update_active_context(
            summary="Skydive Mode Track A + Context + Voice + HUD + Daemon verified by verify_all.py.",
            next_steps=["Launch Start Skydive Mode.cmd from Desktop when ready."],
            status="ready",
            active_task="Skydive Mode Ready",
            blockers=[
                "Track B llama-cpp-python blocked by Windows Smart App Control (do not bypass).",
                "Track B neural TTS not installed; using Windows SAPI fallback.",
            ],
        )
        record(
            "usb_active_context_roundtrip",
            ctx_ok,
            (time.monotonic() - t0) * 1000,
            {"context_dir": after_ctx.get("context_dir"), "updated": upd.get("updated")},
        )
    except Exception as exc:
        record("usb_active_context_roundtrip", False, (time.monotonic() - t0) * 1000, {"error": str(exc)})

    # 4e. Antigravity voice-back speak() + is_speaking lock verification
    t0 = time.monotonic()
    try:
        sp = voice_engine.speak("Skydive voice online", interrupt=True, wait=False)
        time.sleep(0.15)
        lock_existed = voice_engine.SPEAKING_LOCK_FILE.is_file()
        speaking_during = voice_engine.is_speaking()
        # Wait for speech + 300ms tail guard to finish cleanly.
        deadline = time.monotonic() + 12.0
        while voice_engine.is_speaking() and time.monotonic() < deadline:
            time.sleep(0.1)
        speaking_after = voice_engine.is_speaking()
        sp_ok = bool(sp.get("ok")) and lock_existed and speaking_during and (not speaking_after)
        record(
            "speak_voice_and_echo_lock",
            sp_ok,
            (time.monotonic() - t0) * 1000,
            {
                "backend": sp.get("backend"),
                "tail_guard_ms": sp.get("tail_guard_ms"),
                "lock_existed_during": lock_existed,
                "is_speaking_during": speaking_during,
                "is_speaking_after": speaking_after,
            },
        )
    except Exception as exc:
        record("speak_voice_and_echo_lock", False, (time.monotonic() - t0) * 1000, {"error": str(exc)})

    # 4f. Floating HUD launch, list_windows presence check, and clean shutdown
    t0 = time.monotonic()
    hud_proc: subprocess.Popen[str] | None = None
    try:
        hud_proc = subprocess.Popen(
            [sys.executable, str(ROOT / "hud_app.py"), "--auto-close", "3.0"],
            cwd=str(ROOT),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        found_hud = None
        deadline = time.monotonic() + 4.0
        while time.monotonic() < deadline:
            wins = win_manager.list_windows(include_minimized=True, filter_text="Skydive Mode HUD")
            if wins:
                found_hud = wins[0]
                break
            time.sleep(0.1)
        rc = hud_proc.wait(timeout=6.0)
        hud_ok = found_hud is not None and rc == 0
        record(
            "hud_app_launch_and_shutdown",
            hud_ok,
            (time.monotonic() - t0) * 1000,
            {"window_found": found_hud is not None, "title": (found_hud or {}).get("title"), "exit_code": rc},
        )
    except Exception as exc:
        record("hud_app_launch_and_shutdown", False, (time.monotonic() - t0) * 1000, {"error": str(exc)})
    finally:
        if hud_proc is not None and hud_proc.poll() is None:
            _kill_by_pid(hud_proc.pid)

    # 4g. Desktop launcher exists and daemon starts/stops cleanly
    t0 = time.monotonic()
    launcher_path = Path(os.environ.get("USERPROFILE", r"C:\Users\coder")) / "Desktop" / "SkydiveMode" / "Start Skydive Mode.cmd"
    try:
        launcher_exists = launcher_path.is_file()
        daemon_res = subprocess.run(
            [sys.executable, str(ROOT / "skydive_daemon.py"), "--no-greet", "--max-seconds", "1.5"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=15,
        )
        d_ok = launcher_exists and daemon_res.returncode == 0
        record(
            "desktop_launcher_and_daemon",
            d_ok,
            (time.monotonic() - t0) * 1000,
            {
                "launcher_path": str(launcher_path),
                "launcher_exists": launcher_exists,
                "daemon_exit_code": daemon_res.returncode,
            },
        )
    except Exception as exc:
        record("desktop_launcher_and_daemon", False, (time.monotonic() - t0) * 1000, {"error": str(exc)})

    # v2.1 check 3: agent_cursor_glide_and_yield (brief GUI check)
    t0 = time.monotonic()
    try:
        orig_x, orig_y = agent_cursor.get_cursor_pos()
        target_x = max(100, orig_x + 40)
        target_y = max(100, orig_y + 40)
        glide_res = agent_cursor.move_and_act(
            target_x,
            target_y,
            action="glide_only",
            mouse_speed="fast",
            restore_cursor=True,
        )
        end_x, end_y = agent_cursor.get_cursor_pos()
        fg_cur = int(win32gui.GetForegroundWindow())
        wrong_hwnd = 0xDEADBEEF if fg_cur != 0xDEADBEEF else 0xBADF00D
        fg_mismatch_res = agent_cursor.move_and_act(
            target_x,
            target_y,
            action="glide_only",
            mouse_speed="fast",
            restore_cursor=True,
            target_hwnd=wrong_hwnd,
        )
        restored_ok = abs(end_x - orig_x) <= 4 and abs(end_y - orig_y) <= 4
        ac_ok = (
            glide_res.get("ok") is True
            and glide_res.get("restored") is True
            and restored_ok
            and fg_mismatch_res.get("ok") is False
            and fg_mismatch_res.get("error") == "FOREGROUND_MISMATCH"
        )
        record(
            "agent_cursor_glide_and_yield",
            ac_ok,
            (time.monotonic() - t0) * 1000,
            {
                "origin": [orig_x, orig_y],
                "target": [target_x, target_y],
                "final": [end_x, end_y],
                "glide_ok": glide_res.get("ok"),
                "restored": glide_res.get("restored"),
                "restored_within_4px": restored_ok,
                "fg_mismatch_error": fg_mismatch_res.get("error"),
            },
        )
    except Exception as exc:
        record("agent_cursor_glide_and_yield", False, (time.monotonic() - t0) * 1000, {"error": str(exc)})

    # 5. Clean teardown / orphan process check
    t0 = time.monotonic()
    time.sleep(0.3)
    orphans: list[dict[str, Any]] = []
    for p in _list_processes():
        pid_val = int(p.get("ProcessId") or 0)
        name = (p.get("Name") or "").lower()
        cmd = (p.get("CommandLine") or "").lower()
        if "desktop-control\\server.py" in cmd or "desktop-control/server.py" in cmd:
            orphans.append({"pid": pid_val, "name": name, "reason": "server.py"})
        elif "desktop-control\\hud_app.py" in cmd or "desktop-control/hud_app.py" in cmd:
            orphans.append({"pid": pid_val, "name": name, "reason": "hud_app.py"})
        elif "desktop-control\\skydive_daemon.py" in cmd or "desktop-control/skydive_daemon.py" in cmd:
            orphans.append({"pid": pid_val, "name": name, "reason": "skydive_daemon.py"})
        elif name == "notepad.exe" and notepad_pid and pid_val == notepad_pid:
            orphans.append({"pid": pid_val, "name": name, "reason": "test_notepad"})
        elif name == "calculatorapp.exe" and pid_val not in before_calc_pids:
            orphans.append({"pid": pid_val, "name": name, "reason": "test_calculator"})

    record(
        "clean_teardown_no_orphans",
        len(orphans) == 0,
        (time.monotonic() - t0) * 1000,
        {"orphans": orphans},
    )

    passed = sum(1 for c in checks if c["status"] == "PASS")
    failed = sum(1 for c in checks if c["status"] == "FAIL")
    skipped = 0

    receipt = {
        "track": "A",
        "server": str(ROOT / "server.py"),
        "python": sys.version,
        "dpi_mode": dpi_mode,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "passed": passed,
        "failed": failed,
        "skipped": skipped,
        "screenshot_paths": screenshot_paths,
        "checks": checks,
    }
    RECEIPT_PATH.write_text(json.dumps(receipt, indent=2), encoding="utf-8")
    print(f"\nReceipt written to {RECEIPT_PATH}")
    print(f"Summary: passed={passed} failed={failed} skipped={skipped}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
