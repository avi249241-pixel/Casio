"""FastMCP stdio server for fast 3-lane Windows desktop control.

Stdio framing shield: third-party imports run with sys.stdout redirected to sys.stderr
so warnings or import-time banners never corrupt JSON-RPC framing on stdout.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

# Ensure sibling modules resolve cleanly when launched from any cwd.
_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

_REAL_STDOUT = sys.stdout
sys.stdout = sys.stderr

try:
    import ctypes

    # Initialize Per-Monitor V2 DPI awareness BEFORE GUI library imports.
    try:
        ctypes.windll.user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))
    except Exception:
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(2)
        except Exception:
            pass

    from fastmcp import FastMCP

    import bg_workers
    import context_store
    import hidden_desktop
    import mic_listener
    import overlay_canvas
    import time as _time
    import usb_integrity
    import voice_engine
    import win32clipboard
    import win32con

    _LEGACY_IMPORT_ERRORS: dict[str, str] = {}
    for _mod_name in ("agent_cursor", "batch", "lane_input", "lane_uia", "lane_vision", "win_manager"):
        try:
            globals()[_mod_name if _mod_name != "batch" else "batch_mod"] = __import__(_mod_name)
        except ImportError as _exc:
            _LEGACY_IMPORT_ERRORS[_mod_name] = str(_exc)
            globals()[_mod_name if _mod_name != "batch" else "batch_mod"] = None

    if win_manager is not None:
        win_manager.init_dpi_awareness()
finally:
    sys.stdout = _REAL_STDOUT

mcp = FastMCP("desktop-control")


def _require_module(mod: Any, name: str) -> dict[str, Any] | None:
    if mod is not None:
        return None
    detail = _LEGACY_IMPORT_ERRORS.get(name, f"Optional module {name!r} is not installed.")
    return {
        "ok": False,
        "error": "OPTIONAL_DEPENDENCY_MISSING",
        "module": name,
        "detail": detail,
    }


@mcp.tool()
def list_windows(include_minimized: bool = False, filter_text: str = "") -> dict[str, Any]:
    """List visible Windows application windows (Lane 0)."""
    err = _require_module(win_manager, "win_manager")
    if err:
        return err
    wins = win_manager.list_windows(
        include_minimized=include_minimized, filter_text=filter_text
    )
    return {
        "ok": True,
        "dpi_mode": win_manager.get_dpi_mode(),
        "count": len(wins),
        "windows": wins,
    }


@mcp.tool()
def focus_window(target: str | int) -> dict[str, Any]:
    """Restore if minimized and bring the target window to the foreground."""
    blocked = _legacy_tool_guard("focus_window")
    if blocked:
        return blocked
    err = _require_module(win_manager, "win_manager")
    if err:
        return err
    return win_manager.focus_window(target)


def _legacy_tool_guard(tool_name: str) -> dict[str, Any] | None:
    """Fail closed on unpolicy-gated legacy desktop/cloud tools unless explicitly opted in."""
    if os.environ.get("CASIO_ALLOW_LEGACY_MCP_TOOLS", "").strip() == "1":
        return None
    return {
        "ok": False,
        "error": "DISABLED_BY_SECURITY_POLICY",
        "tool": tool_name,
        "detail": (
            f"Legacy tool {tool_name!r} bypasses qwen_policy/desktop_executor and is disabled by default. "
            "Use Casio's policy-gated runtime or read-only casio_voice_mcp.py."
        ),
    }


@mcp.tool()
def launch_app(command: str, wait_title: str = "", timeout_s: float = 5.0) -> dict[str, Any]:
    """Launch a desktop executable and wait for its window handle."""
    blocked = _legacy_tool_guard("launch_app")
    if blocked:
        return blocked
    err = _require_module(win_manager, "win_manager")
    if err:
        return err
    return win_manager.launch_app(command=command, wait_title=wait_title, timeout_s=timeout_s)


@mcp.tool()
def focus_and_inspect(
    target: str | int, mode: str = "auto", max_elements: int = 80
) -> dict[str, Any]:
    """Focus a window and inspect it via UIA text tree (Lane 1) or cropped JPEG (Lane 2)."""
    blocked = _legacy_tool_guard("focus_and_inspect")
    if blocked:
        return blocked
    err = _require_module(win_manager, "win_manager")
    if err:
        return err
    foc = win_manager.focus_window(target)
    if not foc.get("ok"):
        return foc
    win = foc["window"]
    hwnd = win["hwnd"]
    m = mode.strip().lower()

    if m in {"auto", "uia"}:
        if lane_uia is not None:
            tree = lane_uia.get_ui_tree(hwnd, max_depth=4, max_elements=max_elements, timeout_ms=600)
            if m == "uia" or (tree.get("ok") and tree.get("count", 0) >= 2 and not tree.get("timed_out")):
                return {"ok": True, "lane": "uia", "window": win, "uia": tree}
        elif m == "uia":
            return _require_module(lane_uia, "lane_uia")

    err = _require_module(lane_vision, "lane_vision")
    if err:
        return err
    shot = lane_vision.screenshot_window(hwnd, max_width=1280, quality=80, grid=True, label="inspect")
    return {"ok": shot.get("ok", False), "lane": "vision", "window": win, "screenshot": shot}


@mcp.tool()
def get_ui_tree(
    target: str | int,
    control_types: list[str] | None = None,
    max_depth: int = 4,
    max_elements: int = 80,
    timeout_ms: int = 600,
) -> dict[str, Any]:
    """Return filtered interactive UI Automation elements for a window (bounded BFS, Lane 1)."""
    for mod, name in ((win_manager, "win_manager"), (lane_uia, "lane_uia")):
        err = _require_module(mod, name)
        if err:
            return err
    win = win_manager.resolve_window(target)
    if not win:
        return {"ok": False, "error": "WINDOW_NOT_FOUND", "detail": f"No window matching {target!r}."}
    return lane_uia.get_ui_tree(
        win["hwnd"],
        control_types=control_types,
        max_depth=max_depth,
        max_elements=max_elements,
        timeout_ms=timeout_ms,
    )


@mcp.tool()
def find_element(
    target: str | int,
    name: str = "",
    role: str = "",
    automation_id: str = "",
    exact: bool = False,
) -> dict[str, Any]:
    """Find a single UI Automation element by name, role, or automation_id."""
    for mod, mname in ((win_manager, "win_manager"), (lane_uia, "lane_uia")):
        err = _require_module(mod, mname)
        if err:
            return err
    win = win_manager.resolve_window(target)
    if not win:
        return {"ok": False, "error": "WINDOW_NOT_FOUND", "detail": f"No window matching {target!r}."}
    return lane_uia.find_element(
        win["hwnd"], name=name, role=role, automation_id=automation_id, exact=exact
    )


@mcp.tool()
def read_element_text(
    target: str | int,
    name: str = "",
    role: str = "",
    automation_id: str = "",
    exact: bool = False,
) -> dict[str, Any]:
    """Read text/value from a UI Automation element (e.g. Notepad editor or CalculatorResults)."""
    for mod, mname in ((win_manager, "win_manager"), (lane_uia, "lane_uia")):
        err = _require_module(mod, mname)
        if err:
            return err
    win = win_manager.resolve_window(target)
    if not win:
        return {"ok": False, "error": "WINDOW_NOT_FOUND", "detail": f"No window matching {target!r}."}
    return lane_uia.read_element_text(
        win["hwnd"], name=name, role=role, automation_id=automation_id, exact=exact
    )


@mcp.tool()
def screenshot_window(
    target: str | int,
    max_width: int = 1280,
    quality: int = 80,
    grid: bool = False,
    label: str = "cap",
) -> dict[str, Any]:
    """Capture a cropped JPEG of the target window (Lane 2). Auto-prunes to <= 10 captures."""
    for mod, mname in ((win_manager, "win_manager"), (lane_vision, "lane_vision")):
        err = _require_module(mod, mname)
        if err:
            return err
    win = win_manager.resolve_window(target)
    if not win:
        return {"ok": False, "error": "WINDOW_NOT_FOUND", "detail": f"No window matching {target!r}."}
    return lane_vision.screenshot_window(
        win["hwnd"], max_width=max_width, quality=quality, grid=grid, label=label
    )


@mcp.tool()
def click_element(
    target: str | int,
    name: str = "",
    role: str = "",
    automation_id: str = "",
    button: str = "left",
    exact: bool = False,
) -> dict[str, Any]:
    """Click/invoke a UI Automation element inside the foreground-guarded target window."""
    blocked = _legacy_tool_guard("click_element")
    if blocked:
        return blocked
    for mod, mname in ((win_manager, "win_manager"), (lane_uia, "lane_uia")):
        err = _require_module(mod, mname)
        if err:
            return err
    win = win_manager.resolve_window(target)
    if not win:
        return {"ok": False, "error": "WINDOW_NOT_FOUND", "detail": f"No window matching {target!r}."}
    return lane_uia.click_element(
        win["hwnd"], name=name, role=role, automation_id=automation_id, button=button, exact=exact
    )


@mcp.tool()
def click(
    target: str | int,
    x: int,
    y: int,
    relative: bool = True,
    button: str = "left",
) -> dict[str, Any]:
    """DPI-aware click at window-relative or screen coordinates with foreground-HWND guard."""
    blocked = _legacy_tool_guard("click")
    if blocked:
        return blocked
    for mod, mname in ((win_manager, "win_manager"), (lane_input, "lane_input")):
        err = _require_module(mod, mname)
        if err:
            return err
    win = win_manager.resolve_window(target)
    if not win:
        return {"ok": False, "error": "WINDOW_NOT_FOUND", "detail": f"No window matching {target!r}."}
    return lane_input.click_xy(win["hwnd"], x=x, y=y, relative=relative, button=button)


@mcp.tool()
def type_text(
    target: str | int,
    text: str,
    method: str = "paste",
    press_enter: bool = False,
    settle_ms: int = 180,
) -> dict[str, Any]:
    """Type or Unicode-paste text into the foreground-guarded target window."""
    blocked = _legacy_tool_guard("type_text")
    if blocked:
        return blocked
    for mod, mname in ((win_manager, "win_manager"), (lane_input, "lane_input")):
        err = _require_module(mod, mname)
        if err:
            return err
    win = win_manager.resolve_window(target)
    if not win:
        return {"ok": False, "error": "WINDOW_NOT_FOUND", "detail": f"No window matching {target!r}."}
    return lane_input.type_text(
        win["hwnd"], text=text, method=method, press_enter=press_enter, settle_ms=settle_ms
    )


@mcp.tool()
def press_hotkey(target: str | int, keys: list[str]) -> dict[str, Any]:
    """Press a hotkey combo (e.g. ['ctrl', 's']) in the foreground-guarded target window."""
    blocked = _legacy_tool_guard("press_hotkey")
    if blocked:
        return blocked
    for mod, mname in ((win_manager, "win_manager"), (lane_input, "lane_input")):
        err = _require_module(mod, mname)
        if err:
            return err
    win = win_manager.resolve_window(target)
    if not win:
        return {"ok": False, "error": "WINDOW_NOT_FOUND", "detail": f"No window matching {target!r}."}
    return lane_input.press_hotkey(win["hwnd"], keys=keys)


@mcp.tool()
def scroll(
    target: str | int,
    amount: int,
    x: int | None = None,
    y: int | None = None,
    relative: bool = True,
) -> dict[str, Any]:
    """Scroll inside the foreground-guarded target window."""
    blocked = _legacy_tool_guard("scroll")
    if blocked:
        return blocked
    for mod, mname in ((win_manager, "win_manager"), (lane_input, "lane_input")):
        err = _require_module(mod, mname)
        if err:
            return err
    win = win_manager.resolve_window(target)
    if not win:
        return {"ok": False, "error": "WINDOW_NOT_FOUND", "detail": f"No window matching {target!r}."}
    return lane_input.scroll(win["hwnd"], amount=amount, x=x, y=y, relative=relative)


@mcp.tool()
def do(
    target: str | int,
    steps: list[dict[str, Any]],
    verify: str = "diff",
    stop_on_error: bool = True,
    settle_ms: int = 180,
) -> dict[str, Any]:
    """Execute a multi-step action batch in a single call with inline verification."""
    blocked = _legacy_tool_guard("do")
    if blocked:
        return blocked
    err = _require_module(batch_mod, "batch")
    if err:
        return err
    return batch_mod.do(
        target=target,
        steps=steps,
        verify=verify,
        stop_on_error=stop_on_error,
        settle_ms=settle_ms,
    )


@mcp.tool()
def read_active_context() -> dict[str, Any]:
    """Read active_memory.md from <CASIO_ROOT>\\memory\\."""
    return context_store.read_active_context()


@mcp.tool()
def update_active_context(
    summary: str,
    next_steps: list[str] | str = "",
    status: str = "active",
    active_task: str = "",
    blockers: list[str] | str = "",
) -> dict[str, Any]:
    """Append a secret-scrubbed entry to <CASIO_ROOT>\\memory\\active_memory.md atomically."""
    return context_store.update_active_context(
        summary=summary,
        next_steps=next_steps,
        status=status,
        active_task=active_task,
        blockers=blockers,
    )


@mcp.tool()
def memory_read(kind: str = "active") -> dict[str, Any]:
    """Read Casio memory ('active' or 'short_term') from <CASIO_ROOT>\\memory\\."""
    return context_store.memory_read(kind=kind)


@mcp.tool()
def memory_append(kind: str, entry: str) -> dict[str, Any]:
    """Atomically append a secret-scrubbed entry to Casio memory."""
    return context_store.memory_append(kind=kind, entry=entry)


@mcp.tool()
def memory_compact(max_entries: int = 40) -> dict[str, Any]:
    """Trim old unpinned entries from short_term_fast.md while preserving pinned lines."""
    return context_store.memory_compact(max_entries=max_entries)


@mcp.tool()
def ws_clipboard_set(text: str) -> dict[str, Any]:
    """Write private file-backed clipboard (<CASIO_ROOT>\\clipboard.txt, max 64 KiB)."""
    return context_store.ws_clipboard_set(text=text)


@mcp.tool()
def ws_clipboard_get() -> dict[str, Any]:
    """Read private file-backed clipboard (<CASIO_ROOT>\\clipboard.txt)."""
    return context_store.ws_clipboard_get()


@mcp.tool()
def handoff_write_for_codex(branch: str, summary: str) -> dict[str, Any]:
    """Write secret-scrubbed HANDOFF.md to <CASIO_ROOT>\\handoffs\\ for Codex/Astra review."""
    return context_store.handoff_write_for_codex(branch=branch, summary=summary)


@mcp.tool()
def opencode_delegate(task: str) -> dict[str, Any]:
    """Delegate a secret-scrubbed task to headless OpenCode/DeepSeek API (shared 3-cycle cap)."""
    blocked = _legacy_tool_guard("opencode_delegate")
    if blocked:
        return blocked
    return bg_workers.opencode_delegate(task=task)


@mcp.tool()
def speak(text: str, interrupt: bool = True, wait: bool = False) -> dict[str, Any]:
    """Speak text aloud via Windows SAPI / OneCore (or ONNX if installed) with is_speaking lock."""
    return voice_engine.speak(text=text, interrupt=interrupt, wait=wait)


@mcp.tool()
def get_active_window_summary() -> dict[str, Any]:
    """Return metadata for the currently focused foreground window."""
    err = _require_module(win_manager, "win_manager")
    if err:
        return err
    import win32gui

    fg = win32gui.GetForegroundWindow()
    if not fg:
        return {"ok": False, "error": "NO_FOREGROUND_WINDOW"}
    return {"ok": True, "window": win_manager.get_window_info(fg)}


@mcp.tool()
def wait_for_window(title: str, timeout_s: float = 10.0) -> dict[str, Any]:
    """Wait until a visible window matching title/process appears."""
    err = _require_module(win_manager, "win_manager")
    if err:
        return err
    t0 = _time.monotonic()
    deadline = t0 + max(0.2, min(60.0, float(timeout_s)))
    while _time.monotonic() < deadline:
        win = win_manager.resolve_window(title)
        if win and not win.get("is_minimized"):
            return {
                "ok": True,
                "window": win,
                "elapsed_ms": round((_time.monotonic() - t0) * 1000, 1),
            }
        _time.sleep(0.1)
    return {
        "ok": False,
        "error": "WINDOW_WAIT_TIMEOUT",
        "detail": f"No visible window matching {title!r} appeared within {timeout_s}s.",
        "elapsed_ms": round((_time.monotonic() - t0) * 1000, 1),
    }


@mcp.tool()
def read_clipboard() -> dict[str, Any]:
    """Read CF_UNICODETEXT from the Windows clipboard without modifying it."""
    blocked = _legacy_tool_guard("read_clipboard")
    if blocked:
        return blocked
    try:
        win32clipboard.OpenClipboard()
        try:
            if not win32clipboard.IsClipboardFormatAvailable(win32con.CF_UNICODETEXT):
                return {"ok": True, "has_text": False, "text": ""}
            data = win32clipboard.GetClipboardData(win32con.CF_UNICODETEXT)
            return {"ok": True, "has_text": True, "text": str(data or "")}
        finally:
            win32clipboard.CloseClipboard()
    except Exception as exc:
        return {"ok": False, "error": "CLIPBOARD_READ_FAILED", "detail": str(exc)}


@mcp.tool()
def annotate_target(
    x: int,
    y: int,
    width: int = 80,
    height: int = 40,
    label: str = "",
    shape: str = "box",
    duration_s: float = 3.0,
) -> dict[str, Any]:
    """Queue a glowing annotation (box/circle/arrow/label) on the click-through overlay."""
    return overlay_canvas.annotate_target(
        x=x,
        y=y,
        width=width,
        height=height,
        label=label,
        shape=shape,
        duration_s=duration_s,
    )


@mcp.tool()
def agent_cursor_act(
    target: str | int,
    action: str,
    x: int,
    y: int,
    x2: int | None = None,
    y2: int | None = None,
    speed: str = "default",
    restore_cursor: bool = True,
) -> dict[str, Any]:
    """Move the smooth cubic-Bezier agent cursor and perform an action with foreground guard."""
    blocked = _legacy_tool_guard("agent_cursor_act")
    if blocked:
        return blocked
    err = _require_module(agent_cursor, "agent_cursor")
    if err:
        return err
    target_hwnd: int | None = None
    if target != "" and target != 0:
        werr = _require_module(win_manager, "win_manager")
        if werr:
            return werr
        win = win_manager.resolve_window(target)
        if not win:
            return {
                "ok": False,
                "error": "WINDOW_NOT_FOUND",
                "detail": f"No window matching {target!r}.",
            }
        target_hwnd = win["hwnd"]
    drag_to = (int(x2), int(y2)) if x2 is not None and y2 is not None else None
    return agent_cursor.move_and_act(
        x=x,
        y=y,
        action=action,
        mouse_speed=speed,
        restore_cursor=restore_cursor,
        target_hwnd=target_hwnd,
        drag_to=drag_to,
    )


@mcp.tool()
def dispatch_background_task(worker: str, repo_path: str, prompt: str) -> dict[str, Any]:
    """Dispatch an async background worker (agy/codex/opencode) in an isolated git worktree."""
    blocked = _legacy_tool_guard("dispatch_background_task")
    if blocked:
        return blocked
    return bg_workers.dispatch_background_task(
        worker=worker,
        repo_path=repo_path,
        prompt=prompt,
    )


@mcp.tool()
def get_background_task_status(task_id: str) -> dict[str, Any]:
    """Return status metadata and log tail for a dispatched background task."""
    return bg_workers.get_background_task_status(task_id=task_id)


@mcp.tool()
def switch_project_context(project_name: str) -> dict[str, Any]:
    """Record active project context switch in <CASIO_ROOT>\\memory\\short_term_fast.md."""
    return context_store.switch_project_context(project_name=project_name)


@mcp.tool()
def verify_usb_integrity() -> dict[str, Any]:
    """Verify workspace files against the SHA-256 integrity manifest on USB."""
    return usb_integrity.verify_manifest()


@mcp.tool()
def ws_start() -> dict[str, Any]:
    """Start the hidden Win32 desktop and Job Object workspace."""
    return hidden_desktop.ws_start()


@mcp.tool()
def ws_stop() -> dict[str, Any]:
    """Terminate the hidden desktop Job Object and release desktop handles."""
    return hidden_desktop.ws_stop()


@mcp.tool()
def ws_run_terminal(args: list[str], timeout: float = 30.0) -> dict[str, Any]:
    """Run an allowlisted command (shell=False) on the hidden desktop inside the Job Object."""
    blocked = _legacy_tool_guard("ws_run_terminal")
    if blocked:
        return blocked
    return hidden_desktop.ws_run_terminal(args=args, timeout=timeout)


@mcp.tool()
def ws_open_browser(url: str) -> dict[str, Any]:
    """Open Edge/Chrome on the hidden desktop with isolated CASIO_ROOT profile and loopback CDP."""
    blocked = _legacy_tool_guard("ws_open_browser")
    if blocked:
        return blocked
    return hidden_desktop.ws_open_browser(url=url)


@mcp.tool()
def ws_browser_snapshot() -> dict[str, Any]:
    """Capture a secret-scrubbed snapshot from the hidden browser loopback CDP endpoint."""
    blocked = _legacy_tool_guard("ws_browser_snapshot")
    if blocked:
        return blocked
    return hidden_desktop.ws_browser_snapshot()


@mcp.tool()
def ws_browser_click(selector: str) -> dict[str, Any]:
    """Click an element matching selector on the hidden browser via loopback CDP."""
    blocked = _legacy_tool_guard("ws_browser_click")
    if blocked:
        return blocked
    return hidden_desktop.ws_browser_click(selector=selector)


@mcp.tool()
def ws_browser_type(selector: str, text: str) -> dict[str, Any]:
    """Type text into an element matching selector on the hidden browser via loopback CDP."""
    blocked = _legacy_tool_guard("ws_browser_type")
    if blocked:
        return blocked
    return hidden_desktop.ws_browser_type(selector=selector, text=text)


@mcp.tool()
def ws_screenshot(hwnd: int) -> dict[str, Any]:
    """Capture a hidden-desktop window via PrintWindow(PW_RENDERFULLCONTENT)."""
    return hidden_desktop.ws_screenshot(hwnd=hwnd)


@mcp.tool()
def casio_speak(text: str, interrupt: bool = True) -> dict[str, Any]:
    """Speak secret-scrubbed text via persistent STA COM SAPI.SpVoice."""
    return voice_engine.speak(text=text, interrupt=interrupt)


@mcp.tool()
def casio_ask_avi(question: str = "") -> dict[str, Any]:
    """Speak 'Hey Avi, I need your opinion on this.' and record audit entry."""
    return voice_engine.casio_ask_avi(question=question)


@mcp.tool()
def casio_voice_status() -> dict[str, Any]:
    """Return current Casio TTS and mic listener status."""
    return {
        "ok": True,
        "tts": voice_engine.get_voice_status(),
        "mic": mic_listener.get_mic_status(),
    }


@mcp.tool()
def casio_get_voice_commands(limit: int = 10, clear: bool = False) -> dict[str, Any]:
    """Read pending 'Hey Casio' voice commands from voice_inbox.jsonl without stealing focus."""
    if clear:
        blocked = _legacy_tool_guard("casio_get_voice_commands(clear=True)")
        if blocked:
            return blocked
    return mic_listener.get_voice_commands(limit=limit, clear=clear)


if __name__ == "__main__":
    os.environ.setdefault("FASTMCP_SHOW_BANNER", "false")
    mcp.run(transport="stdio", show_banner=False)
