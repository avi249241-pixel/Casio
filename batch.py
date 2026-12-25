"""Batch runner executing multi-step desktop actions in a single MCP tool call."""

from __future__ import annotations

import time
from typing import Any

from lane_input import click_xy, press_hotkey, scroll, type_text
from lane_uia import click_element, get_ui_tree
from lane_vision import screenshot_window
from safety import get_window_state_snapshot, is_aborted, reset_abort
from win_manager import focus_window, resolve_window


def do(
    target: str | int,
    steps: list[dict[str, Any]],
    verify: str = "diff",
    stop_on_error: bool = True,
    settle_ms: int = 180,
) -> dict[str, Any]:
    t0 = time.monotonic()
    reset_abort()

    win = resolve_window(target)
    if not win:
        return {
            "ok": False,
            "error": "WINDOW_NOT_FOUND",
            "detail": f"No window matching {target!r}.",
            "results": [],
        }

    hwnd = win["hwnd"]
    before_state = get_window_state_snapshot(hwnd)
    results: list[dict[str, Any]] = []
    all_ok = True

    for idx, step in enumerate(steps):
        if is_aborted():
            results.append({"index": idx, "ok": False, "error": "ABORTED"})
            all_ok = False
            break

        action = str(step.get("action", "")).strip().lower()
        res: dict[str, Any]

        if action == "focus":
            res = focus_window(hwnd)
        elif action == "wait":
            ms = int(step.get("ms", 150))
            time.sleep(max(0, min(5000, ms)) / 1000.0)
            res = {"ok": True, "waited_ms": ms}
        elif action == "click":
            res = click_xy(
                hwnd,
                x=int(step["x"]),
                y=int(step["y"]),
                relative=bool(step.get("relative", True)),
                button=str(step.get("button", "left")),
            )
        elif action == "click_element":
            res = click_element(
                hwnd,
                name=str(step.get("name", "")),
                role=str(step.get("role", "")),
                automation_id=str(step.get("automation_id", "")),
                button=str(step.get("button", "left")),
                exact=bool(step.get("exact", False)),
            )
        elif action in {"paste", "type"}:
            method = "paste" if action == "paste" else str(step.get("method", "keys"))
            res = type_text(
                hwnd,
                text=str(step.get("text", "")),
                method=method,
                press_enter=bool(step.get("enter", step.get("press_enter", False))),
                settle_ms=int(step.get("settle_ms", settle_ms)),
            )
        elif action == "hotkey":
            keys = step.get("keys", [])
            if isinstance(keys, str):
                keys = [k.strip() for k in keys.split("+")]
            res = press_hotkey(hwnd, list(keys))
        elif action == "scroll":
            res = scroll(
                hwnd,
                amount=int(step.get("amount", 0)),
                x=step.get("x"),
                y=step.get("y"),
                relative=bool(step.get("relative", True)),
            )
        elif action == "screenshot":
            res = screenshot_window(
                hwnd,
                max_width=int(step.get("max_width", 1280)),
                quality=int(step.get("quality", 80)),
                grid=bool(step.get("grid", False)),
                label=str(step.get("label", "batch")),
            )
        else:
            res = {"ok": False, "error": "UNKNOWN_ACTION", "detail": f"Unsupported action: {action!r}"}

        results.append({"index": idx, "action": action, **res})
        if not res.get("ok"):
            all_ok = False
            if stop_on_error:
                break

    after_state = get_window_state_snapshot(hwnd)
    verification: dict[str, Any] = {"mode": verify}
    vmode = verify.strip().lower()
    if vmode == "diff":
        verification["before"] = before_state
        verification["after"] = after_state
        verification["changed"] = before_state != after_state
    elif vmode == "uia":
        verification["after"] = after_state
        verification["uia"] = get_ui_tree(hwnd, max_depth=4, max_elements=40, timeout_ms=600)
    elif vmode == "vision":
        verification["after"] = after_state
        verification["screenshot"] = screenshot_window(hwnd, label="verify")

    return {
        "ok": all_ok,
        "hwnd": hwnd,
        "title": after_state["title"],
        "steps_executed": len(results),
        "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
        "results": results,
        "verification": verification,
    }
