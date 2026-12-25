"""Lane 1: Windows UI Automation on a single dedicated COM STA thread with bounded BFS walking."""

from __future__ import annotations

import collections
import concurrent.futures
import queue
import threading
import time
from typing import Any, Callable

import pythoncom
from pywinauto import Desktop

from safety import check_foreground
from win_manager import get_window_rect

DEFAULT_INTERACTIVE_TYPES = {
    "Button",
    "Edit",
    "Document",
    "ComboBox",
    "CheckBox",
    "RadioButton",
    "MenuItem",
    "TabItem",
    "ListItem",
    "TreeItem",
    "Hyperlink",
    "Text",
    "DataItem",
    "SplitButton",
    "Slider",
    "Spinner",
}


class _ComStaExecutor:
    """Executes all UIA/COM operations on one dedicated STA thread."""

    def __init__(self) -> None:
        self._queue: queue.Queue[
            tuple[Callable[..., Any], tuple[Any, ...], dict[str, Any], concurrent.futures.Future[Any]] | None
        ] = queue.Queue()
        self._thread = threading.Thread(target=self._loop, name="uia-sta-worker", daemon=True)
        self._started = False
        self._lock = threading.Lock()

    def _ensure_started(self) -> None:
        with self._lock:
            if not self._started:
                self._started = True
                self._thread.start()

    def _loop(self) -> None:
        pythoncom.CoInitialize()
        try:
            while True:
                item = self._queue.get()
                if item is None:
                    break
                fn, args, kwargs, fut = item
                if fut.set_running_or_notify_cancel():
                    try:
                        fut.set_result(fn(*args, **kwargs))
                    except BaseException as exc:
                        fut.set_exception(exc)
        finally:
            try:
                pythoncom.CoUninitialize()
            except Exception:
                pass

    def run(self, fn: Callable[..., Any], *args: Any, timeout_s: float = 2.0, **kwargs: Any) -> Any:
        self._ensure_started()
        fut: concurrent.futures.Future[Any] = concurrent.futures.Future()
        self._queue.put((fn, args, kwargs, fut))
        return fut.result(timeout=timeout_s)


_STA = _ComStaExecutor()


def _safe_element_info(wrapper: Any, win_rect: dict[str, int]) -> dict[str, Any] | None:
    try:
        ei = wrapper.element_info
        ctrl_type = str(ei.control_type or "")
        name = str(ei.name or "").strip()
        auto_id = str(getattr(ei, "automation_id", "") or "").strip()
        rect_obj = ei.rectangle
        left = int(rect_obj.left)
        top = int(rect_obj.top)
        right = int(rect_obj.right)
        bottom = int(rect_obj.bottom)
        width = max(0, right - left)
        height = max(0, bottom - top)
        if width == 0 and height == 0 and not name and not auto_id:
            return None
        value = ""
        try:
            iface_val = getattr(wrapper, "iface_value", None)
            if iface_val is not None:
                value = str(iface_val.CurrentValue or "")
        except Exception:
            pass
        if not value and ctrl_type in {"Document", "Edit"}:
            try:
                value = str(wrapper.window_text() or "")
            except Exception:
                pass
        enabled = True
        try:
            enabled = bool(wrapper.is_enabled())
        except Exception:
            pass
        return {
            "name": name,
            "role": ctrl_type,
            "automation_id": auto_id,
            "enabled": enabled,
            "value": value[:200] if value else "",
            "rect_rel": {
                "left": left - win_rect["left"],
                "top": top - win_rect["top"],
                "width": width,
                "height": height,
                "cx": (left - win_rect["left"]) + width // 2,
                "cy": (top - win_rect["top"]) + height // 2,
            },
            "rect_screen": {"left": left, "top": top, "right": right, "bottom": bottom},
        }
    except Exception:
        return None


def _bfs_walk(
    hwnd: int,
    control_types: set[str] | None,
    max_depth: int,
    max_elements: int,
    timeout_ms: int,
) -> dict[str, Any]:
    t0 = time.monotonic()
    deadline = t0 + (max(50, timeout_ms) / 1000.0)
    win_rect = get_window_rect(hwnd)
    allowed = control_types if control_types is not None else DEFAULT_INTERACTIVE_TYPES
    desktop = Desktop(backend="uia")
    root = desktop.window(handle=hwnd).wrapper_object()

    results: list[dict[str, Any]] = []
    timed_out = False
    truncated = False
    visited = 0

    dq: collections.deque[tuple[Any, int]] = collections.deque([(root, 0)])
    while dq:
        if time.monotonic() > deadline:
            timed_out = True
            break
        if len(results) >= max_elements:
            truncated = True
            break

        node, depth = dq.popleft()
        visited += 1

        if depth > 0:
            try:
                ctype = str(node.element_info.control_type or "")
            except Exception:
                continue
            if not allowed or ctype in allowed:
                info = _safe_element_info(node, win_rect)
                if info and (info["name"] or info["automation_id"] or info["value"]):
                    results.append(info)
                    if len(results) >= max_elements:
                        truncated = True
                        break

        if depth < max_depth:
            if time.monotonic() > deadline:
                timed_out = True
                break
            try:
                children = node.children()
            except Exception:
                children = []
            for ch in children:
                if time.monotonic() > deadline:
                    timed_out = True
                    break
                dq.append((ch, depth + 1))

    return {
        "ok": True,
        "hwnd": hwnd,
        "count": len(results),
        "visited": visited,
        "timed_out": timed_out,
        "truncated": truncated,
        "elements": results,
        "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
    }


def _find_wrapper(
    hwnd: int,
    name: str = "",
    role: str = "",
    automation_id: str = "",
    exact: bool = False,
    max_depth: int = 8,
    timeout_ms: int = 1000,
) -> tuple[Any | None, dict[str, Any] | None]:
    deadline = time.monotonic() + (max(100, timeout_ms) / 1000.0)
    win_rect = get_window_rect(hwnd)
    desktop = Desktop(backend="uia")
    root = desktop.window(handle=hwnd).wrapper_object()

    name_n = name.strip().lower()
    role_n = role.strip().lower()
    auto_n = automation_id.strip().lower()

    dq: collections.deque[tuple[Any, int]] = collections.deque([(root, 0)])
    while dq:
        if time.monotonic() > deadline:
            break
        node, depth = dq.popleft()
        if depth > 0:
            try:
                ei = node.element_info
                n_val = str(ei.name or "").strip().lower()
                r_val = str(ei.control_type or "").strip().lower()
                a_val = str(getattr(ei, "automation_id", "") or "").strip().lower()

                role_ok = (not role_n) or (r_val == role_n)
                auto_ok = (not auto_n) or (a_val == auto_n if exact else auto_n in a_val)
                if name_n:
                    name_ok = (n_val == name_n) if exact else (name_n in n_val)
                else:
                    name_ok = True

                if role_ok and auto_ok and name_ok:
                    info = _safe_element_info(node, win_rect)
                    if info:
                        return node, info
            except Exception:
                continue

        if depth < max_depth:
            if time.monotonic() > deadline:
                break
            try:
                children = node.children()
            except Exception:
                children = []
            for ch in children:
                dq.append((ch, depth + 1))

    return None, None


def get_ui_tree(
    hwnd: int,
    control_types: list[str] | None = None,
    max_depth: int = 4,
    max_elements: int = 80,
    timeout_ms: int = 600,
) -> dict[str, Any]:
    allowed = set(control_types) if control_types else None
    try:
        return _STA.run(
            _bfs_walk,
            hwnd,
            allowed,
            int(max_depth),
            int(max_elements),
            int(timeout_ms),
            timeout_s=max(1.5, timeout_ms / 1000.0 + 1.0),
        )
    except concurrent.futures.TimeoutError:
        return {
            "ok": False,
            "error": "UIA_TIMEOUT",
            "detail": f"UI Automation exceeded {timeout_ms}ms cap.",
            "elements": [],
        }
    except Exception as exc:
        return {"ok": False, "error": "UIA_ERROR", "detail": str(exc), "elements": []}


def find_element(
    hwnd: int,
    name: str = "",
    role: str = "",
    automation_id: str = "",
    exact: bool = False,
    max_depth: int = 8,
    timeout_ms: int = 1000,
) -> dict[str, Any]:
    t0 = time.monotonic()

    def _op() -> dict[str, Any]:
        _wrapper, info = _find_wrapper(
            hwnd,
            name=name,
            role=role,
            automation_id=automation_id,
            exact=exact,
            max_depth=max_depth,
            timeout_ms=timeout_ms,
        )
        if not info:
            return {
                "ok": False,
                "error": "ELEMENT_NOT_FOUND",
                "detail": f"No UIA element matched name={name!r} role={role!r} automation_id={automation_id!r}.",
                "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
            }
        return {
            "ok": True,
            "element": info,
            "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
        }

    try:
        return _STA.run(_op, timeout_s=max(2.0, timeout_ms / 1000.0 + 1.0))
    except concurrent.futures.TimeoutError:
        return {"ok": False, "error": "UIA_TIMEOUT", "detail": "find_element timed out."}
    except Exception as exc:
        return {"ok": False, "error": "UIA_ERROR", "detail": str(exc)}


def click_element(
    hwnd: int,
    name: str = "",
    role: str = "",
    automation_id: str = "",
    button: str = "left",
    exact: bool = False,
    timeout_ms: int = 1000,
) -> dict[str, Any]:
    t0 = time.monotonic()
    guard = check_foreground(hwnd)
    if not guard["ok"]:
        return guard

    def _op() -> dict[str, Any]:
        wrapper, info = _find_wrapper(
            hwnd,
            name=name,
            role=role,
            automation_id=automation_id,
            exact=exact,
            max_depth=8,
            timeout_ms=timeout_ms,
        )
        if wrapper is None or info is None:
            return {
                "ok": False,
                "error": "ELEMENT_NOT_FOUND",
                "detail": f"No UIA element matched name={name!r} role={role!r} automation_id={automation_id!r}.",
                "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
            }

        method = "invoke"
        if button.lower() == "left":
            try:
                wrapper.invoke()
            except Exception:
                method = "click_input"
                wrapper.click_input(button="left")
        elif button.lower() == "double":
            method = "double_click_input"
            wrapper.double_click_input()
        elif button.lower() == "right":
            method = "right_click_input"
            wrapper.click_input(button="right")
        else:
            method = "click_input"
            wrapper.click_input(button="left")

        return {
            "ok": True,
            "method": method,
            "element": info,
            "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
        }

    try:
        return _STA.run(_op, timeout_s=max(2.0, timeout_ms / 1000.0 + 1.5))
    except concurrent.futures.TimeoutError:
        return {"ok": False, "error": "UIA_TIMEOUT", "detail": "click_element timed out."}
    except Exception as exc:
        return {"ok": False, "error": "UIA_ERROR", "detail": str(exc)}


def read_element_text(
    hwnd: int,
    name: str = "",
    role: str = "",
    automation_id: str = "",
    exact: bool = False,
    timeout_ms: int = 1000,
) -> dict[str, Any]:
    t0 = time.monotonic()

    def _op() -> dict[str, Any]:
        wrapper, info = _find_wrapper(
            hwnd,
            name=name,
            role=role,
            automation_id=automation_id,
            exact=exact,
            max_depth=8,
            timeout_ms=timeout_ms,
        )
        if wrapper is None or info is None:
            return {
                "ok": False,
                "error": "ELEMENT_NOT_FOUND",
                "detail": f"No UIA element matched name={name!r} role={role!r} automation_id={automation_id!r}.",
                "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
            }

        texts: list[str] = []
        try:
            iface_text = getattr(wrapper, "iface_text", None)
            if iface_text is not None:
                doc_text = iface_text.DocumentRange.GetText(-1)
                if doc_text is not None:
                    texts.append(str(doc_text))
        except Exception:
            pass
        try:
            iface_val = getattr(wrapper, "iface_value", None)
            if iface_val is not None:
                v = iface_val.CurrentValue
                if v is not None:
                    texts.append(str(v))
        except Exception:
            pass
        try:
            wt = wrapper.window_text()
            if wt:
                texts.append(str(wt))
        except Exception:
            pass
        if info.get("name"):
            texts.append(info["name"])

        best = max(texts, key=len) if texts else ""
        return {
            "ok": True,
            "text": best,
            "name": info.get("name", ""),
            "role": info.get("role", ""),
            "automation_id": info.get("automation_id", ""),
            "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
        }

    try:
        return _STA.run(_op, timeout_s=max(2.0, timeout_ms / 1000.0 + 1.0))
    except concurrent.futures.TimeoutError:
        return {"ok": False, "error": "UIA_TIMEOUT", "detail": "read_element_text timed out."}
    except Exception as exc:
        return {"ok": False, "error": "UIA_ERROR", "detail": str(exc)}
