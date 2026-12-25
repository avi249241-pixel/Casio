"""Casio Surface A floating obsidian-glass HUD (view-only + STOP control).

Pure-Python layout spec, state controller, and RMS waveform helper are always
importable without GUI dependencies. PySide6 (QtWidgets + QPainter) and Win11
DWM Acrylic ctypes bindings are loaded lazily inside launcher functions.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import math
import os
import queue
import sys
import tempfile
import threading
import time
from ctypes import wintypes
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import context_store

DWMWA_SYSTEMBACKDROP_TYPE = 38
DWMSBT_TRANSIENTWINDOW = 3

HUD_SPEC: dict[str, Any] = {
    "capsule_width": 148,
    "capsule_height": 40,
    "drawer_width": 340,
    "corner_radius": 22,
    "morph_ms": 220,
    "background_rgba": "rgba(14, 16, 22, 0.82)",
    "accent_wave": "#38BDF8",
    "accent_escalation": "#FBBF24",
    "accent_stop": "#EF4444",
    "wave_bars": 16,
    "stop_label": "STOP (Esc\u00d72)",
    "position": "bottom-center",
    "controls": ("stop",),
    "view_only": True,
    "dwm_backdrop_attr": DWMWA_SYSTEMBACKDROP_TYPE,
    "dwm_backdrop_value": DWMSBT_TRANSIENTWINDOW,
    "max_border_depth": 1,
}


def compute_waveform_bars(rms: float, count: int = 16) -> list[float]:
    """Return count live RMS bar heights in [0.0, 1.0]. Strictly all 0.0 when idle/zero."""
    n = max(1, int(count))
    level = float(rms)
    if not math.isfinite(level) or level <= 0.0:
        return [0.0] * n
    clamped = min(1.0, level)
    mid = (n - 1) / 2.0
    denom = mid if mid > 0.0 else 1.0
    bars: list[float] = []
    for i in range(n):
        weight = max(0.25, 1.0 - (abs(i - mid) / denom) * 0.65)
        bars.append(round(min(1.0, clamped * weight), 4))
    return bars


def bottom_center_position(area: Any, width: int, height: int) -> tuple[int, int]:
    return (
        area.x() + (area.width() - width) // 2,
        area.y() + area.height() - height - 18,
    )


def clamp_hud_position(area: Any, x: int, y: int, width: int, height: int) -> tuple[int, int]:
    left, top = area.x(), area.y()
    return (
        min(max(x, left), left + max(0, area.width() - width)),
        min(max(y, top), top + max(0, area.height() - height)),
    )


def is_background_click(dragged: bool, distance: int, threshold: int, inside: bool) -> bool:
    return inside and not dragged and distance < max(1, threshold)


def configure_hud_dwm_api(dwmapi: Any) -> None:
    """Apply explicit 64-bit-safe argtypes/restype for DwmSetWindowAttribute."""
    dwmapi.DwmSetWindowAttribute.argtypes = [
        wintypes.HWND,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    dwmapi.DwmSetWindowAttribute.restype = ctypes.c_long


def apply_acrylic_backdrop(hwnd: int, dwmapi: Any | None = None) -> dict[str, Any]:
    """Apply Win11 DWMWA_SYSTEMBACKDROP_TYPE = DWMSBT_TRANSIENTWINDOW lazily."""
    api = dwmapi
    if api is None:
        api = ctypes.WinDLL("dwmapi", use_last_error=True)
    configure_hud_dwm_api(api)
    value = wintypes.DWORD(DWMSBT_TRANSIENTWINDOW)
    hr = int(
        api.DwmSetWindowAttribute(
            wintypes.HWND(int(hwnd)),
            wintypes.DWORD(DWMWA_SYSTEMBACKDROP_TYPE),
            ctypes.byref(value),
            wintypes.DWORD(ctypes.sizeof(value)),
        )
    )
    if hr != 0:
        return {"ok": False, "error_code": "DWM_BACKDROP_FAILED", "hresult": hr}
    return {"ok": True, "hwnd": int(hwnd), "backdrop": DWMSBT_TRANSIENTWINDOW}


@dataclass
class CasioHudState:
    """View-only HUD state model synchronized with Casio memory task queue."""

    mode: str = "IDLE_SLEEP"
    muted: bool = False
    rms: float = 0.0
    transcript: str = ""
    response: str = ""
    hint: str = ""
    phase: str = "idle"
    message_id: int = 0
    fallback_active: bool = False
    qwen_ready: bool = False
    qwen_loading: bool = False
    qwen_error: str = ""
    timeline: list[str] = field(default_factory=list)
    mic_ready: bool = False
    mic_available: bool = True
    acknowledgements: int = 0
    mic_error: bool = False
    escalation_active: bool = False
    escalation_seconds: int = 0
    _stop_callback: Callable[[], dict[str, Any]] | None = None

    def waveform_bars(self) -> list[float]:
        if self.mode in ("IDLE_SLEEP", "STOPPED") or self.muted:
            return [0.0] * int(HUD_SPEC["wave_bars"])
        return compute_waveform_bars(self.rms, int(HUD_SPEC["wave_bars"]))

    def refresh_timeline(self) -> list[str]:
        ctx = context_store.read_active_context()
        task_queue = ctx.get("task_queue") if isinstance(ctx, dict) else None
        return self._apply_task_queue(task_queue)

    def _apply_task_queue(self, task_queue: Any) -> list[str]:
        queue = task_queue if isinstance(task_queue, dict) else {}
        active = str((queue or {}).get("active_task") or "Idle")
        steps_raw = (queue or {}).get("next_steps") or []
        items = [active]
        for step in steps_raw:
            if len(items) >= 3:
                break
            text = str(step).strip()
            if text:
                items.append(text)
        self.timeline = items[:3]
        return list(self.timeline)

    def poll_live_state(self) -> bool:
        self.refresh_timeline()
        live = context_store.read_skydive_state()
        raw_mode = str(live.get("state") or "IDLE").upper()
        self.mode = "IDLE_SLEEP" if raw_mode in {"IDLE", "SLEEPING", "IDLE_SLEEP"} else raw_mode
        self.muted = bool(live.get("muted"))
        rms = float(live.get("rms") or 0.0)
        mic_active = False
        self.mic_ready = False
        self.mic_available = True
        self.fallback_active = False
        self.phase = "idle"
        self.response = self.hint = ""
        try:
            path = Path(os.environ.get("TEMP") or tempfile.gettempdir()) / "casio_live_state.json"
            mic = json.loads(path.read_text(encoding="utf-8"))
            age = time.time() - float(mic["ts"])
            if 0.0 <= age <= 1.5:
                self.muted = self.muted or bool(mic.get("muted"))
                rms = float(mic.get("rms") or 0.0)
                self.mic_ready = True
                self.mic_available = bool(mic.get("mic_available", True))
                self.fallback_active = bool(mic.get("fallback_active", False))
                self.qwen_ready = bool(mic.get("qwen_ready", False))
                self.qwen_loading = bool(mic.get("qwen_loading", False))
                self.qwen_error = str(mic.get("qwen_error") or "")
                self.response = str(mic.get("message") or "")
                self.hint = str(mic.get("hint") or "")
                self.acknowledgements = int(mic.get("wake_acknowledgements", 0))
                self.message_id = int(mic.get("message_id", self.acknowledgements))
                self.mic_error = bool(mic.get("last_error")) or not self.mic_available
                raw_phase = str(mic.get("state") or "").strip().lower()
                if raw_phase:
                    self.phase = raw_phase
                elif self.muted:
                    self.phase = "muted"
                elif self.mic_error:
                    self.phase = "error"
                mic_active = rms >= 0.005 and not self.muted
                if self.mode == "IDLE_SLEEP" and mic_active:
                    self.mode = "LISTENING"
                    if self.phase == "idle":
                        self.phase = "listening"
            else:
                rms = 0.0
        except (OSError, ValueError, TypeError, KeyError, AttributeError):
            pass
        self.rms = min(1.0, rms) if math.isfinite(rms) and rms > 0 else 0.0
        self.escalation_active = bool(live.get("escalation_active")) or self.mode in {
            "ESCALATE_TO_AVI", "ESCALATING", "AWAITING_AVI"
        }
        return mic_active or self.escalation_active or self.phase in {
            "listening", "transcribing", "thinking", "clarifying", "confirming", "executing", "failed", "error"
        } or self.mode in {"THINKING", "RUNNING", "WORKING", "BUILDING", "REVIEWING"} or (
            self.mode == "LISTENING" and bool(self.timeline) and self.timeline[0] != "Idle"
        )

    def trigger_stop(self) -> dict[str, Any]:
        self.mode = "STOPPED"
        self.rms = 0.0
        if self._stop_callback is not None:
            return self._stop_callback()
        import skydive_daemon

        return skydive_daemon.emergency_stop(source="hud_stop")

    def to_view_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "muted": self.muted,
            "rms": 0.0 if (self.mode in ("IDLE_SLEEP", "STOPPED") or self.muted) else self.rms,
            "bars": self.waveform_bars(),
            "transcript": self.transcript,
            "timeline": list(self.timeline),
            "escalation_active": self.escalation_active,
            "escalation_seconds": self.escalation_seconds,
            "controls": list(HUD_SPEC["controls"]),
            "view_only": True,
        }


def launch_hud(state: CasioHudState | None = None) -> dict[str, Any]:
    """Lazily launch the PySide6 obsidian-glass HUD window."""
    try:
        from PySide6 import QtCore, QtGui, QtWidgets
    except ImportError:
        return {
            "ok": False,
            "error_code": "PYSIDE6_NOT_INSTALLED",
            "detail": "PySide6 is required to render the floating HUD window.",
        }

    except OSError:
        return {"ok": False, "error_code": "PYSIDE6_LOAD_FAILED"}

    hud_state = state or CasioHudState()
    try:
        app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])
    except OSError:
        return {"ok": False, "error_code": "PYSIDE6_LOAD_FAILED"}

    class _CasioHudWidget(QtWidgets.QWidget):
        def __init__(self) -> None:
            super().__init__()
            self.setWindowTitle("Skydive Mode HUD")
            self.setAccessibleName("Casio HUD")
            self.setWindowFlags(
                QtCore.Qt.WindowType.FramelessWindowHint
                | QtCore.Qt.WindowType.WindowStaysOnTopHint
                | QtCore.Qt.WindowType.Tool
            )
            self.setAttribute(QtCore.Qt.WidgetAttribute.WA_TranslucentBackground, True)
            self._expanded = False
            self._manually_positioned = False
            self._capsule_origin = None
            self._press_pos = None
            self._dragging = False
            self._last_active = False
            self._shown_msg_key = None
            self._stop_results = queue.SimpleQueue()
            self._stop_pending = False
            self._feedback_active = False
            self._status = QtWidgets.QLabel("Casio", self)
            self._task = QtWidgets.QLabel("", self)
            for label in (self._status, self._task):
                label.setTextFormat(QtCore.Qt.TextFormat.PlainText)
                label.setAttribute(QtCore.Qt.WidgetAttribute.WA_TransparentForMouseEvents)
                label.setStyleSheet("color: white;")
            self._detail = QtWidgets.QLabel("", self)
            self._detail.setTextFormat(QtCore.Qt.TextFormat.PlainText)
            self._detail.setGeometry(112, 72, 215, 25)
            self._detail.setStyleSheet("color: #B6D4E5; font-size: 12px;")
            self._detail.setAttribute(QtCore.Qt.WidgetAttribute.WA_TransparentForMouseEvents)
            self._status.setStyleSheet("color: #F1F5F9; font-size: 13px; font-weight: 600;")
            self._task.setStyleSheet("color: #CBD5E1; font-size: 12px;")
            self._stop_btn = QtWidgets.QPushButton(str(HUD_SPEC["stop_label"]), self)
            self._stop_btn.setAccessibleName("Stop Casio")
            self._stop_btn.setToolTip("Stop voice capture and active workspace (or press Esc twice)")
            self._stop_btn.setStyleSheet(
                "background:#B91C1C;color:white;font-weight:600;font-size:11px;border:none;border-radius:12px;padding:5px 9px;"
            )
            self._stop_btn.clicked.connect(self._request_stop)
            self._stop_btn.setContextMenuPolicy(QtCore.Qt.ContextMenuPolicy.CustomContextMenu)
            self._stop_btn.customContextMenuRequested.connect(
                lambda pos: self._show_menu(self._stop_btn.mapToGlobal(pos))
            )

            self._feedback_timer = QtCore.QTimer(self)
            self._feedback_timer.setSingleShot(True)
            self._feedback_timer.timeout.connect(self._clear_feedback)
            self._poll_timer = QtCore.QTimer(self)
            self._poll_timer.timeout.connect(self._poll)
            self._poll_timer.start(250)
            self._apply_size()
            self._poll()

        def _apply_size(self) -> None:
            previous = self.frameGeometry()
            width = int(HUD_SPEC["drawer_width"] if self._expanded else HUD_SPEC["capsule_width"])
            height = 112 if self._expanded else int(HUD_SPEC["capsule_height"])
            if self._manually_positioned:
                if self._expanded and previous.width() == HUD_SPEC["capsule_width"]:
                    self._capsule_origin = previous.topLeft()
                screen = self.screen() or app.primaryScreen()
                x = previous.x() + (previous.width() - width) // 2
                y = previous.y() + previous.height() - height
                if not self._expanded and self._capsule_origin is not None:
                    x, y = self._capsule_origin.x(), self._capsule_origin.y()
                    self._capsule_origin = None
            else:
                screen = app.primaryScreen()
                x, y = previous.x(), previous.y()
                if screen is not None:
                    x, y = bottom_center_position(screen.availableGeometry(), width, height)
            self.setFixedSize(width, height)
            self._move_within_screen(x, y, screen)
            self._stop_btn.setText(str(HUD_SPEC["stop_label"]) if self._expanded else "STOP")
            self._stop_btn.adjustSize()
            self._stop_btn.move(width - self._stop_btn.width() - 8, (40 - self._stop_btn.height()) // 2)
            status_left = 22 if self._expanded else 18
            status_width = max(24, self._stop_btn.x() - status_left - 6)
            self._status.setGeometry(status_left, 6, status_width, 28)
            self._task.setGeometry(14, 38, width - 28, 22)
            self._detail.setGeometry(108, 72, width - 122, 24)
            self._task.setVisible(self._expanded)
            self._detail.setVisible(self._expanded)
            self.update()

        def _move_within_screen(self, x: int, y: int, screen: Any) -> None:
            if screen is not None:
                x, y = clamp_hud_position(screen.availableGeometry(), x, y, self.width(), self.height())
            if (self.x(), self.y()) != (x, y):
                self.move(x, y)

        def _toggle(self) -> None:
            self._expanded = not self._expanded
            if self._expanded is False:
                # An explicit collapse wins over auto-expand until the active state ends.
                self._last_active = True
            self._apply_size()
            self._render_status()

        def _status_color(self) -> str:
            if self._feedback_active:
                return "#EF4444" if "FAIL" in getattr(self, "_feedback", "") else "#FBBF24"
            if not hud_state.mic_ready:
                return "#94A3B8"
            if hud_state.mic_error or hud_state.phase in {"error", "failed"}:
                return "#EF4444"
            if hud_state.muted or hud_state.phase in {"muted", "model_unavailable"}:
                return "#FBBF24"
            if hud_state.phase in {"starting", "loading_model", "transcribing", "thinking", "executing"}:
                return "#A78BFA"
            if hud_state.phase in {"clarifying", "confirming"}:
                return "#38BDF8"
            if hud_state.phase == "success":
                return "#34D399"
            return "#38BDF8"

        def _render_status(self) -> None:
            if self._expanded:
                phase_labels = {
                    "starting": "Starting",
                    "loading_model": "Loading AI",
                    "ready": "Ready",
                    "listening": "Listening",
                    "transcribing": "Transcribing",
                    "thinking": "Thinking",
                    "clarifying": "Clarify",
                    "confirming": "Confirm",
                    "executing": "Executing",
                    "success": "Verified",
                    "failed": "Failed",
                    "error": "Error",
                    "muted": "Muted",
                    "model_unavailable": "AI Offline",
                }
                mode = phase_labels.get(hud_state.phase) or hud_state.mode.replace("_", " ").title()
                if hud_state.mode == "IDLE_SLEEP" and hud_state.phase not in phase_labels:
                    mode = "Ready" if hud_state.mic_ready and hud_state.qwen_ready else ("Fast Path" if hud_state.mic_ready else "Idle")
                status = f"Casio   /   {mode}"
                task = hud_state.timeline[0] if hud_state.timeline else "Idle"
                hint = "Microphone off"
                if hud_state.mic_ready:
                    if hud_state.muted:
                        hint = "Microphone paused"
                    elif hud_state.qwen_loading:
                        hint = "Loading local Qwen model…"
                    elif hud_state.qwen_ready:
                        hint = "Local Qwen · fallback" if hud_state.fallback_active else "Offline voice · Local Qwen"
                    else:
                        hint = "Qwen offline · exact cmds only"
                    if hud_state.mic_error:
                        hint = "Mic disconnected · retrying" if not hud_state.mic_available else "Check microphone or model"
                    if hud_state.response:
                        task = hud_state.response
                        hint = hud_state.hint or hint
                hint = self._detail.fontMetrics().elidedText(hint, QtCore.Qt.TextElideMode.ElideRight, self._detail.width())
                if self._detail.text() != hint:
                    self._detail.setText(hint)
                if task == "Idle":
                    task = 'Say "Hey Casio" followed by a request' if hud_state.mic_ready else "No active task"
                task = self._task.fontMetrics().elidedText(task, QtCore.Qt.TextElideMode.ElideRight, self._task.width())
                if self._task.text() != task:
                    self._task.setText(task)
            else:
                status = "Casio"
            if self._feedback_active:
                status = self._feedback
            indicator = self._status_color()
            if getattr(self, "_indicator", None) != indicator:
                self._indicator = indicator
                self.update()
            if self._status.text() != status:
                self._status.setText(
                    self._status.fontMetrics().elidedText(status, QtCore.Qt.TextElideMode.ElideRight, max(24, self._status.width()))
                )

        def _poll(self) -> None:
            old_bars = hud_state.waveform_bars()
            if self._stop_pending:
                try:
                    stopped = self._stop_results.get_nowait()
                except queue.Empty:
                    return
                self._stop_pending = False
                self._stop_btn.setEnabled(True)
                self._feedback = "STOPPED" if stopped else "STOP FAILED"
                self._feedback_timer.start(1500)
            if not self._feedback_active:
                try:
                    active = hud_state.poll_live_state()
                except (OSError, ValueError, TypeError, AttributeError):
                    hud_state.rms = 0.0
                else:
                    if self._press_pos is None:
                        msg_key = (hud_state.message_id, hud_state.response)
                        fresh = bool(hud_state.response) and self._shown_msg_key != msg_key
                        if fresh:
                            self._shown_msg_key = msg_key
                        if (fresh or (active and not self._last_active)) and not self._expanded:
                            self._expanded = True
                            self._apply_size()
                        self._last_active = active
            self._render_status()
            bars = hud_state.waveform_bars()
            if self._expanded:
                description = f"Microphone waveform peak {max(bars):.4f}"
                if self.accessibleDescription() != description:
                    self.setAccessibleDescription(description)
                if old_bars != bars:
                    self.update()

        def _request_stop(self) -> None:
            self._feedback_timer.stop()
            self._stop_btn.setEnabled(False)
            self._stop_pending = True
            self._feedback_active = True
            self._feedback = "STOPPING"
            if not self._expanded:
                self._expanded = True
                self._apply_size()
            self._render_status()

            def stop_worker() -> None:
                try:
                    stopped = bool(hud_state.trigger_stop().get("ok"))
                except Exception:
                    stopped = False
                self._stop_results.put(stopped)

            threading.Thread(target=stop_worker, name="casio-hud-stop", daemon=True).start()

        def _clear_feedback(self) -> None:
            if getattr(self, "_quit_after_stop", False) and self._feedback == "STOPPED":
                app.quit()
                return
            self._quit_after_stop = False
            self._feedback_active = False
            self._poll()

        def _quit_casio(self) -> None:
            if not self._stop_pending:
                self._quit_after_stop = True
                self._request_stop()

        def closeEvent(self, event: Any) -> None:
            if hud_state.mic_ready and not getattr(self, "_quit_after_stop", False):
                event.ignore()
                self._quit_casio()
                return
            event.accept()

        def _open_inbox(self) -> None:
            import subprocess
            import sys

            launcher = Path(__file__).resolve().parent / "inbox_ui" / "launch.py"
            if not launcher.is_file():
                return
            source = "usb" if context_store.get_casio_root().exists() else "fallback"
            try:
                subprocess.Popen(
                    [sys.executable, "-B", str(launcher), source],
                    cwd=str(launcher.parent),
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
            except OSError:
                pass

        def _show_menu(self, global_pos: Any) -> None:
            menu = QtWidgets.QMenu(self)
            menu.addAction("Expand / Collapse", self._toggle)
            menu.addAction("Open Casio Inbox", self._open_inbox)
            menu.addSeparator()
            menu.addAction("Quit Casio", self._quit_casio)
            menu.exec(global_pos)

        def contextMenuEvent(self, event: Any) -> None:
            self._show_menu(event.globalPos())

        def mousePressEvent(self, event: Any) -> None:
            if event.button() == QtCore.Qt.MouseButton.LeftButton:
                self._press_pos = event.globalPosition().toPoint()
                self._press_origin = self.frameGeometry().topLeft()
                self._dragging = False
                event.accept()

        def mouseMoveEvent(self, event: Any) -> None:
            if self._press_pos is not None and event.buttons() & QtCore.Qt.MouseButton.LeftButton:
                delta = event.globalPosition().toPoint() - self._press_pos
                if self._dragging or delta.manhattanLength() >= max(1, app.startDragDistance()):
                    self._dragging = True
                    self._manually_positioned = True
                    self._capsule_origin = None
                    target = self._press_origin + delta
                    screen = app.screenAt(event.globalPosition().toPoint()) or self.screen()
                    self._move_within_screen(target.x(), target.y(), screen)
                event.accept()

        def mouseReleaseEvent(self, event: Any) -> None:
            if event.button() == QtCore.Qt.MouseButton.LeftButton and self._press_pos is not None:
                delta = event.globalPosition().toPoint() - self._press_pos
                click = is_background_click(
                    self._dragging, delta.manhattanLength(), app.startDragDistance(),
                    self.rect().contains(event.position().toPoint()),
                )
                self._press_pos = None
                self._dragging = False
                if click:
                    self._toggle()
                event.accept()

        def paintEvent(self, event: Any) -> None:
            painter = QtGui.QPainter(self)
            painter.setRenderHint(QtGui.QPainter.RenderHint.Antialiasing)
            painter.setBrush(QtGui.QColor(14, 19, 29, 246))
            painter.setPen(QtGui.QPen(QtGui.QColor(148, 163, 184, 52), 1))
            r = int(HUD_SPEC["corner_radius"])
            painter.drawRoundedRect(self.rect().adjusted(0, 0, -1, -1), r, r)

            indicator = getattr(self, "_indicator", "#94A3B8")
            painter.setPen(QtCore.Qt.PenStyle.NoPen)
            painter.setBrush(QtGui.QColor(indicator))
            painter.drawEllipse(10 if self._expanded else 6, 16, 6, 6)
            if not self._expanded:
                return
            bars = hud_state.waveform_bars()
            bar_color = QtGui.QColor(indicator if indicator in {"#FBBF24", "#EF4444", "#A78BFA", "#34D399"} else str(HUD_SPEC["accent_wave"]))
            painter.setBrush(bar_color)
            x0 = 14
            cy = self.height() - 26
            for idx, val in enumerate(bars):
                if val <= 0.0:
                    continue
                bh = max(2, int(min(1.0, math.sqrt(val * 5)) * 36))
                painter.drawRoundedRect(x0 + idx * 5, cy - bh // 2, 3, bh, 1, 1)

    widget = _CasioHudWidget()
    widget.show()
    apply_acrylic_backdrop(int(widget.winId()))
    return {"ok": True, "app": app, "widget": widget}


def main() -> int:
    parser = argparse.ArgumentParser(description="Launch the Casio HUD")
    parser.add_argument("--auto-close", type=float)
    args = parser.parse_args()
    result = launch_hud()
    if not result["ok"]:
        print(json.dumps(result))
        return 1
    app = result["app"]
    if args.auto_close is not None:
        from PySide6.QtCore import QTimer

        delay = args.auto_close if math.isfinite(args.auto_close) else 0.0
        QTimer.singleShot(int(max(0.0, min(86400.0, delay)) * 1000), app.quit)
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
