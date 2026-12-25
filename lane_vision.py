"""Lane 2: Fast cropped JPEG window capture via mss with optional coordinate grid."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import mss
from PIL import Image, ImageDraw

from safety import prune_captures
from win_manager import get_window_rect

CAPTURES_DIR = Path(__file__).resolve().parent / ".captures"
_MAX_CAPTURES = 10


def _draw_grid(img: Image.Image, step: int = 100) -> Image.Image:
    draw = ImageDraw.Draw(img)
    w, h = img.size
    color_line = (255, 60, 60)
    color_text = (255, 255, 255)
    color_bg = (180, 0, 0)

    for x in range(0, w, step):
        draw.line([(x, 0), (x, h)], fill=color_line, width=1)
        label = str(x)
        draw.rectangle([x + 1, 1, x + 6 * len(label) + 4, 13], fill=color_bg)
        draw.text((x + 3, 1), label, fill=color_text)

    for y in range(step, h, step):
        draw.line([(0, y), (w, y)], fill=color_line, width=1)
        label = str(y)
        draw.rectangle([1, y + 1, 6 * len(label) + 4, y + 13], fill=color_bg)
        draw.text((3, y + 1), label, fill=color_text)

    return img


def screenshot_window(
    hwnd: int,
    max_width: int = 1280,
    quality: int = 80,
    grid: bool = False,
    label: str = "cap",
) -> dict[str, Any]:
    t0 = time.monotonic()
    rect = get_window_rect(hwnd)
    if rect["width"] < 2 or rect["height"] < 2:
        return {"ok": False, "error": "INVALID_WINDOW_RECT", "detail": f"Rect too small: {rect}"}

    CAPTURES_DIR.mkdir(parents=True, exist_ok=True)
    with mss.mss() as sct:
        monitor = {
            "left": rect["left"],
            "top": rect["top"],
            "width": rect["width"],
            "height": rect["height"],
        }
        shot = sct.grab(monitor)
        img = Image.frombytes("RGB", shot.size, shot.bgra, "raw", "BGRX")

    orig_w, orig_h = img.size
    scale = 1.0
    if max_width > 0 and orig_w > max_width:
        scale = max_width / float(orig_w)
        new_h = max(1, int(round(orig_h * scale)))
        img = img.resize((max_width, new_h), Image.Resampling.LANCZOS)

    if grid:
        img = _draw_grid(img, step=100)

    safe_label = "".join(c if c.isalnum() or c in "-_" else "_" for c in label)[:24] or "cap"
    ts_ms = int(time.time() * 1000)
    out_path = CAPTURES_DIR / f"{safe_label}_{hwnd}_{ts_ms}.jpg"
    img.save(out_path, format="JPEG", quality=max(30, min(95, int(quality))), optimize=True)
    removed = prune_captures(CAPTURES_DIR, max_files=_MAX_CAPTURES)

    return {
        "ok": True,
        "path": str(out_path),
        "width": img.size[0],
        "height": img.size[1],
        "original_width": orig_w,
        "original_height": orig_h,
        "window_rect": rect,
        "scale": round(scale, 4),
        "bytes": out_path.stat().st_size,
        "pruned": removed,
        "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
    }
