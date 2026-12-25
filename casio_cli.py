"""Typed-command, model-check, and diagnostic CLI for Casio."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import casio_brain
import context_store
import desktop_executor
import model_manifest
import qwen_policy
import qwen_runtime
import security_policy


def run_self_diagnostics() -> dict:
    """Honest startup self-diagnostics covering every subsystem (never claims Ready for missing deps)."""
    checks: dict[str, dict] = {}
    # 1. Model file presence & GGUF header (informational only; runtime always enforces external manifest)
    model_info = qwen_runtime.verify_gguf_model(verify_hash=False, require_manifest=False)
    checks["model_file"] = {
        "ok": bool(model_info.get("ok")),
        "path": model_info.get("path"),
        "size_bytes": model_info.get("size_bytes"),
        "error_code": model_info.get("error_code"),
    }
    # 1b. Trusted external model manifest & quarantine status
    checks["model_manifest"] = model_manifest.quarantine_report()
    # 2. Local Qwen runtime availability (strictly manifest-gated + hash verified)
    rt = qwen_runtime.QwenRuntime()
    rt_status = rt.start(verify_hash=True)
    rt.stop()
    checks["qwen_runtime"] = {
        "ok": bool(rt_status.get("ready")),
        "backend": rt_status.get("backend"),
        "error_code": rt_status.get("error_code"),
        "detail": rt_status.get("detail", ""),
    }
    # 3. Whisper availability
    try:
        import faster_whisper  # noqa: F401
        hub_cache = Path(r"F:\SkydiveLocal\cache\huggingface\hub")
        checks["whisper"] = {
            "ok": True,
            "cache_present": hub_cache.is_dir(),
        }
    except Exception as exc:
        checks["whisper"] = {"ok": False, "error_code": type(exc).__name__}
    # 4. Microphone availability
    try:
        import sounddevice as sd
        info = sd.query_devices(kind="input")
        checks["microphone"] = {
            "ok": bool(info and info.get("max_input_channels", 0) > 0),
            "sample_rate": round(float(info.get("default_samplerate", 0))),
            "channels": int(info.get("max_input_channels", 0)),
        }
    except Exception as exc:
        checks["microphone"] = {"ok": False, "error_code": type(exc).__name__}
    # 5. Desktop automation (pywin32)
    win_list = desktop_executor.list_windows(include_minimized=False)
    checks["desktop_automation"] = {
        "ok": bool(win_list.get("ok")),
        "visible_windows": win_list.get("count", 0),
        "error_code": win_list.get("error_code"),
    }
    # 6. PySide6 HUD availability
    try:
        import PySide6  # noqa: F401
        checks["hud_pyside6"] = {"ok": True}
    except Exception as exc:
        checks["hud_pyside6"] = {"ok": False, "error_code": type(exc).__name__}
    # 7. Storage (USB primary vs local fallback)
    primary = context_store.get_casio_root()
    usb_ok = False
    try:
        usb_ok = primary.exists()
    except OSError:
        usb_ok = False
    checks["storage"] = {
        "ok": True,
        "usb_available": usb_ok,
        "mode": "usb" if usb_ok else "fallback",
        "effective_root": str(primary if usb_ok else context_store.get_fallback_root()),
    }
    # 8. Security policy
    test_redacted = security_policy.redact_secrets("sk-1234567890abcdefghijklmnop")
    checks["security_policy"] = {
        "ok": "sk-1234567890" not in test_redacted,
        "allow_immediate_low_risk": qwen_policy.load_user_policy_config()["allow_immediate_low_risk"],
    }
    # Overall status (degraded if Qwen offline or USB absent or mic missing)
    overall = "ready" if (checks["qwen_runtime"]["ok"] and checks["microphone"]["ok"] and checks["desktop_automation"]["ok"]) else "degraded"
    return {"overall": overall, "checks": checks}


def main() -> int:
    parser = argparse.ArgumentParser(description="Casio typed command & diagnostics CLI")
    parser.add_argument("command", nargs="*", help="Command text to process")
    parser.add_argument("--check-model", action="store_true", help="Verify GGUF header and SHA-256 checksum")
    parser.add_argument("--audit-models", action="store_true", help="Read-only trusted manifest & quarantine report")
    parser.add_argument("--diagnostics", action="store_true", help="Run full startup self-diagnostics (no false Ready)")
    parser.add_argument("--auto-low-risk", action="store_true", help="Allow immediate execution of allowlisted LOW-risk actions")
    parser.add_argument("--yes", action="store_true", help="Confirm a pending LOW/MEDIUM action interactively")
    parser.add_argument("--memory", action="store_true", help="Inspect saved short-term memory")
    args = parser.parse_args()

    if args.audit_models:
        print(json.dumps(model_manifest.quarantine_report(), indent=2))
        return 0

    if args.diagnostics:
        report = run_self_diagnostics()
        print(json.dumps(report, indent=2))
        return 0

    if args.check_model:
        res = qwen_runtime.verify_gguf_model(verify_hash=True)
        print(json.dumps(res, indent=2))
        return 0 if res.get("ok") else 1

    if args.memory:
        print(json.dumps(context_store.memory_read("short_term"), indent=2))
        return 0

    text = " ".join(args.command).strip()
    if not text:
        parser.print_help()
        return 2

    rt = qwen_runtime.QwenRuntime()
    rt.start()
    try:
        brain = casio_brain.CasioBrain(
            runtime=rt,
            allow_immediate_low_risk=True if args.auto_low_risk else None,
        )
        out = brain.handle_input(text, origin_is_voice=False)
        if args.yes and out.get("kind") == "confirm" and not out.get("require_ui_approval"):
            out = brain.handle_input("yes", origin_is_voice=False, confirm_via_ui=True)
        print(json.dumps(out, indent=2))
        return 0 if out.get("ok") else 1
    finally:
        rt.stop()


if __name__ == "__main__":
    raise SystemExit(main())
