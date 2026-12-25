"""Background Chrome CDP chatbot relay with Clipboard Relay fallback.

- Attempts to connect to Chrome CDP at http://127.0.0.1:9222/json without stealing focus.
- Never automates login or CAPTCHAs.
- Gracefully falls back to <<<DIRECTIVE>>> ... <<<END>>> Clipboard Relay formatting
  when CDP is unavailable.
"""

from __future__ import annotations

import json
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

CDP_JSON_URL = "http://127.0.0.1:9222/json"
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

DIRECTIVE_START = "<<<DIRECTIVE>>>"
DIRECTIVE_END = "<<<END>>>"


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def _is_loopback_http_url(url: str) -> bool:
    try:
        parsed = urllib.parse.urlparse(url)
    except ValueError:
        return False
    if parsed.scheme != "http" or "@" in (parsed.netloc or "") or parsed.username is not None or parsed.password is not None:
        return False
    return (parsed.hostname or "").lower() in _LOOPBACK_HOSTS


def probe_cdp(cdp_url: str = CDP_JSON_URL, timeout: float = 0.75) -> dict[str, Any]:
    """Probe local loopback Chrome CDP endpoint without proxies, redirects, or focus theft."""
    if not _is_loopback_http_url(cdp_url):
        return {"ok": False, "reason": "NON_LOOPBACK_CDP_BLOCKED", "targets": []}
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())
        req = urllib.request.Request(cdp_url, headers={"Accept": "application/json"})
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
        targets = json.loads(raw)
        if not isinstance(targets, list):
            return {"ok": False, "reason": "INVALID_CDP_RESPONSE", "targets": []}
        pages = [t for t in targets if isinstance(t, dict) and t.get("type") == "page"]
        return {"ok": True, "targets": pages, "count": len(pages)}
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        return {"ok": False, "reason": str(exc), "targets": []}


def format_directive(prompt: str, context: str = "", target: str = "") -> str:
    """Format a prompt for Clipboard Relay using <<<DIRECTIVE>>> ... <<<END>>> markers."""
    lines = [DIRECTIVE_START]
    if target.strip():
        lines.append(f"TARGET: {target.strip()}")
    if context.strip():
        lines.append("CONTEXT:")
        lines.append(context.strip())
    lines.append("PROMPT:")
    lines.append(prompt.strip())
    lines.append(DIRECTIVE_END)
    return "\n".join(lines)


def _copy_to_clipboard(text: str) -> bool:
    """Copy text to Windows clipboard silently using CREATE_NO_WINDOW."""
    try:
        res = subprocess.run(
            ["clip"],
            input=text,
            text=True,
            encoding="utf-8",
            errors="replace",
            capture_output=True,
            timeout=5,
            creationflags=CREATE_NO_WINDOW,
        )
        return res.returncode == 0
    except Exception:
        return False


def relay_prompt(
    prompt: str,
    context: str = "",
    target_hint: str = "",
    cdp_url: str = CDP_JSON_URL,
    copy_fallback: bool = True,
) -> dict[str, Any]:
    """Relay a prompt via Chrome CDP if available, else fall back to Clipboard Relay.

    Never automates logins, passwords, or CAPTCHAs.
    """
    probe = probe_cdp(cdp_url=cdp_url)
    if probe.get("ok"):
        targets = probe.get("targets", [])
        chosen: dict[str, Any] | None = None
        hint = target_hint.strip().lower()
        if hint:
            for t in targets:
                hay = f"{t.get('title', '')} {t.get('url', '')}".lower()
                if hint in hay:
                    chosen = t
                    break
        if chosen is None and targets:
            chosen = targets[0]

        if chosen is not None:
            return {
                "ok": True,
                "mode": "cdp_ready",
                "target_title": chosen.get("title", ""),
                "target_url": chosen.get("url", ""),
                "ws_url": chosen.get("webSocketDebuggerUrl", ""),
                "directive": format_directive(prompt, context=context, target=chosen.get("title", "")),
                "note": "CDP endpoint reachable without stealing focus; automated login/CAPTCHA disabled.",
            }

    directive = format_directive(prompt, context=context, target=target_hint)
    copied = _copy_to_clipboard(directive) if copy_fallback else False
    return {
        "ok": True,
        "mode": "clipboard_relay",
        "cdp_reason": probe.get("reason", "no_targets"),
        "copied": copied,
        "directive": directive,
    }
