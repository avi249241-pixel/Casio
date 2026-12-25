---
trigger: always_on
description: Casio engineering invariants, self-audit gates, and MCP tool routing rules.
---

# Casio Engineering Rules

1. **Grep all callers & sync signatures before editing:** Before modifying or removing any function, key, or MCP tool, grep the entire repo (`*.py`, `tests/*.py`) and keep caller/callee parameter names and defaults identical.
2. **Ship real runtime loops/workers:** Never ship passive helpers without the live worker/callback/launcher wired end-to-end.
3. **Zero third-party top-level imports in unit tests:** Unit tests must use stdlib + local modules only. Use `ast.parse(...)` for static inspection of `server.py` so tests run cleanly in any Python environment.
4. **Check static `assertNotIn` scans against docstrings/comments:** Verify every static source assertion against the full text (including comments and docstrings) of scanned files to prevent false positives.
5. **Mandatory Self-Audit Gate before claiming complete:**
   - Run `git diff --check` and confirm clean output.
   - Verify zero duplicate top-level `def` / `class` definitions (`NO_DUPS`).
   - Run the affected unit tests and live smoke checks with exact pass/fail evidence.

## Casio MCP Tool Routing
- Prefer hidden-desktop tools (`ws_*`) for background work; never steal foreground focus from Avi's active window.
- Store persistent memory, handoffs, and audit logs under `F:\Casio\`; write high-frequency live telemetry to `%TEMP%\casio_live_state.json`.
- Use `casio_get_voice_commands()` to read pending `"Hey Casio"` commands without focus theft.
- Enforce the hard 3-cycle build->review cap: on cycle 4, pause and call `casio_ask_avi()`.
- Never bypass secret scrubbing (`SECRET_BLOCKED`) or physical-only double-Esc (`flags & 0x12 == 0`).
