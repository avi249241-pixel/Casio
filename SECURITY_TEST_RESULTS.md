# Security Test Results

Updated: 2026-12-25 (post-independent-security-review fixes).

## Latest Verified Results

| Suite | Command | Result | Duration |
| --- | --- | --- | --- |
| Core & security unit tests | `python -B -m unittest discover -s tests -p 'test_*.py' -v` | **109 / 109 PASS** | 3.886s |
| Casio Inbox app tests | `python -B -m unittest discover -s inbox_ui -p 'test*.py' -v` | **21 / 21 PASS** | 5.989s |
| Live hardened launcher smoke | `start_casio.ps1 -NoVoiceReply` → telemetry → `stop_casio.ps1` | **PASS** (`qwen_error: TRUSTED_MANIFEST_MISSING`, `mic_available: true`, 0 orphans) | — |
| Runtime network audit | `sys.addaudithook` (`socket.connect`, `socket.getaddrinfo`, `urllib.Request`) | **0 network events** | — |
| Model provenance & quarantine audit | `python -B casio_cli.py --audit-models` | **PASS** (both artifacts `active_for_inference: false`) | — |
| Startup self-diagnostics | `python -B casio_cli.py --diagnostics` | **PASS (honest `degraded`)** (`qwen_runtime`: `TRUSTED_MANIFEST_MISSING`) | — |
| Duplicate top-level definitions | AST scan across `*.py` | **NO_DUPS** | — |
| Whitespace / conflict markers | `git diff --check` | **CLEAN** (LF/CRLF warnings only) | — |

## Independent `change-reviewer` Audit & Fixes

Three **HIGH** findings were identified by `Security Hardening Reviewer` and resolved with regression tests in [tests/test_security_hardening.py](file:///C:/Users/coder/Desktop/Casio/tests/test_security_hardening.py):

1. **[HIGH] Legacy `server.py` and `casio_actions.py` policy/executor bypass — RESOLVED**
   - Added fail-closed `_legacy_tool_guard` to `server.py` for `launch_app`, `type_text`, `press_hotkey`, `do`, `opencode_delegate`, `read_clipboard`, `dispatch_background_task`, `ws_run_terminal`, and `casio_get_voice_commands(clear=True)` (disabled by default unless `CASIO_ALLOW_LEGACY_MCP_TOOLS=1`).
   - Hardened `casio_actions.py` with `model_manifest._is_reparse_or_link`, UNC and `WINDOWS_RESERVED_NAMES` checks, `qwen_policy.is_sensitive_memory_text` and `has_injection_pattern` refusal before memory writes, and `desktop_executor.focus_window_verified` (fail-closed `_is_elevated_hwnd`).
   - Hardened `chatbot_relay.py` `probe_cdp()` to enforce loopback-only `http://` URLs with no userinfo and `ProxyHandler({})`.
2. **[HIGH] GGUF / `llama-server` manifest bypass, `verify_hash=False` defaults, env/`PATH` overrides, argv key — RESOLVED**
   - Updated `qwen_runtime.verify_gguf_model()` and `QwenRuntime.start()` to default `verify_hash=True`, enforce `require_manifest=True` for model loading, reject unapproved `CASIO_QWEN_GGUF` overrides, check `os.path.lexists` before link checks, and use `model_manifest.verify_trusted_binary()` instead of `CASIO_LLAMA_SERVER` / `PATH` lookup.
   - Moved `LLAMA_API_KEY` from process argv to child environment variable.
   - Moved `session_summary` out of `role: "system"` into a separate fenced `role: "user"` context message.
   - Residual TOCTOU between Python hash verification and C++ model loading is documented in `KNOWN_LIMITATIONS.md`.
3. **[HIGH] Typing denylist, `\n` -> `VK_RETURN`, cached `context_app` confirmation binding — RESOLVED**
   - Replaced denylist enforcement in `desktop_executor.type_text()` with explicit allowlist `SAFE_TYPING_PROCESSES = frozenset({"notepad.exe"})` and blocked `\n`/`\r` by default (`NEWLINE_TYPING_BLOCKED`).
   - Added `NEWLINE_TYPING_BLOCKED`, `PROMPT_INJECTION_BLOCKED`, and `SECRET_BLOCKED` validation to `qwen_policy.py` for `type_text`.
   - Bound `casio_brain.py` `pending_confirmation` to live `GetForegroundWindow()` HWND and full executable path snapshot in addition to `current_app`.

## Additional Re-Review Hardening Applied

Following `Security Hardening Reviewer`'s verification re-review:
- Guarded remaining interactive/browser tools in `server.py` (`focus_window`, `focus_and_inspect`, `click_element`, `click`, `scroll`, `agent_cursor_act`, `ws_open_browser`, `ws_browser_snapshot`, `ws_browser_click`, `ws_browser_type`).
- Hardened `start_casio.ps1` (`PYTHONPATH`, `CASIO_ALLOW_LEGACY_MCP_TOOLS`, `CASIO_AUTO_LOW_RISK` cleared; `PYTHONNOUSERSITE=1`, `PYTHONSAFEPATH=1`, `HF_HUB_OFFLINE=1`; reparse-point checks) and added sibling `sys.path` setup in `skydive_daemon.py` and `hud_app.py`.
- Hardened `casio_actions.py` with folder reparse/UNC checks and double-extension reserved-name checks (`CON.foo.txt`).
- Hardened `model_manifest.py` with sibling `.dll`/`.pyd` manifest verification, `_no_duplicate_keys` JSON parsing, UNC/parent-reparse checks, and removed the `.cache` skip; removed the unmanifested in-process `llama_cpp` fallback in `qwen_runtime.py`.
- Enforced canonical full Notepad path verification in `desktop_executor.py`, fail-closed `live_fg != pending.get("fg_snapshot")` in `casio_brain.py`, and empty-userinfo + `_NoRedirectHandler` protections in `chatbot_relay.py`.
- Generated [requirements-pinned.txt](file:///C:/Users/coder/Desktop/Casio/requirements-pinned.txt) (`81` packages) and recorded native binary SHA-256 hashes & signatures in [DEPENDENCY_AUDIT.md](file:///C:/Users/coder/Desktop/Casio/DEPENDENCY_AUDIT.md).

## Security Controls Covered

- Unapproved third-party model quarantine & external manifest requirement (`model_manifest.py`)
- Modified model config / size / SHA-256 mismatch refusal
- Unexpected executable / extra file refusal inside model directories
- Trusted runtime binary manifest verification (`verify_trusted_binary`)
- Symlink / junction / reparse point / UNC network path / ADS / reserved device name refusal
- Environment & `PATH` overrides (`CASIO_QWEN_ONNX_DIR`, `CASIO_QWEN_GGUF`, `CASIO_LLAMA_SERVER`, `shutil.which("llama-server")`) blocked
- Malformed JSON, oversized proposals (`>4096B`), deep nesting (`>5`), and duplicate JSON keys
- Forbidden intents (`confirm_action`, `execute_command`, `run_powershell`, `execute_python`, etc.) and privilege fields (`approved`, `risk`, `authorized`, `override`)
- Untrusted memory/document/typing prompt-injection and credential/secret blocking
- Expired, replayed, cancelled, cached-context-changed, and live-HWND-changed confirmation rejection
- Voice-only approval blocking for `HIGH`-risk actions (`forget_memory`, `clear_memory`)
- Explicit typing target allowlist (`notepad.exe`), newline blocking, and fail-closed `_is_elevated_hwnd`
- Fail-closed legacy MCP tool guard in `server.py` and loopback-only proxy-free CDP check in `chatbot_relay.py`
- Stop-signal anti-respawn hardening (`qwen_runtime.stop()`) & UTF-8 BOM-safe `hud_stop`
- Secret redaction in daemon rotating logs (`_SecretScrubFilter`), memory, inbox, and audit log
- Policy failure fail-closed behavior in `casio_brain.py`
- Concurrent inference cap (`INFERENCE_BUSY`) and input length cap (`INPUT_TOO_LONG`)
