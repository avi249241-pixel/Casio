# Casio Final Security & Project Findings

Compiled: 2026-12-25.

## Security Gate Summary

| Gate | Status | Summary |
| --- | --- | --- |
| Gate 1 — Supply-chain trust | **PARTIALLY VERIFIED / BLOCKED** | Official `Qwen/Qwen2.5-1.5B-Instruct-GGUF` provenance `VERIFIED` (SHA-256 `6a1a2eb6d15622bf3c96857206351ba97e1af16c30d7a74ee38970e434e9407e`), but runtime blocked by Windows Smart App Control (`0xC0E90002`). Third-party `keisuke-miyako/Qwen2.5-1.5B-Instruct-onnx-int4` is `UNVERIFIED` and quarantined (not loaded, excluded from auto-discovery). |
| Gate 2 — Runtime isolation | **PARTIALLY VERIFIED** | Process/module separation, manifest gating, `BoundedSemaphore(1)`, `LLAMA_API_KEY` via env (not argv), session context outside `role: "system"`, and `PYTHONSAFEPATH=1` launcher hardening. Not an OS sandbox (AppContainer/Low-IL not yet implemented). |
| Gate 3 — Privacy | **VERIFIED** | `sys.addaudithook` across `casio_cli.run_self_diagnostics()` recorded `0` outbound network events; `HF_HUB_OFFLINE=1` unconditional; loopback-only checks in `inbox_ui`, `qwen_runtime`, `chatbot_relay.py`. |
| Gate 4 — Execution safety | **VERIFIED** | Independent `qwen_policy.py`, canonical Notepad-only typing allowlist, `\n`/`\r` block, fail-closed `live_fg != pending.get("fg_snapshot")` confirmation binding, fail-closed `_is_elevated_hwnd`, and 19 `server.py` tools guarded by `_legacy_tool_guard`. |
| Gate 5 — Recovery | **VERIFIED** | Physical-only double-Esc emergency stop, HUD `STOP`, BOM-safe `hud_stop`, `_stopping` anti-respawn flag, USB fallback, honest `degraded` diagnostics. |
| Gate 6 — Independent review | **VERIFIED** | `Security Hardening Reviewer` (`change-reviewer`) initial 3 **HIGH** findings + 3 follow-up **Medium-High / Medium** findings all resolved with regression tests. |
| Gate 7 — Functional acceptance | **BLOCKED / PARTIALLY VERIFIED** | Fast path, Win32 desktop automation, Inbox (21/21), and synthetic audio smoke passed. Live Qwen inference, 105+25 live Qwen NL eval, and live human microphone speech test remain blocked/unverified. |

## Verification Results

- `tests/test_*.py`: **109 / 109 PASS** (`3.886s`)
- `inbox_ui/test*.py`: **21 / 21 PASS** (`5.989s`)
- Hardened `start_casio.ps1 -NoVoiceReply` -> telemetry -> `stop_casio.ps1`: **PASS** (`mic_available: true`, `qwen_error: "TRUSTED_MANIFEST_MISSING"`, `0` orphans)
- Runtime network audit (`sys.addaudithook`): **0** network events
- `casio_cli.py --audit-models`: both artifacts `active_for_inference: false`
- `casio_cli.py --diagnostics`: honest `degraded` (`TRUSTED_MANIFEST_MISSING`)
- `NO_DUPS` AST scan: clean; `git diff --check`: clean (LF/CRLF notices only)

## Key Hashes & Signatures

- `qwen2.5-1.5b-instruct-q4_k_m.gguf`: `6a1a2eb6d15622bf3c96857206351ba97e1af16c30d7a74ee38970e434e9407e` (`VERIFIED` provenance, `BLOCKED` by SAC)
- `onnxruntime-genai.dll` (`0.20.0`): `70b192131937f8656ab635ab20a1148e8ef05b381df08d4b27de2672cecac07a` (Valid Microsoft)
- `onnxruntime.dll` (`1.32.0`): `bf0927ca8efb68ad67f6cad3851641dc78e21a687a3fd959ae262d3252e9fa0a` (Valid Microsoft)
- `python.exe`: `b70275ad94210fce7548761143be5e177769721045e287bb6c80aac3f928c65b` (Valid PSF)
- `ctranslate2.dll` (`4.9.4`): `fb99f5ae84ede59e62cff80b0e75f77dd65a56606557b7abd60b9f952d7728a8` (`NotSigned`)
- `tokenizers.pyd` (`0.23.3`): `cef9accc734aed0f2095ba7c073a48f90cb2f6dfd50e02b22f9f7d75727aadd9` (`NotSigned`)
- Full pinned list (`81` packages): `requirements-pinned.txt`

## Remaining Risks & Recommended Next Step

- **Residual risks**: `[HIGH]` process separation != OS sandbox; `[MEDIUM]` unsigned third-party wheels; `[MEDIUM]` Python-to-C++ manifest TOCTOU window; `[MEDIUM]` plaintext USB storage without BitLocker To Go.
- **To enable live Qwen securely**: either perform a reproducible local INT4 CPU ONNX conversion of official `Qwen/Qwen2.5-1.5B-Instruct` via Microsoft's `onnxruntime-genai` model builder, or use official Microsoft Foundry Local `qwen2.5-1.5b-instruct-generic-cpu`, and pin all file sizes + SHA-256 hashes in `%LOCALAPPDATA%\Casio\trusted_models.json`.
- **Full docs** moved alongside this file: `SECURITY.md`, `THREAT_MODEL.md`, `MODEL_PROVENANCE.md`, `DEPENDENCY_AUDIT.md`, `PERMISSIONS.md`, `SECURITY_TEST_RESULTS.md`, `PRIVACY.md`, `KNOWN_LIMITATIONS.md`.
