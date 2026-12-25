# Casio for Windows

Casio is a local, privacy-focused Windows voice-first desktop assistant featuring:
- An obsidian-glass floating HUD (`hud_app.py`) with 13 explicit status states
- Offline speech recognition (`faster-whisper` `tiny.en`, in-memory audio only) and Windows SAPI voice output with half-duplex echo gating
- A hybrid intelligence layer (`casio_brain.py`): deterministic fast path for unmistakable commands + local **Qwen2.5-1.5B-Instruct** runtime (`qwen_runtime.py`) for paraphrases, ambiguity, follow-ups, and bounded multi-step planning
- Independent schema, allowlist, secret, and risk-based permission validation (`qwen_policy.py`)
- Real Win32/pywin32 desktop execution with independent outcome verification (`desktop_executor.py`)
- Read-only Antigravity MCP inbox bridge (`casio_voice_mcp.py`) and standalone Casio Inbox web companion (`inbox_ui/`)

> **Important OS Security Status (2026-12-25):** Windows Smart App Control is **ON** (`VerifiedAndReputablePolicyState = 1`) on this machine and blocks unsigned `llama.dll` / `llama-server.exe` (`0xC0E90002`, Code Integrity Event IDs `3077`/`3033`). Casio never disables or bypasses OS security policies. Until a signed runtime is authorized (see below), Casio honestly reports `qwen_ready: false` (`NO_COMPATIBLE_RUNTIME`) and operates in degraded fast-path + Inbox mode without fake success claims.

## Verified Model Provenance

- **File**: `F:\SkydiveLocal\models\qwen2.5-1.5b-instruct-q4_k_m.gguf` (`1,117,320,736` bytes)
- **SHA-256**: `6a1a2eb6d15622bf3c96857206351ba97e1af16c30d7a74ee38970e434e9407e` (exact match to official Hugging Face `Qwen/Qwen2.5-1.5B-Instruct-GGUF` LFS pointer)
- **Format**: GGUF v3, 339 tensors, 26 KV pairs, `qwen2`, `qwen2.5-1.5b-instruct` v0.1 (`Q4_K_M`, `file_type=15`)
- **Enabling live Qwen under Smart App Control**: Install Microsoft-signed `onnxruntime-genai` + an equivalent Qwen2.5-1.5B-Instruct INT4 CPU ONNX model (`Microsoft.FoundryLocal` or `CASIO_QWEN_ONNX_DIR`), or authorize an alternative signed runtime (e.g. `Ollama`).

## Quick Start

1. Connect the USB drive as `F:` (data falls back automatically to `%LOCALAPPDATA%\Casio\fallback` when `F:` is unmounted; default launchers require the Python venv on `F:`).
2. Double-click **`Launch Casio.bat`** (optional flags: `-NoVoice`, `-NoVoiceReply`).
3. Double-click **`Stop Casio.bat`**, click **STOP** on the HUD, or press **physical `Esc` twice** within 600 ms.

### Typed Command & Self-Diagnostics CLI

```powershell
$python = 'F:\SkydiveLocal\offline-node\.venv\Scripts\python.exe'

# Full honest startup self-diagnostics (model, Qwen runtime, Whisper, mic, Win32, HUD, storage, security)
& $python -B casio_cli.py --diagnostics

# Verify GGUF header and full SHA-256 checksum
& $python -B casio_cli.py --check-model

# Run a typed command (add --auto-low-risk to allow immediate allowlisted LOW-risk execution)
& $python -B casio_cli.py --auto-low-risk "open notepad"

# Inspect short-term memory
& $python -B casio_cli.py --memory
```

## Security & Permission Model

- **LOW risk** (`open_application`, `open_folder`, `switch_window`, `open_inbox`, read-only queries): requires confirmation by default; configurable via `CASIO_AUTO_LOW_RISK=1` or `%LOCALAPPDATA%\Casio\config.json` (`{"allow_immediate_low_risk": true}`).
- **MEDIUM risk** (`open_file`, `type_text`, `create_note_file`, `remember_memory`, `multi_step`): always requires confirmation bound to the exact single-use expiring action key.
- **HIGH risk** (`forget_memory`, `clear_memory`): requires explicit non-voice confirmation (`confirm_via_ui=True`).
- **BLOCKED**: shell/PowerShell/CMD/Python execution, `confirm_action` from the model, extra privilege fields (`approved`/`risk`), path traversal, symlinks/junctions, credential/secret memory storage, prompt-injection overrides.

## Supported Fast-Path Commands (No Qwen Needed)

`open notepad`, `launch notepad`, `open calculator`, `open calc`, `open explorer`, `open file explorer`, `open downloads`, `open documents`, `open desktop`, `open casio`, `open inbox`, `open casio inbox`, `list windows`, `go back to the previous app`, `what did i just ask you`, `time`, `date`, `status`, `check status`, `help`, `what can you do`, `mute`, `unmute`, `sleep`, `yes`/`confirm`, `cancel`/`never mind`/`stop`.

Natural-language paraphrases, ambiguity, multi-step tasks, and offline conversation route to the local Qwen runtime when enabled.

## Verification & Evaluation Commands

```powershell
$python = 'F:\SkydiveLocal\offline-node\.venv\Scripts\python.exe'
$env:HF_HUB_OFFLINE = '1'
$env:HF_HUB_CACHE = 'F:\SkydiveLocal\cache\huggingface\hub'

# Unit, security, policy, brain, MCP, HUD, and reliability suites
& $python -B -m unittest discover -s tests -p 'test_*.py' -v
& $python -B -m unittest discover -s inbox_ui -p 'test*.py' -v

# Offline synthetic voice + Whisper + SAPI + HUD smoke test
& $python -B tests\smoke_offline_voice.py

# Reproducible NL evaluation sets (105 primary + 25 unseen holdout)
& $python -B eval\run_nl_eval.py eval\nl_eval_set.json
& $python -B eval\run_nl_eval.py eval\nl_unseen_set.json
```

## Live Human Acceptance Test (After Signed Runtime Authorization)

1. Run `Launch Casio.bat` and confirm the HUD shows **Ready** (or **AI Offline** if Qwen is not yet enabled).
2. Say *"Hey Casio, open Notepad"* (or run `casio_cli.py --auto-low-risk "open notepad"`) and confirm a real Notepad window opens.
3. Say *"Hey Casio, I need a blank text editor"* and confirm Qwen proposes opening Notepad.
4. Say *"Hey Casio, open Notepad and type hello world"* and verify confirmation prompts first, then Notepad opens and receives `"hello world"`.
5. Say *"Hey Casio, cancel that"* during a pending prompt and confirm nothing executes.
6. Run `Stop Casio.bat` and confirm the HUD closes cleanly with no lingering processes.

## Model Weights & Python Environment (Not Committed to Git)

Binary model weights, caches, and Python virtual environments are intentionally excluded from Git history:

- **Python environment**: Create a venv and install exact audited versions from [`requirements-pinned.txt`](requirements-pinned.txt) (or core deps from [`requirements.txt`](requirements.txt)).
- **LLM weights (`Qwen2.5-1.5B-Instruct-GGUF`)**: Official Hugging Face repo `Qwen/Qwen2.5-1.5B-Instruct-GGUF` (revision `91cad51170dc346986eccefdc2dd33a9da36ead9`, SHA-256 verified in [`MODEL_PROVENANCE.md`](MODEL_PROVENANCE.md)).
- **Speech-to-text cache (`faster-whisper` `tiny.en`)**: Downloaded from `Systran/faster-whisper-tiny.en` into your offline `HF_HUB_CACHE` directory.
- **MCP config**: Update `<PATH_TO_CASIO_REPO>` in [`antigravity_mcp_config.json`](antigravity_mcp_config.json) before registering with Antigravity.

## Documentation

| Document | Purpose |
| --- | --- |
| [SECURITY.md](SECURITY.md) | Security architecture, trust boundaries, and safe removal |
| [PERMISSIONS.md](PERMISSIONS.md) | Risk tiers, confirmation binding, and revocation |
| [PRIVACY.md](PRIVACY.md) | Offline data flow, storage locations, and USB risk |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Threats, mitigations, and residual risks |
| [MODEL_PROVENANCE.md](MODEL_PROVENANCE.md) | Model hashes, provenance, and quarantine decisions |
| [DEPENDENCY_AUDIT.md](DEPENDENCY_AUDIT.md) | Installed packages and Authenticode signature status |
| [SECURITY_TEST_RESULTS.md](SECURITY_TEST_RESULTS.md) | Security review fixes and test evidence |
| [FINAL_SECURITY_FINDINGS.md](FINAL_SECURITY_FINDINGS.md) | Gate-by-gate summary and remaining risks |
| [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) | Known runtime, OS, and hardware limitations |
| [inbox_ui/README.md](inbox_ui/README.md) | Standalone read-only Casio Inbox companion guide |

## License

Released under the [MIT License](LICENSE). Third-party model weights (e.g., Qwen2.5 under Apache-2.0) and Python packages remain under their respective licenses.
