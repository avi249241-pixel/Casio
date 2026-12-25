# Casio Security Architecture

Security takes precedence over functionality, performance, convenience, and task completion.

## Core Principles

1. **Zero trust in AI output**: Every model proposal is untrusted JSON data validated independently by [qwen_policy.py](file:///C:/Users/coder/Desktop/Casio/qwen_policy.py).
2. **No unrestricted execution tools**: Casio provides no `execute_command`, `run_shell`, `execute_python`, `run_powershell`, `execute_arbitrary_code`, or `unrestricted_file_access` tool.
3. **External trusted manifest**: Models cannot authenticate themselves. Only artifacts explicitly listed in `%LOCALAPPDATA%\Casio\trusted_models.json` may load ([model_manifest.py](file:///C:/Users/coder/Desktop/Casio/model_manifest.py)).
4. **Windows security intact**: Windows Defender, Smart App Control (`VerifiedAndReputablePolicyState = 1`), SmartScreen, UAC, and Code Integrity are never disabled or bypassed.
5. **Fail-closed defaults**: Unrecognized intents, duplicate JSON keys, extra privilege fields, traversal/ADS/reserved names, elevated targets, terminals, missing manifests, and policy errors are all denied.

## Trust Boundary Diagram

```mermaid
flowchart TB
    subgraph UNTRUSTED["Untrusted Zone"]
        MIC["Room Audio / Speech"]
        EXT["Web / Docs / Clipboard / Titles / Memory"]
        MODEL["Local AI Model Weights & Output"]
    end

    subgraph LOCAL_PROC["Casio Process Boundary (User Integrity)"]
        STT["faster-whisper (tiny.en, offline)"]
        RT["qwen_runtime.py (manifest-gated, offline)"]
        POL["qwen_policy.py (schema, allowlist, risk)"]
        CTRL["casio_brain.py (single-use confirm & cancel)"]
        EXEC["desktop_executor.py (Win32 checks & readback)"]
        ESTOP["DoubleEscKillSwitch (independent WH_KEYBOARD_LL)"]
    end

    subgraph OS_TRUST["Trusted OS / External Storage Boundary"]
        MANIFEST["%LOCALAPPDATA%\\Casio\\trusted_models.json"]
        WIN["Windows Smart App Control & UIPI"]
        APPS["Verified Notepad / Calculator / Explorer"]
    end

    MIC --> STT --> CTRL
    EXT -. "data only (never executable)" .-> CTRL
    MANIFEST --> RT
    RT --> MODEL --> POL --> CTRL
    CTRL --> EXEC --> WIN --> APPS
    ESTOP -->|"independent emergency stop"| CTRL
```

## Trusted vs Untrusted Components

| Component | Trust Level | Notes |
| --- | --- | --- |
| Windows Smart App Control / UIPI | OS-enforced trusted | Never disabled; blocks unsigned `llama.dll`/`llama-server.exe` |
| `qwen_policy.py`, `model_manifest.py` | Application-trusted | Deterministic code outside the model |
| `%LOCALAPPDATA%\Casio\trusted_models.json` | User-local trusted store | Stored outside mutable USB `F:` |
| `qwen_runtime.py` worker & model outputs | Untrusted data source | Cannot grant privileges or execute actions |
| Transcripts, window titles, filenames, memories, Inbox items | Untrusted data | Never override policy or confirm actions |
| USB `F:\` drive contents | Mutable / lower trust | Verified before use; letter `F:` alone is not proof of identity |

## OS-Enforced vs Application-Enforced Controls

- **OS-enforced**: Windows Smart App Control (`0xC0E90002`), UIPI elevation boundary, NTFS permissions on `%LOCALAPPDATA%\Casio`, loopback-only bind on `127.0.0.1`.
- **Application-enforced**: JSON schema & duplicate-key rejection, allowlisted tools, canonical path/link/ADS/reserved-name validation, secret scrubbing, single-use expiring confirmations bound to live foreground HWND + executable path, explicit `SAFE_TYPING_PROCESSES = frozenset({"notepad.exe"})` typing allowlist with `\n`/`\r` blocking, fail-closed `_legacy_tool_guard` on `server.py`, secret/injection gating in `casio_actions.py`, loopback-only proxy-free `chatbot_relay.py`, `LLAMA_API_KEY` via env (not argv), session context separated from `role: "system"`, independent Win32 verification. *(Note: a separate Python subprocess or venv is process separation, NOT a full OS security sandbox.)*

## Immediate Stop & Removal

- **Emergency stop**: Press **physical `Esc` twice** within 600 ms, click **STOP** on the HUD, or run `Stop Casio.bat`.
- **Revoke permissions**: Set `allow_immediate_low_risk: false` in `%LOCALAPPDATA%\Casio\config.json` (already the default) or delete the file; remove entries from `%LOCALAPPDATA%\Casio\trusted_models.json` to block model loading.
- **Safe removal**: Run `Stop Casio.bat`, remove `antigravity_mcp_config.json` from Antigravity, then delete `C:\Users\coder\Desktop\Casio` and `%LOCALAPPDATA%\Casio` (confirm before deleting USB `F:\Casio`).
