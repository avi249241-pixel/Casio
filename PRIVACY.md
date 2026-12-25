# Casio Privacy & Data Retention Policy

## Data Flow

- **Microphone audio**: Processed **in memory only** by `faster-whisper` (`tiny.en`, `HF_HUB_OFFLINE=1`, `local_files_only=True`). Raw audio is never written to disk or transmitted over the network.
- **Local AI inference**: Strictly offline (zero cloud fallback, zero external inference APIs, zero telemetry, zero automatic updates). No model is currently loaded automatically because the third-party ONNX artifact is quarantined.
- **What leaves the computer during normal runtime**: **Nothing.**
  - Verified dynamically with Python `sys.addaudithook` (`socket.connect`, `socket.getaddrinfo`, `urllib.Request`) across `casio_cli.run_self_diagnostics()`: **`0` network events recorded**.
  - Note: `bg_workers.opencode_delegate` is an explicit legacy opt-in helper that requires `OPENCODE_API_KEY` and blocks secrets (`SECRET_BLOCKED`) before sending to `api.deepseek.com`; it is also disabled by default in `server.py` (`_legacy_tool_guard`) and is never invoked by the voice or Qwen pipeline.
- **Loopback services**: `inbox_ui` binds strictly to `127.0.0.1` with Host/Origin/Sec-Fetch-Site/CSRF checks. `qwen_runtime` `llama_server` (when used) binds strictly to `127.0.0.1` with random per-session Bearer token passed via `LLAMA_API_KEY` env var (not argv) and `--offline`. `chatbot_relay.py` enforces loopback-only `http://` URLs with no userinfo and `ProxyHandler({})`.

## Where Data Is Stored

| Location | Contents | Retention |
| --- | --- | --- |
| RAM (`casio_brain.py`) | Bounded 12-turn session history, `current_app`, `previous_app`, 50 diagnostic traces (secret-scrubbed) | Cleared on exit/restart |
| `%TEMP%\casio_live_state.json` | Ephemeral mic RMS, mute/error state, active HUD message, Qwen status | Unlinked on clean exit |
| `%TEMP%\casio_pids.json` | Daemon & HUD process identities | Removed by `Stop Casio.bat` |
| `%LOCALAPPDATA%\Casio\logs\casio.log` | Rotating daemon diagnostics (2 MB × 3, secret-scrubbed via `_SecretScrubFilter`) | Rotating |
| `%LOCALAPPDATA%\Casio\trusted_models.json` | External trusted model manifest (no secrets) | User-managed |
| `F:\Casio\memory\` (fallback: `%LOCALAPPDATA%\Casio\fallback\memory\`) | Secret-scrubbed user notes & context | Persistent; inspect/delete via `casio_cli.py --memory` or `forget_memory`/`clear_memory` |
| `F:\Casio\handoffs\voice_inbox.jsonl` (fallback: `%LOCALAPPDATA%\Casio\fallback\handoffs\`) | Secret-scrubbed pending voice transcripts | Persistent until cleared |
| `F:\Casio\logs\audit.jsonl` (fallback: `%LOCALAPPDATA%\Casio\fallback\logs\`) | Secret-scrubbed action audit events | Append-only |

## USB Storage Risk

Data stored on `F:\Casio\` is plaintext UTF-8 (redacted for known secret patterns, not encrypted at rest). If the USB drive is lost or plugged into another PC, anyone with physical access can read `memory/`, `handoffs/`, and `logs/`. Enable Windows **BitLocker To Go** on `F:` if you store sensitive personal notes there.
