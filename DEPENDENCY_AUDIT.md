# Dependency & Supply-Chain Audit

Environment: `F:\SkydiveLocal\offline-node\.venv\Scripts\python.exe` (Python 3.13.14, Windows 11 x64).

## Installed Packages & Authenticode Signature Status

| Package | Version | Binary Signature Status | Advisories / Notes |
| --- | --- | --- | --- |
| `onnxruntime-genai` | `0.20.0` | **Valid** — `CN=Microsoft Corporation` (`onnxruntime-genai.dll`, `.pyd`) | Installed from PyPI (`5.1 MB`, `--no-deps`); passes Smart App Control |
| `onnxruntime` | `1.32.0` | **Valid** — `CN=Microsoft Corporation` (`onnxruntime.dll`, `providers_shared.dll`, `.pyd`) | Newer than `1.21.0` (patched vs CVE-2026-14647, CVE-2026-34445, CVE-2026-28500) |
| `faster-whisper` | `1.2.1` | Pure Python wrapper over `ctranslate2` | Offline via `HF_HUB_OFFLINE=1` + `local_files_only=True` |
| `ctranslate2` | `4.9.4` | `ctranslate2.dll` & `_ext.pyd`: **NotSigned** (`cudnn64_9.dll`: Valid NVIDIA) | Newer than `4.8.1` (patched vs CVE-2026-102566 & CVE-2026-102567) |
| `tokenizers` | `0.23.3` | `tokenizers.pyd`: **NotSigned** | Maintained Hugging Face Rust binding |
| `huggingface-hub` | `2.8.0` | Pure Python | Offline flag enforced at runtime (`HF_HUB_OFFLINE=1`) |
| `av` | `19.1.0` | `av\_bundle.pyd`: **NotSigned** | Bundled FFmpeg dependency of `faster-whisper` |
| `numpy` | `2.5.5` | Standard PyPI wheel | — |
| `pywin32` | `312` | `pythoncom313.dll`, `pywintypes313.dll`: **NotSigned** | Widely used Win32 binding; passes SAC reputation |
| `PySide6-Essentials` | `6.12.1` | **Valid** — `CN=The QT Company Oy` | No `QWebEngineView` |
| `shiboken6` | `6.12.1` | Qt companion | — |
| `sounddevice` | `0.5.6` | `libportaudio*.dll`: **NotSigned** | WASAPI capture |
| `comtypes` | `1.5.1` | Pure Python | Windows SAPI TTS backend |
| `fastmcp` | `4.2.11` | Pure Python | MCP stdio server (`casio_voice_mcp.py`) |
| `mcp` | `2.4.1` | Pure Python | MCP SDK |
| `cryptography` | `51.0.1` | — | Transitive MCP dependency |
| `pydantic` | `2.14.4` | — | Transitive MCP dependency |
| `starlette` / `uvicorn` / `websockets` / `httpx2` | `1.11.2` / `0.58.0` / `17.4` / `2.18.1` | — | Transitive FastMCP deps; not used for external outbound calls by Casio |

## Blocked / Removed Runtimes

| Component | Status | Reason |
| --- | --- | --- |
| `llama-cpp-python` (`llama.dll`) | **BLOCKED / ABSENT** | Windows Smart App Control Event IDs `3077`/`3033` (`2026-12-21`) |
| `ggml-org/llama.cpp b13682` (`llama-server.exe`, `llama.dll`, `ggml.dll`) | **BLOCKED / REMOVED** | Verified SHA-256 `c18a6b8f...`, all binaries `NotSigned`, exit `-1058471934` (`0xC0E90002`, `2026-12-25`) |
| Optional legacy deps (`mss`, `pywinauto`, `pyautogui`, `pygetwindow`, `Pillow`) | **Not installed** | `server.py` returns structured `OPTIONAL_DEPENDENCY_MISSING` JSON |

## Key Native Binary SHA-256 & Signatures

| Binary | SHA-256 | Authenticode Status | Signer |
| --- | --- | --- | --- |
| `onnxruntime-genai.dll` | `70b192131937f8656ab635ab20a1148e8ef05b381df08d4b27de2672cecac07a` | **Valid** | `CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US` |
| `onnxruntime.dll` | `bf0927ca8efb68ad67f6cad3851641dc78e21a687a3fd959ae262d3252e9fa0a` | **Valid** | `CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US` |
| `python.exe` (venv redirector) | `b70275ad94210fce7548761143be5e177769721045e287bb6c80aac3f928c65b` | **Valid** | `CN=Python Software Foundation, O=Python Software Foundation, L=Beaverton, S=Oregon, C=US` |
| `ctranslate2.dll` | `fb99f5ae84ede59e62cff80b0e75f77dd65a56606557b7abd60b9f952d7728a8` | **NotSigned** | — |
| `tokenizers.pyd` | `cef9accc734aed0f2095ba7c073a48f90cb2f6dfd50e02b22f9f7d75727aadd9` | **NotSigned** | — |

Pinned package freeze (`81` packages): [requirements-pinned.txt](file:///C:/Users/coder/Desktop/Casio/requirements-pinned.txt).

## Residual Supply-Chain Risks

- Several transitive/native Python wheels (`ctranslate2`, `pywin32`, `portaudio`, `tokenizers`, `av`) do not carry Authenticode signatures and rely on PyPI integrity plus Windows Smart App Control cloud reputation.
- `requirements-pinned.txt` pins exact installed versions; wheel `.whl` SHA-256 hashes (`--require-hashes`) would need to be recorded at install time on a clean provisioning run if distributing across multiple machines.
