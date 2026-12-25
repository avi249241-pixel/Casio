# Known Security & Functional Limitations

1. **No approved live Qwen model is currently active (`BLOCKED`)**:
   - The official `Qwen/Qwen2.5-1.5B-Instruct-GGUF` file is provenance-verified, but Windows Smart App Control (`VerifiedAndReputablePolicyState = 1`) blocks unsigned `llama.dll` and `llama-server.exe` (`0xC0E90002`, Event IDs `3077`/`3033`).
   - The downloaded third-party `keisuke-miyako/Qwen2.5-1.5B-Instruct-onnx-int4` conversion is **UNVERIFIED** (no conversion script, no license file, altered tokenizer sizes vs official Qwen repo) and is **quarantined** (preserved on disk, excluded from automatic discovery, refused by `model_manifest.py`).
   - Live Qwen inference, hardware benchmarks (TTFT, tok/s, RAM, CPU), and the 105+25 live Qwen NL evaluation runs therefore remain **BLOCKED** pending an approved, reproducibly converted or officially distributed model.
2. **Process separation is not an OS sandbox**:
   - `qwen_runtime.py` separates model inference logic from `desktop_executor.py`, and uses a bounded semaphore and manifest gate, but Python modules running in the same user process share user privileges and memory. Full OS sandboxing (AppContainer / Low-IL worker token) is not yet implemented.
3. **Unsigned third-party runtime wheels**:
   - `ctranslate2.dll`, `pywin32`, `portaudio`, `av`, and `tokenizers.pyd` are `NotSigned` and rely on PyPI integrity + Smart App Control cloud reputation.
4. **USB `F:` mutability**:
   - Trusted model manifests are stored outside `F:` (`%LOCALAPPDATA%\Casio\trusted_models.json`), but the Python venv itself still lives on `F:\SkydiveLocal\offline-node\.venv`. Relocating the venv to a protected local directory requires user authorization.
5. **Voice authentication**:
   - Wake-word detection (`"Hey Casio"`) is NOT speaker verification. Nearby people, TVs, or recordings could trigger LOW/MEDIUM confirmation prompts (HIGH risk blocks voice-only approval).
6. **Optional desktop packages absent**:
   - `mss`, `pywinauto`, `pyautogui`, `pygetwindow`, and `Pillow` are not installed in the USB venv. `desktop_executor.py` uses pure Win32/`pywin32` instead; `server.py` legacy tools return structured `OPTIONAL_DEPENDENCY_MISSING` errors.
7. **Live human microphone speech not yet verified**:
   - Synthetic SAPI audio through Whisper/daemon/HUD and real Win32 desktop actions were verified, but live spoken commands from a human speaker into the physical microphone still require manual testing.
8. **USB plaintext storage**:
   - Files under `F:\Casio\` are secret-scrubbed for known patterns but not encrypted at rest unless BitLocker To Go is enabled on `F:`.
9. **Residual manifest-to-load TOCTOU window**:
   - `model_manifest.py` verifies sizes and SHA-256 hashes immediately before invoking `og.Model(...)`, `llama-server`, or `Llama(...)`, but Python cannot hold a mandatory exclusive share-lock across third-party C++ loaders on Windows.
10. **No security guarantee**:
   - Passing tests does not guarantee the absence of bugs, parser vulnerabilities, or model errors. Treat all AI-generated proposals as untrusted.
