# Model Provenance Audit

## 1. Original GGUF Model — `VERIFIED` (Provenance) / `BLOCKED` (Runtime)

- **Local Path**: `F:\SkydiveLocal\models\qwen2.5-1.5b-instruct-q4_k_m.gguf`
- **Publisher**: `Qwen` (Alibaba Cloud)
- **Source Repository**: `https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF`
- **Immutable Revision**: `91cad51170dc346986eccefdc2dd33a9da36ead9` (`2024-09-20T06:31:38.000Z`)
- **License**: `apache-2.0`
- **Size**: `1,117,320,736` bytes
- **Authoritative HF LFS SHA-256**: `6a1a2eb6d15622bf3c96857206351ba97e1af16c30d7a74ee38970e434e9407e`
- **Observed Local SHA-256**: `6a1a2eb6d15622bf3c96857206351ba97e1af16c30d7a74ee38970e434e9407e` (**Exact Match**)
- **Header Metadata (pure-stdlib GGUF v3 parser)**: `version=3`, `339` tensors, `26` KV pairs, `general.architecture=qwen2`, `general.name=qwen2.5-1.5b-instruct` (`v0.1`), `size_label=1.8B`, `28` blocks, `context_length=32768`, `file_type=15` (`Q4_K_M`), `quantization_version=2`.
- **Runtime Status**: **BLOCKED** by Windows Smart App Control (`VerifiedAndReputablePolicyState = 1`). Both `llama-cpp-python` (`llama.dll`, 2026-12-21) and official `ggml-org/llama.cpp b13682` (`llama-server.exe` / `llama-server-impl.dll`, 2026-12-25) fail with Code Integrity Event IDs `3077`/`3033` (`0xC0E90002`).

## 2. Third-Party ONNX Conversion — `UNVERIFIED` (Quarantined / Inactive)

- **Local Path**: `F:\SkydiveLocal\models\qwen2.5-1.5b-instruct-onnx-cpu` *(preserved on disk, NOT deleted, EXCLUDED from automatic discovery)*
- **Publisher**: `keisuke-miyako` (individual third-party Hugging Face account; NOT Alibaba/Qwen or Microsoft)
- **Source Repository**: `https://huggingface.co/keisuke-miyako/Qwen2.5-1.5B-Instruct-onnx-int4`
- **Revision**: `88736c2e1167ab73c7ed9e82d0fe546273c5e03d` (`2026-02-18T03:52:30.000Z`)
- **Documented Conversion Script / Reproducibility**: **NONE** (`README.md` contains only `base_model: Qwen/Qwen2.5-1.5B-Instruct`)
- **License File in Repo**: **Missing**
- **Static Inspection Findings**:
  - No executable extensions (`.exe`, `.dll`, `.pyd`, `.py`, `.pkl`, `.pt`), no symlinks.
  - `config.json` (`660` bytes) is **byte-for-byte JSON-identical** to official `Qwen/Qwen2.5-1.5B-Instruct`.
  - `vocab.json` (`2,776,833` bytes) matches official size.
  - **Discrepancies vs official `Qwen/Qwen2.5-1.5B-Instruct`**: `merges.txt` (`1,671,853` vs `1,671,839`), `tokenizer.json` (`11,421,896` vs `7,031,645`), `tokenizer_config.json` (`4,686` vs `7,305`).
  - `model.onnx` (`220,081` bytes): standard `com.microsoft` / ONNX ops (`MatMulNBits`, `GroupQueryAttention`, `SimplifiedLayerNormalization`, `SkipSimplifiedLayerNormalization`, `Cast`, `Gather`, `Shape`), external reference strictly to `model.onnx.data`; no `PythonOp`, `Custom`, URLs, or absolute paths found.
  - `chat_template.jinja` (`2,507` bytes): standard Qwen Jinja chat template, no `import`/`exec`/`eval`/`open`/`subprocess`/`__`.
- **Self-published LFS SHA-256 (integrity only, NOT provenance)**:
  - `model.onnx`: `d11cc30e2f7bd5219da788572638e5b351487ebf28971da7a3371688479b576a`
  - `model.onnx.data`: `e79ff7b9be7e4f9583d1c09ea64676bf56f13cdb028b87f9df68994cb3ec5b2b`
  - `tokenizer.json`: `9c5ae00e602b8860cbd784ba82a8aa14e8feecec692e7076590d014d7b7fdafa`
- **Verdict**: **`UNVERIFIED` — Kept inactive and excluded from automatic discovery.** Do not load unless replaced with (a) an official Microsoft Foundry Local / Qwen ONNX distribution, (b) a reproducible local conversion from verified official `Qwen/Qwen2.5-1.5B-Instruct` weights using an audited toolchain, or (c) explicit user sign-off recorded in `%LOCALAPPDATA%\Casio\trusted_models.json`.

## 3. Recommended Trust Order Going Forward

1. Reproducible local conversion of official `Qwen/Qwen2.5-1.5B-Instruct` weights using audited Microsoft `onnxruntime-genai` model builder (into INT4 CPU ONNX), pinned in `%LOCALAPPDATA%\Casio\trusted_models.json`.
2. Official Microsoft Foundry Local distribution of `qwen2.5-1.5b-instruct-generic-cpu`.
3. Official `Qwen/Qwen2.5-1.5B-Instruct-GGUF` (once a Smart App Control-approved signed GGUF runtime exists).
