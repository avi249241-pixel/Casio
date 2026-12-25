"""Trusted external model manifest verifier for Casio.

The trusted manifest is stored OUTSIDE the mutable USB model directory under
%LOCALAPPDATA%\\Casio\\trusted_models.json so a removable drive can never
authenticate itself.

Unapproved models (including third-party conversions with incomplete provenance)
are refused and never automatically discovered or loaded.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tempfile
from pathlib import Path
from typing import Any

UNSAFE_FILE_EXTS = frozenset({
    ".exe", ".dll", ".pyd", ".so", ".dylib", ".sys", ".msi", ".msix",
    ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".js", ".mjs", ".wsf",
    ".py", ".pyc", ".pyw", ".sh", ".pkl", ".pickle", ".joblib", ".pth", ".pt",
})

WINDOWS_RESERVED_NAMES = frozenset({
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
})

_REPARSE_ATTR = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)


def get_trusted_manifest_path() -> Path:
    base = Path(os.environ.get("LOCALAPPDATA") or tempfile.gettempdir())
    return base / "Casio" / "trusted_models.json"


def _is_reparse_or_link(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
        if hasattr(path, "is_junction") and path.is_junction():
            return True
        st = os.lstat(path)
        attrs = getattr(st, "st_file_attributes", 0)
        return bool(attrs & _REPARSE_ATTR)
    except OSError:
        return True  # Fail closed


def is_safe_relative_name(name: str) -> bool:
    if not isinstance(name, str) or not name or name.strip() != name:
        return False
    if "/" in name or "\\" in name or ".." in name or ":" in name or name.endswith("."):
        return False
    stem = Path(name).stem.upper()
    if stem in WINDOWS_RESERVED_NAMES:
        return False
    if Path(name).suffix.lower() in UNSAFE_FILE_EXTS:
        return False
    return bool(re.fullmatch(r"[A-Za-z0-9._\-]{1,128}", name))


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate key in manifest: {k}")
        out[k] = v
    return out


def load_trusted_manifest(manifest_path: Path | None = None) -> dict[str, Any]:
    path = manifest_path or get_trusted_manifest_path()
    if str(path).startswith("\\\\"):
        return {"ok": False, "error_code": "NETWORK_PATH_BLOCKED", "path": str(path)}
    if not path.is_file():
        return {"ok": False, "error_code": "TRUSTED_MANIFEST_MISSING", "path": str(path)}
    if _is_reparse_or_link(path) or _is_reparse_or_link(path.parent):
        return {"ok": False, "error_code": "UNSAFE_MANIFEST_LINK", "path": str(path)}
    try:
        raw = path.read_text(encoding="utf-8")
        data = json.loads(raw, object_pairs_hook=_no_duplicate_keys)
    except (OSError, ValueError) as exc:
        return {"ok": False, "error_code": "TRUSTED_MANIFEST_INVALID", "detail": type(exc).__name__}
    if not isinstance(data, dict) or data.get("schema") != "casio-trusted-models-v1" or not isinstance(data.get("models"), dict):
        return {"ok": False, "error_code": "TRUSTED_MANIFEST_INVALID"}
    return {"ok": True, "path": str(path), "manifest": data}


def verify_approved_model(
    target_path: Path,
    *,
    model_id: str | None = None,
    manifest_path: Path | None = None,
    verify_hashes: bool = True,
) -> dict[str, Any]:
    """Verify target_path (file or model directory) strictly against external trusted manifest."""
    if str(target_path).startswith("\\\\"):
        return {"ok": False, "error_code": "NETWORK_PATH_BLOCKED", "path": str(target_path)}
    if _is_reparse_or_link(target_path):
        return {"ok": False, "error_code": "UNSAFE_MODEL_LINK", "path": str(target_path)}
    try:
        resolved = target_path.resolve(strict=True)
    except OSError:
        return {"ok": False, "error_code": "MODEL_MISSING", "path": str(target_path)}
    if str(resolved).startswith("\\\\"):
        return {"ok": False, "error_code": "NETWORK_PATH_BLOCKED", "path": str(resolved)}

    loaded = load_trusted_manifest(manifest_path)
    if not loaded.get("ok"):
        return {"ok": False, "error_code": loaded["error_code"], "path": str(resolved), "manifest_path": loaded.get("path")}

    models: dict[str, Any] = loaded["manifest"]["models"]
    matched_id = None
    entry = None
    for mid, mdata in models.items():
        if model_id and mid != model_id:
            continue
        if not isinstance(mdata, dict) or mdata.get("approved") is not True:
            continue
        try:
            approved_path = Path(str(mdata.get("path") or "")).resolve(strict=False)
        except OSError:
            continue
        if approved_path == resolved:
            matched_id = mid
            entry = mdata
            break

    if entry is None:
        return {
            "ok": False,
            "error_code": "MODEL_NOT_APPROVED",
            "path": str(resolved),
            "detail": "Model path is not explicitly approved in the external trusted manifest.",
        }

    expected_files: dict[str, Any] = entry.get("files") if isinstance(entry.get("files"), dict) else {}
    if not expected_files:
        return {"ok": False, "error_code": "TRUSTED_MANIFEST_INVALID", "detail": "Approved entry has no files."}

    # Refuse unexpected files (especially executable/script/pickle files) in directory models
    if resolved.is_dir():
        for child in resolved.iterdir():
            if _is_reparse_or_link(child):
                return {"ok": False, "error_code": "UNSAFE_MODEL_LINK", "file": child.name}
            if child.suffix.lower() in UNSAFE_FILE_EXTS:
                return {"ok": False, "error_code": "UNEXPECTED_EXECUTABLE_FILE", "file": child.name}
            if child.name not in expected_files:
                return {"ok": False, "error_code": "UNEXPECTED_MODEL_FILE", "file": child.name}

    verified_files: list[str] = []
    for fname, spec in expected_files.items():
        if not is_safe_relative_name(fname) or not isinstance(spec, dict):
            return {"ok": False, "error_code": "TRUSTED_MANIFEST_INVALID", "file": str(fname)}
        fpath = resolved if resolved.is_file() else (resolved / fname)
        if not fpath.is_file() or _is_reparse_or_link(fpath):
            return {"ok": False, "error_code": "MODEL_FILE_MISSING_OR_UNSAFE", "file": fname}
        try:
            st = fpath.stat()
        except OSError:
            return {"ok": False, "error_code": "MODEL_FILE_UNREADABLE", "file": fname}
        exp_size = spec.get("size")
        if not isinstance(exp_size, int) or st.st_size != exp_size:
            return {"ok": False, "error_code": "SIZE_MISMATCH", "file": fname, "expected": exp_size, "actual": st.st_size}
        exp_sha = str(spec.get("sha256") or "").lower()
        if not re.fullmatch(r"[0-9a-f]{64}", exp_sha):
            return {"ok": False, "error_code": "TRUSTED_MANIFEST_INVALID", "file": fname}
        if verify_hashes:
            actual_sha = _sha256_file(fpath)
            if actual_sha != exp_sha:
                return {"ok": False, "error_code": "HASH_MISMATCH", "file": fname, "expected": exp_sha, "actual": actual_sha}
        verified_files.append(fname)

    return {
        "ok": True,
        "model_id": matched_id,
        "publisher": entry.get("publisher"),
        "source_repo": entry.get("source_repo"),
        "revision": entry.get("revision"),
        "runtime": entry.get("runtime"),
        "path": str(resolved),
        "verified_files": verified_files,
        "hashes_verified": verify_hashes,
    }


def verify_trusted_binary(
    binary_path: Path,
    *,
    manifest_path: Path | None = None,
) -> dict[str, Any]:
    """Verify an executable runtime strictly against external trusted manifest."""
    if str(binary_path).startswith("\\\\"):
        return {"ok": False, "error_code": "NETWORK_PATH_BLOCKED", "path": str(binary_path)}
    if _is_reparse_or_link(binary_path):
        return {"ok": False, "error_code": "UNSAFE_BINARY_LINK", "path": str(binary_path)}
    try:
        resolved = binary_path.resolve(strict=True)
    except OSError:
        return {"ok": False, "error_code": "BINARY_MISSING", "path": str(binary_path)}
    if str(resolved).startswith("\\\\") or not resolved.is_file():
        return {"ok": False, "error_code": "BINARY_INVALID", "path": str(resolved)}

    loaded = load_trusted_manifest(manifest_path)
    if not loaded.get("ok"):
        return {"ok": False, "error_code": loaded["error_code"], "path": str(resolved)}

    runtimes = loaded["manifest"].get("runtimes")
    if not isinstance(runtimes, dict):
        return {"ok": False, "error_code": "BINARY_NOT_APPROVED", "path": str(resolved)}

    for rid, rdata in runtimes.items():
        if not isinstance(rdata, dict) or rdata.get("approved") is not True:
            continue
        try:
            approved = Path(str(rdata.get("path") or "")).resolve(strict=False)
        except OSError:
            continue
        if approved != resolved:
            continue
        exp_sha = str(rdata.get("sha256") or "").lower()
        exp_size = rdata.get("size")
        if not re.fullmatch(r"[0-9a-f]{64}", exp_sha) or not isinstance(exp_size, int):
            return {"ok": False, "error_code": "TRUSTED_MANIFEST_INVALID", "runtime_id": rid}
        if resolved.stat().st_size != exp_size:
            return {"ok": False, "error_code": "BINARY_SIZE_MISMATCH", "runtime_id": rid}
        actual_sha = _sha256_file(resolved)
        if actual_sha != exp_sha:
            return {"ok": False, "error_code": "BINARY_HASH_MISMATCH", "runtime_id": rid}
        # Also verify every sibling native library (.dll / .pyd) in the runtime directory.
        sibling_specs = rdata.get("sibling_files") if isinstance(rdata.get("sibling_files"), dict) else {}
        for child in resolved.parent.iterdir():
            if child == resolved or child.suffix.lower() not in {".dll", ".pyd"}:
                continue
            if _is_reparse_or_link(child):
                return {"ok": False, "error_code": "UNSAFE_BINARY_LINK", "file": child.name}
            spec = sibling_specs.get(child.name)
            if not isinstance(spec, dict):
                return {"ok": False, "error_code": "UNEXPECTED_RUNTIME_DLL", "file": child.name}
            s_sha = str(spec.get("sha256") or "").lower()
            s_size = spec.get("size")
            if not re.fullmatch(r"[0-9a-f]{64}", s_sha) or not isinstance(s_size, int):
                return {"ok": False, "error_code": "TRUSTED_MANIFEST_INVALID", "file": child.name}
            if child.stat().st_size != s_size or _sha256_file(child) != s_sha:
                return {"ok": False, "error_code": "RUNTIME_DLL_MISMATCH", "file": child.name}
        return {"ok": True, "runtime_id": rid, "path": str(resolved), "sha256": actual_sha}

    return {"ok": False, "error_code": "BINARY_NOT_APPROVED", "path": str(resolved)}


def quarantine_report() -> dict[str, Any]:
    """Read-only inventory of known local model artifacts and their trust verdict."""
    gguf = Path(r"F:\SkydiveLocal\models\qwen2.5-1.5b-instruct-q4_k_m.gguf")
    third_party_onnx = Path(r"F:\SkydiveLocal\models\qwen2.5-1.5b-instruct-onnx-cpu")
    return {
        "trusted_manifest_path": str(get_trusted_manifest_path()),
        "trusted_manifest_exists": get_trusted_manifest_path().is_file(),
        "artifacts": [
            {
                "id": "qwen2.5-1.5b-instruct-gguf-official",
                "path": str(gguf),
                "present": gguf.is_file(),
                "publisher": "Qwen (Alibaba Cloud)",
                "source_repo": "Qwen/Qwen2.5-1.5B-Instruct-GGUF",
                "revision": "91cad51170dc346986eccefdc2dd33a9da36ead9",
                "provenance_verdict": "VERIFIED",
                "active_for_inference": False,
                "reason": "Blocked by Windows Smart App Control (unsigned llama.dll / llama-server.exe, 0xC0E90002).",
            },
            {
                "id": "keisuke-miyako-onnx-int4",
                "path": str(third_party_onnx),
                "present": third_party_onnx.is_dir(),
                "publisher": "keisuke-miyako (third-party individual)",
                "source_repo": "keisuke-miyako/Qwen2.5-1.5B-Instruct-onnx-int4",
                "revision": "88736c2e1167ab73c7ed9e82d0fe546273c5e03d",
                "provenance_verdict": "UNVERIFIED",
                "active_for_inference": False,
                "reason": "Third-party conversion without auditable scripts, license file, or reproducibility proof; tokenizer sizes differ from official Qwen repo. Quarantined from automatic discovery.",
            },
        ],
    }
