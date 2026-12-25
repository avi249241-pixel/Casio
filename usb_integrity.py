"""SHA-256 integrity manifest generation and verification for Casio."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

import context_store

DEFAULT_BASE_DIR = Path(__file__).resolve().parent


def get_default_manifest_path() -> Path:
    return context_store.get_casio_root() / "integrity_manifest.json"


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _resolve_target_files(base_dir: Path, files: Iterable[str | Path] | None) -> list[Path]:
    if files is not None:
        resolved: list[Path] = []
        for item in files:
            p = Path(item)
            if not p.is_absolute():
                p = base_dir / p
            resolved.append(p)
        return sorted(resolved, key=lambda p: p.as_posix())

    return sorted(
        (p for p in base_dir.glob("*.py") if p.is_file()),
        key=lambda p: p.as_posix(),
    )


def generate_manifest(
    base_dir: str | Path | None = None,
    files: Iterable[str | Path] | None = None,
    manifest_path: str | Path | None = None,
) -> dict[str, Any]:
    """Generate a SHA-256 integrity manifest JSON file under CASIO_ROOT."""
    root = Path(base_dir).resolve() if base_dir is not None else DEFAULT_BASE_DIR
    out_path = Path(manifest_path) if manifest_path is not None else get_default_manifest_path()
    out_path.parent.mkdir(parents=True, exist_ok=True)

    target_files = _resolve_target_files(root, files)
    entries: dict[str, str] = {}
    for file_path in target_files:
        if not file_path.is_file():
            continue
        try:
            key = file_path.resolve().relative_to(root).as_posix()
        except ValueError as exc:
            raise ValueError("Manifest targets must be within base_dir") from exc
        entries[key] = _sha256_file(file_path)

    manifest = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "base_dir": str(root),
        "algorithm": "sha256",
        "files": entries,
    }
    out_path.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
    return manifest


def verify_manifest(
    base_dir: str | Path | None = None,
    manifest_path: str | Path | None = None,
) -> dict[str, Any]:
    """Verify files against the SHA-256 integrity manifest."""
    target_manifest = Path(manifest_path) if manifest_path is not None else get_default_manifest_path()
    if not target_manifest.is_file():
        return {
            "ok": False,
            "status": "MANIFEST_MISSING",
            "mismatches": [],
            "missing": [],
        }

    try:
        manifest = json.loads(target_manifest.read_text(encoding="utf-8"))
        if (not isinstance(manifest, dict) or manifest.get("algorithm") != "sha256"
                or not isinstance(manifest.get("files"), dict) or not manifest["files"]
                or any(not isinstance(v, str) or len(v) != 64 or
                       any(ch not in "0123456789abcdef" for ch in v)
                       for v in manifest["files"].values())):
            raise ValueError("Invalid integrity manifest")
    except (OSError, ValueError):
        return {
            "ok": False,
            "status": "INTEGRITY_MISMATCH",
            "mismatches": [str(target_manifest)],
            "missing": [],
        }

    root = (
        Path(base_dir).resolve()
        if base_dir is not None
        else DEFAULT_BASE_DIR
    )
    recorded_files: dict[str, str] = manifest.get("files", {})
    mismatches: list[str] = []
    missing: list[str] = []

    for rel_or_abs, expected_hash in recorded_files.items():
        relative = Path(rel_or_abs)
        if relative.anchor or ".." in relative.parts:
            mismatches.append(rel_or_abs)
            continue
        try:
            candidate = (root / relative).resolve()
            candidate.relative_to(root.resolve())
        except (OSError, ValueError, RuntimeError):
            mismatches.append(rel_or_abs)
            continue
        if not candidate.is_file():
            missing.append(rel_or_abs)
            continue
        try:
            actual_hash = _sha256_file(candidate)
        except OSError:
            mismatches.append(rel_or_abs)
            continue
        if actual_hash != expected_hash:
            mismatches.append(rel_or_abs)

    ok = not mismatches and not missing
    return {
        "ok": ok,
        "status": "VERIFIED" if ok else "INTEGRITY_MISMATCH",
        "mismatches": mismatches,
        "missing": missing,
    }
