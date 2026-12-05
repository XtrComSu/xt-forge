"""`re manifest-verify` — schema + hash + (when possible) signature check for a
release manifest.

issues.md §2 item 10: "Verify a release manifest (schema + hashes + signature).
... wrote `vns-direct --check`." Expected manifest shape:

    {
      "version": "1.2.3",
      "files": [{"path": "bin/app.exe", "sha256": "...", "size": 12345}, ...],
      "signature": {"scheme": "ed25519", "public_key": "<hex>", "value": "<hex>"}
    }

`signature` is optional; everything else is required. Signature verification
only runs if a crypto backend is importable — otherwise it degrades to an
honest `"skipped"` rather than silently passing or crashing.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

REQUIRED_KEYS = ("version", "files")
REQUIRED_FILE_KEYS = ("path", "sha256")


def _verify_signature(manifest_bytes_without_sig: bytes, sig: dict[str, Any]) -> dict[str, Any]:
    scheme = (sig.get("scheme") or "").lower()
    try:
        value = bytes.fromhex(sig.get("value", ""))
        pub = bytes.fromhex(sig.get("public_key", ""))
    except ValueError:
        return {"checked": False, "reason": "signature value/public_key is not valid hex"}

    if scheme == "ed25519":
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            from cryptography.exceptions import InvalidSignature
        except ImportError:
            return {"checked": False, "reason": "skipped: no crypto backend (pip install cryptography)"}
        try:
            Ed25519PublicKey.from_public_bytes(pub).verify(value, manifest_bytes_without_sig)
            return {"checked": True, "valid": True}
        except InvalidSignature:
            return {"checked": True, "valid": False}
        except Exception as exc:
            return {"checked": False, "reason": f"malformed key/signature: {exc}"}

    return {"checked": False, "reason": f"unsupported scheme: {scheme or '(none given)'}"}


def verify_manifest(manifest_path: str | Path, root: str | Path) -> dict[str, Any]:
    """Validate a manifest's shape, then every listed file's hash against `root`."""
    mp = Path(manifest_path)
    root_dir = Path(root)
    try:
        raw = mp.read_bytes()
        manifest = json.loads(raw)
    except OSError as exc:
        return {"ok": False, "error": str(exc)}
    except json.JSONDecodeError as exc:
        return {"ok": False, "error": f"invalid_json: {exc}"}

    missing_keys = [k for k in REQUIRED_KEYS if k not in manifest]
    if missing_keys:
        return {"ok": False, "error": f"manifest missing required keys: {missing_keys}"}
    if not isinstance(manifest["files"], list):
        return {"ok": False, "error": "manifest['files'] must be a list"}

    file_results: list[dict[str, Any]] = []
    all_ok = True
    for entry in manifest["files"]:
        missing = [k for k in REQUIRED_FILE_KEYS if k not in entry]
        if missing:
            file_results.append({"path": entry.get("path", "?"), "ok": False,
                                 "error": f"missing keys: {missing}"})
            all_ok = False
            continue
        target = root_dir / entry["path"]
        row: dict[str, Any] = {"path": entry["path"]}
        if not target.is_file():
            row.update(ok=False, error="file_missing")
            file_results.append(row)
            all_ok = False
            continue
        actual = hashlib.sha256(target.read_bytes()).hexdigest()
        want = entry["sha256"].lower()
        row["ok"] = actual == want
        if not row["ok"]:
            row["expected"] = want
            row["actual"] = actual
            all_ok = False
        if "size" in entry:
            actual_size = target.stat().st_size
            if actual_size != entry["size"]:
                row["ok"] = False
                row["size_mismatch"] = {"expected": entry["size"], "actual": actual_size}
                all_ok = False
        file_results.append(row)

    signature_result: dict[str, Any] | None = None
    if "signature" in manifest:
        sig = manifest["signature"]
        unsigned = {k: v for k, v in manifest.items() if k != "signature"}
        canonical = json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode("utf-8")
        signature_result = _verify_signature(canonical, sig)
        if signature_result.get("checked") and not signature_result.get("valid", True):
            all_ok = False

    return {
        "ok": all_ok, "manifest": str(mp), "root": str(root_dir),
        "version": manifest.get("version"), "file_count": len(file_results),
        "files": file_results, "signature": signature_result,
    }
