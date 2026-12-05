"""`re sig-id` — identify a signature scheme from raw bytes by structural shape.

issues.md §2 item 9: "Identify a signature scheme from bytes ... wrote structural
Ed25519 tests by hand." This is exactly that check, generalized: byte length and
DER structure distinguish the common schemes without needing the public key.
"""
from __future__ import annotations

import math
from pathlib import Path
from typing import Any

_RSA_SIZES = {128: 1024, 256: 2048, 384: 3072, 512: 4096}


def _shannon(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


def _looks_der_ecdsa(data: bytes) -> dict[str, Any] | None:
    """A DER SEQUENCE of two INTEGERs (r, s) is the ECDSA signature shape."""
    if len(data) < 8 or data[0] != 0x30:
        return None
    seq_len, pos = data[1], 2
    if seq_len & 0x80:  # long-form length
        n_bytes = seq_len & 0x7F
        if n_bytes == 0 or 2 + n_bytes > len(data):
            return None
        seq_len = int.from_bytes(data[2:2 + n_bytes], "big")
        pos = 2 + n_bytes
    if pos >= len(data) or data[pos] != 0x02:  # first INTEGER tag
        return None
    r_len = data[pos + 1]
    r_start = pos + 2
    if r_start + r_len > len(data):
        return None
    s_pos = r_start + r_len
    if s_pos >= len(data) or data[s_pos] != 0x02:  # second INTEGER tag
        return None
    s_len = data[s_pos + 1]
    return {"r_bytes": r_len, "s_bytes": s_len, "declared_seq_len": seq_len}


def identify_signature(path: str | Path) -> dict[str, Any]:
    """Structural (not cryptographic) identification of what kind of signature
    a blob of bytes probably is."""
    p = Path(path)
    try:
        data = p.read_bytes()
    except OSError as exc:
        return {"ok": False, "error": str(exc)}
    if not data:
        return {"ok": False, "error": "empty_file"}

    entropy = round(_shannon(data), 3)
    # A sample of n distinct byte values can score at most log2(n) bits — a 64-byte
    # blob maxes out at 6.0, not 8.0, so "high entropy" has to scale with the sample
    # size or every short signature would look low-entropy by construction.
    max_possible = math.log2(len(data)) if len(data) > 1 else 0.0
    high_entropy = entropy >= 0.85 * min(8.0, max_possible)
    candidates: list[dict[str, Any]] = []

    der = _looks_der_ecdsa(data)
    if der is not None:
        candidates.append({
            "scheme": "ECDSA (DER-encoded)", "confidence": "high",
            "evidence": f"SEQUENCE of two INTEGERs ({der['r_bytes']} + {der['s_bytes']} bytes)",
        })

    if len(data) == 64 and high_entropy:
        candidates.append({
            "scheme": "Ed25519", "confidence": "medium",
            "evidence": f"exactly 64 bytes, high entropy ({entropy})",
        })
    if len(data) == 32 and high_entropy:
        candidates.append({
            "scheme": "Ed25519 public key or X25519 key", "confidence": "low",
            "evidence": f"exactly 32 bytes, high entropy ({entropy}) — ambiguous with a raw hash",
        })
    if len(data) in _RSA_SIZES and high_entropy and der is None:
        candidates.append({
            "scheme": f"RSA-{_RSA_SIZES[len(data)]} (PKCS#1 v1.5 or PSS)", "confidence": "medium",
            "evidence": f"{len(data)} bytes matches an RSA-{_RSA_SIZES[len(data)]} modulus size, "
                       f"high entropy ({entropy})",
        })

    if not candidates:
        candidates.append({
            "scheme": "unknown", "confidence": "low",
            "evidence": f"{len(data)} bytes, entropy {entropy} matches no known signature shape",
        })

    return {
        "ok": True, "path": str(p), "bytes": len(data), "entropy": entropy,
        "candidates": candidates,
        "note": "structural only — confirm against the actual public key before trusting this",
    }
