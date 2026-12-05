"""`re diff-image` — compare a packed image against its unpacked counterpart.

issues.md §2 item 8: "Compare packed vs unpacked image ... manual entropy/strings."
Per-block entropy plus a string-set diff is the fast, honest version of "what
changed" without needing the two images to be the same size or format.
"""
from __future__ import annotations

import math
import re
from pathlib import Path
from typing import Any

_STRING_RE = re.compile(rb"[\x20-\x7e]{6,}")


def _shannon(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


def _block_entropies(data: bytes, block: int) -> list[float]:
    return [round(_shannon(data[i:i + block]), 3) for i in range(0, len(data), block)]


def diff_image(path_a: str | Path, path_b: str | Path, *, block: int = 4096,
               string_min: int = 6) -> dict[str, Any]:
    """`path_a` is conventionally the packed/before image, `path_b` the unpacked/after one."""
    pa, pb = Path(path_a), Path(path_b)
    try:
        data_a, data_b = pa.read_bytes(), pb.read_bytes()
    except OSError as exc:
        return {"ok": False, "error": str(exc)}

    entropy_a, entropy_b = round(_shannon(data_a), 3), round(_shannon(data_b), 3)
    blocks_a, blocks_b = _block_entropies(data_a, block), _block_entropies(data_b, block)

    strings_a = {m.group().decode("ascii") for m in _STRING_RE.finditer(data_a)}
    strings_b = {m.group().decode("ascii") for m in _STRING_RE.finditer(data_b)}
    only_in_a = sorted(strings_a - strings_b)
    only_in_b = sorted(strings_b - strings_a)

    verdict = "likely_unpacked" if entropy_a - entropy_b >= 0.5 else (
        "likely_repacked_or_different_content" if entropy_b - entropy_a >= 0.5 else
        "no_strong_entropy_signal")

    return {
        "ok": True, "path_a": str(pa), "path_b": str(pb),
        "bytes_a": len(data_a), "bytes_b": len(data_b),
        "entropy_a": entropy_a, "entropy_b": entropy_b,
        "entropy_delta": round(entropy_a - entropy_b, 3),
        "block_entropy_a_sample": blocks_a[:16], "block_entropy_b_sample": blocks_b[:16],
        "strings_only_in_a": only_in_a[:200], "strings_only_in_b": only_in_b[:200],
        "strings_only_in_a_count": len(only_in_a), "strings_only_in_b_count": len(only_in_b),
        "verdict": verdict,
        "note": ("entropy_a is meant to be the packed/before image; a large drop from a to b "
                 "is the signature of successful unpacking, not proof of it"),
    }
