"""`re guards` — locate a self-integrity/process-guard decision from an error string.

issues.md §2 item 7: "Detect a self-integrity / process guard and locate its
decision. Input: an error string or API name. Output: candidate decision
sites, patch sketches, and a confidence score." Built entirely from primitives
that already exist: `scan_xrefs_native` finds the string and its enclosing
function; this adds one pass over the bytes between the function start and
the xref site looking for the nearest conditional jump, which is the usual
shape of a guard ("check failed -> load error string -> report/abort").

Read-only: this names a candidate branch and sketches the two classic patches
(force the success path, or NOP the check) as text, never writes bytes.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from .binview import BinaryView
from .consts import read_segments
from .native_engine import _va_to_file_offset, scan_xrefs_native

# Single-byte Jcc (0x70-0x7F, rel8) and two-byte Jcc (0x0F 0x80-0x8F, rel32).
_JCC_MNEMONIC = {
    0x70: "jo", 0x71: "jno", 0x72: "jb", 0x73: "jae", 0x74: "je", 0x75: "jne",
    0x76: "jbe", 0x77: "ja", 0x78: "js", 0x79: "jns", 0x7A: "jp", 0x7B: "jnp",
    0x7C: "jl", 0x7D: "jge", 0x7E: "jle", 0x7F: "jg",
}
_JCC_MNEMONIC_LONG = {k + 0x10: v for k, v in _JCC_MNEMONIC.items()}  # 0x80-0x8F


def _find_last_conditional_jump(buf: bytes, base_va: int) -> dict[str, Any] | None:
    """Linear byte sweep (not a full disassembler) for the Jcc closest to the end
    of `buf` — a heuristic, not ground truth, hence the caller's confidence field."""
    last: dict[str, Any] | None = None
    i = 0
    n = len(buf)
    while i < n:
        b = buf[i]
        if 0x70 <= b <= 0x7F and i + 2 <= n:
            last = {"va": hex(base_va + i), "mnemonic": _JCC_MNEMONIC[b], "length": 2}
            i += 2
            continue
        if b == 0x0F and i + 1 < n and 0x80 <= buf[i + 1] <= 0x8F and i + 6 <= n:
            last = {"va": hex(base_va + i), "mnemonic": _JCC_MNEMONIC_LONG[buf[i + 1]], "length": 6}
            i += 6
            continue
        i += 1
    return last


def _patch_sketch(decision: dict[str, Any]) -> dict[str, str]:
    mnemonic = decision["mnemonic"]
    inverted = {"je": "jne", "jne": "je", "jl": "jge", "jge": "jl",
               "jle": "jg", "jg": "jle", "jb": "jae", "jae": "jb",
               "jbe": "ja", "ja": "jbe"}.get(mnemonic)
    return {
        "force_success": f"flip {mnemonic} -> {inverted or 'its inverse'} at {decision['va']} "
                         f"(or NOP the whole {decision['length']}-byte instruction) to always "
                         f"take the non-error path",
        "nop_out": f"NOP all {decision['length']} bytes at {decision['va']} so the branch never "
                   f"fires and execution falls straight through",
    }


def locate_guard(path: str | Path, error_string: str, *, window: int = 512) -> dict[str, Any]:
    """Find `error_string`'s xref sites and the nearest conditional branch before each."""
    xrefs = scan_xrefs_native(path, error_string)
    if not xrefs.get("ok"):
        return xrefs

    candidates: list[dict[str, Any]] = []
    with BinaryView(path) as bv:
        seg_info = read_segments(bv)
        for x in xrefs["xrefs"]:
            site_va = int(x["site_va"], 16)
            off = _va_to_file_offset(bv, site_va) if seg_info.get("ok") else site_va
            if off is None:
                continue
            start = max(0, off - window)
            buf = bv.read_at(start, off - start)
            decision = _find_last_conditional_jump(buf, base_va=site_va - (off - start))
            candidates.append({
                "string_xref_site": x["site_va"],
                "function_va": x.get("function_va"),
                "decision_site": decision["va"] if decision else None,
                "mnemonic": decision["mnemonic"] if decision else None,
                "patch_sketch": _patch_sketch(decision) if decision else None,
                "confidence": "medium" if decision else "low",
            })

    if len(candidates) == 1 and candidates[0]["decision_site"]:
        candidates[0]["confidence"] = "high"

    return {
        "ok": True, "error_string": error_string, "target_va": xrefs.get("target"),
        "count": len(candidates), "candidates": candidates,
        "note": ("decision sites are found by a linear Jcc sweep, not a full disassembly; "
                 "confirm with `re disasm` before trusting a single candidate"),
    }
