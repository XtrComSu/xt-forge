"""Struct-shape table validator (`re table`).

issues.md's §1 ".vm_sec structure misread by three tools/agents" problem: three
passes disagreed on a table's entry count and size because nothing could *test*
an interpretation ("are these (rva, rva+5) pairs?") against the actual bytes.
This reads a byte range as a repeated fixed-width struct and checks a rule
against every entry, so a shape guess is either confirmed or falsified in one
command instead of three agents eyeballing a hexdump differently.
"""
from __future__ import annotations

import struct
from pathlib import Path
from typing import Any

from .binview import BinaryView

_FIELD_FORMATS = {8: "B", 16: "H", 32: "I", 64: "Q"}


def _parse_shape(shape: str) -> tuple[int, int] | None:
    """`"u32x2"` -> (field_width_bits=32, field_count=2)."""
    shape = shape.strip().lower()
    if not shape.startswith("u") or "x" not in shape:
        return None
    width_s, _, count_s = shape[1:].partition("x")
    try:
        width, count = int(width_s), int(count_s)
    except ValueError:
        return None
    if width not in _FIELD_FORMATS or count < 1:
        return None
    return width, count


def _parse_check(check: str | None):
    """Returns a `(entry_fields) -> (ok, reason)` predicate, or None for no check."""
    if not check:
        return None
    check = check.strip().lower()
    if check == "monotonic":
        def _monotonic(entries: list[tuple[int, ...]]) -> tuple[bool, str]:
            prev = None
            for e in entries:
                if prev is not None and e[0] < prev:
                    return False, f"field0 decreased: {prev} -> {e[0]}"
                prev = e[0]
            return True, "field0 is non-decreasing across every entry"
        return _monotonic
    if check.startswith("+") or check.startswith("-"):
        try:
            delta = int(check, 0)
        except ValueError:
            return None

        def _delta(entries: list[tuple[int, ...]]) -> tuple[bool, str]:
            for i, e in enumerate(entries):
                if len(e) < 2:
                    return False, f"entry {i} has fewer than 2 fields"
                if e[1] != e[0] + delta:
                    return False, (f"entry {i}: field1 ({e[1]}) != field0 ({e[0]}) "
                                   f"+ {delta}")
            return True, f"every entry's field1 == field0 + {delta}"
        return _delta
    return None


def validate_table(path: str | Path, *, offset: str | int = 0, shape: str,
                   count: int = 0, check: str | None = None,
                   section_size: int | None = None) -> dict[str, Any]:
    """Read `count` fixed-width entries at `offset` and test `check` against them.

    `count` <= 0 means "as many as fit in `section_size`" (or up to 10000 if
    neither is given) — read as much as exists, not a fixed guess.
    """
    parsed_shape = _parse_shape(shape)
    if parsed_shape is None:
        return {"ok": False, "error": f"unrecognized shape {shape!r}; expected e.g. u32x2, u64x3"}
    width, field_count = parsed_shape
    entry_size = (width // 8) * field_count
    fmt = "<" + _FIELD_FORMATS[width] * field_count

    off = int(offset, 0) if isinstance(offset, str) else int(offset)

    with BinaryView(path) as bv:
        if off < 0 or off >= bv.size:
            return {"ok": False, "error": f"offset {hex(off)} is outside the file (size {bv.size})"}
        max_bytes = section_size if section_size else (bv.size - off)
        max_entries = max_bytes // entry_size
        n = min(count, max_entries) if count > 0 else min(max_entries, 10000)
        raw = bv.read_at(off, n * entry_size)

    entries: list[tuple[int, ...]] = []
    for i in range(len(raw) // entry_size):
        entries.append(struct.unpack_from(fmt, raw, i * entry_size))

    result: dict[str, Any] = {
        "ok": True, "path": str(path), "offset": hex(off), "shape": shape,
        "entry_size": entry_size, "entry_count": len(entries),
        "sample": [list(e) for e in entries[:10]],
    }

    predicate = _parse_check(check)
    if check and predicate is None:
        result["check_error"] = f"unrecognized check {check!r}; expected '+N', '-N', or 'monotonic'"
    elif predicate is not None:
        holds, reason = predicate(entries)
        result["check"] = check
        result["check_holds"] = holds
        result["check_reason"] = reason
    return result
