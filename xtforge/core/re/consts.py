"""Header constant & address-kind verifier (`re consts`).

Catches the single highest-cost bug from the 2026-11-28 field report:
adding `IMAGE_BASE` to a `#define` constant that is already an absolute VMA,
plus verifying segment membership using streaming `BinaryView` (no `read_bytes()`).
"""
from __future__ import annotations

import re
import struct
from pathlib import Path
from typing import Any

from .binview import BinaryView

_DEFINE_RE = re.compile(r"^\s*#define\s+([A-Za-z_][A-Za-z0-9_]*)\s+(.+?)\s*(?://.*|/\*.*\*/)?$")
_HEX_OR_INT_RE = re.compile(r"^(?:0x[0-9a-fA-F]+|\d+)$")
_ADD_EXPR_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*|0x[0-9a-fA-F]+|\d+)\s*\+\s*(0x[0-9a-fA-F]+|\d+)$")


def read_segments(bv: BinaryView) -> dict[str, Any]:
    """Read mapped virtual segments from ELF64 or Mach-O64 headers without full-file reads."""
    hdr = bv.read_at(0, 64)
    if len(hdr) < 32:
        return {"ok": False, "error": "truncated_header"}

    if hdr[:4] == b"\x7fELF" and hdr[4] == 2:
        e_phoff = struct.unpack_from("<Q", hdr, 32)[0]
        e_phentsize, e_phnum = struct.unpack_from("<HH", hdr, 54)
        segments: list[dict[str, Any]] = []
        image_base: int | None = None
        for i in range(min(e_phnum, 512)):
            ph = bv.read_at(e_phoff + i * e_phentsize, e_phentsize)
            if len(ph) < 56:
                break
            p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _align = struct.unpack_from(
                "<IIQQQQQQ", ph, 0
            )
            if p_type == 1:  # PT_LOAD
                if image_base is None or p_vaddr < image_base:
                    image_base = p_vaddr
                perms = (
                    ("r" if p_flags & 4 else "-")
                    + ("w" if p_flags & 2 else "-")
                    + ("x" if p_flags & 1 else "-")
                )
                segments.append({
                    "name": f"PT_LOAD[{len(segments)}]",
                    "vaddr": p_vaddr,
                    "memsz": p_memsz,
                    "offset": p_offset,
                    "filesz": p_filesz,
                    "perms": perms,
                })
        return {"ok": True, "format": "elf64", "image_base": image_base or 0, "segments": segments}

    magic = struct.unpack_from("<I", hdr, 0)[0]
    if magic == 0xFEEDFACF:  # MH_MAGIC_64
        ncmds = struct.unpack_from("<I", hdr, 16)[0]
        segments = []
        image_base = None
        off = 32
        for _ in range(min(ncmds, 4096)):
            lc = bv.read_at(off, 72)
            if len(lc) < 8:
                break
            cmd, cmdsize = struct.unpack_from("<II", lc, 0)
            if cmdsize < 8:
                break
            if cmd == 0x19 and len(lc) >= 72:  # LC_SEGMENT_64
                segname = lc[8:24].split(b"\x00", 1)[0].decode("ascii", errors="replace")
                vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", lc, 24)
                if segname == "__TEXT" and (image_base is None or vmaddr < image_base):
                    image_base = vmaddr
                segments.append({
                    "name": segname,
                    "vaddr": vmaddr,
                    "memsz": vmsize,
                    "offset": fileoff,
                    "filesz": filesize,
                })
            off += cmdsize
        return {"ok": True, "format": "macho64", "image_base": image_base or 0, "segments": segments}

    return {"ok": False, "error": "unsupported_format"}


def _find_segment(vaddr: int, segments: list[dict[str, Any]]) -> str | None:
    for seg in segments:
        start = seg["vaddr"]
        end = start + seg["memsz"]
        if start <= vaddr < end:
            return str(seg["name"])
    return None


def _parse_int(token: str) -> int:
    return int(token, 16) if token.lower().startswith("0x") else int(token, 10)


def verify_header_consts(header_path: str | Path, binary_path: str | Path) -> dict[str, Any]:
    """Verify `#define` macros in `header_path` against mapped segments in `binary_path`."""
    with BinaryView(binary_path) as bv:
        seg_info = read_segments(bv)
    if not seg_info.get("ok"):
        return seg_info

    segments = seg_info["segments"]
    image_base = int(seg_info["image_base"])
    lines = Path(header_path).read_text(encoding="utf-8", errors="replace").splitlines()

    env: dict[str, int] = {}
    results: list[dict[str, Any]] = []
    passed = 0
    failed = 0

    for lineno, line in enumerate(lines, start=1):
        m = _DEFINE_RE.match(line)
        if not m:
            continue
        name, raw_expr = m.group(1), m.group(2).strip()
        if raw_expr.startswith("(") and raw_expr.endswith(")"):
            raw_expr = raw_expr[1:-1].strip()

        if _HEX_OR_INT_RE.match(raw_expr):
            val = _parse_int(raw_expr)
            env[name] = val
            if "BASE" in name.upper():
                seg = _find_segment(val, segments)
                ok = seg is not None or val == image_base
                results.append({
                    "line": lineno,
                    "name": name,
                    "value": hex(val),
                    "kind": "image_base",
                    "segment": seg,
                    "status": "PASS" if ok else "FAIL",
                })
                passed += int(ok)
                failed += int(not ok)
            else:
                seg = _find_segment(val, segments)
                ok = seg is not None
                results.append({
                    "line": lineno,
                    "name": name,
                    "value": hex(val),
                    "kind": "absolute_vma",
                    "segment": seg,
                    "status": "PASS" if ok else "FAIL",
                    "reason": None if ok else "unmapped_address",
                })
                passed += int(ok)
                failed += int(not ok)
            continue

        add_m = _ADD_EXPR_RE.match(raw_expr)
        if add_m:
            lhs_tok, rhs_tok = add_m.group(1), add_m.group(2)
            lhs = env.get(lhs_tok) if lhs_tok in env else (_parse_int(lhs_tok) if _HEX_OR_INT_RE.match(lhs_tok) else None)
            if lhs is None:
                continue
            rhs = _parse_int(rhs_tok)
            total = lhs + rhs
            env[name] = total
            seg_total = _find_segment(total, segments)
            seg_rhs = _find_segment(rhs, segments)
            double_base = seg_total is None and seg_rhs is not None
            ok = seg_total is not None and not double_base
            results.append({
                "line": lineno,
                "name": name,
                "value": hex(total),
                "kind": "double_base" if double_base else "base_plus_offset",
                "segment": seg_total,
                "rhs_segment": seg_rhs,
                "status": "PASS" if ok else "FAIL",
                "reason": "double_base_addition_to_absolute_vma" if double_base else (None if ok else "unmapped_address"),
            })
            passed += int(ok)
            failed += int(not ok)

    return {
        "ok": failed == 0,
        "format": seg_info["format"],
        "image_base": hex(image_base),
        "passed": passed,
        "failed": failed,
        "macros": results,
    }
