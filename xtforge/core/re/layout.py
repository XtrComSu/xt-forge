"""Fieldref scanner, ABI classifier (`lua_CFunction` vs raw C), and assert mapper."""
from __future__ import annotations

import re
import struct
from pathlib import Path
from typing import Any

from .binview import BinaryView

_ASSERT_FILE_RE = re.compile(r"([A-Za-z0-9_./\\-]+\.(?:cpp|cc|cxx|c|h|hpp|rs|go|mm))")
_MEMBER_RE = re.compile(r"(?:this->|self->|m_)([A-Za-z_][A-Za-z0-9_]*)")


def scan_fieldrefs(
    path: str | Path,
    *,
    target_offset: int | None = None,
    scan_offset: int = 0,
    scan_bytes: int = 2 * 1024 * 1024,
    limit: int = 100,
) -> dict[str, Any]:
    """Scan x86_64 machine code for `[reg+disp8]` / `[reg+disp32]` memory operands."""
    hits: list[dict[str, Any]] = []
    with BinaryView(path) as bv:
        buf = bv.read_at(scan_offset, min(scan_bytes, max(0, bv.size - scan_offset)))
    n = len(buf)
    i = 0
    while i + 3 < n and len(hits) < limit:
        # Match REX.W (0x48/0x4C) + mov/lea (0x8B/0x89/0x8D) + ModRM (mod=01 disp8 or mod=10 disp32, rm!=4/5)
        if buf[i] in (0x48, 0x4C) and buf[i + 1] in (0x89, 0x8B, 0x8D):
            modrm = buf[i + 2]
            mod = (modrm >> 6) & 3
            rm = modrm & 7
            if mod == 1 and rm not in (4, 5):
                disp = struct.unpack_from("<b", buf, i + 3)[0]
                if disp > 0 and (target_offset is None or disp == target_offset):
                    hits.append({"file_offset": hex(scan_offset + i), "offset": hex(disp), "width": "disp8"})
                i += 4
                continue
            if mod == 2 and rm not in (4, 5) and i + 7 <= n:
                disp = struct.unpack_from("<i", buf, i + 3)[0]
                if 0 < disp < 0x10000 and (target_offset is None or disp == target_offset):
                    hits.append({"file_offset": hex(scan_offset + i), "offset": hex(disp), "width": "disp32"})
                i += 7
                continue
        i += 1
    return {"ok": True, "count": len(hits), "fieldrefs": hits}


def classify_abi(
    path: str | Path,
    file_offset: int,
    *,
    window: int = 192,
    hint_callees: list[str] | None = None,
) -> dict[str, Any]:
    """Classify a function's ABI (`lua_CFunction`, `raw_c`, `cpp_ctor`, `xor_accessor`, `singleton`)."""
    with BinaryView(path) as bv:
        code = bv.read_at(file_offset, window)
    if not code:
        return {"ok": False, "error": "empty_code_window"}

    evidence: list[str] = []
    callees_lower = [c.lower() for c in (hint_callees or [])]

    if any("lua_gettop" in c or "lual_checktype" in c or "lua_type" in c for c in callees_lower):
        evidence.append("calls lua_gettop/luaL_checktype on frame")
        return {"ok": True, "kind": "lua_CFunction", "reads_index_1": True, "confidence": 0.92, "evidence": evidence}

    # Check for prologue `push rbp; mov rbp, rsp` (55 48 89 e5)
    has_prologue = code.startswith(b"\x55\x48\x89\xe5")
    if has_prologue:
        evidence.append("standard SysV x86_64 prologue (55 48 89 e5)")

    # Check for XOR-with-self pointer deobfuscation (`xor` 31/33 near `lea` 48 8d)
    has_xor = b"\x31" in code or b"\x33" in code
    has_lea = b"\x48\x8d" in code or b"\x4c\x8d" in code
    if has_xor and has_lea and len(code) <= 128:
        evidence.append("lea + xor pattern inside compact accessor")

    # Check for vtable write (`mov [rdi], rax`: 48 89 07)
    if b"\x48\x89\x07" in code and has_lea:
        evidence.append("writes RIP-relative vtable pointer to [rdi]")
        return {"ok": True, "kind": "cpp_ctor", "reads_index_1": False, "confidence": 0.85, "evidence": evidence}

    # Check for RIP-relative slot load + null test (`48 8b 3d ... 48 85 ff`)
    if b"\x48\x8b\x3d" in code and b"\x48\x85\xff" in code:
        evidence.append("loads RIP-relative slot and tests for null")
        return {"ok": True, "kind": "singleton_accessor", "reads_index_1": False, "confidence": 0.82, "evidence": evidence}

    return {
        "ok": True,
        "kind": "raw_c_or_method",
        "has_prologue": has_prologue,
        "reads_index_1": False,
        "confidence": 0.65 if has_prologue else 0.4,
        "evidence": evidence or ["no lua_CFunction/ctor/singleton markers in window"],
    }


def extract_asserts(path: str | Path, *, limit: int = 100) -> dict[str, Any]:
    """Extract C/C++ assertion source paths and member names via streaming `BinaryView`."""
    sources: dict[str, int] = {}
    members: dict[str, int] = {}
    samples: list[dict[str, Any]] = []

    with BinaryView(path) as bv:
        for off, text in bv.iter_strings(min_len=6):
            fm = _ASSERT_FILE_RE.search(text)
            mm = _MEMBER_RE.search(text)
            if fm or mm:
                if fm:
                    src = fm.group(1)
                    sources[src] = sources.get(src, 0) + 1
                if mm:
                    mem = mm.group(1)
                    members[mem] = members.get(mem, 0) + 1
                if len(samples) < limit:
                    samples.append({"file_offset": hex(off), "text": text[:160]})
    return {
        "ok": True,
        "sources_count": len(sources),
        "members_count": len(members),
        "top_sources": sorted(sources.items(), key=lambda kv: -kv[1])[:25],
        "top_members": sorted(members.items(), key=lambda kv: -kv[1])[:25],
        "samples": samples,
    }
