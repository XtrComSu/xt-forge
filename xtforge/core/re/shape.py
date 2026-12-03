"""Call-shape summariser (`re shape`) and lightweight forward taint slice (`re taint`)."""
from __future__ import annotations

import hashlib
import struct
from pathlib import Path
from typing import Any

from .binview import BinaryView


def summarize_call_shape(path: str | Path, file_offset: int, *, window: int = 256) -> dict[str, Any]:
    """Summarize x86_64 function shape (prologue, reads, calls, XOR deobf, fingerprint)."""
    with BinaryView(path) as bv:
        code = bv.read_at(file_offset, window)
    if not code:
        return {"ok": False, "error": "empty_code_window"}

    reads: list[str] = []
    calls: list[str] = []
    xor_deobf = False
    has_ret = False
    n = len(code)
    i = 0
    while i < n:
        b = code[i]
        if b == 0xC3:  # ret
            has_ret = True
            i += 1
            if i > 16:
                break
            continue
        if b == 0xE8 and i + 5 <= n:  # direct call rel32
            rel = struct.unpack_from("<i", code, i + 1)[0]
            calls.append(hex(file_offset + i + 5 + rel))
            i += 5
            continue
        if b in (0x48, 0x4C) and i + 4 <= n and code[i + 1] == 0x8B:
            modrm = code[i + 2]
            mod = (modrm >> 6) & 3
            rm = modrm & 7
            if mod == 1 and rm not in (4, 5):
                disp = struct.unpack_from("<b", code, i + 3)[0]
                reads.append(f"[reg+{hex(disp)}]")
                i += 4
                continue
            if mod == 2 and rm not in (4, 5) and i + 7 <= n:
                disp = struct.unpack_from("<i", code, i + 3)[0]
                reads.append(f"[reg+{hex(disp)}]")
                i += 7
                continue
        if b in (0x31, 0x33) and i + 2 <= n:
            xor_deobf = True
        i += 1

    fp_src = f"{len(calls)}:{sorted(set(reads))}:{xor_deobf}:{has_ret}".encode("utf-8")
    return {
        "ok": True,
        "file_offset": hex(file_offset),
        "has_prologue": code.startswith(b"\x55\x48\x89\xe5"),
        "reads": reads[:32],
        "calls": calls[:32],
        "xor_deobf": xor_deobf,
        "has_ret": has_ret,
        "fingerprint": hashlib.sha256(fp_src).hexdigest()[:16],
    }


def taint_slice(path: str | Path, file_offset: int, *, reg: str = "rdi", window: int = 128) -> dict[str, Any]:
    """Track lightweight intra-procedural register taint propagation over an x86_64 window."""
    with BinaryView(path) as bv:
        code = bv.read_at(file_offset, window)
    if not code:
        return {"ok": False, "error": "empty_code_window"}

    tainted = {reg.lower()}
    events: list[dict[str, Any]] = []
    reg_names = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi")
    i = 0
    while i < len(code):
        b = code[i]
        if b == 0x48 and i + 3 <= len(code) and code[i + 1] in (0x89, 0x8B):
            modrm = code[i + 2]
            if (modrm >> 6) == 3:
                r_reg = reg_names[(modrm >> 3) & 7]
                rm_reg = reg_names[modrm & 7]
                src, dst = (r_reg, rm_reg) if code[i + 1] == 0x89 else (rm_reg, r_reg)
                if src in tainted:
                    tainted.add(dst)
                    events.append({"off": hex(file_offset + i), "op": "mov", "from": src, "to": dst})
            i += 3
            continue
        if b == 0xE8 and i + 5 <= len(code):
            rel = struct.unpack_from("<i", code, i + 1)[0]
            events.append({"off": hex(file_offset + i), "op": "call", "target": hex(file_offset + i + 5 + rel), "tainted": sorted(tainted)})
            i += 5
            continue
        if b == 0xC3:
            events.append({"off": hex(file_offset + i), "op": "ret", "rax_tainted": "rax" in tainted})
            break
        i += 1
    return {"ok": True, "seed": reg, "tainted_regs": sorted(tainted), "events": events}
