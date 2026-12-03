"""Bounded x86_64 micro-emulator, check solver, divergence tracer, and stackstring recovery."""
from __future__ import annotations

import re
import struct
from pathlib import Path
from typing import Any

from .binview import BinaryView

_REGS64 = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi")


def emulate_window(
    path: str | Path,
    file_offset: int,
    *,
    regs: dict[str, int] | None = None,
    steps: int = 128,
    window: int = 512,
) -> dict[str, Any]:
    """Execute a bounded x86_64 instruction subset over a `BinaryView` window."""
    with BinaryView(path) as bv:
        code = bv.read_at(file_offset, window)
    if not code:
        return {"ok": False, "error": "empty_code_window"}

    state: dict[str, int] = {r: 0 for r in _REGS64}
    state["rsp"] = 0x7FFF0000
    if regs:
        for k, v in regs.items():
            state[k.lower()] = v & 0xFFFFFFFFFFFFFFFF

    zf = False
    pc = 0
    executed = 0
    trace: list[str] = []
    halted = "step_limit"

    while executed < steps and 0 <= pc < len(code):
        b = code[pc]
        executed += 1
        trace.append(hex(file_offset + pc))

        if b == 0xC3:  # ret
            halted = "ret"
            break
        if b == 0x55:  # push rbp
            state["rsp"] -= 8
            pc += 1
            continue
        if b == 0x5D:  # pop rbp
            state["rsp"] += 8
            pc += 1
            continue
        if b == 0x48 and pc + 3 <= len(code) and code[pc + 1] in (0x89, 0x8B):
            modrm = code[pc + 2]
            if (modrm >> 6) == 3:
                r = _REGS64[(modrm >> 3) & 7]
                rm = _REGS64[modrm & 7]
                if code[pc + 1] == 0x89:
                    state[rm] = state[r]
                else:
                    state[r] = state[rm]
                pc += 3
                continue
        if 0xB8 <= b <= 0xBF and pc + 5 <= len(code):  # mov r32, imm32
            imm = struct.unpack_from("<I", code, pc + 1)[0]
            state[_REGS64[b - 0xB8]] = imm
            pc += 5
            continue
        if b == 0x31 and pc + 2 <= len(code):  # xor r32, r32
            modrm = code[pc + 1]
            if (modrm >> 6) == 3:
                r = _REGS64[(modrm >> 3) & 7]
                rm = _REGS64[modrm & 7]
                state[rm] = (state[rm] ^ state[r]) & 0xFFFFFFFF
                zf = state[rm] == 0
                pc += 2
                continue
        if b == 0x48 and pc + 7 <= len(code) and code[pc + 1] == 0x81 and (code[pc + 2] & 0xF8) == 0xF8:
            # cmp r64, imm32
            rm = _REGS64[code[pc + 2] & 7]
            imm = struct.unpack_from("<i", code, pc + 3)[0]
            zf = (state[rm] & 0xFFFFFFFFFFFFFFFF) == (imm & 0xFFFFFFFFFFFFFFFF)
            pc += 7
            continue
        if b in (0x81, 0x83) and pc + 3 <= len(code) and (code[pc + 1] & 0xF8) == 0xF8:
            # cmp r32, imm8/imm32
            rm = _REGS64[code[pc + 1] & 7]
            if b == 0x83:
                imm = struct.unpack_from("<b", code, pc + 2)[0]
                pc += 3
            elif pc + 6 <= len(code):
                imm = struct.unpack_from("<i", code, pc + 2)[0]
                pc += 6
            else:
                halted = "unsupported_insn"
                break
            zf = (state[rm] & 0xFFFFFFFF) == (imm & 0xFFFFFFFF)
            continue
        if b in (0x74, 0x75) and pc + 2 <= len(code):  # je / jne rel8
            rel = struct.unpack_from("<b", code, pc + 1)[0]
            take = zf if b == 0x74 else (not zf)
            pc = pc + 2 + rel if take else pc + 2
            continue
        if b == 0xEB and pc + 2 <= len(code):  # jmp rel8
            rel = struct.unpack_from("<b", code, pc + 1)[0]
            pc = pc + 2 + rel
            continue
        halted = f"unsupported_opcode:{hex(b)}"
        break

    return {
        "ok": True,
        "rax": state["rax"],
        "regs": state,
        "steps_executed": executed,
        "halted": halted,
        "trace": trace,
    }


def solve_branch(
    path: str | Path,
    file_offset: int,
    *,
    arg_reg: str = "rdi",
    candidates: list[int] | None = None,
) -> dict[str, Any]:
    """Find candidate input values that produce distinct `rax` outcomes."""
    with BinaryView(path) as bv:
        code = bv.read_at(file_offset, 256)
    pool = list(candidates or [0, 1, -1])
    # Extract imm32/imm8 constants compared in the window
    for i in range(len(code) - 5):
        if code[i] in (0x81, 0x48) and (code[i + 1] & 0xF8) == 0xF8:
            pool.append(struct.unpack_from("<i", code, i + 2)[0])
        elif code[i] == 0x83 and (code[i + 1] & 0xF8) == 0xF8:
            pool.append(struct.unpack_from("<b", code, i + 2)[0])

    outcomes: dict[int, list[int]] = {}
    for val in dict.fromkeys(pool):
        res = emulate_window(path, file_offset, regs={arg_reg: val})
        if res.get("ok"):
            outcomes.setdefault(int(res["rax"]), []).append(val)
    return {"ok": True, "arg_reg": arg_reg, "outcomes": outcomes, "solved": len(outcomes) > 1}


def diverge_inputs(
    path: str | Path,
    file_offset: int,
    val_a: int,
    val_b: int,
    *,
    arg_reg: str = "rdi",
) -> dict[str, Any]:
    """Compare two emulated runs and report the first address where paths diverge."""
    ra = emulate_window(path, file_offset, regs={arg_reg: val_a})
    rb = emulate_window(path, file_offset, regs={arg_reg: val_b})
    ta, tb = ra.get("trace", []), rb.get("trace", [])
    div_idx = None
    for idx in range(min(len(ta), len(tb))):
        if ta[idx] != tb[idx]:
            div_idx = idx
            break
    return {
        "ok": True,
        "rax_a": ra.get("rax"),
        "rax_b": rb.get("rax"),
        "diverged_at_step": div_idx,
        "addr_a": ta[div_idx] if div_idx is not None else None,
        "addr_b": tb[div_idx] if div_idx is not None else None,
    }


def recover_stack_strings(
    path: str | Path,
    *,
    scan_offset: int = 0,
    scan_bytes: int = 512 * 1024,
    limit: int = 64,
) -> dict[str, Any]:
    """Recover ASCII strings constructed via `mov byte [rbp-off], imm` (`c6 45 off imm`)."""
    with BinaryView(path) as bv:
        buf = bv.read_at(scan_offset, min(scan_bytes, max(0, bv.size - scan_offset)))
    pat = re.compile(rb"(?:\xc6\x45.[\x20-\x7e]){4,}")
    hits: list[dict[str, str]] = []
    for m in pat.finditer(buf):
        raw = m.group(0)
        text = bytes(raw[i + 3] for i in range(0, len(raw), 4)).decode("ascii", errors="replace")
        hits.append({"file_offset": hex(scan_offset + m.start()), "text": text})
        if len(hits) >= limit:
            break
    return {"ok": True, "count": len(hits), "stackstrings": hits}
