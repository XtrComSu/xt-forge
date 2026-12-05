"""Independent native RE engine (`xtforge.core.re.native_engine`).

Replaces external `borer` dependencies with `xt-forge`'s own `BinaryView`-backed
ELF64 / PE64 / Mach-O64 loaders, RIP-relative xref scanner, call-shape/ABI
summariser, entropy/AOB/string scanners, and micro-emulator.
"""
from __future__ import annotations

import math
import re
import struct
from pathlib import Path
from typing import Any

from .binview import BinaryView
from .consts import read_segments
from .elf_deep import inspect_elf_deep_v2
from .emu import diverge_inputs, emulate_window, recover_stack_strings, solve_branch
from .layout import classify_abi, extract_asserts, scan_fieldrefs
from .macho_deep import inspect_macho_deep
from .pe_deep import inspect_pe_deep
from .protocol import inspect_clr_metadata, inspect_qt_moc
from .shape import summarize_call_shape, taint_slice
from .signatures import compute_hashes, detect_antianalysis, emit_sig_and_yara, find_crypto_constants


def _va_to_file_offset(bv: BinaryView, va: int, base: int = 0) -> int | None:
    seg_info = read_segments(bv)
    if not seg_info.get("ok"):
        off = va - base
        return off if 0 <= off < bv.size else None
    for seg in seg_info.get("segments", []):
        v0 = seg["vaddr"]
        sz = seg["filesz"]
        if v0 <= va < v0 + sz:
            return seg["offset"] + (va - v0)
    return None


def _find_string_va(bv: BinaryView, seg_info: dict[str, Any], text: str,
                    base: int = 0) -> int | None:
    """First VA of `text` (as raw ASCII bytes) across every segment — used when `xrefs`'s
    target is a string rather than an address (issues.md §2 item 2). `base` is the
    load address for a headerless raw image (issues.md §2 item 1 `re raw --base`)."""
    needle = text.encode("utf-8", errors="replace")
    segments = seg_info.get("segments", []) if seg_info.get("ok") else [
        {"vaddr": base, "offset": 0, "filesz": bv.size}]
    for seg in segments:
        fsz = seg.get("filesz", 0)
        if fsz <= 0:
            continue
        raw = bv.read_at(seg["offset"], min(fsz, 64 * 1024 * 1024))
        idx = raw.find(needle)
        if idx != -1:
            return seg["vaddr"] + idx
    return None


_PROLOGUE = re.compile(
    rb"(?:\xf3\x0f\x1e\xfa)?\x55(?:\x48\x89\xe5|\x41\x57|\x41\x56|\x41\x55|\x41\x54|\x53)")


def _resolve_enclosing_function(bv: BinaryView, site_va: int, base_off: int, base_va: int,
                                max_back: int = 4096) -> int | None:
    """Walk backwards from an xref site to the nearest x86_64 function prologue.

    Same approach as `macho_deep._find_prologue_backwards` / `sober_re`'s copy, reading
    directly rather than reusing a streaming buffer so it works across chunk boundaries.
    """
    site_off = base_off + (site_va - base_va)
    start = max(base_off, site_off - max_back)
    window = bv.read_at(start, site_off - start)
    best: int | None = None
    for m in _PROLOGUE.finditer(window):
        cand = m.start()
        if cand == 0 or window[cand - 1] in (0xC3, 0xCC, 0x90, 0x00, 0x66, 0x2E):
            best = cand
    if best is None:
        return None
    return base_va + (start - base_off) + best


def scan_xrefs_native(path: str | Path, target: str, *, limit: int = 100,
                      resolve_function: bool = True, base: int | str | None = None) -> dict[str, Any]:
    """Scan executable segments via `BinaryView` for x86_64 RIP-relative & call/jmp xrefs to
    `target` — a hex/decimal address, or a literal string to locate first.

    `base` (issues.md §2 item 1 `re raw --base`) is the load address to assume
    for a headerless flat/mapped image that isn't a recognized ELF/PE/Mach-O —
    without it such an image is treated as loaded at VA 0, which is wrong for
    anything dumped from memory at a real base address.
    """
    base_int = (int(base, 0) if isinstance(base, str) else int(base)) if base is not None else 0
    try:
        target_va = int(target, 0)
    except ValueError:
        with BinaryView(path) as bv:
            found = _find_string_va(bv, read_segments(bv), target, base=base_int)
        if found is None:
            return {"ok": False, "error": f"string_not_found: {target!r}"}
        target_va = found

    hits: list[dict[str, Any]] = []
    with BinaryView(path) as bv:
        seg_info = read_segments(bv)
        segments = seg_info.get("segments", []) if seg_info.get("ok") else [
            {"name": "raw", "vaddr": base_int, "offset": 0, "filesz": bv.size, "memsz": bv.size}
        ]
        for seg in segments:
            fsz = seg.get("filesz", 0)
            if fsz <= 0:
                continue
            base_off = seg["offset"]
            base_va = seg["vaddr"]
            # Stream in 2 MiB chunks with 8-byte overlap
            pos = 0
            chunk_sz = 2 * 1024 * 1024
            while pos < fsz and len(hits) < limit:
                buf = bv.read_at(base_off + pos, min(chunk_sz, fsz - pos))
                n = len(buf)
                i = 0
                while i + 5 <= n and len(hits) < limit:
                    b = buf[i]
                    site_va = base_va + pos + i
                    # E8/E9 rel32 (call / jmp)
                    if b in (0xE8, 0xE9):
                        rel = struct.unpack_from("<i", buf, i + 1)[0]
                        if site_va + 5 + rel == target_va:
                            fn_va = _resolve_enclosing_function(bv, site_va, base_off, base_va) \
                                if resolve_function else None
                            hits.append({
                                "site_va": hex(site_va),
                                "kind": "call" if b == 0xE8 else "jmp",
                                "target_va": hex(target_va),
                                "function_va": hex(fn_va) if fn_va is not None else None,
                            })
                            i += 5
                            continue
                    # REX + (8B/8D) + ModRM (mod=00, rm=5 -> RIP+disp32)
                    if b in (0x48, 0x4C) and i + 7 <= n and buf[i + 1] in (0x8B, 0x8D) and (buf[i + 2] & 0xC7) == 0x05:
                        rel = struct.unpack_from("<i", buf, i + 3)[0]
                        if site_va + 7 + rel == target_va:
                            fn_va = _resolve_enclosing_function(bv, site_va, base_off, base_va) \
                                if resolve_function else None
                            hits.append({
                                "site_va": hex(site_va),
                                "kind": "lea_rip" if buf[i + 1] == 0x8D else "mov_rip",
                                "target_va": hex(target_va),
                                "function_va": hex(fn_va) if fn_va is not None else None,
                            })
                            i += 7
                            continue
                    i += 1
                if pos + n >= fsz:
                    break
                pos += chunk_sz - 8

    return {"ok": True, "engine": "xtforge_native", "target": hex(target_va), "count": len(hits), "xrefs": hits}


def _hexdump(path: str | Path, target: str, length: int = 64) -> dict[str, Any]:
    with BinaryView(path) as bv:
        if target.startswith("off:"):
            off = int(target[4:], 0)
        else:
            va = int(target, 0) if target else 0
            off = _va_to_file_offset(bv, va)
            if off is None:
                off = va
        raw = bv.read_at(off, max(1, min(length, 4096)))
    lines: list[str] = []
    for i in range(0, len(raw), 16):
        chunk = raw[i:i + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk).ljust(47)
        asc_part = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in chunk)
        lines.append(f"{hex(off + i)}: {hex_part}  |{asc_part}|")
    return {"ok": True, "offset": hex(off), "length": len(raw), "lines": lines}


def _entropy_scan(path: str | Path, threshold: float = 7.2, block_size: int = 4096, limit: int = 64) -> dict[str, Any]:
    hits: list[dict[str, Any]] = []
    with BinaryView(path) as bv:
        for base_off, chunk in bv.iter_chunks(chunk_size=1024 * 1024):
            for i in range(0, len(chunk), block_size):
                blk = chunk[i:i + block_size]
                if len(blk) < 64:
                    continue
                counts = [0] * 256
                for b in blk:
                    counts[b] += 1
                n = len(blk)
                ent = -sum((c / n) * math.log2(c / n) for c in counts if c > 0)
                if ent >= threshold:
                    hits.append({"offset": hex(base_off + i), "len": n, "entropy": round(ent, 3)})
                    if len(hits) >= limit:
                        return {"ok": True, "threshold": threshold, "count": len(hits), "regions": hits}
    return {"ok": True, "threshold": threshold, "count": len(hits), "regions": hits}


def _search_pattern(path: str | Path, pattern: str, *, limit: int = 100) -> dict[str, Any]:
    needle = pattern.encode("utf-8", errors="replace")
    hits: list[dict[str, str]] = []
    with BinaryView(path) as bv:
        for base_off, chunk in bv.iter_chunks(overlap=len(needle)):
            pos = 0
            while len(hits) < limit:
                idx = chunk.find(needle, pos)
                if idx == -1:
                    break
                hits.append({"offset": hex(base_off + idx), "match": pattern})
                pos = idx + max(1, len(needle))
    return {"ok": True, "pattern": pattern, "count": len(hits), "hits": hits}


def dispatch_native(
    subcommand: str,
    path: str | Path,
    *extra: str,
    base: int | str | None = None,
) -> dict[str, Any]:
    """Independent `xt-forge` native RE dispatcher (no external `borer` required).

    `base` (issues.md §2 item 1 `re raw --base`) is the load address for a
    headerless flat image on the `xrefs` subcommand; ignored elsewhere.
    """
    sub = (subcommand or "info").strip().lower()
    p = Path(path)
    if not p.is_file():
        return {"ok": False, "error": f"file_not_found: {p}", "engine": "xtforge_native"}

    target = extra[0] if extra else ""

    if sub in ("info", "triage"):
        with BinaryView(p) as bv:
            hdr = bv.read_at(0, 4)
        if hdr == b"\x7fELF":
            res = inspect_elf_deep_v2(p)
        elif hdr[:2] == b"MZ":
            res = inspect_pe_deep(p)
        else:
            res = inspect_macho_deep(p)
        res["hashes"] = compute_hashes(p)
        res["engine"] = "xtforge_native"
        return res

    if sub == "functions":
        with BinaryView(p) as bv:
            hdr = bv.read_at(0, 4)
        if hdr == b"\x7fELF":
            res = inspect_elf_deep_v2(p)
            funcs = [{"addr": f["func_va"], "fde_va": f["fde_va"]} for f in res.get("eh_frame_fdes", [])]
        elif hdr[:2] == b"MZ":
            res = inspect_pe_deep(p)
            funcs = res.get("pdata_functions", [])
        else:
            res = inspect_macho_deep(p)
            funcs = res.get("functions", [])
        if target:
            flt = target.lower()
            funcs = [f for f in funcs if flt in str(f).lower()]
        return {"ok": True, "engine": "xtforge_native", "count": len(funcs), "functions": funcs}

    if sub == "xrefs":
        return scan_xrefs_native(p, target, base=base)

    if sub in ("summary", "function", "shape", "decompile"):
        off = 0
        if target:
            with BinaryView(p) as bv:
                va = int(target, 0)
                mapped = _va_to_file_offset(bv, va)
                off = mapped if mapped is not None else va
        shape = summarize_call_shape(p, off)
        abi = classify_abi(p, off)
        return {"ok": bool(shape.get("ok")), "engine": "xtforge_native", "shape": shape, "abi": abi}

    if sub == "hexdump":
        ln = int(extra[1]) if len(extra) > 1 and extra[1].isdigit() else 64
        return {**_hexdump(p, target or "0", length=ln), "engine": "xtforge_native"}

    if sub == "entropy":
        th = float(target) if target else 7.2
        return {**_entropy_scan(p, threshold=th), "engine": "xtforge_native"}

    if sub in ("strings", "findstr", "fstrings"):
        flt = target.lower()
        out_s: list[dict[str, str]] = []
        with BinaryView(p) as bv:
            for off, txt in bv.iter_strings(min_len=4):
                if not flt or flt in txt.lower():
                    out_s.append({"offset": hex(off), "text": txt[:200]})
                    if len(out_s) >= 200:
                        break
        return {"ok": True, "engine": "xtforge_native", "count": len(out_s), "strings": out_s}

    if sub == "search":
        return {**_search_pattern(p, target), "engine": "xtforge_native"}

    if sub == "fieldrefs":
        off = int(target, 0) if target else None
        return {**scan_fieldrefs(p, target_offset=off), "engine": "xtforge_native"}

    if sub in ("crypto", "find_crypto_constants"):
        return {**find_crypto_constants(p), "engine": "xtforge_native"}

    if sub == "antianalysis":
        return {**detect_antianalysis(p), "engine": "xtforge_native"}

    if sub == "sig":
        off = int(target, 0) if target else 0
        return {**emit_sig_and_yara(p, off), "engine": "xtforge_native"}

    if sub == "emulate":
        off = int(target, 0) if target else 0
        return {**emulate_window(p, off), "engine": "xtforge_native"}

    if sub == "solve":
        off = int(target, 0) if target else 0
        return {**solve_branch(p, off), "engine": "xtforge_native"}

    if sub == "diverge":
        off = int(target, 0) if target else 0
        return {**diverge_inputs(p, off, 0, 1), "engine": "xtforge_native"}

    if sub == "stackstrings":
        return {**recover_stack_strings(p), "engine": "xtforge_native"}

    if sub == "taint":
        off = int(target, 0) if target else 0
        return {**taint_slice(p, off), "engine": "xtforge_native"}

    if sub == "asserts":
        return {**extract_asserts(p), "engine": "xtforge_native"}

    if sub == "qt":
        return {**inspect_qt_moc(p), "engine": "xtforge_native"}

    if sub == "clr":
        return {**inspect_clr_metadata(p), "engine": "xtforge_native"}

    return {"ok": False, "engine": "xtforge_native", "error": f"unsupported_subcommand: {sub}"}
