"""Extended Windows PE analysis: Rich Header, Delay-Load Imports, and Overlay."""
from __future__ import annotations

import hashlib
import struct
from pathlib import Path
from typing import Any

from ..route import guard
from .binview import BinaryView
from .pe import PEFile, PeError


def inspect_pe_rich(path: str | Path) -> dict[str, Any]:
    """Decode the Microsoft Linker Rich Header (`DanS`..`Rich` + XOR key) from a PE."""
    canon = guard.read_guard(path)
    with BinaryView(canon, use_mmap=False) as bv:
        head = bv.read_at(0, 4096)
    if len(head) < 0x80 or head[:2] != b"MZ":
        return {"ok": False, "error": f"not a PE/MZ binary: {canon}"}
    e_lfanew = struct.unpack_from("<I", head, 0x3C)[0]
    stub = head[0x40:min(len(head), e_lfanew)]
    rich_idx = stub.find(b"Rich")
    if rich_idx == -1 or rich_idx + 8 > len(stub):
        return {"ok": True, "present": False, "xor_key": None, "entries": []}

    xor_key = struct.unpack_from("<I", stub, rich_idx + 4)[0]
    dans_magic = 0x536E6144 ^ xor_key  # "DanS" ^ key
    dans_pos = None
    for off in range(0, rich_idx, 4):
        if off + 4 <= rich_idx and struct.unpack_from("<I", stub, off)[0] == dans_magic:
            dans_pos = off
            break
    if dans_pos is None:
        return {"ok": True, "present": True, "xor_key": hex(xor_key), "entries": [], "warning": "DanS marker not found"}

    entries: list[dict[str, int | str]] = []
    # Skip 16-byte DanS + 3 zero-padding DWORDs
    for off in range(dans_pos + 16, rich_idx, 8):
        if off + 8 > rich_idx:
            break
        comp_id = struct.unpack_from("<I", stub, off)[0] ^ xor_key
        count = struct.unpack_from("<I", stub, off + 4)[0] ^ xor_key
        prod_id = (comp_id >> 16) & 0xFFFF
        build = comp_id & 0xFFFF
        entries.append({
            "comp_id": hex(comp_id),
            "prod_id": prod_id,
            "build": build,
            "count": count,
        })
    return {
        "ok": True,
        "present": True,
        "xor_key": hex(xor_key),
        "entry_count": len(entries),
        "entries": entries,
    }


def inspect_pe_delay_imports(path: str | Path) -> dict[str, Any]:
    """Parse `IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT` (data directory 13) from a PE."""
    canon = guard.read_guard(path)
    try:
        pe = PEFile(canon)
    except PeError as exc:
        return {"ok": False, "error": str(exc)}
    if len(pe.data_directories) <= 13:
        return {"ok": True, "present": False, "delay_imports": []}
    dd = pe.data_directories[13]
    rva, size = dd.get("rva", 0), dd.get("size", 0)
    if not rva or not size:
        return {"ok": True, "present": False, "delay_imports": []}
    off = pe.rva_to_offset(rva)
    if off is None:
        return {"ok": False, "error": "delay-import RVA unmapped"}

    out: list[dict[str, Any]] = []
    pos = off
    # IMAGE_DELAYLOAD_DESCRIPTOR is 32 bytes (8 DWORDs)
    while pos + 32 <= len(pe.data) and len(out) < 256:
        attrs, dll_rva, _hmod, _iat, int_rva, _biat, _uiat, _ts = struct.unpack_from("<8I", pe.data, pos)
        if not dll_rva and not int_rva:
            break
        # attrs bit 0 == 1 means RVA-based (modern), 0 means VA-based
        if not (attrs & 1) and dll_rva > pe.image_base:
            dll_rva -= pe.image_base
            if int_rva > pe.image_base:
                int_rva -= pe.image_base
        dll_off = pe.rva_to_offset(dll_rva)
        dll_name = ""
        if dll_off is not None:
            end = pe.data.find(b"\x00", dll_off)
            dll_name = pe.data[dll_off:end if end >= 0 else dll_off + 256].decode("ascii", "replace")
        out.append({"dll": dll_name, "rva_based": bool(attrs & 1), "int_rva": hex(int_rva)})
        pos += 32

    return {"ok": True, "present": bool(out), "count": len(out), "delay_imports": out}


def inspect_pe_overlay(path: str | Path) -> dict[str, Any]:
    """Detect trailing overlay bytes past the last PE section using streaming BinaryView."""
    canon = guard.read_guard(path)
    try:
        pe = PEFile(canon)
    except PeError as exc:
        return {"ok": False, "error": str(exc)}

    max_end = 0
    for sec in pe._sections:
        raw_ptr = int(sec.get("pointer_to_raw_data") or 0)
        raw_sz = int(sec.get("raw_size") or 0)
        if raw_ptr and raw_sz:
            max_end = max(max_end, raw_ptr + raw_sz)

    with BinaryView(canon, use_mmap=False) as bv:
        file_size = bv.size
        if max_end == 0 or file_size <= max_end:
            return {"ok": True, "present": False, "file_size": file_size, "sections_end": max_end, "overlay_size": 0}
        ov_size = file_size - max_end
        head = bv.read_at(max_end, min(64, ov_size))
        h = hashlib.sha256()
        pos = max_end
        while pos < file_size:
            chunk = bv.read_at(pos, min(1024 * 1024, file_size - pos))
            if not chunk:
                break
            h.update(chunk)
            pos += len(chunk)

    magic_hint = "unknown"
    if head.startswith(b"PK\x03\x04"):
        magic_hint = "zip"
    elif head.startswith(b"7z\xbc\xaf\x27\x1c"):
        magic_hint = "7z"
    elif head.startswith(b"MZ"):
        magic_hint = "pe"
    elif head.startswith(b"MSCF"):
        magic_hint = "cab"
    elif head.startswith(b"\x1f\x8b"):
        magic_hint = "gzip"

    return {
        "ok": True,
        "present": True,
        "file_size": file_size,
        "sections_end": max_end,
        "overlay_offset": max_end,
        "overlay_size": ov_size,
        "magic_hint": magic_hint,
        "sha256": h.hexdigest(),
    }
