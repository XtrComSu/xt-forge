"""Deep Windows PE/PE+ loader (`re pe-deep`) backed by `BinaryView`.

Extracts `.pdata` (`RUNTIME_FUNCTION` + `UNWIND_INFO` SEH/FH4 flags),
Delay-Load IATs, `GuardCF` control-flow guard metadata, `CV_INFO_PDB70`
GUID+Age for `msdl` symbol lookup, and MSVC RTTI `CompleteObjectLocator` hits.
"""
from __future__ import annotations

import struct
from pathlib import Path
from typing import Any

from .binview import BinaryView

IMAGE_DIRECTORY_ENTRY_EXPORT = 0
IMAGE_DIRECTORY_ENTRY_IMPORT = 1
IMAGE_DIRECTORY_ENTRY_EXCEPTION = 3
IMAGE_DIRECTORY_ENTRY_DEBUG = 6
IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG = 10
IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT = 13


def _rva_to_off(rva: int, sections: list[dict[str, Any]]) -> int | None:
    for sec in sections:
        va = sec["va"]
        span = max(sec["vsize"], sec["raw_size"])
        if va <= rva < va + span:
            off_in = rva - va
            if off_in < sec["raw_size"]:
                return sec["raw_ptr"] + off_in
    return None


def inspect_pe_deep(path: str | Path, *, func_limit: int = 200, rtti_limit: int = 64) -> dict[str, Any]:
    """Deep PE/PE+ inspection using streaming `BinaryView`."""
    with BinaryView(path) as bv:
        dos = bv.read_at(0, 64)
        if len(dos) < 64 or dos[:2] != b"MZ":
            return {"ok": False, "error": "not_a_pe_binary"}
        pe_off = struct.unpack_from("<I", dos, 60)[0]
        coff = bv.read_at(pe_off, 24)
        if len(coff) < 24 or coff[:4] != b"PE\x00\x00":
            return {"ok": False, "error": "invalid_pe_signature"}

        machine, nsects, _timedate, _symptr, _nsyms, opt_sz, chars = struct.unpack_from("<HHIIIHH", coff, 4)
        opt = bv.read_at(pe_off + 24, min(opt_sz, 512))
        if len(opt) < 24:
            return {"ok": False, "error": "truncated_optional_header"}
        magic = struct.unpack_from("<H", opt, 0)[0]
        is_pe64 = magic == 0x20B
        if magic not in (0x10B, 0x20B):
            return {"ok": False, "error": f"unsupported_pe_magic: {hex(magic)}"}

        image_base = struct.unpack_from("<Q", opt, 24)[0] if is_pe64 else struct.unpack_from("<I", opt, 28)[0]
        dd_off = 112 if is_pe64 else 96
        num_dd = struct.unpack_from("<I", opt, dd_off - 4)[0] if len(opt) >= dd_off else 0
        data_dirs: list[tuple[int, int]] = []
        for i in range(min(num_dd, 16)):
            pos = dd_off + i * 8
            if pos + 8 <= len(opt):
                data_dirs.append(struct.unpack_from("<II", opt, pos))
            else:
                data_dirs.append((0, 0))

        sec_off = pe_off + 24 + opt_sz
        sections: list[dict[str, Any]] = []
        for i in range(min(nsects, 128)):
            sb = bv.read_at(sec_off + i * 40, 40)
            if len(sb) < 40:
                break
            name = sb[:8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
            vsize, va, raw_size, raw_ptr, _rel, _ln, _nrel, _nln, s_chars = struct.unpack_from("<6IHH I", sb, 8)
            sections.append({
                "name": name,
                "va": va,
                "vsize": vsize,
                "raw_size": raw_size,
                "raw_ptr": raw_ptr,
                "characteristics": hex(s_chars),
            })

        # 1. .pdata RUNTIME_FUNCTION + UNWIND_INFO
        pdata_funcs: list[dict[str, Any]] = []
        total_pdata = 0
        if len(data_dirs) > IMAGE_DIRECTORY_ENTRY_EXCEPTION:
            ex_rva, ex_sz = data_dirs[IMAGE_DIRECTORY_ENTRY_EXCEPTION]
            ex_off = _rva_to_off(ex_rva, sections)
            if ex_off is not None and ex_sz >= 12:
                total_pdata = ex_sz // 12
                to_read = min(total_pdata, func_limit)
                raw_pd = bv.read_at(ex_off, to_read * 12)
                for i in range(len(raw_pd) // 12):
                    beg, end, unwind_rva = struct.unpack_from("<III", raw_pd, i * 12)
                    entry: dict[str, Any] = {
                        "begin_rva": hex(beg),
                        "end_rva": hex(end),
                        "size": max(0, end - beg),
                        "unwind_rva": hex(unwind_rva),
                    }
                    u_off = _rva_to_off(unwind_rva, sections)
                    if u_off is not None:
                        ub = bv.read_at(u_off, 4)
                        if len(ub) == 4:
                            ver_flags, prolog_sz, cnt_codes, _fr = ub
                            entry["unwind_flags"] = (ver_flags >> 3) & 0x1F
                            entry["prolog_size"] = prolog_sz
                            entry["unwind_codes"] = cnt_codes
                    pdata_funcs.append(entry)

        # 2. Delay-Load Imports
        delay_imports: list[str] = []
        if len(data_dirs) > IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT:
            dl_rva, dl_sz = data_dirs[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT]
            dl_off = _rva_to_off(dl_rva, sections)
            if dl_off is not None and dl_sz >= 32:
                for i in range(64):
                    ent = bv.read_at(dl_off + i * 32, 32)
                    if len(ent) < 32 or ent == b"\x00" * 32:
                        break
                    name_rva = struct.unpack_from("<I", ent, 4)[0]
                    n_off = _rva_to_off(name_rva, sections)
                    if n_off is not None:
                        delay_imports.append(bv.read_cstr(n_off, 256))

        # 3. Debug Directory CV_INFO_PDB70
        pdb_info: dict[str, Any] | None = None
        if len(data_dirs) > IMAGE_DIRECTORY_ENTRY_DEBUG:
            dbg_rva, dbg_sz = data_dirs[IMAGE_DIRECTORY_ENTRY_DEBUG]
            dbg_off = _rva_to_off(dbg_rva, sections)
            if dbg_off is not None and dbg_sz >= 28:
                for i in range(min(dbg_sz // 28, 16)):
                    ent = bv.read_at(dbg_off + i * 28, 28)
                    if len(ent) < 28:
                        break
                    dbg_type, sz_data, _addr_raw, ptr_raw = struct.unpack_from("<4I", ent, 12)
                    if dbg_type == 2 and sz_data >= 24 and ptr_raw > 0:  # IMAGE_DEBUG_TYPE_CODEVIEW
                        cv = bv.read_at(ptr_raw, min(sz_data, 512))
                        if cv[:4] == b"RSDS" and len(cv) >= 24:
                            d1, d2, d3 = struct.unpack_from("<IHH", cv, 4)
                            d4 = cv[12:20]
                            age = struct.unpack_from("<I", cv, 20)[0]
                            pdb_name = cv[24:].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                            guid = f"{d1:08X}{d2:04X}{d3:04X}{d4.hex().upper()}"
                            pdb_info = {"guid": guid, "age": age, "guid_age": f"{guid}{age:x}", "pdb": pdb_name}
                            break

        # 4. GuardCF from Load Config
        guard_cf: dict[str, Any] | None = None
        if len(data_dirs) > IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG:
            lc_rva, lc_sz = data_dirs[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG]
            lc_off = _rva_to_off(lc_rva, sections)
            if lc_off is not None and lc_sz >= (160 if is_pe64 else 96):
                lcb = bv.read_at(lc_off, 160 if is_pe64 else 96)
                if is_pe64 and len(lcb) >= 152:
                    cf_check, cf_dispatch, cf_table, cf_cnt, guard_flags = struct.unpack_from("<QQQQI", lcb, 112)
                    guard_cf = {
                        "guard_flags": hex(guard_flags),
                        "cf_check_va": hex(cf_check),
                        "cf_dispatch_va": hex(cf_dispatch),
                        "cf_function_count": cf_cnt,
                    }

        # 5. MSVC RTTI TypeDescriptor scan (`.?AV...@@` in .rdata / .data)
        rtti_classes: list[str] = []
        for sec in sections:
            if sec["name"] in (".rdata", ".data") and sec["raw_size"] > 0:
                chunk = bv.read_at(sec["raw_ptr"], min(sec["raw_size"], 4 * 1024 * 1024))
                pos = 0
                while len(rtti_classes) < rtti_limit:
                    idx = chunk.find(b".?AV", pos)
                    if idx == -1:
                        break
                    end = chunk.find(b"\x00", idx, idx + 256)
                    if end != -1:
                        name = chunk[idx:end].decode("ascii", errors="replace")
                        if name not in rtti_classes:
                            rtti_classes.append(name)
                    pos = idx + 4

        return {
            "ok": True,
            "format": "pe64" if is_pe64 else "pe32",
            "machine": hex(machine),
            "characteristics": hex(chars),
            "image_base": hex(image_base),
            "sections": sections,
            "pdata_total": total_pdata,
            "pdata_functions": pdata_funcs,
            "delay_imports": delay_imports,
            "pdb_info": pdb_info,
            "guard_cf": guard_cf,
            "rtti_classes": rtti_classes,
        }
