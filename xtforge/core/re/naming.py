"""Function naming merge with resolver order.

Order: symtab/exports first, then PDB, then DWARF, then Go pclntab,
then Rust v0, then Swift, then RTTI, then the signatures table.
"""
from __future__ import annotations

import struct
from pathlib import Path
from typing import Any

from .demangle import demangle_symbols, _is_mangled

# Sources we can resolve in Python today.
IMPLEMENTED = {"symtab", "exports", "pdb", "rust_demangle"}
# Sources in the required order that are not yet implemented here.
MISSING = ["dwarf", "go_pclntab", "swift", "rtti", "signatures"]

RESOLVER_ORDER = [
    "symtab/exports", "pdb", "dwarf", "go_pclntab",
    "rust_v0", "swift", "rtti", "signatures",
]


def enrich_functions(result: dict[str, Any], path: str | Path) -> dict[str, Any]:
    """Post-process a sysimage functions result with naming merge metadata."""
    if not isinstance(result, dict):
        return result
    result["resolver_order"] = RESOLVER_ORDER
    result["naming_sources_implemented"] = [s for s in RESOLVER_ORDER
                                            if _source_implemented(s)]
    result["naming_sources_missing"] = [s for s in RESOLVER_ORDER
                                        if not _source_implemented(s)]
    if not result.get("ok"):
        return result
    try:
        p = Path(path)
        if p.stat().st_size > 128 * 1024 * 1024:
            _normalize_sources(result)
            return result
        data = p.read_bytes()
    except Exception:
        return result
    sym_map = _symbol_map(data)
    if not sym_map:
        # still normalize source fields
        _normalize_sources(result)
        return result

    # Collect names to demangle
    to_demangle: list[str] = []
    demangle_targets: list[tuple[dict, str]] = []  # (fn_dict, mangled_name)

    for image in result.get("images") or []:
        for fn in image.get("functions") or []:
            name = fn.get("name")
            addr = fn.get("address")
            if name:
                # Existing name - ensure source is reported
                if not fn.get("name_source") and fn.get("source"):
                    fn["name_source"] = fn["source"]
                # Try demangle if mangled
                if _is_mangled(name) and "::" not in name:
                    to_demangle.append(name)
                    demangle_targets.append((fn, name))
                continue
            # Unnamed - try symtab/exports
            if addr is not None and addr in sym_map:
                sym_name, sym_source = sym_map[addr]
                fn["name"] = sym_name
                fn["name_source"] = sym_source
                fn["source"] = sym_source
                if _is_mangled(sym_name):
                    to_demangle.append(sym_name)
                    demangle_targets.append((fn, sym_name))

    if to_demangle:
        demangled = demangle_symbols(to_demangle)
        demap = {r["symbol"]: r["demangled"] for r in demangled if r.get("demangled")}
        for fn, mangled in demangle_targets:
            dem = demap.get(mangled)
            if dem and dem != mangled:
                fn["demangled_name"] = dem
                # If the name itself is mangled, provide readable name too
                if fn.get("name") == mangled:
                    fn["display_name"] = dem
                fn["name_demangled"] = True

    _normalize_sources(result)
    return result


def _source_implemented(source: str) -> bool:
    if source == "symtab/exports":
        return True
    if source == "pdb":
        return True
    if source == "rust_v0":
        return True
    return False


def _normalize_sources(result: dict[str, Any]) -> None:
    for image in result.get("images") or []:
        for fn in image.get("functions") or []:
            if fn.get("name") and not fn.get("name_source"):
                src = fn.get("source")
                if src:
                    fn["name_source"] = src


def _symbol_map(data: bytes) -> dict[int, tuple[str, str]]:
    if data[:4] == b"\x7fELF":
        return _elf_symbol_map(data)
    if data[:2] == b"MZ":
        return _pe_symbol_map(data)
    return {}


def _elf_symbol_map(data: bytes) -> dict[int, tuple[str, str]]:
    if len(data) < 16:
        return {}
    ei_class = data[4]
    ei_data = data[5]
    endian = "<" if ei_data == 1 else ">" if ei_data == 2 else None
    if not endian:
        return {}
    try:
        if ei_class == 1:
            if len(data) < 52:
                return {}
            e_shoff = struct.unpack_from(endian + "I", data, 32)[0]
            e_shentsize = struct.unpack_from(endian + "H", data, 46)[0]
            e_shnum = struct.unpack_from(endian + "H", data, 48)[0]
            e_shstrndx = struct.unpack_from(endian + "H", data, 50)[0]
        elif ei_class == 2:
            if len(data) < 64:
                return {}
            e_shoff = struct.unpack_from(endian + "Q", data, 40)[0]
            e_shentsize = struct.unpack_from(endian + "H", data, 58)[0]
            e_shnum = struct.unpack_from(endian + "H", data, 60)[0]
            e_shstrndx = struct.unpack_from(endian + "H", data, 62)[0]
        else:
            return {}
    except struct.error:
        return {}

    def read_sh(i):
        off = e_shoff + i * e_shentsize
        if ei_class == 1:
            if off + 40 > len(data):
                return None
            f = struct.unpack_from(endian + "IIIIIIIIII", data, off)
            return {"name": f[0], "type": f[1], "flags": f[2], "addr": f[3], "offset": f[4], "size": f[5], "link": f[6], "entsize": f[9]}
        else:
            if off + 64 > len(data):
                return None
            f = struct.unpack_from(endian + "IIQQQQIIQQ", data, off)
            return {"name": f[0], "type": f[1], "flags": f[2], "addr": f[3], "offset": f[4], "size": f[5], "link": f[6], "entsize": f[9]}

    sections = [read_sh(i) for i in range(e_shnum)]
    sections = [s for s in sections if s]
    shstr = b""
    if 0 <= e_shstrndx < len(sections):
        s = sections[e_shstrndx]
        shstr = data[s["offset"]:s["offset"] + s["size"]]

    def sec_name(s):
        n = s["name"]
        end = shstr.find(b"\x00", n)
        return shstr[n:end if end >= 0 else len(shstr)].decode("ascii", "replace")

    out: dict[int, tuple[str, str]] = {}
    for s in sections:
        if s["type"] not in (2, 11) and sec_name(s) not in (".symtab", ".dynsym"):
            continue
        is_dyn = s["type"] == 11 or sec_name(s) == ".dynsym"
        link = s["link"]
        if link < 0 or link >= len(sections):
            continue
        strsec = sections[link]
        strtab = data[strsec["offset"]:strsec["offset"] + strsec["size"]]
        entsize = s["entsize"] or (24 if ei_class == 2 else 16)
        count = s["size"] // entsize
        for j in range(count):
            eoff = s["offset"] + j * entsize
            if ei_class == 1:
                if eoff + 16 > len(data):
                    break
                st_name, st_value, st_size, st_info, st_other, st_shndx = struct.unpack_from(endian + "IIIBBH", data, eoff)
            else:
                if eoff + 24 > len(data):
                    break
                st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from(endian + "IBBHQQ", data, eoff)
            if st_name <= 0 or st_name >= len(strtab) or st_value == 0:
                continue
            st_type = st_info & 0xf
            if st_type not in (1, 2, 0):  # STT_OBJECT, STT_FUNC, STT_NOTYPE
                continue
            if st_shndx == 0:  # SHN_UNDEF
                continue
            end = strtab.find(b"\x00", st_name)
            name = strtab[st_name:end if end >= 0 else len(strtab)].decode("utf-8", "replace")
            if not name:
                continue
            source = "exports" if is_dyn else "symtab"
            # Don't overwrite symtab with dynsym
            if st_value not in out or (out[st_value][1] != "symtab" and source == "symtab"):
                out[st_value] = (name, source)
    return out


def _pe_symbol_map(data: bytes) -> dict[int, tuple[str, str]]:
    # Minimal PE export map
    if len(data) < 64 or data[:2] != b"MZ":
        return {}
    try:
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
            return {}
        coff = e_lfanew + 4
        num_sections, _, _, _, _, opt_size, _ = struct.unpack_from("<HHIIIHH", data, coff)
        opt_off = coff + 20
        magic = struct.unpack_from("<H", data, opt_off)[0]
        if magic == 0x20B:
            image_base = struct.unpack_from("<Q", data, opt_off + 24)[0]
            dd_off = opt_off + 112
        elif magic == 0x10B:
            image_base = struct.unpack_from("<I", data, opt_off + 28)[0]
            dd_off = opt_off + 96
        else:
            return {}
        num_dd = struct.unpack_from("<I", data, opt_off + (108 if magic == 0x20B else 92))[0]
        if num_dd < 1:
            return {}
        exp_rva, exp_size = struct.unpack_from("<II", data, dd_off)[0:2]
        if not exp_rva:
            return {}
        # parse sections for rva->off
        sec_off = opt_off + opt_size
        sections = []
        for i in range(num_sections):
            so = sec_off + i * 40
            if so + 40 > len(data):
                break
            vsize, vaddr, rawsz, rawptr = struct.unpack_from("<IIII", data, so + 8)
            sections.append((vaddr, max(vsize, rawsz), rawptr, rawsz))

        def rva_to_off(rva):
            for va, vs, rp, rs in sections:
                if va <= rva < va + vs and (rva - va) < rs:
                    return rp + (rva - va)
            return None

        off = rva_to_off(exp_rva)
        if off is None or off + 40 > len(data):
            return {}
        _, _, _, _, _, _, num_funcs, num_names, funcs_rva, names_rva, ords_rva = struct.unpack_from("<IIHHIIIIIII", data, off)
        funcs_off = rva_to_off(funcs_rva)
        names_off = rva_to_off(names_rva)
        ords_off = rva_to_off(ords_rva)
        if funcs_off is None:
            return {}
        funcs = []
        for i in range(min(num_funcs, 8192)):
            fo = funcs_off + i * 4
            if fo + 4 > len(data):
                break
            funcs.append(struct.unpack_from("<I", data, fo)[0])
        out: dict[int, tuple[str, str]] = {}
        if names_off is not None and ords_off is not None:
            for i in range(min(num_names, 8192)):
                no = names_off + i * 4
                oo = ords_off + i * 2
                if no + 4 > len(data) or oo + 2 > len(data):
                    break
                n_rva = struct.unpack_from("<I", data, no)[0]
                ord_idx = struct.unpack_from("<H", data, oo)[0]
                n_off = rva_to_off(n_rva)
                if n_off is None:
                    continue
                end = data.find(b"\x00", n_off)
                name = data[n_off:end if end >= 0 else len(data)].decode("utf-8", "replace")
                if ord_idx < len(funcs):
                    addr = image_base + funcs[ord_idx]
                    out[addr] = (name, "exports")
                    # also store RVA form
                    out[funcs[ord_idx]] = (name, "exports")
        return out
    except Exception:
        return {}
