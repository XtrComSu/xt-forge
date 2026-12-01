"""Symbol extraction and demangling for ELF, Mach-O, and PE binaries.

Demangles Rust v0 (_R...), legacy Rust (_ZN...17h...E), and C++ Itanium.
"""
from __future__ import annotations

import os
import shutil
import struct
import subprocess
from pathlib import Path
from typing import Any


def demangle_symbols(symbols: list[str]) -> list[dict[str, str]]:
    """Demangle a list of symbols, returning {symbol, demangled} rows."""
    if not symbols:
        return []
    # Prefer llvm-cxxfilt, then c++filt
    cmd = None
    for name in ("llvm-cxxfilt", "c++filt"):
        path = shutil.which(name)
        if path:
            cmd = [path]
            break
    if cmd is None:
        # Pure-python fallback: only handle very simple cases
        return [{"symbol": s, "demangled": _simple_demangle(s)} for s in symbols]
    try:
        proc = subprocess.run(cmd, input="\n".join(symbols) + "\n",
                              capture_output=True, text=True, timeout=30)
        lines = proc.stdout.splitlines()
    except Exception:
        return [{"symbol": s, "demangled": _simple_demangle(s)} for s in symbols]
    results = []
    for i, sym in enumerate(symbols):
        dem = lines[i] if i < len(lines) else sym
        dem = dem.strip()
        # If demangler returned the same string, it didn't demangle
        if dem == sym:
            dem2 = _simple_demangle(sym)
            dem = dem2
        results.append({"symbol": sym, "demangled": dem if dem != sym else ""})
    return results


def _simple_demangle(sym: str) -> str:
    # Minimal fallback - return empty to indicate not demangled
    return ""


def _is_mangled(sym: str) -> bool:
    return sym.startswith("_R") or sym.startswith("_Z") or sym.startswith("__Z")


def _is_readable_demangled(sym: str, dem: str) -> bool:
    if not dem or dem == sym:
        return False
    # readable if contains :: or looks like a demangled name
    if "::" in dem:
        return True
    # C++ demangled names often have parens/spaces
    if "(" in dem and not sym.startswith("_R"):
        return True
    # Rust v0 demangled may have :: or <>
    if "<" in dem and "::" in dem:
        return True
    return "::" in dem


def demangle_file(path: str | Path, *, limit: int = 20) -> dict[str, Any]:
    """Extract symbols from a binary file and demangle them."""
    p = Path(path)
    if not p.exists() or not p.is_file():
        return {"ok": False, "error": f"file not found: {path}"}
    try:
        data = p.read_bytes()
    except OSError as exc:
        return {"ok": False, "error": str(exc)}

    symbols = extract_symbols(data, p)
    if not symbols:
        return {"ok": False, "status": "no_symbols",
                "path": str(p),
                "error": "no symbols found (binary may be stripped)",
                "symbols": []}

    # Deduplicate preserving order
    seen = set()
    uniq = []
    for s in symbols:
        if s not in seen:
            seen.add(s)
            uniq.append(s)

    # Prioritize mangled symbols
    mangled = [s for s in uniq if _is_mangled(s)]
    others = [s for s in uniq if not _is_mangled(s)]
    # Try mangled first, then others if we need to fill
    candidates = mangled + others

    demangled_rows: list[dict[str, str]] = []
    # Batch demangle in chunks
    chunk = candidates[: max(limit * 5, 200)]
    dem_results = demangle_symbols(chunk)
    for row in dem_results:
        sym, dem = row["symbol"], row["demangled"]
        if dem and dem != sym and ("::" in dem or _is_mangled(sym)):
            demangled_rows.append({"mangled": sym, "demangled": dem})
        if len(demangled_rows) >= limit:
            break

    # If we didn't find enough readable ones, include any demangled
    if len(demangled_rows) < limit:
        seen_m = {r["mangled"] for r in demangled_rows}
        for row in dem_results:
            sym, dem = row["symbol"], row["demangled"]
            if sym in seen_m:
                continue
            if dem and dem != sym:
                demangled_rows.append({"mangled": sym, "demangled": dem})
                if len(demangled_rows) >= limit:
                    break

    status = "ok" if demangled_rows else "no_readable_symbols"
    return {
        "ok": True,
        "status": status,
        "path": str(p),
        "total_symbols": len(uniq),
        "mangled_symbols": len(mangled),
        "count": len(demangled_rows),
        "symbols": demangled_rows,
    }


def extract_symbols(data: bytes, path: Path) -> list[str]:
    if data[:4] == b"\x7fELF":
        return _extract_elf_symbols(data)
    if data[:2] == b"MZ":
        return _extract_pe_symbols(data)
    if data[:4] in (b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe",
                    b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",
                    b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",
                    b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca"):
        return _extract_macho_symbols(data)
    return []


def _extract_elf_symbols(data: bytes) -> list[str]:
    if len(data) < 16:
        return []
    ei_class = data[4]
    ei_data = data[5]
    if ei_data == 1:
        endian = "<"
    elif ei_data == 2:
        endian = ">"
    else:
        return []
    try:
        if ei_class == 1:  # 32-bit
            if len(data) < 52:
                return []
            e_shoff = struct.unpack_from(endian + "I", data, 32)[0]
            e_shentsize = struct.unpack_from(endian + "H", data, 46)[0]
            e_shnum = struct.unpack_from(endian + "H", data, 48)[0]
            e_shstrndx = struct.unpack_from(endian + "H", data, 50)[0]
        elif ei_class == 2:  # 64-bit
            if len(data) < 64:
                return []
            e_shoff = struct.unpack_from(endian + "Q", data, 40)[0]
            e_shentsize = struct.unpack_from(endian + "H", data, 58)[0]
            e_shnum = struct.unpack_from(endian + "H", data, 60)[0]
            e_shstrndx = struct.unpack_from(endian + "H", data, 62)[0]
        else:
            return []
    except struct.error:
        return []

    def read_sh(i):
        off = e_shoff + i * e_shentsize
        if ei_class == 1:
            if off + 40 > len(data):
                return None
            fields = struct.unpack_from(endian + "IIIIIIIIII", data, off)
            return {"name": fields[0], "type": fields[1], "offset": fields[4], "size": fields[5], "link": fields[6], "entsize": fields[9]}
        else:
            if off + 64 > len(data):
                return None
            fields = struct.unpack_from(endian + "IIQQQQIIQQ", data, off)
            return {"name": fields[0], "type": fields[1], "offset": fields[4], "size": fields[5], "link": fields[6], "entsize": fields[9]}

    sections = [read_sh(i) for i in range(e_shnum)]
    sections = [s for s in sections if s]
    if not sections:
        return []

    # get shstrtab
    shstr = b""
    if 0 <= e_shstrndx < len(sections):
        s = sections[e_shstrndx]
        shstr = data[s["offset"]:s["offset"] + s["size"]]

    def sec_name(s):
        n = s["name"]
        end = shstr.find(b"\x00", n)
        return shstr[n:end if end >= 0 else len(shstr)].decode("ascii", "replace")

    symbols: list[str] = []
    for s in sections:
        stype = s["type"]
        name = sec_name(s)
        if stype not in (2, 11) and name not in (".symtab", ".dynsym"):  # SHT_SYMTAB=2, SHT_DYNSYM=11
            continue
        link = s["link"]
        if link < 0 or link >= len(sections):
            continue
        strsec = sections[link]
        strtab = data[strsec["offset"]:strsec["offset"] + strsec["size"]]
        entsize = s["entsize"]
        if entsize <= 0:
            entsize = 24 if ei_class == 2 else 16
        count = s["size"] // entsize
        for j in range(count):
            eoff = s["offset"] + j * entsize
            if ei_class == 1:
                if eoff + 16 > len(data):
                    break
                st_name = struct.unpack_from(endian + "I", data, eoff)[0]
            else:
                if eoff + 24 > len(data):
                    break
                st_name = struct.unpack_from(endian + "I", data, eoff)[0]
            if st_name <= 0 or st_name >= len(strtab):
                continue
            end = strtab.find(b"\x00", st_name)
            sym = strtab[st_name:end if end >= 0 else len(strtab)].decode("utf-8", "replace")
            if sym:
                symbols.append(sym)
    return symbols


def _extract_pe_symbols(data: bytes) -> list[str]:
    if len(data) < 64 or data[:2] != b"MZ":
        return []
    try:
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
            return []
        coff = e_lfanew + 4
        num_sections, _, _, ptr_sym, num_syms, opt_size, _ = struct.unpack_from("<HHIIIHH", data, coff)
    except Exception:
        return []
    symbols: list[str] = []
    if ptr_sym and num_syms and ptr_sym + num_syms * 18 <= len(data):
        strtab_off = ptr_sym + num_syms * 18
        strtab = b""
        if strtab_off + 4 <= len(data):
            strtab_size = struct.unpack_from("<I", data, strtab_off)[0]
            strtab = data[strtab_off:strtab_off + strtab_size]
        for i in range(num_syms):
            off = ptr_sym + i * 18
            if off + 18 > len(data):
                break
            name_raw = data[off:off + 8]
            aux_count = data[off + 17]
            if name_raw[:4] == b"\x00\x00\x00\x00":
                str_off = struct.unpack_from("<I", name_raw, 4)[0]
                if str_off < len(strtab):
                    end = strtab.find(b"\x00", str_off)
                    name = strtab[str_off:end if end >= 0 else len(strtab)].decode("utf-8", "replace")
                else:
                    name = ""
            else:
                nul = name_raw.find(b"\x00")
                name = name_raw[:nul if nul >= 0 else 8].decode("utf-8", "replace")
            if name:
                symbols.append(name)
            i += aux_count  # skip aux - but we're in a for loop; handle manually
    # Handle aux skipping properly
    if ptr_sym and num_syms:
        symbols = []
        i = 0
        while i < num_syms:
            off = ptr_sym + i * 18
            if off + 18 > len(data):
                break
            name_raw = data[off:off + 8]
            aux_count = data[off + 17]
            if name_raw[:4] == b"\x00\x00\x00\x00":
                str_off = struct.unpack_from("<I", name_raw, 4)[0]
                strtab_off = ptr_sym + num_syms * 18
                if strtab_off + 4 <= len(data):
                    strtab_size = struct.unpack_from("<I", data, strtab_off)[0]
                    strtab = data[strtab_off:strtab_off + strtab_size]
                    if str_off < len(strtab):
                        end = strtab.find(b"\x00", str_off)
                        name = strtab[str_off:end if end >= 0 else len(strtab)].decode("utf-8", "replace")
                    else:
                        name = ""
                else:
                    name = ""
            else:
                nul = name_raw.find(b"\x00")
                name = name_raw[:nul if nul >= 0 else 8].decode("utf-8", "replace")
            if name:
                symbols.append(name)
            i += 1 + aux_count
    return symbols


def _extract_macho_symbols(data: bytes) -> list[str]:
    # Minimal Mach-O symbol table extraction
    if len(data) < 32:
        return []
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic in (0xFEEDFACF, 0xFEEDFACE, 0xCAFEBABE, 0xCAFEBABF):
        endian = "<"
    elif magic in (0xCFFAEDFE, 0xCEFAEDFE, 0xBEBAFECA, 0xBFBAFECA):
        endian = ">"
    else:
        return []
    is_64 = magic in (0xFEEDFACF, 0xCFFAEDFE, 0xCAFEBABF, 0xBFBAFECA)
    is_fat = magic in (0xCAFEBABE, 0xBEBAFECA, 0xCAFEBABF, 0xBFBAFECA)
    if is_fat:
        # just handle first arch for simplicity
        if len(data) < 8:
            return []
        nfat = struct.unpack_from(">I", data, 4)[0]
        if nfat < 1:
            return []
        # fat_arch / fat_arch_64
        arch_size = 32 if magic in (0xCAFEBABF, 0xBFBAFECA) else 20
        off = 8
        if off + arch_size > len(data):
            return []
        if arch_size == 20:
            _, _, offset, _, _ = struct.unpack_from(">IIIII", data, off)
        else:
            _, _, offset, _, _, _ = struct.unpack_from(">QQQII", data, off)
        return _extract_macho_symbols(data[offset:])
    header_size = 32 if is_64 else 28
    if len(data) < header_size:
        return []
    ncmds = struct.unpack_from(endian + "I", data, 16)[0]
    cmd_off = header_size
    symbols: list[str] = []
    for _ in range(ncmds):
        if cmd_off + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from(endian + "II", data, cmd_off)
        if cmdsize < 8:
            break
        if cmd == 2:  # LC_SYMTAB
            if cmd_off + 24 <= len(data):
                symoff, nsyms, stroff, strsize = struct.unpack_from(endian + "IIII", data, cmd_off + 8)
                strtab = data[stroff:stroff + strsize]
                sym_size = 16 if is_64 else 12
                for i in range(nsyms):
                    so = symoff + i * sym_size
                    if so + sym_size > len(data):
                        break
                    n_strx = struct.unpack_from(endian + "I", data, so)[0]
                    if n_strx == 0 or n_strx >= len(strtab):
                        continue
                    end = strtab.find(b"\x00", n_strx)
                    name = strtab[n_strx:end if end >= 0 else len(strtab)].decode("utf-8", "replace")
                    if name.startswith("_"):
                        # Mach-O symbols often have leading underscore; keep as-is for demangler
                        symbols.append(name)
                    elif name:
                        symbols.append(name)
        cmd_off += cmdsize
    return symbols
