"""Deep Mach-O64 loader (`re macho-deep`) backed by `BinaryView`.

Decodes `LC_FUNCTION_STARTS` (ULEB128 deltas), `__unwind_info` compact unwind
headers, `LC_DYLD_CHAINED_FIXUPS` / `LC_DYLD_INFO_ONLY`, `__stubs`/`__auth_stubs`,
and ObjC/CFString section inventories without loading the binary into RAM.
"""
from __future__ import annotations

import re
import struct
from pathlib import Path
from typing import Any

from .binview import BinaryView

MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA

LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2
LC_DYSYMTAB = 0xB
LC_LOAD_DYLIB = 0xC
LC_DYLD_INFO = 0x22
LC_DYLD_INFO_ONLY = 0x80000022
LC_FUNCTION_STARTS = 0x26
LC_DYLD_EXPORTS_TRIE = 0x80000033
LC_DYLD_CHAINED_FIXUPS = 0x80000034
LC_CODE_SIGNATURE = 0x1D

CSMAGIC_SUPERBLOB = 0xFADE0CC0
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSMAGIC_ENTITLEMENTS = 0xFADE7171
CSSLOT_ENTITLEMENTS = 5
CS_RUNTIME = 0x00010000

S_ATTR_PURE_INSTRUCTIONS = 0x80000000
S_ZEROFILL = 0x1


def _read_uleb128(buf: bytes, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    n = len(buf)
    while pos < n:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            break
        shift += 7
    return val, pos


def _slice_offset(bv: BinaryView, arch: str = "") -> tuple[int, int]:
    hdr = bv.read_at(0, 8)
    if len(hdr) < 8:
        return 0, bv.size
    magic_be = struct.unpack_from(">I", hdr, 0)[0]
    if magic_be not in (FAT_MAGIC, FAT_CIGAM):
        return 0, bv.size
    nfat = struct.unpack_from(">I", hdr, 4)[0]
    want = {"arm64": 0x0100000C, "x86_64": 0x01000007}.get(arch.lower())
    chosen = (0, bv.size)
    for i in range(min(nfat, 32)):
        ent = bv.read_at(8 + i * 20, 20)
        if len(ent) < 20:
            break
        cputype, _sub, off, sz, _align = struct.unpack_from(">5I", ent, 0)
        if i == 0:
            chosen = (off, sz)
        if want is not None and cputype == want:
            return off, sz
    return chosen


def inspect_macho_deep(path: str | Path, *, arch: str = "", func_limit: int = 200) -> dict[str, Any]:
    """Deep Mach-O64 inspection via streaming `BinaryView`."""
    with BinaryView(path) as bv:
        base_off, _slice_sz = _slice_offset(bv, arch=arch)
        hdr = bv.read_at(base_off, 32)
        if len(hdr) < 32:
            return {"ok": False, "error": "truncated_macho_header"}
        magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, _res = struct.unpack_from(
            "<8I", hdr, 0
        )
        if magic != MH_MAGIC_64:
            return {"ok": False, "error": f"expected MH_MAGIC_64 (0xFEEDFACF), got {hex(magic)}"}

        segments: list[dict[str, Any]] = []
        sections: list[dict[str, Any]] = []
        stub_ranges: list[tuple[int, int]] = []
        dylibs: list[str] = []
        func_starts_cmd: tuple[int, int] | None = None
        chained_fixups_cmd: tuple[int, int] | None = None
        dyld_info: dict[str, int] | None = None
        unwind_sec: dict[str, Any] | None = None
        objc_counts: dict[str, int] = {}
        text_vmaddr = 0

        off = base_off + 32
        for _ in range(min(ncmds, 4096)):
            lc = bv.read_at(off, 8)
            if len(lc) < 8:
                break
            cmd, cmdsize = struct.unpack_from("<II", lc, 0)
            if cmdsize < 8:
                break
            body = bv.read_at(off, min(cmdsize, 4096))

            if cmd == LC_SEGMENT_64 and len(body) >= 72:
                segname = body[8:24].split(b"\x00", 1)[0].decode("ascii", errors="replace")
                vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, segflags = struct.unpack_from(
                    "<QQQQIIII", body, 24
                )
                if segname == "__TEXT":
                    text_vmaddr = vmaddr
                segments.append({
                    "name": segname,
                    "vmaddr": hex(vmaddr),
                    "vmsize": vmsize,
                    "fileoff": fileoff,
                    "filesize": filesize,
                    "initprot": initprot,
                    "maxprot": maxprot,
                    "nsects": nsects,
                })
                sec_off = off + 72
                for _s in range(min(nsects, 512)):
                    sb = bv.read_at(sec_off, 80)
                    if len(sb) < 80:
                        break
                    sectname = sb[0:16].split(b"\x00", 1)[0].decode("ascii", errors="replace")
                    s_seg = sb[16:32].split(b"\x00", 1)[0].decode("ascii", errors="replace")
                    s_addr, s_size, s_offset, _align, _reloff, _nreloc, s_flags = struct.unpack_from(
                        "<QQIIIII", sb, 32
                    )
                    sections.append({
                        "segment": s_seg,
                        "section": sectname,
                        "addr": hex(s_addr),
                        "size": s_size,
                        "offset": s_offset,
                        "pure_instructions": bool(s_flags & S_ATTR_PURE_INSTRUCTIONS),
                        "zerofill": (s_flags & 0xFF) == S_ZEROFILL,
                    })
                    if sectname in ("__stubs", "__auth_stubs"):
                        stub_ranges.append((s_addr, s_addr + s_size))
                    if sectname == "__unwind_info" and s_size >= 28:
                        uh = bv.read_at(base_off + s_offset, 28)
                        if len(uh) >= 28:
                            u_ver, u_ce_off, u_ce_cnt, u_pa_off, u_pa_cnt, u_idx_off, u_idx_cnt = struct.unpack_from(
                                "<7I", uh, 0
                            )
                            unwind_sec = {
                                "version": u_ver,
                                "common_encodings": u_ce_cnt,
                                "personalities": u_pa_cnt,
                                "page_indices": u_idx_cnt,
                            }
                    if sectname in ("__objc_classlist", "__objc_selrefs", "__cfstring"):
                        stride = 8 if sectname != "__cfstring" else 32
                        objc_counts[sectname] = s_size // stride
                    sec_off += 80

            elif cmd == LC_LOAD_DYLIB and len(body) >= 24:
                str_off = struct.unpack_from("<I", body, 8)[0]
                if str_off < cmdsize:
                    dylibs.append(bv.read_cstr(off + str_off, 512))
            elif cmd == LC_FUNCTION_STARTS and len(body) >= 16:
                d_off, d_sz = struct.unpack_from("<II", body, 8)
                func_starts_cmd = (d_off, d_sz)
            elif cmd == LC_DYLD_CHAINED_FIXUPS and len(body) >= 16:
                d_off, d_sz = struct.unpack_from("<II", body, 8)
                chained_fixups_cmd = (d_off, d_sz)
            elif cmd in (LC_DYLD_INFO, LC_DYLD_INFO_ONLY) and len(body) >= 48:
                r_off, r_sz, b_off, b_sz, wb_off, wb_sz, lb_off, lb_sz, ex_off, ex_sz = struct.unpack_from(
                    "<10I", body, 8
                )
                dyld_info = {
                    "rebase_size": r_sz,
                    "bind_size": b_sz,
                    "weak_bind_size": wb_sz,
                    "lazy_bind_size": lb_sz,
                    "export_size": ex_sz,
                }

            off += cmdsize

        functions: list[dict[str, Any]] = []
        total_functions = 0
        if func_starts_cmd is not None:
            fs_off, fs_sz = func_starts_cmd
            raw_fs = bv.read_at(base_off + fs_off, min(fs_sz, 16 * 1024 * 1024))
            pos = 0
            cur_va = text_vmaddr
            prev_va: int | None = None
            while pos < len(raw_fs):
                delta, pos = _read_uleb128(raw_fs, pos)
                if delta == 0:
                    break
                cur_va += delta
                total_functions += 1
                if prev_va is not None and len(functions) < func_limit:
                    functions[-1]["size"] = cur_va - prev_va
                if len(functions) < func_limit:
                    kind = "stub" if any(s0 <= cur_va < s1 for s0, s1 in stub_ranges) else "function"
                    functions.append({"addr": hex(cur_va), "size": 0, "kind": kind})
                prev_va = cur_va

        chained_info: dict[str, Any] | None = None
        if chained_fixups_cmd is not None:
            cf_off, cf_sz = chained_fixups_cmd
            cfh = bv.read_at(base_off + cf_off, 28)
            if len(cfh) >= 28:
                cf_ver, starts_off, imports_off, syms_off, imports_cnt, imports_fmt, syms_fmt = struct.unpack_from(
                    "<7I", cfh, 0
                )
                chained_info = {
                    "version": cf_ver,
                    "size": cf_sz,
                    "imports_count": imports_cnt,
                    "imports_format": imports_fmt,
                    "symbols_format": syms_fmt,
                }

        return {
            "ok": True,
            "format": "macho64",
            "cputype": hex(cputype),
            "filetype": filetype,
            "text_vmaddr": hex(text_vmaddr),
            "segments": segments,
            "sections_count": len(sections),
            "sections": sections[:64],
            "dylibs": dylibs,
            "total_functions": total_functions,
            "function_starts_count": total_functions,  # alias some callers expect
            "functions": functions,
            "unwind_info": unwind_sec,
            "chained_fixups": chained_info,
            "dyld_info": dyld_info,
            "objc_counts": objc_counts,
        }


_LEA_RIP = re.compile(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]")


def _find_prologue_backwards(code_buf: bytes, xref_rel_off: int, seg_vaddr: int, max_back: int = 8192) -> int | None:
    """Walk backwards from an xref instruction offset to the enclosing x86-64 prologue.

    Mirrors `sober_re._find_prologue_backwards`; duplicated locally so this module
    (which `sober_re.resolve_string_anchors` imports from) stays import-cycle-free.
    """
    start_search = max(0, xref_rel_off - max_back)
    window = code_buf[start_search:xref_rel_off]
    best_off: int | None = None
    for m in re.finditer(rb"(?:\xf3\x0f\x1e\xfa)?\x55(?:\x48\x89\xe5|\x41\x57|\x41\x56|\x41\x55|\x41\x54|\x53)", window):
        cand = m.start()
        if cand == 0 or window[cand - 1] in (0xC3, 0xCC, 0x90, 0x00, 0x66, 0x2E):
            best_off = start_search + cand
    if best_off is not None:
        return seg_vaddr + best_off
    return None


def resolve_macho_anchors(path: str | Path, anchors: list[str], *,
                          max_back_bytes: int = 16384) -> dict[str, Any]:
    """Resolve functions in a Mach-O64 via string anchors -> RIP-relative xrefs -> prologue scan.

    Same approach as the ELF path in `sober_re.resolve_string_anchors`: find each
    anchor string's VA across every section, find RIP-relative `lea` sites that
    target that VA, then walk backwards from the `lea` to the enclosing prologue.
    """
    with BinaryView(path) as bv:
        base_off, _slice_sz = _slice_offset(bv)
        hdr = bv.read_at(base_off, 32)
        if len(hdr) < 32:
            return {"ok": False, "error": "truncated_macho_header"}
        magic, _cpu, _cpusub, _ftype, ncmds, _sizeofcmds, _flags, _res = struct.unpack_from(
            "<8I", hdr, 0)
        if magic != MH_MAGIC_64:
            return {"ok": False, "error": f"expected MH_MAGIC_64 (0xFEEDFACF), got {hex(magic)}"}

        text_sections: list[dict[str, Any]] = []
        all_sections: list[tuple[int, bytes]] = []

        off = base_off + 32
        for _ in range(min(ncmds, 4096)):
            lc = bv.read_at(off, 8)
            if len(lc) < 8:
                break
            cmd, cmdsize = struct.unpack_from("<II", lc, 0)
            if cmdsize < 8:
                break
            if cmd == LC_SEGMENT_64:
                body = bv.read_at(off, min(cmdsize, 4096))
                if len(body) >= 72:
                    _vmaddr, _vmsize, _fileoff, _filesize, _maxprot, _initprot, nsects, _segflags = \
                        struct.unpack_from("<QQQQIIII", body, 24)
                    sec_off = off + 72
                    for _s in range(min(nsects, 512)):
                        sb = bv.read_at(sec_off, 80)
                        if len(sb) < 80:
                            break
                        s_addr, s_size, s_offset, _align, _reloff, _nreloc, s_flags = struct.unpack_from(
                            "<QQIIIII", sb, 32)
                        raw = bv.read_at(base_off + s_offset, min(s_size, 64 * 1024 * 1024))
                        all_sections.append((s_addr, raw))
                        if s_flags & (S_ATTR_PURE_INSTRUCTIONS | 0x400):
                            text_sections.append({"addr": s_addr, "data": raw})
                        sec_off += 80
            off += cmdsize

        anchor_vas: dict[str, list[int]] = {a: [] for a in anchors}
        for s_addr, raw in all_sections:
            for a in anchors:
                needle = a.encode("utf-8")
                idx = raw.find(needle)
                while idx != -1:
                    va = s_addr + idx
                    if va not in anchor_vas[a]:
                        anchor_vas[a].append(va)
                    idx = raw.find(needle, idx + 1)

        target_va_to_anchors: dict[int, list[str]] = {}
        for a, vas in anchor_vas.items():
            for va in vas:
                target_va_to_anchors.setdefault(va, []).append(a)

        xrefs_by_anchor: dict[str, list[dict[str, Any]]] = {a: [] for a in anchors}
        for sec in text_sections:
            seg_va = sec["addr"]
            code_buf = sec["data"]
            for m in _LEA_RIP.finditer(code_buf):
                insn_off = m.start()
                if insn_off + 7 > len(code_buf):
                    continue
                disp32 = struct.unpack_from("<i", code_buf, insn_off + 3)[0]
                insn_end_va = seg_va + insn_off + 7
                target_va = insn_end_va + disp32
                if target_va in target_va_to_anchors:
                    fn_va = _find_prologue_backwards(code_buf, insn_off, seg_va, max_back=max_back_bytes)
                    for a in target_va_to_anchors[target_va]:
                        xrefs_by_anchor[a].append({
                            "string_va": hex(target_va),
                            "lea_site_va": hex(seg_va + insn_off),
                            "function_va": hex(fn_va) if fn_va is not None else None,
                        })

        fn_to_anchors: dict[str, list[str]] = {}
        for a, hits in xrefs_by_anchor.items():
            for h in hits:
                fva = h.get("function_va")
                if fva and a not in fn_to_anchors.setdefault(fva, []):
                    fn_to_anchors[fva].append(a)
        aliases = [{"function_va": fva, "shared_by_anchors": a_list}
                   for fva, a_list in fn_to_anchors.items() if len(a_list) > 1]

        return {
            "ok": True,
            "path": str(path),
            "format": "macho64",
            "anchors_requested": len(anchors),
            "anchors_resolved": sum(1 for a in anchors if xrefs_by_anchor.get(a)),
            "results": {
                a: {"string_vas": [hex(v) for v in anchor_vas[a]], "xrefs": xrefs_by_anchor[a]}
                for a in anchors
            },
            "alias_collisions": aliases,
        }


def _parse_sig_pattern(pattern: str, mask: str | None) -> list[int | None]:
    """Hex bytes with `??` wildcards (`"55 48 ?? e5"`), optionally overridden by a hex mask
    (`0xFF` = must match, `0x00` = wildcard, one byte per pattern byte)."""
    tokens = pattern.replace(",", " ").split()
    out: list[int | None] = []
    for i, tok in enumerate(tokens):
        if tok in ("??", "?"):
            out.append(None)
            continue
        value = int(tok, 16)
        if mask:
            mask_bytes = bytes.fromhex(mask.replace(" ", ""))
            if i < len(mask_bytes) and mask_bytes[i] == 0:
                out.append(None)
                continue
        out.append(value)
    return out


def _file_offset_to_va(segments: list[dict[str, int]], offset: int) -> int | None:
    for seg in segments:
        if seg["fileoff"] <= offset < seg["fileoff"] + seg["filesize"]:
            return seg["vmaddr"] + (offset - seg["fileoff"])
    return None


def sigscan_binary(path: str | Path, pattern: str, *, mask: str | None = None,
                   section: str | None = None, unique: bool = False,
                   limit: int = 100) -> dict[str, Any]:
    """Byte/AOB signature scan with `??` wildcards, VA-resolved against Mach-O segments."""
    needle = _parse_sig_pattern(pattern, mask)
    if not needle:
        return {"ok": False, "error": "empty pattern"}

    with BinaryView(path) as bv:
        base_off, _slice_sz = _slice_offset(bv)
        hdr = bv.read_at(base_off, 32)
        segments: list[dict[str, int]] = []
        section_ranges: list[tuple[str, int, int]] = []  # name, fileoff, filesize
        if len(hdr) >= 32 and struct.unpack_from("<I", hdr, 0)[0] == MH_MAGIC_64:
            ncmds = struct.unpack_from("<I", hdr, 16)[0]
            off = base_off + 32
            for _ in range(min(ncmds, 4096)):
                lc = bv.read_at(off, 8)
                if len(lc) < 8:
                    break
                cmd, cmdsize = struct.unpack_from("<II", lc, 0)
                if cmdsize < 8:
                    break
                if cmd == LC_SEGMENT_64:
                    body = bv.read_at(off, min(cmdsize, 4096))
                    if len(body) >= 72:
                        vmaddr, _vmsize, fileoff, filesize, _maxprot, _initprot, nsects, _segflags = \
                            struct.unpack_from("<QQQQIIII", body, 24)
                        segments.append({"vmaddr": vmaddr, "fileoff": fileoff, "filesize": filesize})
                        sec_off = off + 72
                        for _s in range(min(nsects, 512)):
                            sb = bv.read_at(sec_off, 80)
                            if len(sb) < 80:
                                break
                            sectname = sb[0:16].split(b"\x00", 1)[0].decode("ascii", errors="replace")
                            _s_addr, s_size, s_offset = struct.unpack_from("<QQI", sb, 32)
                            section_ranges.append((sectname, s_offset, s_size))
                            sec_off += 80
                off += cmdsize

        if section:
            match = next((r for r in section_ranges if r[0] == section), None)
            scan_lo, scan_hi = (match[1], match[1] + match[2]) if match else (0, bv.size)
        else:
            scan_lo, scan_hi = 0, bv.size

        fixed_prefix = bytes(b for b in needle if b is not None) or b"\x00"
        anchor_idx = next((i for i, b in enumerate(needle) if b is not None), 0)
        anchor_byte = needle[anchor_idx] if needle[anchor_idx] is not None else 0

        hits: list[dict[str, Any]] = []
        chunk_sz = 4 * 1024 * 1024
        pos = scan_lo
        trailer = bytes()
        while pos < scan_hi and len(hits) < limit:
            raw = bv.read_at(pos, min(chunk_sz, scan_hi - pos))
            if not raw:
                break
            buf = trailer + raw
            buf_base = pos - len(trailer)
            search_from = 0
            while len(hits) < limit:
                idx = buf.find(bytes([anchor_byte]), search_from)
                if idx == -1:
                    break
                start = idx - anchor_idx
                end = start + len(needle)
                if start >= 0 and end <= len(buf):
                    window = buf[start:end]
                    if all(b is None or window[i] == b for i, b in enumerate(needle)):
                        file_off = buf_base + start
                        va = _file_offset_to_va(segments, file_off)
                        hits.append({
                            "file_offset": hex(file_off),
                            "va": hex(va) if va is not None else None,
                        })
                search_from = idx + 1
            trailer = buf[-(len(needle)):] if len(buf) >= len(needle) else buf
            pos += len(raw)

        if unique and len(hits) != 1:
            return {"ok": False, "error": f"expected a unique match, found {len(hits)}",
                    "count": len(hits)}
        return {"ok": True, "pattern": pattern, "count": len(hits), "unique": len(hits) == 1,
                "hits": hits}


def inspect_macho_codesign(path: str | Path, *, arch: str = "") -> dict[str, Any]:
    """Parse the `LC_CODE_SIGNATURE` SuperBlob: identifier, team ID, CS_RUNTIME, entitlements."""
    with BinaryView(path) as bv:
        base_off, _slice_sz = _slice_offset(bv, arch=arch)
        hdr = bv.read_at(base_off, 32)
        if len(hdr) < 32:
            return {"ok": False, "error": "truncated_macho_header"}
        magic, _cputype, _cpusubtype, _filetype, ncmds, _sizeofcmds, _flags, _res = struct.unpack_from(
            "<8I", hdr, 0
        )
        if magic != MH_MAGIC_64:
            return {"ok": False, "error": f"expected MH_MAGIC_64 (0xFEEDFACF), got {hex(magic)}"}

        cs_cmd: tuple[int, int] | None = None
        off = base_off + 32
        for _ in range(min(ncmds, 4096)):
            lc = bv.read_at(off, 8)
            if len(lc) < 8:
                break
            cmd, cmdsize = struct.unpack_from("<II", lc, 0)
            if cmdsize < 8:
                break
            if cmd == LC_CODE_SIGNATURE:
                body = bv.read_at(off, min(cmdsize, 16))
                if len(body) >= 16:
                    cs_cmd = struct.unpack_from("<II", body, 8)
            off += cmdsize

        if cs_cmd is None:
            return {"ok": True, "signed": False}

        data_off, data_sz = cs_cmd
        blob = bv.read_at(base_off + data_off, min(data_sz, 16 * 1024 * 1024))
        if len(blob) < 12 or struct.unpack_from(">I", blob, 0)[0] != CSMAGIC_SUPERBLOB:
            return {"ok": True, "signed": False, "error": "no_superblob"}
        _magic, _length, count = struct.unpack_from(">III", blob, 0)

        slots: dict[int, int] = {}
        for i in range(min(count, 64)):
            idx_off = 12 + i * 8
            if idx_off + 8 > len(blob):
                break
            slot_type, slot_off = struct.unpack_from(">II", blob, idx_off)
            slots[slot_type] = slot_off

        result: dict[str, Any] = {"ok": True, "signed": True, "blob_count": count}

        cd_off = slots.get(0)
        if cd_off is not None and cd_off + 52 <= len(blob) and \
                struct.unpack_from(">I", blob, cd_off)[0] == CSMAGIC_CODEDIRECTORY:
            (_cd_magic, _cd_len, version, flags, _hash_off, ident_off, _n_special,
             _n_code, _code_limit, _hash_size, _hash_type, _platform, _page_size,
             _spare2) = struct.unpack_from(">IIIIIIIIIBBBBI", blob, cd_off)
            result["cs_runtime"] = bool(flags & CS_RUNTIME)
            result["flags"] = hex(flags)
            if ident_off:
                end = blob.find(b"\x00", cd_off + ident_off)
                result["identifier"] = blob[cd_off + ident_off:end if end != -1 else None].decode(
                    "utf-8", errors="replace")
            else:
                result["identifier"] = ""
            team_off = None
            if version >= 0x20200 and cd_off + 52 <= len(blob):
                team_off = struct.unpack_from(">I", blob, cd_off + 48)[0]
            if team_off:
                end = blob.find(b"\x00", cd_off + team_off)
                result["team_id"] = blob[cd_off + team_off:end if end != -1 else None].decode(
                    "utf-8", errors="replace")
            else:
                result["team_id"] = ""

        ent_off = slots.get(CSSLOT_ENTITLEMENTS)
        result["entitlements"] = {}
        if ent_off is not None and ent_off + 8 <= len(blob) and \
                struct.unpack_from(">I", blob, ent_off)[0] == CSMAGIC_ENTITLEMENTS:
            ent_len = struct.unpack_from(">I", blob, ent_off + 4)[0]
            ent_xml = blob[ent_off + 8:ent_off + ent_len]
            try:
                import plistlib
                result["entitlements"] = plistlib.loads(ent_xml)
            except Exception:
                result["entitlements"] = {}

        return result
