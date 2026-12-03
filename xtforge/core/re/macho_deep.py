"""Deep Mach-O64 loader (`re macho-deep`) backed by `BinaryView`.

Decodes `LC_FUNCTION_STARTS` (ULEB128 deltas), `__unwind_info` compact unwind
headers, `LC_DYLD_CHAINED_FIXUPS` / `LC_DYLD_INFO_ONLY`, `__stubs`/`__auth_stubs`,
and ObjC/CFString section inventories without loading the binary into RAM.
"""
from __future__ import annotations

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
            "functions": functions,
            "unwind_info": unwind_sec,
            "chained_fixups": chained_info,
            "dyld_info": dyld_info,
            "objc_counts": objc_counts,
        }
