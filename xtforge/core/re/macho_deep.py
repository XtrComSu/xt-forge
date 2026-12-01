"""Deep Mach-O64 analysis, LC_CODE_SIGNATURE, LC_FUNCTION_STARTS, and cross-format sigscan."""
from __future__ import annotations

import bisect
import hashlib
import plistlib
import struct
from pathlib import Path
from typing import Any

from ..route import guard
from .binview import BinaryView

MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA

LC_SEGMENT_64 = 0x19
LC_LOAD_DYLIB = 0xC
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_REEXPORT_DYLIB = 0x8000001F
LC_RPATH = 0x8000001C
LC_CODE_SIGNATURE = 0x1D
LC_FUNCTION_STARTS = 0x26
LC_ENCRYPTION_INFO_64 = 0x2C

ARM64 = 0x0100000C
X86_64 = 0x01000007
CPU_NAMES = {ARM64: "arm64", X86_64: "x86_64"}

CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xFADE7171

CS_FLAG_NAMES = {
    0x00000001: "CS_VALID",
    0x00000002: "CS_ADHOC",
    0x00000004: "CS_GET_TASK_ALLOW",
    0x00000008: "CS_INSTALLER",
    0x00000100: "CS_HARD",
    0x00000200: "CS_KILL",
    0x00000400: "CS_CHECK_EXPIRATION",
    0x00000800: "CS_RESTRICT",
    0x00001000: "CS_ENFORCEMENT",
    0x00002000: "CS_REQUIRE_LV",
    0x00004000: "CS_ENTITLEMENTS_VALIDATED",
    0x00010000: "CS_RUNTIME",
    0x00020000: "CS_LINKER_SIGNED",
}


def _select_macho_slice(bv: BinaryView, arch: str = "") -> tuple[int, int, int]:
    """Return `(slice_offset, slice_size, cputype)` for thin or fat Mach-O."""
    hdr = bv.read_at(0, 16)
    if len(hdr) < 16:
        raise ValueError("truncated Mach-O header")
    be_magic = struct.unpack_from(">I", hdr, 0)[0]
    if be_magic in (FAT_MAGIC, FAT_CIGAM):
        count = struct.unpack_from(">I", hdr, 4)[0]
        if count == 0 or count > 32:
            raise ValueError("implausible fat slice count")
        wanted = {"x86_64": X86_64, "amd64": X86_64, "arm64": ARM64}.get(arch.lower())
        chosen: tuple[int, int, int] | None = None
        for i in range(count):
            entry = bv.read_at(8 + i * 20, 20)
            if len(entry) < 20:
                break
            cputype, _sub, off, sz, _align = struct.unpack_from(">5I", entry, 0)
            if chosen is None:
                chosen = (off, sz, cputype)
            if wanted is not None and cputype == wanted:
                chosen = (off, sz, cputype)
                break
        if chosen is None:
            raise ValueError("no readable fat slice")
        return chosen
    le_magic = struct.unpack_from("<I", hdr, 0)[0]
    if le_magic != MH_MAGIC_64:
        raise ValueError("not a Mach-O64 binary")
    cputype = struct.unpack_from("<I", hdr, 4)[0]
    return 0, bv.size, cputype


def _decode_uleb128_starts(blob: bytes, base_vmaddr: int, limit: int = 0) -> list[int]:
    """Decode `LC_FUNCTION_STARTS` ULEB128 delta-encoded function VAs."""
    starts: list[int] = []
    pos = 0
    cur = base_vmaddr
    n = len(blob)
    while pos < n:
        val = 0
        shift = 0
        while pos < n:
            b = blob[pos]
            pos += 1
            val |= (b & 0x7F) << shift
            if (b & 0x80) == 0:
                break
            shift += 7
        if val == 0:
            break
        cur += val
        starts.append(cur)
        if limit > 0 and len(starts) >= limit:
            break
    return starts


def parse_macho_layout(bv: BinaryView, *, arch: str = "") -> dict[str, Any]:
    """Parse Mach-O64 segments, sections, dylibs, encryption, unwind, and function starts."""
    sl_off, sl_size, cputype = _select_macho_slice(bv, arch=arch)
    hdr = bv.read_at(sl_off, 32)
    if len(hdr) < 32 or struct.unpack_from("<I", hdr, 0)[0] != MH_MAGIC_64:
        raise ValueError("not a Mach-O64 slice")
    cputype, _sub, filetype, ncmds, sizeofcmds, mh_flags = struct.unpack_from("<6I", hdr, 4)

    cmds_raw = bv.read_at(sl_off + 32, min(sizeofcmds, 8 * 1024 * 1024))
    pos = 0
    segments: list[dict[str, Any]] = []
    sections: list[dict[str, Any]] = []
    dylibs: list[str] = []
    rpaths: list[str] = []
    text_vmaddr = 0
    encryption: dict[str, Any] | None = None
    codesig_loc: tuple[int, int] | None = None
    func_starts_loc: tuple[int, int] | None = None

    for _ in range(min(ncmds, 4096)):
        if pos + 8 > len(cmds_raw):
            break
        cmd, cmdsize = struct.unpack_from("<2I", cmds_raw, pos)
        if cmdsize < 8 or pos + cmdsize > len(cmds_raw):
            break

        if cmd == LC_SEGMENT_64 and cmdsize >= 72:
            segname = cmds_raw[pos + 8:pos + 24].split(b"\x00", 1)[0].decode("ascii", "replace")
            vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, _sflags = struct.unpack_from(
                "<QQQQIIII", cmds_raw, pos + 24
            )
            if segname == "__TEXT":
                text_vmaddr = vmaddr
            segments.append({
                "name": segname,
                "vmaddr": vmaddr,
                "vmsize": vmsize,
                "fileoff": sl_off + fileoff,
                "filesize": filesize,
                "initprot": initprot,
                "maxprot": maxprot,
            })
            sec_pos = pos + 72
            for _s in range(nsects):
                if sec_pos + 80 > pos + cmdsize:
                    break
                sectname = cmds_raw[sec_pos:sec_pos + 16].split(b"\x00", 1)[0].decode("ascii", "replace")
                s_seg = cmds_raw[sec_pos + 16:sec_pos + 32].split(b"\x00", 1)[0].decode("ascii", "replace")
                addr, size, offset, align, _reloff, _nreloc, sflags = struct.unpack_from(
                    "<QQIIIII", cmds_raw, sec_pos + 32
                )
                sections.append({
                    "segment": s_seg,
                    "section": sectname,
                    "full_name": f"{s_seg},{sectname}",
                    "va": addr,
                    "size": size,
                    "file_offset": sl_off + offset if offset else 0,
                    "align": 1 << min(align, 16),
                    "flags": sflags,
                })
                sec_pos += 80
        elif cmd in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB) and cmdsize >= 24:
            str_off = struct.unpack_from("<I", cmds_raw, pos + 8)[0]
            if 8 <= str_off < cmdsize:
                raw_name = cmds_raw[pos + str_off:pos + cmdsize].split(b"\x00", 1)[0]
                dylibs.append(raw_name.decode("utf-8", "replace"))
        elif cmd == LC_RPATH and cmdsize >= 12:
            str_off = struct.unpack_from("<I", cmds_raw, pos + 8)[0]
            if 8 <= str_off < cmdsize:
                raw_rp = cmds_raw[pos + str_off:pos + cmdsize].split(b"\x00", 1)[0]
                rpaths.append(raw_rp.decode("utf-8", "replace"))
        elif cmd == LC_ENCRYPTION_INFO_64 and cmdsize >= 24:
            cryptoff, cryptsize, cryptid = struct.unpack_from("<3I", cmds_raw, pos + 8)
            encryption = {"cryptoff": cryptoff, "cryptsize": cryptsize, "cryptid": cryptid, "encrypted": cryptid != 0}
        elif cmd == LC_CODE_SIGNATURE and cmdsize >= 16:
            doff, dsize = struct.unpack_from("<2I", cmds_raw, pos + 8)
            codesig_loc = (sl_off + doff, dsize)
        elif cmd == LC_FUNCTION_STARTS and cmdsize >= 16:
            doff, dsize = struct.unpack_from("<2I", cmds_raw, pos + 8)
            func_starts_loc = (sl_off + doff, dsize)

        pos += cmdsize

    func_starts: list[int] = []
    if func_starts_loc is not None and func_starts_loc[1] > 0:
        fs_blob = bv.read_at(func_starts_loc[0], min(func_starts_loc[1], 16 * 1024 * 1024))
        func_starts = _decode_uleb128_starts(fs_blob, text_vmaddr)

    return {
        "format": "macho64",
        "arch": CPU_NAMES.get(cputype, hex(cputype)),
        "cputype": cputype,
        "filetype": filetype,
        "mh_flags": mh_flags,
        "pie": bool(mh_flags & 0x00200000),
        "slice_offset": sl_off,
        "slice_size": sl_size,
        "image_base": text_vmaddr,
        "segments": segments,
        "sections": sections,
        "dylibs": dylibs,
        "rpaths": rpaths,
        "encryption": encryption,
        "codesig_loc": codesig_loc,
        "function_starts": func_starts,
    }


def inspect_macho_codesign(path: str | Path, *, arch: str = "") -> dict[str, Any]:
    """Parse Mach-O `LC_CODE_SIGNATURE` SuperBlob, CodeDirectory, and embedded entitlements."""
    canon = guard.read_guard(path)
    with BinaryView(canon) as bv:
        layout = parse_macho_layout(bv, arch=arch)
        loc = layout.get("codesig_loc")
        if not loc or loc[1] < 12:
            return {
                "ok": True,
                "signed": False,
                "identifier": None,
                "team_id": None,
                "cdhash": None,
                "flags": 0,
                "flags_decoded": [],
                "cs_runtime": False,
                "hardened": False,
                "code_limit": None,
                "n_code_slots": 0,
                "page_size": 0,
                "entitlements": {},
            }
        sig_blob = bv.read_at(loc[0], min(loc[1], 8 * 1024 * 1024))

    if len(sig_blob) < 12 or struct.unpack_from(">I", sig_blob, 0)[0] != CSMAGIC_EMBEDDED_SIGNATURE:
        return {"ok": False, "error": "invalid LC_CODE_SIGNATURE SuperBlob magic"}

    count = struct.unpack_from(">I", sig_blob, 8)[0]
    cd_blob: bytes | None = None
    ent_blob: bytes | None = None
    for i in range(min(count, 64)):
        idx_off = 12 + i * 8
        if idx_off + 8 > len(sig_blob):
            break
        _slot, blob_off = struct.unpack_from(">II", sig_blob, idx_off)
        if blob_off + 8 > len(sig_blob):
            continue
        b_magic, b_len = struct.unpack_from(">II", sig_blob, blob_off)
        if blob_off + b_len > len(sig_blob):
            continue
        sub = sig_blob[blob_off:blob_off + b_len]
        if b_magic == CSMAGIC_CODEDIRECTORY and cd_blob is None:
            cd_blob = sub
        elif b_magic == CSMAGIC_EMBEDDED_ENTITLEMENTS and ent_blob is None:
            ent_blob = sub[8:]

    if cd_blob is None or len(cd_blob) < 44:
        return {"ok": False, "error": "CodeDirectory blob missing or truncated"}

    (
        _magic, _cd_len, version, flags, _hash_off, ident_off,
        _n_special, n_code_slots, code_limit, hash_size, hash_type,
        _platform, page_shift, _spare2,
    ) = struct.unpack_from(">IIIIIIIIIBBBBI", cd_blob, 0)

    identifier = ""
    if 44 <= ident_off < len(cd_blob):
        identifier = cd_blob[ident_off:].split(b"\x00", 1)[0].decode("utf-8", "replace")

    team_id = None
    if version >= 0x20200 and len(cd_blob) >= 52:
        team_off = struct.unpack_from(">I", cd_blob, 48)[0]
        if team_off and team_off < len(cd_blob):
            team_id = cd_blob[team_off:].split(b"\x00", 1)[0].decode("utf-8", "replace") or None

    cdhash = hashlib.sha256(cd_blob).hexdigest()[:40] if hash_type != 1 else hashlib.sha1(cd_blob).hexdigest()
    flags_decoded = [name for bit, name in CS_FLAG_NAMES.items() if flags & bit]
    cs_runtime = bool(flags & 0x00010000)

    entitlements: dict[str, Any] = {}
    if ent_blob:
        try:
            parsed_ent = plistlib.loads(ent_blob)
            if isinstance(parsed_ent, dict):
                entitlements = parsed_ent
        except Exception:
            pass

    return {
        "ok": True,
        "signed": True,
        "version": hex(version),
        "identifier": identifier,
        "team_id": team_id,
        "cdhash": cdhash,
        "hash_type": "sha256" if hash_type == 2 else ("sha1" if hash_type == 1 else str(hash_type)),
        "hash_size": hash_size,
        "flags": hex(flags),
        "flags_decoded": flags_decoded,
        "cs_runtime": cs_runtime,
        "hardened": cs_runtime,
        "code_limit": code_limit,
        "n_code_slots": n_code_slots,
        "page_size": (1 << page_shift) if page_shift else 4096,
        "entitlements": entitlements,
    }


def inspect_macho_deep(path: str | Path, *, arch: str = "", limit: int = 50) -> dict[str, Any]:
    """Deep Mach-O64 structural inspection (`re deep-macho`)."""
    canon = guard.read_guard(path)
    with BinaryView(canon) as bv:
        layout = parse_macho_layout(bv, arch=arch)
    unwind = next((s for s in layout["sections"] if s["full_name"] == "__TEXT,__unwind_info"), None)
    codesign = inspect_macho_codesign(canon, arch=arch)
    starts = layout["function_starts"]
    return {
        "ok": True,
        "path": str(canon),
        "format": layout["format"],
        "arch": layout["arch"],
        "pie": layout["pie"],
        "image_base": hex(layout["image_base"]),
        "segments": [
            {
                "name": s["name"],
                "va": hex(s["vmaddr"]),
                "vmsize": s["vmsize"],
                "file_offset": s["fileoff"],
                "filesize": s["filesize"],
            }
            for s in layout["segments"]
        ],
        "sections": [
            {
                "name": s["full_name"],
                "va": hex(s["va"]),
                "size": s["size"],
                "file_offset": s["file_offset"],
            }
            for s in layout["sections"]
        ],
        "function_starts_count": len(starts),
        "sample_functions": [hex(a) for a in starts[:limit]],
        "has_unwind_info": unwind is not None,
        "unwind_info_size": unwind["size"] if unwind else 0,
        "dylibs": layout["dylibs"],
        "rpaths": layout["rpaths"],
        "encryption": layout["encryption"],
        "codesign": {
            "signed": codesign.get("signed"),
            "identifier": codesign.get("identifier"),
            "team_id": codesign.get("team_id"),
            "cs_runtime": codesign.get("cs_runtime"),
            "cdhash": codesign.get("cdhash"),
        },
    }


def resolve_macho_anchors(
    path: str | Path,
    anchors: list[str],
    *,
    arch: str = "",
    max_back_bytes: int = 16384,
) -> dict[str, Any]:
    """Resolve stripped functions in Mach-O64 via string VAs -> RIP/ADRP xrefs -> LC_FUNCTION_STARTS."""
    canon = guard.read_guard(path)
    with BinaryView(canon) as bv:
        layout = parse_macho_layout(bv, arch=arch)
        starts = layout["function_starts"]

        # 1. Search string VAs across __TEXT,__cstring (and __TEXT / __DATA sections)
        anchor_vas: dict[str, list[int]] = {a: [] for a in anchors}
        search_sections = [
            s for s in layout["sections"]
            if s["size"] > 0 and s["file_offset"] > 0 and s["segment"] in ("__TEXT", "__DATA", "__DATA_CONST")
            and s["section"] != "__text"
        ]
        if not search_sections:
            search_sections = [
                {"va": seg["vmaddr"], "file_offset": seg["fileoff"], "size": seg["filesize"]}
                for seg in layout["segments"]
                if seg["filesize"] > 0
            ]

        chunk_sz = 8 * 1024 * 1024
        for sec in search_sections:
            rem = sec["size"]
            pos = 0
            while pos < rem:
                rlen = min(chunk_sz, rem - pos)
                buf = bv.read_at(sec["file_offset"] + pos, rlen)
                for a in anchors:
                    needle = a.encode("utf-8")
                    idx = 0
                    while True:
                        hit = buf.find(needle, idx)
                        if hit == -1:
                            break
                        anchor_vas[a].append(sec["va"] + pos + hit)
                        idx = hit + 1
                        if len(anchor_vas[a]) >= 32:
                            break
                pos += max(1, rlen - 128) if rlen == chunk_sz else rlen

        va_to_anchor: dict[int, str] = {}
        for a, vas in anchor_vas.items():
            for va in vas:
                va_to_anchor[va] = a

        results: dict[str, dict[str, Any]] = {
            a: {"string_vas": [hex(v) for v in vas], "xrefs": []}
            for a, vas in anchor_vas.items()
        }
        if not va_to_anchor:
            return {
                "ok": True,
                "path": str(canon),
                "format": "macho64",
                "arch": layout["arch"],
                "anchors_requested": len(anchors),
                "anchors_resolved": 0,
                "results": results,
            }

        # 2. Scan __TEXT,__text for x86_64 RIP-relative LEA/MOV
        text_sec = next((s for s in layout["sections"] if s["full_name"] == "__TEXT,__text"), None)
        if text_sec and text_sec["size"] > 0 and layout["arch"] == "x86_64":
            pos = 0
            rem = text_sec["size"]
            while pos < rem:
                rlen = min(chunk_sz, rem - pos)
                buf = bv.read_at(text_sec["file_offset"] + pos, rlen)
                n = len(buf)
                for i in range(max(0, n - 7)):
                    # REX.W (0x48/0x4C) + LEA (0x8D) / MOV (0x8B) with ModRM mod=00, rm=101 (RIP-rel)
                    if buf[i] in (0x48, 0x4C, 0x44, 0x40) and buf[i + 1] in (0x8D, 0x8B):
                        modrm = buf[i + 2]
                        if (modrm & 0xC7) == 0x05:
                            disp = struct.unpack_from("<i", buf, i + 3)[0]
                            insn_va = text_sec["va"] + pos + i
                            target = insn_va + 7 + disp
                            if target in va_to_anchor:
                                a = va_to_anchor[target]
                                fn_va = None
                                if starts:
                                    idx_s = bisect.bisect_right(starts, insn_va) - 1
                                    if idx_s >= 0 and (insn_va - starts[idx_s]) <= max_back_bytes:
                                        fn_va = hex(starts[idx_s])
                                results[a]["xrefs"].append({
                                    "insn_va": hex(insn_va),
                                    "string_va": hex(target),
                                    "function_va": fn_va,
                                })
                pos += max(1, rlen - 16) if rlen == chunk_sz else rlen

    resolved_cnt = sum(1 for v in results.values() if v["xrefs"])
    return {
        "ok": True,
        "path": str(canon),
        "format": "macho64",
        "arch": layout["arch"],
        "anchors_requested": len(anchors),
        "anchors_resolved": resolved_cnt,
        "results": results,
    }


def _parse_hex_pattern(pattern: str, mask_hex: str | None) -> tuple[bytes, bytes]:
    """Parse hex pattern with inline `??`/`?` wildcards or explicit hex mask."""
    tokens = pattern.replace(",", " ").split()
    if len(tokens) == 1 and len(tokens[0]) > 2:
        s = tokens[0]
        tokens = [s[i:i + 2] for i in range(0, len(s), 2)]
    pat_b = bytearray()
    msk_b = bytearray()
    for tok in tokens:
        if "?" in tok:
            pat_b.append(0)
            msk_b.append(0)
        else:
            pat_b.append(int(tok, 16))
            msk_b.append(0xFF)
    if mask_hex:
        mtoks = mask_hex.replace(",", " ").split()
        if len(mtoks) == 1 and len(mtoks[0]) > 2:
            s = mtoks[0]
            mtoks = [s[i:i + 2] for i in range(0, len(s), 2)]
        if len(mtoks) != len(pat_b):
            raise ValueError(f"mask length ({len(mtoks)}) != pattern length ({len(pat_b)})")
        msk_b = bytearray(int(t, 16) for t in mtoks)
    return bytes(pat_b), bytes(msk_b)


def sigscan_binary(
    path: str | Path,
    pattern: str,
    *,
    mask: str | None = None,
    section: str | None = None,
    unique: bool = False,
    limit: int = 100,
) -> dict[str, Any]:
    """Masked byte-signature scan across Mach-O64, ELF64, or PE executable sections."""
    pat, msk = _parse_hex_pattern(pattern, mask)
    if not pat:
        return {"ok": False, "error": "empty pattern"}

    canon = guard.read_guard(path)
    regions: list[dict[str, Any]] = []
    fmt = "unknown"

    with BinaryView(canon) as bv:
        hdr = bv.read_at(0, 64)
        if len(hdr) >= 4 and (
            struct.unpack_from("<I", hdr, 0)[0] == MH_MAGIC_64
            or struct.unpack_from(">I", hdr, 0)[0] in (FAT_MAGIC, FAT_CIGAM)
        ):
            layout = parse_macho_layout(bv)
            fmt = "macho64"
            target_sec = section or "__TEXT,__text"
            for s in layout["sections"]:
                if s["full_name"] == target_sec or s["section"] == target_sec:
                    regions.append({"name": s["full_name"], "va": s["va"], "offset": s["file_offset"], "size": s["size"]})
        elif hdr[:4] == b"\x7fELF" and hdr[4] == 2:
            fmt = "elf64"
            e_phoff = struct.unpack_from("<Q", hdr, 32)[0]
            e_phentsize, e_phnum = struct.unpack_from("<HH", hdr, 54)
            for i in range(min(e_phnum, 256)):
                ph = bv.read_at(e_phoff + i * e_phentsize, e_phentsize)
                if len(ph) < 56:
                    break
                p_type, p_flags, p_offset, p_vaddr, _pp, p_filesz, _pm, _al = struct.unpack_from("<IIQQQQQQ", ph, 0)
                if p_type == 1 and (p_flags & 1) and p_filesz > 0:
                    regions.append({"name": f"PT_LOAD[{i}]", "va": p_vaddr, "offset": p_offset, "size": p_filesz})
        elif hdr[:2] == b"MZ":
            fmt = "pe"
            e_lfanew = struct.unpack_from("<I", hdr, 0x3C)[0]
            coff = bv.read_at(e_lfanew, 24)
            if len(coff) >= 24 and coff[:4] == b"PE\x00\x00":
                nsec, _, _, _, _, opt_sz, _ = struct.unpack_from("<HHIIIHH", coff, 4)
                opt = bv.read_at(e_lfanew + 24, opt_sz)
                magic = struct.unpack_from("<H", opt, 0)[0]
                img_base = struct.unpack_from("<Q", opt, 24)[0] if magic == 0x20B else struct.unpack_from("<I", opt, 28)[0]
                sec_off = e_lfanew + 24 + opt_sz
                for i in range(min(nsec, 128)):
                    sh = bv.read_at(sec_off + i * 40, 40)
                    if len(sh) < 40:
                        break
                    sname = sh[:8].split(b"\x00", 1)[0].decode("ascii", "replace")
                    _vs, va, rsz, rptr = struct.unpack_from("<IIII", sh, 8)
                    chars = struct.unpack_from("<I", sh, 36)[0]
                    if (section and sname == section) or (not section and (chars & 0x20000000)):
                        regions.append({"name": sname, "va": img_base + va, "offset": rptr, "size": rsz})
        else:
            return {"ok": False, "error": f"unsupported binary format for sigscan: {canon}"}

        hits: list[dict[str, Any]] = []
        plen = len(pat)
        # Anchor on first non-masked byte for fast C-level bytes.find() prefiltering
        anchor_idx = next((i for i, m in enumerate(msk) if m == 0xFF), None)
        chunk_sz = 8 * 1024 * 1024

        for reg in regions:
            rem = reg["size"]
            pos = 0
            while pos < rem:
                rlen = min(chunk_sz, rem - pos)
                buf = bv.read_at(reg["offset"] + pos, rlen)
                end = len(buf) - plen + 1
                if end <= 0:
                    break
                if anchor_idx is not None:
                    ab = pat[anchor_idx:anchor_idx + 1]
                    cur = anchor_idx
                    while cur < len(buf) - (plen - 1 - anchor_idx):
                        found = buf.find(ab, cur)
                        if found == -1:
                            break
                        i = found - anchor_idx
                        if 0 <= i < end and all((buf[i + j] & msk[j]) == (pat[j] & msk[j]) for j in range(plen)):
                            hits.append({
                                "section": reg["name"],
                                "va": hex(reg["va"] + pos + i),
                                "file_offset": reg["offset"] + pos + i,
                                "bytes": buf[i:i + plen].hex(),
                            })
                            if len(hits) >= limit:
                                break
                        cur = found + 1
                else:
                    for i in range(end):
                        hits.append({
                            "section": reg["name"],
                            "va": hex(reg["va"] + pos + i),
                            "file_offset": reg["offset"] + pos + i,
                            "bytes": buf[i:i + plen].hex(),
                        })
                        if len(hits) >= limit:
                            break
                if len(hits) >= limit:
                    break
                pos += max(1, rlen - plen) if rlen == chunk_sz else rlen
            if len(hits) >= limit:
                break

    ok = (len(hits) == 1) if unique else True
    return {
        "ok": ok,
        "path": str(canon),
        "format": fmt,
        "section": section or (regions[0]["name"] if regions else None),
        "count": len(hits),
        "unique": len(hits) == 1,
        "hits": hits,
    }
