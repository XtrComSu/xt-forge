"""PDB locating and naming for PE binaries.

Implements the Windows-style PDB search: read CodeView RSDS from the PE debug
directory, then search explicit path, binary dir, recorded RSDS path, $XT_PDB_DIR,
and the local symbol cache. No network.
"""
from __future__ import annotations

import os
import struct
from pathlib import Path
from typing import Any

from .pe import PEFile, PeError


def _format_guid(raw: bytes) -> str:
    if len(raw) < 16:
        return ""
    d1 = struct.unpack_from("<I", raw, 0)[0]
    d2 = struct.unpack_from("<H", raw, 4)[0]
    d3 = struct.unpack_from("<H", raw, 6)[0]
    return f"{d1:08x}-{d2:04x}-{d3:04x}-{raw[8:10].hex()}-{raw[10:16].hex()}"


def read_codeview(pe: PEFile) -> dict[str, Any] | None:
    """Extract the first CodeView RSDS/NB10 record from the PE debug directory."""
    if len(pe.data_directories) <= 6:
        return None
    dbg = pe.data_directories[6]
    rva, size = dbg.get("rva", 0), dbg.get("size", 0)
    if not rva or not size:
        return None
    off = pe.rva_to_offset(rva)
    if off is None:
        # Debug directory is sometimes at a raw file pointer; try as offset.
        off = rva if rva + size <= len(pe.data) else None
    if off is None:
        return None
    # IMAGE_DEBUG_DIRECTORY is 28 bytes
    entry_count = size // 28
    for i in range(entry_count):
        eoff = off + i * 28
        if eoff + 28 > len(pe.data):
            break
        chars, ts, maj, minv, typ, sz, addr, ptr = struct.unpack_from("<IIHHIIII", pe.data, eoff)
        # IMAGE_DEBUG_TYPE_CODEVIEW = 2
        if typ != 2 or not sz:
            continue
        # ptr is file offset of the record
        roff = ptr
        if roff + sz > len(pe.data) or roff <= 0:
            # fallback to RVA
            roff = pe.rva_to_offset(addr) if addr else None
        if roff is None or roff + 4 > len(pe.data):
            continue
        sig = pe.data[roff:roff + 4]
        if sig == b"RSDS":
            if roff + 24 > len(pe.data):
                continue
            guid = _format_guid(pe.data[roff + 4:roff + 20])
            age = struct.unpack_from("<I", pe.data, roff + 20)[0]
            path_bytes = pe.data[roff + 24:roff + sz]
            nul = path_bytes.find(b"\x00")
            if nul >= 0:
                path_bytes = path_bytes[:nul]
            pdb_path = path_bytes.decode("utf-8", "replace")
            return {"signature": "RSDS", "guid": guid, "age": age, "path": pdb_path}
        if sig == b"NB10":
            if roff + 16 > len(pe.data):
                continue
            age = struct.unpack_from("<I", pe.data, roff + 8)[0]
            path_bytes = pe.data[roff + 16:roff + sz]
            nul = path_bytes.find(b"\x00")
            if nul >= 0:
                path_bytes = path_bytes[:nul]
            pdb_path = path_bytes.decode("utf-8", "replace")
            return {"signature": "NB10", "guid": "", "age": age, "path": pdb_path}
    return None


def _cache_path(guid: str, age: int, name: str) -> Path:
    return Path.home() / ".cache" / "xt-forge" / "pdb" / f"{guid}{age}" / name


def _search_paths(binary: Path, rsds: dict[str, Any] | None, explicit: str | None) -> list[dict[str, Any]]:
    """Build the ordered search list with metadata. Each entry: {path, source, kind}."""
    searched: list[dict[str, Any]] = []
    seen: set[str] = set()

    def add(p: str | Path | None, source: str) -> None:
        if not p:
            return
        ps = str(p)
        # normalize for dedup but keep original
        key = os.path.normpath(ps)
        if key in seen:
            return
        seen.add(key)
        searched.append({"path": ps, "source": source})

    if explicit:
        add(explicit, "explicit")
    # dir next to binary
    if rsds and rsds.get("path"):
        basename = os.path.basename(rsds["path"].replace("\\", "/"))
    else:
        basename = binary.with_suffix(".pdb").name
    add(binary.parent / basename, "next_to_binary")
    # original path recorded in RSDS
    if rsds and rsds.get("path"):
        rec = rsds["path"]
        # RSDS may contain Windows paths; try as-is and also basename-normalized
        add(rec, "rsds_path")
        # also try replacing backslashes for local resolution
        rec_norm = rec.replace("\\", "/")
        if rec_norm != rec:
            add(rec_norm, "rsds_path")
    # $XT_PDB_DIR
    xt_pdb_dir = os.environ.get("XT_PDB_DIR")
    if xt_pdb_dir:
        name = basename
        add(Path(xt_pdb_dir) / name, "XT_PDB_DIR")
    # local symbol cache
    if rsds and rsds.get("guid") and rsds.get("path"):
        name = os.path.basename(rsds["path"].replace("\\", "/"))
        cp = _cache_path(rsds["guid"], rsds.get("age", 0), name)
        add(cp, "cache")
    return searched


def locate_pdb(binary_path: str | Path, *, explicit_pdb: str | None = None) -> dict[str, Any]:
    """Locate PDB for a PE binary, returning a structured report."""
    binary = Path(binary_path)
    try:
        pe = PEFile(binary)
    except PeError as exc:
        msg = str(exc)
        # give pointed message for PDB files
        try:
            with open(binary, "rb") as f:
                magic = f.read(32)
        except OSError:
            magic = b""
        if magic.startswith(b"Microsoft C/C++ MSF 7.00"):
            return {"ok": False,
                    "error": ("this is a PDB symbol file, not a binary. "
                              f"`re pdb-types {binary}` reads its types; "
                              f"`re pdb <pe-binary>` finds the PDB for a PE"),
                    "suggestion": "pdb-types"}
        return {"ok": False, "error": msg}

    # Check it's actually a PE - PEFile would have raised if not MZ/PE
    rsds = read_codeview(pe)
    searched = _search_paths(binary, rsds, explicit_pdb)

    # Try to find a matching PDB
    found = None
    found_entry = None
    for entry in searched:
        p = Path(entry["path"])
        try:
            if not p.is_file():
                entry["exists"] = False
                continue
            entry["exists"] = True
        except OSError:
            entry["exists"] = False
            continue
        # Validate it's a PDB
        try:
            with open(p, "rb") as f:
                head = f.read(32)
        except OSError:
            entry["readable"] = False
            continue
        if not head.startswith(b"Microsoft C/C++ MSF 7.00"):
            entry["valid_pdb"] = False
            continue
        entry["valid_pdb"] = True
        # If we have RSDS with GUID, check match
        if rsds and rsds.get("signature") == "RSDS" and rsds.get("guid"):
            info = _read_pdb_identity(p)
            entry["pdb_guid"] = info.get("guid")
            entry["pdb_age"] = info.get("age")
            if info.get("guid") and info["guid"] == rsds["guid"] and info.get("age") == rsds.get("age"):
                entry["matched"] = True
                found = p
                found_entry = entry
                break
            else:
                entry["matched"] = False
                # Keep looking; don't accept mismatched GUID
                continue
        else:
            # No RSDS GUID to verify against - accept but mark unverified
            entry["matched"] = None
            found = p
            found_entry = entry
            break

    if found is None:
        result: dict[str, Any] = {
            "ok": False,
            "status": "not_found",
            "searched": [{"path": e["path"], "source": e["source"],
                          **({"exists": e["exists"]} if "exists" in e else {}),
                          **({"valid_pdb": e["valid_pdb"]} if "valid_pdb" in e else {}),
                          **({"matched": e["matched"]} if "matched" in e else {}),
                          **({"pdb_guid": e["pdb_guid"]} if "pdb_guid" in e else {}),
                          **({"pdb_age": e["pdb_age"]} if "pdb_age" in e else {})}
                         for e in searched],
            "symbol_server": "not implemented",
        }
        if rsds:
            result["rsds"] = {"signature": rsds.get("signature"),
                              "guid": rsds.get("guid"),
                              "age": rsds.get("age"),
                              "path": rsds.get("path")}
        else:
            result["rsds"] = None
        return result

    # Found - parse it
    report = _parse_pdb_report(found, pe, rsds)
    report["ok"] = True
    report["status"] = "found"
    pdb_info: dict[str, Any] = {"path": str(found)}
    if rsds and rsds.get("guid"):
        pdb_info["guid"] = rsds["guid"]
        pdb_info["age"] = rsds.get("age")
        report["matched"] = found_entry.get("matched") is True
    else:
        # try identity from PDB itself
        ident = _read_pdb_identity(found)
        if ident.get("guid"):
            pdb_info["guid"] = ident["guid"]
            pdb_info["age"] = ident.get("age")
        report["matched"] = False  # no RSDS to verify - be honest
        report.setdefault("warnings", []).append(
            "binary carries no CodeView RSDS record; PDB identity could not be verified")
    report["pdb"] = pdb_info
    report["searched"] = [{"path": e["path"], "source": e["source"],
                           **({"exists": e.get("exists")} if "exists" in e else {}),
                           **({"valid_pdb": e.get("valid_pdb")} if "valid_pdb" in e else {}),
                           **({"matched": e.get("matched")} if "matched" in e else {})}
                          for e in searched]
    report["symbol_server"] = "not implemented"
    if rsds:
        report["rsds"] = {"signature": rsds.get("signature"),
                          "guid": rsds.get("guid"),
                          "age": rsds.get("age"),
                          "path": rsds.get("path")}
    return report


def _read_pdb_identity(pdb_path: Path) -> dict[str, Any]:
    """Read GUID/age from PDB info stream. Minimal MSF parser."""
    try:
        with open(pdb_path, "rb") as f:
            data = f.read()
    except OSError:
        return {}
    if len(data) < 32 or not data.startswith(b"Microsoft C/C++ MSF 7.00"):
        return {}
    # MSF header: magic(32) + block_size(4) + free_block_map(4) + num_blocks(4) + num_directory_bytes(4) + unknown(4) + block_map_addr(4)
    try:
        block_size = struct.unpack_from("<I", data, 32)[0]
        num_dir_bytes = struct.unpack_from("<I", data, 44)[0]
        block_map_addr = struct.unpack_from("<I", data, 52)[0]
    except struct.error:
        return {}
    if block_size < 512 or block_size > 65536:
        return {}
    # Read directory stream
    num_block_map_entries = (num_dir_bytes + block_size - 1) // block_size
    dir_blocks: list[int] = []
    for i in range(num_block_map_entries):
        off = block_map_addr * block_size + i * 4
        if off + 4 > len(data):
            return {}
        dir_blocks.append(struct.unpack_from("<I", data, off)[0])
    dir_data = bytearray()
    for b in dir_blocks:
        start = b * block_size
        dir_data.extend(data[start:start + block_size])
    dir_data = bytes(dir_data[:num_dir_bytes])
    if len(dir_data) < 4:
        return {}
    num_streams = struct.unpack_from("<I", dir_data, 0)[0]
    if num_streams < 2:
        return {}
    # stream sizes
    sizes_off = 4
    sizes: list[int] = []
    for i in range(num_streams):
        off = sizes_off + i * 4
        if off + 4 > len(dir_data):
            return {}
        sizes.append(struct.unpack_from("<i", dir_data, off)[0])
    # stream blocks
    blocks_off = sizes_off + num_streams * 4
    stream_blocks: list[list[int]] = []
    cursor = blocks_off
    for sz in sizes:
        nblk = 0 if sz < 0 else (sz + block_size - 1) // block_size
        blks = []
        for _ in range(nblk):
            if cursor + 4 > len(dir_data):
                return {}
            blks.append(struct.unpack_from("<I", dir_data, cursor)[0])
            cursor += 4
        stream_blocks.append(blks)

    def read_stream(idx: int) -> bytes:
        if idx < 0 or idx >= len(sizes):
            return b""
        sz = sizes[idx]
        if sz <= 0:
            return b""
        out = bytearray()
        for b in stream_blocks[idx]:
            start = b * block_size
            out.extend(data[start:start + block_size])
        return bytes(out[:sz])

    # PDB info stream is stream 1
    info = read_stream(1)
    if len(info) < 28:
        return {}
    # Version(4) Signature(4) Age(4) GUID(16)
    age = struct.unpack_from("<I", info, 8)[0]
    guid = _format_guid(info[12:28])
    return {"guid": guid, "age": age}


def _parse_pdb_report(pdb_path: Path, pe: PEFile, rsds: dict[str, Any] | None) -> dict[str, Any]:
    """Parse PDB to get function naming report. Uses minimal parser; falls back gracefully."""
    # Try to use the native hub via sysimage for rich info if we can.
    # For now, do minimal parsing: count procedures/publics from PDB streams.
    named_names: list[dict[str, Any]] = []
    warnings: list[str] = []
    try:
        procs, pubs = _read_pdb_symbols(pdb_path)
    except Exception as exc:
        warnings.append(f"PDB parse error: {exc}")
        procs, pubs = [], []

    seen_names: set[str] = set()
    for name, rva_or_seg_off in procs:
        if name and name not in seen_names:
            seen_names.add(name)
            named_names.append({"name": name, "source": "pdb"})
    for name, _ in pubs:
        if name and name not in seen_names:
            seen_names.add(name)
            named_names.append({"name": name, "source": "pdb"})

    named = len(named_names)
    # total: if PE has .pdata (data dir 3), count entries
    total = None
    coverage = None
    if len(pe.data_directories) > 3 and pe.data_directories[3].get("size", 0) > 0:
        # .pdata entries are 12 bytes on x64, 8 on ARM, 20 on x86? For x64/ARM64 typically 12
        pdata_size = pe.data_directories[3]["size"]
        entry_size = 12 if pe.bits == 64 else 8
        total = pdata_size // entry_size if entry_size else 0
        # named count relative to pdata: count how many procs map into pdata ranges - hard to be exact without full mapping
        # Approximate: use number of procedure symbols that have valid segment
        proc_count = len(procs)
        coverage = {"named": proc_count, "total": total, "ratio": round(proc_count / total, 4) if total else None}
    else:
        # fallback: use procedure count as total baseline
        total = len(procs) + len(pubs)
        coverage = {"named": named, "total": total, "ratio": round(named / total, 4) if total else None}

    return {
        "named": named,
        "total": total,
        "coverage": coverage,
        "names": named_names[:200],
        "procedures": len(procs),
        "public_symbols": len(pubs),
        "warnings": warnings,
    }


def _read_pdb_symbols(pdb_path: Path) -> tuple[list[tuple[str, tuple[int, int]]], list[tuple[str, tuple[int, int]]]]:
    """Minimal PDB symbol reader: returns (procedures, publics) as (name, (seg,off))."""
    with open(pdb_path, "rb") as f:
        data = f.read()
    if not data.startswith(b"Microsoft C/C++ MSF 7.00"):
        return [], []
    block_size = struct.unpack_from("<I", data, 32)[0]
    num_dir_bytes = struct.unpack_from("<I", data, 44)[0]
    block_map_addr = struct.unpack_from("<I", data, 52)[0]
    if block_size < 512:
        return [], []

    num_block_map_entries = (num_dir_bytes + block_size - 1) // block_size
    dir_blocks = []
    for i in range(num_block_map_entries):
        off = block_map_addr * block_size + i * 4
        if off + 4 > len(data):
            return [], []
        dir_blocks.append(struct.unpack_from("<I", data, off)[0])
    dir_data = bytearray()
    for b in dir_blocks:
        dir_data.extend(data[b * block_size:b * block_size + block_size])
    dir_data = bytes(dir_data[:num_dir_bytes])
    if len(dir_data) < 4:
        return [], []
    num_streams = struct.unpack_from("<I", dir_data, 0)[0]
    sizes = []
    off = 4
    for i in range(num_streams):
        if off + 4 > len(dir_data):
            return [], []
        sizes.append(struct.unpack_from("<i", dir_data, off)[0])
        off += 4
    stream_blocks: list[list[int]] = []
    for sz in sizes:
        nblk = 0 if sz < 0 else (sz + block_size - 1) // block_size
        blks = []
        for _ in range(nblk):
            if off + 4 > len(dir_data):
                blks.append(0)
            else:
                blks.append(struct.unpack_from("<I", dir_data, off)[0])
            off += 4
        stream_blocks.append(blks)

    def read_stream(idx: int) -> bytes:
        if idx < 0 or idx >= len(sizes) or sizes[idx] <= 0:
            return b""
        out = bytearray()
        for b in stream_blocks[idx]:
            out.extend(data[b * block_size:b * block_size + block_size])
        return bytes(out[:sizes[idx]])

    # DBI stream is stream 3
    dbi = read_stream(3)
    procs: list[tuple[str, tuple[int, int]]] = []
    pubs: list[tuple[str, tuple[int, int]]] = []
    if len(dbi) >= 64:
        # DBI header: ... sym_record_stream at offset 20 (2 bytes) in old, but better use fixed layout
        # DBI header: VersionSig(4) VersionHeader(4) Age(4) GlobalStreamIndex(2) BuildNumber(2) PublicStreamIndex(2) PdbDllVersion(2) SymRecordStream(2) PdbDllRbld(2) ModInfoSize(4) SecContribSize(4) SecMapSize(4) SourceInfoSize(4) TypeServerMapSize(4) MFCTypeServerIndex(4) OptionalDbgHeaderSize(4) ECSubstreamSize(4) Flags(2) Machine(2) Padding(4)
        sym_record_stream = struct.unpack_from("<H", dbi, 20)[0]
        pub_stream_idx = struct.unpack_from("<H", dbi, 12)[0]
        # sym record stream contains module symbols; but procedure globals are often in globals
        # Also check global symbol stream index at 16? No - GlobalStreamIndex is at 12? Let's be careful.
        # DBI header layout: int32 verSig, int32 verHdr, int32 age, uint16 globalStreamIdx, uint16 buildNum, uint16 publicStreamIdx, uint16 pdbDllVer, uint16 symRecordStream, uint16 pdbDllRbld, int32 modInfoSize, int32 secContribSize, int32 secMapSize, int32 srcInfoSize, int32 typeServerSize, uint32 mfcIndex, int32 optDbgSize, int32 ecSize, uint16 flags, uint16 machine, uint32 padding = 64 bytes
        global_stream_idx = struct.unpack_from("<H", dbi, 12)[0]
        public_stream_idx = struct.unpack_from("<H", dbi, 14)[0]
        sym_record_stream = struct.unpack_from("<H", dbi, 20)[0]
        # Read global symbol stream
        gss = read_stream(global_stream_idx)
        procs.extend(_parse_symbol_records(gss, {0x1110, 0x110F}))  # S_GPROC32=0x1110, S_LPROC32=0x110F
        pubs.extend(_parse_symbol_records(gss, {0x110E, 0x1125}))   # S_PUB32=0x110E? check
        # symbol record stream
        srs = read_stream(sym_record_stream)
        procs.extend(_parse_symbol_records(srs, {0x1110, 0x110F}))
        # public stream
        ps = read_stream(public_stream_idx)
        pubs.extend(_parse_symbol_records(ps, {0x110E, 0x1125, 0x110D}))

    # dedupe by name keeping first
    def dedupe(items):
        seen = set()
        out = []
        for n, s in items:
            if n and n not in seen:
                seen.add(n)
                out.append((n, s))
        return out
    return dedupe(procs), dedupe(pubs)


def _parse_symbol_records(data: bytes, wanted: set[int]) -> list[tuple[str, tuple[int, int]]]:
    out: list[tuple[str, tuple[int, int]]] = []
    i = 0
    while i + 4 <= len(data):
        reclen = struct.unpack_from("<H", data, i)[0]
        if reclen < 2:
            i += 2
            continue
        rec = data[i + 2:i + 2 + reclen]
        if len(rec) < 2:
            break
        kind = struct.unpack_from("<H", rec, 0)[0]
        if kind in wanted:
            name, seg_off = _parse_proc_or_pub(rec, kind)
            if name:
                out.append((name, seg_off))
        i += 2 + reclen
        if reclen == 0:
            break
    return out


def _parse_proc_or_pub(rec: bytes, kind: int) -> tuple[str, tuple[int, int]]:
    # S_GPROC32/S_LPROC32: kind(2) pParent(4) pEnd(4) pNext(4) len(4) dbgStart(4) dbgEnd(4) type(4) offset(4) seg(2) flags(1) name\0
    try:
        if kind in (0x1110, 0x110F):
            if len(rec) < 39:
                return "", (0, 0)
            offset = struct.unpack_from("<I", rec, 32)[0]
            seg = struct.unpack_from("<H", rec, 36)[0]
            name_bytes = rec[39:]
            nul = name_bytes.find(b"\x00")
            name = name_bytes[:nul if nul >= 0 else len(name_bytes)].decode("utf-8", "replace")
            return name, (seg, offset)
        if kind in (0x110E, 0x1125, 0x110D):
            # S_PUB32: kind(2) flags(4) offset(4) seg(2) name\0
            if len(rec) < 14:
                return "", (0, 0)
            offset = struct.unpack_from("<I", rec, 6)[0]
            seg = struct.unpack_from("<H", rec, 10)[0]
            name_bytes = rec[12:]
            nul = name_bytes.find(b"\x00")
            name = name_bytes[:nul if nul >= 0 else len(name_bytes)].decode("utf-8", "replace")
            return name, (seg, offset)
    except Exception:
        return "", (0, 0)
    return "", (0, 0)
