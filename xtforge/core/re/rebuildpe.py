"""`re rebuild-pe` / `re iat-rebuild` — reconstruct a loadable PE from a raw,
post-unpack memory image (issues.md §2 item 3/4, §8 Phase 2 item 10).

Scylla-class tools do this against a live, suspended process; this version
works from a flat image file already dumped by `procinst.dump_region` (or any
other means) plus a caller-supplied `base`/section layout, so it has no
dependency on a particular debugger. Only x86-64 (PE32+) is implemented —
issues.md's own campaigns were all x64 targets.
"""
from __future__ import annotations

import struct
from pathlib import Path
from typing import Any

_FILE_ALIGN = 0x200
_SECTION_ALIGN = 0x1000
_IMAGE_SCN_CNT_CODE = 0x00000020
_IMAGE_SCN_MEM_EXECUTE = 0x20000000
_IMAGE_SCN_MEM_READ = 0x40000000
_IMAGE_SCN_MEM_WRITE = 0x80000000


def _align(value: int, boundary: int) -> int:
    return (value + boundary - 1) & ~(boundary - 1)


def rebuild_pe(image_path: str | Path, base: int, out_path: str | Path, *,
               sections: list[dict[str, Any]] | None = None,
               entry_rva: int = 0,
               data_directories: dict[int, tuple[int, int]] | None = None) -> dict[str, Any]:
    """Wrap a raw memory image in a minimal, loadable PE32+ header.

    `sections`, if given, is `[{"name", "rva", "vsize", "characteristics"}]`
    with `rva` relative to `base`. Without it, the whole image becomes one
    read/write/execute section — the common post-unpack case where the
    original section boundaries are already lost. `data_directories` maps a
    directory index (1 = import table) to `(rva, size)`, for `iat_rebuild` to
    point the import directory at the table it just built.
    """
    p = Path(image_path)
    try:
        image = p.read_bytes()
    except OSError as exc:
        return {"ok": False, "error": str(exc)}

    if not sections:
        sections = [{"name": ".dump", "rva": 0, "vsize": len(image),
                    "characteristics": _IMAGE_SCN_CNT_CODE | _IMAGE_SCN_MEM_EXECUTE
                    | _IMAGE_SCN_MEM_READ | _IMAGE_SCN_MEM_WRITE}]

    num_sections = len(sections)
    dos_header_size = 64
    # Signature(4) + FileHeader(20) + OptionalHeader64(112) + 16 data directories(128).
    # PEFile reads the section table starting at size_of_opt_header bytes past the
    # optional header's start, so that field — and this size — must include the
    # directories, not just the fixed-field part of IMAGE_OPTIONAL_HEADER64.
    nt_header_size = 4 + 20 + 112 + 128
    section_table_size = 40 * num_sections
    headers_size = _align(dos_header_size + nt_header_size + section_table_size, _FILE_ALIGN)

    file_offset = headers_size
    laid_out = []
    for sec in sections:
        raw = image[sec["rva"]: sec["rva"] + sec["vsize"]]
        raw_size = _align(len(raw), _FILE_ALIGN) or _FILE_ALIGN
        laid_out.append({**sec, "file_offset": file_offset, "raw_size": raw_size, "data": raw})
        file_offset += raw_size

    size_of_image = _align(max((s["rva"] + _align(s["vsize"], _SECTION_ALIGN) for s in sections),
                               default=_SECTION_ALIGN), _SECTION_ALIGN)
    size_of_image = max(size_of_image, _align(headers_size, _SECTION_ALIGN))

    dos = bytearray(64)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, dos_header_size)  # e_lfanew: NT headers right after

    nt = bytearray()
    nt += b"PE\x00\x00"
    machine, num_sec, timestamp, ptr_sym, num_sym = 0x8664, num_sections, 0, 0, 0
    size_opt_header = 112 + 128  # fixed fields + 16 data directories
    characteristics = 0x0022  # EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
    nt += struct.pack("<HHIIIHH", machine, num_sec, timestamp, ptr_sym, num_sym,
                      size_opt_header, characteristics)

    code_sections = [s for s in sections if s.get("characteristics", 0) & _IMAGE_SCN_CNT_CODE]
    size_of_code = sum(_align(s["vsize"], _FILE_ALIGN) for s in code_sections)
    base_of_code = code_sections[0]["rva"] if code_sections else 0

    opt = struct.pack(
        "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
        0x20B, 0, 0,                      # Magic (PE32+), linker ver
        size_of_code, 0, 0,                # SizeOfCode, SizeOfInitializedData, SizeOfUninitializedData
        entry_rva, base_of_code,          # AddressOfEntryPoint, BaseOfCode
        base,                              # ImageBase (Q)
        _SECTION_ALIGN, _FILE_ALIGN,       # SectionAlignment, FileAlignment
        0, 0,                              # OS version
        0, 0,                              # Image version
        0, 0,                              # Subsystem version
        0,                                 # Win32VersionValue
        size_of_image, headers_size,       # SizeOfImage, SizeOfHeaders
        0,                                  # CheckSum
        2,                                  # Subsystem (cosmetic; not relevant to static parsing)
        0,                                  # DllCharacteristics
        0x100000, 0x1000, 0x100000, 0x1000,  # stack/heap reserve/commit
        0,                                  # LoaderFlags
        16,                                 # NumberOfRvaAndSizes
    )
    nt += opt
    dirs = bytearray(16 * 8)
    for index, (dir_rva, dir_size) in (data_directories or {}).items():
        struct.pack_into("<II", dirs, index * 8, dir_rva, dir_size)
    nt += bytes(dirs)

    section_table = bytearray()
    for sec in laid_out:
        name = sec["name"].encode("ascii", errors="replace")[:8].ljust(8, b"\x00")
        section_table += struct.pack(
            "<8sIIIIIIHHI", name, sec["vsize"], sec["rva"], sec["raw_size"],
            sec["file_offset"], 0, 0, 0, 0, sec.get("characteristics", 0),
        )

    header_block = bytes(dos) + bytes(nt) + bytes(section_table)
    header_block = header_block.ljust(headers_size, b"\x00")

    out = bytearray(header_block)
    for sec in laid_out:
        out += sec["data"].ljust(sec["raw_size"], b"\x00")

    Path(out_path).write_bytes(bytes(out))
    return {
        "ok": True, "out_path": str(out_path), "image_base": hex(base),
        "entry_rva": hex(entry_rva), "size_of_image": hex(size_of_image),
        "sections": [{"name": s["name"], "rva": hex(s["rva"]), "vsize": s["vsize"],
                     "file_offset": s["file_offset"], "raw_size": s["raw_size"]}
                    for s in laid_out],
    }


def _pack_import_directory(dll_funcs: dict[str, list[str]], *, iat_rva: int,
                           extra_rva: int) -> tuple[bytes, int]:
    """Build descriptors + a fresh ILT/name table in `extra_rva`-relative space,
    while `FirstThunk` keeps pointing at the original `iat_rva` — the exact
    location the already-dumped machine code's call sites already reference,
    so the loader refills the table in place instead of one the code can't see.
    """
    # Laid out as three contiguous regions — descriptors, then every DLL's ILT, then
    # every name/IMAGE_IMPORT_BY_NAME string — so each region's start RVA is known
    # before any bytes are written, and an ILT entry can reference a name-table RVA
    # that hasn't been assembled yet.
    desc_size = (len(dll_funcs) + 1) * 20  # one IMAGE_IMPORT_DESCRIPTOR per DLL + a null terminator
    ilt_sizes = {dll: (len(funcs) + 1) * 8 for dll, funcs in dll_funcs.items()}
    ilt_start = extra_rva + desc_size
    name_start = ilt_start + sum(ilt_sizes.values())

    name_table = bytearray()
    name_cursor = name_start
    dll_name_rvas: dict[str, int] = {}
    func_name_rvas: dict[str, list[int]] = {}
    for dll, funcs in dll_funcs.items():
        dll_name_rvas[dll] = name_cursor
        name_bytes = dll.encode("ascii", errors="replace") + b"\x00"
        name_table += name_bytes
        name_cursor += len(name_bytes)

        func_name_rvas[dll] = []
        for func in funcs:
            func_name_rvas[dll].append(name_cursor)
            entry = struct.pack("<H", 0) + func.encode("ascii", errors="replace") + b"\x00"
            if len(entry) % 2:
                entry += b"\x00"
            name_table += entry
            name_cursor += len(entry)

    ilt_table = bytearray()
    ilt_cursor = ilt_start
    descriptors = []
    iat_cursor = iat_rva
    for dll, funcs in dll_funcs.items():
        ilt_rva = ilt_cursor
        for ibn_rva in func_name_rvas[dll]:
            ilt_table += struct.pack("<Q", ibn_rva)
        ilt_table += struct.pack("<Q", 0)
        ilt_cursor += ilt_sizes[dll]

        descriptors.append((ilt_rva, dll_name_rvas[dll], iat_cursor))
        iat_cursor += ilt_sizes[dll]

    desc_bytes = bytearray()
    for ilt_rva, name_rva, first_thunk in descriptors:
        desc_bytes += struct.pack("<IIIII", ilt_rva, 0, 0, name_rva, first_thunk)
    desc_bytes += struct.pack("<IIIII", 0, 0, 0, 0, 0)  # null terminator

    blob = bytes(desc_bytes) + bytes(ilt_table) + bytes(name_table)
    # Descriptors are placed first, so the import directory's own RVA is extra_rva.
    return blob, extra_rva


def iat_rebuild(pe_path: str | Path, out_path: str | Path, *,
                iat_rva: int, resolved: dict[str, str]) -> dict[str, Any]:
    """Append a rebuilt import directory to a PE produced by `rebuild_pe`.

    `resolved` maps a hex RVA string (unused beyond ordering today — entries are
    grouped by DLL in the order given) to `"module.dll!FunctionName"`, the
    shape a live-process IAT-resolution pass naturally produces.
    """
    from .pe import PEFile

    p = Path(pe_path)
    try:
        data = bytearray(p.read_bytes())
    except OSError as exc:
        return {"ok": False, "error": str(exc)}

    dll_funcs: dict[str, list[str]] = {}
    for spec in resolved.values():
        if "!" not in spec:
            return {"ok": False, "error": f"expected 'module.dll!Function', got: {spec!r}"}
        dll, func = spec.split("!", 1)
        dll_funcs.setdefault(dll, []).append(func)

    pe = PEFile(p)
    existing_sections_raw = pe.sections()
    size_of_image = max((int(s["rva"], 16) + s["virtual_size"] for s in existing_sections_raw),
                       default=len(data))
    extra_rva = _align(size_of_image, _SECTION_ALIGN)

    blob, import_dir_rva = _pack_import_directory(dll_funcs, iat_rva=iat_rva, extra_rva=extra_rva)
    new_section = {"name": ".idata2", "rva": extra_rva, "vsize": len(blob),
                   "characteristics": 0x40000040}  # INITIALIZED_DATA | READ

    # Re-running rebuild_pe is simpler and less error-prone than patching the existing
    # section table/data-directory bytes in place, since it recomputes every offset
    # that a new section shifts. Each existing section's bytes are re-sliced from its
    # own *file* position in the original PE — rebuild_pe's `sections[].rva` is read
    # against a flat image, so the "image" fed to it here is the original PE's raw
    # section bytes concatenated back into one buffer addressed by their own RVAs.
    flat = bytearray(size_of_image + len(blob))
    for sec in existing_sections_raw:
        rva = int(sec["rva"], 16)
        matching = next(s for s in pe._sections if s["virtual_address"] == rva)
        ptr, rsize = matching["pointer_to_raw_data"], matching["raw_size"]
        raw = pe.data[ptr:ptr + rsize]
        flat[rva:rva + len(raw)] = raw
    flat[extra_rva:extra_rva + len(blob)] = blob

    tmp_image_path = Path(out_path).with_suffix(".rawimg.tmp")
    tmp_image_path.write_bytes(bytes(flat))
    try:
        new_sections = [
            {"name": s["name"], "rva": int(s["rva"], 16), "vsize": s["virtual_size"],
             "characteristics": int(s["characteristics"], 16)}
            for s in existing_sections_raw
        ]
        new_sections.append(new_section)
        import_dir_size = len(dll_funcs) * 20 + 20  # descriptors only; adequate for PE loaders
        result = rebuild_pe(tmp_image_path, pe.image_base, out_path,
                            sections=new_sections, entry_rva=pe.entry_point_rva,
                            data_directories={1: (import_dir_rva, import_dir_size)})
    finally:
        tmp_image_path.unlink(missing_ok=True)

    if not result.get("ok"):
        return result
    result["import_directory_rva"] = hex(import_dir_rva)
    result["dlls"] = {dll: funcs for dll, funcs in dll_funcs.items()}
    return result
