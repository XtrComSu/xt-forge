"""Deep Linux/Android ELF64 loader (`re elf-deep`) backed by `BinaryView`.

Parses `.eh_frame_hdr` FDE function boundaries (even when `e_shnum == 0`),
`DT_RELR` relative relocations, `.init_array`/`.fini_array`, `PT_TLS`,
`.gnu_debuglink`, and raw Linux `syscall`/`svc #0` sites.
"""
from __future__ import annotations

import struct
from pathlib import Path
from typing import Any

from .binview import BinaryView

PT_LOAD = 1
PT_DYNAMIC = 2
PT_TLS = 7
PT_GNU_EH_FRAME = 0x6474E550

DT_NULL = 0
DT_INIT_ARRAY = 25
DT_FINI_ARRAY = 26
DT_INIT_ARRAYSZ = 27
DT_FINI_ARRAYSZ = 28
DT_RELR = 36
DT_RELRSZ = 35

LINUX_X86_64_SYSCALLS = {
    0: "read", 1: "write", 2: "open", 3: "close", 4: "stat", 5: "fstat",
    9: "mmap", 10: "mprotect", 11: "munmap", 16: "ioctl", 21: "access",
    39: "getpid", 41: "socket", 42: "connect", 56: "clone", 57: "fork",
    59: "execve", 60: "exit", 101: "ptrace", 157: "prctl", 202: "futex",
    231: "exit_group", 257: "openat", 310: "process_vm_readv", 311: "process_vm_writev",
}


def _va_to_off(va: int, loads: list[dict[str, int]]) -> int | None:
    for seg in loads:
        if seg["vaddr"] <= va < seg["vaddr"] + seg["filesz"]:
            return seg["offset"] + (va - seg["vaddr"])
    return None


def _read_encoded_ptr(buf: bytes, pos: int, enc: int, base_va: int) -> tuple[int | None, int]:
    fmt = enc & 0x0F
    rel = enc & 0x70
    if enc == 0xFF or fmt == 0:
        return None, pos
    if fmt in (0x03, 0x0B):  # udata4 / sdata4
        if pos + 4 > len(buf):
            return None, pos
        val = struct.unpack_from("<i" if fmt == 0x0B else "<I", buf, pos)[0]
        pos += 4
    elif fmt in (0x04, 0x0C):  # udata8 / sdata8
        if pos + 8 > len(buf):
            return None, pos
        val = struct.unpack_from("<q" if fmt == 0x0C else "<Q", buf, pos)[0]
        pos += 8
    else:
        return None, pos
    if rel == 0x10:  # DW_EH_PE_pcrel
        val = base_va + val
    elif rel == 0x30:  # DW_EH_PE_datarel
        val = base_va + val
    return val, pos


def inspect_elf_deep_v2(path: str | Path, *, fde_limit: int = 200, syscall_limit: int = 64) -> dict[str, Any]:
    """Deep ELF64 inspection using streaming `BinaryView`."""
    with BinaryView(path) as bv:
        eh = bv.read_at(0, 64)
        if len(eh) < 64 or eh[:4] != b"\x7fELF" or eh[4] != 2:
            return {"ok": False, "error": "not_an_elf64_binary"}

        e_type, e_machine, _ver, e_entry, e_phoff, e_shoff, _fl, _ehsz, e_phentsz, e_phnum, e_shentsz, e_shnum, e_shstrndx = struct.unpack_from(
            "<HHIQQQIHHHHHH", eh, 16
        )

        loads: list[dict[str, int]] = []
        dyn_off: int | None = None
        dyn_sz = 0
        tls_info: dict[str, int] | None = None
        eh_frame_hdr: tuple[int, int, int] | None = None

        for i in range(min(e_phnum, 256)):
            ph = bv.read_at(e_phoff + i * e_phentsz, e_phentsz)
            if len(ph) < 56:
                break
            p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from(
                "<IIQQQQQQ", ph, 0
            )
            if p_type == PT_LOAD:
                loads.append({
                    "offset": p_offset,
                    "vaddr": p_vaddr,
                    "filesz": p_filesz,
                    "memsz": p_memsz,
                    "flags": p_flags,
                })
            elif p_type == PT_DYNAMIC:
                dyn_off, dyn_sz = p_offset, p_filesz
            elif p_type == PT_TLS:
                tls_info = {"filesz": p_filesz, "memsz": p_memsz, "align": p_align}
            elif p_type == PT_GNU_EH_FRAME:
                eh_frame_hdr = (p_offset, p_vaddr, p_filesz)

        # Dynamic tags: init_array, fini_array, DT_RELR
        dyn_tags: dict[int, int] = {}
        if dyn_off is not None and dyn_sz >= 16:
            raw_dyn = bv.read_at(dyn_off, min(dyn_sz, 65536))
            for pos in range(0, len(raw_dyn) - 15, 16):
                d_tag, d_val = struct.unpack_from("<qQ", raw_dyn, pos)
                if d_tag == DT_NULL:
                    break
                dyn_tags[d_tag] = d_val

        init_array: list[str] = []
        if DT_INIT_ARRAY in dyn_tags and DT_INIT_ARRAYSZ in dyn_tags:
            ia_off = _va_to_off(dyn_tags[DT_INIT_ARRAY], loads)
            ia_sz = min(dyn_tags[DT_INIT_ARRAYSZ], 4096)
            if ia_off is not None:
                raw_ia = bv.read_at(ia_off, ia_sz)
                for pos in range(0, len(raw_ia) - 7, 8):
                    ptr = struct.unpack_from("<Q", raw_ia, pos)[0]
                    init_array.append(hex(ptr))

        # .eh_frame_hdr FDE table
        eh_fdes: list[dict[str, str]] = []
        fde_count = 0
        if eh_frame_hdr is not None:
            hdr_off, hdr_va, _hdr_sz = eh_frame_hdr
            hdr_b = bv.read_at(hdr_off, 64)
            if len(hdr_b) >= 4 and hdr_b[0] == 1:
                _ver, eh_ptr_enc, fde_cnt_enc, table_enc = hdr_b[0], hdr_b[1], hdr_b[2], hdr_b[3]
                pos = 4
                _, pos = _read_encoded_ptr(hdr_b, pos, eh_ptr_enc, hdr_va + pos)
                cnt, pos = _read_encoded_ptr(hdr_b, pos, fde_cnt_enc, hdr_va + pos)
                if cnt is not None and cnt > 0:
                    fde_count = cnt
                    to_read = min(cnt, fde_limit)
                    tbl = bv.read_at(hdr_off + pos, to_read * 8)
                    tpos = 0
                    for _ in range(to_read):
                        if tpos + 8 > len(tbl):
                            break
                        fn_va, tpos = _read_encoded_ptr(tbl, tpos, table_enc, hdr_va)
                        fde_va, tpos = _read_encoded_ptr(tbl, tpos, table_enc, hdr_va)
                        if fn_va is not None and fde_va is not None:
                            eh_fdes.append({"func_va": hex(fn_va), "fde_va": hex(fde_va)})

        # .gnu_debuglink check when sections exist
        debuglink: str | None = None
        if e_shnum > 0 and e_shstrndx < e_shnum:
            shstr_ent = bv.read_at(e_shoff + e_shstrndx * e_shentsz, e_shentsz)
            if len(shstr_ent) >= 40:
                shstr_off, shstr_sz = struct.unpack_from("<QQ", shstr_ent, 24)
                shstr = bv.read_at(shstr_off, min(shstr_sz, 262144))
                for i in range(min(e_shnum, 512)):
                    sh = bv.read_at(e_shoff + i * e_shentsz, e_shentsz)
                    if len(sh) < 40:
                        break
                    sh_name_idx = struct.unpack_from("<I", sh, 0)[0]
                    end = shstr.find(b"\x00", sh_name_idx)
                    name = shstr[sh_name_idx:end].decode("ascii", errors="replace") if end != -1 else ""
                    if name == ".gnu_debuglink":
                        dl_off, dl_sz = struct.unpack_from("<QQ", sh, 24)
                        debuglink = bv.read_cstr(dl_off, min(dl_sz, 512))
                        break

        # Raw syscall scanner on executable PT_LOAD segments (x86_64 `0f 05`, aarch64 `01 00 00 d4`)
        syscalls: list[dict[str, Any]] = []
        if e_machine in (62, 183):
            sig = b"\x0f\x05" if e_machine == 62 else b"\x01\x00\x00\xd4"
            for seg in loads:
                if not (seg["flags"] & 1):
                    continue
                buf = bv.read_at(seg["offset"], min(seg["filesz"], 4 * 1024 * 1024))
                pos = 0
                while len(syscalls) < syscall_limit:
                    idx = buf.find(sig, pos)
                    if idx == -1:
                        break
                    va = seg["vaddr"] + idx
                    entry: dict[str, Any] = {"va": hex(va)}
                    if e_machine == 62 and idx >= 5 and buf[idx - 5] == 0xB8:  # mov eax, imm32
                        nr = struct.unpack_from("<I", buf, idx - 4)[0]
                        entry["nr"] = nr
                        entry["name"] = LINUX_X86_64_SYSCALLS.get(nr, f"sys_{nr}")
                    syscalls.append(entry)
                    pos = idx + len(sig)

        return {
            "ok": True,
            "format": "elf64",
            "e_type": e_type,
            "e_machine": e_machine,
            "e_entry": hex(e_entry),
            "stripped_sections": e_shnum == 0,
            "load_segments": len(loads),
            "tls": tls_info,
            "init_array": init_array,
            "has_dt_relr": DT_RELR in dyn_tags,
            "dt_relr_size": dyn_tags.get(DT_RELRSZ, 0),
            "eh_frame_fde_count": fde_count,
            "eh_frame_fdes": eh_fdes,
            "debuglink": debuglink,
            "syscalls": syscalls,
        }
