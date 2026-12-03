"""UEFI Firmware Volume extractor & safe FFS/FV modifier (`re uefi-extract`, `re uefi-patch`).

Always writes modified images to a new `--out` (or `-patch`) copy; never
modifies the source firmware dump in place. Recalculates `_FVH` 16-bit header
checksum and FFS 8-bit header/data checksums per UEFI PI spec.
"""
from __future__ import annotations

import json
import struct
from pathlib import Path
from typing import Any

from .binview import BinaryView
from .firmwarevolume import FFS_ATTRIB_CHECKSUM, FFS_TYPES, FV_SIGNATURE


def _read_u24(buf: bytes | bytearray, off: int) -> int:
    return buf[off] | (buf[off + 1] << 8) | (buf[off + 2] << 16)


def _fv_header_checksum(hdr: bytes) -> int:
    """Compute 16-bit two's-complement checksum so u16 words of FV header sum to 0."""
    words = struct.unpack_from(f"<{len(hdr) // 2}H", hdr, 0)
    total = sum(words) & 0xFFFF
    return (-total) & 0xFFFF


def _ffs_header_checksum(hdr24: bytes) -> int:
    """Compute 8-bit checksum over the 24-byte FFS header (excluding FileCheckSum & State)."""
    buf = bytearray(hdr24[:24])
    buf[16] = 0  # HeaderCheckSum
    buf[17] = 0  # FileCheckSum
    buf[23] = 0  # State
    return (-sum(buf)) & 0xFF


def _ffs_data_checksum(data: bytes, attribs: int) -> int:
    if attribs & FFS_ATTRIB_CHECKSUM:
        return (-sum(data)) & 0xFF
    return 0xAA


def _scan_fv_offsets(bv: BinaryView) -> list[int]:
    offsets: list[int] = []
    for base, chunk in bv.iter_chunks(overlap=64):
        pos = 0
        while True:
            idx = chunk.find(FV_SIGNATURE, pos)
            if idx == -1:
                break
            fv_off = base + idx - 40
            if fv_off >= 0 and fv_off not in offsets:
                offsets.append(fv_off)
            pos = idx + 4
    return sorted(offsets)


def extract_uefi_fv(path: str | Path, out_dir: str | Path, *, max_files: int = 2000) -> dict[str, Any]:
    """Extract FFS files and leaf sections from UEFI Firmware Volumes to `out_dir`."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    extracted: list[dict[str, Any]] = []

    with BinaryView(path) as bv:
        fv_offsets = _scan_fv_offsets(bv)
        for fv_idx, fv_off in enumerate(fv_offsets):
            hdr = bv.read_at(fv_off, 64)
            if len(hdr) < 56 or hdr[40:44] != FV_SIGNATURE:
                continue
            fv_len = struct.unpack_from("<Q", hdr, 32)[0]
            hdr_len = struct.unpack_from("<H", hdr, 48)[0]
            if fv_len < hdr_len or hdr_len < 56:
                continue

            pos = fv_off + ((hdr_len + 7) & ~7)
            fv_end = min(bv.size, fv_off + fv_len)
            while pos + 24 <= fv_end and len(extracted) < max_files:
                f_hdr = bv.read_at(pos, 24)
                if len(f_hdr) < 24 or f_hdr == b"\xff" * 24 or f_hdr == b"\x00" * 24:
                    break
                guid_hex = f_hdr[:16].hex()
                ftype = f_hdr[18]
                fsize = _read_u24(f_hdr, 20)
                if fsize < 24 or pos + fsize > fv_end:
                    break

                fdir = out / f"fv{fv_idx}_{guid_hex[:12]}"
                fdir.mkdir(parents=True, exist_ok=True)
                payload = bv.read_at(pos + 24, fsize - 24)
                (fdir / "raw.ffs").write_bytes(bv.read_at(pos, fsize))

                # Extract leaf sections if not RAW/PAD
                sec_count = 0
                if ftype not in (0x01, 0xF0):
                    spos = 0
                    while spos + 4 <= len(payload):
                        ssize = _read_u24(payload, spos)
                        stype = payload[spos + 3]
                        if ssize < 4 or spos + ssize > len(payload):
                            break
                        sec_body = payload[spos + 4:spos + ssize]
                        (fdir / f"sec_{sec_count}_{stype:02x}.bin").write_bytes(sec_body)
                        sec_count += 1
                        spos += (ssize + 3) & ~3

                extracted.append({
                    "fv_index": fv_idx,
                    "offset": hex(pos),
                    "guid": guid_hex,
                    "type": FFS_TYPES.get(ftype, hex(ftype)),
                    "size": fsize,
                    "sections": sec_count,
                    "dir": str(fdir),
                })
                pos += (fsize + 7) & ~7

    (out / "manifest.json").write_text(json.dumps(extracted, indent=2), encoding="utf-8")
    return {"ok": True, "fv_count": len(fv_offsets), "extracted_count": len(extracted), "out_dir": str(out), "files": extracted[:50]}


def patch_uefi_ffs(
    src_path: str | Path,
    out_path: str | Path,
    *,
    ffs_offset: int,
    new_payload: bytes | None = None,
    convert_to_pad: bool = False,
) -> dict[str, Any]:
    """Safely modify or PAD-out an FFS file in a copy at `out_path` and fix checksums."""
    src = Path(src_path)
    dst = Path(out_path)
    if src.resolve() == dst.resolve():
        return {"ok": False, "error": "refusing_to_overwrite_original_use_separate_out_path"}

    data = bytearray(src.read_bytes())
    if ffs_offset < 0 or ffs_offset + 24 > len(data):
        return {"ok": False, "error": "ffs_offset_out_of_range"}

    fsize = _read_u24(data, ffs_offset + 20)
    if fsize < 24 or ffs_offset + fsize > len(data):
        return {"ok": False, "error": f"invalid_ffs_size: {fsize}"}

    if convert_to_pad:
        data[ffs_offset + 18] = 0xF0  # EFI_FV_FILETYPE_PAD
        for i in range(ffs_offset + 24, ffs_offset + fsize):
            data[i] = 0xFF
    elif new_payload is not None:
        max_body = fsize - 24
        if len(new_payload) > max_body:
            return {"ok": False, "error": f"payload_too_large: {len(new_payload)} > {max_body}"}
        data[ffs_offset + 24:ffs_offset + 24 + len(new_payload)] = new_payload
        for i in range(ffs_offset + 24 + len(new_payload), ffs_offset + fsize):
            data[i] = 0xFF

    # Recompute FFS header & data checksums
    attribs = data[ffs_offset + 19]
    data[ffs_offset + 16] = _ffs_header_checksum(bytes(data[ffs_offset:ffs_offset + 24]))
    data[ffs_offset + 17] = _ffs_data_checksum(bytes(data[ffs_offset + 24:ffs_offset + fsize]), attribs)

    # Locate enclosing FV and fix its 16-bit header checksum
    fv_off = data.rfind(FV_SIGNATURE, 0, ffs_offset)
    if fv_off >= 40:
        fv_start = fv_off - 40
        hdr_len = struct.unpack_from("<H", data, fv_start + 48)[0]
        if 56 <= hdr_len <= 512 and fv_start + hdr_len <= len(data):
            struct.pack_into("<H", data, fv_start + 50, 0)
            csum = _fv_header_checksum(bytes(data[fv_start:fv_start + hdr_len]))
            struct.pack_into("<H", data, fv_start + 50, csum)

    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(data)
    return {
        "ok": True,
        "out_path": str(dst),
        "ffs_offset": hex(ffs_offset),
        "ffs_size": fsize,
        "action": "converted_to_pad" if convert_to_pad else "payload_replaced",
        "header_checksum": hex(data[ffs_offset + 16]),
        "file_checksum": hex(data[ffs_offset + 17]),
    }


_KNOWN_UEFI_GUIDS = {
    "8c8ce5788a3d4f1c9935896185c32dd3": "EFI_FIRMWARE_FILE_SYSTEM2_GUID",
    "5473c07a3dcb4dca924782e6a9c61c2b": "EFI_FIRMWARE_FILE_SYSTEM3_GUID",
    "ee4e5898391442599d6edc7bd79403cf": "LZMA_CUSTOM_DECOMPRESS_GUID",
    "6dcbd5ed0e8d44f6993c3e7e0e1d7f9f": "EFI_FIRMWARE_MANAGEMENT_CAPSULE_ID_GUID",
}

_IFR_KEYWORDS = (
    b"CFG Lock", b"Above 4G", b"Secure Boot", b"Resizable BAR",
    b"CSM", b"VT-d", b"TPM", b"Overclock", b"Boot Option", b"Fast Boot",
)


def inspect_uefi_capsule(path: str | Path) -> dict[str, Any]:
    """Parse `EFI_CAPSULE_HEADER` / FMP capsule metadata via `BinaryView`."""
    with BinaryView(path) as bv:
        hdr = bv.read_at(0, 64)
        if len(hdr) < 28:
            return {"ok": False, "error": "truncated_capsule_header"}
        guid = hdr[:16].hex()
        hdr_sz, flags, img_sz = struct.unpack_from("<III", hdr, 16)
        plausible = 28 <= hdr_sz <= 4096 and 28 <= img_sz <= bv.size + 4096
        return {
            "ok": True,
            "plausible_capsule": plausible,
            "capsule_guid": guid,
            "known_guid": _KNOWN_UEFI_GUIDS.get(guid),
            "header_size": hdr_sz,
            "flags": hex(flags),
            "capsule_image_size": img_sz,
        }


def scan_uefi_ifr(path: str | Path, *, limit: int = 64) -> dict[str, Any]:
    """Scan a UEFI/BIOS image for HII/IFR setup menu strings (CFG Lock, Above 4G, etc.)."""
    hits: list[dict[str, str]] = []
    with BinaryView(path) as bv:
        for base_off, chunk in bv.iter_chunks(overlap=32):
            for kw in _IFR_KEYWORDS:
                idx = chunk.find(kw)
                if idx != -1:
                    hits.append({"keyword": kw.decode("ascii"), "file_offset": hex(base_off + idx)})
                    if len(hits) >= limit:
                        return {"ok": True, "count": len(hits), "hits": hits}
    return {"ok": True, "count": len(hits), "hits": hits}
