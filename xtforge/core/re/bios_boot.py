"""BIOS SPI Flash Descriptor (IFD), Capsule, and Boot Image analyzer (`re bios-info`, `re boot-image`).

Backed by `BinaryView` so multi-GB disk/boot images are inspected without
loading them into RAM.
"""
from __future__ import annotations

import struct
import zlib
from pathlib import Path
from typing import Any

from .binview import BinaryView

_IFD_SIG = struct.pack("<I", 0x0FF0A55A)
_IFD_REGIONS = ("Descriptor", "BIOS", "ME", "GbE", "PlatformData")


def inspect_bios_flash(path: str | Path) -> dict[str, Any]:
    """Inspect Intel Flash Descriptor (IFD), BIOS capsules, and vendor markers."""
    with BinaryView(path) as bv:
        head = bv.read_at(0, 4096)
        ifd_info: dict[str, Any] | None = None

        for off in (0x10, 0x0):
            if len(head) >= off + 0x50 and head[off:off + 4] == _IFD_SIG:
                flmap0 = struct.unpack_from("<I", head, off + 4)[0]
                frba = ((flmap0 >> 16) & 0xFF) << 4
                regions: list[dict[str, Any]] = []
                if frba + 20 <= len(head):
                    for idx, name in enumerate(_IFD_REGIONS):
                        freg = struct.unpack_from("<I", head, frba + idx * 4)[0]
                        base = (freg & 0x7FFF) << 12
                        limit = (((freg >> 16) & 0x7FFF) << 12) | 0xFFF
                        if limit >= base and freg != 0x00007FFF:
                            regions.append({"name": name, "base": hex(base), "limit": hex(limit), "size": limit - base + 1})
                ifd_info = {"offset": hex(off), "frba": hex(frba), "regions": regions}
                break

        markers: list[str] = []
        for sig in (b"$PFAT", b"$_IFLASH", b"AMIBIOS", b"_FVH", b"EFI PART"):
            if sig in head:
                markers.append(sig.decode("ascii", errors="replace"))

        return {
            "ok": True,
            "size_bytes": bv.size,
            "ifd": ifd_info,
            "markers": markers,
        }


def inspect_boot_image(path: str | Path) -> dict[str, Any]:
    """Inspect MBR, GPT, Android `boot.img`, U-Boot `uImage`/FIT, and Linux `bzImage`."""
    with BinaryView(path) as bv:
        s0 = bv.read_at(0, 1024)
        s1 = bv.read_at(512, 512)
        results: dict[str, Any] = {"ok": True, "size_bytes": bv.size, "formats": []}

        # 1. Android boot.img (`ANDROID!`)
        if s0[:8] == b"ANDROID!":
            k_sz, k_addr, r_sz, r_addr, s_sz, _s_addr, _tags, page_sz = struct.unpack_from("<8I", s0, 8)
            cmdline = s0[64:576].split(b"\x00", 1)[0].decode("ascii", errors="replace")
            results["formats"].append("android_bootimg")
            results["android_bootimg"] = {
                "kernel_size": k_sz,
                "kernel_addr": hex(k_addr),
                "ramdisk_size": r_sz,
                "ramdisk_addr": hex(r_addr),
                "page_size": page_sz,
                "cmdline": cmdline,
            }

        # 2. U-Boot legacy uImage (`0x27051956`)
        if len(s0) >= 64 and struct.unpack_from(">I", s0, 0)[0] == 0x27051956:
            _magic, _hcrc, _time, dsz, load, ep, dcrc, os_id, arch_id, img_type, comp = struct.unpack_from(
                ">7I4B", s0, 0
            )
            name = s0[32:64].split(b"\x00", 1)[0].decode("ascii", errors="replace")
            results["formats"].append("uboot_uimage")
            results["uboot_uimage"] = {
                "name": name,
                "size": dsz,
                "load_addr": hex(load),
                "entry_point": hex(ep),
                "os": os_id,
                "arch": arch_id,
                "type": img_type,
                "compression": comp,
            }

        # 3. FDT / FIT (`0xD00DFEED`)
        if len(s0) >= 8 and struct.unpack_from(">I", s0, 0)[0] == 0xD00DFEED:
            total_sz = struct.unpack_from(">I", s0, 4)[0]
            results["formats"].append("fdt_or_fit")
            results["fdt_total_size"] = total_sz

        # 4. Linux x86 bzImage (`HdrS` at 0x202)
        if len(s0) >= 0x220 and s0[0x202:0x206] == b"HdrS":
            proto_ver = struct.unpack_from("<H", s0, 0x206)[0]
            kver_off = struct.unpack_from("<H", s0, 0x20E)[0]
            kver = bv.read_cstr(0x200 + kver_off, 128) if kver_off else ""
            results["formats"].append("linux_bzimage")
            results["linux_bzimage"] = {"protocol_version": f"{proto_ver >> 8}.{proto_ver & 0xFF}", "kernel_version": kver}

        # 5. MBR (`0x55AA` at 510)
        if len(s0) >= 512 and s0[510:512] == b"\x55\xaa":
            mbr_parts: list[dict[str, Any]] = []
            for i in range(4):
                ent = s0[446 + i * 16:462 + i * 16]
                status, ptype = ent[0], ent[4]
                lba_start, sectors = struct.unpack_from("<II", ent, 8)
                if ptype != 0:
                    mbr_parts.append({
                        "index": i + 1,
                        "bootable": status == 0x80,
                        "type": hex(ptype),
                        "lba_start": lba_start,
                        "sectors": sectors,
                    })
            if mbr_parts:
                results["formats"].append("mbr")
                results["mbr_partitions"] = mbr_parts

        # 6. GPT (`EFI PART` at LBA 1 = offset 512)
        if len(s1) >= 92 and s1[:8] == b"EFI PART":
            hdr_sz, hdr_crc = struct.unpack_from("<II", s1, 12)
            part_lba, num_parts, part_ent_sz = struct.unpack_from("<QII", s1, 72)
            crc_check = None
            if 92 <= hdr_sz <= 512:
                tmp = bytearray(s1[:hdr_sz])
                struct.pack_into("<I", tmp, 16, 0)
                crc_check = (zlib.crc32(tmp) & 0xFFFFFFFF) == hdr_crc
            gpt_parts: list[dict[str, Any]] = []
            if part_ent_sz >= 128 and num_parts > 0:
                ent_base = part_lba * 512
                for i in range(min(num_parts, 32)):
                    ent = bv.read_at(ent_base + i * part_ent_sz, 128)
                    if len(ent) < 128 or ent[:16] == b"\x00" * 16:
                        continue
                    first_lba, last_lba = struct.unpack_from("<QQ", ent, 32)
                    pname = ent[56:128].decode("utf-16-le", errors="replace").rstrip("\x00")
                    gpt_parts.append({
                        "index": i + 1,
                        "type_guid": ent[:16].hex(),
                        "first_lba": first_lba,
                        "last_lba": last_lba,
                        "name": pname,
                    })
            results["formats"].append("gpt")
            results["gpt"] = {"header_crc_valid": crc_check, "partitions": gpt_parts}

        return results


def inspect_android_images(path: str | Path) -> dict[str, Any]:
    """Inspect Android `vbmeta` (`AVB0`), `vendor_boot` (`VNDRBOOT`), `sparse` (`0xED26FF3A`), and `super` LP metadata."""
    with BinaryView(path) as bv:
        s0 = bv.read_at(0, 4096)
        out: dict[str, Any] = {"ok": True, "size_bytes": bv.size, "detected": []}

        # 1. AVB0 vbmeta
        if s0[:4] == b"AVB0" and len(s0) >= 256:
            avb_maj, avb_min, _auth_sz, _aux_sz = struct.unpack_from(">IIQQ", s0, 4)
            flags = struct.unpack_from(">I", s0, 120)[0]
            rel = s0[128:176].split(b"\x00", 1)[0].decode("ascii", errors="replace")
            out["detected"].append("vbmeta_avb0")
            out["vbmeta"] = {
                "avb_version": f"{avb_maj}.{avb_min}",
                "flags": hex(flags),
                "verification_disabled": bool(flags & 2),
                "hashtree_disabled": bool(flags & 1),
                "release_string": rel,
            }

        # 2. vendor_boot (VNDRBOOT)
        if s0[:8] == b"VNDRBOOT" and len(s0) >= 64:
            hdr_ver, page_sz, k_addr, r_addr, v_ramdisk_sz = struct.unpack_from("<5I", s0, 8)
            out["detected"].append("vendor_boot")
            out["vendor_boot"] = {
                "header_version": hdr_ver,
                "page_size": page_sz,
                "kernel_addr": hex(k_addr),
                "ramdisk_addr": hex(r_addr),
                "ramdisk_size": v_ramdisk_sz,
            }

        # 3. Android sparse image (0xED26FF3A)
        if len(s0) >= 28 and struct.unpack_from("<I", s0, 0)[0] == 0xED26FF3A:
            maj, min_v, fhdr_sz, chdr_sz, blk_sz, tot_blks, tot_chunks, _csum = struct.unpack_from("<HHHHIIII", s0, 4)
            out["detected"].append("android_sparse")
            out["android_sparse"] = {
                "version": f"{maj}.{min_v}",
                "block_size": blk_sz,
                "total_blocks": tot_blks,
                "total_chunks": tot_chunks,
                "uncompressed_bytes": blk_sz * tot_blks,
            }

        # 4. Android super.img LP_METADATA_GEOMETRY_MAGIC (0x616c4467 at 0x1000)
        geom = bv.read_at(0x1000, 64)
        if len(geom) >= 16 and struct.unpack_from("<I", geom, 0)[0] == 0x616C4467:
            out["detected"].append("android_super_lp")
            out["super_lp"] = {"geometry_offset": "0x1000"}

        return out
