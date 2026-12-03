"""Tests for UEFI FV extractor, FFS modifier/checksums, BIOS IFD, and boot images."""
from __future__ import annotations

import struct
import tempfile
import unittest
import zlib
from pathlib import Path

from xtforge.core.re.bios_boot import inspect_bios_flash, inspect_boot_image
from xtforge.core.re.uefi_mod import _ffs_header_checksum, _fv_header_checksum, extract_uefi_fv, patch_uefi_ffs


def _build_synthetic_fv() -> bytes:
    """Construct a valid minimal UEFI Firmware Volume with 1 FFS DRIVER + 1 PE32 section."""
    sec_body = b"MZ\x90\x00" + b"\x00" * 12
    sec_sz = 4 + len(sec_body)
    sec = struct.pack("<I", sec_sz)[:3] + bytes([0x10]) + sec_body  # SECTION_PE32

    ffs_sz = 24 + len(sec)
    ffs_hdr = bytearray(24)
    ffs_hdr[0:16] = b"\x11\x22\x33\x44" * 4
    ffs_hdr[18] = 0x07  # DRIVER
    ffs_hdr[19] = 0x00
    ffs_hdr[20:23] = struct.pack("<I", ffs_sz)[:3]
    ffs_hdr[23] = 0xF8
    ffs_hdr[16] = _ffs_header_checksum(bytes(ffs_hdr))
    ffs_hdr[17] = 0xAA

    fv_len = 0x200
    fv = bytearray(b"\xff" * fv_len)
    fv[40:44] = b"_FVH"
    struct.pack_into("<Q", fv, 32, fv_len)
    struct.pack_into("<H", fv, 48, 56)
    struct.pack_into("<H", fv, 50, 0)
    struct.pack_into("<H", fv, 50, _fv_header_checksum(bytes(fv[:56])))
    fv[56:56 + ffs_sz] = bytes(ffs_hdr) + sec
    return bytes(fv)


class TestUEFIBiosBoot(unittest.TestCase):
    def test_uefi_extract_and_patch_checksums(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            fv_path = td_p / "ovmf.fv"
            fv_path.write_bytes(_build_synthetic_fv())

            ext = extract_uefi_fv(fv_path, td_p / "out")
            self.assertTrue(ext["ok"])
            self.assertEqual(ext["fv_count"], 1)
            self.assertEqual(ext["extracted_count"], 1)
            self.assertTrue((td_p / "out" / "manifest.json").is_file())

            # Refuse overwriting original
            bad = patch_uefi_ffs(fv_path, fv_path, ffs_offset=56, convert_to_pad=True)
            self.assertFalse(bad["ok"])

            # Safe patch to copy and verify FV 16-bit header checksum sums to 0
            patched = td_p / "ovmf-patch.fv"
            res = patch_uefi_ffs(fv_path, patched, ffs_offset=56, convert_to_pad=True)
            self.assertTrue(res["ok"])
            p_bytes = patched.read_bytes()
            self.assertEqual(p_bytes[56 + 18], 0xF0)  # PAD
            words = struct.unpack_from("<28H", p_bytes, 0)
            self.assertEqual(sum(words) & 0xFFFF, 0)

    def test_bios_ifd_and_boot_images(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            # 1. Intel Flash Descriptor (IFD)
            bios_p = td_p / "spi.bin"
            spi = bytearray(0x1000)
            spi[0x10:0x14] = struct.pack("<I", 0x0FF0A55A)
            # frba = 0x40 -> flmap0 = (0x04 << 16)
            struct.pack_into("<I", spi, 0x14, 0x04 << 16)
            # Descriptor region 0..0xFFF, BIOS region 0x1000..0xFFFFF, remaining unused (0x00007FFF)
            struct.pack_into("<IIIII", spi, 0x40, 0x00000000, 0x00FF0001, 0x00007FFF, 0x00007FFF, 0x00007FFF)
            bios_p.write_bytes(spi)
            b_res = inspect_bios_flash(bios_p)
            self.assertTrue(b_res["ok"])
            self.assertIsNotNone(b_res["ifd"])
            self.assertEqual(len(b_res["ifd"]["regions"]), 2)

            # 2. MBR + GPT disk image
            disk_p = td_p / "disk.img"
            img = bytearray(0x4000)
            img[510:512] = b"\x55\xaa"
            img[446 + 4] = 0xEE  # Protective MBR
            struct.pack_into("<II", img, 446 + 8, 1, 100)
            # GPT header at LBA 1 (512)
            img[512:520] = b"EFI PART"
            struct.pack_into("<II", img, 512 + 12, 92, 0)
            struct.pack_into("<QII", img, 512 + 72, 2, 1, 128)
            crc = zlib.crc32(img[512:512 + 92]) & 0xFFFFFFFF
            struct.pack_into("<I", img, 512 + 16, crc)
            # Partition 1 at LBA 2 (1024)
            img[1024:1040] = b"\x28\x73\x2a\xc1" + b"\x00" * 12
            struct.pack_into("<QQ", img, 1024 + 32, 34, 99)
            img[1024 + 56:1024 + 62] = "EFI".encode("utf-16-le")
            disk_p.write_bytes(img)
            g_res = inspect_boot_image(disk_p)
            self.assertTrue(g_res["ok"])
            self.assertIn("mbr", g_res["formats"])
            self.assertIn("gpt", g_res["formats"])
            self.assertTrue(g_res["gpt"]["header_crc_valid"])
            self.assertEqual(g_res["gpt"]["partitions"][0]["name"], "EFI")


if __name__ == "__main__":
    unittest.main()


from xtforge.core.re.android_rom import inspect_rom_props, parse_logcat_and_tombstone
from xtforge.core.re.bios_boot import inspect_android_images
from xtforge.core.re.uefi_mod import inspect_uefi_capsule, scan_uefi_ifr


class TestAndroidROMAndUEFIExtra(unittest.TestCase):
    def test_uefi_capsule_ifr_and_android_images_and_rom(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            cap = td_p / "cap.bin"
            cap_hdr = bytes.fromhex("6dcbd5ed0e8d44f6993c3e7e0e1d7f9f") + struct.pack("<III", 28, 0x10000, 128) + b"CFG Lock\x00"
            cap.write_bytes(cap_hdr)
            self.assertTrue(inspect_uefi_capsule(cap)["plausible_capsule"])
            self.assertGreaterEqual(scan_uefi_ifr(cap)["count"], 1)

            vb = td_p / "vbmeta.img"
            vb_buf = bytearray(256)
            vb_buf[0:4] = b"AVB0"
            struct.pack_into(">IIQQ", vb_buf, 4, 1, 0, 0, 0)
            struct.pack_into(">I", vb_buf, 120, 2)
            vb_buf[128:138] = b"avbtool1.2"
            vb.write_bytes(vb_buf)
            avb_res = inspect_android_images(vb)
            self.assertIn("vbmeta_avb0", avb_res["detected"])
            self.assertTrue(avb_res["vbmeta"]["verification_disabled"])

            prop = td_p / "build.prop"
            prop.write_text("ro.debuggable=1\nro.build.type=userdebug\nro.build.tags=test-keys\n", encoding="utf-8")
            p_res = inspect_rom_props(prop)
            self.assertTrue(p_res["debuggable"])
            self.assertEqual(p_res["build_type"], "userdebug")

            log = td_p / "logcat.txt"
            log.write_text(
                "FATAL EXCEPTION: main\n"
                "avc: denied { read } for pid=123 comm=\"app\" scontext=u:r:untrusted_app:s0 tcontext=u:object_r:sysfs:s0 tclass=file\n"
                "#00 pc 0000000000012340 /system/lib64/libc.so\n",
                encoding="utf-8",
            )
            l_res = parse_logcat_and_tombstone(log)
            self.assertEqual(l_res["avc_denials_count"], 1)
            self.assertEqual(len(l_res["backtrace"]), 1)
