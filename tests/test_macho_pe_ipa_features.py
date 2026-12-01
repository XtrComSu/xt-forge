"""Tests for Mach-O64 (anchors, codesign, deep-macho), sigscan, iOS IPA, PE extra, and live-probe."""
from __future__ import annotations

import json
import plistlib
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _uleb128(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _build_synthetic_macho64(out_path: Path) -> None:
    """Build a valid minimal Mach-O64 (x86_64) with __TEXT,__text, __cstring, LC_FUNCTION_STARTS, and LC_CODE_SIGNATURE."""
    text_va = 0x100001000
    text_off = 0x1000
    # Function at +0x0 (0x100001000): push rbp; mov rbp, rsp; lea rdi, [rip + disp]; ret
    # cstring at 0x100001100 ("stack overflow (%s)\0")
    # lea at 0x100001004 (len 7 -> next_ip = 0x10000100b), disp = 0x1100 - 0x100b = 0xf5
    cstr_va = 0x100001100
    cstr_off = 0x1100
    disp = cstr_va - (text_va + 4 + 7)
    code = b"\x55\x48\x89\xe5\x48\x8d\x3d" + struct.pack("<i", disp) + b"\xc3"

    # LC_FUNCTION_STARTS at 0x1200: delta from __TEXT vmaddr (0x100000000) = 0x1000
    fs_off = 0x1200
    fs_blob = _uleb128(0x1000) + b"\x00"

    # LC_CODE_SIGNATURE SuperBlob at 0x1300
    cs_off = 0x1300
    ident = b"com.example.demoapp\x00"
    team = b"TEAM123456\x00"
    # CodeDirectory header (52 bytes) + ident + team
    cd_hdr_len = 52
    cd_len = cd_hdr_len + len(ident) + len(team)
    cd = struct.pack(
        ">IIIIIIIIIBBBBI",
        0xFADE0C02,  # CSMAGIC_CODEDIRECTORY
        cd_len,
        0x20400,     # version >= 0x20200
        0x00010000,  # CS_RUNTIME
        cd_len,      # hashOffset
        cd_hdr_len,  # identOffset
        0,           # nSpecialSlots
        4,           # nCodeSlots
        0x1200,      # codeLimit
        32,          # hashSize
        2,           # hashType = sha256
        0,           # platform
        12,          # pageSize = 4096
        0,           # spare2
    ) + struct.pack(">II", 0, cd_hdr_len + len(ident)) + ident + team
    # Note: cd_hdr_len is 44 (from >IIIIIIIIIBBBBI) + 8 (from >II) = 52 bytes!
    ent_xml = plistlib.dumps({"com.apple.security.app-sandbox": True})
    ent_blob = struct.pack(">II", 0xFADE7171, 8 + len(ent_xml)) + ent_xml

    sb_hdr_len = 12 + 2 * 8
    cd_off = sb_hdr_len
    ent_off = cd_off + len(cd)
    sb_len = ent_off + len(ent_blob)
    superblob = (
        struct.pack(">III", 0xFADE0CC0, sb_len, 2)
        + struct.pack(">II", 0, cd_off)
        + struct.pack(">II", 5, ent_off)
        + cd
        + ent_blob
    )

    # Build load commands: LC_SEGMENT_64 (__TEXT with 2 sections), LC_LOAD_DYLIB, LC_FUNCTION_STARTS, LC_CODE_SIGNATURE
    sec_text = (
        b"__text".ljust(16, b"\x00")
        + b"__TEXT".ljust(16, b"\x00")
        + struct.pack("<QQIIIII", text_va, len(code), text_off, 4, 0, 0, 0x80000400)
        + struct.pack("<III", 0, 0, 0)
    )
    sec_cstr = (
        b"__cstring".ljust(16, b"\x00")
        + b"__TEXT".ljust(16, b"\x00")
        + struct.pack("<QQIIIII", cstr_va, 32, cstr_off, 0, 0, 0, 2)
        + struct.pack("<III", 0, 0, 0)
    )
    lc_seg = (
        struct.pack("<II", 0x19, 72 + 160)
        + b"__TEXT".ljust(16, b"\x00")
        + struct.pack("<QQQQIIII", 0x100000000, 0x2000, 0, 0x2000, 7, 5, 2, 0)
        + sec_text
        + sec_cstr
    )
    dylib_name = b"/usr/lib/libSystem.B.dylib\x00"
    while (24 + len(dylib_name)) % 8:
        dylib_name += b"\x00"
    lc_dylib = struct.pack("<IIIIII", 0xC, 24 + len(dylib_name), 24, 0, 0x10000, 0x10000) + dylib_name
    lc_fs = struct.pack("<IIII", 0x26, 16, fs_off, len(fs_blob))
    lc_cs = struct.pack("<IIII", 0x1D, 16, cs_off, len(superblob))

    cmds = lc_seg + lc_dylib + lc_fs + lc_cs
    hdr = struct.pack("<8I", 0xFEEDFACF, 0x01000007, 3, 2, 4, len(cmds), 0x00200000, 0)

    buf = bytearray(0x2000)
    buf[0:32] = hdr
    buf[32:32 + len(cmds)] = cmds
    buf[text_off:text_off + len(code)] = code
    buf[cstr_off:cstr_off + 20] = b"stack overflow (%s)\x00"
    buf[fs_off:fs_off + len(fs_blob)] = fs_blob
    buf[cs_off:cs_off + len(superblob)] = superblob
    out_path.write_bytes(bytes(buf))


class TestMachOPeIpaFeatures(unittest.TestCase):
    def _cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "xtforge.cli", *args, "--json"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=30,
        )

    def test_macho_anchors_codesign_deep_and_sigscan(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            macho = Path(td) / "demo_macho"
            _build_synthetic_macho64(macho)

            # 1. re anchors with space in --target
            res_a = self._cli("re", "anchors", str(macho), "--target", "stack overflow")
            self.assertEqual(res_a.returncode, 0, res_a.stdout + res_a.stderr)
            da = json.loads(res_a.stdout)
            self.assertTrue(da["ok"], da)
            self.assertEqual(da["format"], "macho64")
            self.assertEqual(da["anchors_resolved"], 1, da)
            self.assertEqual(da["results"]["stack overflow"]["xrefs"][0]["function_va"], "0x100001000")

            # 2. re codesign
            res_c = self._cli("re", "codesign", str(macho))
            self.assertEqual(res_c.returncode, 0, res_c.stdout + res_c.stderr)
            dc = json.loads(res_c.stdout)
            self.assertTrue(dc["signed"])
            self.assertEqual(dc["identifier"], "com.example.demoapp")
            self.assertEqual(dc["team_id"], "TEAM123456")
            self.assertTrue(dc["cs_runtime"])
            self.assertTrue(dc["entitlements"].get("com.apple.security.app-sandbox"))

            # 3. re deep-macho & re deep
            res_dm = self._cli("re", "deep-macho", str(macho))
            self.assertEqual(res_dm.returncode, 0, res_dm.stdout + res_dm.stderr)
            ddm = json.loads(res_dm.stdout)
            self.assertEqual(ddm["function_starts_count"], 1)
            self.assertIn("/usr/lib/libSystem.B.dylib", ddm["dylibs"])

            # 4. re sigscan with wildcards + --unique
            res_s = self._cli("re", "sigscan", str(macho), "--pattern", "55 48 89 e5 48 8d 3d ?? ?? ?? ?? c3", "--unique")
            self.assertEqual(res_s.returncode, 0, res_s.stdout + res_s.stderr)
            ds = json.loads(res_s.stdout)
            self.assertTrue(ds["ok"])
            self.assertTrue(ds["unique"])
            self.assertEqual(ds["hits"][0]["va"], "0x100001000")

    def test_ios_ipa_inspection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            macho = Path(td) / "DemoApp"
            _build_synthetic_macho64(macho)
            ipa_path = Path(td) / "DemoApp.ipa"

            info_bytes = plistlib.dumps({
                "CFBundleIdentifier": "com.example.demoapp",
                "CFBundleName": "DemoApp",
                "CFBundleShortVersionString": "1.2.3",
                "CFBundleExecutable": "DemoApp",
                "MinimumOSVersion": "15.0",
            })
            prov_xml = plistlib.dumps({
                "TeamName": "Example Org",
                "TeamIdentifier": ["TEAM123456"],
                "Entitlements": {"get-task-allow": True},
            })
            prov_cms = b"\x30\x82\x01\x00" + prov_xml + b"\x00\x00"

            with zipfile.ZipFile(ipa_path, "w") as zf:
                zf.writestr("Payload/DemoApp.app/Info.plist", info_bytes)
                zf.writestr("Payload/DemoApp.app/embedded.mobileprovision", prov_cms)
                zf.writestr("Payload/DemoApp.app/Frameworks/CoreKit.framework/CoreKit", b"stub")
                zf.write(macho, "Payload/DemoApp.app/DemoApp")

            res = self._cli("re", "ipa", str(ipa_path))
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            data = json.loads(res.stdout)
            self.assertTrue(data["ok"], data)
            self.assertEqual(data["bundle_id"], "com.example.demoapp")
            self.assertEqual(data["mobileprovision"]["team_name"], "Example Org")
            self.assertTrue(data["mobileprovision"]["get_task_allow"])
            self.assertIn("CoreKit.framework", data["frameworks"])
            self.assertTrue(data["codesign"]["signed"])

    def test_pe_rich_and_overlay(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pe_path = Path(td) / "rich.exe"
            buf = bytearray(0x400)
            buf[0:2] = b"MZ"
            struct.pack_into("<I", buf, 0x3C, 0x100)
            # Rich header between 0x80 and 0x100 with xor_key = 0x12345678
            key = 0x12345678
            struct.pack_into("<4I", buf, 0x80, 0x536E6144 ^ key, key, key, key)
            struct.pack_into("<II", buf, 0x90, 0x01047800 ^ key, 3 ^ key)
            buf[0x98:0x9C] = b"Rich"
            struct.pack_into("<I", buf, 0x9C, key)
            # PE header at 0x100, 1 section ending at 0x400
            buf[0x100:0x104] = b"PE\x00\x00"
            struct.pack_into("<HHIIIHH", buf, 0x104, 0x8664, 1, 0, 0, 0, 0xF0, 0x22)
            struct.pack_into("<H", buf, 0x118, 0x20B)
            struct.pack_into("<I", buf, 0x118 + 108, 16)
            # Section header at 0x118 + 0xF0 = 0x208
            buf[0x208:0x210] = b".text\x00\x00\x00"
            struct.pack_into("<IIII", buf, 0x210, 0x200, 0x1000, 0x200, 0x200)
            # Append trailing zip overlay
            pe_path.write_bytes(bytes(buf) + b"PK\x03\x04overlay_payload")

            r_rich = self._cli("re", "pe", "rich", str(pe_path))
            self.assertEqual(r_rich.returncode, 0, r_rich.stdout + r_rich.stderr)
            dr = json.loads(r_rich.stdout)
            self.assertTrue(dr["present"])
            self.assertEqual(dr["entries"][0]["count"], 3)

            r_ov = self._cli("re", "pe", "overlay", str(pe_path))
            self.assertEqual(r_ov.returncode, 0, r_ov.stdout + r_ov.stderr)
            dov = json.loads(r_ov.stdout)
            self.assertTrue(dov["present"])
            self.assertEqual(dov["magic_hint"], "zip")

    def test_live_probe_rejects_non_numeric_pid_cleanly(self) -> None:
        res = self._cli("re", "live-probe", "/tmp/some/binary/path")
        data = json.loads(res.stdout)
        self.assertFalse(data["ok"])
        self.assertIn("numeric PID", data["error"])


if __name__ == "__main__":
    unittest.main()
