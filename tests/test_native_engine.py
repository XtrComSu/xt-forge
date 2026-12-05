"""Tests for the independent xtforge native RE engine (replacing external borer)."""
from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path

from xtforge.core.re.native_engine import dispatch_native, scan_xrefs_native


class TestNativeEngine(unittest.TestCase):
    def test_xrefs_hexdump_strings_search_and_shape(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            elf_p = Path(td) / "sample.elf"
            buf = bytearray(0x3000)
            # Minimal ELF64 with 1 PT_LOAD at VMA 0x100000, offset 0, filesz 0x3000
            buf[0:16] = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
            struct.pack_into("<HHIQQQIHHHHHH", buf, 16, 3, 62, 1, 0x101000, 64, 0, 0, 64, 56, 1, 64, 0, 0)
            struct.pack_into("<IIQQQQQQ", buf, 64, 1, 5, 0, 0x100000, 0x100000, 0x3000, 0x3000, 0x1000)

            # At file offset 0x1000 (VA 0x101000): `call 0x102000` (rel32 = 0x1000 - 5 = 0xFFB)
            buf[0x1000] = 0xE8
            struct.pack_into("<i", buf, 0x1001, 0x102000 - (0x101000 + 5))
            # At file offset 0x1010 (VA 0x101010): `lea rdi, [rip + disp32]` -> 0x102000 (disp = 0x102000 - (0x101010 + 7))
            buf[0x1010:0x1013] = b"\x48\x8d\x3d"
            struct.pack_into("<i", buf, 0x1013, 0x102000 - (0x101010 + 7))
            buf[0x1017] = 0xC3
            # String at 0x2000 (VA 0x102000)
            buf[0x2000:0x200D] = b"hello_native\x00"
            elf_p.write_bytes(buf)

            xrefs = scan_xrefs_native(elf_p, "0x102000")
            self.assertTrue(xrefs["ok"])
            self.assertEqual(xrefs["engine"], "xtforge_native")
            self.assertEqual(xrefs["count"], 2)
            kinds = {x["kind"] for x in xrefs["xrefs"]}
            self.assertEqual(kinds, {"call", "lea_rip"})

            info = dispatch_native("info", elf_p)
            self.assertTrue(info["ok"])
            self.assertEqual(info["engine"], "xtforge_native")

            hd = dispatch_native("hexdump", elf_p, "0x102000", "16")
            self.assertTrue(hd["ok"])
            self.assertIn("hello_native", hd["lines"][0])

            strs = dispatch_native("findstr", elf_p, "hello_native")
            self.assertTrue(strs["ok"])
            self.assertEqual(strs["count"], 1)

            dec = dispatch_native("decompile", elf_p, "0x101000")
            self.assertTrue(dec["ok"])
            self.assertEqual(dec["engine"], "xtforge_native")


if __name__ == "__main__":
    unittest.main()
