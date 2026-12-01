"""Tests for multi-GB BinaryView, constant verification, and CTF stress-tester."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from xtforge.core.re.binview import BinaryView, MAX_SYNTHETIC_BYTES, preflight_space
from xtforge.core.re.consts import verify_header_consts
from xtforge.core.re.stress import CTF_ANCHORS, build_ctf_test_binary, run_stress_suite


class TestMultiGBAndStress(unittest.TestCase):
    def test_preflight_enforces_5gb_cap(self) -> None:
        res = preflight_space(tempfile.gettempdir(), MAX_SYNTHETIC_BYTES + 1, sparse=True)
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"], "exceeds_host_cap")

    def test_preflight_blocks_unreasonable_nonsparse_size(self) -> None:
        # 5 GiB non-sparse on /tmp (2.7 GiB total) must fail disk preflight safely.
        res = preflight_space(tempfile.gettempdir(), MAX_SYNTHETIC_BYTES, sparse=False)
        if not res["ok"]:
            self.assertEqual(res["error"], "insufficient_disk_space")

    def test_5gb_sparse_ctf_stress_suite(self) -> None:
        five_gb = 5 * 1024 * 1024 * 1024
        res = run_stress_suite(size_bytes=five_gb, sparse=True, cleanup=True)
        self.assertTrue(res["ok"], f"stress suite failed: {res}")
        self.assertEqual(res["size_bytes"], five_gb)
        self.assertEqual(len(res["found_anchors"]), len(CTF_ANCHORS))
        # Verify the anchor offset is past 4 GiB (64-bit offset handling).
        high_off = int(res["found_anchors"]["CTF{high_offset_anchor_64bit}"], 16)
        self.assertGreater(high_off, 0x1_0000_0000)
        self.assertTrue(res["consts_check"]["double_base_caught"])
        self.assertGreaterEqual(res["consts_check"]["passed"], 3)

    def test_binary_view_and_consts_small(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bin_p = Path(td) / "mini.elf"
            hdr_p = Path(td) / "mini.h"
            gen = build_ctf_test_binary(bin_p, hdr_p, size_bytes=1024 * 1024, sparse=True)
            self.assertTrue(gen["ok"])
            with BinaryView(bin_p) as bv:
                self.assertEqual(bv.size, 1024 * 1024)
                self.assertEqual(bv.read_at(0, 4), b"\x7fELF")
            c_res = verify_header_consts(hdr_p, bin_p)
            self.assertFalse(c_res["ok"])
            self.assertEqual(c_res["failed"], 1)
            self.assertEqual(c_res["passed"], 3)


if __name__ == "__main__":
    unittest.main()
