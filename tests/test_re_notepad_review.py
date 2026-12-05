"""Tests for flash-backed RE notepad, falsification ledger, and evidence review gate."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from xtforge.core.mem.flash import Flash
from xtforge.core.re.notepad import add_note, falsify_claim, list_notes, review_evidence
from xtforge.core.re.stress import build_ctf_test_binary


class TestRENotepadAndReview(unittest.TestCase):
    def test_notepad_flash_sync_falsify_and_review_gate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            bin_p = td_p / "target.elf"
            hdr_p = td_p / "target.h"
            db_p = td_p / "re_notepad.db"
            fl_dir = td_p / "flash"

            build_ctf_test_binary(bin_p, hdr_p, size_bytes=65536, sparse=True)

            # 1. Verified note with valid mapped VA + provenance -> mirrored & pinned in flash
            n1 = add_note(
                "getState entry verified",
                status="verified",
                binary_path=bin_p,
                va="0x101000",
                evidence="push rbp; mov rbp, rsp",
                verified_by="disasm+shape",
                pin=True,
                flash_base=fl_dir,
                db_path=db_p,
            )
            self.assertTrue(n1["ok"])
            self.assertTrue(n1["pinned"])

            fl = Flash(fl_dir)
            pinned = fl.list(n1["scope"], pin_only=True)
            self.assertEqual(len(pinned), 1)
            self.assertIn("getState entry verified", pinned[0]["v"])

            # 2. Falsified hypothesis -> pinned in flash and not treated as unmapped failure
            f1 = falsify_claim(
                "+0x1a8 is ScriptContext",
                evidence="0x1015a1159 movupd [rbx+1B0h] proved +0x1b0",
                binary_path=bin_p,
                flash_base=fl_dir,
                db_path=db_p,
            )
            self.assertTrue(f1["ok"])
            self.assertEqual(f1["status"], "falsified")

            listed = list_notes(binary_path=bin_p, flash_base=fl_dir, db_path=db_p)
            self.assertEqual(listed["count"], 2)
            self.assertFalse(listed["notes"][0]["stale"])

            # 3. Review without bad header -> PASS (only verified + falsified, all mapped)
            rev_ok = review_evidence(bin_p, flash_base=fl_dir, db_path=db_p)
            self.assertEqual(rev_ok["verdict"], "PASS")
            self.assertTrue(rev_ok["ok"])

            # 4. Review WITH double-base header -> FAIL
            rev_hdr = review_evidence(bin_p, header_path=hdr_p, flash_base=fl_dir, db_path=db_p)
            self.assertEqual(rev_hdr["verdict"], "FAIL")
            self.assertFalse(rev_hdr["ok"])

            # 5. Unmapped VA note -> FAIL
            add_note(
                "bad double-based slot",
                status="verified",
                binary_path=bin_p,
                va="0x207a41b20",
                evidence="test",
                verified_by="test",
                flash_base=fl_dir,
                db_path=db_p,
            )
            rev_bad = review_evidence(bin_p, flash_base=fl_dir, db_path=db_p)
            self.assertEqual(rev_bad["verdict"], "FAIL")
            self.assertEqual(rev_bad["summary"]["unmapped"], 1)


if __name__ == "__main__":
    unittest.main()
