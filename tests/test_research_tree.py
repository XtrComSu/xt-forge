"""Tests for deep multi-layer research engine, evidence connection graph, and Research Tree."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from xtforge.core.re.index import index_functions
from xtforge.core.re.notepad import add_note, falsify_claim
from xtforge.core.re.stress import build_ctf_test_binary
from xtforge.core.research import run_research


class TestResearchTree(unittest.TestCase):
    def test_connects_evidence_across_layers_and_builds_tree(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            bin_p = td_p / "target.elf"
            hdr_p = td_p / "target.h"
            note_db = td_p / "re_notepad.db"
            idx_db = td_p / "re_index.db"
            fl_dir = td_p / "flash"

            build_ctf_test_binary(bin_p, hdr_p, size_bytes=65536, sparse=True)

            # Seed RE notepad verified + falsified claims sharing 0x101000 / getState
            add_note(
                "getState entry verified",
                status="verified",
                binary_path=bin_p,
                va="0x101000",
                evidence="push rbp; mov rbp, rsp",
                verified_by="disasm",
                pin=True,
                flash_base=fl_dir,
                db_path=note_db,
            )
            falsify_claim(
                "getState is not at +0x1a8",
                evidence="movupd [rbx+1B0h]",
                binary_path=bin_p,
                va="0x101000",
                flash_base=fl_dir,
                db_path=note_db,
            )

            # Seed FTS5 index referencing 0x101000 + getState
            index_functions(
                "sha_dummy",
                [{"va": "0x101000", "name": "getState", "fingerprint": "fp1", "body": "getState lua_State 0x101000"}],
                db_path=idx_db,
            )

            res = run_research(
                "getState 0x101000",
                root=td_p,
                binary_path=bin_p,
                notepad_db_path=note_db,
                index_db_path=idx_db,
                flash_base=fl_dir,
            )
            self.assertTrue(res["ok"])
            self.assertGreaterEqual(res["notepad_count"], 1)
            self.assertGreaterEqual(res["re_index_count"], 1)
            self.assertGreaterEqual(res["connections_count"], 1)

            rels = {e["rel"] for e in res["tree"]["edges"]}
            self.assertTrue(bool(rels & {"anchors", "contradicts", "corroborates"}))
            self.assertIn("Research Tree: getState 0x101000", res["dossier"])
            self.assertIn("Evidence Connections", res["dossier"])


if __name__ == "__main__":
    unittest.main()
