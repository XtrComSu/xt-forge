"""Comprehensive unit tests for Phases 1-5 (Mach-O/PE/ELF, Signatures/Layout/TIL, Shape/Index/Drift, Emu, SDK/CLR/Live)."""
from __future__ import annotations

import os
import struct
import tempfile
import unittest
from pathlib import Path

from xtforge.core.re.drift import check_drift
from xtforge.core.re.elf_deep import inspect_elf_deep_v2
from xtforge.core.re.emu import diverge_inputs, emulate_window, recover_stack_strings, solve_branch
from xtforge.core.re.export_sdk import export_cheat_engine_ct, export_cpp_header, export_reclass_rcnet
from xtforge.core.re.index import carry_names, grep_index, index_functions
from xtforge.core.re.layout import classify_abi, extract_asserts, scan_fieldrefs
from xtforge.core.re.live_bridge import live_fd, live_maps, live_threads
from xtforge.core.re.macho_deep import inspect_macho_deep
from xtforge.core.re.pe_deep import inspect_pe_deep
from xtforge.core.re.protocol import inspect_clr_metadata, inspect_qt_moc
from xtforge.core.re.shape import summarize_call_shape, taint_slice
from xtforge.core.re.signatures import compute_hashes, detect_antianalysis, emit_sig_and_yara, find_crypto_constants
from xtforge.core.re.stress import build_ctf_test_binary
from xtforge.core.re.til import lookup_til


class TestPhases1To5(unittest.TestCase):
    def test_phase1_macho_deep_and_pe_deep_and_elf_deep(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            # 1. Synthetic Mach-O64 with LC_SEGMENT_64 + LC_FUNCTION_STARTS
            macho_p = td_p / "test.macho"
            # Header (32) + LC_SEGMENT_64 (72 + 80 sect) + LC_FUNCTION_STARTS (16)
            lc_seg = struct.pack("<II", 0x19, 152) + b"__TEXT".ljust(16, b"\x00") + struct.pack(
                "<QQQQIIII", 0x100000000, 0x4000, 0, 0x4000, 5, 5, 1, 0
            )
            sect = b"__text".ljust(16, b"\x00") + b"__TEXT".ljust(16, b"\x00") + struct.pack(
                "<QQIIIIIIII", 0x100001000, 0x100, 0x1000, 4, 0, 0, 0x80000000, 0, 0, 0
            )
            lc_fs = struct.pack("<IIII", 0x26, 16, 0x2000, 4)
            mhdr = struct.pack("<8I", 0xFEEDFACF, 0x01000007, 3, 2, 2, 168, 0x200000, 0)
            buf = bytearray(0x3000)
            buf[0:32] = mhdr
            buf[32:32 + 72] = lc_seg
            buf[104:184] = sect
            buf[184:200] = lc_fs
            # ULEB128 deltas: 0x1000, 0x40, 0x00 (end)
            buf[0x2000:0x2005] = bytes([0x80, 0x20, 0x40, 0x00])
            macho_p.write_bytes(buf)
            m_res = inspect_macho_deep(macho_p)
            self.assertTrue(m_res["ok"])
            self.assertEqual(m_res["total_functions"], 2)

            # 2. Synthetic PE64 with .pdata + RSDS PDB70 + MSVC RTTI
            pe_p = td_p / "test.exe"
            pe_buf = bytearray(0x3000)
            pe_buf[0:2] = b"MZ"
            struct.pack_into("<I", pe_buf, 60, 0x80)
            pe_buf[0x80:0x84] = b"PE\x00\x00"
            struct.pack_into("<HHIIIHH", pe_buf, 0x84, 0x8664, 1, 0, 0, 0, 0xF0, 0x22)
            opt_off = 0x84 + 20
            struct.pack_into("<H", pe_buf, opt_off, 0x20B)
            struct.pack_into("<Q", pe_buf, opt_off + 24, 0x140000000)
            struct.pack_into("<I", pe_buf, opt_off + 108, 16)
            # Exception dir (index 3) at dd_off=112 + 3*8 = 136
            struct.pack_into("<II", pe_buf, opt_off + 136, 0x1000, 12)
            # Debug dir (index 6) at dd_off=112 + 6*8 = 160
            struct.pack_into("<II", pe_buf, opt_off + 160, 0x1020, 28)
            sec_off = opt_off + 0xF0
            pe_buf[sec_off:sec_off + 8] = b".rdata\x00\x00"
            struct.pack_into("<6IHHI", pe_buf, sec_off + 8, 0x1000, 0x1000, 0x1000, 0x1000, 0, 0, 0, 0, 0x40000040)
            # .pdata entry at 0x1000
            struct.pack_into("<III", pe_buf, 0x1000, 0x2000, 0x2080, 0)
            # debug dir entry at 0x1020 -> CV at 0x1050
            struct.pack_into("<4I", pe_buf, 0x1020 + 12, 2, 33, 0x1050, 0x1050)
            pe_buf[0x1050:0x1054] = b"RSDS"
            pe_buf[0x1068:0x1071] = b"app.pdb\x00"
            pe_buf[0x1100:0x110D] = b".?AVWidget@@\x00"
            pe_p.write_bytes(pe_buf)
            p_res = inspect_pe_deep(pe_p)
            self.assertTrue(p_res["ok"])
            self.assertEqual(p_res["pdata_total"], 1)
            self.assertEqual(p_res["pdb_info"]["pdb"], "app.pdb")
            self.assertIn(".?AVWidget@@", p_res["rtti_classes"])

            # 3. Synthetic ELF64 via stress generator
            elf_p = td_p / "test.elf"
            hdr_p = td_p / "test.h"
            build_ctf_test_binary(elf_p, hdr_p, size_bytes=65536, sparse=True)
            e_res = inspect_elf_deep_v2(elf_p)
            self.assertTrue(e_res["ok"])
            self.assertTrue(e_res["stripped_sections"])

    def test_phase2_signatures_layout_til(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "sample.bin"
            # Include AES S-box, IsDebuggerPresent, assert string, prologue + fieldref [rdi+0x18] + call
            data = (
                b"\x55\x48\x89\xe5\x48\x8b\x47\x18\x48\x89\x07\xe8\x10\x00\x00\x00\xc3"
                + bytes([0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5])
                + b"\x00IsDebuggerPresent\x00src/net/client.cpp this->m_health\x00"
            )
            p.write_bytes(data)
            self.assertGreaterEqual(find_crypto_constants(p)["count"], 1)
            self.assertEqual(len(compute_hashes(p)["sha256"]), 64)
            self.assertGreaterEqual(detect_antianalysis(p)["count"], 1)
            sig = emit_sig_and_yara(p, 0, length=17)
            self.assertIn("?? ?? ?? ??", sig["signature"])
            self.assertGreaterEqual(scan_fieldrefs(p)["count"], 1)
            self.assertEqual(classify_abi(p, 0, hint_callees=["lua_gettop"])["kind"], "lua_CFunction")
            self.assertGreaterEqual(extract_asserts(p)["sources_count"], 1)
            self.assertTrue(lookup_til("lua_TValue")["ok"])

    def test_phase3_shape_index_drift(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            code_p = td_p / "fn.bin"
            # push rbp; mov rbp,rsp; mov rax,rdi; call +0; ret
            code_p.write_bytes(b"\x55\x48\x89\xe5\x48\x89\xf8\xe8\x00\x00\x00\x00\xc3")
            sh = summarize_call_shape(code_p, 0)
            self.assertTrue(sh["has_prologue"])
            self.assertEqual(len(sh["calls"]), 1)
            ts = taint_slice(code_p, 0, reg="rdi")
            self.assertIn("rax", ts["tainted_regs"])

            db_p = td_p / "idx.db"
            index_functions("sha1", [{"va": "0x1000", "name": "fnA", "fingerprint": "fp1", "body": "memcpy buffer"}], db_path=db_p)
            index_functions("sha2", [{"va": "0x2000", "name": "", "fingerprint": "fp1", "body": "memcpy buffer"}], db_path=db_p)
            self.assertEqual(grep_index("memcpy", db_path=db_p)["count"], 2)
            self.assertEqual(carry_names("sha1", "sha2", db_path=db_p)["carried_count"], 1)

            b1, h1 = td_p / "b1.elf", td_p / "b1.h"
            b2 = td_p / "b2.elf"
            build_ctf_test_binary(b1, h1, size_bytes=65536, sparse=True)
            build_ctf_test_binary(b2, td_p / "b2.h", size_bytes=65536, sparse=True)
            dr = check_drift(b1, b2, h1)
            self.assertTrue(dr["ok"])

    def test_phase4_emu_solver_diverge_stackstrings(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "emu.bin"
            # cmp edi, 42 (83 ff 2a); je +7 (74 07); mov eax, 0 (b8 00 00 00 00); ret (c3); mov eax, 1 (b8 01 00 00 00); ret (c3)
            check_fn = b"\x83\xff\x2a\x74\x06\xb8\x00\x00\x00\x00\xc3\xb8\x01\x00\x00\x00\xc3"
            stack_str = b"\xc6\x45\xf0H\xc6\x45\xf1i\xc6\x45\xf2!\xc6\x45\xf3!"
            p.write_bytes(check_fn + stack_str)
            self.assertEqual(emulate_window(p, 0, regs={"rdi": 42})["rax"], 1)
            self.assertEqual(emulate_window(p, 0, regs={"rdi": 7})["rax"], 0)
            sol = solve_branch(p, 0)
            self.assertTrue(sol["solved"])
            div = diverge_inputs(p, 0, 7, 42)
            self.assertIsNotNone(div["diverged_at_step"])
            ss = recover_stack_strings(p)
            self.assertEqual(ss["stackstrings"][0]["text"], "Hi!!")

    def test_phase5_export_protocol_live(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "meta.bin"
            # Embed Qt marker + BSJB CLR header with 1 stream "#~"
            clr = b"BSJB" + struct.pack("<HHII", 1, 1, 0, 4) + b"v4.0" + struct.pack("<HH", 0, 1) + struct.pack("<II", 64, 128) + b"#~\x00\x00"
            p.write_bytes(b"qt_meta_stringdata_Widget\x00" + clr)
            self.assertTrue(inspect_qt_moc(p)["qt_detected"])
            clr_res = inspect_clr_metadata(p)
            self.assertTrue(clr_res["clr_detected"])
            self.assertEqual(clr_res["streams"][0]["name"], "#~")

            til = lookup_til("lua_TValue")
            self.assertIn("static_assert", export_cpp_header("lua_TValue", til["fields"], til["size"]))
            self.assertIn("<CheatTable>", export_cheat_engine_ct([{"name": "g_sched", "address": "0x107a41b20"}]))
            self.assertIn("<ReClassProject>", export_reclass_rcnet("lua_TValue", til["fields"]))

            pid = os.getpid()
            self.assertFalse(live_maps(pid, addr=0x207A41B20)["mapped"])
            self.assertGreaterEqual(live_threads(pid)["count"], 1)
            self.assertTrue(live_fd(pid, p)["ok"])


if __name__ == "__main__":
    unittest.main()
