"""Regression tests for issues.md §1/§8 Phase 0 — the three P0 field-report bugs:

1. `re triage` crashing with `native.extract_strings` missing.
2. `swarm map` degenerating to one fake function on a stripped/packed binary,
   and returning `rva` as a string instead of an int.
"""
from __future__ import annotations

import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from xtforge.core.re import native
from xtforge.core.re.native_engine import scan_xrefs_native
from xtforge.core.re.runtimes import triage_binary
from xtforge.core.re.table import validate_table
from xtforge.core.re.guards import locate_guard
from xtforge.core.swarm.mapreduce import map_functions
from xtforge.core.diagnostics import disk_preflight
from xtforge.core import procguard
from tests.test_re_pe import create_minimal_pe


def _stripped_pe_with_pdata(num_funcs: int) -> bytes:
    """A PE64 with no export table but a real `.pdata` RUNTIME_FUNCTION array —
    the shape a stripped/Go/packed binary actually has."""
    buf = bytearray(0x4000)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 60, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", buf, 0x84, 0x8664, 1, 0, 0, 0, 0xF0, 0x22)
    opt_off = 0x84 + 20
    struct.pack_into("<H", buf, opt_off, 0x20B)
    struct.pack_into("<Q", buf, opt_off + 24, 0x140000000)
    struct.pack_into("<I", buf, opt_off + 108, 16)
    # Exception directory (index 3), dd_off = opt_off + 112
    struct.pack_into("<II", buf, opt_off + 136, 0x1000, num_funcs * 12)
    sec_off = opt_off + 0xF0
    buf[sec_off:sec_off + 8] = b".rdata\x00\x00"
    struct.pack_into("<6IHHI", buf, sec_off + 8,
                      0x1000, 0x1000, 0x1000, 0x1000, 0, 0, 0, 0, 0x40000040)
    for i in range(num_funcs):
        begin = 0x2000 + i * 0x40
        struct.pack_into("<III", buf, 0x1000 + i * 12, begin, begin + 0x20, 0)
    return bytes(buf)


class TestTriageStringsCrash(unittest.TestCase):
    def test_extract_strings_is_exported_and_shaped_right(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "sample.bin"
            p.write_bytes(b"\x00\x00hello_world_marker\x00\x00short\x00" + b"\xff" * 8)
            res = native.extract_strings(p, min_len=6, limit=10)
            self.assertTrue(res["ok"])
            self.assertIn("hello_world_marker", res["strings"])
            self.assertNotIn("short", res["strings"])  # below min_len

    def test_triage_binary_does_not_crash_on_pe(self) -> None:
        pe_bytes = create_minimal_pe(
            bits=64,
            sections=[(".text", 0x1000, 0x1000, b"\x90" * 0x1000, 0x60000020)],
            exports=[("Fn1", 0x1010, 1)],
        )
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "sample.exe"
            p.write_bytes(pe_bytes)
            res = triage_binary(p)  # previously raised AttributeError
            self.assertTrue(res["ok"])
            self.assertIn("strings_sample", res)


class TestSwarmMapDegenerate(unittest.TestCase):
    def test_stripped_pe_uses_pdata_not_single_fake_function(self) -> None:
        pe_bytes = _stripped_pe_with_pdata(25)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "stripped.exe"
            p.write_bytes(pe_bytes)
            res = map_functions(p, workers=2)
            self.assertTrue(res["ok"])
            self.assertEqual(res["function_count"], 25)
            self.assertEqual(res["function_source"], "pe_pdata")
            for fn in res["functions"]:
                self.assertIsInstance(fn["rva"], int)  # not a hex string

    def test_unstripped_pe_still_uses_symbols(self) -> None:
        pe_bytes = create_minimal_pe(
            bits=64,
            sections=[(".text", 0x1000, 0x1000, b"\x90" * 0x1000, 0x60000020)],
            exports=[("FnAlpha", 0x1010, 1), ("FnBeta", 0x1040, 2), ("FnGamma", 0x1080, 3)],
        )
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "sample.dll"
            p.write_bytes(pe_bytes)
            res = map_functions(p, workers=2)
            self.assertTrue(res["ok"])
            self.assertEqual(res["function_count"], 3)
            self.assertEqual(res["function_source"], "symbols")


class TestIocConfidence(unittest.TestCase):
    def test_ciphertext_domains_land_in_low_confidence_not_domains(self) -> None:
        # The exact false positives from the VNS campaign (issues.md §1, §6.3):
        # coincidental "label.tld" runs out of ciphertext, no scheme/www./path.
        blob = b"junk\x00j.cn\x00more\x00z.ru\x00stuff\x00pl.io\x00padding\x00wg.ru\x00end"
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "ciphertext.bin"
            p.write_bytes(blob)
            res = native.ioc(p)
            self.assertEqual(res["findings"]["domains"], [])
            for fake in ("j.cn", "z.ru", "pl.io", "wg.ru"):
                self.assertIn(fake, res["findings"]["domains_low_confidence"])

    def test_scheme_and_www_backed_domains_stay_high_confidence(self) -> None:
        blob = b"http://cnc.evil-corp.io/beacon www.legit-vendor.com/path raw-mention.net"
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "config.bin"
            p.write_bytes(blob)
            res = native.ioc(p)
            self.assertIn("cnc.evil-corp.io", res["findings"]["domains"])
            self.assertIn("www.legit-vendor.com", res["findings"]["domains"])
            self.assertIn("raw-mention.net", res["findings"]["domains_low_confidence"])
            self.assertNotIn("raw-mention.net", res["findings"]["domains"])


class TestXrefsByString(unittest.TestCase):
    def test_string_target_resolves_to_containing_function(self) -> None:
        # issues.md §2 item 2: find code that references a string, by the string
        # itself (not its address) -> call site + containing function.
        buf = bytearray(0x3000)
        buf[0:16] = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
        struct.pack_into("<HHIQQQIHHHHHH", buf, 16, 3, 62, 1, 0x101000, 64, 0, 0, 64, 56, 1, 64, 0, 0)
        struct.pack_into("<IIQQQQQQ", buf, 64, 1, 5, 0, 0x100000, 0x100000, 0x3000, 0x3000, 0x1000)

        # Function prologue at VA 0x101000 (offset 0x1000): push rbp; mov rbp, rsp
        buf[0x1000:0x1004] = b"\x55\x48\x89\xe5"
        # lea rdi, [rip+disp] at VA 0x101004 -> targets the string at VA 0x102000
        buf[0x1004:0x1007] = b"\x48\x8d\x3d"
        struct.pack_into("<i", buf, 0x1007, 0x102000 - (0x101004 + 7))
        buf[0x100B] = 0xC3  # ret
        buf[0x2000:0x200D] = b"needle_marker\x00"

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "sample.elf"
            p.write_bytes(bytes(buf))

            res = scan_xrefs_native(p, "needle_marker")
            self.assertTrue(res["ok"])
            self.assertEqual(res["target"], "0x102000")
            self.assertEqual(res["count"], 1)
            self.assertEqual(res["xrefs"][0]["function_va"], "0x101000")

    def test_unknown_string_is_an_honest_error(self) -> None:
        buf = bytearray(0x100)
        buf[0:16] = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "tiny.elf"
            p.write_bytes(bytes(buf))
            res = scan_xrefs_native(p, "not_present_anywhere")
            self.assertFalse(res["ok"])


class TestTableShapeCheck(unittest.TestCase):
    """issues.md §1 '.vm_sec structure misread by three tools/agents': a one-command
    way to test a table-shape hypothesis against the actual bytes."""

    def _rva_pairs(self, td: Path, deltas: list[int]) -> Path:
        p = Path(td) / "table.bin"
        with open(p, "wb") as f:
            rva = 0x1000
            for d in deltas:
                f.write(struct.pack("<II", rva, rva + d))
                rva += 0x1000
        return p

    def test_confirms_a_correct_shape_and_check(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = self._rva_pairs(td, [5, 5, 5, 5])
            res = validate_table(p, offset=0, shape="u32x2", count=4, check="+5")
            self.assertTrue(res["ok"])
            self.assertEqual(res["entry_count"], 4)
            self.assertTrue(res["check_holds"])

    def test_falsifies_a_wrong_check(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = self._rva_pairs(td, [5, 5, 5, 5])
            res = validate_table(p, offset=0, shape="u32x2", count=4, check="+7")
            self.assertTrue(res["ok"])  # the read succeeded; the hypothesis did not
            self.assertFalse(res["check_holds"])

    def test_bad_shape_is_an_honest_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = self._rva_pairs(td, [5])
            res = validate_table(p, offset=0, shape="not-a-shape", count=1)
            self.assertFalse(res["ok"])


class TestDiskPreflight(unittest.TestCase):
    """issues.md §3 'disk pressure': a preflight check before a VM image/ISO/tarball step."""

    def test_reports_free_space(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            res = disk_preflight(td)
            self.assertTrue(res["ok"])
            self.assertIn("free_bytes", res)
            self.assertGreater(res["free_bytes"], 0)

    def test_flags_insufficient_space(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            res = disk_preflight(td, required_bytes=10 ** 18)  # 1 exabyte: never enough
            self.assertTrue(res["ok"])
            self.assertFalse(res["sufficient"])
            self.assertGreater(res["shortfall_bytes"], 0)

    def test_sufficient_space_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            res = disk_preflight(td, required_bytes=1)
            self.assertTrue(res["sufficient"])


class TestProcGuardSelfExclusion(unittest.TestCase):
    """issues.md §3 'pkill -f self-matches': a kill-by-pattern that never signals the caller."""

    def test_caller_pid_is_never_a_match_even_with_a_matching_pattern(self) -> None:
        # Our own cmdline is "python3 -m unittest ...issues_phase0..." — a pattern
        # that would match it under plain pkill -f must still exclude us.
        self_cmd = procguard._cmdline(os.getpid())
        self.assertTrue(self_cmd)  # sanity: we can read our own cmdline
        token = self_cmd.split()[0]  # e.g. "python3" or the interpreter path
        res = procguard.kill_matching(token, apply=False)
        self.assertTrue(res["ok"])
        self.assertIn(os.getpid(), res["excluded_pids"])
        self.assertNotIn(os.getpid(), [m["pid"] for m in res["matched"]])

    def test_dry_run_sends_no_signal(self) -> None:
        proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(5)", "phase0_decoy_marker_zz"])
        try:
            time.sleep(0.3)
            res = procguard.kill_matching("phase0_decoy_marker_zz", apply=False)
            self.assertTrue(res["ok"])
            self.assertFalse(res["applied"])
            self.assertEqual([m["pid"] for m in res["matched"]], [proc.pid])
            self.assertIsNone(proc.poll())  # still alive: dry run signalled nothing
        finally:
            proc.terminate()
            proc.wait(timeout=5)

    def test_apply_kills_only_the_matched_pid(self) -> None:
        proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(10)", "phase0_decoy_marker_kill"])
        try:
            time.sleep(0.3)
            res = procguard.kill_matching("phase0_decoy_marker_kill", apply=True)
            self.assertTrue(res["ok"])
            self.assertEqual(res["killed"], [proc.pid])
            proc.wait(timeout=5)
            self.assertIsNotNone(proc.poll())  # exited
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=5)


class TestCampaignReport(unittest.TestCase):
    """issues.md §2 item 17: a durable campaign ledger instead of a hand-written
    HANDOFF.md, rendered from the already-existing notepad ledger."""

    def test_renders_verified_and_falsified_claims(self) -> None:
        from xtforge.core.re.notepad import add_note, falsify_claim, campaign_report
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "notepad.db"
            flash_base = Path(td) / "flash"
            binp = Path(td) / "sample.bin"
            binp.write_bytes(b"\x90" * 64)

            add_note("the entry point is at 0x1000", status="verified",
                     binary_path=binp, evidence="disasm output", verified_by="objdump",
                     flash_base=flash_base, db_path=db)
            falsify_claim("the packer is UPX", evidence="no UPX magic found",
                          binary_path=binp, flash_base=flash_base, db_path=db)

            res = campaign_report(binp, title="Demo Campaign",
                                  flash_base=flash_base, db_path=db)
            self.assertTrue(res["ok"])
            self.assertEqual(res["note_count"], 2)
            md = res["markdown"]
            self.assertIn("# Demo Campaign", md)
            self.assertIn("the entry point is at 0x1000", md)
            self.assertIn("the packer is UPX", md)
            self.assertIn("## verified", md)
            self.assertIn("## falsified", md)

    def test_refuses_to_write_a_report_containing_a_secret(self) -> None:
        """Phase 4 item 19: a pre-write secrets gate on xt-forge's own output."""
        from xtforge.core.re.notepad import add_note, campaign_report
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "notepad.db"
            flash_base = Path(td) / "flash"
            binp = Path(td) / "sample.bin"
            binp.write_bytes(b"\x90" * 64)
            out = Path(td) / "report.md"

            add_note("found credential: AKIAABCDEFGHIJKLMNOP", status="recorded",
                     binary_path=binp, flash_base=flash_base, db_path=db)
            res = campaign_report(binp, out_path=out, flash_base=flash_base, db_path=db)
            self.assertFalse(res["ok"])
            self.assertTrue(res["write_blocked"])
            self.assertFalse(out.exists())

    def test_can_write_to_a_file(self) -> None:
        from xtforge.core.re.notepad import add_note, campaign_report
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "notepad.db"
            flash_base = Path(td) / "flash"
            binp = Path(td) / "sample.bin"
            binp.write_bytes(b"\x90" * 64)
            out = Path(td) / "report.md"

            add_note("a claim", status="recorded", binary_path=binp,
                     flash_base=flash_base, db_path=db)
            res = campaign_report(binp, out_path=out, flash_base=flash_base, db_path=db)
            self.assertTrue(res["ok"])
            self.assertTrue(out.is_file())
            self.assertIn("a claim", out.read_text())


class TestGitHooksSizeGuard(unittest.TestCase):
    """issues.md §3/§8 Phase 4 item 21: reject staged files over a size threshold."""

    def _init_repo_with_staged_file(self, td: str, size: int) -> None:
        subprocess.run(["git", "init", "-q"], cwd=td, check=True)
        with open(os.path.join(td, "big.bin"), "wb") as f:
            f.write(os.urandom(size))
        subprocess.run(["git", "add", "big.bin"], cwd=td, check=True)

    def test_blocks_a_staged_file_over_the_threshold(self) -> None:
        from xtforge.core.githooks import check_staged_sizes
        with tempfile.TemporaryDirectory() as td:
            self._init_repo_with_staged_file(td, 200)
            res = check_staged_sizes(td, max_bytes=100)
            self.assertFalse(res["ok"])
            self.assertEqual(res["oversized"][0]["path"], "big.bin")

    def test_passes_under_the_default_threshold(self) -> None:
        from xtforge.core.githooks import check_staged_sizes, DEFAULT_MAX_BYTES
        with tempfile.TemporaryDirectory() as td:
            self._init_repo_with_staged_file(td, 200)
            res = check_staged_sizes(td, max_bytes=DEFAULT_MAX_BYTES)
            self.assertTrue(res["ok"])
            self.assertTrue(res["warnings"])  # .bin is a warn-only extension

    def test_install_writes_an_executable_hook(self) -> None:
        from xtforge.core.githooks import install_pre_commit_hook
        with tempfile.TemporaryDirectory() as td:
            subprocess.run(["git", "init", "-q"], cwd=td, check=True)
            res = install_pre_commit_hook(td)
            self.assertTrue(res["ok"])
            hook = Path(td) / ".git" / "hooks" / "pre-commit"
            self.assertTrue(hook.is_file())
            self.assertTrue(os.access(hook, os.X_OK))

    def test_does_not_overwrite_a_foreign_hook(self) -> None:
        from xtforge.core.githooks import install_pre_commit_hook
        with tempfile.TemporaryDirectory() as td:
            subprocess.run(["git", "init", "-q"], cwd=td, check=True)
            hook = Path(td) / ".git" / "hooks" / "pre-commit"
            hook.write_text("#!/bin/sh\necho someone else's hook\n")
            res = install_pre_commit_hook(td)
            self.assertFalse(res["ok"])
            self.assertIn("someone else's hook", hook.read_text())


def _encode_varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | 0x80 if n else b)
        if not n:
            return bytes(out)


def _encode_tag(field: int, wire_type: int) -> bytes:
    return _encode_varint((field << 3) | wire_type)


def _encode_ld(field: int, data: bytes) -> bytes:
    return _encode_tag(field, 2) + _encode_varint(len(data)) + data


def _encode_vi(field: int, n: int) -> bytes:
    return _encode_tag(field, 0) + _encode_varint(n)


def _build_test_onnx(producer: str = "xt-forge-test") -> bytes:
    shape = _encode_ld(1, _encode_vi(1, 1)) + _encode_ld(1, _encode_vi(1, 3))
    tensor_type = _encode_vi(1, 1) + _encode_ld(2, shape)
    type_proto = _encode_ld(1, tensor_type)
    value_info = _encode_ld(1, b"input1") + _encode_ld(2, type_proto)
    graph = _encode_ld(2, b"test_graph") + _encode_ld(11, value_info)
    return _encode_vi(1, 7) + _encode_ld(3, producer.encode()) + _encode_ld(7, graph)


class TestOnnxInventory(unittest.TestCase):
    """issues.md §2 item 11: inventory ONNX models without the `onnx` package."""

    def test_reads_producer_and_input_shape(self) -> None:
        from xtforge.core.re.onnx_inventory import inspect_onnx
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "m.onnx"
            p.write_bytes(_build_test_onnx())
            res = inspect_onnx(p)
            self.assertTrue(res["ok"])
            self.assertEqual(res["producer_name"], "xt-forge-test")
            self.assertEqual(res["ir_version"], 7)
            self.assertEqual(res["graph_name"], "test_graph")
            self.assertEqual(res["inputs"][0]["dtype"], "float32")
            self.assertEqual(res["inputs"][0]["shape"], [1, 3])

    def test_duplicate_models_are_flagged_by_hash(self) -> None:
        from xtforge.core.re.onnx_inventory import inventory
        with tempfile.TemporaryDirectory() as td:
            data = _build_test_onnx()
            (Path(td) / "a.onnx").write_bytes(data)
            (Path(td) / "b.onnx").write_bytes(data)
            (Path(td) / "c.onnx").write_bytes(_build_test_onnx(producer="other"))
            res = inventory(td)
            self.assertTrue(res["ok"])
            self.assertEqual(res["model_count"], 3)
            self.assertEqual(len(res["duplicate_groups"]), 1)
            self.assertEqual(sorted(res["duplicate_groups"][0]), ["a.onnx", "b.onnx"])


class TestSigId(unittest.TestCase):
    """issues.md §2 item 9: identify a signature scheme from bytes alone."""

    def test_der_ecdsa_is_identified_by_structure(self) -> None:
        from xtforge.core.re.sigid import identify_signature
        r_part = bytes([0x02, 0x20]) + os.urandom(32)
        s_part = bytes([0x02, 0x20]) + os.urandom(32)
        body = r_part + s_part
        der = bytes([0x30, len(body)]) + body
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "ecdsa.der"
            p.write_bytes(der)
            res = identify_signature(p)
            self.assertTrue(res["ok"])
            self.assertEqual(res["candidates"][0]["scheme"], "ECDSA (DER-encoded)")

    def test_64_random_bytes_are_a_candidate_ed25519(self) -> None:
        from xtforge.core.re.sigid import identify_signature
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "sig.bin"
            p.write_bytes(os.urandom(64))
            res = identify_signature(p)
            self.assertTrue(res["ok"])
            self.assertEqual(res["candidates"][0]["scheme"], "Ed25519")


class TestManifestVerify(unittest.TestCase):
    """issues.md §2 item 10: schema + hash + signature check for a release manifest."""

    def test_matching_hash_and_valid_signature_pass(self) -> None:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from xtforge.core.re.manifest import verify_manifest
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "root"
            root.mkdir()
            (root / "a.bin").write_bytes(b"hello world")
            digest = hashlib.sha256(b"hello world").hexdigest()
            priv = Ed25519PrivateKey.generate()
            unsigned = {"version": "1.0", "files": [{"path": "a.bin", "sha256": digest, "size": 11}]}
            canonical = json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode()
            manifest = dict(unsigned)
            manifest["signature"] = {"scheme": "ed25519",
                                     "public_key": priv.public_key().public_bytes_raw().hex(),
                                     "value": priv.sign(canonical).hex()}
            mp = Path(td) / "manifest.json"
            mp.write_text(json.dumps(manifest))
            res = verify_manifest(mp, root)
            self.assertTrue(res["ok"])
            self.assertEqual(res["signature"], {"checked": True, "valid": True})

    def test_tampered_file_fails_hash_check(self) -> None:
        from xtforge.core.re.manifest import verify_manifest
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "root"
            root.mkdir()
            (root / "a.bin").write_bytes(b"hello world")
            digest = hashlib.sha256(b"hello world").hexdigest()
            manifest = {"version": "1.0", "files": [{"path": "a.bin", "sha256": digest}]}
            mp = Path(td) / "manifest.json"
            mp.write_text(json.dumps(manifest))
            (root / "a.bin").write_bytes(b"tampered!!!")
            res = verify_manifest(mp, root)
            self.assertFalse(res["ok"])
            self.assertFalse(res["files"][0]["ok"])

    def test_missing_required_keys_is_an_honest_error(self) -> None:
        from xtforge.core.re.manifest import verify_manifest
        with tempfile.TemporaryDirectory() as td:
            mp = Path(td) / "manifest.json"
            mp.write_text(json.dumps({"files": []}))
            res = verify_manifest(mp, td)
            self.assertFalse(res["ok"])
            self.assertIn("version", res["error"])


class TestDiffImage(unittest.TestCase):
    """issues.md §2 item 8: compare a packed image against its unpacked counterpart."""

    def test_entropy_drop_and_string_recovery_are_reported(self) -> None:
        from xtforge.core.re.imagediff import diff_image
        with tempfile.TemporaryDirectory() as td:
            a = Path(td) / "packed.bin"
            b = Path(td) / "unpacked.bin"
            a.write_bytes(os.urandom(4096))
            b.write_bytes(b"hello_unpacked_marker " * 100)
            res = diff_image(a, b)
            self.assertTrue(res["ok"])
            self.assertGreater(res["entropy_delta"], 1.0)
            self.assertEqual(res["verdict"], "likely_unpacked")
            self.assertEqual(res["strings_only_in_b_count"], 1)
            self.assertIn("hello_unpacked_marker", res["strings_only_in_b"][0])


class TestGoHubRawBase(unittest.TestCase):
    """issues.md §1 item 6 (the Go xtforge-hub gap): functions/xrefs-native/
    dispatch-native now accept --base/--arch for a headerless raw image, not just
    `overview`. Skips if the compiled hub binary isn't present."""

    def _hub_path(self) -> Path | None:
        import shutil as _shutil
        root = Path(__file__).resolve().parent.parent
        bundled = root / "native" / "xtforge-go" / ("xtforge-hub.exe" if os.name == "nt" else "xtforge-hub")
        if bundled.is_file():
            return bundled
        found = _shutil.which("xtforge-hub")
        return Path(found) if found else None

    def test_xrefs_native_resolves_a_target_against_base(self) -> None:
        hub = self._hub_path()
        if hub is None:
            self.skipTest("xtforge-hub native binary not built")
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "raw.bin"
            p.write_bytes(b"\x90" * 64)
            without_base = subprocess.run(
                [str(hub), "re", "xrefs-native", str(p), "--arch", "x86_64", "--target", "0x20"],
                capture_output=True, text=True, timeout=30)
            self.assertIn("no image with architecture", without_base.stdout + without_base.stderr)

            with_base = subprocess.run(
                [str(hub), "re", "xrefs-native", str(p), "--arch", "x86_64",
                 "--base", "0x140000000", "--target", "0x140000020"],
                capture_output=True, text=True, timeout=30)
            payload = json.loads(with_base.stdout)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["target"], 0x140000020)

    def test_dispatch_native_accepts_base(self) -> None:
        hub = self._hub_path()
        if hub is None:
            self.skipTest("xtforge-hub native binary not built")
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "raw.bin"
            p.write_bytes(b"\x55\x48\x89\xe5\xc3" + b"\x90" * 59)
            r = subprocess.run(
                [str(hub), "re", "dispatch-native", str(p), "--arch", "x86_64",
                 "--base", "0x140000000", "--target", "0x140000000"],
                capture_output=True, text=True, timeout=30)
            payload = json.loads(r.stdout)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["functions_scanned"], 1)


class TestRawImageBase(unittest.TestCase):
    """issues.md §2 item 1 / §6 acceptance criterion 1: `--base` on a headerless
    flat/mapped image, for `disasm` and `xrefs-native`."""

    def test_xrefs_on_a_raw_image_resolves_against_base(self) -> None:
        buf = bytearray(0x40)
        buf[0:5] = bytes([0xE8]) + struct.pack("<i", 0x20 - 5)  # call rel32 at off 0
        buf[0x20:0x24] = b"TARG"
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "raw.bin"
            p.write_bytes(bytes(buf))
            res = scan_xrefs_native(p, hex(0x140000000 + 0x20), base=0x140000000)
            self.assertTrue(res["ok"])
            self.assertEqual(res["target"], "0x140000020")
            self.assertEqual(res["count"], 1)
            self.assertEqual(res["xrefs"][0]["site_va"], "0x140000000")

    def test_disasm_accepts_base_and_arch_on_a_flat_image(self) -> None:
        from xtforge.core.re import native
        import shutil
        if not shutil.which("objdump"):
            self.skipTest("objdump not installed")
        code = b"\x55\x48\x89\xe5\x90\xc3"  # push rbp; mov rbp,rsp; nop; ret
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "dump.bin"
            p.write_bytes(code)
            res = native.disasm(p, base="0x140001000", arch="x64")
            self.assertTrue(res["ok"])
            addrs = [i["address"] for i in res["instructions"]]
            self.assertIn("140001000", addrs)
            mnemonics = [i["mnemonic"] for i in res["instructions"]]
            self.assertEqual(mnemonics, ["push", "mov", "nop", "ret"])


class TestRebuildPe(unittest.TestCase):
    """issues.md §2 items 3/4, §8 Phase 2 item 10: reconstruct a loadable PE
    from a raw post-unpack memory image, then rebuild its import table."""

    def test_rebuilt_pe_round_trips_through_the_real_parser(self) -> None:
        from xtforge.core.re.rebuildpe import rebuild_pe
        from xtforge.core.re.pe import PEFile
        with tempfile.TemporaryDirectory() as td:
            image = Path(td) / "raw.bin"
            image.write_bytes(b"\x55\x48\x89\xe5\xc3" + b"\x00" * 4091)
            out = Path(td) / "rebuilt.exe"
            res = rebuild_pe(image, base=0x140000000, out_path=out, entry_rva=0)
            self.assertTrue(res["ok"])

            pe = PEFile(out)
            info = pe.info()
            self.assertEqual(info["format"], "PE32+")
            self.assertEqual(info["image_base"], "0x140000000")
            sections = pe.sections()
            self.assertEqual(sections[0]["name"], ".dump")
            self.assertEqual(sections[0]["virtual_size"], 4096)

    def test_iat_rebuild_produces_a_parseable_import_table(self) -> None:
        from xtforge.core.re.rebuildpe import rebuild_pe, iat_rebuild
        from xtforge.core.re.pe import PEFile
        with tempfile.TemporaryDirectory() as td:
            image = Path(td) / "raw.bin"
            image.write_bytes(b"\x55\x48\x89\xe5\xc3" + b"\x00" * 4091)
            base_pe = Path(td) / "base.exe"
            rebuild_pe(image, base=0x140000000, out_path=base_pe, entry_rva=0)

            out = Path(td) / "with_imports.exe"
            res = iat_rebuild(base_pe, out, iat_rva=0x2000, resolved={
                "0x2000": "KERNEL32.DLL!ExitProcess",
                "0x2008": "KERNEL32.DLL!GetProcAddress",
                "0x2010": "USER32.DLL!MessageBoxA",
            })
            self.assertTrue(res["ok"])

            pe = PEFile(out)
            imports = {entry["dll"]: entry["functions"] for entry in pe.imports()}
            self.assertEqual(imports["KERNEL32.DLL"], ["ExitProcess", "GetProcAddress"])
            self.assertEqual(imports["USER32.DLL"], ["MessageBoxA"])

    def test_first_thunk_preserves_the_original_iat_rva(self) -> None:
        """The dumped machine code already calls through `iat_rva` — FirstThunk
        has to stay there so the loader refills the table the code can see."""
        from xtforge.core.re.rebuildpe import rebuild_pe, iat_rebuild
        from xtforge.core.re.pe import PEFile
        with tempfile.TemporaryDirectory() as td:
            image = Path(td) / "raw.bin"
            image.write_bytes(b"\x55\x48\x89\xe5\xc3" + b"\x00" * 4091)
            base_pe = Path(td) / "base.exe"
            rebuild_pe(image, base=0x140000000, out_path=base_pe, entry_rva=0)
            out = Path(td) / "with_imports.exe"
            iat_rebuild(base_pe, out, iat_rva=0x2000, resolved={"0x2000": "KERNEL32.DLL!ExitProcess"})

            pe = PEFile(out)
            imp_off = pe.rva_to_offset(pe.data_directories[1]["rva"])
            _orig_thunk, _, _, _name_rva, first_thunk = pe._unpack("<IIIII", imp_off)
            self.assertEqual(first_thunk, 0x2000)


class TestProcessInstrumentation(unittest.TestCase):
    """issues.md §4.2/§8 Phase 3 item 14: spawn-suspended/write/resume/dump-at-
    trigger. Real process, real ptrace, real /proc/pid/mem — Linux only."""

    def test_spawn_suspended_then_write_and_read_back_memory(self) -> None:
        from xtforge.core.re.procinst import (
            spawn_suspended, module_base, read_memory, write_memory, kill_target, wait_stop,
        )
        res = spawn_suspended(["/bin/sleep", "5"])
        self.assertTrue(res["ok"])
        pid = res["pid"]
        try:
            base = module_base(pid, "sleep")
            self.assertIsNotNone(base)
            self.assertEqual(read_memory(pid, base, 4), b"\x7fELF")
            write_memory(pid, base, b"\x90\x90\x90\x90")
            self.assertEqual(read_memory(pid, base, 4), b"\x90\x90\x90\x90")
        finally:
            kill_target(pid)
            wait_stop(pid)

    def test_resume_run_then_pause_again(self) -> None:
        from xtforge.core.re.procinst import spawn_suspended, resume, pause_running, kill_target, wait_stop
        res = spawn_suspended(["/bin/sleep", "5"])
        pid = res["pid"]
        try:
            resume(pid)
            time.sleep(0.2)
            stopped = pause_running(pid)
            self.assertTrue(stopped["ok"])
            self.assertEqual(stopped["state"], "stopped")
        finally:
            kill_target(pid)
            wait_stop(pid)

    def test_bad_executable_reports_failure_not_a_hang(self) -> None:
        from xtforge.core.re.procinst import spawn_suspended
        res = spawn_suspended(["/no/such/binary-xyz"])
        self.assertFalse(res["ok"])


class TestPatchRun(unittest.TestCase):
    """issues.md §2 item 6 / §8 Phase 2 item 11: `re patch-run` generalizes the
    one-off suspended+delayed Win32 patcher onto the process-instrumentation
    primitive. Tested against real spawned /bin/sleep processes."""

    def test_suspended_patch_lands_at_base_plus_rva(self) -> None:
        from xtforge.core.re.patchrun import patch_run
        from xtforge.core.re import procinst
        with tempfile.TemporaryDirectory() as td:
            patch_file = Path(td) / "patch.json"
            patch_file.write_text(json.dumps({"patches": [{"rva": "0x0", "bytes": "90909090"}]}))
            res = patch_run(["/bin/sleep", "5"], patch_file, when="suspended", detach_after=False)
            try:
                self.assertTrue(res["ok"])
                base = int(res["base"], 16)
                self.assertEqual(procinst.read_memory(res["pid"], base, 4), b"\x90\x90\x90\x90")
            finally:
                procinst.kill_target(res["pid"])
                procinst.wait_stop(res["pid"])

    def test_after_window_patch_runs_then_patches_then_detaches(self) -> None:
        from xtforge.core.re.patchrun import patch_run
        with tempfile.TemporaryDirectory() as td:
            patch_file = Path(td) / "patch.json"
            patch_file.write_text(json.dumps({"patches": [{"rva": "0x0", "bytes": "90909090"}]}))
            res = patch_run(["/bin/sleep", "5"], patch_file, when="after-window", window_s=0.2)
            try:
                self.assertTrue(res["ok"])
                self.assertTrue(res["detached"])
                self.assertTrue(os.path.exists(f"/proc/{res['pid']}"))
            finally:
                os.kill(res["pid"], 9)

    def test_bad_patch_file_is_an_honest_error_not_an_orphaned_process(self) -> None:
        from xtforge.core.re.patchrun import patch_run
        res = patch_run(["/bin/sleep", "2"], "/no/such/patch.json")
        self.assertFalse(res["ok"])
        self.assertNotIn("pid", res)


def _build_packed_stub_elf(base: int = 0x400000) -> bytes:
    """A minimal static ELF64 executable whose entry is a classic packer-stub
    shape: push/push/pop/pop (restores RSP to its entry value) then a `jmp`
    over filler to the real OEP, which does `exit(42)` via a raw syscall —
    runnable for real (no libc needed), so `find_oep_esp_trick` can be
    exercised against a genuine running process rather than static bytes.
    """
    ehdr_size, phdr_size = 64, 56
    stub = b"\x55\x53\x5b\x5d"                      # push rbp; push rbx; pop rbx; pop rbp
    jmp = b"\xe9" + struct.pack("<i", 8)             # jmp rel32 +8 (skip the NOP filler)
    filler = b"\x90" * 8
    oep = b"\xb8\x3c\x00\x00\x00" + b"\xbf\x2a\x00\x00\x00" + b"\x0f\x05"  # mov eax,60; mov edi,42; syscall
    code = stub + jmp + filler + oep

    entry = base + ehdr_size + phdr_size
    filesz = ehdr_size + phdr_size + len(code)
    ehdr = struct.pack(
        "<4sBBBBB7xHHIQQQIHHHHHH",
        b"\x7fELF", 2, 1, 1, 0, 0,
        2, 0x3e, 1, entry, ehdr_size, 0, 0, ehdr_size, phdr_size, 1, 0, 0, 0,
    )
    phdr = struct.pack("<IIQQQQQQ", 1, 5, 0, base, base, filesz, filesz, 0x1000)
    return ehdr + phdr + code


class TestUnpack(unittest.TestCase):
    """issues.md §4.1 / §8 Phase 3 item 16: universal unpacking harness —
    declarative OEP-find -> dump -> rebuild-pe, built on items 10/14's
    primitives as the roadmap requires. OEP-finding is the classic
    packer-agnostic ESP-trick, tested against a real running process."""

    def _write_stub(self, td: str) -> Path:
        path = Path(td) / "packed_stub"
        path.write_bytes(_build_packed_stub_elf())
        path.chmod(0o755)
        return path

    def test_esp_trick_finds_the_real_oep(self) -> None:
        from xtforge.core.re import procinst
        from xtforge.core.re.unpack import find_oep_esp_trick
        with tempfile.TemporaryDirectory() as td:
            stub = self._write_stub(td)
            spawn = procinst.spawn_suspended([str(stub)])
            self.assertTrue(spawn["ok"])
            pid = spawn["pid"]
            base = procinst.module_base(pid, "packed_stub")
            try:
                res = find_oep_esp_trick(pid)
                self.assertTrue(res["ok"])
                # entry = base + 120 (ehdr+phdr), OEP = entry + 17 bytes into the code
                self.assertEqual(int(res["oep"], 16), base + 120 + 17)
            finally:
                procinst.kill_target(pid)
                procinst.wait_stop(pid)

    def test_full_pipeline_produces_a_parseable_pe_with_the_right_entry(self) -> None:
        from xtforge.core.re.unpack import unpack
        from xtforge.core.re.pe import PEFile
        with tempfile.TemporaryDirectory() as td:
            stub = self._write_stub(td)
            out = Path(td) / "unpacked.exe"
            res = unpack([str(stub)], out)
            self.assertTrue(res["ok"])

            pe = PEFile(out)
            info = pe.info()
            self.assertEqual(info["format"], "PE32+")
            self.assertEqual(info["entry_point"], "0x89")  # 120 + 17

    def test_unknown_plugin_is_an_honest_error_not_a_silent_fallback(self) -> None:
        from xtforge.core.re.unpack import unpack
        with tempfile.TemporaryDirectory() as td:
            stub = self._write_stub(td)
            out = Path(td) / "unpacked.exe"
            res = unpack([str(stub)], out, plugin="does-not-exist")
            self.assertFalse(res["ok"])
            self.assertIn("unknown packer plugin", res["error"])

    def test_registered_plugin_hook_runs_before_oep_find(self) -> None:
        from xtforge.core.re.unpack import unpack, register_plugin
        calls = []
        register_plugin("test-marker-plugin", lambda pid: calls.append(pid) or {"ok": True})
        with tempfile.TemporaryDirectory() as td:
            stub = self._write_stub(td)
            out = Path(td) / "unpacked.exe"
            res = unpack([str(stub)], out, plugin="test-marker-plugin")
            self.assertTrue(res["ok"])
            self.assertEqual(len(calls), 1)


class TestWineRun(unittest.TestCase):
    """issues.md §7 table item 13 / §8 Phase 3 item 17's tractable half:
    `re wine-run --summarise` parses a WINEDEBUG=+relay trace into top APIs,
    last calls, and anti-VM tell-tales — replacing the field report's own
    'WINEDEBUG=+relay 2.6M lines, manual grep' workflow."""

    _SAMPLE_LOG = (
        "002c:Call PE DLL (proc=1,module=2 L\"ntdll.dll\",reason=1,res=3)\n"
        "002c:Call ntdll.NtQueryInformationProcess(ffffffff,1a,e307,8,0) ret=6f79\n"
        "002c:Ret  ntdll.NtQueryInformationProcess() retval=00000000 ret=6f79\n"
        "002c:Call KERNEL32.HeapAlloc(e30000,8,100) ret=6f79\n"
        "002c:Ret  KERNEL32.HeapAlloc() retval=e30700 ret=6f79\n"
        "002c:Call ntdll.NtQueryInformationProcess(ffffffff,1a,e307,8,0) ret=6f79\n"
        "002c:Ret  ntdll.NtQueryInformationProcess() retval=00000000 ret=6f79\n"
    )

    def test_summarizes_counts_and_tell_tales_from_a_captured_log(self) -> None:
        from xtforge.core.re.winerun import summarize_relay_log
        res = summarize_relay_log(self._SAMPLE_LOG, top=5, tail=3)
        self.assertTrue(res["ok"])
        self.assertEqual(res["total_calls"], 3)
        self.assertEqual(res["unique_apis"], 2)
        top = {entry["api"]: entry["count"] for entry in res["top_apis"]}
        self.assertEqual(top["ntdll.NtQueryInformationProcess"], 2)
        self.assertEqual(top["KERNEL32.HeapAlloc"], 1)
        tell_tales = {entry["api"]: entry["count"] for entry in res["anti_vm_tell_tales"]}
        self.assertEqual(tell_tales, {"ntdll.NtQueryInformationProcess": 2})
        self.assertEqual(len(res["last_calls"]), 3)

    def test_the_pe_dll_special_form_line_is_not_miscounted(self) -> None:
        from xtforge.core.re.winerun import summarize_relay_log
        res = summarize_relay_log(self._SAMPLE_LOG)
        self.assertNotIn("PE DLL", [e["api"] for e in res["top_apis"]])

    def test_real_wine_run_against_a_trivial_command_is_parsed(self) -> None:
        import shutil as _shutil
        if not _shutil.which("wine"):
            self.skipTest("wine not installed")
        from xtforge.core.re.winerun import run_under_wine
        res = run_under_wine(["cmd", "/c", "echo", "hi"], timeout=25)
        self.assertTrue(res["ok"])
        self.assertGreater(res["total_calls"], 0)
        self.assertEqual(res["exit_code"], 0)

    def test_missing_wine_binary_is_an_honest_error(self) -> None:
        from xtforge.core.re.winerun import run_under_wine
        res = run_under_wine(["cmd"], wine_bin="definitely-not-a-real-binary-xyz")
        self.assertFalse(res["ok"])
        self.assertIn("not found", res["error"])


class TestLab(unittest.TestCase):
    """issues.md §4.8 / §8 Phase 3 item 18, second half: lab-as-service,
    scoped honestly to what this environment can actually do without a VM or
    container runtime — an unprivileged-user-namespace overlayfs guest with
    real snapshot/rollback, tested against real `unshare` invocations."""

    def setUp(self) -> None:
        import shutil as _shutil
        if not _shutil.which("unshare"):
            self.skipTest("unshare(1) not installed")

    def test_full_lifecycle_create_run_snapshot_rollback_destroy(self) -> None:
        from xtforge.core.re import lab
        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "base"
            base.mkdir()
            (base / "f.txt").write_text("base content\n")
            guest = Path(td) / "guest"

            self.assertTrue(lab.create_guest(base, guest)["ok"])

            run1 = lab.run_in_guest(base, guest, ["sh", "-c", "echo wrote > dropped.txt; cat f.txt"])
            self.assertTrue(run1["ok"])
            self.assertEqual(run1["stdout"], "base content\n")

            # state persists across separate run_in_guest calls (lives in `upper`)
            run2 = lab.run_in_guest(base, guest, ["cat", "dropped.txt"])
            self.assertTrue(run2["ok"])
            self.assertEqual(run2["stdout"], "wrote\n")

            snap = Path(td) / "snap.tar.gz"
            self.assertTrue(lab.snapshot_guest(guest, snap)["ok"])
            self.assertTrue(snap.is_file())

            lab.run_in_guest(base, guest, ["sh", "-c", "echo more > extra.txt"])
            rb = lab.rollback_guest(guest, snap)
            self.assertTrue(rb["ok"])

            after = lab.run_in_guest(base, guest, ["sh", "-c", "ls"])
            self.assertIn("dropped.txt", after["stdout"])
            self.assertNotIn("extra.txt", after["stdout"])

            self.assertTrue(lab.destroy_guest(guest)["ok"])
            self.assertFalse(guest.exists())
            # the base dir itself was never written to
            self.assertEqual(base.read_text() if base.is_file() else None, None)
            self.assertEqual((base / "f.txt").read_text(), "base content\n")
            self.assertEqual(sorted(p.name for p in base.iterdir()), ["f.txt"])

    def test_rollback_without_a_snapshot_resets_to_pristine(self) -> None:
        from xtforge.core.re import lab
        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "base"
            base.mkdir()
            (base / "f.txt").write_text("x\n")
            guest = Path(td) / "guest"
            lab.create_guest(base, guest)
            lab.run_in_guest(base, guest, ["sh", "-c", "echo y > new.txt"])
            self.assertTrue(lab.rollback_guest(guest)["ok"])
            after = lab.run_in_guest(base, guest, ["sh", "-c", "ls"])
            self.assertNotIn("new.txt", after["stdout"])
            lab.destroy_guest(guest)

    def test_run_before_create_is_an_honest_error(self) -> None:
        from xtforge.core.re import lab
        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "base"
            base.mkdir()
            res = lab.run_in_guest(base, Path(td) / "never-created", ["true"])
            self.assertFalse(res["ok"])


class TestEvidenceGraph(unittest.TestCase):
    """issues.md §4.3/§8 Phase 3 item 15: supersedes links + content hash turn
    the flat notepad ledger into an evidence graph."""

    def test_supersedes_link_becomes_an_edge(self) -> None:
        from xtforge.core.re.notepad import add_note, evidence_graph
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "notepad.db"
            flash_base = Path(td) / "flash"
            binp = Path(td) / "sample.bin"
            binp.write_bytes(b"\x90" * 64)

            first = add_note("the entry is at 0x1000", binary_path=binp,
                             flash_base=flash_base, db_path=db)
            second = add_note("the entry is actually at 0x1010", binary_path=binp,
                              status="verified", supersedes=first["id"],
                              flash_base=flash_base, db_path=db)
            self.assertTrue(second["ok"])

            graph = evidence_graph(binp, db_path=db)
            self.assertEqual(graph["node_count"], 2)
            self.assertEqual(graph["edges"], [{"from": second["id"], "to": first["id"],
                                               "rel": "supersedes"}])

    def test_rejects_an_unknown_supersedes_id(self) -> None:
        from xtforge.core.re.notepad import add_note
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "notepad.db"
            flash_base = Path(td) / "flash"
            binp = Path(td) / "sample.bin"
            binp.write_bytes(b"\x90" * 64)
            res = add_note("x", binary_path=binp, supersedes=99999,
                           flash_base=flash_base, db_path=db)
            self.assertFalse(res["ok"])

    def test_identical_content_is_flagged_as_a_duplicate_group(self) -> None:
        from xtforge.core.re.notepad import add_note, evidence_graph
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "notepad.db"
            flash_base = Path(td) / "flash"
            binp = Path(td) / "sample.bin"
            binp.write_bytes(b"\x90" * 64)
            add_note("dup claim", evidence="same", binary_path=binp,
                     flash_base=flash_base, db_path=db)
            add_note("dup claim", evidence="same", binary_path=binp,
                     flash_base=flash_base, db_path=db)
            graph = evidence_graph(binp, db_path=db)
            self.assertEqual(len(graph["duplicate_content_groups"]), 1)
            self.assertEqual(len(graph["duplicate_content_groups"][0]), 2)


class TestDocsCompile(unittest.TestCase):
    """issues.md §4.7 / §8 Phase 3 item 18, first half: a documentation
    compiler that splits one claims+evidence ledger into operator/maintainer/
    auditor documents, built against `campaign_report`'s own real shape."""

    def _seed(self, db: Path, flash_base: Path, binp: Path) -> None:
        from xtforge.core.re.notepad import add_note, falsify_claim
        add_note("feature X works", evidence="ran it, got expected output", status="verified",
                 verified_by="manual run", binary_path=binp, flash_base=flash_base, db_path=db)
        add_note("feature Y is untested", status="unresolved",
                 binary_path=binp, flash_base=flash_base, db_path=db)
        falsify_claim("feature Z requires admin", evidence="ran unprivileged, worked",
                      binary_path=binp, flash_base=flash_base, db_path=db)

    def test_three_documents_are_written_with_the_right_content(self) -> None:
        from xtforge.core.re.doccompiler import compile_docs
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "notepad.db"
            flash_base = Path(td) / "flash"
            binp = Path(td) / "sample.bin"
            binp.write_bytes(b"\x90" * 64)
            self._seed(db, flash_base, binp)

            out_dir = Path(td) / "docs"
            res = compile_docs(binp, out_dir=out_dir, title="sample", db_path=db, flash_base=flash_base)
            self.assertTrue(res["ok"])
            self.assertEqual(res["note_count"], 3)

            operator = Path(res["operator_path"]).read_text()
            self.assertIn("feature X works", operator)
            self.assertIn("[unresolved] feature Y is untested", operator)
            self.assertNotIn("ran it, got expected output", operator)  # no raw evidence text

            maintainer = Path(res["maintainer_path"]).read_text()
            self.assertIn("evidence: ran it, got expected output", maintainer)
            self.assertIn("verified by: manual run", maintainer)

            auditor = Path(res["auditor_path"]).read_text()
            self.assertIn("sha256:", auditor)
            self.assertRegex(auditor, r"id=\d+ status=verified")

    def test_a_secret_shaped_claim_blocks_all_three_writes(self) -> None:
        from xtforge.core.re.notepad import add_note
        from xtforge.core.re.doccompiler import compile_docs
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "notepad.db"
            flash_base = Path(td) / "flash"
            binp = Path(td) / "sample.bin"
            binp.write_bytes(b"\x90" * 64)
            add_note("leaked AWS key AKIAIOSFODNN7EXAMPLE found in config",
                     evidence="grep", status="verified", verified_by="grep",
                     binary_path=binp, flash_base=flash_base, db_path=db)

            out_dir = Path(td) / "docs"
            res = compile_docs(binp, out_dir=out_dir, db_path=db, flash_base=flash_base)
            self.assertFalse(res["ok"])
            self.assertEqual(set(res["write_blocked"]), {"operator", "maintainer", "auditor"})
            self.assertFalse((out_dir / "operator.md").exists())


class TestNotepadCliDbThreading(unittest.TestCase):
    """CLI/backend drift bug caught this session: `re note`/`re falsify`/
    `re review`/`re campaign`/`re evidence-graph` accepted `--db` but never
    passed it to notepad.py, so every write silently landed in the default
    `~/.xt-forge/re_notepad.db` instead of the path the caller asked for."""

    def test_cli_note_respects_an_explicit_db_path(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "scoped.db"
            binp = Path(td) / "sample.bin"
            binp.write_bytes(b"\x90" * 64)
            subprocess.run(
                [sys.executable, "-m", "xtforge.cli", "re", "note", "a scoped claim",
                 str(binp), "--db", str(db)],
                capture_output=True, text=True, check=True,
            )
            self.assertTrue(db.exists())
            conn = __import__("sqlite3").connect(str(db))
            try:
                rows = conn.execute("SELECT claim FROM re_notes").fetchall()
            finally:
                conn.close()
            self.assertEqual([r[0] for r in rows], ["a scoped claim"])


class TestLocateGuard(unittest.TestCase):
    """issues.md §2 item 7 / §6 acceptance criterion 4: `re guards --error-string
    "process_protection_check_failed"` names the producing function and the branch
    that selects it."""

    def test_names_the_decision_branch(self) -> None:
        buf = bytearray(0x3000)
        buf[0:16] = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
        struct.pack_into("<HHIQQQIHHHHHH", buf, 16, 3, 62, 1, 0x101000, 64, 0, 0, 64, 56, 1, 64, 0, 0)
        struct.pack_into("<IIQQQQQQ", buf, 64, 1, 5, 0, 0x100000, 0x100000, 0x3000, 0x3000, 0x1000)

        code = b"\x55\x48\x89\xe5"  # push rbp; mov rbp, rsp
        code += b"\x83\xf8\x00"     # cmp eax, 0
        code += b"\x74\x05"         # je +5 — the guard decision
        lea_off = len(code)
        code += b"\x48\x8d\x3d"
        disp = 0x102000 - (0x101000 + lea_off + 7)
        code += struct.pack("<i", disp)
        code += b"\xc3"
        buf[0x1000:0x1000 + len(code)] = code
        buf[0x2000:0x2000 + 32] = b"process_protection_check_failed\x00"

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "guarded.elf"
            p.write_bytes(bytes(buf))
            res = locate_guard(p, "process_protection_check_failed")
            self.assertTrue(res["ok"])
            self.assertEqual(res["count"], 1)
            cand = res["candidates"][0]
            self.assertEqual(cand["function_va"], "0x101000")
            self.assertEqual(cand["mnemonic"], "je")
            self.assertEqual(cand["confidence"], "high")
            self.assertIsNotNone(cand["patch_sketch"])

    def test_string_not_found_is_an_honest_error(self) -> None:
        buf = bytearray(0x100)
        buf[0:16] = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "tiny.elf"
            p.write_bytes(bytes(buf))
            res = locate_guard(p, "nonexistent_marker")
            self.assertFalse(res["ok"])


if __name__ == "__main__":
    unittest.main()
