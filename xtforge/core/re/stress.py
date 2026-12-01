"""Multi-GB stress-tester with synthetic CTF-style ELF64 binary generation.

Validates that `xtforge` RE primitives handle multi-gigabyte binaries (up to
5 GiB sparse on constrained hosts) with bounded RSS, 64-bit offsets past 4 GiB,
strict disk-space preflight, and constant verification (`re consts`).
"""
from __future__ import annotations

import os
import struct
import tempfile
import time
from pathlib import Path
from typing import Any

from .binview import BinaryView, MAX_SYNTHETIC_BYTES, preflight_space
from .consts import read_segments, verify_header_consts

CTF_ANCHORS = (
    "CTF{high_offset_anchor_64bit}",
    "dispatcher_reentrancy_limit_exceeded",
    "HybridTaskSchedulerJob",
    "http://ctf-anchor.invalid/beacon",
    "192.0.2.42",
)


def _current_rss_kb() -> int | None:
    try:
        with open("/proc/self/status", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
    except OSError:
        pass
    return None


def build_ctf_test_binary(
    out_path: str | Path,
    header_path: str | Path,
    *,
    size_bytes: int = 64 * 1024 * 1024,
    sparse: bool = True,
) -> dict[str, Any]:
    """Generate a harmless synthetic ELF64 CTF test binary + companion `.h` header."""
    out = Path(out_path)
    pre = preflight_space(out.parent, size_bytes, sparse=sparse)
    if not pre.get("ok"):
        return pre

    if size_bytes < 16384:
        return {"ok": False, "error": "size_bytes_must_be_at_least_16384"}

    rodata_file_off = size_bytes - 8192
    rodata_payload = b"\x00".join(s.encode("ascii") for s in CTF_ANCHORS) + b"\x00"
    # Synthetic x86_64 prologues: push rbp; mov rbp, rsp; xor eax, eax; ret
    text_payload = b"\x55\x48\x89\xe5\x31\xc0\xc3" * 8

    # Build minimal valid ELF64 with 2 PT_LOAD segments:
    #   [0] VMA 0x100000, file offset 0x0, filesz 0x2000 (header + .text)
    #   [1] VMA 0x200000, file offset rodata_file_off (64-bit!), filesz 0x1000 (.rodata)
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        3,       # ET_DYN
        62,      # EM_X86_64
        1,       # EV_CURRENT
        0x101000,
        64,      # e_phoff
        0,       # e_shoff
        0,       # e_flags
        64,      # e_ehsize
        56,      # e_phentsize
        2,       # e_phnum
        64, 0, 0,
    )
    ph0 = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x100000, 0x100000, 0x2000, 0x2000, 0x1000)
    ph1 = struct.pack(
        "<IIQQQQQQ", 1, 4, rodata_file_off, 0x200000, 0x200000, 0x1000, 0x1000, 0x1000
    )

    with open(out, "wb") as f:
        f.write(ehdr)
        f.write(ph0)
        f.write(ph1)
        f.seek(0x1000)
        f.write(text_payload)
        if sparse:
            f.truncate(size_bytes)
        else:
            f.seek(size_bytes - 1)
            f.write(b"\x00")
        f.seek(rodata_file_off)
        f.write(rodata_payload)

    Path(header_path).write_text(
        "#define CTF_IMAGE_BASE 0x100000\n"
        "#define CTF_TEXT_VMA 0x101000\n"
        "#define CTF_RODATA_VMA 0x200000\n"
        "#define CTF_DOUBLE_BASE (CTF_IMAGE_BASE + 0x200000)\n",
        encoding="utf-8",
    )

    return {
        "ok": True,
        "binary": str(out),
        "header": str(header_path),
        "size_bytes": size_bytes,
        "rodata_file_offset": rodata_file_off,
        "sparse": sparse,
    }


def run_stress_suite(
    *,
    size_bytes: int = 5 * 1024 * 1024 * 1024,
    sparse: bool = True,
    work_dir: str | Path | None = None,
    cleanup: bool = True,
) -> dict[str, Any]:
    """Run end-to-end multi-GB RE stress test (preflight, 64-bit offsets, strings, consts)."""
    if size_bytes > MAX_SYNTHETIC_BYTES:
        return {"ok": False, "error": "exceeds_host_cap", "max_cap_bytes": MAX_SYNTHETIC_BYTES}

    base_dir = Path(work_dir) if work_dir else Path(tempfile.gettempdir())
    pre = preflight_space(base_dir, size_bytes, sparse=sparse)
    if not pre.get("ok"):
        return {"ok": False, "stage": "preflight", "preflight": pre}

    t0 = time.monotonic()
    rss_before = _current_rss_kb()
    tmp_dir = Path(tempfile.mkdtemp(prefix="xtforge_stress_", dir=str(base_dir)))
    bin_path = tmp_dir / "ctf_stress.elf"
    hdr_path = tmp_dir / "ctf_stress.h"

    try:
        gen = build_ctf_test_binary(bin_path, hdr_path, size_bytes=size_bytes, sparse=sparse)
        if not gen.get("ok"):
            return {"ok": False, "stage": "generate", "detail": gen}

        with BinaryView(bin_path) as bv:
            seg_info = read_segments(bv)
            found_anchors: dict[str, int] = {}
            for off, text in bv.iter_strings(min_len=4):
                for anchor in CTF_ANCHORS:
                    if anchor in text and anchor not in found_anchors:
                        found_anchors[anchor] = off

        consts_res = verify_header_consts(hdr_path, bin_path)
        rss_after = _current_rss_kb()
        elapsed_s = round(time.monotonic() - t0, 4)

        all_anchors_found = len(found_anchors) == len(CTF_ANCHORS)
        double_base_caught = any(
            m["name"] == "CTF_DOUBLE_BASE" and m["status"] == "FAIL" and m["kind"] == "double_base"
            for m in consts_res.get("macros", [])
        )
        valid_passed = consts_res.get("passed", 0) >= 3

        return {
            "ok": all_anchors_found and double_base_caught and valid_passed,
            "size_bytes": size_bytes,
            "sparse": sparse,
            "elapsed_s": elapsed_s,
            "rss_before_kb": rss_before,
            "rss_after_kb": rss_after,
            "segments": seg_info.get("segments", []),
            "found_anchors": {k: hex(v) for k, v in found_anchors.items()},
            "consts_check": {
                "passed": consts_res.get("passed"),
                "failed": consts_res.get("failed"),
                "double_base_caught": double_base_caught,
            },
        }
    finally:
        if cleanup:
            for p in (bin_path, hdr_path):
                try:
                    p.unlink(missing_ok=True)
                except OSError:
                    pass
            try:
                tmp_dir.rmdir()
            except OSError:
                pass
