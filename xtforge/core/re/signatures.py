"""Crypto constants, correlation hashes, anti-analysis, and YARA/byte sigs (`BinaryView`)."""
from __future__ import annotations

import hashlib
import struct
from pathlib import Path
from typing import Any

from .binview import BinaryView

_CRYPTO_SIGNATURES: tuple[tuple[str, bytes], ...] = (
    ("AES_SBOX", bytes([0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5])),
    ("SHA256_K", struct.pack("<II", 0x428A2F98, 0x71374491)),
    ("SHA256_K_BE", struct.pack(">II", 0x428A2F98, 0x71374491)),
    ("CRC32_POLY", struct.pack("<I", 0xEDB88320)),
    ("CHACHA20_CONST", b"expand 32-byte k"),
    ("FNV1A_32_OFFSET", struct.pack("<I", 0x811C9DC5)),
    ("BASE64_ALPHA", b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"),
)

_ANTI_MARKERS: tuple[tuple[str, str], ...] = (
    ("IsDebuggerPresent", "windows_api"),
    ("CheckRemoteDebuggerPresent", "windows_api"),
    ("NtQueryInformationProcess", "windows_nt_debug"),
    ("PT_DENY_ATTACH", "macos_antidebug"),
    ("PTRACE_TRACEME", "linux_antidebug"),
    ("TracerPid", "linux_proc_status"),
    ("/proc/self/status", "linux_proc_status"),
    ("VMware", "vm_detect"),
    ("VBoxGuest", "vm_detect"),
    ("QEMU", "vm_detect"),
)


def find_crypto_constants(path: str | Path, *, limit: int = 64) -> dict[str, Any]:
    """Scan binary via `BinaryView.iter_chunks` for standard crypto S-boxes/constants."""
    hits: list[dict[str, Any]] = []
    with BinaryView(path) as bv:
        for base_off, chunk in bv.iter_chunks(overlap=64):
            for name, sig in _CRYPTO_SIGNATURES:
                pos = 0
                while len(hits) < limit:
                    idx = chunk.find(sig, pos)
                    if idx == -1:
                        break
                    hits.append({"algorithm": name, "file_offset": hex(base_off + idx)})
                    pos = idx + len(sig)
    return {"ok": True, "count": len(hits), "hits": hits}


def compute_hashes(path: str | Path) -> dict[str, Any]:
    """Compute streaming SHA-256 and per-chunk fingerprint digest."""
    with BinaryView(path) as bv:
        sha256 = bv.sha256_chunked()
        # Sample up to 8 64KB blocks across the file for a fast fuzzy structural hash
        fh = hashlib.blake2b(digest_size=16)
        step = max(65536, bv.size // 8) if bv.size > 0 else 65536
        pos = 0
        while pos < bv.size:
            fh.update(bv.read_at(pos, 4096))
            pos += step
        return {
            "ok": True,
            "size_bytes": bv.size,
            "sha256": sha256,
            "fuzzy_blake2b": fh.hexdigest(),
        }


def detect_antianalysis(path: str | Path, *, limit: int = 64) -> dict[str, Any]:
    """Detect anti-debug and anti-VM string/API markers via streaming `BinaryView`."""
    findings: list[dict[str, Any]] = []
    with BinaryView(path) as bv:
        for off, text in bv.iter_strings(min_len=4):
            for marker, kind in _ANTI_MARKERS:
                if marker in text:
                    findings.append({
                        "marker": marker,
                        "kind": kind,
                        "file_offset": hex(off),
                        "context": text[:120],
                    })
                    if len(findings) >= limit:
                        return {"ok": True, "count": len(findings), "findings": findings}
    return {"ok": True, "count": len(findings), "findings": findings}


def emit_sig_and_yara(
    path: str | Path,
    file_offset: int,
    *,
    length: int = 32,
    rule_name: str = "xtf_sig",
) -> dict[str, Any]:
    """Generate a masked AOB signature and YARA rule from `file_offset`."""
    with BinaryView(path) as bv:
        raw = bv.read_at(file_offset, max(8, min(length, 128)))
    if not raw:
        return {"ok": False, "error": "empty_range"}

    tokens: list[str] = []
    i = 0
    while i < len(raw):
        b = raw[i]
        # Mask 4-byte relative disp after call/jmp (0xE8 / 0xE9) or REX+lea/mov RIP-rel
        if b in (0xE8, 0xE9) and i + 5 <= len(raw):
            tokens.append(f"{b:02X}")
            tokens.extend(["??", "??", "??", "??"])
            i += 5
            continue
        if b in (0x48, 0x4C) and i + 7 <= len(raw) and raw[i + 1] in (0x8B, 0x8D) and (raw[i + 2] & 0xC7) == 0x05:
            tokens.extend([f"{b:02X}", f"{raw[i + 1]:02X}", f"{raw[i + 2]:02X}", "??", "??", "??", "??"])
            i += 7
            continue
        tokens.append(f"{b:02X}")
        i += 1

    hex_sig = " ".join(tokens)
    yara = (
        f"rule {rule_name} {{\n"
        f"    strings:\n"
        f"        $sig = {{ {hex_sig} }}\n"
        f"    condition:\n"
        f"        $sig\n"
        f"}}"
    )
    return {"ok": True, "file_offset": hex(file_offset), "signature": hex_sig, "yara": yara}
