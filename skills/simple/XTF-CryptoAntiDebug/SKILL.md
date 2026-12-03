---
name: XTF-CryptoAntiDebug
description: Detect crypto S-boxes/constants, compute streaming SHA-256 + fuzzy hashes, flag anti-debug/anti-VM markers, and emit RIP-masked AOB/YARA signatures.
---

# XTF-CryptoAntiDebug (Simple Tier)

**Quick start:** `/home/xtrcom/bin/xtforge re crypto target.bin --json`

Fast, `BinaryView`-backed scanning for cryptographic constants, correlation hashes, anti-analysis techniques, and update-resilient byte signatures.

## When to use
- Locating AES, SHA-256, CRC32, ChaCha20, FNV-1a, or Base64 tables in large binaries.
- Checking for `IsDebuggerPresent`, `ptrace`, `PT_DENY_ATTACH`, `TracerPid`, or VM markers.
- Generating masked AOB signatures and YARA rules from a function prologue.

## Workflow
```sh
/home/xtrcom/bin/xtforge re crypto target.bin --json
/home/xtrcom/bin/xtforge re hashes target.bin --json
/home/xtrcom/bin/xtforge re antianalysis target.bin --json
/home/xtrcom/bin/xtforge re sig target.bin --offset 0x1000 --json
```

## Guardrails
- Streams chunks via `BinaryView` with `SEEK_DATA`/`SEEK_HOLE` sparse skipping—safe on 5+ GiB binaries.
