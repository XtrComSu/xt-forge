---
name: XTF-MultiGBBinary
description: Inspect 100 MB to 5+ GiB binaries safely with 64-bit BinaryView streaming, SEEK_DATA/SEEK_HOLE sparse skipping, preflight space checks, and re stress self-tests.
---

# XTF-MultiGBBinary (Complex Tier)

**Quick start:** `/home/xtrcom/bin/xtforge re consts target.elf --header offsets.h --json` | `/home/xtrcom/bin/xtforge re stress --size-mb 5120 --json`

Analyze multi-gigabyte binaries without OOM kills or 32-bit offset truncation.

## When to use
- Working with 100 MB – 5+ GiB binaries, core dumps, or disk/firmware images on memory-constrained hosts.
- Auditing headers/offsets or verifying `xtforge` RSS and 64-bit offset handling past `4 GiB` (`0x1_0000_0000`).

## Workflow
1. Preflight disk space and host RAM before running heavy RE or creating temp artifacts:
   ```sh
   /home/xtrcom/bin/xtforge doctor --json
   ```
2. Stream headers, segments, crypto, hashes, and strings via `BinaryView` (never `read_bytes()`):
   ```sh
   /home/xtrcom/bin/xtforge re elf-deep huge.elf --json
   /home/xtrcom/bin/xtforge re hashes huge.elf --json
   /home/xtrcom/bin/xtforge re crypto huge.elf --json
   ```
3. Verify header `#define` constants against mapped segments (`PT_LOAD` / `LC_SEGMENT_64`):
   ```sh
   /home/xtrcom/bin/xtforge re consts huge.elf --header offsets.h --json
   ```
4. Run the 5 GiB sparse CTF stress-tester (enforces `preflight_space` and cleans up automatically):
   ```sh
   /home/xtrcom/bin/xtforge re stress --size-mb 5120 --json
   ```

## Guardrails
- `preflight_space` enforces a 5 GiB synthetic cap and >= 1 GiB free disk margin.
- Never load multi-GB files with `Path.read_bytes()`; always use `xtforge.core.re.binview.BinaryView`.
