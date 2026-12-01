---
name: XTF-MultiGBBinary
description: Inspect 100 MB to 5+ GiB binaries safely with 64-bit BinaryView streaming, sparse hole skipping, re consts double-base checks, and re stress self-tests.
---

# XTF-MultiGBBinary (Complex Tier)

**Quick start:** `xt-forge re consts target.elf --header offsets.h --json` | `xt-forge re stress --size-mb 5120 --json`

Use this skill when analyzing multi-gigabyte binaries where loading the full file into RAM would OOM.

## Workflow
1. Check host disk and RAM margins with `xt-forge doctor --json`.
2. Use `re consts <binary> --header <header.h>` to detect `IMAGE_BASE + VMA` double-basing bugs and verify mapped segment membership.
3. Run `re stress --size-mb 5120` to validate 64-bit offsets past 4 GiB and bounded RSS on sparse images.
