---
name: XTF-PDBDemangle
description: Match PE CodeView RSDS GUID/age records to local PDB symbol files and demangle Rust v0, legacy Rust, and C++ Itanium symbols.
---

# XTF-PDBDemangle (Simple Tier)

**Quick start:** `xt-forge re pdb app.exe --json` | `xt-forge re demangle app.exe --json`

Use this skill when resolving symbols for Windows PE binaries or stripped Rust/C++ targets.

## Workflow
1. Locate matching `.pdb` symbol files using `re pdb <pe-binary>` (reads the 28-byte `IMAGE_DEBUG_DIRECTORY` CodeView `RSDS` record and searches local paths without network access).
2. Demangle symbol tables or individual mangled names via `re demangle <binary-or-symbol>`.
