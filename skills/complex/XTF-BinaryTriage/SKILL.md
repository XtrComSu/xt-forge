---
name: XTF-BinaryTriage
description: Perform offline ELF, PE, and Mach-O binary triage for mitigations, sections, deep OS loaders, crypto, and capabilities.
---

# XTF-BinaryTriage (Complex Tier)

**Quick start:** `/home/xtrcom/bin/xtforge re triage target.bin --json` (or `re macho-deep` / `re pe-deep` / `re elf-deep`)

Assess an unknown executable offline in `<200ms` via `BinaryView` (zero full-file RAM loads, safe up to 5+ GiB) before committing heavy decompiler time.

## When to use
- Auditing `ELF`, `PE`/`PE+`, or `Mach-O` binaries for hardening gaps, deep OS structures, crypto, or anti-analysis.
- Triaging stripped executables (`e_shnum == 0`, stripped Mach-O, `.pdata`-only PE+) safely read-only.

## Workflow
1. Identify format, architecture, sections, and deep OS structures (`BinaryView`-backed):
   ```sh
   /home/xtrcom/bin/xtforge re info target.bin --json
   /home/xtrcom/bin/xtforge re elf-deep target.so --json      # .eh_frame_hdr FDEs, DT_RELR, syscalls, PT_TLS
   /home/xtrcom/bin/xtforge re pe-deep target.exe --json      # .pdata, UNWIND_INFO, GuardCF, PDB70 GUID, MSVC RTTI
   /home/xtrcom/bin/xtforge re macho-deep target.macho --json # LC_FUNCTION_STARTS, __unwind_info, chained fixups, stubs
   ```
2. Audit mitigations, capabilities, crypto constants, hashes, and anti-analysis markers:
   ```sh
   /home/xtrcom/bin/xtforge re checksec target.bin --json
   /home/xtrcom/bin/xtforge re capa target.bin --json
   /home/xtrcom/bin/xtforge re crypto target.bin --json
   /home/xtrcom/bin/xtforge re hashes target.bin --json
   /home/xtrcom/bin/xtforge re antianalysis target.bin --json
   ```
3. Check for runtime metadata (`Qt moc`, `.NET CLR`), C++ assertions, and strings:
   ```sh
   /home/xtrcom/bin/xtforge re qt target.bin --json
   /home/xtrcom/bin/xtforge re clr target.exe --json
   /home/xtrcom/bin/xtforge re asserts target.bin --json
   /home/xtrcom/bin/xtforge re strings target.bin --min-len 3 --json
   ```

## Guardrails
- Keep analysis strictly read-only; all `re` triage commands stream via `BinaryView`.
- **Never misdiagnose `e_shnum == 0` as packed**: run `re elf-deep` / `re deep-elf` to parse `PT_LOAD`, `PT_DYNAMIC`, and `.eh_frame_hdr` FDEs directly.
- **Android Bionic on glibc ABI traps**: `SHT_ANDROID_RELA` (`APS2`) is skipped by glibc `ld.so`, and Bionic `pthread_mutex_t` is 4 bytes vs glibc's 40 bytes.
- **Verify header constants before trusting offsets**: run `re consts <bin> --header <h>` to catch `IMAGE_BASE + VMA` double-basing.
