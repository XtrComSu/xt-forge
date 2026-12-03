---
name: XTF-BinaryPatch
description: Diff two binaries, verify header constants and build drift, emit AOB/YARA sigs, and apply token-guarded patches safely.
---

# XTF-BinaryPatch (Complex Tier)

**Quick start:** `/home/xtrcom/bin/xtforge re diff a.bin b.bin` | `/home/xtrcom/bin/xtforge re drift old.bin new.bin --header offsets.h`

Compare builds, verify that offsets/macros haven't drifted or double-based, emit masked AOB/YARA signatures, and apply reversible patches only to `-patch` copies.

## When to use
- Tracking N-day patches or weekly client updates (`re diff`, `re drift`).
- Generating update-resilient AOB/YARA signatures (`re sig`) or applying token-guarded byte patches (`re patch`, `re uefi-patch`).

## Workflow
1. Verify header constants and check cross-build drift before patching:
   ```sh
   /home/xtrcom/bin/xtforge re consts target.bin --header offsets.h --json
   /home/xtrcom/bin/xtforge re drift old.bin new.bin --header offsets.h --json
   /home/xtrcom/bin/xtforge re diff original.bin patched.bin --json
   ```
2. Emit a RIP-masked AOB signature and YARA rule for update resilience:
   ```sh
   /home/xtrcom/bin/xtforge re sig target.bin --offset 0x1040 --json
   ```
3. Preview a byte patch in dry-run mode on a `-patch` copy, then apply with `--confirm`:
   ```sh
   cp -a original.bin working-patch.bin
   /home/xtrcom/bin/xtforge re patch working-patch.bin --offset 0x1040 --patch-bytes "9090"
   /home/xtrcom/bin/xtforge re patch working-patch.bin --offset 0x1040 --patch-bytes "9090" --confirm <token>
   ```
4. For UEFI Firmware Volumes, use `re uefi-patch` (writes to `--out` and recalculates FFS + `_FVH` checksums):
   ```sh
   /home/xtrcom/bin/xtforge re uefi-patch bios.fv --offset 0x38 --out bios-patch.fv --json
   ```

## Guardrails
- Never patch originals in place; always use a `-patch` / `--out` copy.
- Always run `re consts` on generated C/C++ headers to catch `IMAGE_BASE + VMA` double-basing before runtime use.
