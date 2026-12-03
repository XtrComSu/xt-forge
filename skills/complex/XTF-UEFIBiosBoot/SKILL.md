---
name: XTF-UEFIBiosBoot
description: Extract and safely patch UEFI Firmware Volumes/FFS files with checksum recalculation, inspect Intel IFD/BIOS flash dumps, and analyze MBR/GPT/Android/U-Boot/bzImage boot images.
---

# XTF-UEFIBiosBoot (Complex Tier)

**Quick start:** `/home/xtrcom/bin/xtforge re uefi-extract bios.bin --out extracted/`

Inspect and safely work with UEFI NVRAM, SPI flash dumps, Firmware Volumes (`_FVH`), and OS/embedded boot images without loading multi-GB images into RAM.

## When to use
- Auditing UEFI Secure Boot / `Boot####` NVRAM variables (`re uefi`).
- Extracting DXE/PEI drivers and PE32/TE sections from BIOS/SPI dumps (`re uefi-extract`).
- Safely patching or PAD-ing an FFS module with automatic 8-bit FFS + 16-bit `_FVH` checksum repair (`re uefi-patch`).
- Inspecting Intel Flash Descriptor (`IFD`) regions (`re bios-info`) or MBR/GPT/Android/U-Boot/bzImage bootloaders (`re boot-image`).

## Workflow
1. Inspect BIOS SPI flash descriptor (`IFD`) and vendor markers (`$PFAT`, `$_IFLASH`, `AMIBIOS`):
   ```sh
   /home/xtrcom/bin/xtforge re bios-info spi_dump.bin --json
   /home/xtrcom/bin/xtforge re uefi-capsule update.cap --json
   /home/xtrcom/bin/xtforge re uefi-ifr spi_dump.bin --json
   ```
2. List or extract UEFI Firmware Volumes (`_FVH`) and FFS sections:
   ```sh
   /home/xtrcom/bin/xtforge re fv spi_dump.bin --json
   /home/xtrcom/bin/xtforge re uefi-extract spi_dump.bin --out ./fv_out --json
   ```
3. Safely modify or PAD-out an FFS module to a new `--out` copy (recalculates FFS + `_FVH` checksums):
   ```sh
   /home/xtrcom/bin/xtforge re uefi-patch spi_dump.bin --offset 0x1038 --out spi_dump-patch.bin --json
   ```
4. Inspect disk/boot images (MBR, GPT with CRC32 check, Android `boot.img`, U-Boot `uImage`/FIT, Linux `bzImage`):
   ```sh
   /home/xtrcom/bin/xtforge re boot-image disk.img --json
   ```

## Guardrails
- `re uefi-patch` refuses to overwrite the source image in place; always pass a separate `--out` path.
- Never flash modified firmware images without hardware SPI recovery on hand.
