---
name: XTF-AndroidROM
description: Debug custom Android ROMs, parse build.prop/default.prop posture, extract SELinux avc denials and native tombstone backtraces, inspect boot/vbmeta/vendor_boot/super images, and probe ADB devices.
---

# XTF-AndroidROM (Advanced Tier)

**Quick start:** `/home/xtrcom/bin/xtforge re android-rom build.prop --json` | `/home/xtrcom/bin/xtforge re android-logcat crash.log --json`

Streamline custom ROM bringup (LineageOS, PixelOS, crDroid, AOSP), kernel/vendor_boot debugging, Verified Boot (`AVB0`), and SELinux policy troubleshooting.

## When to use
- Auditing a ROM's `build.prop` / `default.prop` (`ro.debuggable`, `ro.adb.secure`, `test-keys`, `verifiedbootstate`).
- Parsing `logcat` / `/data/tombstones/` crashes and `avc: denied` SELinux denials.
- Inspecting Android `boot.img`, `vendor_boot.img` (`VNDRBOOT`), `vbmeta.img` (`AVB0`), `super.img`, and Android `sparse` images.
- Querying a connected device read-only via `adb` (`re android-adb`).

## Workflow
1. Audit ROM properties offline:
   ```sh
   /home/xtrcom/bin/xtforge re android-rom system/build.prop --json
   ```
2. Parse `logcat` / tombstone native crashes and SELinux `avc: denied` lines:
   ```sh
   /home/xtrcom/bin/xtforge re android-logcat logcat.txt --json
   ```
3. Inspect `boot.img`, `vendor_boot.img`, `vbmeta.img`, or `super.img`:
   ```sh
   /home/xtrcom/bin/xtforge re boot-image boot.img --json
   /home/xtrcom/bin/xtforge re android-img vbmeta.img --json
   ```
4. Probe a live ADB-connected device (read-only):
   ```sh
   /home/xtrcom/bin/xtforge re android-adb --json
   ```

## Guardrails
- `re android-adb` is strictly read-only (`get-state`, `getenforce`, `uname -r`, `getprop`).
- Never flash modified `boot`/`vbmeta` images without verifying AVB rollback index and slot (`_a`/`_b`) state.
