---
name: XTF-LayoutAndABI
description: Classify function ABIs (lua_CFunction vs raw C vs C++ ctor), scan [reg+offset] fieldrefs, summarize call shapes, look up TIL structs, verify header constants, and export SDKs.
---

# XTF-LayoutAndABI (Complex Tier)

**Quick start:** `/home/xtrcom/bin/xtforge re abi-classify target.bin --offset 0x1000`

Prevent ABI misclassifications (`lua_CFunction` called as raw C), struct offset mistakes (`+0x1a8` vs `+0x1b0`), and `IMAGE_BASE + VMA` double-basing bugs.

## When to use
- Before hooking or calling a discovered function pointer (`re abi-classify`, `re shape`).
- Auditing struct/field accesses (`re fieldrefs`, `re til`) or C/C++ header `#define` macros (`re consts`).
- Exporting recovered struct layouts to C++ headers, Cheat Engine `.ct`, or ReClass.NET `.rcnet` (`re export-sdk`).

## Workflow
1. Classify a function's ABI and summarize its call shape:
   ```sh
   /home/xtrcom/bin/xtforge re abi-classify target.bin --offset 0x1000 --json
   /home/xtrcom/bin/xtforge re shape target.bin --offset 0x1000 --json
   ```
2. Scan for `[reg+disp]` struct field accesses and look up built-in TIL layouts:
   ```sh
   /home/xtrcom/bin/xtforge re fieldrefs target.bin --json
   /home/xtrcom/bin/xtforge re til lua_TValue --json
   ```
3. Verify every `#define` macro in a header against mapped binary segments:
   ```sh
   /home/xtrcom/bin/xtforge re consts target.bin --header offsets.h --json
   ```
4. Export a C++ header with `static_assert(offsetof(...))`:
   ```sh
   /home/xtrcom/bin/xtforge re export-sdk lua_TValue --json
   ```

## Guardrails
- Never call a `lua_CFunction` (reads call-frame index 1 / `lua_gettop`) with raw C arguments.
- Never trust upstream VM enum values without calibrating against a known symbol on the live target.
