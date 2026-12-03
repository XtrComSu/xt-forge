---
name: XTF-Decompile
description: Recover obfuscated XOR/stack strings, summarize call shapes, trace taint, index pseudo-C, and run headless decompilation.
---

# XTF-Decompile (Advanced Tier)

**Quick start:** `/home/xtrcom/bin/xtforge re shape target.bin --offset 0x1000 --json`

Push past stripped symbols and obfuscation by chaining `BinaryView` call-shape summaries, ABI classification, forward taint, FTS5 pseudo-C grep, micro-emulation, and headless decompilers.

## When to use
- Stripped binaries where `objdump`/Ghidra would OOM or take minutes.
- Recovering function call shapes, register taint, stack strings, or decompiling targeted anchors.

## Workflow
1. Locate string anchors and inspect O(1) call-shape + ABI before launching a heavy decompiler:
   ```sh
   /home/xtrcom/bin/xtforge re anchors target.so --target "startScript re-entrancy" --json
   /home/xtrcom/bin/xtforge re shape target.so --offset 0x1000 --json
   /home/xtrcom/bin/xtforge re abi-classify target.so --offset 0x1000 --json
   /home/xtrcom/bin/xtforge re taint target.so --offset 0x1000 --json
   ```
2. Sweep for XOR strings, `mov byte [rbp-off], imm` stackstrings, and `[reg+disp]` fieldrefs:
   ```sh
   /home/xtrcom/bin/xtforge re stackstrings target.bin --json
   /home/xtrcom/bin/xtforge re fieldrefs target.bin --json
   ```
3. Run bounded micro-emulation or branch solving when a check blocks progress:
   ```sh
   /home/xtrcom/bin/xtforge re emulate target.bin --offset 0x1000 --json
   /home/xtrcom/bin/xtforge re solve target.bin --offset 0x1000 --json
   ```
4. Decompile via IDA/Ghidra/rizin/borer ladder or search the FTS5 index:
   ```sh
   /home/xtrcom/bin/xtforge re decompile target.bin --symbol check_auth --engine auto --max-lines 160
   /home/xtrcom/bin/xtforge re grep-index "memcpy" --json
   ```

## Guardrails
- **No 100+ MB Ghidra OOM**: Always run `re anchors`, `re shape`, and `re slice` before launching headless Ghidra or IDA auto-analysis.
- **Never call a `lua_CFunction` as a raw C helper**: verify with `re abi-classify` first.
- **Check live pointers before dereferencing**: use `xtforge live maps --pid <pid> --addr <va>` and `live read`.
