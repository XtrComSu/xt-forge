---
name: XTF-EmuSolve
description: Run bounded x86_64 micro-emulation, solve cmp-constant branch checks, trace dual-input divergence, and recover stack-constructed strings.
---

# XTF-EmuSolve (Advanced Tier)

**Quick start:** `/home/xtrcom/bin/xtforge re solve target.bin --offset 0x1000 --json`

Test candidate inputs against stripped check functions, pinpoint where two inputs diverge, and recover stackstrings without running the full binary.

## When to use
- Finding the input constant that flips a license/gate check (`re solve`).
- Understanding where two execution paths diverge (`re diverge`) or tracing bounded register state (`re emulate`).
- Extracting `mov byte [rbp-off], imm` stack-constructed ASCII strings (`re stackstrings`).

## Workflow
1. Emulate a bounded x86_64 code window safely (step-capped, read-only):
   ```sh
   /home/xtrcom/bin/xtforge re emulate target.bin --offset 0x1000 --json
   ```
2. Solve a branch check by testing extracted `cmp` constants against `rdi`:
   ```sh
   /home/xtrcom/bin/xtforge re solve target.bin --offset 0x1000 --json
   ```
3. Compare execution traces of two inputs to find the exact divergence address:
   ```sh
   /home/xtrcom/bin/xtforge re diverge target.bin --offset 0x1000 --json
   ```
4. Recover stack-constructed ASCII strings:
   ```sh
   /home/xtrcom/bin/xtforge re stackstrings target.bin --json
   ```

## Guardrails
- Emulation runs over a bounded `BinaryView` window with a strict step limit; it never executes host syscalls or modifies files.
