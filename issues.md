# xt-forge issues — field report

**Source:** VNS 0.2.2 reverse-engineering campaign, 2026-12-04/05
**Author:** the agent that ran it, with the operator
**Scope:** what broke, what was missing, what would have shortened the work

Severity: **P0** blocks a task · **P1** forces hand-written tooling · **P2** friction · **P3** polish

---

## 1. Bugs observed (reproducible)

### P0 — `re triage` crashes on PE input
```
$ xtforge re triage bin/VNS.exe --json
{"ok": false, "error": "module 'xtforge.core.re.native' has no attribute 'extract_strings'"}
```
Every PE triage path dies here. Fallback used: `re pe-deep`, `re entropy`, `re strings`, borer.
**Impact:** the single command advertised as "assess an unknown executable in <200 ms" was unusable for the whole campaign.

### P0 — `swarm map` returns one function for every binary
```
$ xtforge swarm map unpacked/.../viiper.exe --workers 8 --json     # 11.7 MB Go binary
{"ok": true, "function_count": 1, "average_complexity": 1.0,
 "hottest_functions": [{"name": "entry_point", "rva": "0x866058", ...}]}
```
Also returns `rva` as a **string**, so any caller doing `hex(rva)` raises `TypeError`.
Same result for the NSIS stub and the Themida/WinLicense binary. `swarm audit` produced a
"Direct Syscall Stub SSN 0x13140602" finding that is nonsense.
**Impact:** the advertised MapReduce sweep is a stub; it cannot triage anything.

### P1 — `swarm mcts` is advertised but absent
`XTF-SwarmRE` documents `swarm mcts --goal … --rounds N`. `xtforge swarm --help` lists only
`map`, `solve`, `audit`. Skills and CLI disagree.

### P1 — `re ioc` fabricates indicators from ciphertext
Four "domains" were reported: `j.cn`, `z.ru`, `pl.io`, `wg.ru`. All four were encrypted-byte
artefacts, not strings. A later exhaustive ASCII+UTF-16 sweep found **zero** real URLs.
**Request:** require a plausible token boundary/context (e.g. `http://`, `www.`, TLD in a
known list with a preceding label) or mark `confidence: low` and let callers filter.

### P2 — `re entropy` reports the tool's own language
`{"engine": "rust", "verdict": "packed_or_encrypted"}` — `engine` here means "xt-forge is
written in Rust", but next to a target being assessed it reads as "the target is Rust".
Caused a real misread in this campaign.
**Request:** rename to `tool_engine`, or drop it from result payloads.

### P2 — raw memory images are second-class
After obtaining a decrypted 12.5 MB image, almost every subcommand refused it:
`re disasm`, `re decompile`, `re xrefs`, `re grep-index`, `re pe` (`expected MZ`),
`re compress` (non-UTF-8). Only `re strings`, `re ioc`, `re crypto` worked.
Everything else had to be done with `objdump -b binary --adjust-vma`.
**Impact:** the most valuable artefact of the campaign was outside the tool's reach.

### P2 — `.vm_sec` structure misread by three tools/agents
Sizes and entry counts disagreed across `re pe-deep`, borer and two analysis passes
(814 / 1,128 / 1,144 / 5,120 / 1,208). Some of this was agent error, but the tools gave no
way to *validate* an interpretation (e.g. "are these (rva, rva+5) pairs?"). A one-command
`re table .vm_sec --shape u32x2 --check "+5"` would have settled it.

### P3 — skills drift from the CLI
`XTF-SwarmRE` promises `mcts`; the binary lacks it. Any doc/CLI mismatch costs an agent a
cycle and produces a false claim in a report.

---

## 2. Capabilities that were missing (and what we built by hand instead)

| # | Need | What we did instead | Proposed feature |
|---|---|---|---|
| 1 | Analyse a raw mapped image at a base VA | hand-rolled objdump invocations | `re raw --base 0x140000000 --arch x64` accepted by disasm/xrefs/decompile/grep |
| 2 | Find code that references a string | Python scan for `lea rip+disp32`, then manual disassembly | `re xrefs --string <va>` → call sites + containing function |
| 3 | Rebuild a PE from a memory image | hand-built section table + entry point (C2 beam) | `re rebuild-pe --image dump.bin --base …` producing a parseable PE |
| 4 | Decode RTTI/vtables from a raw image | manual class-name grep | `re rtti --image dump.bin` |
| 5 | Reconstruct an IAT after unpacking | none (blocked) | `re iat-rebuild` (Scylla-class) |
| 6 | Apply a set of patches at a controlled time | wrote `VNSDirect.exe` (Win32, suspended + delayed) | `re patch-run --exe target --patch-file p.json --when suspended\|after-window` |
| 7 | Detect a self-integrity / process guard and locate its decision | grep error strings, xref, disassemble by hand | `re guards --image dump.bin --error-string …` → candidate sites + patch sketches |
| 8 | Compare packed vs unpacked image | manual entropy/strings | `re diff-image packed unpacked --section .text` |
| 9 | Identify a signature scheme from bytes | structural Ed25519 tests by hand | `re sig-id file.sig` (Ed25519/RSA/ECDSA heuristics) |
| 10 | Verify a release manifest (schema + hashes + signature) | wrote `vns-direct --check` | `re manifest-verify manifest.json --root dir` |
| 11 | Inventory ONNX models without Python libs | wrote a varint protobuf parser | `re onnx inventory dir/` (producer, IO shapes, dtype, duplicates) |
| 12 | Drive a Windows VM (boot, type, click, screenshot, dump) | wrote `tools/vnspanel*.py` + 12 ad-hoc scripts | `re vm` subcommand: qemu lifecycle, guest control, screenshot, file pull |
| 13 | Summarise a Wine/Windows run failure | `WINEDEBUG=+relay` 2.6 M lines, manual grep | `re wine-run --exe target --summarise` (top APIs, last calls, anti-VM tell-tales) |
| 14 | Capture the network a target attempts | `ss` + guesswork | `re net-watch --pid` / WinHTTP trace import |
| 15 | Audit docs against artefacts (claims vs facts) | a subagent did it by hand (638 lines) | `re claims docs/ --verify` (hash, size, strings, sections) |
| 16 | Merge 30 topic docs into 5 | shell `cat` + headers | `docs consolidate --parts 5` |
| 17 | Keep a campaign ledger of offsets/patches/tests | markdown by hand | `re campaign` (append-only JSONL: claim, evidence, status) |
| 18 | Rate-limit-aware fan-out | serial, repeated 429s | `beam` scheduler with quotas, backoff, and result merge |
| 19 | Credential-safe remote work | password ended up in temp scripts twice | `lab ssh --askpass` wrapper; secret scan before write |

---

## 3. Workflow friction (not xt-forge bugs, but worth tooling)

- **Secrets in scripts.** `SSHPASS` was embedded in helper scripts several times; a `scan secrets`
  gate before writing would have caught it.
- **`pkill -f` self-matches.** Twice a cleanup command killed its own shell. A `xtf proc kill --pattern`
  that excludes the caller would be a small, real win.
- **Git + big artefacts.** The live-commit watcher committed a 365 MB payload; GitHub rejects >100 MB.
  A pre-commit guard (size + extension) is a five-line hook.
- **Disk pressure.** Several steps needed free-space preflight (VM images, ISOs, payload tars).
  `xtforge doctor` could report and reserve.
- **Resumability.** A long campaign needs one durable state file; we used `HANDOFF.md` by hand.
  This belongs in `re campaign`.

---

## 4. What would help beyond this project

These are general capabilities, not VNS-specific:

1. **A universal unpacking harness.** Declarative: find OEP → decrypt → dump → rebuild IAT →
   validate. Most packers (incl. WinLicense) would be a plugin, not a bespoke project.
2. **Process instrumentation as a first-class tool.** Spawn suspended, write, resume, dump at
   trigger, diff before/after. We built it once; everyone rebuilding it is waste.
3. **Evidence graph.** Every claim links to the command, its output hash, and the artefact hash.
   Corrections supersede nodes; nothing is deleted. Our ledger is linear and hand-maintained.
4. **Reproducible patch releases.** A patch set + timing strategy + test matrix that produces a
   signed ZIP and a human-readable diff, automatically.
5. **Guard/anti-debug locator.** Input: an error string or API name. Output: candidate decision
   sites, patch sketches, and a confidence score.
6. **Live target diffing.** Same binary, two environments (Wine vs Windows): what differs in API
   calls, what fails first. That one feature would have saved the entire VM detour.
7. **Documentation compiler.** Claims + evidence → one document per audience (operator, maintainer,
   auditor) without manual merging.
8. **A lab as a service.** Ephemeral Windows/Linux guests with snapshot, rollback, and a typed
   automation API. The VM work here was 80% plumbing.

---

## 5. What worked well (keep it)

- `borer` `load_binary` / `function_summary` / `decompile` — the most reliable tool in the campaign.
- `re pe-deep`, `re strings`, `re sections`, `re entropy` — fast and correct on packed PEs.
- `re ioc` is useful once its false-positive mode is understood.
- Skills as checklists: they kept the process honest even when the CLI lagged.
- The evidence-label discipline (verified / recorded / inferred) survived nine agents and a
  compaction, and caught several wrong claims.

---

## 6. Concrete acceptance criteria for the top five

1. `re raw --base …` works for `disasm`, `xrefs --string`, `decompile`, `grep-index` on a
   12 MB mapped image; returns function boundaries from `.pdata` when present.
2. `swarm map` returns a function count proportional to a known corpus (Go binary ≥ 5,000;
   MSVC binary ≥ 1,000) and all RVAs as integers.
3. `re ioc` on a ciphertext blob returns zero indicators or marks each `confidence: low`.
4. `re guards --error-string "process_protection_check_failed"` names the producing function
   and the branch that selects it.
5. `re patch-run --exe … --patch-file … --when after-window` reproduces the three VNS licence
   patches on a clean Wine prefix without a self-integrity abort.

---

## 7. Evidence index

| Claim | Command | Result |
|---|---|---|
| triage crash | `xtforge re triage bin/VNS.exe --json` | `native.extract_strings` missing |
| swarm degenerate | `xtforge swarm map viiper.exe --json` | `function_count: 1`, `rva` string |
| mcts absent | `xtforge swarm --help` | `{map,solve,audit}` only |
| false IOCs | `xtforge re ioc …` | `j.cn z.ru pl.io wg.ru` |
| raw refusal | `xtforge re disasm dump.bin` | `expected MZ` |
| packer strings | `strings` on 6,144,000 B dump | IL86 / WinLicense, no app URLs |
| guard site | string → xref → disasm | `0x1400670B0`, 82 `NtQueryInformationProcess` calls under Wine |
