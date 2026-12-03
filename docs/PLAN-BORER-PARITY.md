# Borer MCP Gap Analysis & Native `xt-forge` Implementation Plan

**Date:** 2026-12-03
**Inspected:** `/home/xtrcom/.local/bin/borer` (`borer` v0.3.0-dev: **34 MCP tools**, **111 `borer://` resources** [39 fixed, 72 templates])
**Target:** `xt-forge` (`xtforge/core/re/` + `native/xtforge-rs/`)

---

## 1. What `xt-forge` Already Covers vs. Borer

`xt-forge` already has native equivalents for basic triage and static inspection:
- Format/header/section/symbol/string/entropy/AOB search (`info`, `sections`, `symbols`, `strings`, `entropy`, `search`, `binview`)
- Disassembly, CFG, callgraph, xrefs, RTTI, ObjC, PDB, demangle, checksec, capa, IOCs, diff, patch, annotations, evidence, and `borer` passthrough (`re borer`)

However, **borer has 9 major capability families (60+ specialized analyses)** that `xt-forge` does **not** have natively yet.

---

## 2. Complete Gap List: What Borer Has That `xt-forge` Lacks

### A. Emulation, Symbolic Check Solving & Decompilation Verification
| Borer Feature | What It Does |
|---|---|
| `borer://emulate/{spec}` | Lightweight CPU emulation with register/arg setup (`a1=5`), memory writes (`w<addr>=<hex>`), `stop=`, `steps=`, `trace=`, `dump=` |
| `borer://run/{spec}` | Calls a function on typed inputs (`5, -1, "text", hex:0102, out:16`) and checks whether decompiled pseudo-C matches execution |
| `borer://diverge/{spec}` | Runs a function on two inputs and reports the exact branch/address where execution diverges |
| `borer://solve/{spec}` | Finds an argument value that flips a check/license branch by trying constants compared inside the function |
| `borer://oracle/{address}` | Runs a checksum/hash function over a standard probe string across arguments and names the algorithm |
| `borer://vectors/{spec}` / `blame/{spec}` / `certify/{spec}` | Generates test vectors, finds the first decompiler cleanup pass that breaks semantics, and grades decompilation fidelity |
| `borer://scenario/{spec}` & `scenarios/{spec}` | Decompiles under constant assumptions (`a1=5`) or explodes a dispatcher across `a2=0..32` |

### B. Deobfuscation, Unpacking & Runtime-Recovered Strings
| Borer Feature | What It Does |
|---|---|
| `borer://devirt/{address}` | Emulates a VM-obfuscated function and recovers its virtual opcode handlers and virtual program |
| `borer://unpack/{address}` | Runs a packer's bootstrap stub and dumps/materializes the decrypted image |
| `borer://flat` / `borer://flat/{address}` | Detects control-flow flattening dispatchers and recovers case → successor ordering |
| `borer://vm` / `borer://vm/{address}` | Detects interpreter table-jump dispatch loops and summarizes each handler |
| `borer://hidden` / `borer://decoded` / `borer://encoded` | Recovers keystream-mixed runtime strings, decoder-function outputs, and base64/hex-encoded strings |
| `borer://partial/{address}` | Detects counted loops comparing bits of a product to a byte table |
| `borer://antianalysis` & `borer://checks` | Locates anti-debug/anti-VM checks and key/serial/license validation functions |
| `borer://dynimports` | Tracks runtime-resolved APIs (`LoadLibrary`/`GetProcAddress`/`dlopen`/`dlsym`) |

### C. Program-Wide Pseudo-C Index, Grep & Data-Flow Taint
| Borer Feature | What It Does |
|---|---|
| `borer://index` & `borer://grep/{text}` | Decompiles/indexes functions once into a cache and supports program-wide regex/text `grep` over pseudo-C |
| `borer://taint/{spec}` | Forward taint/data-flow slice from a register/arg (`<entry>,rax`) through a function |
| `reaches` | Shortest call-chain pathfinder from function A to function B or an import |
| `find_crypto_constants` | Detects crypto S-boxes/constants (AES, SHA, MD5, CRC-32, ChaCha, Blowfish, FNV, Base64) and hashed APIs |
| `borer://injection` | Finds prompt-injection / AI-harness strings embedded in binaries |

### D. C++ Class Layout, Fieldrefs, Vtable & Protocol Recovery
| Borer Feature | What It Does |
|---|---|
| `class_layout` & `borer://layout/{spec}` | Infers C++ struct/class fields, widths, methods, and vftables from `[this+off]` accesses across methods |
| `borer://fields/{address}` & `borer://fieldrefs/{offset}` | Lists every `[reg+offset]` dereference inside a function or program-wide (`fieldrefs/0x10`) |
| `borer://vslot/{slot}` & `borer://singletons` | Finds classes whose virtual at vtable `slot` returns a constant (wire ID/type tag), and recovers lazy-init singletons |
| `borer://schema` / `schemas` / `encode` / `encodes` | Recovers wire deserializers & serializers (field order, widths, nesting) |
| `borer://dispatchers` / `opcodes` / `opsends` / `senders` / `hooks` / `protocol` | Full network/RPC protocol recovery: opcode switch tables, outbound writers, senders, and hook sites |
| `borer://messages` / `ports` / `attrs` / `classes` / `enums` / `map` | Game/engine metadata tables: 4CC wire IDs, typed entity attributes, port handlers, enum string-to-int parsers, namespace role maps |

### E. Assertions, Source Attribution & Cross-Build Migration
| Borer Feature | What It Does |
|---|---|
| `borer://asserts` / `sources` / `vocab` | Extracts C++ assertion strings (`this->m_name`, source file paths, assert expressions) to auto-name classes and map source trees |
| `borer://shape/{function}` | Finds all functions running the same code/CFG shape over different string/data operands |
| `borer://anchors/{path}` & `borer://changes/{path}` | Manifest-pinned fact verification (`field <class> <name> <offset>`) and structural snapshot diffing |
| `borer://carry/{path}` & `borer://migrate/{fn}/{path}` | Migrates session names and struct field offsets across builds of the same binary |
| `borer://sig/{address}` & `borer://yara/{functions}` | Emits minimal masked byte signatures and YARA rules past function prologues |
| `borer://names/{tool}` & `export` (`--c`, `--h`, `--ct`, `--rcnet`, `--split`) | Exports recovered types/names to IDA/Ghidra, C/C++ headers with `static_assert` offsets, Cheat Engine `.ct`, and ReClass.NET `.rcnet` |

### F. Runtime Metadata & Containers
| Borer Feature | What It Does |
|---|---|
| `borer://qt` | Qt `moc` metadata (signals, slots, properties, methods) |
| `borer://clr` | Full .NET/CLR metadata tables (`type`, `method`, `pinvoke`, CIL disassembly) |
| `borer://children` | Embedded containers/programs carved inside a binary |
| `borer://hashes` | Correlation hashes (`imphash`, `authentihash`, `rich_hash`, `tlsh`) |

### G. Ergonomics, Delta Responses & Programmability
| Borer Feature | What It Does |
|---|---|
| `script` (sandboxed Rhai) | Runs user scripts against a snapshot of the loaded program (`query(uri)`, `rows(uri)`) |
| `# since=<tag>` & `# evidence: <id>` | Delta responses (only changed lines since last tag) and session evidence replay (`borer://session/evidence/{id}`) |
| `borer://why/{address}` & `borer://about/{name}` | Provenance ("how do we know this name?") and unified cross-table dossier for one symbol |
| `borer://stats/{kind}` & `borer://bench` | Structured chart/histogram tables and built-in hot-query microbenchmarks |

---

## 3. Phased Plan to Build It All into `xt-forge` (Multi-GB Safe)

All new modules must use `xtforge.core.re.binview.BinaryView` (zero `read_bytes()`) and `xtforge-rs` (`memmap2`) so they work on **5 GiB+** binaries.

### Phase 1 — High-ROI Static Recovery & Ergonomics (Weeks 1–2)
1. **Crypto, Hashes & Anti-Analysis (`xtforge/core/re/signatures.py` + `xtforge-rs`):**
   - `re crypto`: AES/SHA/MD5/CRC32/ChaCha/Blowfish/FNV/Base64 constant & S-box scanner.
   - `re hashes`: `imphash`, `rich_hash`, `tlsh`/fuzzy section hashes.
   - `re antianalysis`: anti-debug/anti-VM instruction & API pattern detector + `re dynimports`.
2. **Program-Wide Fieldrefs, Class Layout & Asserts (`xtforge/core/re/layout.py`):**
   - `re fieldrefs <bin> --offset 0x10` (streaming x86_64/arm64 `[reg+off]` operand index).
   - `re class <bin> <class|addr>` (merge member accesses across methods into struct layout + vtable).
   - `re asserts` / `re sources` (extract assertion strings → source file tree + member names).
   - `re shape <bin> --addr <va>` (CFG/callee fingerprint matcher + call-shape summary).
3. **Cross-Build Migration, Sigs & SDK Export (`xtforge/core/re/migrate.py`, `export_sdk.py`):**
   - `re sig` & `re yara` (minimal unique masked byte signature past prologue).
   - `re carry` & `re migrate` (carry `re_overlay.db` names & struct offsets to a new build).
   - `re export --h / --ct / --rcnet` (C++ header with `offsetof` asserts, Cheat Engine `.ct`, ReClass.NET `.rcnet`).
4. **Delta Caching & Evidence Provenance (`xtforge/core/re/session_cache.py`):**
   - Add `--since <tag>` delta diffing and `# evidence: <id>` replay to `xtforge re` outputs.

### Phase 2 — Pseudo-C Index, Call-Path & Protocol Recovery (Weeks 3–4)
5. **Decompile Cache & Program-Wide `re grep` (`xtforge/core/re/index.py`):**
   - SQLite/FTS5-backed function summary & pseudo-C index in `re_overlay.db` (`re index`, `re grep`).
   - `re reaches <bin> <from> <to>` (BFS shortest call-chain pathfinder over `callgraph`).
   - `re taint <bin> <addr> <reg>` (intra-procedural forward data-flow slice).
6. **Protocol & Dispatcher Recovery (`xtforge/core/re/protocol.py`):**
   - `re dispatchers` / `re opcodes` (switch/jump-table & compare-chain opcode extractor).
   - `re schema` / `re encode` / `re vslot` / `re singletons` / `re enums`.

### Phase 3 — Emulation, Deobfuscation & Runtime Metadata (Weeks 5–6)
7. **Unicorn / Built-in Micro-Emulator (`xtforge/core/re/emu.py`):**
   - `re emulate <bin> <spec>` (`reg=v`, `w<addr>=hex`, `steps=`, `trace=`, `dump=`).
   - `re solve`, `re diverge`, `re oracle`, `re run` (differential check against decompiled output).
   - `re hidden` / `re decoded` / `re stackstrings` / `re unpack` / `re devirt` / `re flat`.
8. **Runtime Metadata & Scripting (`xtforge/core/re/qt_clr.py`, `script_cmd.py`):**
   - `re qt` (`moc` metadata parser) and `re clr` (.NET ECMA-335 metadata + CIL tables).
   - `re script` (sandboxed Python/Rhai-style query runner over `xtforge` RE tables).
