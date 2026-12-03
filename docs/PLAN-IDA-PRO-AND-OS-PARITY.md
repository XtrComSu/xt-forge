# Deep Dive: How IDA Pro Works, What `xt-forge` Lacks (Mach-O, PE, ELF), and Master Implementation Plan

**Date:** 2026-12-03
**Scope:** Architectural breakdown of IDA Pro, full feature gap analysis across **Mach-O (macOS/iOS)**, **PE/PE+ (Windows)**, and **ELF (Linux/Android)**, and a unified multi-phase plan combining **IDA Pro parity + Borer parity + Multi-GB `BinaryView`**.

---

## 1. How IDA Pro Actually Works (Internal Architecture)

IDA Pro is not a linear disassembler—it is an **incremental, database-backed program analysis kernel** built around six layers:

1. **Format Loaders (`ldr/`):**
   - Maps raw file bytes into a **segmented virtual address space** (`segment_t` with `start_ea`, `end_ea`, `bitness`, `perm`, `align`, `comb`), applies base relocations (`rebase`), resolves import/export tables, parses debug directories (PDB/DWARF/dSYM), and creates initial entrypoints.
2. **Processor Modules (`procs/`):**
   - Translates bytes at `ea` into `insn_t` (mnemonic, operands, sizes, `o_reg`/`o_mem`/`o_displ`/`o_phrase`/`o_near`/`o_far`) and **emulation/flow semantics** (`emu()`), emitting code cross-references (`fl_CF` call, `fl_JF` jump, `fl_JN` conditional jump) and data cross-references (`dr_R` read, `dr_W` write, `dr_O` offset).
   - Tracks **register/stack-pointer deltas (`sp_delta`)** at every instruction, so `[rsp+0x28]` and `[rbp-0x18]` resolve to the exact same stack slot across the whole function.
3. **The IDB Kernel (B-tree Key-Value Database):**
   - Stores every byte's flags (`FF_CODE`, `FF_DATA`, `FF_TAIL`, `FF_REF`, `FF_NAME`, `FF_COMM`), netnodes, segments, functions (`func_t` with non-contiguous **function chunks** / `tail_t`!), xrefs, comments, and local types in a persistent B-tree (`.idb` / `.i64`).
   - Crucially, **functions are not assumed contiguous**: `func_t` tracks a primary range plus out-of-line cold/tail chunks (`append_func_tail`), which modern optimizing compilers (`clang`, `MSVC`, `gcc` `-freorder-blocks-and-partition`) emit heavily.
4. **Multi-Pass Auto-Analysis Queue (`ida_auto`) + FLIRT + Lumina:**
   - Priority queues (`AU_CODE`, `AU_PROC`, `AU_USED`, `AU_TYPE`, `AU_FINAL`) recursively descend from entrypoints, exports, exception tables (`.pdata` / `__unwind_info` / `.eh_frame`), and jump tables (`switch_info_t`).
   - **FLIRT** (`Fast Library Identification and Recognition Technology`) uses a prefix-tree of masked prologue bytes + CRC16 over variable tails to name statically linked `libc`, `libc++`, `MSVC CRT`, `OpenSSL`, `zlib`, `Luau`, etc.
   - **Lumina** hashes normalized instruction/CFG metadata per function and pulls community/server-side names, prototypes, and comments.
5. **Type System (`TIL` — Type Information Libraries + `tinfo_t`):**
   - Pre-compiled C/C++ header packs (`mssdk_win7.til`, `gnulnx_x64.til`, `macosx64.til`) provide exact `struct`/`enum`/`typedef` layouts and function prototypes (`__fastcall`, `__thiscall`, `x86_64 SysV`, `arm64 AAPCS64`).
   - **Type propagation** pushes known parameter/return types from imports (`CreateFileW`, `objc_msgSend`, `pthread_mutex_lock`) backward and forward through callers/callees.
6. **Hex-Rays Decompiler (`mba_t` Microcode → CTree AST):**
   - Lifts native instructions into a **architecture-independent microcode IR** (`mba_t`: `mov`, `add`, `ldx`, `stx`, `call`, `jnz`, etc.).
   - Runs **8 maturity levels** (`MMAT_GENERATED` → `MMAT_PREOPTIMIZED` → `MMAT_LOCOPT` → `MMAT_CALLS` → `MMAT_GLBOPT1` → `MMAT_GLBOPT2` → `MMAT_GLBOPT3` → `MMAT_LVARS` → `MMAT_CASTS`):
     - Dead-code & copy propagation, stack/register variable allocation (`lvar_t`), call argument/return recovery (`mcallinfo_t`), switch/jump-table recovery, `64-bit` magic-division strength-reduction reversal, and struct-offset folding (`v1->field_1B0`).
   - Lowers to a typed **CTree AST** (`cfunc_t`) where renaming a variable or changing a struct type re-renders the C pseudocode instantaneously.

---

## 2. What IDA Pro Has That `xt-forge` Doesn't (By Platform & Core)

`xt-forge` currently has `xtforge/core/re/ida.py` and `xtforge/adapters/ida_mcp.py` (14 bridge tools), plus format triage (`elf.py`, `pe.py`, `macho.py`, `sober_re.py`, `binview.py`). Below is everything IDA Pro has natively that `xt-forge` still lacks:

### A. Core Analysis & Decompiler Gaps
| IDA Pro Capability | What `xt-forge` Currently Lacks |
|---|---|
| **Non-contiguous `func_t` + cold/tail chunks** | Functions are treated as single `[start, end)` ranges; split hot/cold blocks (`-freorder-blocks`) break CFG & bounds |
| **Per-instruction `sp_delta` tracking** | No stack-frame variable solver (`local_N` / `arg_N` resolution from `rsp`/`rbp` offsets) |
| **Switch / Jump-table recovery (`switch_info_t`)** | Indirect `jmp [rax*8 + table]` dispatchers aren't automatically resolved into CFG case edges |
| **Microcode IR & multi-pass optimizer** | No native IR (`re decompile` delegates to Ghidra/rizin/borer); no dead-store elimination, magic-division recovery, or type-propagated pseudo-C |
| **FLIRT-style signature tree + `TIL` type packs** | No masked prologue+CRC signature matcher for static `CRT`/`libc++`/`Luau` libraries, and no built-in OS SDK `.til` type database |
| **Type propagation engine** | `re_overlay.db` stores `type_decl` strings, but doesn't propagate struct fields or arg types across callers/callees |
| **Constant/Enum symbolic substitution** | Immediate constants (`0x40`, `0x1000`, `PROT_READ|PROT_EXEC`) aren't auto-mapped to OS `enum` names |

### B. Mach-O (macOS / iOS) Gaps
| IDA Pro Mach-O Capability | Current `xt-forge` Gap |
|---|---|
| **`LC_DYLD_CHAINED_FIXUPS` & `LC_DYLD_INFO_ONLY`** | `macho.py` parses basic header/commands (`LC_SYMTAB`, `LC_LOAD_DYLIB`, `LC_CODE_SIGNATURE`, `LC_BUILD_VERSION`), but does **not** decode dyld chained fixups, rebase/bind opcodes, or lazy-bind stubs |
| **`LC_FUNCTION_STARTS` + `__unwind_info` / `__eh_frame`** | No native Mach-O ULEB128 `LC_FUNCTION_STARTS` parser or compact-unwind frame-size decoder in `macho.py` |
| **`__stubs` / `__auth_stubs` / `__got` / `__la_symbol_ptr`** | Doesn't automatically resolve `jmp [rip+stub_got]` / `arm64e` PAC `brab` stubs back to imported symbol names |
| **ObjC++ & Swift deep resolution** | `objc.py` / `swiftmeta.py` list metadata, but don't resolve `objc_msgSend(x0, sel_foo)` call sites inline in disassembly or map blocks (`_NSConcreteStackBlock`) & `CFString` literals |
| **FAT/Universal + `dyld_shared_cache` slide/split** | No `dyld_shared_cache` subcache/mapping-table loader or automatic ASLR slide normalization |
| **XNU / `arm64e` PAC & Mach-O `LC_SEGMENT_64` section permissions** | Missing section-level attribute flags (`S_ATTR_PURE_INSTRUCTIONS`, `S_ZEROFILL`, `__DATA_CONST`) |

### C. Windows PE / PE+ (`.exe`, `.dll`, `.sys`) Gaps
| IDA Pro Windows PE Capability | Current `xt-forge` Gap |
|---|---|
| **`.pdata` (`RUNTIME_FUNCTION` / `UNWIND_INFO`)** | PE+ x64 binaries carry exact function start/end/prolog/unwind tables in `.pdata`; `xt-forge` doesn't use `.pdata` as an authoritative function-boundary + SEH handler source |
| **SEH / C++ EH (`_C_specific_handler`, `FH3`/`FH4`)** | Doesn't parse MSVC exception handler tables (`FuncInfo`, try/catch blocks, state tables) or `GS` cookie checks |
| **IAT / Delay-Load / Bound Imports + API Sets** | `pe.py` reads basic imports/exports/TLS/resources/load-config, but doesn't resolve `api-ms-win-*` API sets, delay-load IATs (`IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT`), or CFG (`GuardCFCheckFunctionPointer`) call targets |
| **MSVC RTTI (`COL`, `TypeDescriptor`, `ClassHierarchyDescriptor`)** | Needs full x64 RVA-relative MSVC RTTI vtable-to-class recovery + `__thiscall`/`__fastcall` (`rcx` = `this`) propagation |
| **COM Interfaces, GUIDs & Win32 `TIL` types** | No built-in `CLSID`/`IID` GUID database or Win32 API prototype library (`HANDLE`, `HRESULT`, `NTSTATUS`, `UNICODE_STRING`) |
| **PDB / `CV_INFO_PDB70` auto-fetch + `DWARF` in MinGW** | `pdb` exists, but lacks automatic Microsoft Symbol Server (`msdl`) GUID+age fetch + `.pdata` merge |

### D. Linux / Android ELF Gaps
| IDA Pro Linux ELF Capability | Current `xt-forge` Gap |
|---|---|
| **`.eh_frame` / `.eh_frame_hdr` (DWARF CFI) function & frame recovery** | When `.symtab` is stripped (`e_shnum == 0` or stripped), IDA uses `.eh_frame` FDEs to recover exact function bounds and frame offsets; `xt-forge` doesn't parse `.eh_frame` FDEs yet |
| **`.plt` / `.plt.got` / `.plt.sec` (IBT/CET) + `IFUNC` (`STT_GNU_IFUNC`)** | Doesn't automatically resolve `endbr64; bnd jmp [got]` PLT stubs back to `DT_SYMTAB` names or `R_X86_64_IRELATIVE` resolvers |
| **`.init_array` / `.fini_array` / `.preinit_array` + TLS `.tdata`/`.tbss`** | Missing automatic constructor/destructor array labeling and `fs:[offset]`/`tpidr_el0` TLS variable resolution |
| **DWARF (`.debug_info`, `.debug_abbrev`, `.debug_line`)** | Doesn't parse DWARF DIEs for structs, enums, local var names, and source-line mapping when unstripped/split-debug (`.gnu_debuglink`) |
| **Linux Syscall Table (`syscall` / `svc #0` + `rax`/`x8`)** | Doesn't annotate raw `syscall` numbers (`rax=0` → `sys_read`, `rax=9` → `sys_mmap`, etc.) for static/packed ELFs |
| **Android Bionic / `APS2` / `RELR` (`DT_RELR`)** | `sober_re.py` handles `APS2`, but `DT_RELR` relative-relocation packing (modern glibc/Bionic) needs unified decoding |

---

## 3. Master Implementation Plan (IDA + Borer Parity, Multi-GB Native)

**Design Rules:**
- **Zero `read_bytes()`:** All loaders, scanners, and indexers operate on `xtforge.core.re.binview.BinaryView` (Python) and `memmap2` (`native/xtforge-rs`) for **5 GiB+ / TB-scale** safety.
- **Persistent SQLite Overlay (`re_overlay.db`):** Single source of truth for functions, chunks, xrefs, types, comments, evidence tags, and build-to-build migrations.
- **Evidence-Tagged Output:** Every inferred symbol, struct field, or ABI classification carries `verified | inferred | unresolved` + the instruction/table that proved it.

### Phase 1 — Authoritative Function & Relocation Foundations (Mach-O, PE, ELF)
1. **Mach-O Deep Loader (`xtforge/core/re/macho_deep.py` + Rust):**
   - Parse `LC_FUNCTION_STARTS` (ULEB128 deltas) + `__unwind_info` into `function_table` with `kind: function|thunk|stub|unwind`.
   - Decode `LC_DYLD_CHAINED_FIXUPS` & `LC_DYLD_INFO_ONLY` rebase/bind tables and resolve `__stubs`/`__auth_stubs` → symbol names.
   - Annotate `objc_msgSend` selector refs and `CFString` literals.
2. **PE/PE+ Deep Loader (`xtforge/core/re/pe_deep.py` + Rust):**
   - Parse `.pdata` (`RUNTIME_FUNCTION` + `UNWIND_INFO` + `EH` handler RVAs) as authoritative function boundaries on x64/ARM64 Windows binaries.
   - Resolve Delay-Load IATs, `GuardCF` tables, and full MSVC RTTI (`COL` → `ClassHierarchyDescriptor` → vtable slots).
   - Add `msdl` PDB fetch (GUID + age verified) and `GUID`/`IID` lookup.
3. **ELF Deep Loader (`xtforge/core/re/elf_deep.py` + Rust):**
   - Parse `.eh_frame_hdr` / `.eh_frame` FDEs for stripped ELF function boundaries & CFA frame sizes.
   - Decode `.plt` / `.plt.sec` (CET `endbr64`) + `.got.plt` + `DT_RELR` / `APS2` relocations → symbol names.
   - Label `.init_array`/`.fini_array`, DWARF `.debug_line`/`.debug_info` (when present), and Linux `syscall` numbers (`x86_64` & `aarch64`).

### Phase 2 — Program-Wide Xrefs, Stack Delta, Fieldrefs & Type System (`TIL`)
4. **Streaming Xref & Callgraph Engine (`xtforge-rs`):**
   - Single-pass `BinaryView` instruction scan building `(from_va, to_va, kind: call|tail|indirect|data|stub)` in SQLite.
   - Resolve switch/jump-table targets (`jmp [reg*8 + table]`) and `reaches` (shortest path A → B).
5. **Stack-Frame & Fieldref Analyzer (`xtforge/core/re/layout.py`):**
   - Track per-instruction `sp_delta` and `[reg+offset]` accesses (`re fieldrefs`, `re class`, `re layout`, `re abi` for `lua_CFunction` vs raw C vs C++ `thiscall`).
   - Built-in OS Type Packs (`TIL`-lite JSON/SQLite schemas for Win32, POSIX/Linux, macOS/ObjC, Luau).
6. **FLIRT-Lite Signatures & Crypto/Hash Scanner (`xtforge/core/re/signatures.py`):**
   - Masked prologue+CRC signature matching (`re sig`, `re yara`), `re crypto`, `re hashes` (`imphash`/`rich_hash`/`tlsh`), `re antianalysis`.

### Phase 3 — Micro-IR Decompiler, Call-Shape & Program-Wide Pseudo-C Grep
7. **Lightweight Micro-IR & Call-Shape Engine (`xtforge/core/re/shape.py` & `ir.py`):**
   - Lift x86_64/arm64 basic blocks into a compact SSA/micro-IR for:
     - `re shape`: args, memory reads/writes, callees, return hint, XOR-pointer deobfuscation.
     - `re taint`: forward data-flow slice from register/arg.
     - `re consts --reanchor` & `re drift`: cross-build anchor & offset migration (`re carry`, `re migrate`).
   - Full decompilation ladder: `ida-pro-mcp` → `idalib` → `idat64 -a` (scoped) → `Ghidra headless` → `rizin` → built-in micro-IR pseudo-C.
8. **Program-Wide Pseudo-C Index (`re index`, `re grep`):**
   - Cache decompiled/shape output per function in SQLite FTS5 for sub-second `re grep` across 500k+ functions.

### Phase 4 — Emulation, Check Solving & Deobfuscation
9. **Unicorn-Backed Micro-Emulator (`xtforge/core/re/emu.py`):**
   - `re emulate`, `re solve`, `re diverge`, `re oracle`, `re run` (differential verification against pseudo-C).
   - `re devirt`, `re unpack`, `re flat`, `re hidden`, `re decoded`, `re stackstrings`.

### Phase 5 — Protocol Recovery, Runtime Metadata, SDK Export & Live Bridge
10. **Protocol & Engine Recovery (`xtforge/core/re/protocol.py`):**
    - `re dispatchers`, `re opcodes`, `re schema`, `re encode`, `re vslot`, `re singletons`, `re asserts`, `re sources`, `re qt`, `re clr`.
11. **SDK Export & Live Process Bridge:**
    - `re export --h / --ct / --rcnet / --c` + `re consts` verification.
    - `xtforge live {maps,read,lock,threads,fd}` (Linux `/proc/<pid>` + `process_vm_readv` + macOS/translator bridge).
