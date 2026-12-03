<div align="center">
  <br/>
  <a href="https://xtrcom.xyz">
    <img src="docs/assets/xtforge-icon.png" alt="xt-forge" width="84" />
  </a>
  <h1>xt-forge</h1>
  <p>
    <strong>Local workbench for multi-GB reverse engineering, AST call-graph auditing, keyless CVE checks, and sub-1KB MCP routing.</strong>
  </p>
  <p>
    Built in <strong>Rust</strong>, <strong>Go</strong>, and zero-dependency <strong>Python 3.11+</strong> by <a href="https://xtrcom.xyz">XtrComSu</a>.
  </p>
  <p>
    <a href="https://github.com/XtrComSu/xt-forge/releases"><img src="docs/assets/badges/badge-release.svg" alt="v5.5-Stratos" /></a>
    <a href="#benchmarks"><img src="docs/assets/badges/badge-rea.svg" alt="93.3% Standalone Pass Rate" /></a>
    <img src="docs/assets/badges/badge-engines.svg" alt="Rust + Go + Python 3.11+" />
    <a href="#mcp-gateway"><img src="docs/assets/badges/badge-schema.svg" alt="1.35 KB MCP Schema" /></a>
    <a href="docs/SKILLS.md"><img src="docs/assets/badges/badge-skills.svg" alt="35 XTF-* Workflows" /></a>
    <a href="LICENSE"><img src="docs/assets/badges/badge-license.svg" alt="MIT License" /></a>
  </p>
  <p>
    <a href="#quickstart">Quickstart</a> ·
    <a href="#capabilities">Capabilities</a> ·
    <a href="#architecture">Architecture</a> ·
    <a href="#xt-forge-3d-engine">XT-Forge-3D</a> ·
    <a href="#benchmarks">Benchmarks</a> ·
    <a href="#mcp-gateway">MCP Gateway</a> ·
    <a href="docs/GUIDE.md">Documentation</a>
  </p>
  <br/>
</div>

<p align="center">
  <img src="docs/assets/xtforge-comfy-banner.svg" alt="xt-forge Comfy Studio Banner" width="100%" />
</p>

<p align="center">
  <img src="docs/assets/hero-showcase.gif" alt="xt-forge Interactive Product Tour" width="100%" />
</p>

---

## Capabilities

<p align="center">
  <img src="docs/assets/capabilities-bento.svg" alt="xt-forge Core Capabilities" width="100%" />
</p>

---

## Quickstart

Install `xt-forge` locally with one command. Both installers verify the runtime and native binaries before updating `PATH`.

### Linux & macOS

```sh
curl -fsSL https://raw.githubusercontent.com/XtrComSu/xt-forge/main/install.sh | sh
```

### Windows (PowerShell)

```powershell
irm https://raw.githubusercontent.com/XtrComSu/xt-forge/main/install.ps1 | iex
```

### Verify Installation

```sh
xt-forge doctor --json
xt-forge version
```

---

## Architecture

`xt-forge` pairs a zero-dependency Python 3.11+ orchestration layer with compiled **Rust** (`xtforge-native`) and **Go** (`xtforge-hub`) engines, plus lazy bridges to **IDA Pro** (`ida-pro-mcp`, `idalib`, `idat64`), **Ghidra**, **Borer**, **rizin**, and **GDB/LLDB**.

<p align="center">
  <img src="docs/assets/architecture-stack.svg" alt="xt-forge Three-Layer Architecture" width="100%" />
</p>

See [Architecture: Rust & Go Engines](docs/ARCHITECTURE-RUST-GO.md) for binary layout and IPC details.

---

## Reverse Engineering & Multi-GB Scale

Standard RE tools load entire binaries into memory or stall on stripped 100+ MB and multi-GB images. `xt-forge` uses a 64-bit streaming `BinaryView` (`mmap` and `os.pread` with Linux `SEEK_DATA`/`SEEK_HOLE` sparse skipping) so inspections stay fast and memory-bounded past 4 GiB.

<p align="center">
  <img src="docs/assets/re-firmware-pipeline.svg" alt="xt-forge v5.5 RE, Firmware &amp; Live Bridge ComfyUI-style Pipeline" width="100%" />
</p>

<p align="center">
  <img src="docs/assets/multigb-streaming-chart.svg" alt="Multi-GB BinaryView Streaming RSS vs Path.read_bytes()" width="100%" />
</p>

<p align="center">
  <img src="docs/assets/re-workflow.gif" alt="Native Binary Inspection & Windowed Disassembly" width="100%" />
</p>

| Command | Purpose |
| --- | --- |
| `xt-forge re overview <bin> --json` | Format, architecture, mitigations, and section summary |
| `xt-forge re deep-elf <bin> --json` | Parse sectionless (`e_shnum == 0`) and Android Bionic `APS2` ELFs without false packed alerts |
| `xt-forge re anchors <bin> --target <str>` | Stream RIP-relative `lea` string anchors directly to enclosing function prologues |
| `xt-forge re slice <bin> --start <va>` | O(1) windowed disassembly with inline `.rodata` string resolution |
| `xt-forge re consts <bin> --header <h>` | Verify C/C++ `#define` offsets against mapped segments and catch `IMAGE_BASE + VMA` double-basing |
| `xt-forge re diff <bin1> <bin2>` | Normalized instruction diffing, reciprocal division math decoding, and string deltas |
| `xt-forge re pdb <pe> [--pdb <file>]` | Match CodeView `RSDS` GUID/age against local `.pdb` symbol files |
| `xt-forge re stress --size-mb 5120` | Self-test 64-bit offsets and bounded RSS on a 5 GiB sparse ELF64 |
| `xt-forge re macho-deep / pe-deep / elf-deep` | Deep OS loaders (`LC_FUNCTION_STARTS`, `.pdata`/`GuardCF`/`PDB70`, `.eh_frame_hdr`/`DT_RELR`/syscalls) |
| `xt-forge re abi-classify / shape / fieldrefs` | Classify `lua_CFunction` vs `cpp_ctor` vs `raw_c`, summarize call shapes, and scan `[reg+disp]` |
| `xt-forge re emulate / solve / diverge / stackstrings` | Bounded x86_64 micro-emulation, `cmp`-constant branch solving, dual-input trace diff, and stackstrings |
| `xt-forge re uefi-extract / uefi-patch / bios-info` | Extract UEFI `_FVH` modules, safely patch FFS with checksum repair, and inspect Intel IFD regions |
| `xt-forge re boot-image / android-img` | Inspect MBR/GPT (CRC32), Linux `bzImage`, U-Boot, `vbmeta` (`AVB0`), `VNDRBOOT`, `sparse`, and `super.img` |
| `xt-forge re android-rom / android-logcat / android-adb` | Audit `build.prop` posture, parse `avc: denied` SELinux/tombstone logs, and probe live ADB devices |
| `xt-forge live maps / read / threads / fd` | Guarded `/proc/<pid>` address validation, `process_vm_readv`, `wchan` lock checks, and socket inode ownership |

See [RE Workbench Guide](docs/RE-WORKBENCH.md) for IDA Pro, Ghidra, Borer, and live `/proc` probe workflows.

---

## Source Intelligence & Supply Chain

Replace multi-turn `grep` and manual file-reading loops with import-resolved AST call graphs, single-call defect audits, and keyless OSV vulnerability remediation.

<p align="center">
  <img src="docs/assets/code-cve-workflow.gif" alt="AST Call-Graph & Keyless CVE Remediation" width="100%" />
</p>

| Workflow | Key Commands | Output |
| --- | --- | --- |
| **Call-Graph & Context** | `code graph <sym> .`, `code callers <sym> .`, `route context . --query <q>` | Definition, import-resolved production callers (excluding test/doc decoys), and token-budgeted windows |
| **AST Defect Audit** | `code audit <path> --json` | Duplicate joins, `<` vs `<=` boundary bugs, stale caches, floor-division truncation, and mutable defaults |
| **Runtime Dispatch Trace** | `code trace <entry> . --json` | Active execution path across `__init__.py` re-exports, shadowed symbols, and config dispatch tables |
| **Keyless CVE & Patching** | `re deps .`, `re vulns .`, `re cve-info <id>`, `re remediate . --write` | Resolved versions, OSV advisories, EPSS/KEV status, and guarded manifest edits with `.xtbak` rollback |

---

## XT-Forge-3D Engine

`xt-forge` embeds the polyglot (**Go + Rust + Python**) **XT-Forge-3D Engine** under [`engines/xt-forge-3d`](engines/xt-forge-3d/README.md) and exposes it via `xtforge 3d` (`status`, `dims`, `build`, `gate`, `similarity`, `render`, `compose`, `workflows`, `mcp`). It replaces open-loop 3D generation with a deterministic DAG pipeline backed by real-world measurement anchors, geometric invariant gates, and headless studio rendering.

<p align="center">
  <img src="docs/assets/xtforge-3d-pipeline.svg" alt="XT-Forge-3D Polyglot ComfyUI-Style DAG Pipeline" width="100%" />
</p>

### Core Crates, Forks & Workers

| Component | Language | Role in Pipeline |
| --- | --- | --- |
| **`apps/go-dag-mux`** | Go | Streamable stdio/HTTP MCP orchestrator, YAML DAG hot-reload, stage-level tool masking, atomic `config/note.md` state updates, and `/dev/shm/3d-bus/` snapshot bus with SHA-256 rollback. |
| **`crates/world-dims-db`** | Rust | SQLite + Tantivy measurement database seeded with 100+ millimeter anchors (electronics ports, packaging, ISO M2–M16 fasteners, and ANSUR II anthropometrics). |
| **`forks/cad-precision`** | Python | Parametric CSG & manifold mesh builder emitting watertight `.glb`, `.stl`, and `.step` assets directly onto `/dev/shm/3d-bus/`. |
| **`forks/blender-headless`** & **`gen3d-unified`** | Python | Headless Blender Cycles/Eevee workers and multi-backend generative 3D adapters wired into the same DAG bus. |
| **`crates/rust-geo-gate`** | Rust | Validates `.glb`/`.stl` watertightness, AABB extents, signed volume, triangle/size budgets, `ΔZ` / `Δθ` / `IoU` residual diffs, and per-part bilateral symmetry (`similarity_gate`). |
| **`crates/rust-wire-raster`** | Rust | Renders 5-pass diagnostic contact sheets (wireframe, clay, UV checker, ortho+ruler, depth/normals) and **2x SSAA 3D perspective studio PBR** passes with cast ground shadows. |
| **`forks/photocraft-headless`** | Python | 16-bit LUT compositor (`commercial`, `agx`, `filmic`), `photo-rules.md` automated critic, and `1:1` / `4:5` / `16:9` WebP packshot exporter. |
| **`workers/cv-depth-pnp`** | Python | Camera pose & depth-estimation PnP worker for image-to-CAD alignment. |

```sh
xtforge 3d dims --action search --query "M3"
xtforge 3d build --preset su57_felon --out /tmp/xt3d_build
xtforge 3d gate /tmp/xt3d_build/model.glb --watertight --json
xtforge 3d render /tmp/xt3d_build/model.glb --studio-pbr --size 1024 --out /tmp/beauty.png
xtforge 3d compose /tmp/beauty.png --lut commercial --out /tmp/packshots
```

See [XT-Forge-3D Engine Guide](docs/XT-FORGE-3D.md) and the [XTF-3DEngine Skill](skills/advanced/XTF-3DEngine/SKILL.md).

---

## MCP Gateway

Mounting large MCP servers directly into an agent harness consumes tens of thousands of tokens upfront. `xt-forge --meta` compresses local tools and upstream MCPs into **4 primitives** (`1,384 B` / `346` tokens in Go):

<p align="center">
  <img src="docs/assets/mcp-token-compression.svg" alt="Sub-1KB MCP Schema Compression" width="100%" />
</p>

```json
{
  "mcpServers": {
    "xt-forge": {
      "command": "xt-forge",
      "args": ["--meta"]
    }
  }
}
```

- **`xt_discover`**: Ranked search across local `xt-forge` tools and connected upstream MCP servers.
- **`xt_schema`**: Fetch full JSON-RPC input schemas on demand with zero upfront prompt bloat.
- **`xt_call`**: Execute tools with crash-safe idempotency journaling (`$XT_HOME/call_journal.json`).
- **`xt_batch`**: Run multiple read-only calls concurrently in a single turn.

Connect external MCP servers with SHA-256 trust pinning:

```sh
xt-forge mcp connect ghidra --command "ghidra-mcp"
```

See [MCP Gateway & Steering](docs/MCP-GATEWAY-AND-STEERING.md) for configuration and upstream management.

---

## Benchmarks

Across **9 tiers × 5 repetitions each (45 live runs per arm)**, **Standalone `xt-forge` (Arm C)** achieved **42/45 (93.3%)**, outperforming both **Hybrid `xt-forge` + REA (Arm B, 34/45, 75.6%)** and **Raw REA (Arm A, 10/45, 22.2%)**.

<p align="center">
  <img src="docs/assets/benchmark-9tier.svg" alt="9-Tier Benchmark Comparison" width="100%" />
</p>

| Tier | Workload | Raw REA (Arm A) | Hybrid (Arm B) | Standalone `xt-forge` (Arm C) |
| --- | --- | --- | --- | --- |
| **T1 · Find** | Definition + production callers vs decoys | `0/5` · `60.03s` | `2/5` · `27.59s` | **`3/5` · `15.69s`** |
| **T2 · Fix** | Off-by-one retry budget bug + hidden tests | `3/5` · `87.85s` | `3/5` · `66.23s` | **`5/5` · `54.56s`** |
| **T3 · Recover** | Stateful MCP job across mid-flight drop | `1/5` · `90.03s` | **`5/5`** · `39.42s` | `4/5` · **`28.98s`** |
| **T4 · Defects** | Multi-file AST correctness audit | `0/5` · `90.03s` | `5/5` · `54.93s` | **`5/5` · `36.06s`** |
| **T5 · Trace** | Active runtime path across re-exports | `4/5` · `71.50s` | **`5/5` · `21.19s`** | `5/5` · `31.31s` |
| **T6 · Bin Diff** | Compiled ELF regression (`10% -> 5%`) | `1/5` · `120.03s` | `4/5` · `75.90s` | **`5/5` · `69.73s`** |
| **T7 · Stripped ELF** | `-O2 -s` ELF magic, `/ 7`, `% 13`, offsets | `1/5` · `120.03s` | `5/5` · `69.20s` | **`5/5` · `51.05s`** |
| **T8 · Auth Diff** | `-O2 -s` ELF `0xa0 -> 0x80` & `4 -> 1` | `0/5` · `120.03s` | `3/5` · `116.91s` | **`5/5` · `80.02s`** |
| **T9 · C++ RTTI** | `-O2 -s` C++ RTTI classes & transform | `0/5` · `120.03s` | `2/5` · `120.03s` | **`5/5` · `62.96s`** |

Full methodology and raw numbers: [docs/BENCHMARKS.md](docs/BENCHMARKS.md) · [benchmarks/nine_tier_5rep_summary.json](benchmarks/nine_tier_5rep_summary.json).

---

## Documentation

- [CLI & Workflows Guide](docs/GUIDE.md)
- [Reverse Engineering Workbench](docs/RE-WORKBENCH.md)
- [XT-Forge-3D Engine Guide](docs/XT-FORGE-3D.md)
- [CVE & Supply-Chain Tooling](docs/CVE-AND-REVERSE-ENGINEERING.md)
- [35 `XTF-*` Skills Reference](docs/SKILLS.md)
- [MCP Gateway & Steering](docs/MCP-GATEWAY-AND-STEERING.md)
- [Changelog](CHANGELOG.md)

---

<div align="center">
  <p>MIT License · <a href="LICENSE">LICENSE</a></p>
</div>
