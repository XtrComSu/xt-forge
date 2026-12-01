---
name: XTF-3DEngine
description: Orchestrate the xt-forge-3d polyglot 3D workbench over /dev/shm/3d-bus with world-dims-db, cad-precision, rust-geo-gate, rust-wire-raster, and photocraft-headless.
---

# XTF-3DEngine (Advanced Tier)

**Quick start:** `go-dag-mux --workflows config/workflows --stdio`

Use this skill when building, validating, or rendering 3D assets through the `xt-forge-3d` MCP engine.

## Workflow
1. Query real-world anchor dimensions in millimeters via `dims_lookup` (`world-dims-db`).
2. Generate watertight `.glb`, `.stl`, and `.step` assets via `cad_build` (`cad-precision`) on `/dev/shm/3d-bus/`.
3. Verify watertightness, AABB extents, and triangle budgets via `geo_gate` (`rust-geo-gate`).
4. Verify per-part coverage and bilateral symmetry via `similarity_gate`.
5. Render the 5-pass diagnostic contact sheet (`wire_raster`), 3D PBR studio pass (`blender_pbr`), and multi-aspect WebP packshots (`photocraft_compose`).
6. Record geometric and lighting verification in `config/note.md` via `loop_verify`.
