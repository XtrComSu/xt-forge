# xt-forge-3d (`3d-forge-mcp`)

Depth-aware, polyglot (**Go + Rust + Python**) Model Context Protocol (MCP) 3D engineering workbench.

## Architecture
- **`apps/go-dag-mux`**: MCP stdio/HTTP orchestrator, `/dev/shm/3d-bus/` zero-copy snapshot bus with SHA-256 rollback, custom YAML DAG engine, stage-level tool masking, and atomic `note.md` state writer.
- **`crates/world-dims-db`**: SQLite + Tantivy real-world measurement database (electronics, packaging, ISO fasteners, ANSUR II anthropometrics).
- **`crates/rust-geo-gate`**: `.glb` / `.stl` mesh invariant checker (AABB, signed volume, watertightness, triangle/size budgets) and `ΔZ` / `Δθ` / `IoU` residual diffing.
- **`crates/rust-wire-raster`**: Headless 5-pass diagnostic contact sheet renderer (wireframe, clay, UV checker, ortho+ruler, depth/normals).
- **`forks/photocraft-headless`**: Headless 16-bit LUT compositor, `photo-rules.md` critic, and multi-aspect (`1:1`, `4:5`, `16:9`) WebP packshot exporter.
- **`forks/cad-precision`**, **`forks/blender-headless`**, **`forks/gen3d-unified`**, **`workers/cv-depth-pnp`**: Execution & vision workers over `/dev/shm/3d-bus/`.

## Verify
```sh
cargo test --workspace
(cd apps/go-dag-mux && go test ./...)
python3 -m unittest discover -s tests/e2e -v
```
