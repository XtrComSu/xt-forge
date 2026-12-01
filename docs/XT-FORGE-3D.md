# XT-Forge-3D Engine (`xt-forge-3d`)

`xt-forge-3d` is a standalone polyglot (Go, Rust, and Python) 3D engineering workbench built as a sibling engine to `xt-forge`. It replaces open-loop 3D generation with a deterministic DAG pipeline backed by real-world measurement anchors, geometric invariant gates, and headless studio rendering.

## Core Components

- **Go DAG Orchestrator (`apps/go-dag-mux`):** Streamable stdio MCP server with YAML workflow hot-reload, stage-level tool masking, atomic `config/note.md` state updates, and a zero-copy `/dev/shm/3d-bus/run_<uuid>/` snapshot bus with SHA-256 rollback.
- **World Measurement Database (`crates/world-dims-db`):** SQLite and Tantivy index seeded with 100+ real-world millimeter anchors across electronics (USB-C, HDMI, 18650, keycap pitch), packaging (355ml can, 750ml bottle, 28-400 necks), ISO M2 to M16 fasteners, and ANSUR II anthropometrics.
- **Geometry & Similarity Gate (`crates/rust-geo-gate`):** Inspects `.glb` and `.stl` meshes for AABB extents, signed volume, half-edge watertightness, triangle/file-size budgets, `ΔZ` / `Δθ` / `IoU` residual diffing, and per-part structural similarity + bilateral symmetry (`similarity_gate`).
- **5-Pass & Studio PBR Renderer (`crates/rust-wire-raster`):** Renders 5-pass diagnostic contact sheets (`wireframe`, `clay`, `uv_checker`, `ortho_ruler`, `depth_normal`) and 2x supersampled 3D perspective studio PBR passes with cast ground shadows and Fresnel rim lighting.
- **Headless Compositor (`forks/photocraft-headless`):** Applies filmic/AgX LUT tone-mapping, evaluates exposure and frame-fill critic metrics, and exports `1:1`, `4:5`, and `16:9` WebP packshots.
- **Python Workers (`forks/cad-precision`, `forks/blender-headless`, `forks/gen3d-unified`, `workers/cv-depth-pnp`):** Parametric lofted `.glb` / `.stl` assembly generation, EXIF/PnP camera intrinsics, metric depth/normals, and seed-locked base mesh generation.

## Built-In Workflow DAGs

1. `DAG_A_PHOTOREAL`: Organic assets with ANSUR II scale lock and quad topology gates.
2. `DAG_B_IMAGE_TO_PRODUCT`: Reference photo to product replica with parallel CAD shell and PBR surfacing.
3. `DAG_C_LOWPOLY_WEB3D`: Web3D assets constrained to `<= 15,000` triangles and `<= 4 MB` GLB.
4. `DAG_D_PRECISION_CAD`: Watertight 3D-printable parts and mechanical assemblies with wall-thickness checks.
