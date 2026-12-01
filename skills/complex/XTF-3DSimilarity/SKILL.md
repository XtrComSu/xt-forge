---
name: XTF-3DSimilarity
description: Enforce per-part structural similarity, bilateral symmetry, watertightness, and AABB tolerance gates on 3D assemblies.
---

# XTF-3DSimilarity (Complex Tier)

**Quick start:** `rust-geo-gate similarity parts_manifest.json --min-score 0.90`

Use this skill to catch missing sub-assemblies, inside-out winding, non-manifold cap rings, or left/right asymmetry before studio rendering.

## Checks
- `missing_parts`: verifies every required component exists in `parts_manifest.json`.
- `symmetry_score`: compares paired `left_*` and `right_*` centroids and bounding extents.
- `watertight`: confirms zero boundary edges and zero non-manifold edges on the merged `.glb` or `.stl`.
