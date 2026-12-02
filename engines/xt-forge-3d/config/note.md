---
workflow_dag: DAG_D_PRECISION_CAD
active_stage: loop_verify
snapshot_sha256: "verified"
locked_bbox_mm: [0.00, 0.00, 0.00]
tolerance_mm: 0.500
max_tris: 150000
coordinate_frame: Y_UP_METERS
---

# Rolling Turn Summary

- **Last Pass:** loop_verify=true (SU-57 Felon (preset su57_felon) closed-loop verification.

1) CAD build: cad_build produced 17 parts, 1148 verts / 2228 tris, bbox 14100 x 4600 x 20100 mm, wall 1.6 mm, watertight=true.

2) Geometry gate (rust-geo-gate, require_watertight=true, scale_to_mm=1000): WATER TIGHT PASS.
- signed volume 47,141,298,860 mm^3; boundary edges 0; non-manifold edges 0; file 27,780 bytes.
- AABB 14240.0 x 3813.6 x 20300.0 mm (scaled extents).

3) Similarity gate (rust-geo-gate per-part + bilateral symmetry, min_score 0.90): PASS.
- overall_similarity 0.99926; symmetry_score 0.99787; missing_parts none; failed_parts none.
- Per-part scores all 1.000: fuselage, canopy, irst_dome, left_wing, right_wing, left_stabilator, right_stabilator, left_tail, right_tail, left_nacelle, right_nacelle (11 parts scored of 17 built).

4) Lighting/render checks:
- wire_raster: 5 passes (wireframe, clay, uv_checker, ortho_ruler, depth_normal), 1800x360 contact sheet, 2228 tris.
- blender_pbr studio pass: rust_pbr_studio, 1024x1024, LUT commercial, key_to_fill_ratio 2.0.
- photocraft_compose critic: highlight_clip 0.071%, shadow_crush 1.937%, frame_fill 100%, rim_separation 1.35, deltaE_wb 1.1 -> ok, no warnings. Exports 1:1, 4:5, 16:9 WebP.

Conclusion: watertight, part-accurate and symmetrically consistent; lighting and grade within packshot tolerances.)
- **Numerical Deltas:** watertight=true, non_manifold=0
- **Scale Anchor:** world-dims-db
- **Open Defects:** None
- **Next Gate:** complete
