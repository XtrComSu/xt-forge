# Category Engineering Profiles & Stage Tool Masks (`skills.md`)

Each category defines dimensional invariants, topology targets, and per-stage `allowed_tools` enforced by `go-dag-mux`.

## Organic & Photorealistic (Cats 1–6 · `DAG_A_PHOTOREAL`)
1. **Photorealistic Bodies & Anatomy**: `scale_lock=ANSUR_II`, `min_quad_ratio=0.92`, `sss=true`, `allowed_tools=[gen3d_generate, cv_depth_pnp, dims_lookup, blender_retopo, blender_rig, geo_gate, wire_raster, photocraft_compose]`
2. **Clothed Characters**: `scale_lock=ANSUR_II`, `min_quad_ratio=0.90`, `cloth_sim=true`, `allowed_tools=[gen3d_generate, cv_depth_pnp, dims_lookup, blender_retopo, blender_rig, geo_gate, photocraft_compose]`
3. **Creatures & Fauna**: `min_quad_ratio=0.88`, `symmetrical_uv=true`, `allowed_tools=[gen3d_generate, blender_retopo, blender_rig, geo_gate, wire_raster, photocraft_compose]`
4. **Foliage & Botanicals**: `alpha_card_ok=true`, `max_tris=45000`, `allowed_tools=[gen3d_generate, blender_scatter, geo_gate, photocraft_compose]`
5. **Terrain & Environments**: `world_scale_m=true`, `heightmap_16bit=true`, `allowed_tools=[blender_terrain, cv_depth_pnp, geo_gate, photocraft_compose]`
6. **Food & Culinary**: `sss=true`, `micro_displacement=true`, `allowed_tools=[gen3d_generate, cv_depth_pnp, dims_lookup, blender_cycles, geo_gate, photocraft_compose]`

## Image-to-Product & Replicas (Cats 7–13 · `DAG_B_IMAGE_TO_PRODUCT`)
7. **Image-to-Product Replicas**: `max_delta_mm=0.5`, `min_iou=0.92`, `allowed_tools=[cv_depth_pnp, dims_lookup, cad_build, blender_pbr, geo_gate, wire_raster, photocraft_compose]`
8. **Consumer Electronics**: `anchor=USB-C|HDMI|keycap`, `max_delta_mm=0.3`, `chamfer_required=true`, `allowed_tools=[cv_depth_pnp, dims_lookup, cad_build, blender_pbr, geo_gate, wire_raster, photocraft_compose]`
9. **Packaging & Bottles**: `anchor=28-400|750ml|355ml`, `wall_mm>=1.5`, `allowed_tools=[cv_depth_pnp, dims_lookup, cad_build, blender_pbr, geo_gate, photocraft_compose]`
10. **Footwear & Apparel**: `scale_lock=ANSUR_II_FOOT`, `subd_uv=true`, `allowed_tools=[cv_depth_pnp, dims_lookup, blender_retopo, blender_pbr, geo_gate, photocraft_compose]`
11. **Furniture & Industrial**: `anchor=countertop|doorway`, `max_delta_mm=2.0`, `allowed_tools=[cv_depth_pnp, dims_lookup, cad_build, blender_pbr, geo_gate, photocraft_compose]`
12. **Jewelry & Watches**: `max_delta_mm=0.15`, `anisotropic_metal=true`, `allowed_tools=[cv_depth_pnp, dims_lookup, cad_build, blender_cycles, geo_gate, photocraft_compose]`
13. **Weapons & Tactical Gear**: `anchor=picatinny|M-LOK`, `max_delta_mm=0.5`, `allowed_tools=[cv_depth_pnp, dims_lookup, cad_build, blender_pbr, geo_gate, photocraft_compose]`

## Low-Poly & Web3D (Cats 14–21 · `DAG_C_LOWPOLY_WEB3D`)
14. **Low-Poly Characters**: `max_tris=12000`, `max_draw_calls=2`, `max_glb_mb=4.0`, `allowed_tools=[gen3d_generate, blender_decimate, blender_atlas, geo_gate, gltf_optimize]`
15. **Stylized Props**: `max_tris=4000`, `max_draw_calls=1`, `max_glb_mb=1.5`, `allowed_tools=[gen3d_generate, blender_decimate, blender_atlas, geo_gate, gltf_optimize]`
16. **Modular Kits**: `grid_snap_m=0.25`, `max_draw_calls=2`, `allowed_tools=[blender_modular, geo_gate, gltf_optimize]`
17. **Low-Poly Vehicles**: `max_tris=15000`, `wheel_pivots=true`, `max_glb_mb=4.0`, `allowed_tools=[gen3d_generate, blender_decimate, blender_atlas, geo_gate, gltf_optimize]`
18. **Isometric Dioramas**: `max_tris=25000`, `ortho_cam=true`, `allowed_tools=[blender_scene, blender_atlas, geo_gate, gltf_optimize]`
19. **Voxel Assets**: `greedy_mesh=true`, `palette_tex=true`, `max_draw_calls=1`, `allowed_tools=[blender_decimate, geo_gate, gltf_optimize]`
20. **Interactive Web Hero Scenes**: `max_tris=15000`, `max_draw_calls=2`, `max_glb_mb=4.0`, `ktx2=true`, `allowed_tools=[blender_scene, blender_atlas, geo_gate, gltf_optimize, photocraft_compose]`
21. **3D UI Icons**: `max_tris=3000`, `max_draw_calls=1`, `max_glb_mb=0.8`, `allowed_tools=[cad_build, blender_decimate, geo_gate, gltf_optimize]`

## Precision CAD & Manufacturing (Cats 22–24 · `DAG_D_PRECISION_CAD`)
22. **3D-Printable Enclosures**: `require_watertight=true`, `min_wall_mm=1.2`, `iso_fasteners=true`, `allowed_tools=[dims_lookup, cad_build, geo_gate, wire_raster]`
23. **Mechanical Gears & Assemblies**: `require_watertight=true`, `clearance_mm=0.2`, `min_wall_mm=1.2`, `allowed_tools=[dims_lookup, cad_build, geo_gate, wire_raster]`
24. **Architectural Interiors & Floorplans**: `anchor=doorway|countertop`, `max_delta_mm=5.0`, `allowed_tools=[dims_lookup, cad_build, blender_cycles, geo_gate]`
