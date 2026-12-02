# Quantitative Photography & Art Direction Rules (`photo-rules.md`)

Enforced by `blender-headless` (Cycles studio rig) and `photocraft-headless` (16-bit EXR compositor).

## 1. Lighting Ratios & Separation
- **Commercial E-Commerce (`DAG_B_IMAGE_TO_PRODUCT`):**
  - `key_to_fill_ratio`: `2.0:1` (`min: 1.5`, `max: 3.0`)
  - `fresnel_rim_required`: `true` (rim luminance >= `1.25x` background luminance along silhouette)
  - `ground_contact_ao`: mandatory shadow-catcher pass (`alpha > 0.15` under contact footprint)
- **Dramatic / Organic Hero (`DAG_A_PHOTOREAL`):**
  - `key_to_fill_ratio`: `4.0:1` (`min: 3.0`, `max: 6.0`)
  - `sss_radius_mm`: skin/organic subsurface scattering enabled when category is organic.

## 2. Composition & Framing
- `subject_frame_fill_pct`: `[60.0, 75.0]` for product packshots; `[45.0, 70.0]` for web hero negative-space crops.
- `horizon_tilt_max_deg`: `0.5`
- `aspect_exports`: `["1:1", "4:5", "16:9"]` in WebP/AVIF + 16-bit PNG/EXR master.

## 3. Color, Exposure & Tone Mapping
- `delta_e_max`: `2.0` (CIE76/CIEDE2000 white-balance accuracy against reference neutral card)
- `highlight_clip_max_pct`: `0.5%` (in linear 16-bit EXR before filmic LUT tone-mapping)
- `shadow_crush_max_pct`: `1.0%`
- `lut_profile`: `agx_punchy` | `filmic_neutral` | `commercial_crisp`
- `edge_defringe`: `true` (premultiplied alpha un-premultiply + 1px color dilation)
