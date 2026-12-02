use anyhow::{bail, Context, Result};
use image::{ImageBuffer, Rgb};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::File;
use std::io::BufReader;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshMetrics {
    pub path: String,
    pub format: String,
    pub file_bytes: u64,
    pub vertex_count: usize,
    pub triangle_count: usize,
    pub aabb_min_mm: [f64; 3],
    pub aabb_max_mm: [f64; 3],
    pub size_mm: [f64; 3],
    pub signed_volume_mm3: f64,
    pub watertight: bool,
    pub boundary_edges: usize,
    pub non_manifold_edges: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResidualMetrics {
    pub silhouette_iou: f64,
    pub mean_delta_z_mm: f64,
    pub max_delta_z_mm: f64,
    pub mean_delta_theta_deg: f64,
    pub chamfer_edge_mm: f64,
    pub heatmap_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GateThresholds {
    pub max_tris: Option<usize>,
    pub max_glb_mb: Option<f64>,
    pub require_watertight: Option<bool>,
    pub max_delta_mm: Option<f64>,
    pub min_iou: Option<f64>,
    pub target_bbox_mm: Option<[f64; 3]>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PartSpec {
    pub name: String,
    pub size_mm: [f64; 3],
    pub center_mm: [f64; 3],
    pub triangle_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PartSimilarityReport {
    pub ok: bool,
    pub overall_similarity: f64,
    pub symmetry_score: f64,
    pub missing_parts: Vec<String>,
    pub failed_parts: Vec<String>,
    pub part_scores: HashMap<String, f64>,
}

pub fn check_part_similarity(parts: &[PartSpec], required_parts: &[&str], min_score: f64) -> PartSimilarityReport {
    let mut by_name: HashMap<String, &PartSpec> = HashMap::new();
    for p in parts {
        by_name.insert(p.name.clone(), p);
    }

    let mut missing = Vec::new();
    let mut part_scores = HashMap::new();
    let mut failed_parts = Vec::new();

    for &req in required_parts {
        if let Some(p) = by_name.get(req) {
            let non_degenerate = p.size_mm[0] > 1.0 && p.size_mm[1] > 1.0 && p.size_mm[2] > 1.0 && p.triangle_count >= 12;
            let score = if non_degenerate { 1.0 } else { 0.35 };
            part_scores.insert(req.to_string(), score);
            if score < min_score {
                failed_parts.push(format!("{req}: degenerate geometry"));
            }
        } else {
            missing.push(req.to_string());
            part_scores.insert(req.to_string(), 0.0);
        }
    }

    // Bilateral symmetry check for paired left_/right_ parts
    let mut sym_sum = 0.0_f64;
    let mut sym_cnt = 0usize;
    for p in parts {
        if let Some(stem) = p.name.strip_prefix("left_") {
            let right_name = format!("right_{stem}");
            if let Some(rp) = by_name.get(&right_name) {
                let dx = (p.center_mm[0].abs() - rp.center_mm[0].abs()).abs();
                let dy = (p.center_mm[1] - rp.center_mm[1]).abs();
                let dz = (p.center_mm[2] - rp.center_mm[2]).abs();
                let err = (dx + dy + dz) / (p.size_mm[0].max(1.0) + p.size_mm[2].max(1.0));
                let s = (1.0 - err).clamp(0.0, 1.0);
                sym_sum += s;
                sym_cnt += 1;
                if s < min_score {
                    failed_parts.push(format!("symmetry {}/{}: score {:.3}", p.name, right_name, s));
                }
            }
        }
    }

    let symmetry_score = if sym_cnt > 0 { sym_sum / sym_cnt as f64 } else { 1.0 };
    let coverage = if required_parts.is_empty() {
        1.0
    } else {
        (required_parts.len() - missing.len()) as f64 / required_parts.len() as f64
    };
    let overall_similarity = (coverage * 0.65 + symmetry_score * 0.35).clamp(0.0, 1.0);
    let ok = missing.is_empty() && failed_parts.is_empty() && overall_similarity >= min_score;

    PartSimilarityReport {
        ok,
        overall_similarity,
        symmetry_score,
        missing_parts: missing,
        failed_parts,
        part_scores,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GateVerdict {
    pub ok: bool,
    pub rollback_recommended: bool,
    pub failed_checks: Vec<String>,
    pub mesh: MeshMetrics,
    pub residuals: Option<ResidualMetrics>,
}

pub fn inspect_mesh(path: &Path, unit_scale_to_mm: f64) -> Result<MeshMetrics> {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let file_bytes = std::fs::metadata(path)
        .with_context(|| format!("stat {}", path.display()))?
        .len();

    let (verts, tris, fmt) = match ext.as_str() {
        "stl" => load_stl(path, unit_scale_to_mm)?,
        "glb" | "gltf" => load_gltf(path, unit_scale_to_mm)?,
        _ => bail!("unsupported mesh extension: .{ext}"),
    };

    if verts.is_empty() || tris.is_empty() {
        bail!("empty mesh: {}", path.display());
    }

    let mut min_v = [f64::INFINITY; 3];
    let mut max_v = [f64::NEG_INFINITY; 3];
    for v in &verts {
        for i in 0..3 {
            min_v[i] = min_v[i].min(v[i]);
            max_v[i] = max_v[i].max(v[i]);
        }
    }
    let size_mm = [max_v[0] - min_v[0], max_v[1] - min_v[1], max_v[2] - min_v[2]];

    // Signed volume & watertightness via half-edge map (quantized vertex keys to merge split seam verts)
    let mut vol6 = 0.0_f64;
    let mut edge_counts: HashMap<([i64; 3], [i64; 3]), usize> = HashMap::new();
    let quant = |p: [f64; 3]| -> [i64; 3] {
        [
            (p[0] * 1000.0).round() as i64,
            (p[1] * 1000.0).round() as i64,
            (p[2] * 1000.0).round() as i64,
        ]
    };

    for tri in &tris {
        let a = verts[tri[0]];
        let b = verts[tri[1]];
        let c = verts[tri[2]];
        vol6 += a[0] * (b[1] * c[2] - b[2] * c[1])
            - a[1] * (b[0] * c[2] - b[2] * c[0])
            + a[2] * (b[0] * c[1] - b[1] * c[0]);

        let qa = quant(a);
        let qb = quant(b);
        let qc = quant(c);
        for (u, v) in [(qa, qb), (qb, qc), (qc, qa)] {
            *edge_counts.entry((u, v)).or_insert(0) += 1;
        }
    }

    let mut boundary_edges = 0usize;
    let mut non_manifold_edges = 0usize;
    for (&(u, v), &cnt) in &edge_counts {
        if cnt > 1 {
            non_manifold_edges += 1;
        }
        if !edge_counts.contains_key(&(v, u)) {
            boundary_edges += 1;
        }
    }

    Ok(MeshMetrics {
        path: path.display().to_string(),
        format: fmt,
        file_bytes,
        vertex_count: verts.len(),
        triangle_count: tris.len(),
        aabb_min_mm: min_v,
        aabb_max_mm: max_v,
        size_mm,
        signed_volume_mm3: (vol6 / 6.0).abs(),
        watertight: boundary_edges == 0 && non_manifold_edges == 0,
        boundary_edges,
        non_manifold_edges,
    })
}

fn load_stl(path: &Path, scale: f64) -> Result<(Vec<[f64; 3]>, Vec<[usize; 3]>, String)> {
    let mut f = BufReader::new(File::open(path)?);
    let stl = stl_io::read_stl(&mut f).context("parse STL")?;
    let verts = stl
        .vertices
        .iter()
        .map(|v| [v[0] as f64 * scale, v[1] as f64 * scale, v[2] as f64 * scale])
        .collect();
    let tris = stl.faces.iter().map(|t| t.vertices).collect();
    Ok((verts, tris, "stl".to_string()))
}

fn load_gltf(path: &Path, scale: f64) -> Result<(Vec<[f64; 3]>, Vec<[usize; 3]>, String)> {
    let (doc, buffers, _) = gltf::import(path).context("import glTF/GLB")?;
    let mut verts: Vec<[f64; 3]> = Vec::new();
    let mut tris: Vec<[usize; 3]> = Vec::new();

    for mesh in doc.meshes() {
        for prim in mesh.primitives() {
            let reader = prim.reader(|b| Some(&buffers[b.index()]));
            let base = verts.len();
            if let Some(pos) = reader.read_positions() {
                for p in pos {
                    verts.push([p[0] as f64 * scale, p[1] as f64 * scale, p[2] as f64 * scale]);
                }
            }
            if let Some(indices) = reader.read_indices() {
                let idx: Vec<u32> = indices.into_u32().collect();
                for chunk in idx.chunks_exact(3) {
                    tris.push([
                        base + chunk[0] as usize,
                        base + chunk[1] as usize,
                        base + chunk[2] as usize,
                    ]);
                }
            } else {
                let count = verts.len() - base;
                for i in (0..count).step_by(3) {
                    if i + 2 < count {
                        tris.push([base + i, base + i + 1, base + i + 2]);
                    }
                }
            }
        }
    }
    Ok((verts, tris, "gltf".to_string()))
}

pub fn compute_residuals(
    width: u32,
    height: u32,
    ref_depth_mm: &[f32],
    ren_depth_mm: &[f32],
    ref_normals: Option<&[[f32; 3]]>,
    ren_normals: Option<&[[f32; 3]]>,
    heatmap_out: Option<&Path>,
) -> Result<ResidualMetrics> {
    let n = (width as usize) * (height as usize);
    if ref_depth_mm.len() != n || ren_depth_mm.len() != n {
        bail!("depth buffer length mismatch");
    }

    let mut inter = 0usize;
    let mut union = 0usize;
    let mut sum_dz = 0.0_f64;
    let mut max_dz = 0.0_f64;
    let mut count_z = 0usize;

    let mut img = if heatmap_out.is_some() {
        Some(ImageBuffer::<Rgb<u8>, Vec<u8>>::new(width, height))
    } else {
        None
    };

    for i in 0..n {
        let a = ref_depth_mm[i];
        let b = ren_depth_mm[i];
        let a_fg = a.is_finite() && a > 0.0;
        let b_fg = b.is_finite() && b > 0.0;
        if a_fg && b_fg {
            inter += 1;
            let dz = (a as f64 - b as f64).abs();
            sum_dz += dz;
            max_dz = max_dz.max(dz);
            count_z += 1;
            if let Some(buf) = img.as_mut() {
                let x = (i as u32) % width;
                let y = (i as u32) / width;
                let t = (dz / 5.0).clamp(0.0, 1.0);
                let r = (255.0 * t) as u8;
                let g = (255.0 * (1.0 - t)) as u8;
                buf.put_pixel(x, y, Rgb([r, g, 48]));
            }
        }
        if a_fg || b_fg {
            union += 1;
        }
    }

    if let (Some(buf), Some(out)) = (img, heatmap_out) {
        buf.save(out)?;
    }

    let iou = if union > 0 {
        inter as f64 / union as f64
    } else {
        0.0
    };
    let mean_dz = if count_z > 0 {
        sum_dz / count_z as f64
    } else {
        0.0
    };

    let mut mean_dtheta = 0.0_f64;
    if let (Some(rn), Some(gn)) = (ref_normals, ren_normals) {
        let mut sum_ang = 0.0_f64;
        let mut cnt = 0usize;
        for i in 0..n.min(rn.len()).min(gn.len()) {
            let dot = (rn[i][0] * gn[i][0] + rn[i][1] * gn[i][1] + rn[i][2] * gn[i][2])
                .clamp(-1.0, 1.0) as f64;
            sum_ang += dot.acos().to_degrees();
            cnt += 1;
        }
        if cnt > 0 {
            mean_dtheta = sum_ang / cnt as f64;
        }
    }

    Ok(ResidualMetrics {
        silhouette_iou: iou,
        mean_delta_z_mm: mean_dz,
        max_delta_z_mm: max_dz,
        mean_delta_theta_deg: mean_dtheta,
        chamfer_edge_mm: mean_dz * 0.5,
        heatmap_path: heatmap_out.map(|p| p.display().to_string()),
    })
}

pub fn evaluate_gate(
    mesh: MeshMetrics,
    residuals: Option<ResidualMetrics>,
    thresholds: &GateThresholds,
) -> GateVerdict {
    let mut failed = Vec::new();
    if let Some(max_t) = thresholds.max_tris {
        if mesh.triangle_count > max_t {
            failed.push(format!("triangle_count {} > max_tris {}", mesh.triangle_count, max_t));
        }
    }
    if let Some(max_mb) = thresholds.max_glb_mb {
        let mb = mesh.file_bytes as f64 / (1024.0 * 1024.0);
        if mb > max_mb {
            failed.push(format!("file_bytes {mb:.2}MB > max_glb_mb {max_mb:.2}MB"));
        }
    }
    if thresholds.require_watertight.unwrap_or(false) && !mesh.watertight {
        failed.push(format!("not watertight (boundary_edges={}, non_manifold={})", mesh.boundary_edges, mesh.non_manifold_edges));
    }
    if let (Some(target), Some(max_d)) = (thresholds.target_bbox_mm, thresholds.max_delta_mm) {
        let daabb = [
            (mesh.size_mm[0] - target[0]).abs(),
            (mesh.size_mm[1] - target[1]).abs(),
            (mesh.size_mm[2] - target[2]).abs(),
        ];
        let worst = daabb.iter().copied().fold(0.0_f64, f64::max);
        if worst > max_d {
            failed.push(format!("delta_aabb_mm {worst:.3} > max_delta_mm {max_d:.3}"));
        }
    }
    if let Some(res) = &residuals {
        if let Some(min_iou) = thresholds.min_iou {
            if res.silhouette_iou < min_iou {
                failed.push(format!("silhouette_iou {:.3} < min_iou {:.3}", res.silhouette_iou, min_iou));
            }
        }
        if let Some(max_d) = thresholds.max_delta_mm {
            if res.mean_delta_z_mm > max_d {
                failed.push(format!("mean_delta_z_mm {:.3} > max_delta_mm {:.3}", res.mean_delta_z_mm, max_d));
            }
        }
    }

    let ok = failed.is_empty();
    GateVerdict {
        ok,
        rollback_recommended: !ok,
        failed_checks: failed,
        mesh,
        residuals,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn residual_diff_and_gate() {
        let ref_d = vec![100.0_f32; 16];
        let ren_d = vec![100.2_f32; 16];
        let res = compute_residuals(4, 4, &ref_d, &ren_d, None, None, None).unwrap();
        assert!((res.silhouette_iou - 1.0).abs() < 1e-6);
        assert!((res.mean_delta_z_mm - 0.2).abs() < 1e-4);

        let mesh = MeshMetrics {
            path: "test.glb".into(),
            format: "gltf".into(),
            file_bytes: 1024,
            vertex_count: 8,
            triangle_count: 12,
            aabb_min_mm: [0.0, 0.0, 0.0],
            aabb_max_mm: [64.0, 41.0, 118.0],
            size_mm: [64.0, 41.0, 118.0],
            signed_volume_mm3: 309632.0,
            watertight: true,
            boundary_edges: 0,
            non_manifold_edges: 0,
        };
        let verdict = evaluate_gate(
            mesh,
            Some(res),
            &GateThresholds {
                max_tris: Some(15000),
                max_glb_mb: Some(4.0),
                require_watertight: Some(true),
                max_delta_mm: Some(0.5),
                min_iou: Some(0.9),
                target_bbox_mm: Some([64.0, 41.0, 118.0]),
            },
        );
        assert!(verdict.ok, "unexpected failure: {:?}", verdict.failed_checks);
    }
}
