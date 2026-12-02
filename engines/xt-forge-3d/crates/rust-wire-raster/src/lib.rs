use anyhow::{bail, Result};
use image::{imageops::FilterType, DynamicImage, ImageBuffer, Rgb, Rgba};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::BufReader;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContactSheetReport {
    pub ok: bool,
    pub output_png: String,
    pub width: u32,
    pub height: u32,
    pub passes: Vec<String>,
    pub triangle_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StudioPbrReport {
    pub ok: bool,
    pub output_png: String,
    pub width: u32,
    pub height: u32,
    pub triangle_count: usize,
    pub engine: String,
}

#[derive(Clone, Copy)]
enum PassMode {
    Wireframe,
    Clay,
    UvChecker,
    OrthoRuler,
    DepthNormal,
}

fn normalize_mesh(verts: &[[f32; 3]]) -> Vec<[f32; 3]> {
    let mut min_v = [f32::INFINITY; 3];
    let mut max_v = [f32::NEG_INFINITY; 3];
    for v in verts {
        for i in 0..3 {
            min_v[i] = min_v[i].min(v[i]);
            max_v[i] = max_v[i].max(v[i]);
        }
    }
    let center = [
        0.5 * (min_v[0] + max_v[0]),
        0.5 * (min_v[1] + max_v[1]),
        0.5 * (min_v[2] + max_v[2]),
    ];
    let extent = (max_v[0] - min_v[0])
        .max(max_v[1] - min_v[1])
        .max(max_v[2] - min_v[2])
        .max(1e-6);
    let inv = 1.65 / extent;
    verts
        .iter()
        .map(|v| [(v[0] - center[0]) * inv, (v[1] - center[1]) * inv, (v[2] - center[2]) * inv])
        .collect()
}

fn compute_vertex_normals(verts: &[[f32; 3]], tris: &[[usize; 3]]) -> Vec<[f32; 3]> {
    let mut acc = vec![[0.0_f32; 3]; verts.len()];
    for tri in tris {
        let p0 = verts[tri[0]];
        let p1 = verts[tri[1]];
        let p2 = verts[tri[2]];
        let e1 = [p1[0] - p0[0], p1[1] - p0[1], p1[2] - p0[2]];
        let e2 = [p2[0] - p0[0], p2[1] - p0[1], p2[2] - p0[2]];
        let fn_ = [
            e1[1] * e2[2] - e1[2] * e2[1],
            e1[2] * e2[0] - e1[0] * e2[2],
            e1[0] * e2[1] - e1[1] * e2[0],
        ];
        for &idx in tri {
            acc[idx][0] += fn_[0];
            acc[idx][1] += fn_[1];
            acc[idx][2] += fn_[2];
        }
    }
    for n in &mut acc {
        let l = (n[0] * n[0] + n[1] * n[1] + n[2] * n[2]).sqrt().max(1e-6);
        n[0] /= l;
        n[1] /= l;
        n[2] /= l;
    }
    acc
}

fn norm3(v: [f32; 3]) -> [f32; 3] {
    let l = (v[0] * v[0] + v[1] * v[1] + v[2] * v[2]).sqrt().max(1e-6);
    [v[0] / l, v[1] / l, v[2] / l]
}

fn dot3(a: [f32; 3], b: [f32; 3]) -> f32 {
    a[0] * b[0] + a[1] * b[1] + a[2] * b[2]
}

pub fn render_studio_pbr(mesh_path: &Path, out_png: &Path, width: u32, height: u32) -> Result<StudioPbrReport> {
    let (raw_v, tris) = load_mesh(mesh_path)?;
    if raw_v.is_empty() || tris.is_empty() {
        bail!("empty mesh: {}", mesh_path.display());
    }
    let verts = normalize_mesh(&raw_v);
    let vnorms = compute_vertex_normals(&verts, &tris);

    // 2x supersampled buffer for crisp anti-aliased edges
    let ss_w = width * 2;
    let ss_h = height * 2;
    let mut img = ImageBuffer::<Rgba<u8>, Vec<u8>>::new(ss_w, ss_h);
    let mut zbuf = vec![f32::INFINITY; (ss_w * ss_h) as usize];

    // Sleek dark studio cyclorama gradient + soft ground shadow ellipse
    let cx_f = ss_w as f32 * 0.5;
    let cy_f = ss_h as f32 * 0.52;
    for y in 0..ss_h {
        let v = y as f32 / ss_h as f32;
        for x in 0..ss_w {
            let u = x as f32 / ss_w as f32;
            let dx = (u - 0.5) * 1.1;
            let dy = (v - 0.52) * 1.4;
            let rad = (dx * dx + dy * dy).sqrt();
            // Studio spotlight falloff
            let spot = (1.0 - rad * 1.15).clamp(0.0, 1.0).powf(1.8);
            let floor_sh = if v > 0.48 {
                let sdx = (u - 0.5) / 0.34;
                let sdy = (v - 0.62) / 0.14;
                let sdist = (sdx * sdx + sdy * sdy).sqrt();
                1.0 - 0.55 * (1.0 - sdist).clamp(0.0, 1.0).powf(2.0)
            } else {
                1.0
            };
            let base_r = (14.0 + 26.0 * spot) * floor_sh;
            let base_g = (17.0 + 30.0 * spot) * floor_sh;
            let base_b = (24.0 + 38.0 * spot) * floor_sh;
            img.put_pixel(x, y, Rgba([base_r as u8, base_g as u8, base_b as u8, 255]));
        }
    }

    // 3/4 dramatic aviation hero perspective camera: yaw=33deg, pitch=16deg
    let yaw = 0.58_f32;
    let pitch = 0.28_f32;
    let (sy, cy) = yaw.sin_cos();
    let (sp, cp) = pitch.sin_cos();
    let cam_dist = 2.25_f32;
    let focal = ss_w.min(ss_h) as f32 * 1.45;

    let xform = |p: [f32; 3]| -> [f32; 3] {
        let x1 = p[0] * cy + p[2] * sy;
        let z1 = -p[0] * sy + p[2] * cy;
        let y2 = p[1] * cp - z1 * sp;
        let z2 = p[1] * sp + z1 * cp;
        [x1, y2, z2]
    };

    let project = |p: [f32; 3]| -> [f32; 3] {
        let t = xform(p);
        let z_cam = (cam_dist - t[2]).max(0.2);
        let sx = cx_f + (t[0] / z_cam) * focal;
        let sy_p = cy_f - (t[1] / z_cam) * focal;
        [sx, sy_p, z_cam]
    };

    let l_key = norm3([0.55, 0.72, 0.42]);
    let l_fill = norm3([-0.70, 0.25, 0.45]);
    let l_rim = norm3([-0.15, 0.55, -0.82]);

    // Real cast ground shadow: project aircraft triangles onto ground plane y = -0.32 along l_key
    let ground_y = -0.32_f32;
    let shadow_proj = |p: [f32; 3]| -> [f32; 3] {
        let t_hit = ((p[1] - ground_y) / l_key[1].max(0.2)).max(0.0);
        let gp = [p[0] - l_key[0] * t_hit, ground_y, p[2] - l_key[2] * t_hit];
        project(gp)
    };
    for tri in &tris {
        let s0 = shadow_proj(verts[tri[0]]);
        let s1 = shadow_proj(verts[tri[1]]);
        let s2 = shadow_proj(verts[tri[2]]);
        let area = edge_fn(s0, s1, [s2[0], s2[1], 0.0]);
        if area.abs() < 1e-4 {
            continue;
        }
        let min_x = s0[0].min(s1[0]).min(s2[0]).floor().max(0.0) as u32;
        let max_x = s0[0].max(s1[0]).max(s2[0]).ceil().min((ss_w - 1) as f32) as u32;
        let min_y = s0[1].min(s1[1]).min(s2[1]).floor().max(0.0) as u32;
        let max_y = s0[1].max(s1[1]).max(s2[1]).ceil().min((ss_h - 1) as f32) as u32;
        for py in min_y..=max_y {
            for px in min_x..=max_x {
                let p = [px as f32 + 0.5, py as f32 + 0.5, 0.0];
                let w0 = edge_fn(s1, s2, p) / area;
                let w1 = edge_fn(s2, s0, p) / area;
                let w2 = edge_fn(s0, s1, p) / area;
                if w0 >= 0.0 && w1 >= 0.0 && w2 >= 0.0 {
                    let cur = img.get_pixel(px, py);
                    img.put_pixel(px, py, Rgba([
                        (cur[0] as f32 * 0.55) as u8,
                        (cur[1] as f32 * 0.55) as u8,
                        (cur[2] as f32 * 0.58) as u8,
                        255,
                    ]));
                }
            }
        }
    }

    for tri in &tris {
        let p0 = verts[tri[0]];
        let p1 = verts[tri[1]];
        let p2 = verts[tri[2]];
        let s0 = project(p0);
        let s1 = project(p1);
        let s2 = project(p2);

        let area = edge_fn(s0, s1, [s2[0], s2[1], 0.0]);
        if area.abs() < 1e-4 {
            continue;
        }

        let n0 = xform(vnorms[tri[0]]);
        let n1 = xform(vnorms[tri[1]]);
        let n2 = xform(vnorms[tri[2]]);

        let min_x = s0[0].min(s1[0]).min(s2[0]).floor().max(0.0) as u32;
        let max_x = s0[0].max(s1[0]).max(s2[0]).ceil().min((ss_w - 1) as f32) as u32;
        let min_y = s0[1].min(s1[1]).min(s2[1]).floor().max(0.0) as u32;
        let max_y = s0[1].max(s1[1]).max(s2[1]).ceil().min((ss_h - 1) as f32) as u32;

        for py in min_y..=max_y {
            for px in min_x..=max_x {
                let p = [px as f32 + 0.5, py as f32 + 0.5, 0.0];
                let w0 = edge_fn(s1, s2, p) / area;
                let w1 = edge_fn(s2, s0, p) / area;
                let w2 = edge_fn(s0, s1, p) / area;
                if w0 >= 0.0 && w1 >= 0.0 && w2 >= 0.0 {
                    // Perspective-correct Z
                    let z = w0 * s0[2] + w1 * s1[2] + w2 * s2[2];
                    let idx = (py * ss_w + px) as usize;
                    if z < zbuf[idx] {
                        zbuf[idx] = z;
                        let wp = [
                            w0 * p0[0] + w1 * p1[0] + w2 * p2[0],
                            w0 * p0[1] + w1 * p1[1] + w2 * p2[1],
                            w0 * p0[2] + w1 * p1[2] + w2 * p2[2],
                        ];
                        let n = norm3([
                            w0 * n0[0] + w1 * n1[0] + w2 * n2[0],
                            w0 * n0[1] + w1 * n1[1] + w2 * n2[1],
                            w0 * n0[2] + w1 * n1[2] + w2 * n2[2],
                        ]);
                        let view = [0.0, 0.0, 1.0];

                        // Material zones: smoked-gold canopy, IRST sapphire dome, titanium nozzles, stealth splinter camo + panel seams
                        let is_canopy = wp[0].abs() < 0.055 && wp[1] > 0.015 && wp[2] > 0.06 && wp[2] < 0.58;
                        let is_irst = wp[0].abs() < 0.025 && wp[1] > 0.01 && wp[2] >= 0.58 && wp[2] < 0.66;
                        let is_nozzle = wp[2] < -0.60 && wp[0].abs() > 0.03 && wp[1] < 0.01;
                        let (albedo, rough) = if is_canopy {
                            ([0.58, 0.41, 0.13], 0.08_f32)
                        } else if is_irst {
                            ([0.07, 0.12, 0.24], 0.06_f32)
                        } else if is_nozzle {
                            let rib = if (wp[0] * 48.0).sin() > 0.0 { 0.82 } else { 1.0 };
                            ([0.19 * rib, 0.20 * rib, 0.24 * rib], 0.22_f32)
                        } else {
                            // Quantized stealth splinter digital camo + subtle panel seam darkening
                            let qx = (wp[0] * 9.0).floor();
                            let qz = (wp[2] * 7.0).floor();
                            let h = ((qx * 17.0 + qz * 31.0).sin() * 43758.5453).fract().abs();
                            let seam = if (wp[0] * 18.0).fract().abs() < 0.04 || (wp[2] * 14.0).fract().abs() < 0.04 { 0.84 } else { 1.0 };
                            let base = if h > 0.66 {
                                [0.36, 0.42, 0.50]
                            } else if h > 0.33 {
                                [0.27, 0.32, 0.39]
                            } else {
                                [0.20, 0.24, 0.30]
                            };
                            ([base[0] * seam, base[1] * seam, base[2] * seam], 0.36_f32)
                        };

                        let ndl_key = dot3(n, l_key).max(0.0);
                        let ndl_fill = dot3(n, l_fill).max(0.0);
                        let ndl_rim = dot3(n, l_rim).max(0.0);
                        let ndv = dot3(n, view).clamp(0.0, 1.0);
                        let fresnel = (1.0 - ndv).powf(3.2);

                        let h_key = norm3([l_key[0] + view[0], l_key[1] + view[1], l_key[2] + view[2]]);
                        let spec_pow = (2.0 / (rough * rough + 0.02)).clamp(8.0, 128.0);
                        let spec = dot3(n, h_key).max(0.0).powf(spec_pow) * (1.2 - rough);

                        let amb = 0.14_f32;
                        let r = albedo[0] * (amb + 0.95 * ndl_key + 0.35 * ndl_fill) + spec * 0.85 + fresnel * (0.28 + 0.35 * ndl_rim);
                        let g = albedo[1] * (amb + 0.93 * ndl_key + 0.38 * ndl_fill) + spec * 0.82 + fresnel * (0.32 + 0.38 * ndl_rim);
                        let b = albedo[2] * (amb + 0.90 * ndl_key + 0.44 * ndl_fill) + spec * 0.78 + fresnel * (0.40 + 0.45 * ndl_rim);

                        // Filmic gamma
                        let to_u8 = |c: f32| -> u8 { (c.clamp(0.0, 1.0).powf(1.0 / 2.2) * 255.0) as u8 };
                        img.put_pixel(px, py, Rgba([to_u8(r), to_u8(g), to_u8(b), 255]));
                    }
                }
            }
        }
    }

    if let Some(parent) = out_png.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let final_img = DynamicImage::ImageRgba8(img).resize_exact(width, height, FilterType::Lanczos3);
    final_img.save(out_png)?;

    Ok(StudioPbrReport {
        ok: true,
        output_png: out_png.display().to_string(),
        width,
        height,
        triangle_count: tris.len(),
        engine: "rust_pbr_studio".to_string(),
    })
}

pub fn render_contact_sheet(mesh_path: &Path, out_png: &Path) -> Result<ContactSheetReport> {
    let (raw_v, tris) = load_mesh(mesh_path)?;
    if raw_v.is_empty() || tris.is_empty() {
        bail!("empty mesh: {}", mesh_path.display());
    }
    let norm_v = normalize_mesh(&raw_v);
    let vnorms = compute_vertex_normals(&norm_v, &tris);

    let tile_w = 360u32;
    let tile_h = 360u32;
    let sheet_w = tile_w * 5;
    let sheet_h = tile_h;
    let mut canvas = ImageBuffer::from_pixel(sheet_w, sheet_h, Rgb([10u8, 12, 16]));

    let passes = [
        ("wireframe", PassMode::Wireframe),
        ("clay", PassMode::Clay),
        ("uv_checker", PassMode::UvChecker),
        ("ortho_ruler", PassMode::OrthoRuler),
        ("depth_normal", PassMode::DepthNormal),
    ];

    for (idx, (_name, mode)) in passes.iter().enumerate() {
        let tile = render_tile(&norm_v, &vnorms, &tris, tile_w, tile_h, *mode);
        let x0 = (idx as u32) * tile_w;
        for y in 0..tile_h {
            for x in 0..tile_w {
                canvas.put_pixel(x0 + x, y, *tile.get_pixel(x, y));
            }
        }
    }

    if let Some(parent) = out_png.parent() {
        std::fs::create_dir_all(parent)?;
    }
    canvas.save(out_png)?;

    Ok(ContactSheetReport {
        ok: true,
        output_png: out_png.display().to_string(),
        width: sheet_w,
        height: sheet_h,
        passes: passes.iter().map(|(n, _)| (*n).to_string()).collect(),
        triangle_count: tris.len(),
    })
}

fn render_tile(
    verts: &[[f32; 3]],
    vnorms: &[[f32; 3]],
    tris: &[[usize; 3]],
    w: u32,
    h: u32,
    mode: PassMode,
) -> ImageBuffer<Rgb<u8>, Vec<u8>> {
    let mut img = ImageBuffer::from_pixel(w, h, Rgb([14u8, 17, 24]));
    let mut zbuf = vec![f32::INFINITY; (w * h) as usize];

    let yaw = 0.66_f32;
    let pitch = 0.38_f32;
    let (sy, cy) = yaw.sin_cos();
    let (sp, cp) = pitch.sin_cos();
    let cam_dist = 2.65_f32;
    let focal = w.min(h) as f32 * 1.35;

    let xform = |p: [f32; 3]| -> [f32; 3] {
        let x1 = p[0] * cy + p[2] * sy;
        let z1 = -p[0] * sy + p[2] * cy;
        let y2 = p[1] * cp - z1 * sp;
        let z2 = p[1] * sp + z1 * cp;
        [x1, y2, z2]
    };

    let project = |p: [f32; 3]| -> [f32; 3] {
        let t = xform(p);
        let z_cam = (cam_dist - t[2]).max(0.2);
        [
            w as f32 * 0.5 + (t[0] / z_cam) * focal,
            h as f32 * 0.5 - (t[1] / z_cam) * focal,
            z_cam,
        ]
    };

    for tri in tris {
        let s0 = project(verts[tri[0]]);
        let s1 = project(verts[tri[1]]);
        let s2 = project(verts[tri[2]]);

        if matches!(mode, PassMode::Wireframe | PassMode::OrthoRuler) {
            let col = if matches!(mode, PassMode::Wireframe) {
                Rgb([96, 165, 250])
            } else {
                Rgb([52, 211, 153])
            };
            draw_line(&mut img, s0[0], s0[1], s1[0], s1[1], col);
            draw_line(&mut img, s1[0], s1[1], s2[0], s2[1], col);
            draw_line(&mut img, s2[0], s2[1], s0[0], s0[1], col);
            continue;
        }

        let area = edge_fn(s0, s1, [s2[0], s2[1], 0.0]);
        if area.abs() < 1e-4 {
            continue;
        }

        let n0 = xform(vnorms[tri[0]]);
        let n1 = xform(vnorms[tri[1]]);
        let n2 = xform(vnorms[tri[2]]);

        let min_x = s0[0].min(s1[0]).min(s2[0]).floor().max(0.0) as u32;
        let max_x = s0[0].max(s1[0]).max(s2[0]).ceil().min((w - 1) as f32) as u32;
        let min_y = s0[1].min(s1[1]).min(s2[1]).floor().max(0.0) as u32;
        let max_y = s0[1].max(s1[1]).max(s2[1]).ceil().min((h - 1) as f32) as u32;

        for py in min_y..=max_y {
            for px in min_x..=max_x {
                let p = [px as f32 + 0.5, py as f32 + 0.5, 0.0];
                let w0 = edge_fn(s1, s2, p) / area;
                let w1 = edge_fn(s2, s0, p) / area;
                let w2 = edge_fn(s0, s1, p) / area;
                if w0 >= 0.0 && w1 >= 0.0 && w2 >= 0.0 {
                    let z = w0 * s0[2] + w1 * s1[2] + w2 * s2[2];
                    let idx = (py * w + px) as usize;
                    if z < zbuf[idx] {
                        zbuf[idx] = z;
                        let n = norm3([
                            w0 * n0[0] + w1 * n1[0] + w2 * n2[0],
                            w0 * n0[1] + w1 * n1[1] + w2 * n2[1],
                            w0 * n0[2] + w1 * n1[2] + w2 * n2[2],
                        ]);
                        let col = match mode {
                            PassMode::Clay => {
                                let l = (n[0] * 0.45 + n[1] * 0.72 + n[2] * 0.52).clamp(0.18, 1.0);
                                Rgb([(218.0 * l) as u8, (214.0 * l) as u8, (206.0 * l) as u8])
                            }
                            PassMode::UvChecker => {
                                let chk = (((px / 18) + (py / 18)) % 2) == 0;
                                if chk { Rgb([230, 234, 242]) } else { Rgb([45, 55, 72]) }
                            }
                            PassMode::DepthNormal => Rgb([
                                ((n[0] * 0.5 + 0.5) * 255.0) as u8,
                                ((n[1] * 0.5 + 0.5) * 255.0) as u8,
                                ((n[2] * 0.5 + 0.5) * 255.0) as u8,
                            ]),
                            _ => Rgb([180, 180, 180]),
                        };
                        img.put_pixel(px, py, col);
                    }
                }
            }
        }
    }

    if matches!(mode, PassMode::OrthoRuler) {
        for x in (0..w).step_by(20) {
            draw_line(&mut img, x as f32, (h - 9) as f32, x as f32, (h - 1) as f32, Rgb([255, 77, 90]));
        }
        for y in (0..h).step_by(20) {
            draw_line(&mut img, 0.0, y as f32, 8.0, y as f32, Rgb([255, 77, 90]));
        }
    }

    img
}

fn edge_fn(a: [f32; 3], b: [f32; 3], c: [f32; 3]) -> f32 {
    (c[0] - a[0]) * (b[1] - a[1]) - (c[1] - a[1]) * (b[0] - a[0])
}

fn draw_line(img: &mut ImageBuffer<Rgb<u8>, Vec<u8>>, x0: f32, y0: f32, x1: f32, y1: f32, col: Rgb<u8>) {
    let steps = (x1 - x0).abs().max((y1 - y0).abs()).ceil().max(1.0) as i32;
    let w = img.width() as i32;
    let h = img.height() as i32;
    for i in 0..=steps {
        let t = i as f32 / steps as f32;
        let x = (x0 + (x1 - x0) * t).round() as i32;
        let y = (y0 + (y1 - y0) * t).round() as i32;
        if x >= 0 && x < w && y >= 0 && y < h {
            img.put_pixel(x as u32, y as u32, col);
        }
    }
}

fn load_mesh(path: &Path) -> Result<(Vec<[f32; 3]>, Vec<[usize; 3]>)> {
    let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("").to_ascii_lowercase();
    match ext.as_str() {
        "stl" => {
            let mut f = BufReader::new(File::open(path)?);
            let stl = stl_io::read_stl(&mut f)?;
            Ok((stl.vertices.iter().map(|v| [v[0], v[1], v[2]]).collect(), stl.faces.iter().map(|t| t.vertices).collect()))
        }
        "glb" | "gltf" => {
            let (doc, buffers, _) = gltf::import(path)?;
            let mut verts = Vec::new();
            let mut tris = Vec::new();
            for mesh in doc.meshes() {
                for prim in mesh.primitives() {
                    let reader = prim.reader(|b| Some(&buffers[b.index()]));
                    let base = verts.len();
                    if let Some(pos) = reader.read_positions() {
                        verts.extend(pos);
                    }
                    if let Some(idx) = reader.read_indices() {
                        let v: Vec<u32> = idx.into_u32().collect();
                        for c in v.chunks_exact(3) {
                            tris.push([base + c[0] as usize, base + c[1] as usize, base + c[2] as usize]);
                        }
                    }
                }
            }
            Ok((verts, tris))
        }
        _ => bail!("unsupported mesh extension: .{ext}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_5_pass_sheet_and_studio_pbr() {
        let tmp = std::env::temp_dir().join("xt3d_wire_test2.stl");
        let out = std::env::temp_dir().join("xt3d_wire_test2.png");
        let pbr = std::env::temp_dir().join("xt3d_pbr_test2.png");
        let tri = [
            stl_io::Triangle {
                normal: stl_io::Normal::new([0.0, 0.0, 1.0]),
                vertices: [
                    stl_io::Vertex::new([0.0, 0.0, 0.0]),
                    stl_io::Vertex::new([1.0, 0.0, 0.0]),
                    stl_io::Vertex::new([0.0, 1.0, 0.0]),
                ],
            },
        ];
        let mut f = File::create(&tmp).unwrap();
        stl_io::write_stl(&mut f, tri.iter()).unwrap();
        let rep = render_contact_sheet(&tmp, &out).unwrap();
        assert!(rep.ok);
        assert_eq!(rep.passes.len(), 5);
        let pbr_rep = render_studio_pbr(&tmp, &pbr, 256, 256).unwrap();
        assert!(pbr_rep.ok);
        assert!(pbr.exists());
        let _ = std::fs::remove_file(&tmp);
        let _ = std::fs::remove_file(&out);
        let _ = std::fs::remove_file(&pbr);
    }
}
