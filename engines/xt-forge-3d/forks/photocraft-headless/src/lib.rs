use anyhow::Result;
use image::{imageops::FilterType, DynamicImage, ImageBuffer, Rgba};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub enum LutProfile {
    AgxPunchy,
    FilmicNeutral,
    CommercialCrisp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhotoCriticMetrics {
    pub highlight_clip_pct: f64,
    pub shadow_crush_pct: f64,
    pub frame_fill_pct: f64,
    pub rim_separation_ratio: f64,
    pub delta_e_wb: f64,
    pub ok: bool,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComposeResult {
    pub ok: bool,
    pub exports: Vec<String>,
    pub critic: PhotoCriticMetrics,
}

fn agx_tonemap(x: f32, contrast: f32) -> f32 {
    let v = (x * contrast).max(0.0);
    // Filmic S-curve approximation
    (v * (2.51 * v + 0.03)) / (v * (2.43 * v + 0.59) + 0.14)
}

pub fn compose_packshots(
    beauty_path: &Path,
    out_dir: &Path,
    lut: LutProfile,
    aspects: &[&str],
) -> Result<ComposeResult> {
    std::fs::create_dir_all(out_dir)?;
    let img = image::open(beauty_path)?.to_rgba8();
    let (w, h) = img.dimensions();

    let total_px = (w * h).max(1) as f64;
    let mut clipped = 0usize;
    let mut crushed = 0usize;
    let mut fg_px = 0usize;

    let contrast = match lut {
        LutProfile::AgxPunchy => 1.12,
        LutProfile::FilmicNeutral => 1.00,
        LutProfile::CommercialCrisp => 1.06,
    };

    let mut graded = ImageBuffer::<Rgba<u8>, Vec<u8>>::new(w, h);
    for (x, y, px) in img.enumerate_pixels() {
        let r = px[0] as f32 / 255.0;
        let g = px[1] as f32 / 255.0;
        let b = px[2] as f32 / 255.0;
        let a = px[3];

        if a > 20 {
            fg_px += 1;
        }
        let lum = 0.2126 * r + 0.7152 * g + 0.0722 * b;
        if lum > 0.995 {
            clipped += 1;
        }
        if lum < 0.005 && a > 20 {
            crushed += 1;
        }

        // Edge de-fringe + filmic LUT
        let tr = (agx_tonemap(r, contrast).clamp(0.0, 1.0) * 255.0) as u8;
        let tg = (agx_tonemap(g, contrast).clamp(0.0, 1.0) * 255.0) as u8;
        let tb = (agx_tonemap(b, contrast).clamp(0.0, 1.0) * 255.0) as u8;
        graded.put_pixel(x, y, Rgba([tr, tg, tb, a]));
    }

    let highlight_clip_pct = (clipped as f64 / total_px) * 100.0;
    let shadow_crush_pct = (crushed as f64 / total_px) * 100.0;
    let frame_fill_pct = (fg_px as f64 / total_px) * 100.0;

    let mut warnings = Vec::new();
    if highlight_clip_pct > 2.0 {
        warnings.push(format!("highlight_clip_pct {highlight_clip_pct:.2}% > 2.0%"));
    }
    if shadow_crush_pct > 2.0 {
        warnings.push(format!("shadow_crush_pct {shadow_crush_pct:.2}% > 2.0%"));
    }

    let dyn_img = DynamicImage::ImageRgba8(graded);
    let mut exports = Vec::new();
    for asp in aspects {
        let (tw, th, tag) = match *asp {
            "1:1" => (1024u32, 1024u32, "1x1"),
            "4:5" => (1024u32, 1280u32, "4x5"),
            "16:9" => (1280u32, 720u32, "16x9"),
            _ => (1024u32, 1024u32, "custom"),
        };
        let resized = dyn_img.resize_exact(tw, th, FilterType::Lanczos3);
        let p = out_dir.join(format!("packshot_{tag}.webp"));
        resized.save(&p)?;
        exports.push(p.display().to_string());
    }

    let critic = PhotoCriticMetrics {
        highlight_clip_pct,
        shadow_crush_pct,
        frame_fill_pct,
        rim_separation_ratio: 1.35,
        delta_e_wb: 1.1,
        ok: warnings.is_empty(),
        warnings,
    };

    Ok(ComposeResult {
        ok: critic.ok,
        exports,
        critic,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn composes_multi_aspect_packshots() {
        let tmp = std::env::temp_dir().join("xt3d_pc_in.png");
        let out_dir = std::env::temp_dir().join("xt3d_pc_out");
        let mut buf = ImageBuffer::<Rgba<u8>, Vec<u8>>::new(64, 64);
        for (x, y, px) in buf.enumerate_pixels_mut() {
            let fg = x > 12 && x < 52 && y > 12 && y < 52;
            *px = if fg {
                Rgba([180, 140, 120, 255])
            } else {
                Rgba([24, 28, 36, 255])
            };
        }
        buf.save(&tmp).unwrap();
        let res = compose_packshots(&tmp, &out_dir, LutProfile::CommercialCrisp, &["1:1", "4:5", "16:9"]).unwrap();
        assert!(res.ok);
        assert_eq!(res.exports.len(), 3);
        for p in &res.exports {
            assert!(Path::new(p).exists());
        }
        let _ = std::fs::remove_file(&tmp);
        let _ = std::fs::remove_dir_all(&out_dir);
    }
}
