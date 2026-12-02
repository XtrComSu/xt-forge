use anyhow::Result;
use clap::{Parser, Subcommand};
use rust_geo_gate::{check_part_similarity, evaluate_gate, inspect_mesh, GateThresholds, PartSpec};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "rust-geo-gate", about = "Geometry invariant gate & residual diff checker")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    Check {
        mesh: PathBuf,
        #[arg(long, default_value_t = 1000.0)]
        scale_to_mm: f64,
        #[arg(long)]
        max_tris: Option<usize>,
        #[arg(long)]
        max_glb_mb: Option<f64>,
        #[arg(long)]
        require_watertight: bool,
        #[arg(long)]
        max_delta_mm: Option<f64>,
        #[arg(long)]
        target_w: Option<f64>,
        #[arg(long)]
        target_d: Option<f64>,
        #[arg(long)]
        target_h: Option<f64>,
    },
    Similarity {
        manifest: PathBuf,
        #[arg(long, default_value_t = 0.90)]
        min_score: f64,
        #[arg(long, default_value = "fuselage,canopy,irst_dome,left_wing,right_wing,left_tail,right_tail,left_nacelle,right_nacelle,left_stabilator,right_stabilator")]
        required: String,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Check {
            mesh,
            scale_to_mm,
            max_tris,
            max_glb_mb,
            require_watertight,
            max_delta_mm,
            target_w,
            target_d,
            target_h,
        } => {
            let m = inspect_mesh(&mesh, scale_to_mm)?;
            let target_bbox_mm = match (target_w, target_d, target_h) {
                (Some(w), Some(d), Some(h)) => Some([w, d, h]),
                _ => None,
            };
            let verdict = evaluate_gate(
                m,
                None,
                &GateThresholds {
                    max_tris,
                    max_glb_mb,
                    require_watertight: Some(require_watertight),
                    max_delta_mm,
                    min_iou: None,
                    target_bbox_mm,
                },
            );
            println!("{}", serde_json::to_string_pretty(&verdict)?);
            if !verdict.ok {
                std::process::exit(2);
            }
        }
        Cmd::Similarity { manifest, min_score, required } => {
            let raw = std::fs::read_to_string(&manifest)?;
            let parts: Vec<PartSpec> = serde_json::from_str(&raw)?;
            let req_vec: Vec<&str> = required.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
            let rep = check_part_similarity(&parts, &req_vec, min_score);
            println!("{}", serde_json::to_string_pretty(&rep)?);
            if !rep.ok {
                std::process::exit(2);
            }
        }
    }
    Ok(())
}
