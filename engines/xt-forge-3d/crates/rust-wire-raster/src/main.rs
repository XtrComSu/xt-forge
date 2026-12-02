use anyhow::Result;
use clap::Parser;
use rust_wire_raster::{render_contact_sheet, render_studio_pbr};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "rust-wire-raster", about = "Headless 5-pass contact sheet & 3D PBR studio renderer")]
struct Cli {
    mesh: PathBuf,
    #[arg(long)]
    out: PathBuf,
    #[arg(long)]
    studio_pbr: bool,
    #[arg(long, default_value_t = 1024)]
    size: u32,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    if cli.studio_pbr {
        let rep = render_studio_pbr(&cli.mesh, &cli.out, cli.size, cli.size)?;
        println!("{}", serde_json::to_string_pretty(&rep)?);
    } else {
        let rep = render_contact_sheet(&cli.mesh, &cli.out)?;
        println!("{}", serde_json::to_string_pretty(&rep)?);
    }
    Ok(())
}
