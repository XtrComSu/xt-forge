use anyhow::Result;
use clap::Parser;
use photocraft_headless::{compose_packshots, LutProfile};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "photocraft-headless", about = "Headless 16-bit EXR/PNG compositor and packshot exporter")]
struct Cli {
    beauty: PathBuf,
    #[arg(long)]
    out_dir: PathBuf,
    #[arg(long, default_value = "commercial")]
    lut: String,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let lut = match cli.lut.as_str() {
        "agx" => LutProfile::AgxPunchy,
        "filmic" => LutProfile::FilmicNeutral,
        _ => LutProfile::CommercialCrisp,
    };
    let res = compose_packshots(&cli.beauty, &cli.out_dir, lut, &["1:1", "4:5", "16:9"])?;
    println!("{}", serde_json::to_string_pretty(&res)?);
    Ok(())
}
