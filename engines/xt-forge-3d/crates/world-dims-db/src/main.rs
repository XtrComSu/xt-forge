use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use world_dims_db::WorldDimsDb;

#[derive(Parser)]
#[command(name = "world-dims-db", about = "SQLite + Tantivy real-world measurement database")]
struct Cli {
    #[arg(long, default_value = "/tmp/world-dims.db")]
    db: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    Seed,
    Search { query: String, #[arg(long, default_value_t = 10)] limit: usize },
    Lookup { id: String },
    CheckBounds { id: String, w: f64, d: f64, h: f64, #[arg(long)] tol: Option<f64> },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let mut db = WorldDimsDb::open(&cli.db)?;
    match cli.cmd {
        Cmd::Seed => {
            let count = db.seed_defaults()?;
            println!("{}", serde_json::json!({"ok": true, "seeded": count, "db": cli.db}));
        }
        Cmd::Search { query, limit } => {
            db.seed_defaults()?;
            let hits = db.search(&query, limit)?;
            println!("{}", serde_json::to_string_pretty(&hits)?);
        }
        Cmd::Lookup { id } => {
            db.seed_defaults()?;
            let rec = db.lookup(&id)?;
            println!("{}", serde_json::to_string_pretty(&rec)?);
        }
        Cmd::CheckBounds { id, w, d, h, tol } => {
            db.seed_defaults()?;
            let res = db.check_bounds(&id, [w, d, h], tol)?;
            println!("{}", serde_json::to_string_pretty(&res)?);
            if !res.ok {
                std::process::exit(2);
            }
        }
    }
    Ok(())
}
