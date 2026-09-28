use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

#[derive(Parser)]
#[command(name = "fxsec", version, about = "Static Analysis Security Engine for CfxLua Resources", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Scan {
        path: PathBuf,

        #[arg(long, value_enum, default_value_t = Format::Text)]
        format: Format,

        #[arg(long, value_enum)]
        fail_on: Option<Severity>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Json,
    Sarif,
}

#[derive(Clone, Copy, ValueEnum)]
enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Command::Scan { path, .. } => {
            let summary = fxsec::scan::run(&path)?;
            println!(
                "{}/{} ficheros parseados sin errores",
                summary.ok, summary.total
            );
            for f in &summary.failed {
                for e in &f.errors {
                    eprintln!("{}: {}", f.path.display(), e);
                }
            }
            if !summary.failed.is_empty() {
                std::process::exit(2);
            }
        }
    }
    Ok(())
}
