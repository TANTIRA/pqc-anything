use anyhow::{Result, bail};
use clap::{Parser, Subcommand};
use pqc_anything::config::{is_date, load_control};
use pqc_anything::record::today;
use pqc_anything::report::{json, text};
use pqc_anything::rules::load_rules;
use pqc_anything::scan::scan;
use pqc_anything::tree::{open_commit, open_dir};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(name = "pqc-anything", version)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Inventory the cryptography of a tree, ranked, with what was not assessed.
    Scan {
        /// The tree to scan: a git working tree or any directory.
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Scan this commit of the repository at PATH instead of the working tree.
        #[arg(long, value_name = "REV")]
        commit: Option<String>,
        /// A config.yaml kept outside the tree.
        #[arg(long, value_name = "FILE")]
        config: Option<PathBuf>,
        /// The date the scan is for, YYYY-MM-DD (default: today, UTC).
        #[arg(long, value_name = "DATE")]
        as_of: Option<String>,
        /// Print JSON instead of text.
        #[arg(long)]
        json: bool,
    },
}

fn run(cli: Cli) -> Result<ExitCode> {
    let Cmd::Scan {
        path,
        commit,
        config,
        as_of,
        json: as_json,
    } = cli.command;
    let as_of = match as_of {
        Some(d) if is_date(&d) => d,
        Some(d) => bail!("--as-of {d}: must be a calendar date, YYYY-MM-DD"),
        None => today(),
    };
    let tree = match &commit {
        Some(rev) => open_commit(&path, rev)?,
        None => open_dir(&path)?,
    };
    let control = load_control(tree.as_ref(), config.as_deref())?;
    // A rule file that does not load is an error here, before any output.
    load_rules(&control.user_rules_yaml, &control.ontology)?;
    let r = scan(tree.as_ref(), &control, &as_of);
    print!(
        "{}",
        if as_json {
            json::render(&r)
        } else {
            text::render(&r)
        }
    );
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(3)
        }
    }
}
