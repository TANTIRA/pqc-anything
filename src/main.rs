use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use pqc_anything::config::is_date;
use pqc_anything::probe::list::{ListInput, endpoints};
use pqc_anything::probe::{self, check};
use pqc_anything::record::today;
use pqc_anything::report::cbom::{cbom, check_cbom_target};
use pqc_anything::report::{json, text};
use pqc_anything::scan::{load_checked_control, scan};
use pqc_anything::targets::{add_not_assessed, check_targets};
use pqc_anything::tree::{open_commit, open_dir};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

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
        /// Also write a CycloneDX 1.7 CBOM to FILE, which must lie outside the scanned tree.
        #[arg(long, value_name = "FILE")]
        cbom: Option<PathBuf>,
        /// Exit 1 when a target date has passed and its target is missed.
        #[arg(long)]
        check_targets: bool,
    },
    /// Connect to TLS or SSH endpoints and read the key exchange and signature they use.
    Probe {
        /// Endpoints as host:port or [v6]:port. Ranges and wildcards are refused.
        #[arg(value_name = "ENDPOINT")]
        endpoints: Vec<String>,
        /// A file with one endpoint per line. A # starts a comment.
        #[arg(long, value_name = "FILE")]
        targets: Option<PathBuf>,
        /// Read the SSH key-exchange offer instead of TLS.
        #[arg(long)]
        ssh: bool,
        /// How many endpoints to probe at once, 1 to 64.
        #[arg(long, value_name = "N", default_value_t = 4,
              value_parser = clap::value_parser!(u64).range(1..=64))]
        jobs: u64,
        /// Exit 1 when an endpoint is below its expectation in config.yaml.
        #[arg(long)]
        expect: bool,
        /// A config.yaml kept outside the current directory.
        #[arg(long, value_name = "FILE")]
        config: Option<PathBuf>,
        /// The date the expectations are read for, YYYY-MM-DD (default: today, UTC).
        #[arg(long, value_name = "DATE")]
        as_of: Option<String>,
        /// Print JSON instead of text.
        #[arg(long)]
        json: bool,
        /// Also write a CycloneDX 1.7 CBOM to FILE, which must lie outside the current directory.
        #[arg(long, value_name = "FILE")]
        cbom: Option<PathBuf>,
        /// The time limit for each connection step, in milliseconds, 100 to 120000.
        #[arg(long, value_name = "MS", default_value_t = 5000,
              value_parser = clap::value_parser!(u64).range(100..=120_000))]
        timeout: u64,
        /// A PEM file of CA certificates to trust for endpoints not listed in config.yaml.
        #[arg(long, value_name = "FILE")]
        ca: Option<PathBuf>,
    },
    /// Serve the scan tool over MCP on stdin and stdout.
    Mcp {
        /// The repository the tool scans (default: the directory the server starts in).
        #[arg(long, value_name = "DIR", default_value = ".")]
        root: PathBuf,
    },
}

fn as_of_or_today(as_of: Option<String>) -> Result<String> {
    match as_of {
        Some(d) if is_date(&d) => Ok(d),
        Some(d) => bail!("--as-of {d}: must be a calendar date, YYYY-MM-DD"),
        None => Ok(today()),
    }
}

fn run(cli: Cli) -> Result<ExitCode> {
    if let Cmd::Mcp { root } = &cli.command {
        pqc_anything::mcp::serve(root, std::io::stdin().lock(), std::io::stdout().lock())?;
        return Ok(ExitCode::SUCCESS);
    }
    if let Cmd::Probe {
        endpoints: typed,
        targets,
        ssh,
        jobs,
        expect,
        config,
        as_of,
        json: as_json,
        cbom: cbom_file,
        timeout,
        ca,
    } = cli.command
    {
        // Every input is checked here, before any connection.
        if ssh && expect {
            bail!("--expect compares TLS endpoints with config.yaml and cannot be used with --ssh");
        }
        let as_of = as_of_or_today(as_of)?;
        let tree = open_dir(Path::new("."))?;
        if let Some(file) = &cbom_file {
            check_cbom_target(Path::new("."), file)?;
        }
        let control = load_checked_control(tree.as_ref(), config.as_deref())?;
        let input = ListInput {
            typed: &typed,
            targets: targets.as_deref(),
            ssh,
            ca: ca.as_deref(),
        };
        let list = endpoints(&input, &control, tree.as_ref()).map_err(anyhow::Error::msg)?;
        let opts = probe::Options {
            jobs: jobs as usize,
            timeout: Duration::from_millis(timeout),
        };
        let mut rows = probe::run(&list, &control, &opts);
        check::add_checks(&mut rows, &control, &as_of);
        let policy = &control.policy.name;
        print!(
            "{}",
            if as_json {
                json::render_probe(&rows, &as_of, policy)
            } else {
                text::render_probe(&rows, &as_of, policy)
            }
        );
        return Ok(ExitCode::from(check::exit_code(&rows, expect)));
    }
    let Cmd::Scan {
        path,
        commit,
        config,
        as_of,
        json: as_json,
        cbom: cbom_file,
        check_targets: check,
    } = cli.command
    else {
        unreachable!("`mcp` and `probe` returned above")
    };
    let as_of = as_of_or_today(as_of)?;
    let tree = match &commit {
        Some(rev) => open_commit(&path, rev)?,
        None => open_dir(&path)?,
    };
    if let Some(file) = &cbom_file {
        check_cbom_target(&path, file)?;
    }
    let control = load_checked_control(tree.as_ref(), config.as_deref())?;
    let mut r = scan(tree.as_ref(), &control, &as_of);
    if let Some(file) = &cbom_file {
        let text = serde_json::to_string_pretty(&cbom(&r))? + "\n";
        std::fs::write(file, text).with_context(|| format!("cannot write {}", file.display()))?;
    }
    if !check {
        print!(
            "{}",
            if as_json {
                json::render(&r)
            } else {
                text::render(&r)
            }
        );
        return Ok(ExitCode::SUCCESS);
    }
    // Written after the CBOM, so that the flag changes only what is printed.
    let checked = check_targets(&r, &control, &as_of);
    add_not_assessed(&mut r, &control, &checked);
    if as_json {
        print!("{}", json::render_with_targets(&r, &checked));
    } else {
        print!(
            "{}{}",
            text::render(&r),
            text::render_targets(&control, &checked)
        );
    }
    Ok(if checked.iter().any(|c| !c.missed.is_empty()) {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

fn main() -> ExitCode {
    // The design's exit codes: 3 on any error, a usage error too; 2 is `gate`'s `ask`.
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            let _ = e.print();
            return ExitCode::from(if e.use_stderr() { 3 } else { 0 });
        }
    };
    match run(cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(3)
        }
    }
}
