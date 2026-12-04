//! The command line: every subcommand and flag. In the library so that the README test can parse
//! the documented commands with `Cli::try_parse_from` without running them.

use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "pqc-anything", version)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Cmd,
}

#[derive(Subcommand)]
pub enum Cmd {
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
        /// Also write a SARIF 2.1.0 log to FILE, which must lie outside the scanned tree.
        #[arg(long, value_name = "FILE")]
        sarif: Option<PathBuf>,
        /// Exit 1 when a target date has passed and its target is missed.
        #[arg(long)]
        check_targets: bool,
        /// Print every rule (id, source, kind, algorithm) instead of scanning.
        #[arg(long, conflicts_with_all = ["cbom", "check_targets"])]
        list_rules: bool,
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
        #[arg(long, value_name = "N", default_value_t = crate::probe::DEFAULT_JOBS as u64,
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
        #[arg(long, value_name = "MS", default_value_t = crate::probe::DEFAULT_TIMEOUT_MS,
              value_parser = clap::value_parser!(u64).range(100..=120_000))]
        timeout: u64,
        /// A PEM file of CA certificates to trust for endpoints not listed in config.yaml.
        #[arg(long, value_name = "FILE")]
        ca: Option<PathBuf>,
    },
    /// Read the TLS and SSH handshakes in a pcap or pcapng capture file. Connects to nothing.
    Pcap {
        /// The capture file.
        #[arg(value_name = "FILE")]
        file: PathBuf,
        /// Print JSON instead of text.
        #[arg(long)]
        json: bool,
        /// Also write a CycloneDX 1.7 CBOM of the negotiated algorithms to FILE, which must not
        /// be the capture itself.
        #[arg(long, value_name = "FILE")]
        cbom: Option<PathBuf>,
    },
    /// Judge a head commit against a base commit: allow (exit 0), deny (1), ask (2) or error (3).
    Gate {
        /// The base commit (default: the merge base with the default branch).
        #[arg(long, value_name = "REV")]
        base: Option<String>,
        /// The head commit (default: HEAD, which needs a clean working tree).
        #[arg(long, value_name = "REV")]
        head: Option<String>,
        /// The date the verdict is for, YYYY-MM-DD (default: today, UTC).
        #[arg(long, value_name = "DATE")]
        as_of: Option<String>,
        /// An approval by a name in the base config.yaml, of the last commit of the change.
        #[arg(long, value_name = "NAME@COMMIT")]
        approved_by: Vec<String>,
        /// Print JSON instead of text.
        #[arg(long)]
        json: bool,
    },
    /// The state of one finding in the working tree against the merge base. Partial: no witness runs.
    Check {
        /// The finding id, as `scan` prints it.
        #[arg(value_name = "ID")]
        id: String,
        /// Print JSON instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Advice for one finding: whether an agent should touch it, and how. It writes nothing, and it
    /// contacts the network only with --probe.
    Plan {
        /// The finding id, as `scan` prints it.
        #[arg(value_name = "ID")]
        id: String,
        /// The tree to scan: a git working tree or any directory.
        #[arg(default_value = ".")]
        path: PathBuf,
        /// A config.yaml kept outside the tree.
        #[arg(long, value_name = "FILE")]
        config: Option<PathBuf>,
        /// The date the scan is for, YYYY-MM-DD (default: today, UTC).
        #[arg(long, value_name = "DATE")]
        as_of: Option<String>,
        /// Print JSON instead of text.
        #[arg(long)]
        json: bool,
        /// For key exchange in an asset that is not persisted: probe the asset's endpoints listed in
        /// config.yaml for a post-quantum group.
        #[arg(long)]
        probe: bool,
    },
    /// Apply one additive codemod to one finding, judged as `check` judges a change before any write.
    Fix {
        /// The finding id, as `scan` prints it.
        #[arg(value_name = "ID")]
        id: String,
        /// The tree to scan: a git working tree or any directory.
        #[arg(default_value = ".")]
        path: PathBuf,
        /// A config.yaml kept outside the tree.
        #[arg(long, value_name = "FILE")]
        config: Option<PathBuf>,
        /// The date the scan is for, YYYY-MM-DD (default: today, UTC).
        #[arg(long, value_name = "DATE")]
        as_of: Option<String>,
        /// Edit the working tree instead of printing the patch.
        #[arg(long, conflicts_with = "out")]
        write: bool,
        /// Write the patch to FILE, which must lie outside the tree, instead of stdout.
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
    },
    /// Serve the scan, probe, plan, check, gate and fix tools over MCP on stdin and stdout.
    Mcp {
        /// The repository the tool scans (default: the directory the server starts in).
        #[arg(long, value_name = "DIR", default_value = ".")]
        root: PathBuf,
    },
    /// Register this binary's MCP server with Claude Code, Codex, Cursor, Gemini CLI and OpenCode.
    /// Contacts no network; a changed file keeps a .pqc-anything.bak copy.
    Setup {
        /// The agents to set up (default: every agent whose configuration directory exists).
        #[arg(value_enum, value_name = "AGENT")]
        agents: Vec<crate::setup::Agent>,
        /// Print each file and the exact change, and write nothing.
        #[arg(long)]
        dry_run: bool,
        /// Remove the pqc-anything entry instead of adding it.
        #[arg(long)]
        remove: bool,
    },
}
