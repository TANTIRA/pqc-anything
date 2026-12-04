#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

use anyhow::{Result, bail};
use clap::{Parser, Subcommand};
use pqc_anything::config::is_date;
use pqc_anything::fix::{self, Target};
use pqc_anything::probe::list::{ListInput, endpoints};
use pqc_anything::probe::{self, check};
use pqc_anything::record::today;
use pqc_anything::report::cbom::{
    cbom, check_output_target, check_pcap_output_target, pcap_cbom, probe_cbom,
};
use pqc_anything::report::{json, sarif::sarif, text};
use pqc_anything::rules;
use pqc_anything::scan::{load_checked_control, scan};
use pqc_anything::targets::{add_not_assessed, check_targets};
use pqc_anything::tree::{open_commit, open_dir, open_on_demand};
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
        #[arg(long, value_name = "N", default_value_t = probe::DEFAULT_JOBS as u64,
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
        #[arg(long, value_name = "MS", default_value_t = probe::DEFAULT_TIMEOUT_MS,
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
    /// Advice for one finding: whether an agent should touch it, and how. Writes nothing; contacts
    /// the network only with --probe.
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
        /// Row 3 only: probe the asset's endpoints listed in config.yaml for a PQC group.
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
        agents: Vec<pqc_anything::setup::Agent>,
        /// Print each file and the exact change, and write nothing.
        #[arg(long)]
        dry_run: bool,
        /// Remove the pqc-anything entry instead of adding it.
        #[arg(long)]
        remove: bool,
    },
}

/// Writes the report. A reader that closed the pipe early (`| head -1`) is not an error.
fn emit(w: &mut impl std::io::Write, text: &str) -> std::io::Result<()> {
    match w.write_all(text.as_bytes()).and_then(|()| w.flush()) {
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        r => r,
    }
}

/// Keeps the first read error, which `analyze` only reports as text without the file name.
struct Watched<R> {
    inner: R,
    error: Option<std::io::Error>,
}

impl<R: std::io::Read> std::io::Read for Watched<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read(buf).inspect_err(|e| {
            if e.kind() != std::io::ErrorKind::Interrupted && self.error.is_none() {
                self.error = Some(std::io::Error::new(e.kind(), e.to_string()));
            }
        })
    }
}

/// `pcap`: reads one named file with the embedded ontology; never connects; writes a file only with `--cbom`.
fn run_pcap(file: &Path, as_json: bool, cbom_file: Option<&Path>) -> Result<ExitCode> {
    let shown = file
        .display()
        .to_string()
        .replace(std::path::MAIN_SEPARATOR, "/");
    let cannot = |e: &std::io::Error| {
        anyhow::anyhow!(
            "cannot read {}: {e}; check the path and that you can read the file",
            text::escape(&shown)
        )
    };
    if let Some(out) = cbom_file {
        check_pcap_output_target(file, out)?;
    }
    let f = std::fs::File::open(file).map_err(|e| cannot(&e))?;
    let mut r = Watched {
        inner: f,
        error: None,
    };
    let ont = pqc_anything::ontology::Ontology::embedded();
    let a = pqc_anything::pcap::analyze(&mut r, &ont);
    // A read error after some packets: print what was read, then the error (exit 3).
    if r.error.is_none() || a.counts.packets > 0 {
        let out = if as_json {
            json::render_pcap(&shown, &a)
        } else {
            text::render_pcap(&shown, &a)
        };
        emit(&mut std::io::stdout(), &out)?;
    }
    if let Some(out) = cbom_file
        && (r.error.is_none() || a.counts.packets > 0)
    {
        let text = serde_json::to_string_pretty(&pcap_cbom(&a, &ont))? + "\n";
        write_file(out, &text)?;
    }
    if let Some(e) = &r.error {
        return Err(cannot(e));
    }
    Ok(ExitCode::from(if a.error.is_some() { 3 } else { 0 }))
}

/// Writes a `--cbom` or `--sarif` file.
fn write_file(file: &Path, text: &str) -> Result<()> {
    std::fs::write(file, text).map_err(|e| {
        anyhow::anyhow!(
            "cannot write {}: {e}; check that you can write there",
            text::shown_path(file)
        )
    })
}

fn as_of_or_today(as_of: Option<String>) -> Result<String> {
    match as_of {
        Some(d) if is_date(&d) => Ok(d),
        Some(d) => bail!(
            "--as-of {}: not a calendar date; write it as YYYY-MM-DD",
            text::escape(&d)
        ),
        None => Ok(today()),
    }
}

/// `plan`: scans PATH as `scan` does and advises on one finding. Writes nothing. `--probe`
/// contacts only the endpoints config.yaml lists for the finding's own asset, on row 3 only.
fn run_plan(
    id: &str,
    path: &Path,
    config: Option<&Path>,
    as_of: Option<String>,
    as_json: bool,
    with_probe: bool,
) -> Result<ExitCode> {
    use pqc_anything::plan::{self, PROBE_NO_ENDPOINTS, PROBE_NOT_ROW_3, probe_line};
    let as_of = as_of_or_today(as_of)?;
    let tree = open_dir(path)?;
    let control = load_checked_control(tree.as_ref(), config)?;
    let set = rules::load_rules(&control.user_rules_yaml, &control.ontology)?;
    let r = scan(tree.as_ref(), &control, &as_of);
    let Some(f) = r.findings.iter().find(|f| f.id == id) else {
        bail!(
            "no finding with id {} in {}; run `pqc-anything scan` to list the ids",
            text::escape(id),
            text::shown_path(path)
        );
    };
    let advice = plan::plan(f, &control, &set);
    let (mut probe_rows, mut probe_note) = (None, None);
    if with_probe && advice.row != 3 {
        probe_note = Some(PROBE_NOT_ROW_3.to_string());
    } else if with_probe {
        let listed: Vec<String> = control
            .assets
            .iter()
            .filter(|a| f.asset.as_deref() == Some(a.name.as_str()))
            .flat_map(|a| a.endpoints.iter().map(|e| e.address.clone()))
            .collect();
        // An empty list would make `endpoints` take every asset's endpoints: never call it so.
        if listed.is_empty() {
            probe_rows = Some(Vec::new());
            probe_note = Some(PROBE_NO_ENDPOINTS.to_string());
        } else {
            let input = ListInput {
                typed: &listed,
                targets: None,
                ssh: false,
                ca: None,
            };
            let eps = endpoints(&input, &control, tree.as_ref())?;
            let opts = probe::Options {
                jobs: probe::DEFAULT_JOBS,
                timeout: Duration::from_millis(probe::DEFAULT_TIMEOUT_MS),
            };
            probe_rows = Some(
                probe::run(&eps, &control, &opts)
                    .iter()
                    .map(probe_line)
                    .collect(),
            );
        }
    }
    let report = plan::Report {
        advice,
        probe: probe_rows,
        probe_note,
    };
    let out = if as_json {
        json::render_plan_json(&report)
    } else {
        text::render_plan(&report)
    };
    emit(&mut std::io::stdout(), &out)?;
    Ok(ExitCode::SUCCESS)
}

/// `fix`: the patch goes to stdout only with no `--write` and no `--out`; messages go to stderr.
fn run_fix(
    id: &str,
    path: &Path,
    config: Option<&Path>,
    as_of: Option<String>,
    target: Target,
) -> Result<ExitCode> {
    let as_of = as_of_or_today(as_of)?;
    let tree = open_dir(path)?;
    let control = load_checked_control(tree.as_ref(), config)?;
    let r = fix::fix(path, tree.as_ref(), &control, id, &as_of, &target)?;
    if matches!(target, Target::Patch) {
        emit(&mut std::io::stdout(), &r.patch)?;
    }
    emit(&mut std::io::stderr(), &text::render_fix(&r))?;
    Ok(ExitCode::from(r.exit()))
}

fn run(cli: Cli) -> Result<ExitCode> {
    if let Cmd::Mcp { root } = &cli.command {
        pqc_anything::mcp::serve(root, std::io::stdin().lock(), std::io::stdout().lock())?;
        return Ok(ExitCode::SUCCESS);
    }
    if let Cmd::Setup {
        agents,
        dry_run,
        remove,
    } = &cli.command
    {
        use pqc_anything::setup;
        let opts = setup::Options {
            dry_run: *dry_run,
            remove: *remove,
        };
        let results = setup::run(agents, &opts, &setup::Env::from_process()?)?;
        let mut out: String = results.iter().map(|r| r.line.clone() + "\n").collect();
        if !remove {
            out += "skill: run `npx skills add TANTIRA/pqc-anything` to add the agent skill\n";
        }
        emit(&mut std::io::stdout(), &out)?;
        return Ok(ExitCode::from(if results.iter().any(|r| r.failed) {
            3
        } else {
            0
        }));
    }
    if let Cmd::Gate {
        base,
        head,
        as_of,
        approved_by,
        json: as_json,
    } = cli.command
    {
        if let Some(bad) = approved_by.iter().find(|a| !a.contains('@')) {
            bail!(
                "--approved-by {}: not of the form NAME@COMMIT; give the approver's login and the change's last commit, as alice@1a2b3c4",
                text::escape(bad)
            );
        }
        let o = pqc_anything::gate::Options {
            repo: pqc_anything::tree::repo_root(Path::new("."))?,
            base,
            head,
            as_of: as_of_or_today(as_of)?,
            approvals: approved_by,
            witnesses: true,
        };
        let r = pqc_anything::gate::gate(&o);
        let out = if as_json {
            json::render_gate_json(&r)
        } else {
            text::render_gate(&r)
        };
        emit(&mut std::io::stdout(), &out)?;
        return Ok(ExitCode::from(r.exit));
    }
    if let Cmd::Check { id, json: as_json } = &cli.command {
        let c = pqc_anything::gate::check(
            &pqc_anything::tree::repo_root(Path::new("."))?,
            id,
            &today(),
        )?;
        let out = if *as_json {
            json::render_check_json(&c)
        } else {
            text::render_check(&c)
        };
        emit(&mut std::io::stdout(), &out)?;
        return Ok(ExitCode::SUCCESS);
    }
    if let Cmd::Plan {
        id,
        path,
        config,
        as_of,
        json: as_json,
        probe: with_probe,
    } = cli.command
    {
        return run_plan(&id, &path, config.as_deref(), as_of, as_json, with_probe);
    }
    if let Cmd::Fix {
        id,
        path,
        config,
        as_of,
        write,
        out,
    } = cli.command
    {
        let target = match (write, out) {
            (true, _) => Target::WorkingTree,
            (false, Some(file)) => Target::File(file),
            (false, None) => Target::Patch,
        };
        return run_fix(&id, &path, config.as_deref(), as_of, target);
    }
    if let Cmd::Pcap { file, json, cbom } = &cli.command {
        return run_pcap(file, *json, cbom.as_deref());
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
            bail!(
                "--expect compares TLS endpoints with config.yaml and cannot be used with --ssh; drop one of the two flags"
            );
        }
        let as_of = as_of_or_today(as_of)?;
        // Read on demand: no walk of the directory, no git, git-ignored files visible.
        let tree = open_on_demand(Path::new("."))?;
        if let Some(file) = &cbom_file {
            check_output_target(Path::new("."), file, "--cbom")?;
        }
        // The tree lists the control files, so they load as `scan` loads them, links checked.
        let control = load_checked_control(tree.as_ref(), config.as_deref())?;
        let input = ListInput {
            typed: &typed,
            targets: targets.as_deref(),
            ssh,
            ca: ca.as_deref(),
        };
        let list = endpoints(&input, &control, tree.as_ref())?;
        let opts = probe::Options {
            jobs: jobs as usize,
            timeout: Duration::from_millis(timeout),
        };
        let mut rows = probe::run(&list, &control, &opts);
        check::add_checks(&mut rows, &control, &as_of);
        if let Some(file) = &cbom_file {
            let text =
                serde_json::to_string_pretty(&probe_cbom(&rows, &as_of, &control.ontology))? + "\n";
            write_file(file, &text)?;
        }
        let policy = &control.policy.name;
        let out = if as_json {
            json::render_probe(&rows, &as_of, policy)
        } else {
            text::render_probe(&rows, &as_of, policy)
        };
        emit(&mut std::io::stdout(), &out)?;
        return Ok(ExitCode::from(check::exit_code(&rows, expect)));
    }
    let Cmd::Scan {
        path,
        commit,
        config,
        as_of,
        json: as_json,
        cbom: cbom_file,
        sarif: sarif_file,
        check_targets: check,
        list_rules,
    } = cli.command
    else {
        unreachable!("every command but `scan` returned above")
    };
    let as_of = as_of_or_today(as_of)?;
    let tree = match &commit {
        Some(rev) => open_commit(&path, rev)?,
        None => open_dir(&path)?,
    };
    let cbom_target = match &cbom_file {
        Some(file) => Some(check_output_target(&path, file, "--cbom")?),
        None => None,
    };
    let sarif_target = match &sarif_file {
        Some(file) => Some(check_output_target(&path, file, "--sarif")?),
        None => None,
    };
    if cbom_target.is_some() && cbom_target == sarif_target {
        bail!("--cbom and --sarif name the same file; give each its own file");
    }
    let control = load_checked_control(tree.as_ref(), config.as_deref())?;
    if list_rules {
        let set = rules::load_rules(&control.user_rules_yaml, &control.ontology)?;
        emit(
            &mut std::io::stdout(),
            &rules::render_list(&rules::list(&set), as_json),
        )?;
        return Ok(ExitCode::SUCCESS);
    }
    let mut r = scan(tree.as_ref(), &control, &as_of);
    if let Some(file) = &cbom_file {
        write_file(
            file,
            &(serde_json::to_string_pretty(&cbom(&r, &control.ontology))? + "\n"),
        )?;
    }
    if let Some(file) = &sarif_file {
        write_file(file, &(serde_json::to_string_pretty(&sarif(&r))? + "\n"))?;
    }
    if !check {
        let out = if as_json {
            json::render(&r)
        } else {
            text::render(&r)
        };
        emit(&mut std::io::stdout(), &out)?;
        return Ok(ExitCode::SUCCESS);
    }
    // Written after the CBOM and SARIF files, so that the flag changes only what is printed.
    let checked = check_targets(&r, &control, &as_of);
    add_not_assessed(&mut r, &control, &checked);
    if as_json {
        emit(
            &mut std::io::stdout(),
            &json::render_with_targets(&r, &checked),
        )?;
    } else {
        let out = text::render(&r) + &text::render_targets(&control, &checked);
        emit(&mut std::io::stdout(), &out)?;
    }
    Ok(if checked.iter().any(|c| !c.missed.is_empty()) {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

/// The panic hook's body: one line, no backtrace, and where to report the bug.
fn report_panic(w: &mut impl std::io::Write, info: &std::panic::PanicHookInfo) {
    let payload = info.payload();
    let message = payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("unknown cause");
    let at = info
        .location()
        .map_or_else(String::new, |l| format!(" at {}:{}", l.file(), l.line()));
    // One line: a message that holds a line break would split it.
    let message = message.replace(['\n', '\r'], " ");
    let _ = writeln!(
        w,
        "error: internal error: {message}{at}; this is a bug, report it as SECURITY.md says"
    );
}

/// Runs `f`; a panic that reaches here becomes exit code 3. The hook has printed the line.
fn guarded(f: impl FnOnce() -> Result<ExitCode> + std::panic::UnwindSafe) -> ExitCode {
    match std::panic::catch_unwind(f) {
        Ok(Ok(code)) => code,
        Ok(Err(e)) => {
            eprintln!("error: {e:#}");
            ExitCode::from(3)
        }
        Err(_) => ExitCode::from(3),
    }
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
    std::panic::set_hook(Box::new(|info| {
        use std::io::Write;
        let mut err = std::io::stderr().lock();
        report_panic(&mut err, info);
        if std::env::var_os("RUST_BACKTRACE").is_some() {
            let _ = writeln!(err, "{}", std::backtrace::Backtrace::force_capture());
        }
    }));
    guarded(|| run(cli))
}

#[cfg(test)]
mod tests {
    use super::{emit, guarded, report_panic};
    use std::io::{self, Write};
    use std::process::ExitCode;
    use std::sync::Mutex;

    struct Closed;
    impl Write for Closed {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn jobs_defaults_to_the_shared_constant() {
        use clap::Parser;
        let cli = super::Cli::try_parse_from(["pqc-anything", "probe"]).unwrap();
        let super::Cmd::Probe { jobs, .. } = cli.command else {
            panic!("not probe")
        };
        assert_eq!(jobs, pqc_anything::probe::DEFAULT_JOBS as u64);
    }

    #[test]
    fn a_closed_pipe_is_not_an_error() {
        assert!(emit(&mut Closed, "text\n").is_ok());
        let mut out = Vec::new();
        emit(&mut out, "text\n").unwrap();
        assert_eq!(out, b"text\n");
    }

    static REPORTED: Mutex<Vec<u8>> = Mutex::new(Vec::new());

    #[test]
    fn a_panic_becomes_exit_3_with_a_report_line() {
        let before = std::panic::take_hook();
        std::panic::set_hook(Box::new(|info| {
            report_panic(&mut *REPORTED.lock().unwrap(), info);
        }));
        let code = guarded(|| panic!("boom\nsecond line"));
        std::panic::set_hook(before);
        assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::from(3)));
        let line = String::from_utf8(REPORTED.lock().unwrap().clone()).unwrap();
        assert_eq!(line.matches('\n').count(), 1, "one line only: {line:?}");
        assert!(line.starts_with("error: internal error: boom second line at "));
        assert!(
            line.contains(&format!("{}:", file!())),
            "names file and line: {line}"
        );
        assert!(line.trim_end().ends_with("report it as SECURITY.md says"));
        assert!(!line.contains("stack backtrace"));
    }
}
