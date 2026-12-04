#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

use anyhow::{Result, bail};
use clap::Parser;
use pqc_anything::cli::{Cli, Cmd};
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
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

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
    let cbom_out = match cbom_file {
        Some(out) => Some(check_pcap_output_target(file, out)?),
        None => None,
    };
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
    if let Some(out) = cbom_out
        && (r.error.is_none() || a.counts.packets > 0)
    {
        out.write((serde_json::to_string_pretty(&pcap_cbom(&a, &ont))? + "\n").as_bytes())?;
    }
    if let Some(e) = &r.error {
        return Err(cannot(e));
    }
    Ok(ExitCode::from(if a.error.is_some() { 3 } else { 0 }))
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
        let env = setup::Env::from_process()?;
        if let Some(w) = setup::npx_warning(&env.exe) {
            emit(&mut std::io::stderr(), &(w + "\n"))?;
        }
        let results = setup::run(agents, &opts, &env)?;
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
        let cbom_out = match &cbom_file {
            Some(file) => Some(check_output_target(Path::new("."), file, "--cbom")?),
            None => None,
        };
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
        if let Some(out) = cbom_out {
            let text =
                serde_json::to_string_pretty(&probe_cbom(&rows, &as_of, &control.ontology))? + "\n";
            out.write(text.as_bytes())?;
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
    if let (Some(c), Some(s)) = (&cbom_target, &sarif_target)
        && c.same_file(s)
    {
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
    if let Some(out) = cbom_target {
        out.write((serde_json::to_string_pretty(&cbom(&r, &control.ontology))? + "\n").as_bytes())?;
    }
    if let Some(out) = sarif_target {
        out.write((serde_json::to_string_pretty(&sarif(&r))? + "\n").as_bytes())?;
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
    // One line: a message that holds a line break would split it. The message may hold text from
    // a scanned file, so it is escaped as all such text is.
    let message = text::escape(&message.replace(['\n', '\r'], " "));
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
        let code = guarded(|| panic!("boom\nsecond line \x1b[31mred"));
        std::panic::set_hook(before);
        assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::from(3)));
        let line = String::from_utf8(REPORTED.lock().unwrap().clone()).unwrap();
        assert_eq!(line.matches('\n').count(), 1, "one line only: {line:?}");
        assert!(
            line.starts_with("error: internal error: boom second line \\u{1b}[31mred at "),
            "{line:?}"
        );
        assert!(
            line.contains(&format!("{}:", file!())),
            "names file and line: {line}"
        );
        assert!(line.trim_end().ends_with("report it as SECURITY.md says"));
        assert!(!line.contains("stack backtrace"));
    }
}
