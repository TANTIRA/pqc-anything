//! `gate`: judges a head commit against a base commit. This file assembles the parts: which
//! control files have authority, who may approve, which witnesses run, and the verdict (the
//! design, "### gate", and decisions 8, 9, 10 and 14 of the Plan 5 design).

pub mod change;
pub mod matching;
pub mod rules;

use crate::config::{Asset, Control, Witness, WitnessMode};
use crate::gate::change::{ChangedFile, Status};
use crate::gate::matching::{Pair, Side, match_findings};
use crate::gate::rules::{Code, Decision, Facts, Reason, Verdict, decide};
use crate::model::{Dimension, Evidence, Finding, Kind, Label, Posture};
use crate::record::recorded;
use crate::report::text::word;
use crate::scan::screen::is_manifest_or_lock;
use crate::scan::{NotAssessed, ScanResult, load_checked_control, scan};
use crate::targets::check_targets;
use crate::tree::{self, Tree};
use crate::witness::WitnessResult;
use crate::witness::process::Env;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};

pub struct Options {
    pub repo: PathBuf,
    pub base: Option<String>,
    pub head: Option<String>,
    pub as_of: String,
    pub approvals: Vec<String>,
    /// False for `check`: no witness runs.
    pub witnesses: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Approval {
    pub name: String,
    pub commit: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub verdict: Verdict,
    pub exit: u8,
    pub base: String,
    pub head: String,
    pub last_commit: String,
    pub as_of: String,
    pub bootstrap: bool,
    pub approved_by: Vec<Approval>,
    /// (as given, why)
    pub approvals_ignored: Vec<(String, String)>,
    pub reasons: Vec<Reason>,
    pub notices: Vec<String>,
    pub notes: Vec<String>,
    pub debt_by_tier: BTreeMap<u8, usize>,
    pub witnesses: Vec<WitnessResult>,
    /// The expectation each reading was compared with: `classical` when none is recorded.
    pub expected: BTreeMap<String, BTreeMap<Dimension, Posture>>,
    pub waivers_applied: Vec<String>,
    pub screened_only_changed: Vec<String>,
    pub not_assessed: Vec<NotAssessed>,
    pub under_base_config: Option<Decision>,
    pub pairs: Vec<Pair>,
}

/// Review Focus 5: a repository with no control files has no approvers.
pub const NO_APPROVERS: &str =
    "no approvers: the gate is advisory until .pqc-anything/config.yaml exists";
pub const WITNESSES_SKIPPED: &str = "witnesses skipped (witnesses: touched)";
const AT_BOOTSTRAP: &str = "witnesses do not run at bootstrap: the change names its own approvers";
const NOT_YET: &str =
    "the change edits a witness definition or a protected path: witnesses run once it is approved";
const CONTROL_DIR: &str = ".pqc-anything/";
const SHALLOW: &str = "; this clone is shallow: fetch the full history (fetch-depth: 0)";
/// E2 names at most this many paths.
const DIRTY_SHOWN: usize = 10;

/// What runs one witness. `gate` uses `witness::run_witness`; a test can pass its own.
pub type Runner<'a> = dyn Fn(&Asset, &Witness, &Control, &Env) -> WitnessResult + 'a;

/// Never panics to the caller: an internal failure is an `error` report.
pub fn gate(o: &Options) -> Report {
    // On Windows the head is not even exported for a witness, so no export error hides why.
    judge(o, &crate::witness::run_witness, !cfg!(windows))
}

/// `gate` with another witness runner. The runner is taken to work on every system, Windows
/// too, so tests can pass a stub witness there.
pub fn gate_with(o: &Options, run: &Runner) -> Report {
    judge(o, run, true)
}

fn judge(o: &Options, run: &Runner, witnesses_run_here: bool) -> Report {
    catch_unwind(AssertUnwindSafe(|| assemble(o, run, witnesses_run_here))).unwrap_or_else(|p| {
        let why = p
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| p.downcast_ref::<String>().cloned())
            .unwrap_or_default();
        // No E code names a failure of the tool itself: E1 keeps exit 3, the text says what it is.
        let text = format!("internal failure: gate stopped, nothing was judged: {why}");
        error(o, "", "", vec![reason(Code::E1, text, vec![])])
    })
}

fn reason(code: Code, text: impl Into<String>, paths: Vec<String>) -> Reason {
    Reason {
        code,
        text: text.into(),
        paths,
        lowers: false,
        lines: vec![],
    }
}

fn error(o: &Options, base: &str, head: &str, reasons: Vec<Reason>) -> Report {
    Report {
        verdict: Verdict::Error,
        exit: Verdict::Error.exit(),
        base: base.to_string(),
        head: head.to_string(),
        last_commit: String::new(),
        as_of: o.as_of.clone(),
        bootstrap: false,
        approved_by: vec![],
        approvals_ignored: vec![],
        reasons,
        notices: vec![],
        notes: vec![],
        debt_by_tier: BTreeMap::new(),
        witnesses: vec![],
        expected: BTreeMap::new(),
        waivers_applied: vec![],
        screened_only_changed: vec![],
        not_assessed: vec![],
        under_base_config: None,
        pairs: vec![],
    }
}

/// A path under `.pqc-anything/` with no `.` or `..` component (git plumbing can store one).
fn is_control(path: &str) -> bool {
    path.starts_with(CONTROL_DIR) && !path.split('/').any(|c| c == "." || c == "..")
}

/// Decision 14's build files.
fn is_build_file(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    name.starts_with("Dockerfile")
        || [
            "Containerfile",
            "Makefile",
            "build.rs",
            "CMakeLists.txt",
            "pom.xml",
            "go.work",
            ".nvmrc",
            ".tool-versions",
        ]
        .contains(&name)
        || [".mk", ".gradle", ".gradle.kts"]
            .iter()
            .any(|e| name.ends_with(e))
}

fn shallow(repo: &Path) -> bool {
    tree::git(repo, &["rev-parse", "--is-shallow-repository"])
        .is_ok_and(|o| String::from_utf8_lossy(&o).trim() == "true")
}

/// The merge base of the head with the default branch.
fn default_base(repo: &Path, head: &str) -> Result<String, String> {
    let branch = tree::default_branch(repo).map_err(|e| format!("{e:#}"))?;
    tree::merge_base(repo, head, &branch).map_err(|e| {
        let tail = if shallow(repo) { SHALLOW } else { "" };
        format!("no merge base with {branch}: {e:#}{tail}") // error-advice: inner
    })
}

/// `NAME@COMMIT` counts when NAME is an approver (GitHub logins ignore case; the name is
/// reported as the config writes it) and COMMIT, a commit id (not a ref name, whose
/// target can move), resolves to the last commit of the change.
fn judge_approval(
    repo: &Path,
    given: &str,
    approvers: &[String],
    bootstrap: bool,
    last: &str,
) -> Result<Approval, String> {
    let Some((name, commit)) = given
        .split_once('@')
        .filter(|(n, c)| !n.is_empty() && !c.is_empty())
    else {
        return Err("not of the form NAME@COMMIT".to_string());
    };
    let side = if bootstrap {
        "the head config.yaml (first adoption)"
    } else {
        "the base config.yaml"
    };
    let Some(name) = approvers.iter().find(|a| a.eq_ignore_ascii_case(name)) else {
        return Err(format!("{name} is not an approver in {side}"));
    };
    // A SHA-1 id or an abbreviation of up to 40 digits, or a full SHA-256 id of 64.
    let len_ok = (4..=40).contains(&commit.len()) || commit.len() == 64;
    if !len_ok || !commit.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("{commit} is not a commit id"));
    }
    let sha = change::resolve(repo, commit)?;
    if sha != last {
        return Err(format!(
            "{commit} is not the last commit of the change ({last})"
        ));
    }
    Ok(Approval {
        name: name.clone(),
        commit: sha,
    })
}

fn witness_map(c: &Control) -> BTreeMap<&str, &Witness> {
    c.assets
        .iter()
        .filter_map(|a| Some((a.name.as_str(), a.witness.as_ref()?)))
        .collect()
}

fn expectations(c: &Control) -> BTreeMap<String, BTreeMap<Dimension, Posture>> {
    c.assets
        .iter()
        .map(|a| (a.name.clone(), a.expect.clone()))
        .collect()
}

/// Every witness of `control`, on a fresh export of the head in a temporary directory that is
/// removed on every path (decisions 9 and 10). A panic of one witness is its E4.
fn run_witnesses(
    repo: &Path,
    head: &str,
    control: &Control,
    run: &Runner,
    witnesses_run_here: bool,
) -> Vec<WitnessResult> {
    let list: Vec<(&Asset, &Witness)> = control
        .assets
        .iter()
        .filter_map(|a| Some((a, a.witness.as_ref()?)))
        .collect();
    let fail_all = |why: &str| {
        list.iter()
            .map(|(a, _)| WitnessResult::Failed {
                asset: a.name.clone(),
                why: why.to_string(),
            })
            .collect()
    };
    if !witnesses_run_here {
        return fail_all(crate::witness::NOT_ON_WINDOWS);
    }
    let tmp = match tempfile::TempDir::new() {
        Ok(t) => t,
        Err(e) => return fail_all(&format!("no temporary directory: {e}")),
    };
    let root = tmp.path();
    let env = Env {
        tree: root.join("tree"),
        scratch: root.join("scratch"),
        home: root.join("home"),
    };
    // Temporary paths must not reach the report: it is the same for the same inputs.
    let scrub = |s: &str| {
        let mut s = s.to_string();
        for p in [root.canonicalize().ok(), Some(root.to_path_buf())]
            .into_iter()
            .flatten()
        {
            s = s.replace(&p.display().to_string(), "<temporary directory>");
        }
        s
    };
    let prepared = std::fs::create_dir(&env.scratch)
        .and_then(|_| std::fs::create_dir(&env.home))
        .map_err(|e| {
            format!("cannot prepare the witness directories: {e}; check that you can write the temporary directory")
        })
        .and_then(|_| {
            change::export(repo, head, &env.tree)
                .map_err(|e| format!("the head could not be exported: {e:#}")) // error-advice: inner
        });
    if let Err(why) = prepared {
        return fail_all(&scrub(&why));
    }
    list.iter()
        .map(
            |&(a, w)| match catch_unwind(AssertUnwindSafe(|| run(a, w, control, &env))) {
                Ok(WitnessResult::Read {
                    asset,
                    kind,
                    readings,
                    notes,
                }) => WitnessResult::Read {
                    asset,
                    kind,
                    readings,
                    notes: notes.iter().map(|n| scrub(n)).collect(),
                },
                Ok(WitnessResult::Failed { asset, why }) => WitnessResult::Failed {
                    asset,
                    why: scrub(&why),
                },
                Ok(WitnessResult::NotRun { asset, why }) => WitnessResult::NotRun {
                    asset,
                    why: scrub(&why),
                },
                Err(_) => WitnessResult::Failed {
                    asset: a.name.clone(),
                    why: "the witness stopped with an internal failure".to_string(),
                },
            },
        )
        .collect()
}

/// A12 details for an edited control (design, "What a reason must show"): what lowers a recorded
/// posture first, then the recorded postures, the findings that change class, and the targets.
fn control_edits(
    base: &Control,
    head: &Control,
    under_base: &ScanResult,
    under_head: &ScanResult,
    as_of: &str,
) -> Vec<Reason> {
    let mut out = vec![];
    let mut push = |text: String, lowers: bool| {
        out.push(Reason {
            lowers,
            ..reason(Code::A12, text, vec![])
        })
    };
    let mut names: Vec<&str> = base.assets.iter().map(|a| a.name.as_str()).collect();
    names.extend(
        head.assets
            .iter()
            .map(|a| a.name.as_str())
            .filter(|n| !base.assets.iter().any(|a| a.name == *n)),
    );
    let find = |c: &'_ Control, n: &str| c.assets.iter().find(|a| a.name == n).cloned();
    let none = || "none".to_string();
    for n in names {
        let (b, h) = (find(base, n), find(head, n));
        for dim in [
            Dimension::KeyExchange,
            Dimension::Signature,
            Dimension::StoredData,
        ] {
            let want = |a: &Option<Asset>| {
                a.as_ref()
                    .and_then(|a| a.expect.get(&dim).cloned())
                    .unwrap_or(Posture::Classical)
            };
            let (wb, wh) = (want(&b), want(&h));
            if wh < wb {
                push(
                    format!(
                        "asset {n} {}: expectation lowered {} → {}",
                        word(&dim),
                        word(&wb),
                        word(&wh)
                    ),
                    true,
                );
            }
            let rec = |a: &Option<Asset>, s: &ScanResult| {
                a.as_ref()
                    .map(|a| recorded(a, dim.clone(), &s.findings, as_of).posture)
            };
            let (rb, rh) = (rec(&b, under_base), rec(&h, under_head));
            if rb != rh {
                let lowers = rb.clone().unwrap_or(Posture::Classical)
                    > rh.clone().unwrap_or(Posture::Classical);
                push(
                    format!(
                        "asset {n} {}: recorded {} under the base, {} under the edited configuration",
                        word(&dim),
                        rb.as_ref().map_or_else(none, word),
                        rh.as_ref().map_or_else(none, word)
                    ),
                    lowers,
                );
            }
        }
        let Some(b) = &b else { continue };
        let addresses: BTreeSet<&str> = b.endpoints.iter().map(|e| e.address.as_str()).collect();
        for addr in addresses {
            let latest = |a: &Asset| {
                a.endpoints
                    .iter()
                    .filter(|e| e.address == addr)
                    .map(|e| e.from.clone())
                    .max()
            };
            match h.as_ref().and_then(latest) {
                None => push(format!("asset {n}: endpoint {addr} removed"), true),
                Some(fh) if fh > latest(b).flatten() => push(
                    format!(
                        "asset {n}: endpoint {addr} has a new or later from date {}",
                        fh.unwrap_or_default()
                    ),
                    true,
                ),
                Some(_) => {}
            }
        }
    }
    let before: BTreeMap<&str, &Finding> = under_base
        .findings
        .iter()
        .map(|f| (f.id.as_str(), f))
        .collect();
    for f in &under_head.findings {
        let Some(b) = before.get(f.id.as_str()) else {
            out.push(reason(
                Code::A12,
                format!(
                    "finding {} at {}:{} is found only under the edited configuration",
                    f.id, f.path, f.line
                ),
                vec![f.path.clone()],
            ));
            continue;
        };
        let mut what = vec![];
        if b.path_class != f.path_class {
            what.push(format!(
                "path class {} → {}",
                word(&b.path_class),
                word(&f.path_class)
            ));
        }
        if b.asset != f.asset {
            let a = |x: &Option<String>| x.clone().unwrap_or_else(none);
            what.push(format!("asset {} → {}", a(&b.asset), a(&f.asset)));
        }
        if b.tier != f.tier {
            let t = |x: Option<u8>| x.map_or_else(none, |t| t.to_string());
            what.push(format!("tier {} → {}", t(b.tier), t(f.tier)));
        }
        if b.stage != f.stage {
            let s = |x: Option<u8>| x.map_or_else(none, |t| t.to_string());
            what.push(format!("stage {} → {}", s(b.stage), s(f.stage)));
        }
        let waived = |x: &Finding| x.labels.contains(&Label::Waived);
        if waived(b) != waived(f) {
            what.push(
                if waived(f) {
                    "now waived"
                } else {
                    "no longer waived"
                }
                .to_string(),
            );
        }
        if !what.is_empty() {
            out.push(reason(
                Code::A12,
                format!(
                    "under the edited configuration, finding {} at {}:{}: {}",
                    f.id,
                    f.path,
                    f.line,
                    what.join("; ")
                ),
                vec![f.path.clone()],
            ));
        }
    }
    let after: BTreeSet<&str> = under_head.findings.iter().map(|f| f.id.as_str()).collect();
    for f in under_base
        .findings
        .iter()
        .filter(|f| !after.contains(f.id.as_str()))
    {
        out.push(reason(
            Code::A12,
            format!(
                "finding {} at {}:{} is no longer found under the edited configuration",
                f.id, f.path, f.line
            ),
            vec![f.path.clone()],
        ));
    }
    let targets = |c: &Control, s: &ScanResult| {
        let lines: Vec<String> = check_targets(s, c, as_of)
            .iter()
            .filter_map(|r| {
                let t = c.targets.get(r.target)?;
                Some(format!(
                    "{} by {}: missed [{}], capable only [{}], left out [{}]",
                    word(&t.dimension),
                    t.date,
                    r.missed.join(", "),
                    r.capable_only.join(", "),
                    r.left_out.join(", ")
                ))
            })
            .collect();
        if lines.is_empty() {
            "no targets".to_string()
        } else {
            lines.join("; ")
        }
    };
    let (tb, th) = (targets(base, under_base), targets(head, under_head));
    if tb != th {
        out.push(reason(
            Code::A12,
            format!("target check under the base: {tb}; under the edited configuration: {th}"),
            vec![],
        ));
    }
    out
}

/// The names of the functions in a file on one side. `None` for a file with no function list
/// (decision 2), which also filters languages, and for a file that parsed only in part.
fn function_lister<'a>(
    base: &'a dyn Tree,
    head: &'a dyn Tree,
) -> impl Fn(Side, &str) -> Option<BTreeSet<String>> + 'a {
    move |side, path| {
        crate::lang::functions(path, b"")?;
        let t = match side {
            Side::Base => base,
            Side::Head => head,
        };
        if !t.entries().iter().any(|e| e.path == path) {
            return Some(BTreeSet::new());
        }
        let facts = crate::lang::extract(crate::lang::lang_of(path)?, &t.read(path).ok()?);
        (!facts.partial).then_some(facts.functions)
    }
}

fn assemble(o: &Options, run: &Runner, witnesses_run_here: bool) -> Report {
    let repo = o.repo.as_path();
    let e1 = |base: &str, head: &str, text: String| {
        error(o, base, head, vec![reason(Code::E1, text, vec![])])
    };

    // E1: both commits.
    let head = match change::resolve(repo, o.head.as_deref().unwrap_or("HEAD")) {
        Ok(h) => h,
        Err(e) => return e1("", "", format!("head: {e}")),
    };
    let base = match o.base.as_deref() {
        Some(b) => change::resolve(repo, b),
        None => default_base(repo, &head),
    }
    .map_err(|e| format!("base: {e}")); // error-advice: inner
    let base = match base {
        Ok(b) => b,
        Err(e) => return e1("", &head, e),
    };

    // E2: the head is the checked-out commit and the working tree is not clean.
    if change::resolve(repo, "HEAD").as_deref() == Ok(head.as_str()) {
        let dirty = match change::dirty_paths(repo) {
            Ok(d) => d,
            Err(e) => vec![format!("(the working tree could not be read: {e:#})")],
        };
        if !dirty.is_empty() {
            let shown: Vec<String> = dirty.iter().take(DIRTY_SHOWN).cloned().collect();
            let more = dirty.len() - shown.len();
            let tail = if more > 0 {
                format!(" and {more} more")
            } else {
                String::new()
            };
            let text = format!(
                "the working tree is not clean: {}{tail}; commit or remove the changes",
                shown.join(", ")
            );
            return error(o, &base, &head, vec![reason(Code::E2, text, shown)]);
        }
    }

    let read = || -> anyhow::Result<_> {
        Ok((
            change::changed_files(repo, &base, &head)?,
            tree::open_commit(repo, &base)?,
            tree::open_commit(repo, &head)?,
            change::last_commit(repo, &base, &head)?,
        ))
    };
    let (changed, base_tree, head_tree, last) = match read() {
        Ok(x) => x,
        Err(e) => return e1(&base, &head, format!("{e:#}")),
    };

    // E3: both controls must load.
    let load = |t: &dyn Tree, side: &str| {
        load_checked_control(t, None).map_err(|e| {
            // error-advice: inner
            reason(
                Code::E3,
                format!("the {side} control files are invalid: {e:#}"),
                vec![],
            )
        })
    };
    let (base_c, head_c) = match (load(&*base_tree, "base"), load(&*head_tree, "head")) {
        (Ok(b), Ok(h)) => (b, h),
        (b, h) => {
            let errs = [b.err(), h.err()].into_iter().flatten().collect();
            return error(o, &base, &head, errs);
        }
    };

    // Decision 8: authority.
    let touched: BTreeSet<&str> = changed
        .iter()
        .flat_map(|c| std::iter::once(c.path.as_str()).chain(c.old_path.as_deref()))
        .collect();
    let protected = |p: &str| base_c.is_protected(p) || head_c.is_protected(p);
    let edited = touched.iter().any(|p| is_control(p));
    // The spec outranks decision 8's wording here: only a config-only adoption is a bootstrap.
    // The base has no globs, so a path protected only by the head's own globs does not count.
    let bootstrap = edited
        && !base_tree.entries().iter().any(|e| is_control(&e.path))
        && touched.iter().all(|p| is_control(p));
    let effect = if edited { &head_c } else { &base_c };
    let approvers = if bootstrap {
        &head_c.approvers
    } else {
        &base_c.approvers
    };
    let (mut approved_by, mut approvals_ignored) = (Vec::<Approval>::new(), vec![]);
    for given in &o.approvals {
        match judge_approval(repo, given, approvers, bootstrap, &last) {
            Ok(a)
                if approved_by
                    .iter()
                    .any(|x| x.name.eq_ignore_ascii_case(&a.name)) => {}
            Ok(a) => approved_by.push(a),
            Err(why) => approvals_ignored.push((given.clone(), why)),
        }
    }
    let approved = !approved_by.is_empty();
    let same_commit = base == head;

    // A12: control files and protected paths that differ, then what the edit changes.
    let mut edits = vec![];
    for p in touched.iter().filter(|p| is_control(p)) {
        let text = format!("control file differs from the base: {p}");
        edits.push(reason(Code::A12, text, vec![p.to_string()]));
    }
    let protected_changed: Vec<&str> = touched
        .iter()
        .copied()
        .filter(|p| !is_control(p) && protected(p))
        .collect();
    for p in &protected_changed {
        let text = format!("protected path differs from the base: {p}");
        edits.push(reason(Code::A12, text, vec![p.to_string()]));
    }

    // Witness selection ("What the agent cannot choose", decision 14).
    let mut extra_notes = vec![];
    let mut witnesses = vec![];
    let defs_edited = witness_map(&base_c) != witness_map(&head_c);
    // Control paths count too: a witness script may be kept under `.pqc-anything/`.
    let source = match (
        defs_edited || touched.iter().any(|p| protected(p)),
        approved,
    ) {
        (false, _) => Some(&base_c),
        (true, true) => Some(&head_c),
        (true, false) => None,
    };
    // A change cannot switch to `touched` for its own verdict: both sides must say it.
    let touched_mode = [&base_c, &head_c]
        .iter()
        .all(|c| c.witnesses == WitnessMode::Touched);
    let relevant = touched.iter().any(|p| {
        base_c.asset_of(p).is_some()
            || head_c.asset_of(p).is_some()
            || is_manifest_or_lock(p)
            || is_build_file(p)
            || is_control(p)
            || protected(p)
    });
    let not_run = |c: &Control, why: &str| -> Vec<WitnessResult> {
        witness_map(c)
            .keys()
            .map(|a| WitnessResult::NotRun {
                asset: a.to_string(),
                why: why.to_string(),
            })
            .collect()
    };
    if o.witnesses && bootstrap {
        // A self-approval names its own approver: it never authorizes the change's commands.
        witnesses = not_run(&head_c, AT_BOOTSTRAP);
    } else if o.witnesses {
        match source {
            None => witnesses = not_run(&base_c, NOT_YET),
            Some(c) if same_commit || !touched_mode || relevant => {
                if !witness_map(c).is_empty() {
                    witnesses = run_witnesses(repo, &head, c, run, witnesses_run_here);
                }
            }
            Some(c) => {
                if !witness_map(c).is_empty() {
                    extra_notes.push(WITNESSES_SKIPPED.to_string());
                }
            }
        }
    }

    // Scans with the control in effect; with the base control too when it was edited.
    let as_of = o.as_of.as_str();
    let (base_scan, head_scan) = (
        scan(&*base_tree, effect, as_of),
        scan(&*head_tree, effect, as_of),
    );
    let under_base_scans = edited.then(|| {
        (
            scan(&*base_tree, &base_c, as_of),
            scan(&*head_tree, &base_c, as_of),
        )
    });
    if let Some((_, hb)) = &under_base_scans {
        edits.extend(control_edits(&base_c, &head_c, hb, &head_scan, as_of));
    }

    let renames = change::renames(&changed);
    let functions = function_lister(&*base_tree, &*head_tree);
    let pair = |b: &ScanResult, h: &ScanResult| {
        if same_commit {
            vec![] // nothing changed: no pairs
        } else {
            match_findings(&b.findings, &h.findings, &renames, &functions)
        }
    };
    let pairs = pair(&base_scan, &head_scan);

    let present = |c: &&ChangedFile| c.status != Status::Deleted;
    let mut changed_lines = BTreeMap::new();
    for c in changed.iter().filter(present) {
        let screened = head_scan
            .findings
            .iter()
            .any(|f| f.path == c.path && f.evidence == Evidence::Screened);
        if screened {
            match change::changed_lines(repo, &base, &head, &c.path) {
                Ok(l) => changed_lines.insert(c.path.clone(), l),
                Err(e) => return e1(&base, &head, format!("{e:#}")),
            };
        }
    }

    // Decision carried over from Task 6: the rule set is always the base's.
    let rules = match crate::rules::load_rules(&base_c.user_rules_yaml, &base_c.ontology) {
        Ok(r) => r,
        Err(e) => {
            let text = format!("the base rule files are invalid: {e:#}");
            return error(o, &base, &head, vec![reason(Code::E3, text, vec![])]);
        }
    };
    let expected = expectations(effect);
    let mut d = decide(&Facts {
        errors: vec![],
        pairs: &pairs,
        changed: &changed,
        changed_lines: &changed_lines,
        head_scan: &head_scan,
        head_tree: &*head_tree,
        witnesses: &witnesses,
        expected: &expected,
        same_commit,
        edits,
        control: effect,
        rules: &rules,
    });
    let under_base_config = under_base_scans.as_ref().map(|(bb, hb)| {
        decide(&Facts {
            errors: vec![],
            pairs: &pair(bb, hb),
            changed: &changed,
            changed_lines: &changed_lines,
            head_scan: hb,
            head_tree: &*head_tree,
            witnesses: &witnesses,
            expected: &expectations(&base_c),
            same_commit,
            edits: vec![],
            control: &base_c,
            rules: &rules,
        })
    });
    // Approval turns `ask` into `allow`, never `deny` or `error`.
    // At bootstrap the approver is named by the change itself: it may approve only A12.
    let approvable = !bootstrap || d.reasons.iter().all(|r| r.code == Code::A12);
    if d.verdict == Verdict::Ask && approved && approvable {
        d.verdict = Verdict::Allow;
    }
    d.notes.extend(extra_notes);
    if d.verdict == Verdict::Ask && approvers.is_empty() && !base_c.present && !bootstrap {
        d.notes.push(NO_APPROVERS.to_string());
    }

    let mut debt_by_tier = BTreeMap::new();
    for t in head_scan
        .findings
        .iter()
        .filter(|f| f.kind == Kind::LegacyUse && f.path_class == crate::model::PathClass::Product)
        .filter_map(|f| f.tier)
    {
        *debt_by_tier.entry(t).or_insert(0) += 1;
    }
    let waivers_applied: BTreeSet<String> = head_scan
        .findings
        .iter()
        .filter(|f| f.labels.contains(&Label::Waived))
        .filter_map(|f| effect.waiver_for(&f.path, f.algorithm.as_deref()?, as_of))
        .map(|w| {
            format!(
                "{} {} (owner {}, expires {})",
                w.path, w.algorithm, w.owner, w.expires
            )
        })
        .collect();
    let screened_only_changed = changed
        .iter()
        .filter(present)
        .filter(|c| head_scan.screened_only.contains(&c.path))
        .map(|c| c.path.clone())
        .collect();

    let compared = witnesses
        .iter()
        .filter_map(|w| match w {
            WitnessResult::Read {
                asset, readings, ..
            } => {
                let want = |d: &Dimension| {
                    let w = expected.get(asset).and_then(|m| m.get(d));
                    (d.clone(), w.cloned().unwrap_or(Posture::Classical))
                };
                Some((asset.clone(), readings.keys().map(want).collect()))
            }
            _ => None,
        })
        .collect();
    Report {
        verdict: d.verdict,
        exit: d.verdict.exit(),
        base,
        head,
        last_commit: last,
        as_of: o.as_of.clone(),
        bootstrap,
        approved_by,
        approvals_ignored,
        reasons: d.reasons,
        notices: d.notices,
        notes: d.notes,
        debt_by_tier,
        witnesses,
        expected: compared,
        waivers_applied: waivers_applied.into_iter().collect(),
        screened_only_changed,
        not_assessed: head_scan.not_assessed,
        under_base_config,
        pairs,
    }
}

/// The label `check` puts on every answer.
pub const PARTIAL: &str = "partial: no witness ran; only gate gives a verdict";

#[derive(Debug, Clone, Serialize)]
pub struct CheckReport {
    pub id: String,
    pub state: &'static str,
    pub base: String,
    pub reasons: Vec<Reason>,
    pub partial: &'static str,
}

/// `check`: the state of one finding in the working tree against the merge base with the default
/// branch, judged under the base control, with no witness. Writes nothing. A finding whose id is
/// in neither scan is an error. A rename of a file git has not yet seen (untracked) reads as
/// `gone` and `new`.
pub fn check(repo: &Path, id: &str, as_of: &str) -> anyhow::Result<CheckReport> {
    let head = change::resolve(repo, "HEAD").map_err(anyhow::Error::msg)?;
    let base = default_base(repo, &head).map_err(anyhow::Error::msg)?;
    let (base_tree, work_tree) = (tree::open_commit(repo, &base)?, tree::open_dir(repo)?);
    let control = load_checked_control(&*base_tree, None)?;
    let has = |p: &Pair, head_side: bool| {
        let f = if head_side { &p.head } else { &p.base };
        f.as_ref().is_some_and(|f| f.id == id)
    };
    let (mine, d) = check_steps(
        &*base_tree,
        &*work_tree,
        &control,
        as_of,
        change::changed_files_worktree(repo, &base)?,
        &|p| has(p, true) || has(p, false),
        &|old, path| change::changed_lines_worktree(repo, &base, old, path),
    )?;
    let Some(first) = mine.iter().find(|p| has(p, true)).or(mine.first()) else {
        anyhow::bail!(
            "no finding with id {} in the working tree or at the merge base {}; run `pqc-anything scan` to list the ids",
            crate::report::text::escape(id),
            base.chars().take(12).collect::<String>()
        );
    };
    let state = if first.reclassified && first.state == matching::State::Same {
        "reclassified"
    } else {
        matching::word(first)
    };
    Ok(CheckReport {
        id: id.to_string(),
        state,
        base,
        reasons: d.reasons,
        partial: PARTIAL,
    })
}

/// Changed lines of one file on the head side: (old path of a rename, path).
type LinesOf<'a> = dyn Fn(Option<&str>, &str) -> anyhow::Result<Vec<(u32, u32)>> + 'a;

/// The steps of `check` once the trees are loaded: both scans under `control`, the pairs, then
/// the decision on the pairs `keep` keeps and on the changed files those pairs touch.
fn check_steps(
    base_tree: &dyn Tree,
    head_tree: &dyn Tree,
    control: &Control,
    as_of: &str,
    changed: Vec<ChangedFile>,
    keep: &dyn Fn(&Pair) -> bool,
    lines_of: &LinesOf,
) -> anyhow::Result<(Vec<Pair>, Decision)> {
    let (base_scan, head_scan) = (
        scan(base_tree, control, as_of),
        scan(head_tree, control, as_of),
    );
    let pairs = match_findings(
        &base_scan.findings,
        &head_scan.findings,
        &change::renames(&changed),
        &function_lister(base_tree, head_tree),
    );
    let kept: Vec<Pair> = pairs.into_iter().filter(|p| keep(p)).collect();
    // Only the files of these pairs count, and only their screened hits can sit on a changed line.
    let paths: BTreeSet<&str> = kept
        .iter()
        .flat_map(|p| p.base.iter().chain(&p.head))
        .map(|f| f.path.as_str())
        .collect();
    let changed: Vec<ChangedFile> = changed
        .into_iter()
        .filter(|c| paths.contains(c.path.as_str()))
        .collect();
    let mut changed_lines = BTreeMap::new();
    for h in kept.iter().filter_map(|p| p.head.as_ref()) {
        if h.evidence == Evidence::Screened && !changed_lines.contains_key(&h.path) {
            let old = changed
                .iter()
                .find(|c| c.path == h.path)
                .and_then(|c| c.old_path.as_deref());
            changed_lines.insert(h.path.clone(), lines_of(old, &h.path)?);
        }
    }
    let rules = crate::rules::load_rules(&control.user_rules_yaml, &control.ontology)?;
    let d = decide(&Facts {
        errors: vec![],
        pairs: &kept,
        changed: &changed,
        changed_lines: &changed_lines,
        head_scan: &head_scan,
        head_tree,
        witnesses: &[],
        expected: &expectations(control),
        same_commit: false,
        edits: vec![],
        control,
        rules: &rules,
    });
    Ok((kept, d))
}

/// `check` on two trees, for `fix` (Plan 7, decision 6): every pair and the decision on all of
/// them, with no git, no witness and no renames. The trees are compared byte for byte.
pub fn check_trees(
    base: &dyn Tree,
    head: &dyn Tree,
    control: &Control,
    as_of: &str,
) -> anyhow::Result<(Vec<Pair>, Decision)> {
    let lines_of = |_: Option<&str>, path: &str| {
        // A path a tree does not list is empty on that side; a listed file that fails to read is
        // an error, never an empty file.
        let read = |t: &dyn Tree| match t.entries().iter().any(|e| e.path == path) {
            true => t.read(path).map_err(|e| {
                anyhow::anyhow!(
                    "cannot read {}: {}", // error-advice: inner
                    crate::report::text::escape(path),
                    crate::tree::read_error(&e)
                )
            }),
            false => Ok(vec![]),
        };
        Ok(lines_changed(&read(base)?, &read(head)?))
    };
    let changed = tree_changes(base, head);
    check_steps(base, head, control, as_of, changed, &|_| true, &lines_of)
}

/// The files that differ between two trees, with git's modes for the kinds a tree can tell.
fn tree_changes(base: &dyn Tree, head: &dyn Tree) -> Vec<ChangedFile> {
    use crate::tree::{Entry, EntryKind};
    let mode = |e: &Entry| {
        match e.kind {
            EntryKind::Submodule => "160000",
            EntryKind::LinkInside | EntryKind::LinkOutside => "120000",
            _ => "100644",
        }
        .to_string()
    };
    let at = |t: &'_ dyn Tree, p: &str| t.entries().iter().find(|e| e.path == p).cloned();
    let paths: BTreeSet<String> = base
        .entries()
        .iter()
        .chain(head.entries())
        .map(|e| e.path.clone())
        .collect();
    let mut out = vec![];
    for p in paths {
        let (b, h) = (at(base, &p), at(head, &p));
        let status = match (&b, &h) {
            (Some(_), None) => Status::Deleted,
            (None, Some(_)) => Status::Added,
            (Some(x), Some(y)) if mode(x) != mode(y) => Status::TypeChanged,
            (Some(x), Some(y)) if x.size != y.size || base.read(&p).ok() != head.read(&p).ok() => {
                Status::Modified
            }
            _ => continue,
        };
        out.push(ChangedFile {
            path: p,
            old_path: None,
            status,
            old_mode: b.as_ref().map(mode),
            new_mode: h.as_ref().map(mode),
        });
    }
    out
}

/// The head lines that differ from the base, as one inclusive range between the common first
/// and last lines. shortcut: exact for one edited region (a codemod's one insertion); two regions
/// far apart also mark the lines between them, upgrade to a real line diff if a caller needs that.
fn lines_changed(before: &[u8], after: &[u8]) -> Vec<(u32, u32)> {
    let (b, a): (Vec<&[u8]>, Vec<&[u8]>) = (
        before.split_inclusive(|&c| c == b'\n').collect(),
        after.split_inclusive(|&c| c == b'\n').collect(),
    );
    let first = b.iter().zip(&a).take_while(|(x, y)| x == y).count();
    let last = b[first..]
        .iter()
        .rev()
        .zip(a[first..].iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    if first + last >= a.len() {
        return vec![];
    }
    vec![(first as u32 + 1, (a.len() - last) as u32)]
}

#[cfg(test)]
mod tests {
    use super::{is_control, lines_changed};

    #[test]
    fn changed_lines_of_an_insertion_a_deletion_and_a_new_file() {
        assert_eq!(lines_changed(b"a\nb\nc\n", b"a\nx\nb\nc\n"), [(2, 2)]);
        assert_eq!(lines_changed(b"a\nb\n", b"a X\nb\n"), [(1, 1)]);
        assert_eq!(lines_changed(b"a\nb\nc", b"a\nc"), []);
        assert_eq!(lines_changed(b"", b"a\nb"), [(1, 2)]);
        assert_eq!(lines_changed(b"a\n", b"a\n"), []);
    }

    #[test]
    fn a_dot_or_dot_dot_component_is_not_a_control_path() {
        assert!(is_control(".pqc-anything/config.yaml"));
        assert!(is_control(".pqc-anything/rules/mine.yaml"));
        assert!(!is_control(".pqc-anything/../src/x"));
        assert!(!is_control(".pqc-anything/./config.yaml"));
        assert!(!is_control(".pqc-anything-evil/x"));
    }
}
