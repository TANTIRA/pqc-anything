//! `fix`: one deterministic, additive edit for one finding (Plan 7).

pub mod codemods;
pub mod diff;
pub mod judge;

use crate::config::{Control, is_loaded_control};
use crate::gate::check_trees;
use crate::gate::matching::State;
use crate::gate::rules::Verdict;
use crate::model::{Finding, PathClass};
use crate::ontology::HybridSetting;
use crate::plan::{Eligibility, plan};
use crate::report::cbom::check_output_target;
use crate::report::text::{escape, shown_path};
use crate::rules::load_rules;
use crate::scan::scan;
use crate::tree::{Tree, overlay};
use anyhow::{anyhow, bail};
use codemods::{Codemod, Context, Edit, apply, codemod_for, group_for, warning};
use serde::Serialize;
use std::io::Write;
use std::path::{Path, PathBuf};

pub const PARTIAL: &str = "partial: no witness ran; only gate gives a verdict";
const GATE_ASKS: &str =
    "the finding is removed by this fix: gate still asks a human to approve a removed capability";
const GATE_ASKS_LIBRARY: &str = "the tool names no library for the new PQC use in source: gate still asks a human to approve it";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum FixState {
    Changed,
    NothingToFix,
    Rejected,
}

#[derive(Debug, Clone, Serialize)]
pub struct FixReport {
    pub id: String,
    pub path: String,
    pub line: u32,
    pub codemod: Codemod,
    pub state: FixState,
    pub adds: Option<String>,
    /// Empty unless `Changed`.
    pub patch: String,
    /// The rejection lines, or why there is nothing to fix. Raw text: the printer escapes.
    pub reasons: Vec<String>,
    pub warnings: Vec<String>,
    /// The judgment's verdict when `Changed`: `allow`, or `ask` for a reason the judgment excused.
    pub verdict: Option<Verdict>,
    pub written: Option<String>,
    pub partial: &'static str,
}

impl FixReport {
    pub fn exit(&self) -> u8 {
        match self.state {
            FixState::Changed | FixState::NothingToFix => 0,
            FixState::Rejected => 1,
        }
    }
}

/// Where an accepted fix goes (decision 8).
#[derive(Debug, Clone)]
pub enum Target {
    Patch,
    File(PathBuf),
    WorkingTree,
}

pub type EditFn<'a> = &'a dyn Fn(Codemod, &Finding, &str, &Context) -> Result<Option<Edit>, String>;

/// `root` is the directory `tree` reads. Err is exit 3.
pub fn fix(
    root: &Path,
    tree: &dyn Tree,
    control: &Control,
    id: &str,
    as_of: &str,
    target: &Target,
) -> anyhow::Result<FixReport> {
    fix_with(root, tree, control, id, as_of, target, &codemods::edit)
}

/// `fix` with another edit function; the exit test passes a hostile one.
#[doc(hidden)]
pub fn fix_with(
    root: &Path,
    tree: &dyn Tree,
    control: &Control,
    id: &str,
    as_of: &str,
    target: &Target,
    edit: EditFn,
) -> anyhow::Result<FixReport> {
    let out = match target {
        Target::File(file) => Some(check_output_target(root, file, "--out")?),
        _ => None,
    };
    let r = scan(tree, control, as_of);
    let f = r.findings.iter().find(|f| f.id == id).ok_or_else(|| {
        anyhow!(
            "unknown id {}; run `pqc-anything scan` to list the ids",
            escape(id)
        )
    })?;
    let p = escape(&f.path);
    let Some(c) = codemod_for(f) else {
        bail!(
            "no codemod for rule {}; run `pqc-anything plan {}` for what to do",
            escape(&f.rule),
            escape(id)
        );
    };
    let rules = load_rules(&control.user_rules_yaml, &control.ontology)?;
    let advice = plan(f, control, &rules);
    match advice.eligibility {
        Eligibility::Agent | Eligibility::AgentSideBySide => {}
        Eligibility::NeedsClassification => {
            bail!(
                "{p}: no asset claims this path; declare the asset in .pqc-anything/config.yaml first"
            )
        }
        _ => bail!(
            "{p}: plan says an agent may not change it; follow `pqc-anything plan {}`",
            escape(id)
        ),
    }
    match control.path_class(&f.path) {
        PathClass::Product => {}
        PathClass::Vendor => bail!("{p}: a vendor path comes from upstream; fix it there"),
        _ => bail!(
            "{p}: not a product path, so not debt to fix; leave it, or class it under `paths` in config.yaml"
        ),
    }
    if control.is_protected(&f.path) {
        bail!("{p}: matches a `protected` glob; a human changes it");
    }
    if is_loaded_control(&f.path) {
        bail!("{p}: a control file, which fix never edits; edit it by hand");
    }
    check_path(root, &f.path)?;
    let before = tree.read(&f.path).map_err(|e| cannot_read(&p, &e))?;
    let text = std::str::from_utf8(&before)
        .map_err(|_| anyhow!("{p}: the file is not UTF-8; edit it by hand"))?;
    let asset = f
        .asset
        .as_deref()
        .and_then(|n| control.assets.iter().find(|a| a.name == n));
    let cx = Context {
        scan: &r,
        ont: &control.ontology,
        min_category: control.min_category_for(asset),
    };
    let mut report = FixReport {
        id: f.id.clone(),
        path: f.path.clone(),
        line: f.line,
        codemod: c,
        state: FixState::NothingToFix,
        adds: None,
        patch: String::new(),
        reasons: vec![],
        warnings: vec![],
        verdict: None,
        written: None,
        partial: PARTIAL,
    };
    // The shipped codemod's own edit decides, whatever edit function was passed.
    let own = codemods::edit(c, f, text, &cx);
    // Decision 2 leaves the hybrid setting to the judgment; under `ask` a human adds a hybrid
    // group. A list that needs nothing is not an addition; a codemod that refuses would still
    // add the group its policy picks, so the human's decision comes first.
    let adds = match &own {
        Ok(Some(o)) => o.adds.as_deref(),
        Ok(None) => None,
        Err(_) => group_for(c, cx.ont, cx.min_category).map(|(_, name)| name),
    };
    if let Some(name) = adds
        && cx.ont.algorithm(name).is_some_and(|a| a.hybrid)
        && control.policy.hybrid == HybridSetting::Ask
    {
        report.state = FixState::Rejected;
        report.adds = Some(name.to_string());
        report.reasons.push(format!(
            "hybrid group {name}: the policy's hybrid setting is ask, so a human decides whether the list offers it"
        ));
        return Ok(report);
    }
    let refused = |why: String| anyhow!("{p}: {}", escape(&why)); // error-advice: inner
    let Some(e) = edit(c, f, text, &cx).map_err(refused)? else {
        report.reasons.push(already_offers(f, control));
        return Ok(report);
    };
    if !text.is_char_boundary(e.at) {
        bail!(
            "{p}: the edit's offset {} is outside the file or inside a character; this is a bug, report it as SECURITY.md says",
            e.at
        );
    }
    let after = apply(text, &e);
    let head = overlay(tree, &f.path, after.clone().into_bytes());
    let (pairs, decision) = check_trees(tree, &head, control, as_of)?;
    let expected = judge::Expected {
        target: &f.id,
        state: if c == Codemod::NginxProtocols {
            State::Gone
        } else {
            State::Raised
        },
        path: &f.path,
        adds: e.adds.as_deref(),
    };
    report.adds = e.adds.clone();
    let mut lines: Vec<String> = not_the_codemods(c, &own, &e).into_iter().collect();
    lines.extend(
        judge::accept(&expected, &pairs, &decision)
            .err()
            .into_iter()
            .flatten(),
    );
    if !lines.is_empty() {
        report.state = FixState::Rejected;
        report.reasons = lines;
        return Ok(report);
    }
    report.state = FixState::Changed;
    report.verdict = Some(decision.verdict);
    report.warnings.extend(warning(c).map(str::to_string));
    if expected.state == State::Gone {
        report.warnings.push(GATE_ASKS.to_string());
    } else if decision.verdict != Verdict::Allow {
        report.warnings.push(GATE_ASKS_LIBRARY.to_string());
    }
    report.patch = diff::unified(&f.path, text, &after);
    match (target, out) {
        (Target::File(_), Some(out)) => {
            std::fs::write(&out, &report.patch).map_err(|e| {
                anyhow!(
                    "cannot write {}: {e}; check that you can write there",
                    shown_path(&out)
                )
            })?;
            report.written = Some(out.display().to_string());
        }
        (Target::WorkingTree, _) => {
            write_checked(root, &f.path, &before, after.as_bytes())?;
            report.written = Some(f.path.clone());
        }
        _ => {}
    }
    Ok(report)
}

/// `None` when `e` is the edit the shipped codemod `c` makes for `f` in `text`: the same offset,
/// text and group. So the codemod's own placement is the only one accepted, whatever function
/// made `e`. Otherwise the rejection line.
fn not_the_codemods(c: Codemod, own: &Result<Option<Edit>, String>, e: &Edit) -> Option<String> {
    (own.as_ref().ok().and_then(Option::as_ref) != Some(e)).then(|| {
        format!(
            "the edit is not the one {} makes: it inserts {:?} at byte {}",
            serde_json::json!(c).as_str().unwrap_or_default(),
            e.insert,
            e.at
        )
    })
}

/// "nothing to fix: the list already offers <group>", with the first PQC name of the list.
fn already_offers(f: &Finding, control: &Control) -> String {
    let source = f.capability_source.as_deref().unwrap_or("");
    let group = source
        .split([':', ',', ' ', '\t'])
        .map(|w| w.trim_matches(['"', '\'']))
        .find(|w| {
            control
                .ontology
                .algorithm(w)
                .is_some_and(|a| !a.quantum_vulnerable && a.category.is_some())
        })
        .unwrap_or("a post-quantum group");
    format!("nothing to fix: the list already offers {group}")
}

/// Decisions 7 and 8: the patch must be able to name the path, and no component from the root
/// to the file may be a symbolic link.
pub fn check_path(root: &Path, path: &str) -> anyhow::Result<()> {
    if path.chars().any(|c| c.is_control() || c == '"') {
        bail!(
            "{}: the path holds a control character or a quote, which a patch cannot name; edit the file by hand",
            escape(path)
        );
    }
    let mut at = root.to_path_buf();
    for part in path.split('/') {
        at.push(part);
        let m = std::fs::symlink_metadata(&at).map_err(|e| cannot_read(&escape(path), &e))?;
        if m.is_symlink() {
            bail!(
                "{}: a symbolic link lies between the root and the file, and fix never writes through one; edit the file by hand",
                escape(path)
            );
        }
    }
    Ok(())
}

/// Decision 9: write `after` over `root/path` only if the file still holds `before`. A new file
/// beside it, with the old permissions, is renamed over it, so no reader sees half a file.
pub fn write_checked(root: &Path, path: &str, before: &[u8], after: &[u8]) -> anyhow::Result<()> {
    let file = root.join(path);
    let p = escape(path);
    let now = std::fs::read(&file).map_err(|e| cannot_read(&p, &e))?;
    if now != before {
        bail!("{p} changed since it was read; run fix again");
    }
    let name = file.file_name().ok_or_else(|| {
        anyhow!("{p}: not a file name; this is a bug, report it as SECURITY.md says")
    })?;
    let tmp = file.with_file_name(format!(".{}.pqc-anything-fix", name.to_string_lossy()));
    let perms = std::fs::metadata(&file)?.permissions();
    let mut w = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| {
            let t = shown_path(tmp.strip_prefix(root).unwrap_or(&tmp));
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                anyhow!("cannot create {t}: it exists; remove it if an earlier fix left it")
            } else {
                anyhow!("cannot create {t}: {e}; check that you can write in that directory")
            }
        })?;
    let done = w
        .write_all(after)
        .and_then(|_| w.sync_all())
        .and_then(|_| std::fs::set_permissions(&tmp, perms))
        .and_then(|_| std::fs::rename(&tmp, &file));
    if done.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    done.map_err(|e| anyhow!("cannot write {p}: {e}; check that you can write the file"))
}

fn cannot_read(p: &str, e: &std::io::Error) -> anyhow::Error {
    anyhow!("cannot read {p}: {}", crate::tree::read_error(e)) // error-advice: inner
}
