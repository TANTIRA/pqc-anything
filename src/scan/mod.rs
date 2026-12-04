//! Turning facts into findings.
pub mod cert;
pub mod chooses_in;
pub mod config_packs;
pub mod deps;
pub mod groups;
pub mod k8s;
pub mod screen;
pub mod source;
pub mod stack;
pub mod terraform;

use crate::classify::{RELEASE_OBSERVERS, classify};
use crate::config::{Control, Counterparty, Exposure, matches_any};
use crate::lang::{Arg, SourceFacts, UseKind, extract, lang_of};
use crate::model::{
    CapabilityValue, Dimension, Finding, KeySize, Kind, PathClass, Posture, Primitive, finding_id,
};
use crate::record::{RecordState, add_transitional_labels, in_scope, observable, recorded, state};
use crate::rules::{Lang, load_rules};
use crate::tree::{EntryKind, SIZE_CAP, Tree};
use serde::Serialize;
use std::collections::{BTreeSet, HashMap, HashSet};

/// What was read from one file or tree: the findings that were understood, and one short fixed
/// text for each thing that was not (the certificate reader: "<kind> N: <reason>"; the stack
/// reader: "<path>: <reason>"). Never parser output or file content.
pub struct Outcome {
    pub findings: Vec<Finding>,
    pub unreadable: Vec<String>,
}

/// Something the scan could not assess, the paths it concerns, and the input that would close it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NotAssessed {
    pub what: String,
    pub paths: Vec<String>,
    pub closes_with: String,
    /// The paths have rules but could not be read (gate rule A9). Not part of the JSON output.
    #[serde(skip)]
    pub unreadable: bool,
}

/// The `product` files of an asset that name an algorithm of one primitive, `chooses_in` aside.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AgilityRow {
    pub asset: String,
    pub primitive: Primitive,
    pub files: Vec<String>,
    pub scattered: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AssetState {
    pub asset: String,
    pub posture: Posture,
    pub state: RecordState,
    /// No finding that keeps the asset in scope can be seen by a witness or probe of this release.
    pub not_observable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Stages {
    pub stage1_unclassified: usize,
    pub stage2: Vec<AssetState>,
    pub stage3: Vec<AssetState>,
    pub stage4_scattered: Vec<String>,
    pub stage4_unknown: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScanResult {
    pub as_of: String,
    pub findings: Vec<Finding>,
    pub not_assessed: Vec<NotAssessed>,
    pub screened_only: Vec<String>,
    pub agility: Vec<AgilityRow>,
    pub stages: Stages,
}

/// Languages with no syntax rules, by file extension: their files are only screened.
const SCREENED_LANGS: &[(&str, &str)] = &[
    ("kt", "Kotlin"),
    ("rb", "Ruby"),
    ("php", "PHP"),
    ("swift", "Swift"),
    ("scala", "Scala"),
];

const MANIFESTS: &[&str] = &["go.mod", "Cargo.toml", "package.json", "pyproject.toml"];

const PRIMITIVES: [Primitive; 6] = [
    Primitive::KeyEstablishment,
    Primitive::PublicKeyEncryption,
    Primitive::Signature,
    Primitive::SymmetricCipher,
    Primitive::Hash,
    Primitive::Protocol,
];

/// The not-assessed text of a binary file that was not read; the gate keys rule A9 on it.
pub const BINARY_NOT_READ: &str = "binary file: not read";

const BY_HAND: &str = "a review by hand, or a witness or probe that observes the running service";

/// The global usings of every `.cs` and `.csproj` file in the tree, first seen first.
fn csharp_global_usings(tree: &dyn Tree) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    for e in tree.entries() {
        let p = e.path.as_str();
        if !(p.ends_with(".cs") || p.ends_with(".csproj"))
            || e.size > SIZE_CAP
            || !matches!(e.kind, EntryKind::File | EntryKind::LinkInside)
        {
            continue;
        }
        let Ok(bytes) = tree.read(p) else { continue };
        for n in crate::lang::csharp::global_usings(p, &String::from_utf8_lossy(&bytes)) {
            if !out.contains(&n) {
                out.push(n);
            }
        }
    }
    out
}

/// Adds `path` to the entry `what`, which is made on first use.
fn note(list: &mut Vec<NotAssessed>, what: impl Into<String>, path: &str, closes_with: &str) {
    note_as(list, what, path, closes_with, false);
}

/// `note` for a file that has rules and could not be read (too large, not read, partly parsed,
/// not parsed): the gate asks a human about a change to it (A9).
fn note_unreadable(
    list: &mut Vec<NotAssessed>,
    what: impl Into<String>,
    path: &str,
    closes_with: &str,
) {
    note_as(list, what, path, closes_with, true);
}

fn note_as(
    list: &mut Vec<NotAssessed>,
    what: impl Into<String>,
    path: &str,
    closes_with: &str,
    unreadable: bool,
) {
    let what = what.into();
    match list.iter_mut().find(|n| n.what == what) {
        Some(n) => {
            n.unreadable |= unreadable;
            if !n.paths.iter().any(|p| p == path) {
                n.paths.push(path.to_string());
            }
        }
        None => list.push(NotAssessed {
            what,
            paths: vec![path.to_string()],
            closes_with: closes_with.to_string(),
            unreadable,
        }),
    }
}

/// A finding read from an import or a type reference that repeats one already kept (same rule,
/// function and matched text) is the same finding. Repeated calls stay apart: ordinals tell them.
fn merge_repeats(found: Vec<Finding>, facts: &SourceFacts) -> Vec<Finding> {
    let mut out: Vec<Finding> = vec![];
    for f in found {
        let call = facts
            .uses
            .iter()
            .any(|u| u.kind == UseKind::Call && u.line == f.line && u.canonical == f.matched);
        let repeat = !call
            && out
                .iter()
                .any(|g| g.rule == f.rule && g.function == f.function && g.matched == f.matched);
        if !repeat {
            out.push(f);
        }
    }
    out
}

/// The literals of group lists that `source_group_findings` read: the screen must not report
/// their names again as uses.
fn group_literals(lang: Lang, facts: &SourceFacts) -> Vec<usize> {
    let mut out = vec![];
    for (i, u) in facts.uses.iter().enumerate() {
        match lang {
            Lang::JavaScript | Lang::TypeScript
                if groups::NODE_TLS_CALLS.contains(&u.symbol.as_str()) =>
            {
                let curves = u.args.iter().flat_map(|a| match a {
                    Arg::Obj(kv) => kv.as_slice(),
                    _ => &[],
                });
                for (_, v) in curves.filter(|(k, _)| k == "ecdhCurve") {
                    let Arg::Str(v) = v else { continue };
                    // shortcut: a literal inside an object argument has no `in_use`, so the value
                    // claims the first equal literal at or after the call in the same function;
                    // give object values their call in the extractor if this ever misses.
                    let hit = facts.strings.iter().enumerate().position(|(n, s)| {
                        s.in_use.is_none()
                            && s.value == *v
                            && s.line >= u.line
                            && s.function == u.function
                            && !out.contains(&n)
                    });
                    out.extend(hit);
                }
            }
            Lang::C | Lang::Cpp if groups::C_GROUP_CALLS.contains(&u.symbol.as_str()) => {
                out.extend((0..facts.strings.len()).filter(|&n| facts.strings[n].in_use == Some(i)))
            }
            Lang::Python if u.symbol.ends_with(".set_ecdh_curve") => {
                out.extend((0..facts.strings.len()).filter(|&n| facts.strings[n].in_use == Some(i)))
            }
            _ => {}
        }
    }
    out
}

/// The key size an algorithm name states, as in `AES-128`; only for symmetric ciphers.
fn named_key_size(primitive: &Primitive, name: &str) -> Option<KeySize> {
    let bits = name.rsplit('-').next()?.parse().ok()?;
    (*primitive == Primitive::SymmetricCipher).then_some(KeySize::Bits(bits))
}

/// The control files of `tree`, or of the `config` file kept outside it. A rule file that does
/// not load is an error here, before any output. The CLI and the MCP tool both start here.
pub fn load_checked_control(
    tree: &dyn Tree,
    config: Option<&std::path::Path>,
) -> anyhow::Result<Control> {
    let control = crate::config::load_control(tree, config)?;
    load_rules(&control.user_rules_yaml, &control.ontology)?;
    Ok(control)
}

pub fn scan(tree: &dyn Tree, control: &Control, as_of: &str) -> ScanResult {
    let ont = &control.ontology;
    let policy = &control.policy;
    let mut na: Vec<NotAssessed> = vec![];
    #[expect(
        clippy::expect_used,
        reason = "the embedded rules are compiled in and loaded by the rule tests"
    )]
    let rules = match load_rules(&control.user_rules_yaml, ont) {
        Ok(r) => r,
        Err(e) => {
            note(
                &mut na,
                format!("rule files not loaded: {e:#}"),
                ".pqc-anything/rules",
                "rule files that load",
            );
            load_rules(&[], ont).expect("the embedded rules load")
        }
    };
    let (mut findings, mut screened_only, mut deps) = (vec![], vec![], vec![]);
    // Files read by a rule (steps 3 to 7): a `doc` glob does not make their findings docs.
    let mut ruled: HashSet<String> = HashSet::new();
    let mut go_tls = false;
    let cs_globals = csharp_global_usings(tree);
    for e in tree.entries() {
        let p = e.path.as_str();
        if crate::config::is_loaded_control(p) {
            continue; // control files: `load_control` reads them, nothing scans them
        }
        match e.kind {
            EntryKind::LinkOutside => {
                note(
                    &mut na,
                    "link to a path outside the root: not followed",
                    p,
                    "a scan of the link's target as its own tree",
                );
                continue;
            }
            EntryKind::Submodule => {
                note(
                    &mut na,
                    "submodule: not read",
                    p,
                    "a scan of the submodule as its own tree",
                );
                continue;
            }
            EntryKind::File | EntryKind::LinkInside | EntryKind::Unreadable => {}
        }
        let store = cert::is_key_store(p);
        let kind = |w: &str| {
            if store {
                format!("key store, {w}")
            } else {
                w.to_string()
            }
        };
        let large = "too large (over the 1 MiB size cap): not read";
        let large_close = "a review by hand, or a smaller file";
        if e.size > SIZE_CAP {
            note_unreadable(&mut na, kind(large), p, large_close);
            continue;
        }
        let bytes = match tree.read(p) {
            Ok(b) => b,
            Err(err) => {
                note_unreadable(
                    &mut na,
                    format!("not read: {err}"),
                    p,
                    "a regular file with a UTF-8 name inside the root",
                );
                continue;
            }
        };
        if bytes.len() as u64 > SIZE_CAP {
            note_unreadable(&mut na, kind(large), p, large_close);
            continue;
        }
        let in_asset_min = control.min_category_for(control.asset_of(p));
        // Before the binary check: a DER certificate is binary and still read.
        if !store && cert::is_cert_or_key(p, &bytes) {
            let out = cert::cert_findings(p, &bytes, ont);
            for u in out.unreadable {
                note_unreadable(
                    &mut na,
                    format!("certificate or key: {u}"),
                    p,
                    "a certificate or public key in PEM or DER form",
                );
            }
            findings.extend(out.findings);
            ruled.insert(p.to_string());
            continue;
        }
        let Some(text) = screen::decode(&bytes) else {
            let close = if store {
                "its certificates exported as PEM files"
            } else {
                BY_HAND
            };
            note_unreadable(&mut na, kind(BINARY_NOT_READ), p, close);
            continue;
        };
        let name = p.rsplit('/').next().unwrap_or(p);
        if control.assets.iter().any(|a| matches_any(&a.chooses_in, p)) {
            let out = chooses_in::chooses_in_findings(p, &text, ont);
            for u in out.unreadable {
                note_unreadable(
                    &mut na,
                    format!("chooses_in file: {u}"),
                    p,
                    "a chooses_in file in YAML, JSON, TOML or .env form that parses",
                );
            }
            findings.extend(out.findings);
        } else if screen::is_manifest_or_lock(p) {
            let manifest = MANIFESTS.contains(&name) || name.starts_with("requirements");
            if !manifest {
                note(
                    &mut na,
                    "lock or workspace file: its dependencies are not read",
                    p,
                    "the direct dependency named in a manifest",
                );
            } else {
                match deps::direct_dependencies(p, &text) {
                    Ok(d) => deps.extend(d),
                    Err(why) => note_unreadable(
                        &mut na,
                        format!("manifest: {why}"),
                        p,
                        "a manifest that parses",
                    ),
                }
            }
        } else if matches!(p.rsplit_once('.'), Some((_, "yaml" | "yml")))
            && k8s::is_kubernetes(&text)
        {
            let out = k8s::k8s_findings(p, &text, ont, policy, in_asset_min);
            for u in out.unreadable {
                note(
                    &mut na,
                    format!("Kubernetes file: {u}"),
                    p,
                    "a document that parses, with values its API reference documents",
                );
            }
            findings.extend(out.findings);
        } else if p.ends_with(".tf") {
            let out = terraform::terraform_findings(p, &text, ont);
            for u in out.unreadable {
                note(
                    &mut na,
                    format!("Terraform file: {u}"),
                    p,
                    "a string literal with a value the AWS documentation lists",
                );
            }
            findings.extend(out.findings);
        } else if config_packs::is_nginx(p) || config_packs::is_sshd(p) {
            let (pack, out) = if config_packs::is_nginx(p) {
                let out = config_packs::nginx_findings(p, &text, ont, policy, in_asset_min);
                ("nginx", out)
            } else {
                let out = config_packs::sshd_findings(p, &text, ont, policy, in_asset_min);
                ("sshd", out)
            };
            for u in out.unreadable {
                note_unreadable(
                    &mut na,
                    format!("{pack} file: {u}"),
                    p,
                    &format!("the included file in the tree under an {pack} file name"),
                );
            }
            findings.extend(out.findings);
        } else if let Some(lang) = lang_of(p) {
            let facts = match lang {
                Lang::CSharp => crate::lang::csharp::extract_with(&bytes, &cs_globals),
                _ => extract(lang, &bytes),
            };
            let src =
                source::source_findings(p, lang, &facts, &rules, ont, groups::GO_GROUP_FIELDS);
            let mut claimed = src.claimed_strings;
            claimed.extend(group_literals(lang, &facts));
            let unknown_size = src
                .findings
                .iter()
                .any(|f| f.kind != Kind::Selection && f.key_size == Some(KeySize::Unknown));
            findings.extend(merge_repeats(src.findings, &facts));
            findings.extend(groups::source_group_findings(
                p,
                lang,
                &facts,
                ont,
                policy,
                in_asset_min,
            ));
            findings.extend(screen::screen_strings(p, &facts, &claimed, ont));
            let uses = |m: &str| {
                facts
                    .uses
                    .iter()
                    .any(|u| u.symbol == m || u.symbol.starts_with(&format!("{m}.")))
            };
            go_tls |= lang == Lang::Go && uses("crypto/tls");
            if facts.too_deep {
                note_unreadable(
                    &mut na,
                    "partly parsed (nested too deep): code nested past the depth limit is not read",
                    p,
                    BY_HAND,
                );
            } else if facts.partial {
                note_unreadable(
                    &mut na,
                    "partly parsed (syntax the parser does not read, such as a macro or a syntax error): uses near it may be missed",
                    p,
                    BY_HAND,
                );
            }
            if unknown_size {
                note(
                    &mut na,
                    "key size not written as a number (a named constant or a computed value): the key size is unknown",
                    p,
                    "the key size written as a number at the call, or a witness that observes the key",
                );
            }
            if lang == Lang::Rust {
                note(
                    &mut na,
                    "Rust: calls inside macro bodies, including common macros such as `vec!` and `assert!`, are not read",
                    p,
                    BY_HAND,
                );
            }
            if lang == Lang::Python && uses("ssl") {
                note(
                    &mut na,
                    "Python: ssl maximum_version is not read",
                    p,
                    "a handshake witness or a TLS probe of the service",
                );
            }
        } else if control.path_class(p) == PathClass::Doc {
            note(
                &mut na,
                "documentation (a doc path): not screened",
                p,
                "the file left out of the doc globs under paths in config.yaml",
            );
            continue;
        } else {
            findings.extend(screen::screen_text(p, &text, ont));
            screened_only.push(p.to_string());
            let ext = p.rsplit_once('.').map_or("", |(_, x)| x);
            match SCREENED_LANGS.iter().find(|(x, _)| *x == ext) {
                None if matches!(ext, "yaml" | "yml") && k8s::is_helm_template(&text) => note(
                    &mut na,
                    "only screened: Helm template",
                    p,
                    "rendered manifests (`helm template` output) in the tree",
                ),
                Some((_, l)) => note(
                    &mut na,
                    format!("only screened: {l}"),
                    p,
                    &format!("syntax rules for {l}; until then, {BY_HAND}"),
                ),
                // The stack reader reads it: not a file type with no rules.
                None if stack::is_stack_file(name) => {}
                None => note(
                    &mut na,
                    "only screened: no syntax or configuration rules for this file type",
                    p,
                    BY_HAND,
                ),
            }
            continue;
        }
        ruled.insert(p.to_string());
    }

    let stack = stack::stack_findings(tree, go_tls, ont, policy, control.min_category);
    for u in stack.unreadable {
        let (path, why) = u.rsplit_once(": ").unwrap_or(("", &u));
        note_unreadable(
            &mut na,
            format!("stack file: {why}"),
            path,
            "a stack file that can be read",
        );
    }
    for f in &stack.findings {
        if f.capability == Some(CapabilityValue::Unknown) {
            note(
                &mut na,
                format!("stack whose capability is unknown: {}", f.matched),
                &f.path,
                "a pinned stack version, or a handshake witness or TLS probe",
            );
        }
    }
    findings.extend(stack.findings);
    findings.extend(deps::dependency_findings(&deps, ont));

    for f in &mut findings {
        f.path_class = match control.path_class(&f.path) {
            _ if f.kind == Kind::TrustStore => PathClass::Vendor,
            PathClass::Doc if ruled.contains(&f.path) => PathClass::Product,
            c => c,
        };
    }
    // Ordinals in line order among findings with equal rule, path, function and matched.
    let mut order: Vec<usize> = (0..findings.len()).collect();
    order.sort_by_key(|&i| (findings[i].path.clone(), findings[i].line));
    let mut seen: HashMap<(String, String, Option<String>, String), u32> = HashMap::new();
    for i in order {
        let f = &mut findings[i];
        let n = seen
            .entry((
                f.rule.clone(),
                f.path.clone(),
                f.function.clone(),
                f.matched.clone(),
            ))
            .or_insert(0);
        f.id = finding_id(&f.rule, &f.path, f.function.as_deref(), &f.matched, *n);
        *n += 1;
    }
    // A selection takes the algorithm its asset's chooses_in files name, when they name one.
    // Before `classify`: the asset comes from the path.
    let chosen: Vec<(String, Primitive, String)> = findings
        .iter()
        .filter(|f| f.rule == "chooses-in")
        .flat_map(|f| {
            control
                .assets
                .iter()
                .filter(|a| matches_any(&a.chooses_in, &f.path))
                .filter_map(|a| Some((a.name.clone(), f.primitive.clone(), f.algorithm.clone()?)))
        })
        .collect();
    for f in findings.iter_mut().filter(|f| f.kind == Kind::Selection) {
        let mut names: Vec<&str> = chosen
            .iter()
            .filter(|(a, p, _)| {
                control.asset_of(&f.path).is_some_and(|x| x.name == *a) && *p == f.primitive
            })
            .map(|(_, _, n)| n.as_str())
            .collect();
        names.sort_unstable();
        names.dedup();
        if let [name] = names[..] {
            f.algorithm = Some(name.to_string());
            if let Some(k) = named_key_size(&f.primitive, name) {
                f.key_size = Some(k);
            }
        }
    }
    // After the fill, so a waiver of the chosen algorithm applies.
    for f in &mut findings {
        classify(f, control, as_of);
    }
    add_transitional_labels(&mut findings, control, as_of);
    let behind = |f: &Finding| {
        !f.asset
            .as_deref()
            .and_then(|n| control.assets.iter().find(|a| a.name == n))
            .is_some_and(|a| a.exposure == Exposure::Internet)
    };
    findings.sort_by(|a, b| {
        (a.tier.is_none(), a.tier, behind(a), &a.path, a.line).cmp(&(
            b.tier.is_none(),
            b.tier,
            behind(b),
            &b.path,
            b.line,
        ))
    });

    let mut agility = vec![];
    for a in &control.assets {
        if a.counterparty == Counterparty::External && a.endpoints.is_empty() {
            na.push(NotAssessed {
                what: format!(
                    "asset {}: external counterparty with no endpoint to probe",
                    a.name
                ),
                paths: a.paths.clone(),
                closes_with: "an endpoint of the asset in config.yaml".to_string(),
                unreadable: false,
            });
        }
        for prim in PRIMITIVES {
            let files: BTreeSet<&str> = findings
                .iter()
                .filter(|f| {
                    f.asset.as_deref() == Some(a.name.as_str())
                        && f.primitive == prim
                        && f.path_class == PathClass::Product
                        && f.algorithm.is_some()
                        && !matches_any(&a.chooses_in, &f.path)
                })
                .map(|f| f.path.as_str())
                .collect();
            if !files.is_empty() {
                agility.push(AgilityRow {
                    asset: a.name.clone(),
                    primitive: prim,
                    scattered: files.len() > 1,
                    files: files.into_iter().map(str::to_string).collect(),
                });
            }
        }
    }

    let states = |dim: Dimension| -> Vec<AssetState> {
        control
            .assets
            .iter()
            .filter(|a| in_scope(a, dim.clone(), &findings))
            .map(|a| {
                let r = recorded(a, dim.clone(), &findings, as_of);
                AssetState {
                    asset: a.name.clone(),
                    posture: r.posture.clone(),
                    state: state(&r),
                    not_observable: !observable(a, dim.clone(), &findings, RELEASE_OBSERVERS),
                }
            })
            .collect()
    };
    let mut scattered: Vec<String> = agility
        .iter()
        .filter(|r| r.scattered)
        .map(|r| r.asset.clone())
        .collect();
    scattered.dedup();
    let stages = Stages {
        stage1_unclassified: findings
            .iter()
            .filter(|f| {
                // Design, stage 1: legacy uses other than hashes, and capabilities.
                let counted = f.kind == Kind::Capability
                    || (f.kind == Kind::LegacyUse && f.primitive != Primitive::Hash);
                counted && f.path_class == PathClass::Product && f.asset.is_none()
            })
            .count(),
        stage2: states(Dimension::KeyExchange),
        stage3: states(Dimension::StoredData),
        stage4_scattered: scattered,
        stage4_unknown: findings
            .iter()
            .filter(|f| f.kind == Kind::Selection && f.algorithm.is_none())
            .count(),
    };
    ScanResult {
        as_of: as_of.to_string(),
        findings,
        not_assessed: na,
        screened_only,
        agility,
        stages,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::open_dir;

    fn scan_files(files: &[(&str, &str)]) -> ScanResult {
        let t = tempfile::tempdir().unwrap();
        for (p, text) in files {
            let p = t.path().join(p);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        }
        let tree = open_dir(t.path()).unwrap();
        scan(tree.as_ref(), &Control::defaults(), "2026-12-03")
    }

    fn of<'a>(r: &'a ScanResult, path: &str) -> Vec<&'a Finding> {
        r.findings.iter().filter(|f| f.path == path).collect()
    }

    #[test]
    fn a_file_type_with_no_rules_is_not_assessed() {
        let files = [
            ("lib/a.dart", "final k = RSAKeyGenerator();\n"),
            ("run.sh", "openssl genrsa 2048\n"),
        ];
        let r = scan_files(&files);
        let n = r
            .not_assessed
            .iter()
            .find(|n| {
                n.what
                    .starts_with("only screened: no syntax or configuration rules")
            })
            .unwrap_or_else(|| panic!("{:#?}", r.not_assessed));
        for (p, _) in files {
            assert!(n.paths.iter().any(|x| x == p), "{p}");
        }
        let text = crate::report::text::render(&r);
        assert!(!text.contains("Not assessed\n  none"));
        // every screened-only file is in the text report
        for p in &r.screened_only {
            assert!(text.contains(&format!("    {p}\n")), "{p}");
        }
    }

    #[test]
    fn unreadable_marks_files_with_rules_that_could_not_be_read() {
        let big = "x".repeat(SIZE_CAP as usize + 1);
        let r = scan_files(&[
            ("src/big.go", &big),
            ("blob.bin", "\u{0}\u{1}\u{2}\u{ff}"),
            (
                "nested.go",
                &format!(
                    "package a\nvar _ = {}1{}\n",
                    "(".repeat(5000),
                    ")".repeat(5000)
                ),
            ),
            ("package.json", "{ not json"),
            ("Cargo.toml", "[dependencies\n"),
            ("a.dart", "final k = 1;\n"),
            ("src/lib.rs", "fn main() {}\n"),
        ]);
        let flag = |p: &str| {
            let hits: Vec<_> = r
                .not_assessed
                .iter()
                .filter(|n| n.paths.iter().any(|x| x == p))
                .collect();
            assert!(!hits.is_empty(), "{p}: {:#?}", r.not_assessed);
            hits.iter().any(|n| n.unreadable)
        };
        assert!(flag("src/big.go"));
        assert!(flag("blob.bin"));
        assert!(flag("package.json"));
        assert!(flag("nested.go"));
        let stack = r
            .not_assessed
            .iter()
            .find(|n| n.what.starts_with("stack file:"));
        assert!(stack.is_some_and(|n| n.unreadable), "{:#?}", r.not_assessed);
        assert!(!flag("a.dart"), "only screened is not unreadable");
        assert!(!flag("src/lib.rs"), "a read note is not unreadable");
        let json = serde_json::to_string(&r).unwrap();
        assert!(!json.contains("unreadable"), "the field is not serialized");
    }

    #[test]
    fn a_file_a_reader_reads_gets_no_no_rules_note() {
        let r = scan_files(&[("Dockerfile", "FROM golang:1.24\nRUN openssl genrsa 2048\n")]);
        assert!(r.screened_only.iter().any(|p| p == "Dockerfile"));
        assert!(
            !r.not_assessed
                .iter()
                .any(|n| n.what.contains("no syntax or configuration rules")),
            "{:#?}",
            r.not_assessed
        );
    }

    #[test]
    fn a_go_ssh_client_and_server_are_found() {
        use crate::model::Observer;
        let client = "package main\n\nimport \"golang.org/x/crypto/ssh\"\n\nfunc main() {\n\tc := &ssh.ClientConfig{Auth: []ssh.AuthMethod{ssh.Password(\"p\")}, HostKeyCallback: ssh.InsecureIgnoreHostKey()}\n\tssh.Dial(\"tcp\", \"h:22\", c)\n}\n";
        let server = "package main\n\nimport \"golang.org/x/crypto/ssh\"\n\nfunc s(c net.Conn) {\n\tssh.NewServerConn(c, &ssh.ServerConfig{})\n}\n";
        let r = scan_files(&[("cmd/c.go", client), ("cmd/s.go", server)]);
        let c = of(&r, "cmd/c.go");
        assert!(!c.is_empty(), "{:#?}", r.findings);
        assert!(
            c.iter()
                .all(|f| f.kind == Kind::LegacyUse && f.observers == [Observer::Command]),
            "{c:#?}"
        );
        assert!(c.iter().any(|f| f.matched == "ssh.Dial"), "{c:#?}");
        // configuration and helper symbols are not cryptography
        for s in [
            "ClientConfig",
            "AuthMethod",
            "Password",
            "InsecureIgnoreHostKey",
        ] {
            assert!(!c.iter().any(|f| f.matched == format!("ssh.{s}")), "{c:#?}");
        }
        let s = of(&r, "cmd/s.go");
        assert!(
            s.iter()
                .any(|f| f.rule == "go-x-ssh-server" && f.observers.contains(&Observer::SshProbe)),
            "{s:#?}"
        );
        assert!(!s.iter().any(|f| f.observers.contains(&Observer::TlsProbe)));
    }

    #[test]
    fn stage_1_counts_legacy_uses_other_than_hashes_and_capabilities() {
        let r = scan_files(&[("settings.yaml", "cipher: aes-128-cbc\n")]);
        assert!(
            r.findings
                .iter()
                .any(|f| f.algorithm.as_deref() == Some("AES-128"))
        );
        assert_eq!(r.stages.stage1_unclassified, 1);
        // PQC uses and hashes need no asset for stage 1
        let r = scan_files(&[(
            "pq.toml",
            "kem = \"Kyber768\"\nsig = \"ML-DSA-44\"\nh = \"MD5\"\n",
        )]);
        assert!(r.findings.iter().any(|f| f.kind == Kind::PqcUse));
        assert!(r.findings.iter().any(|f| f.primitive == Primitive::Hash));
        assert_eq!(r.stages.stage1_unclassified, 0, "{:#?}", r.findings);
    }

    #[test]
    fn a_waiver_applies_to_the_algorithm_a_chooses_in_file_names() {
        use crate::config::{Asset, Waiver};
        let t = tempfile::tempdir().unwrap();
        let py = "from cryptography.hazmat.primitives.ciphers import algorithms\n\n\ndef c(key):\n    return algorithms.AES(key)\n";
        for (p, text) in [
            ("src/store.py", py),
            ("crypto.yaml", "cipher: aes-128-gcm\n"),
        ] {
            let p = t.path().join(p);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        }
        let mut c = Control::defaults();
        let mut a = Asset::new("records");
        a.paths = vec!["src/**".into(), "crypto.yaml".into()];
        a.persisted = true;
        a.chooses_in = vec!["crypto.yaml".into()];
        c.assets = vec![a];
        c.waivers = vec![Waiver {
            path: "src/store.py".into(),
            algorithm: "AES-128".into(),
            reason: "r".into(),
            owner: "o".into(),
            expires: "2027-01-01".into(),
        }];
        let tree = open_dir(t.path()).unwrap();
        let r = scan(tree.as_ref(), &c, "2026-12-03");
        let f = of(&r, "src/store.py");
        assert_eq!(f.len(), 1, "{f:#?}");
        assert_eq!(f[0].algorithm.as_deref(), Some("AES-128"));
        assert!(f[0].labels.contains(&crate::model::Label::Waived), "{f:#?}");
    }

    #[test]
    fn an_include_is_not_assessed_in_the_file_that_holds_it() {
        let r = scan_files(&[
            ("etc/nginx/nginx.conf", "include snippets/ssl.conf;\n"),
            (
                "etc/ssh/sshd_config",
                "Include /etc/ssh/sshd_config.d/*.conf\n",
            ),
        ]);
        let got: Vec<_> = r
            .not_assessed
            .iter()
            .map(|n| (n.what.as_str(), n.paths.as_slice()))
            .collect();
        assert!(
            got.contains(&(
                "nginx file: include snippets/ssl.conf: not followed",
                &["etc/nginx/nginx.conf".to_string()][..]
            )),
            "{got:?}"
        );
        assert!(
            got.contains(&(
                "sshd file: Include /etc/ssh/sshd_config.d/*.conf: not followed",
                &["etc/ssh/sshd_config".to_string()][..]
            )),
            "{got:?}"
        );
    }

    #[test]
    fn a_group_literal_is_not_screened_again() {
        let js = "const tls = require('tls');\ntls.createServer({ecdhCurve: 'X25519:P-256', ciphers: 'RSA'});\n";
        let py = "import ssl\n\ndef f():\n    ctx = ssl.create_default_context()\n    ctx.set_ecdh_curve('prime256v1')\n";
        let r = scan_files(&[("a.js", js), ("b.py", py)]);
        for path in ["a.js", "b.py"] {
            let f = of(&r, path);
            assert!(
                f.iter().any(|x| x.kind == Kind::Capability),
                "{path}: {f:#?}"
            );
            let screened: Vec<&str> = f
                .iter()
                .filter(|x| x.evidence == crate::model::Evidence::Screened)
                .map(|x| x.matched.as_str())
                .collect();
            // Another literal of the same call is still screened.
            let want: &[&str] = if path == "a.js" { &["RSA"] } else { &[] };
            assert_eq!(screened, want, "{path}");
        }
        // Options of a call that is not TLS are not a group list: the screen keeps the name.
        let r = scan_files(&[("c.js", "checkCompat({ ecdhCurve: 'X25519' });\n")]);
        let names: Vec<&str> = of(&r, "c.js").iter().map(|f| f.matched.as_str()).collect();
        assert_eq!(names, ["X25519"]);
    }

    #[test]
    fn two_unnamed_server_blocks_differ_by_position() {
        let conf = "server {\n  ssl_ecdh_curve X25519;\n}\nserver {\n  ssl_ecdh_curve X25519;\n}\n";
        let r = scan_files(&[("nginx.conf", conf)]);
        let caps: Vec<&Finding> = of(&r, "nginx.conf")
            .into_iter()
            .filter(|f| f.kind == Kind::Capability)
            .collect();
        assert_eq!(caps.len(), 2);
        assert_eq!(
            (&caps[0].function, &caps[0].matched),
            (&caps[1].function, &caps[1].matched)
        );
        assert_ne!(caps[0].id, caps[1].id);
    }

    #[test]
    fn repeated_imports_and_type_references_are_one_finding() {
        let py = "from cryptography.hazmat.primitives.asymmetric import rsa\nfrom cryptography.hazmat.primitives.asymmetric import rsa\n";
        let go = "package a\n\nimport \"crypto/rsa\"\n\nfunc f(a *rsa.PrivateKey) *rsa.PrivateKey {\n\tvar b *rsa.PrivateKey\n\t_ = b\n\treturn a\n}\n";
        let r = scan_files(&[("a.py", py), ("a.go", go)]);
        for path in ["a.py", "a.go"] {
            let f = of(&r, path);
            assert_eq!(f.len(), 1, "{path}: {f:#?}");
        }
    }

    #[test]
    fn a_legacy_use_of_an_unknown_algorithm_is_kept() {
        let go = "package a\n\nimport \"crypto/elliptic\"\n\nfunc f() { elliptic.P224() }\n";
        let r = scan_files(&[("a.go", go)]);
        let f = of(&r, "a.go");
        assert_eq!(f.len(), 1, "{f:#?}");
        assert_eq!((&f[0].kind, &f[0].algorithm), (&Kind::LegacyUse, &None));
        assert_eq!(f[0].tier, Some(1));
        assert!(crate::report::text::render(&r).contains("unknown algorithm"));
    }

    #[test]
    fn what_a_language_reader_leaves_out_is_listed() {
        let rs = "fn f() { let v = vec![rsa::RsaPrivateKey::new(&mut rng, BITS)]; }\nfn g() { let k = rsa::RsaPrivateKey::new(&mut rng, BITS); }\n";
        let py = "import ssl\n";
        let r = scan_files(&[("a.rs", rs), ("b.py", py)]);
        let entry = |what: &str| {
            r.not_assessed
                .iter()
                .find(|n| n.what.contains(what))
                .unwrap_or_else(|| panic!("no {what}: {:#?}", r.not_assessed))
        };
        assert!(
            entry("`vec!` and `assert!`")
                .paths
                .contains(&"a.rs".to_string())
        );
        assert!(entry("named constant").paths.contains(&"a.rs".to_string()));
        assert!(
            entry("ssl maximum_version")
                .paths
                .contains(&"b.py".to_string())
        );
    }
}
