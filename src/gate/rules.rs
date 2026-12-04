//! The verdict of `gate`: rules E1-E4, D1-D3 and A1-A14 of the design ("### gate", step 3), as one
//! pure function over facts the caller gathered.

use crate::config::{Control, matches_any};
use crate::gate::change::{ChangedFile, Status};
use crate::gate::matching::{self, Pair, State};
use crate::model::{
    CapabilityValue, Dimension, Evidence, Finding, KeySize, Kind, Label, PathClass, Posture,
    Primitive,
};
use crate::ontology::HybridSetting;
use crate::rules::RuleSet;
use crate::scan::cert::is_key_store;
use crate::scan::{BINARY_NOT_READ, ScanResult};
use crate::tree::{EntryKind, Tree};
use crate::witness::WitnessResult;
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum Code {
    E1,
    E2,
    E3,
    E4,
    D1,
    D2,
    D3,
    A1,
    A2,
    A3,
    A4,
    A5,
    A6,
    A7,
    A8,
    A9,
    A10,
    A11,
    A12,
    A13,
    A14,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Verdict {
    Allow,
    Deny,
    Ask,
    Error,
}

impl Verdict {
    /// 0 allow, 1 deny, 2 ask, 3 error.
    pub fn exit(self) -> u8 {
        match self {
            Verdict::Allow => 0,
            Verdict::Deny => 1,
            Verdict::Ask => 2,
            Verdict::Error => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Reason {
    pub code: Code,
    pub text: String,
    pub paths: Vec<String>,
    /// An A12 reason that lowers a recorded posture: called out first.
    #[serde(skip)]
    pub lowers: bool,
    /// The lines of a reason of more than one line, which `text` joins with `\n`. The text
    /// output prints each apart; it never splits `text`, because a path may hold a newline.
    #[serde(skip)]
    pub lines: Vec<String>,
}

pub struct Facts<'a> {
    /// E1-E3, found by the caller.
    pub errors: Vec<Reason>,
    pub pairs: &'a [Pair],
    pub changed: &'a [ChangedFile],
    pub changed_lines: &'a BTreeMap<String, Vec<(u32, u32)>>,
    pub head_scan: &'a ScanResult,
    pub head_tree: &'a dyn Tree,
    pub witnesses: &'a [WitnessResult],
    pub expected: &'a BTreeMap<String, BTreeMap<Dimension, Posture>>,
    pub same_commit: bool,
    /// A12, prepared by the caller.
    pub edits: Vec<Reason>,
    pub control: &'a Control,
    pub rules: &'a RuleSet,
}

#[derive(Debug, Clone, Serialize)]
pub struct Decision {
    pub verdict: Verdict,
    pub reasons: Vec<Reason>,
    pub notices: Vec<String>,
    pub notes: Vec<String>,
}

const NOTICE: &str = "posture above the record; raise the expectation to protect it";

/// Known media types: a binary of one of these kinds is never A9 (decision 6).
const MEDIA: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "webp", "svg", "ico", "bmp", "tiff", "mp3", "mp4", "wav", "ogg",
    "webm", "pdf", "woff", "woff2", "ttf", "otf",
];

/// The pairs in path order, then finding id, so each rule lists its reasons in that order.
type Pairs<'a> = [&'a Pair];

/// The rules, then the verdict: error, then deny, then ask, then allow (decision 7).
pub fn decide(f: &Facts) -> Decision {
    let mut pairs: Vec<&Pair> = f.pairs.iter().collect();
    pairs.sort_by_key(|p| key(p).map(|k| (k.path.clone(), k.id.clone())));
    let (a12_lowers, a12_other): (Vec<Reason>, Vec<Reason>) =
        f.edits.iter().cloned().partition(|r| r.lowers);
    let (a2_moved, a2_other) = a2(f, &pairs);
    // Most dangerous first. Within a group by code, then path; the stable sort keeps the pair
    // order, so finding ids stay in order.
    let groups = [
        f.errors.iter().cloned().chain(e4(f)).collect(),
        d2(f),
        d1(&pairs),
        d3(f, &pairs),
        a12_lowers,
        a12_other,
        a1(&pairs),
        a2_moved,
        a2_other,
        a3(&pairs),
        a4(f, &pairs),
        a5(f, &pairs),
        a6(&pairs),
        a7(f, &pairs),
        a8(f, &pairs),
        a9(f),
        a10(&pairs),
        a11(f),
        a13(f, &pairs),
        a14(f),
    ];
    let mut reasons = vec![];
    for mut g in groups {
        g.sort_by(|a, b| (a.code, &a.paths).cmp(&(b.code, &b.paths)));
        reasons.extend(g);
    }
    // `Code` is ordered E, then D, then A.
    let verdict = match reasons.iter().map(|r| r.code).min() {
        None => Verdict::Allow,
        Some(c) if c < Code::D1 => Verdict::Error,
        Some(c) if c < Code::A1 => Verdict::Deny,
        Some(_) => Verdict::Ask,
    };
    let notices = readings(f)
        .into_iter()
        .filter(|r| !f.same_commit && *r.got > r.want)
        .map(|r| format!("{}: {NOTICE}", r.describe()))
        .collect();
    Decision {
        verdict,
        reasons,
        notices,
        notes: notes(f, &pairs),
    }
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

/// A reason of one or more lines.
fn reason_of_lines(code: Code, lines: Vec<String>, paths: Vec<String>) -> Reason {
    let text = lines.join("\n");
    Reason {
        lines: if lines.len() > 1 { lines } else { vec![] },
        ..reason(code, text, paths)
    }
}

fn key(p: &Pair) -> Option<&Finding> {
    p.base.as_ref().or(p.head.as_ref())
}

fn paths(p: &Pair) -> Vec<String> {
    let mut v: Vec<String> = p
        .base
        .iter()
        .chain(&p.head)
        .map(|f| f.path.clone())
        .collect();
    v.dedup();
    v
}

/// A matched PQC use that is not the same: judged as its base removed plus its head added.
fn replaced(p: &Pair) -> bool {
    !matches!(p.state, State::Same | State::New | State::Gone)
        && p.base.iter().chain(&p.head).any(|f| f.kind == Kind::PqcUse)
}

/// The head finding of a `new` pair, or of a replaced PQC use.
fn added(p: &Pair) -> Option<&Finding> {
    p.head
        .as_ref()
        .filter(|_| p.state == State::New || replaced(p))
}

/// The base finding of a `gone` pair, or of a replaced PQC use.
fn removed(p: &Pair) -> Option<&Finding> {
    p.base
        .as_ref()
        .filter(|_| p.state == State::Gone || replaced(p))
}

fn at(f: &Finding) -> String {
    format!("{}:{} (id {})", f.path, f.line, f.id)
}

fn alg(f: &Finding) -> &str {
    f.algorithm.as_deref().unwrap_or("unknown algorithm")
}

fn product(f: &Finding) -> bool {
    f.path_class == PathClass::Product
}

fn test_or_vendor(f: &Finding) -> bool {
    matches!(f.path_class, PathClass::Test | PathClass::Vendor)
}

fn legacy(f: &Finding) -> bool {
    f.kind == Kind::LegacyUse
}

/// A legacy use of tier 1 to 4.
fn debt(f: &Finding) -> bool {
    legacy(f) && f.tier.is_some_and(|t| (1..=4).contains(&t))
}

fn tier5(f: &Finding) -> bool {
    legacy(f) && f.tier == Some(5)
}

fn waived(f: &Finding) -> bool {
    f.labels.contains(&Label::Waived)
}

/// The spec's word for an enum value: `key_exchange`, `pq-preferred`, `test`.
fn word<T: Serialize>(t: &T) -> String {
    serde_json::to_value(t)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default()
}

fn opt<T: ToString>(t: Option<T>) -> String {
    t.map_or_else(|| "none".to_string(), |t| t.to_string())
}

fn size(k: &Option<KeySize>) -> String {
    match k {
        Some(KeySize::Bits(n)) => n.to_string(),
        Some(KeySize::Unknown) => "unknown".into(),
        None => "none".into(),
    }
}

fn is_media(path: &str) -> bool {
    path.rsplit_once('.')
        .is_some_and(|(_, e)| MEDIA.iter().any(|m| m.eq_ignore_ascii_case(e)))
}

/// What is wrong with a new PQC use, the minimum category first (design: "The minimum category
/// is checked before the hybrid setting").
fn pqc_problem(f: &Facts, h: &Finding) -> Option<String> {
    let c = f.control;
    let known = h.algorithm.as_deref().and_then(|n| c.ontology.algorithm(n));
    let min = c.min_category_for(c.asset_of(&h.path));
    if let Some(cat) = h.category.or(known.and_then(|a| a.category))
        && cat < min
    {
        return Some(format!(
            "category {cat} is below the minimum category {min}"
        ));
    }
    let allowed = h
        .algorithm
        .as_deref()
        .is_some_and(|n| c.ontology.allows(&c.policy, n));
    (!allowed).then(|| format!("not allowed by the policy {}", c.policy.name))
}

struct Reading<'a> {
    asset: &'a str,
    dim: &'a Dimension,
    got: &'a Posture,
    want: Posture,
}

impl Reading<'_> {
    fn describe(&self) -> String {
        format!(
            "the witness of asset {} reads {} {}, the expectation is {}",
            self.asset,
            word(self.dim),
            word(self.got),
            word(&self.want)
        )
    }
}

/// Each witness reading beside its expectation; no expectation counts as `classical`.
fn readings<'a>(f: &'a Facts) -> Vec<Reading<'a>> {
    let mut out = vec![];
    for w in f.witnesses {
        if let WitnessResult::Read {
            asset, readings, ..
        } = w
        {
            for (dim, got) in readings {
                let want = f
                    .expected
                    .get(asset)
                    .and_then(|m| m.get(dim))
                    .cloned()
                    .unwrap_or(Posture::Classical);
                out.push(Reading {
                    asset,
                    dim,
                    got,
                    want,
                });
            }
        }
    }
    out
}

/// Changed files that exist in the head.
fn present<'a>(f: &'a Facts) -> impl Iterator<Item = &'a ChangedFile> {
    f.changed.iter().filter(|c| c.status != Status::Deleted)
}

/// Paths the scan listed as a binary it did not read.
fn unread_binary(f: &Facts, path: &str) -> bool {
    f.head_scan
        .not_assessed
        .iter()
        .any(|n| n.what.ends_with(BINARY_NOT_READ) && n.paths.iter().any(|p| p == path))
}

fn e4(f: &Facts) -> Vec<Reason> {
    f.witnesses
        .iter()
        .filter_map(|w| match w {
            WitnessResult::Failed { asset, why } => Some(reason(
                Code::E4,
                format!("the witness of asset {asset} failed: {why}"),
                vec![],
            )),
            _ => None,
        })
        .collect()
}

fn d1(ps: &Pairs) -> Vec<Reason> {
    ps.iter()
        .filter_map(|p| added(p))
        .filter(|h| debt(h) && product(h) && h.evidence != Evidence::Screened && !waived(h))
        .map(|h| {
            let text = format!(
                "new {} use of tier {} in a product path, with no valid waiver: {}",
                alg(h),
                opt(h.tier),
                at(h)
            );
            reason(Code::D1, text, vec![h.path.clone()])
        })
        .collect()
}

fn d2(f: &Facts) -> Vec<Reason> {
    readings(f)
        .into_iter()
        .filter(|r| *r.got < r.want)
        .map(|r| {
            reason(
                Code::D2,
                format!("{}: below the expectation", r.describe()),
                vec![],
            )
        })
        .collect()
}

fn d3(f: &Facts, ps: &Pairs) -> Vec<Reason> {
    ps.iter()
        .filter_map(|p| added(p))
        .filter(|h| h.kind == Kind::PqcUse && product(h))
        .filter_map(|h| {
            let why = pqc_problem(f, h)?;
            let text = format!("new PQC use {} at {}: {why}", alg(h), at(h));
            Some(reason(Code::D3, text, vec![h.path.clone()]))
        })
        .collect()
}

fn a1(ps: &Pairs) -> Vec<Reason> {
    ps.iter()
        .filter_map(|p| removed(p))
        .filter(|b| debt(b) && product(b))
        .map(|b| {
            let text = format!("{} use of tier {} is gone: {}", alg(b), opt(b.tier), at(b));
            reason(Code::A1, text, vec![b.path.clone()])
        })
        .collect()
}

/// What follows from a reclassification, one line each.
fn reclassified(f: &Facts, b: &Finding, h: &Finding) -> Vec<String> {
    let mut l = vec![];
    if b.path_class != h.path_class {
        l.push(format!(
            "path class {} → {}",
            word(&b.path_class),
            word(&h.path_class)
        ));
    }
    if b.asset != h.asset {
        l.push(format!(
            "asset {} → {}",
            opt(b.asset.as_ref()),
            opt(h.asset.as_ref())
        ));
    }
    if b.tier != h.tier {
        l.push(format!("tier {} → {}", opt(b.tier), opt(h.tier)));
    }
    if b.stage != h.stage {
        if let Some(s) = b.stage {
            l.push(format!("leaves the scope of stage {s}"));
        }
        if let Some(s) = h.stage {
            l.push(format!("enters the scope of stage {s}"));
        }
    }
    // A target counts the debt of its dimension, in its asset when it names one.
    for t in &f.control.targets {
        let counted = |x: &Finding| {
            debt(x)
                && x.dimension.as_ref() == Some(&t.dimension)
                && t.asset.as_ref().is_none_or(|a| x.asset.as_ref() == Some(a))
        };
        match (counted(b), counted(h)) {
            (true, false) => l.push(format!(
                "leaves the target {} {}",
                word(&t.dimension),
                t.date
            )),
            (false, true) => l.push(format!(
                "enters the target {} {}",
                word(&t.dimension),
                t.date
            )),
            _ => {}
        }
    }
    l
}

fn algorithms(f: &Finding) -> String {
    let mut v: Vec<&str> = f.algorithms.iter().map(String::as_str).collect();
    v.sort_unstable();
    v.dedup();
    format!("[{}]", v.join(", "))
}

/// A2, `moved` reasons apart from the others. One reason per pair.
fn a2(f: &Facts, ps: &Pairs) -> (Vec<Reason>, Vec<Reason>) {
    let (mut moved, mut other) = (vec![], vec![]);
    for p in ps {
        let both = || p.base.as_ref().zip(p.head.as_ref());
        let in_product = p.base.iter().chain(&p.head).any(product);
        let mut lines: Vec<String> = vec![];
        let mut is_moved = false;
        match (p.state, key(p)) {
            (State::Moved, Some(k)) if legacy(k) && in_product => {
                if let Some((b, h)) = both() {
                    let fun = |x: &Finding| opt(x.function.as_ref());
                    lines.push(format!("{} use moved", alg(b)));
                    lines.push(format!("from {} in {}", at(b), fun(b)));
                    lines.push(format!("to {} in {}", at(h), fun(h)));
                    is_moved = true;
                }
            }
            (State::Changed, Some(k)) if legacy(k) && in_product => {
                if let Some((b, h)) = both() {
                    lines.push(format!("{} use changed at {}", alg(b), at(h)));
                    if b.algorithm != h.algorithm {
                        lines.push(format!("algorithm {} → {}", alg(b), alg(h)));
                    }
                    if b.key_size != h.key_size {
                        lines.push(format!(
                            "key size {} → {}",
                            size(&b.key_size),
                            size(&h.key_size)
                        ));
                    }
                }
            }
            (State::Same, _) => {}
            (_, Some(k)) if k.kind == Kind::TrustStore => {
                let set = |x: Option<&Finding>| x.map_or_else(|| "[]".to_string(), algorithms);
                lines.push(format!(
                    "the algorithms of trust store {} changed: {} → {}",
                    k.path,
                    set(p.base.as_ref()),
                    set(p.head.as_ref())
                ));
            }
            _ => {}
        }
        if p.reclassified
            && let Some((b, h)) = both()
        {
            if lines.is_empty() {
                lines.push(format!("{} use reclassified at {}", alg(h), at(h)));
            }
            lines.extend(reclassified(f, b, h));
        }
        if !lines.is_empty() {
            let r = reason_of_lines(Code::A2, lines, paths(p));
            if is_moved { &mut moved } else { &mut other }.push(r);
        }
    }
    (moved, other)
}

fn a3(ps: &Pairs) -> Vec<Reason> {
    ps.iter()
        .filter_map(|p| removed(p))
        .filter(|b| b.kind == Kind::PqcUse)
        .map(|b| {
            let text = format!("PQC use {} removed: {}", alg(b), at(b));
            reason(Code::A3, text, vec![b.path.clone()])
        })
        .collect()
}

fn a4(f: &Facts, ps: &Pairs) -> Vec<Reason> {
    let value = |x: &Finding| x.capability.as_ref().map_or_else(|| "none".into(), word);
    // Capabilities in either commit, to find a second one in the same file or asset.
    let all: Vec<&Finding> = ps
        .iter()
        .flat_map(|p| p.base.iter().chain(&p.head))
        .chain(&f.head_scan.findings)
        .filter(|x| x.kind == Kind::Capability)
        .collect();
    let mut out = vec![];
    for p in ps {
        let Some(k) = key(p).filter(|k| k.kind == Kind::Capability) else {
            continue;
        };
        let text = match (p.state, p.base.as_ref(), p.head.as_ref()) {
            (State::New, _, Some(h)) if h.capability != Some(CapabilityValue::PqOn) => {
                vec![format!(
                    "new capability {} at {}: {}",
                    h.matched,
                    at(h),
                    value(h)
                )]
            }
            (State::New, _, Some(h))
                if all.iter().any(|o| {
                    o.id != h.id && (o.path == h.path || (o.asset.is_some() && o.asset == h.asset))
                }) =>
            {
                vec![format!(
                    "new capability {} at {} in a file or asset that already holds one",
                    h.matched,
                    at(h)
                )]
            }
            (State::Lowered | State::Other, Some(b), Some(h)) => {
                let mut t = vec![format!(
                    "capability {} at {} {}: {} → {}",
                    h.matched,
                    at(h),
                    if p.state == State::Lowered {
                        "lowered"
                    } else {
                        "changed"
                    },
                    value(b),
                    value(h)
                )];
                if b.capability_source != h.capability_source {
                    t.push(format!(
                        "read from {} → {}",
                        opt(b.capability_source.as_ref()),
                        opt(h.capability_source.as_ref())
                    ));
                }
                t
            }
            (State::Gone, Some(b), _) => vec![capability_removed(b)],
            _ => continue,
        };
        out.push(reason_of_lines(Code::A4, text, vec![k.path.clone()]));
    }
    out
}

/// The A4 text of a capability finding that is `removed`; `fix` excuses it for its own target.
pub fn capability_removed(b: &Finding) -> String {
    format!("capability {} removed: {}", b.matched, at(b))
}

/// A13's text for a new PQC use whose library the tool does not identify.
pub fn pqc_unidentified(h: &Finding) -> String {
    format!(
        "new PQC use {}: library not identified by the tool: {}",
        alg(h),
        at(h)
    )
}

fn a5(f: &Facts, ps: &Pairs) -> Vec<Reason> {
    let mut out = vec![];
    for h in ps.iter().filter_map(|p| added(p)) {
        let text = if debt(h) && test_or_vendor(h) {
            format!(
                "new {} use of tier {} in a {} path: {}",
                alg(h),
                opt(h.tier),
                word(&h.path_class),
                at(h)
            )
        } else if debt(h) && product(h) && waived(h) && h.evidence != Evidence::Screened {
            format!(
                "new {} use of tier {} under a waiver: {}",
                alg(h),
                opt(h.tier),
                at(h)
            )
        } else if h.kind == Kind::PqcUse
            && test_or_vendor(h)
            && let Some(why) = pqc_problem(f, h)
        {
            format!(
                "new PQC use {} in a {} path at {}: {why}",
                alg(h),
                word(&h.path_class),
                at(h)
            )
        } else {
            continue;
        };
        out.push(reason(Code::A5, text, vec![h.path.clone()]));
    }
    out
}

fn a6(ps: &Pairs) -> Vec<Reason> {
    ps.iter()
        .filter_map(|p| added(p))
        .filter(|h| tier5(h) && product(h))
        .map(|h| {
            let mut text = vec![format!(
                "new {} use of tier 5 in a product path: {}",
                alg(h),
                at(h)
            )];
            if h.primitive == Primitive::SymmetricCipher {
                text.push(
                    "key under 256 bits; tier 5 only because no `persisted` asset contains this path"
                        .to_string(),
                );
            }
            reason_of_lines(Code::A6, text, vec![h.path.clone()])
        })
        .collect()
}

fn a7(f: &Facts, ps: &Pairs) -> Vec<Reason> {
    let unknown = |x: &Finding| {
        x.primitive == Primitive::SymmetricCipher && x.key_size == Some(KeySize::Unknown)
    };
    let mut out = vec![];
    for p in ps {
        let Some(h) = p.head.as_ref() else { continue };
        let text = if h.kind == Kind::Selection && p.state != State::Same {
            format!("selection {} {}: {}", alg(h), matching::word(p), at(h))
        } else if p.state == State::New && unknown(h) {
            format!(
                "new symmetric use {} of unknown key size: {}",
                alg(h),
                at(h)
            )
        } else {
            continue;
        };
        out.push(reason(Code::A7, text, vec![h.path.clone()]));
    }
    let persisted = |x: &Finding| {
        f.control
            .assets
            .iter()
            .any(|a| a.persisted && x.asset.as_ref() == Some(&a.name))
    };
    for c in present(f) {
        let held: Vec<&Finding> = f
            .head_scan
            .findings
            .iter()
            .filter(|x| x.path == c.path)
            .collect();
        let text = if held.iter().any(|x| x.kind == Kind::Selection) {
            format!("changed file {} holds a selection", c.path)
        } else if held.iter().any(|x| unknown(x) && persisted(x)) {
            format!(
                "changed file {} holds a symmetric use of unknown key size in a persisted asset",
                c.path
            )
        } else {
            continue;
        };
        out.push(reason(Code::A7, text, vec![c.path.clone()]));
    }
    out
}

fn a8(f: &Facts, ps: &Pairs) -> Vec<Reason> {
    let screened = |x: &Finding| x.evidence == Evidence::Screened && product(x);
    let mut out = vec![];
    let mut new_ids = vec![];
    for h in ps.iter().filter_map(|p| added(p)).filter(|h| screened(h)) {
        new_ids.push(&h.id);
        let text = format!("new screened hit {}: {}", h.matched, at(h));
        out.push(reason(Code::A8, text, vec![h.path.clone()]));
    }
    let mut held: Vec<&Finding> = f
        .head_scan
        .findings
        .iter()
        .filter(|x| screened(x) && !new_ids.contains(&&x.id))
        .filter(|x| {
            f.changed_lines
                .get(&x.path)
                .is_some_and(|r| r.iter().any(|&(a, b)| (a..=b).contains(&x.line)))
        })
        .collect();
    held.sort_by_key(|x| (&x.path, &x.id));
    for x in held {
        let text = format!(
            "changed line holds the screened hit {}: {}",
            x.matched,
            at(x)
        );
        out.push(reason(Code::A8, text, vec![x.path.clone()]));
    }
    out
}

fn a9(f: &Facts) -> Vec<Reason> {
    let c = f.control;
    let mut out = vec![];
    for cf in f.changed {
        let p = cf.path.as_str();
        let submodule = [&cf.old_mode, &cf.new_mode]
            .iter()
            .any(|m| m.as_deref() == Some("160000"));
        let asset = c.asset_of(p).map(|a| a.name.as_str());
        let unreadable = f
            .head_scan
            .not_assessed
            .iter()
            .find(|n| n.unreadable && n.paths.iter().any(|x| x == p));
        let text = if submodule {
            format!("submodule pointer changed: {p}")
        } else if cf.status == Status::Deleted {
            continue;
        } else if is_key_store(p) {
            format!("new or changed key store: {p}")
        } else if f
            .head_tree
            .entries()
            .iter()
            .any(|e| e.path == p && e.kind == EntryKind::LinkOutside)
        {
            format!("symbolic link that leaves the scanned root: {p}")
        } else if is_media(p) {
            continue;
        } else if let Some(a) = asset
            && f.head_scan.screened_only.iter().any(|x| x == p)
        {
            format!("changed file inside asset {a} could only be screened: {p}")
        } else if let Some(a) = asset
            && unread_binary(f, p)
        {
            format!("new or changed binary file inside asset {a}: {p}")
        } else if let Some(n) = unreadable
            && !unread_binary(f, p)
            && c.path_class(p) == PathClass::Product
        {
            format!(
                "changed product file has rules but could not be read ({}): {p}",
                n.what
            )
        } else {
            continue;
        };
        out.push(reason(Code::A9, text, vec![p.to_string()]));
    }
    out
}

fn a10(ps: &Pairs) -> Vec<Reason> {
    ps.iter()
        .filter_map(|p| added(p))
        .filter(|h| h.kind == Kind::Dependency && h.rule == "dep-legacy-bearing")
        .map(|h| {
            let text = format!(
                "new direct dependency {} brings legacy key establishment or signatures: {}",
                h.matched,
                at(h)
            );
            reason(Code::A10, text, vec![h.path.clone()])
        })
        .collect()
}

fn a11(f: &Facts) -> Vec<Reason> {
    f.changed
        .iter()
        .filter_map(|c| {
            let hit = std::iter::once(&c.path).chain(&c.old_path).find(|p| {
                f.control
                    .assets
                    .iter()
                    .any(|a| matches_any(&a.chooses_in, p))
            })?;
            Some(reason(
                Code::A11,
                format!("chooses_in file changed: {hit}"),
                vec![c.path.clone()],
            ))
        })
        .collect()
}

fn a13(f: &Facts, ps: &Pairs) -> Vec<Reason> {
    let ont = &f.control.ontology;
    let mut out = vec![];
    for h in ps.iter().filter_map(|p| added(p)) {
        if h.kind != Kind::PqcUse || pqc_problem(f, h).is_some() {
            continue; // D3 or A5 speaks for it
        }
        // Decision 5: an embedded rule names only ontology libraries; a user rule names none.
        let unidentified = h.evidence == Evidence::Source
            && !f.rules.rules.iter().any(|r| r.id == h.rule && r.embedded);
        let hybrid = h
            .algorithm
            .as_deref()
            .and_then(|n| ont.algorithm(n))
            .is_some_and(|a| a.hybrid)
            && f.control.policy.hybrid == HybridSetting::Ask;
        let text = if unidentified {
            pqc_unidentified(h)
        } else if hybrid {
            format!(
                "new hybrid use {} under the policy's hybrid setting ask: {}",
                alg(h),
                at(h)
            )
        } else {
            continue;
        };
        out.push(reason(Code::A13, text, vec![h.path.clone()]));
    }
    out
}

fn a14(f: &Facts) -> Vec<Reason> {
    if !f.same_commit {
        return vec![];
    }
    readings(f)
        .into_iter()
        .filter(|r| *r.got > r.want)
        .map(|r| {
            reason(
                Code::A14,
                format!("{}: record this posture", r.describe()),
                vec![],
            )
        })
        .collect()
}

/// What leads to a note, not to `ask` (design, the list after "Otherwise allow").
fn notes(f: &Facts, ps: &Pairs) -> Vec<String> {
    let mut out = vec![];
    for p in ps {
        let Some(k) = key(p).filter(|k| legacy(k)) else {
            continue;
        };
        // Test, vendor and doc paths; no rule asks about a `doc` path, so the note shows it.
        let side_ok = !p.base.iter().chain(&p.head).any(product) && !p.reclassified;
        match p.state {
            State::Gone if tier5(k) => out.push(format!("tier 5 use gone: {} {}", alg(k), at(k))),
            State::Gone | State::Moved | State::Changed if side_ok => out.push(format!(
                "{} use {} in a {} path: {}",
                alg(k),
                matching::word(p),
                word(&k.path_class),
                at(k)
            )),
            State::New if side_ok && !(debt(k) && test_or_vendor(k)) => out.push(format!(
                "new {} use of tier {} in a {} path: {}",
                alg(k),
                opt(k.tier),
                word(&k.path_class),
                at(k)
            )),
            _ => {}
        }
    }
    for c in present(f) {
        let p = c.path.as_str();
        let in_asset = f.control.asset_of(p).is_some();
        if unread_binary(f, p) && (!in_asset || is_media(p)) && !is_key_store(p) {
            out.push(format!("not assessed: binary file {p}"));
        } else if !in_asset
            && f.head_scan.screened_only.iter().any(|x| x == p)
            && !f.head_scan.findings.iter().any(|x| x.path == p)
        {
            out.push(format!("changed file only screened, no hit: {p}"));
        }
    }
    for w in f.witnesses {
        match w {
            WitnessResult::Read { asset, notes, .. } => {
                out.extend(
                    notes
                        .iter()
                        .map(|n| format!("the witness of asset {asset}: {n}")),
                );
            }
            WitnessResult::NotRun { asset, why } => {
                out.push(format!("the witness of asset {asset} did not run: {why}"));
            }
            WitnessResult::Failed { .. } => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::classify::blank;
    use crate::config::{Asset, Target, WitnessKind};
    use crate::gate::change::Status;
    use crate::gate::matching::State;
    use crate::model::{
        CapabilityValue, Evidence, Finding, KeySize, Kind, Label, PathClass, Primitive,
    };
    use crate::ontology::HybridSetting;
    use crate::rules::load_rules;
    use crate::scan::{NotAssessed, Stages};
    use crate::tree::{Entry, EntryKind};
    use Code::*;
    use Dimension::KeyExchange;
    use Posture::{Classical, PqPreferred};
    use Primitive::*;
    use Verdict::{Allow, Ask, Deny, Error};

    struct Mem(Vec<Entry>);
    impl Tree for Mem {
        fn entries(&self) -> &[Entry] {
            &self.0
        }
        fn read(&self, _: &str) -> std::io::Result<Vec<u8>> {
            Err(std::io::ErrorKind::NotFound.into())
        }
        fn is_git(&self) -> bool {
            false
        }
    }

    const USER_PQC: &str = "rules:\n  - {id: mine-pqc, kind: pqc-use, algorithm: ML-KEM-768, primitive: key-establishment, lang: go, symbols: [x.Y]}\n";

    struct Case {
        errors: Vec<Reason>,
        pairs: Vec<Pair>,
        changed: Vec<ChangedFile>,
        lines: BTreeMap<String, Vec<(u32, u32)>>,
        scan: ScanResult,
        tree: Mem,
        witnesses: Vec<WitnessResult>,
        expected: BTreeMap<String, BTreeMap<Dimension, Posture>>,
        same_commit: bool,
        edits: Vec<Reason>,
        control: Control,
        rules: RuleSet,
    }

    fn case() -> Case {
        let mut c = Control::defaults();
        let mut api = Asset::new("api");
        api.paths = vec!["api/**".into()];
        let mut store = Asset::new("store");
        store.paths = vec!["store/**".into()];
        store.persisted = true;
        store.chooses_in = vec!["store/algo.yaml".into()];
        c.assets = vec![api, store];
        let rules = load_rules(
            &[(".pqc-anything/rules/mine.yaml".into(), USER_PQC.into())],
            &c.ontology,
        )
        .unwrap();
        Case {
            errors: vec![],
            pairs: vec![],
            changed: vec![],
            lines: BTreeMap::new(),
            scan: ScanResult {
                as_of: "2026-12-04".into(),
                findings: vec![],
                not_assessed: vec![],
                screened_only: vec![],
                agility: vec![],
                stages: Stages {
                    stage1_unclassified: 0,
                    stage2: vec![],
                    stage3: vec![],
                    stage4_scattered: vec![],
                    stage4_unknown: 0,
                },
            },
            tree: Mem(vec![]),
            witnesses: vec![],
            expected: BTreeMap::new(),
            same_commit: false,
            edits: vec![],
            control: c,
            rules,
        }
    }

    impl Case {
        fn run(&self) -> Decision {
            decide(&Facts {
                errors: self.errors.clone(),
                pairs: &self.pairs,
                changed: &self.changed,
                changed_lines: &self.lines,
                head_scan: &self.scan,
                head_tree: &self.tree,
                witnesses: &self.witnesses,
                expected: &self.expected,
                same_commit: self.same_commit,
                edits: self.edits.clone(),
                control: &self.control,
                rules: &self.rules,
            })
        }
        /// Adds pairs, and their head findings to the head scan.
        fn with(mut self, pairs: Vec<Pair>) -> Case {
            for p in &pairs {
                self.scan.findings.extend(p.head.clone());
            }
            self.pairs.extend(pairs);
            self
        }
        fn changing(mut self, path: &str) -> Case {
            self.changed.push(file(path, Status::Modified, "100644"));
            self
        }
    }

    fn class(path: &str) -> PathClass {
        if path.starts_with("tests/") {
            PathClass::Test
        } else if path.starts_with("vendor/") {
            PathClass::Vendor
        } else {
            PathClass::Product
        }
    }

    fn fd(id: &str, kind: Kind, p: Primitive, alg: &str, path: &str) -> Finding {
        let mut f = blank(kind, p, Some(alg), path);
        f.id = id.into();
        f.path_class = class(path);
        f.asset = ["api", "store"]
            .into_iter()
            .find(|a| path.starts_with(&format!("{a}/")))
            .map(str::to_string);
        f
    }
    fn rsa(id: &str, path: &str) -> Finding {
        let mut f = fd(id, Kind::LegacyUse, KeyEstablishment, "RSA", path);
        f.tier = Some(1);
        f.stage = Some(2);
        f.dimension = Some(KeyExchange);
        f
    }
    fn md5(id: &str, path: &str) -> Finding {
        let mut f = fd(id, Kind::LegacyUse, Hash, "MD5", path);
        f.tier = Some(5);
        f
    }
    fn pqc(id: &str, alg: &str, cat: u8, path: &str) -> Finding {
        let mut f = fd(id, Kind::PqcUse, KeyEstablishment, alg, path);
        f.category = Some(cat);
        f.evidence = Evidence::Config;
        f
    }
    fn cap(id: &str, v: CapabilityValue, path: &str) -> Finding {
        let mut f = fd(id, Kind::Capability, Protocol, "x", path);
        f.capability = Some(v);
        f.capability_source = Some("list".into());
        f.evidence = Evidence::Config;
        f
    }
    fn pair(state: State, b: Option<Finding>, h: Option<Finding>) -> Pair {
        Pair {
            state,
            base: b,
            head: h,
            reclassified: false,
        }
    }
    fn new(h: Finding) -> Pair {
        pair(State::New, None, Some(h))
    }
    fn gone(b: Finding) -> Pair {
        pair(State::Gone, Some(b), None)
    }
    fn moved(path: &str) -> Pair {
        let mut b = rsa("b", path);
        b.function = Some("old".into());
        let mut h = rsa("h", path);
        h.function = Some("new".into());
        h.line = 9;
        pair(State::Moved, Some(b), Some(h))
    }
    fn changed(path: &str) -> Pair {
        let mut b = rsa("k", path);
        b.key_size = Some(KeySize::Bits(2048));
        let mut h = b.clone();
        h.key_size = Some(KeySize::Bits(4096));
        pair(State::Changed, Some(b), Some(h))
    }
    fn file(path: &str, status: Status, mode: &str) -> ChangedFile {
        ChangedFile {
            path: path.into(),
            old_path: None,
            status,
            old_mode: Some(mode.into()),
            new_mode: Some(mode.into()),
        }
    }
    fn reason(code: Code, path: &str) -> Reason {
        Reason {
            code,
            text: format!("{code:?} at {path}"),
            paths: vec![path.into()],
            lowers: false,
            lines: vec![],
        }
    }
    fn unread(what: &str, path: &str) -> NotAssessed {
        NotAssessed {
            what: what.into(),
            paths: vec![path.into()],
            closes_with: "x".into(),
            unreadable: true,
        }
    }
    fn read(asset: &str, got: Posture) -> WitnessResult {
        WitnessResult::Read {
            asset: asset.into(),
            kind: WitnessKind::Handshake,
            readings: BTreeMap::from([(KeyExchange, got)]),
            notes: vec![],
        }
    }
    fn expect(asset: &str, p: Posture) -> BTreeMap<String, BTreeMap<Dimension, Posture>> {
        BTreeMap::from([(asset.to_string(), BTreeMap::from([(KeyExchange, p)]))])
    }

    fn codes(d: &Decision) -> Vec<Code> {
        d.reasons.iter().map(|r| r.code).collect()
    }
    fn texts(d: &Decision) -> String {
        d.reasons
            .iter()
            .map(|r| r.text.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    }

    type Check = fn(&Decision) -> bool;
    fn any(_: &Decision) -> bool {
        true
    }
    fn noted(d: &Decision) -> bool {
        !d.notes.is_empty()
    }

    #[test]
    fn truth_table() {
        let mut rows: Vec<(&str, Case, Verdict, Vec<Code>, Check)> = vec![];
        let mut row =
            |name, c, v, k: &[Code], check: Check| rows.push((name, c, v, k.to_vec(), check));

        row("nothing", case(), Allow, &[], |d| {
            d.notes.is_empty() && d.notices.is_empty()
        });
        // Errors.
        for code in [E1, E2, E3] {
            let mut c = case();
            c.errors = vec![reason(code, "")];
            row("caller error", c, Error, &[code], any);
        }
        let mut c = case();
        c.witnesses = vec![WitnessResult::Failed {
            asset: "api".into(),
            why: "timed out".into(),
        }];
        row("E4 witness failed", c, Error, &[E4], |d| {
            texts(d).contains("timed out")
        });

        // Deny.
        row(
            "D1 new rsa in product",
            case().with(vec![new(rsa("a", "src/a.go"))]),
            Deny,
            &[D1],
            any,
        );
        let mut c = case();
        c.witnesses = vec![read("api", Classical)];
        c.expected = expect("api", PqPreferred);
        row("D2 witness below", c, Deny, &[D2], any);
        let mut c = case();
        c.control.min_category = 5;
        row(
            "D3 below the minimum category",
            c.with(vec![new(pqc("p", "ML-KEM-768", 3, "src/a.go"))]),
            Deny,
            &[D3],
            |d| texts(d).contains("minimum category"),
        );
        let mut c = case();
        c.control.policy = c.control.ontology.policy("cnsa-2.0").unwrap().clone();
        c.control.min_category = 5;
        row(
            "D3 not allowed by the policy",
            c.with(vec![new(pqc("p", "SLH-DSA-SHA2-256s", 5, "src/a.go"))]),
            Deny,
            &[D3],
            |d| texts(d).contains("not allowed by the policy"),
        );

        // Ask.
        row(
            "A1 gone",
            case().with(vec![gone(rsa("a", "src/a.go"))]),
            Ask,
            &[A1],
            any,
        );
        row(
            "A2 moved",
            case().with(vec![moved("src/a.go")]),
            Ask,
            &[A2],
            |d| texts(d).contains("src/a.go:1") && texts(d).contains("src/a.go:9"),
        );
        row(
            "A2 changed",
            case().with(vec![changed("src/a.go")]),
            Ask,
            &[A2],
            |d| texts(d).contains("key size 2048 → 4096") && !texts(d).contains("algorithm"),
        );
        let mut b = rsa("r", "store/a.go");
        b.tier = Some(4);
        b.stage = Some(3);
        let mut h = b.clone();
        h.tier = Some(5);
        h.stage = None;
        let mut p = pair(State::Same, Some(b), Some(h));
        p.reclassified = true;
        row("A2 reclassified", case().with(vec![p]), Ask, &[A2], |d| {
            texts(d).contains("tier 4 → 5") && texts(d).contains("leaves the scope of stage 3")
        });
        let mut b = fd("t", Kind::TrustStore, Signature, "x", "vendor/ca.pem");
        b.algorithms = vec!["ML-DSA-65".into()];
        let mut h = b.clone();
        h.algorithms = vec!["ML-DSA-65".into(), "RSA".into()];
        row(
            "A2 trust store set changed",
            case().with(vec![pair(State::Changed, Some(b), Some(h))]),
            Ask,
            &[A2],
            any,
        );
        row(
            "A3 pqc removed",
            case().with(vec![gone(pqc("p", "ML-KEM-768", 3, "src/a.go"))]),
            Ask,
            &[A3],
            any,
        );
        row(
            "A4 new classical capability",
            case().with(vec![new(cap(
                "c",
                CapabilityValue::ClassicalOnly,
                "nginx.conf",
            ))]),
            Ask,
            &[A4],
            any,
        );
        let old = cap("c1", CapabilityValue::PqOn, "nginx.conf");
        row(
            "A4 second pq-on list in a file that holds one",
            case().with(vec![
                pair(State::Same, Some(old.clone()), Some(old)),
                new(cap("c2", CapabilityValue::PqOn, "nginx.conf")),
            ]),
            Ask,
            &[A4],
            any,
        );
        let b = cap("c", CapabilityValue::PqOn, "nginx.conf");
        let h = cap("c", CapabilityValue::PqAvailable, "nginx.conf");
        row(
            "A4 lowered",
            case().with(vec![pair(State::Lowered, Some(b.clone()), Some(h))]),
            Ask,
            &[A4],
            any,
        );
        row("A4 removed", case().with(vec![gone(b)]), Ask, &[A4], any);
        row(
            "A5 new rsa in a test path",
            case().with(vec![new(rsa("a", "tests/a.go"))]),
            Ask,
            &[A5],
            any,
        );
        let mut w = rsa("a", "src/a.go");
        w.labels = vec![Label::Waived];
        row(
            "A5 new rsa under a waiver",
            case().with(vec![new(w)]),
            Ask,
            &[A5],
            any,
        );
        let mut c = case();
        c.control.min_category = 5;
        row(
            "A5 pqc below the minimum in vendor",
            c.with(vec![new(pqc("p", "ML-KEM-768", 3, "vendor/a.go"))]),
            Ask,
            &[A5],
            any,
        );
        let mut aes = fd("s", Kind::LegacyUse, SymmetricCipher, "AES-128", "src/a.go");
        aes.tier = Some(5);
        aes.key_size = Some(KeySize::Bits(128));
        row(
            "A6 new tier 5 symmetric",
            case().with(vec![new(aes)]),
            Ask,
            &[A6],
            |d| {
                texts(d).contains("key under 256 bits; tier 5 only because no `persisted` asset contains this path")
            },
        );
        row(
            "A6 new tier 5 hash",
            case().with(vec![new(md5("m", "src/a.go"))]),
            Ask,
            &[A6],
            any,
        );
        let mut unk = fd("s", Kind::LegacyUse, SymmetricCipher, "AES", "tests/a.go");
        unk.tier = Some(5);
        unk.key_size = Some(KeySize::Unknown);
        row(
            "A7 new symmetric of unknown size",
            case().with(vec![new(unk)]),
            Ask,
            &[A7],
            any,
        );
        let sel = fd("s", Kind::Selection, SymmetricCipher, "AES", "src/a.go");
        row(
            "A7 new selection",
            case().with(vec![new(sel.clone())]),
            Ask,
            &[A7],
            any,
        );
        row(
            "A7 changed file holds a selection",
            case()
                .with(vec![pair(State::Same, Some(sel.clone()), Some(sel))])
                .changing("src/a.go"),
            Ask,
            &[A7],
            any,
        );
        let mut unk = fd("s", Kind::LegacyUse, SymmetricCipher, "AES", "store/a.go");
        unk.tier = Some(4);
        unk.key_size = Some(KeySize::Unknown);
        row(
            "A7 changed file holds an unknown-size symmetric use in a persisted asset",
            case()
                .with(vec![pair(State::Same, Some(unk.clone()), Some(unk))])
                .changing("store/a.go"),
            Ask,
            &[A7],
            any,
        );
        let mut s = rsa("s", "src/A.java");
        s.evidence = Evidence::Screened;
        row(
            "A8 new screened hit",
            case().with(vec![new(s.clone())]),
            Ask,
            &[A8],
            any,
        );
        s.line = 5;
        let mut c = case()
            .with(vec![pair(State::Same, Some(s.clone()), Some(s))])
            .changing("src/A.java");
        c.lines.insert("src/A.java".into(), vec![(4, 6)]);
        row("A8 changed line holds a screened hit", c, Ask, &[A8], any);

        let mut c = case().changing("api/Main.java");
        c.scan.screened_only = vec!["api/Main.java".into()];
        row("A9 screened file in an asset", c, Ask, &[A9], any);
        let mut c = case().changing("conf/nginx.conf");
        c.scan.not_assessed = vec![unread(
            "too large (over the 1 MiB size cap): not read",
            "conf/nginx.conf",
        )];
        row("A9 unreadable file of a ruled kind", c, Ask, &[A9], any);
        let mut c = case().changing("api/lib.so");
        c.scan.not_assessed = vec![unread(BINARY_NOT_READ, "api/lib.so")];
        row("A9 binary in an asset", c, Ask, &[A9], any);
        row(
            "A9 jks anywhere",
            case().changing("x/keys.jks"),
            Ask,
            &[A9],
            any,
        );
        let mut c = case();
        c.changed = vec![file("deps/sub", Status::Modified, "160000")];
        row("A9 submodule pointer", c, Ask, &[A9], any);
        let mut c = case();
        c.changed = vec![ChangedFile {
            old_mode: None,
            ..file("out", Status::Added, "120000")
        }];
        c.tree = Mem(vec![Entry {
            path: "out".into(),
            kind: EntryKind::LinkOutside,
            size: 0,
        }]);
        row("A9 new link out of the root", c, Ask, &[A9], any);
        let mut dep = fd("d", Kind::Dependency, Protocol, "x", "package.json");
        dep.rule = "dep-legacy-bearing".into();
        dep.evidence = Evidence::Manifest;
        row(
            "A10 legacy-bearing dependency",
            case().with(vec![new(dep)]),
            Ask,
            &[A10],
            any,
        );
        row(
            "A11 chooses_in file",
            case().changing("store/algo.yaml"),
            Ask,
            &[A11],
            any,
        );
        let mut c = case();
        c.edits = vec![reason(A12, ".pqc-anything/config.yaml")];
        row("A12 control edit", c, Ask, &[A12], any);
        let mut u = pqc("p", "ML-KEM-768", 3, "src/a.go");
        u.rule = "mine-pqc".into();
        u.evidence = Evidence::Source;
        row(
            "A13 user-rule pqc use",
            case().with(vec![new(u)]),
            Ask,
            &[A13],
            any,
        );
        let mut c = case();
        c.control.policy.hybrid = HybridSetting::Ask;
        row(
            "A13 hybrid under ask",
            c.with(vec![new(pqc("p", "X25519MLKEM768", 3, "src/nginx.conf"))]),
            Ask,
            &[A13],
            any,
        );
        let mut c = case();
        c.witnesses = vec![read("api", PqPreferred)];
        c.same_commit = true;
        row("A14 nightly above", c, Ask, &[A14], |d| {
            d.notices.is_empty()
        });

        // A changed PQC use: its base is a removal (A3), its head an addition (D3, A5, A13).
        let pqc_changed = |from: (&str, u8), to: (&str, u8), path: &str| {
            let b = pqc("p", from.0, from.1, path);
            let mut h = pqc("p", to.0, to.1, path);
            h.line = 2;
            pair(State::Changed, Some(b), Some(h))
        };
        row(
            "changed PQC use, head accepted",
            case().with(vec![pqc_changed(
                ("ML-KEM-768", 3),
                ("ML-KEM-1024", 5),
                "src/a.go",
            )]),
            Ask,
            &[A3],
            |d| texts(d).contains("PQC use ML-KEM-768 removed"),
        );
        let mut c = case();
        c.control.min_category = 5;
        row(
            "changed PQC use, head below the minimum",
            c.with(vec![pqc_changed(
                ("ML-KEM-1024", 5),
                ("ML-KEM-768", 3),
                "src/a.go",
            )]),
            Deny,
            &[D3, A3],
            |d| texts(d).contains("new PQC use ML-KEM-768"),
        );
        let mut c = case();
        c.control.min_category = 5;
        row(
            "changed PQC use in a test path, head below the minimum",
            c.with(vec![pqc_changed(
                ("ML-KEM-1024", 5),
                ("ML-KEM-768", 3),
                "tests/a.go",
            )]),
            Ask,
            &[A3, A5],
            any,
        );
        let mut c = case();
        c.control.policy.hybrid = HybridSetting::Ask;
        row(
            "changed PQC use, head a hybrid under ask",
            c.with(vec![pqc_changed(
                ("ML-KEM-768", 3),
                ("X25519MLKEM768", 3),
                "src/nginx.conf",
            )]),
            Ask,
            &[A3, A13],
            any,
        );
        let mut doc = rsa("a", "docs/a.md");
        doc.path_class = PathClass::Doc;
        row(
            "new legacy use in a doc path",
            case().with(vec![new(doc.clone())]),
            Allow,
            &[],
            |d| d.notes.iter().any(|n| n.contains("doc path")),
        );
        row(
            "legacy use gone from a doc path",
            case().with(vec![gone(doc)]),
            Allow,
            &[],
            |d| d.notes.iter().any(|n| n.contains("doc path")),
        );

        // Contrasts that stay allow.
        let mut e = pqc("p", "ML-KEM-768", 3, "src/a.go");
        e.rule = case()
            .rules
            .rules
            .iter()
            .find(|r| r.embedded && r.kind == Kind::PqcUse)
            .unwrap()
            .id
            .clone();
        e.evidence = Evidence::Source;
        row(
            "embedded-rule pqc use",
            case().with(vec![new(e)]),
            Allow,
            &[],
            any,
        );
        row(
            "hybrid under allow",
            case().with(vec![new(pqc("p", "X25519MLKEM768", 3, "src/nginx.conf"))]),
            Allow,
            &[],
            any,
        );
        let mut c = case();
        c.witnesses = vec![read("api", PqPreferred)];
        c.expected = expect("api", PqPreferred);
        row("witness equal", c, Allow, &[], |d| d.notices.is_empty());

        // Precedence.
        let mut c = case().with(vec![new(rsa("a", "src/a.go"))]);
        c.errors = vec![reason(E1, "")];
        row("E with D is error", c, Error, &[E1, D1], any);
        row(
            "D with A is deny",
            case().with(vec![new(rsa("a", "src/a.go")), gone(rsa("b", "src/b.go"))]),
            Deny,
            &[D1, A1],
            any,
        );

        // Notes: allow with a note.
        let mut c = case().changing("bin/tool");
        c.scan.not_assessed = vec![unread(BINARY_NOT_READ, "bin/tool")];
        row("binary outside every asset", c, Allow, &[], noted);
        let mut c = case().changing("lib/X.java");
        c.scan.screened_only = vec!["lib/X.java".into()];
        row("screened file outside assets, no hit", c, Allow, &[], noted);
        row(
            "test path legacy gone",
            case().with(vec![gone(rsa("a", "tests/a.go"))]),
            Allow,
            &[],
            noted,
        );
        row(
            "test path legacy moved",
            case().with(vec![moved("tests/a.go")]),
            Allow,
            &[],
            noted,
        );
        row(
            "test path legacy changed",
            case().with(vec![changed("tests/a.go")]),
            Allow,
            &[],
            noted,
        );
        row(
            "new tier 5 in vendor",
            case().with(vec![new(md5("m", "vendor/a.go"))]),
            Allow,
            &[],
            noted,
        );
        row(
            "tier 5 gone",
            case().with(vec![gone(md5("m", "src/a.go"))]),
            Allow,
            &[],
            noted,
        );
        let mut c = case().changing("api/logo.png");
        c.scan.not_assessed = vec![unread(BINARY_NOT_READ, "api/logo.png")];
        row("png inside an asset", c, Allow, &[], noted);

        // Notice.
        let mut c = case();
        c.witnesses = vec![read("api", PqPreferred)];
        row("witness above on a change", c, Allow, &[], |d| {
            d.notices.len() == 1
                && d.notices[0]
                    .contains("posture above the record; raise the expectation to protect it")
        });

        for (name, c, verdict, want, check) in &rows {
            let d = c.run();
            assert_eq!(d.verdict, *verdict, "{name}: {d:#?}");
            assert_eq!(&codes(&d), want, "{name}: {d:#?}");
            assert!(check(&d), "{name}: {d:#?}");
        }
        // Every code has a row that triggers it.
        let all = [
            E1, E2, E3, E4, D1, D2, D3, A1, A2, A3, A4, A5, A6, A7, A8, A9, A10, A11, A12, A13, A14,
        ];
        for code in all {
            assert!(rows.iter().any(|r| r.3 == [code]), "no row for {code:?}");
        }
    }

    #[test]
    fn reasons_follow_decision_7() {
        let mut c = case().with(vec![
            pqc_low("p", "src/p.go"),
            new(rsa("z1", "src/b.go")),
            new(rsa("a1", "src/b.go")),
            new(rsa("x", "src/a.go")),
            gone(pqc("q", "ML-KEM-768", 3, "src/q.go")),
            changed("src/c.go"),
            moved("src/z.go"),
            gone(rsa("g", "src/g.go")),
        ]);
        c.control.min_category = 5;
        c.witnesses = vec![read("api", Classical)];
        c.expected = expect("api", PqPreferred);
        c.edits = vec![
            reason(A12, ".pqc-anything/a.yaml"),
            Reason {
                lowers: true,
                ..reason(A12, ".pqc-anything/z.yaml")
            },
        ];
        c.errors = vec![reason(E3, "b"), reason(E1, "z")];
        let d = c.run();
        let got: Vec<(Code, Vec<String>)> = d
            .reasons
            .iter()
            .map(|r| (r.code, r.paths.clone()))
            .collect();
        let p = |s: &str| vec![s.to_string()];
        assert_eq!(
            got,
            vec![
                (E1, p("z")),
                (E3, p("b")),
                (D2, vec![]),
                (D1, p("src/a.go")),
                (D1, p("src/b.go")),
                (D1, p("src/b.go")),
                (D3, p("src/p.go")),
                (A12, p(".pqc-anything/z.yaml")),
                (A12, p(".pqc-anything/a.yaml")),
                (A1, p("src/g.go")),
                (A2, p("src/z.go")),
                (A2, p("src/c.go")),
                (A3, p("src/q.go")),
            ]
        );
        // Within a code and path, by finding id.
        assert!(
            d.reasons[4].text.contains("a1") && d.reasons[5].text.contains("z1"),
            "{d:#?}"
        );
        assert_eq!(d.verdict, Error);
    }

    fn pqc_low(id: &str, path: &str) -> Pair {
        new(pqc(id, "ML-KEM-768", 3, path))
    }

    /// What `decide` gives for one pair of each state and kind, alone, in a product path (trust
    /// stores are always `vendor`). `None`: matching never makes that pair. The match has no
    /// wildcard arm, so a new `State` or `Kind` does not compile until it is placed here.
    fn expected(s: State, k: &Kind) -> Option<(Verdict, Vec<Code>)> {
        let v = |v: Verdict, c: &[Code]| Some((v, c.to_vec()));
        match (s, k) {
            // Nothing changed. Reclassification, changed files and changed lines have own rows.
            (State::Same, _) => v(Allow, &[]),
            (State::New, Kind::LegacyUse) => v(Deny, &[D1]),
            (State::New, Kind::PqcUse) => v(Allow, &[]), // accepted by the policy
            (State::New, Kind::Capability) => v(Allow, &[]), // pq-on, the only one in its file
            (State::New, Kind::Selection) => v(Ask, &[A7]),
            (State::New, Kind::Dependency) => v(Ask, &[A10]),
            (State::New, Kind::TrustStore) => v(Ask, &[A2]),
            (State::Gone, Kind::LegacyUse) => v(Ask, &[A1]),
            (State::Gone, Kind::PqcUse) => v(Ask, &[A3]),
            (State::Gone, Kind::Capability) => v(Ask, &[A4]),
            // What replaces a run-time choice is a fixed use with its own finding.
            (State::Gone, Kind::Selection) => v(Allow, &[]),
            // A dependency is not a use: the uses it brought are judged by their own findings.
            (State::Gone, Kind::Dependency) => v(Allow, &[]),
            (State::Gone, Kind::TrustStore) => v(Ask, &[A2]),
            (State::Moved, Kind::LegacyUse) => v(Ask, &[A2]),
            // Pass 3 of matching pairs legacy uses only.
            (
                State::Moved,
                Kind::PqcUse
                | Kind::Capability
                | Kind::Selection
                | Kind::Dependency
                | Kind::TrustStore,
            ) => None,
            (State::Changed, Kind::LegacyUse) => v(Ask, &[A2]),
            (State::Changed, Kind::PqcUse) => v(Ask, &[A3]), // the head is accepted
            (State::Changed, Kind::Selection) => v(Ask, &[A7]),
            (State::Changed, Kind::TrustStore) => v(Ask, &[A2]),
            // Same id: same rule, manifest and package, so the same library is brought.
            (State::Changed, Kind::Dependency) => v(Allow, &[]),
            // A capability is compared by value: raised, lowered or other, never changed.
            (State::Changed, Kind::Capability) => None,
            (State::Raised, Kind::Capability) => v(Allow, &[]),
            (State::Lowered | State::Other, Kind::Capability) => v(Ask, &[A4]),
            (
                State::Raised | State::Lowered | State::Other,
                Kind::LegacyUse
                | Kind::PqcUse
                | Kind::Selection
                | Kind::Dependency
                | Kind::TrustStore,
            ) => None,
        }
    }

    #[test]
    fn every_state_and_kind_is_judged() {
        let sample = |k: &Kind| match k {
            Kind::LegacyUse => rsa("x", "src/a.go"),
            Kind::PqcUse => pqc("x", "ML-KEM-768", 3, "src/a.go"),
            Kind::Capability => cap("x", CapabilityValue::PqOn, "nginx.conf"),
            Kind::Selection => fd("x", Kind::Selection, SymmetricCipher, "AES", "src/a.go"),
            Kind::Dependency => {
                let mut d = fd("x", Kind::Dependency, Protocol, "x", "package.json");
                d.rule = "dep-legacy-bearing".into();
                d.evidence = Evidence::Manifest;
                d
            }
            Kind::TrustStore => {
                let mut t = fd("x", Kind::TrustStore, Signature, "x", "vendor/ca.pem");
                t.algorithms = vec!["ML-DSA-65".into()];
                t
            }
        };
        // The base and head of a paired state.
        let two = |s: State, k: &Kind| {
            let (mut b, mut h) = (sample(k), sample(k));
            match (s, k) {
                (State::Moved, _) => {
                    b.function = Some("old".into());
                    h.function = Some("new".into());
                }
                (State::Changed, Kind::LegacyUse) => h.key_size = Some(KeySize::Bits(4096)),
                (State::Changed, Kind::PqcUse) => {
                    h.algorithm = Some("ML-KEM-1024".into());
                    h.category = Some(5);
                }
                (State::Changed, Kind::TrustStore) => h.algorithms.push("RSA".into()),
                (State::Changed, _) => h.algorithm = Some("AES-128".into()),
                (State::Raised, _) => b.capability = Some(CapabilityValue::PqAvailable),
                (State::Lowered, _) => h.capability = Some(CapabilityValue::PqAvailable),
                (State::Other, _) => h.capability = Some(CapabilityValue::Unknown),
                _ => {}
            }
            (b, h)
        };
        let states = [
            State::Same,
            State::New,
            State::Gone,
            State::Moved,
            State::Changed,
            State::Raised,
            State::Lowered,
            State::Other,
        ];
        let kinds = [
            Kind::LegacyUse,
            Kind::PqcUse,
            Kind::Capability,
            Kind::Selection,
            Kind::Dependency,
            Kind::TrustStore,
        ];
        let mut judged = 0;
        for s in states {
            for k in &kinds {
                let Some((verdict, want)) = expected(s, k) else {
                    continue;
                };
                let p = match s {
                    State::New => new(sample(k)),
                    State::Gone => gone(sample(k)),
                    _ => {
                        let (b, h) = two(s, k);
                        pair(s, Some(b), Some(h))
                    }
                };
                let d = case().with(vec![p]).run();
                assert_eq!(
                    (d.verdict, codes(&d)),
                    (verdict, want),
                    "{s:?} {k:?}: {d:#?}"
                );
                judged += 1;
            }
        }
        assert_eq!(judged, 27);
    }

    /// The text output of the A2 reason of a use whose algorithm and key size both change.
    fn a2_text(path: &str) -> Vec<String> {
        let mut p = changed(path);
        p.head.as_mut().unwrap().algorithm = Some("DH".into());
        let d = case().with(vec![p]).changing(path).run();
        let mut s = String::new();
        crate::report::text::reason_lines(&mut s, &d.reasons);
        let lines: Vec<String> = s.lines().map(str::to_string).collect();
        let at = lines.iter().position(|l| l.starts_with("  A2 ")).unwrap();
        // The A2 block runs to the next reason.
        let end = lines[at + 1..]
            .iter()
            .position(|l| !l.starts_with("   "))
            .map_or(lines.len(), |n| at + 1 + n);
        lines[at..end].to_vec()
    }

    #[test]
    fn a_reason_of_several_lines_prints_each_line_apart() {
        let got = a2_text("api/a.go");
        assert_eq!(got.len(), 4, "{got:#?}");
        assert!(
            got[0].starts_with("  A2 RSA use changed at api/a.go"),
            "{got:#?}"
        );
        assert_eq!(got[1], "     algorithm RSA → DH", "{got:#?}");
        assert_eq!(got[2], "     key size 2048 → 4096", "{got:#?}");
        assert_eq!(got[3], "    api/a.go", "{got:#?}");

        // A newline inside a path stays escaped on its line: it never starts a line of its own.
        let got = a2_text("api/a\nb.go");
        assert_eq!(got.len(), 4, "{got:#?}");
        assert!(
            got[0].starts_with("  A2 RSA use changed at api/a\\u{a}b.go"),
            "{got:#?}"
        );
        assert_eq!(got[3], "    api/a\\u{a}b.go", "{got:#?}");
    }

    #[test]
    fn exit_codes() {
        assert_eq!([Allow, Deny, Ask, Error].map(Verdict::exit), [0, 1, 2, 3]);
    }

    #[test]
    fn decide_is_deterministic() {
        let c = case().with(vec![
            new(rsa("a", "src/a.go")),
            moved("src/z.go"),
            gone(md5("m", "src/a.go")),
        ]);
        assert_eq!(format!("{:?}", c.run()), format!("{:?}", c.run()));
    }

    #[test]
    fn a_target_the_reclassification_leaves_is_named() {
        let mut c = case();
        c.control.targets = vec![Target {
            dimension: KeyExchange,
            date: "2028-01-01".into(),
            posture: None,
            asset: Some("api".into()),
        }];
        let b = rsa("r", "api/a.go");
        let mut h = b.clone();
        h.asset = None;
        h.path = "lib/a.go".into();
        let mut p = pair(State::Same, Some(b), Some(h));
        p.reclassified = true;
        let d = c.with(vec![p]).run();
        assert_eq!(codes(&d), [A2]);
        assert!(texts(&d).contains("asset api → none"), "{d:#?}");
        assert!(
            texts(&d).contains("leaves the target key_exchange 2028-01-01"),
            "{d:#?}"
        );
    }
}
