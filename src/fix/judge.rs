//! The judgment of a fix (Plan 7, decision 6): `gate::check_trees` on the tree before and the tree
//! after must see exactly the expected change.

use crate::gate::matching::{Pair, State, word};
use crate::gate::rules::{Code, Decision, Verdict, capability_removed, pqc_unidentified};
use crate::model::Kind;

/// What one fix must change.
pub struct Expected<'a> {
    /// The id of the finding the fix is for.
    pub target: &'a str,
    /// `State::Raised`, or `State::Gone` (word `removed`) when the finding disappears.
    pub state: State,
    /// The edited file.
    pub path: &'a str,
    /// The algorithm of the group added: new PQC uses of it in `path` are expected.
    pub adds: Option<&'a str>,
}

/// `Ok` when the verdict is `allow`, the target pair has the expected state and every other pair
/// is `unchanged` or an expected new PQC use. Otherwise the rejection: the decision's reasons as
/// `<code> <text>`, then one line per unexpected pair. The lines are raw: the printer escapes.
///
/// Two `ask` reasons are part of the fix. A4 sends every `removed` capability to a human, so when
/// the target is expected `removed`, its own A4 reason is excused. A13 sends a new PQC use from
/// source to a human because the tool names no library for it, so the A13 reason of each new use
/// the fix added, from the target's own rule, is excused. The rest must still be empty.
pub fn accept(e: &Expected, pairs: &[Pair], d: &Decision) -> Result<(), Vec<String>> {
    let is_target = |p: &Pair| p.base.iter().chain(&p.head).any(|f| f.id == e.target);
    let added_by_fix = |p: &Pair| {
        p.state == State::New
            && p.head.as_ref().is_some_and(|h| {
                h.kind == Kind::PqcUse
                    && h.path == e.path
                    && e.adds.is_some()
                    && h.algorithm.as_deref() == e.adds
            })
    };
    let excused = pairs
        .iter()
        .filter(|p| e.state == State::Gone && p.state == State::Gone && is_target(p))
        .filter_map(|p| p.base.as_ref())
        .map(capability_removed)
        .next();
    let rule = pairs
        .iter()
        .find(|p| is_target(p))
        .and_then(|p| p.base.as_ref().or(p.head.as_ref()))
        .map(|f| f.rule.as_str());
    let unidentified: Vec<String> = pairs
        .iter()
        .filter(|p| added_by_fix(p))
        .filter_map(|p| p.head.as_ref())
        .filter(|h| Some(h.rule.as_str()) == rule)
        .map(pqc_unidentified)
        .collect();
    let mut out = vec![];
    for r in &d.reasons {
        if r.code == Code::A4 && Some(&r.text) == excused.as_ref()
            || r.code == Code::A13 && unidentified.contains(&r.text)
        {
            continue;
        }
        let lines = if r.lines.is_empty() {
            std::slice::from_ref(&r.text)
        } else {
            &r.lines[..]
        };
        out.extend(lines.iter().map(|l| format!("{:?} {l}", r.code)));
    }
    if d.verdict != Verdict::Allow && d.reasons.is_empty() {
        out.push(format!("verdict {:?}", d.verdict).to_lowercase());
    }
    let mut seen = false;
    for p in pairs {
        let ok = if is_target(p) {
            seen = true;
            p.state == e.state
        } else {
            p.state == State::Same || added_by_fix(p)
        };
        if !ok {
            let Some(f) = p.head.as_ref().or(p.base.as_ref()) else {
                out.push(format!(
                    "{} a pair without a finding: not part of this fix",
                    word(p)
                ));
                continue;
            };
            out.push(format!(
                "{} {} {}:{} ({}): not part of this fix",
                word(p),
                f.rule,
                f.path,
                f.line,
                f.matched
            ));
        }
    }
    if !seen {
        out.push(format!("finding {} is in neither tree", e.target));
    }
    if out.is_empty() { Ok(()) } else { Err(out) }
}
