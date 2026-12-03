//! Pairs the findings of a base commit with those of a head commit and names each pair's state.

use crate::model::{CapabilityValue, Finding, Kind};
use serde::Serialize;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum State {
    Same,
    New,
    Gone,
    Moved,
    Changed,
    Raised,
    Lowered,
    Other,
}

#[derive(Debug, Clone, Serialize)]
pub struct Pair {
    pub state: State,
    pub base: Option<Finding>,
    pub head: Option<Finding>,
    pub reclassified: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Base,
    Head,
}

/// How a base finding was paired with a head finding.
#[derive(Clone, Copy, PartialEq)]
enum How {
    /// By id or by rename: the state comes from comparing the two findings.
    Plain,
    Changed,
    Moved,
}

/// Pass 1: equal id. Pass 2: renamed path, same rule, function and text. Pass 3, legacy uses
/// only: `changed` for every base finding first, then `moved` among what is left. The rest is
/// `new` or `gone`. See decision 2 of the Plan 5 design.
///
/// `functions(side, path)` must give `Some(set)` for every source-language file that the pair
/// touches, `Some(empty)` when the file is absent on that side, and `None` for a non-source or
/// partly parsed file. A pair is `moved` only when all four lists it needs are `Some`.
pub fn match_findings(
    base: &[Finding],
    head: &[Finding],
    renames: &BTreeMap<String, String>,
    functions: &dyn Fn(Side, &str) -> Option<BTreeSet<String>>,
) -> Vec<Pair> {
    // Sorted indices make the pairing independent of the order the scans listed findings in.
    let order = |v: &[Finding]| {
        let mut i: Vec<usize> = (0..v.len()).collect();
        i.sort_by_key(|&a| (&v[a].path, v[a].line, &v[a].id));
        i
    };
    let (bo, ho) = (order(base), order(head));
    let mut used = vec![false; head.len()];
    let mut paired: Vec<Option<(usize, How)>> = vec![None; base.len()];
    let mut sweep =
        |how: How, wanted: &dyn Fn(&Finding) -> bool, ok: &dyn Fn(&Finding, &Finding) -> bool| {
            for &bi in &bo {
                let b = &base[bi];
                if paired[bi].is_some() || !wanted(b) {
                    continue;
                }
                if let Some(&hi) = ho.iter().find(|&&hi| !used[hi] && ok(b, &head[hi])) {
                    used[hi] = true;
                    paired[bi] = Some((hi, how));
                }
            }
        };
    let legacy = |f: &Finding| f.kind == Kind::LegacyUse;
    let new_path = |p: &str| renames.get(p).map_or_else(|| p.to_string(), Clone::clone);
    let old_path = |p: &str| {
        renames
            .iter()
            .find(|(_, v)| v.as_str() == p)
            .map_or_else(|| p.to_string(), |(k, _)| k.clone())
    };
    // Function lists are asked for once per (side, path).
    let cache = RefCell::new(BTreeMap::<(bool, String), Option<BTreeSet<String>>>::new());
    let fns = |side: Side, path: &str| {
        cache
            .borrow_mut()
            .entry((side == Side::Head, path.to_string()))
            .or_insert_with(|| functions(side, path))
            .clone()
    };
    let moved_ok = |b: &Finding, h: &Finding| {
        let (Some(bf), Some(hf)) = (&b.function, &h.function) else {
            return false;
        };
        match (
            fns(Side::Base, &b.path),
            fns(Side::Head, &new_path(&b.path)),
            fns(Side::Head, &h.path),
            fns(Side::Base, &old_path(&h.path)),
        ) {
            (Some(_), Some(in_head), Some(_), Some(in_base)) => {
                !in_head.contains(bf) && !in_base.contains(hf)
            }
            _ => false,
        }
    };

    sweep(How::Plain, &|_| true, &|b, h| {
        h.id == b.id && h.kind == b.kind
    });
    sweep(How::Plain, &|b| renames.contains_key(&b.path), &|b, h| {
        h.rule == b.rule
            && h.path == new_path(&b.path)
            && h.function == b.function
            && h.matched == b.matched
    });
    sweep(How::Changed, &legacy, &|b, h| {
        legacy(h)
            && h.evidence == b.evidence
            && h.path == new_path(&b.path)
            && h.function == b.function
            && h.primitive == b.primitive
    });
    sweep(How::Moved, &legacy, &|b, h| {
        legacy(h) && h.rule == b.rule && h.matched == b.matched && moved_ok(b, h)
    });

    let mut out = Vec::new();
    for (bi, p) in paired.iter().enumerate() {
        out.push(match *p {
            Some((hi, how)) => {
                let (b, h) = (&base[bi], &head[hi]);
                let state = match how {
                    How::Plain => compare(b, h),
                    How::Changed => State::Changed,
                    How::Moved => State::Moved,
                };
                let reclassified = b.path_class != h.path_class || b.asset != h.asset;
                Pair {
                    state,
                    base: Some(b.clone()),
                    head: Some(h.clone()),
                    reclassified,
                }
            }
            None => Pair {
                state: State::Gone,
                base: Some(base[bi].clone()),
                head: None,
                reclassified: false,
            },
        });
    }
    for h in head.iter().zip(&used).filter(|(_, u)| !**u).map(|(h, _)| h) {
        out.push(Pair {
            state: State::New,
            base: None,
            head: Some(h.clone()),
            reclassified: false,
        });
    }
    // Base position first (head position for a new finding), then head position, then ids.
    let pos = |f: &Option<Finding>| f.as_ref().map(|f| (f.path.clone(), f.line, f.id.clone()));
    out.sort_by_key(|p| {
        let first = pos(&p.base).or_else(|| pos(&p.head));
        (first, pos(&p.head), pos(&p.base))
    });
    out
}

/// The state of two findings that are known to be the same use.
fn compare(b: &Finding, h: &Finding) -> State {
    match b.kind {
        Kind::LegacyUse | Kind::Selection if b.key_size != h.key_size => State::Changed,
        Kind::TrustStore => {
            fn set(f: &Finding) -> BTreeSet<&String> {
                f.algorithms.iter().collect()
            }
            if set(b) == set(h) {
                State::Same
            } else {
                State::Changed
            }
        }
        Kind::Capability => compare_capability(b, h),
        // Any other kind: another algorithm under the same id (a selection read from a changed file).
        _ if b.algorithm != h.algorithm => State::Changed,
        _ => State::Same,
    }
}

fn compare_capability(b: &Finding, h: &Finding) -> State {
    if b.capability == h.capability {
        return if b.capability_source == h.capability_source {
            State::Same
        } else {
            State::Other
        };
    }
    let rank = |f: &Finding| f.capability.as_ref().and_then(CapabilityValue::rank);
    match (rank(b), rank(h)) {
        (Some(x), Some(y)) if y > x => State::Raised,
        (Some(_), Some(_)) => State::Lowered,
        _ => State::Other,
    }
}

/// The design's word: unchanged, new, gone, moved, changed, pqc-added, pqc-removed, raised, lowered, other, removed.
pub fn word(p: &Pair) -> &'static str {
    let kind = p.base.as_ref().or(p.head.as_ref()).map(|f| &f.kind);
    match (p.state, kind) {
        (State::Same, _) => "unchanged",
        (State::New, Some(Kind::PqcUse)) => "pqc-added",
        (State::New, _) => "new",
        (State::Gone, Some(Kind::PqcUse)) => "pqc-removed",
        (State::Gone, Some(Kind::Capability)) => "removed",
        (State::Gone, _) => "gone",
        (State::Moved, _) => "moved",
        (State::Changed, _) => "changed",
        (State::Raised, _) => "raised",
        (State::Lowered, _) => "lowered",
        (State::Other, _) => "other",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::classify::blank;
    use crate::model::{KeySize, Primitive, Primitive::*};

    fn f(id: &str, kind: Kind, prim: Primitive, alg: &str, path: &str, line: u32) -> Finding {
        let mut x = blank(kind, prim, Some(alg), path);
        x.id = id.into();
        x.line = line;
        x
    }
    fn legacy(id: &str, alg: &str, path: &str, line: u32) -> Finding {
        f(id, Kind::LegacyUse, Signature, alg, path, line)
    }
    fn cap(id: &str, v: CapabilityValue, src: &str) -> Finding {
        let mut x = f(id, Kind::Capability, Protocol, "x", "nginx.conf", 1);
        x.capability = Some(v);
        x.capability_source = Some(src.into());
        x
    }
    fn none(_: Side, _: &str) -> Option<BTreeSet<String>> {
        None
    }
    fn run(b: &[Finding], h: &[Finding]) -> Vec<Pair> {
        match_findings(b, h, &BTreeMap::new(), &none)
    }
    fn set(names: &[&str]) -> Option<BTreeSet<String>> {
        Some(names.iter().map(|s| s.to_string()).collect())
    }

    #[test]
    fn equal_ids_are_same() {
        let a = legacy("a", "rsa", "x.go", 3);
        let p = run(std::slice::from_ref(&a), std::slice::from_ref(&a));
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].state, State::Same);
        assert_eq!(word(&p[0]), "unchanged");
        assert!(!p[0].reclassified);
    }

    #[test]
    fn head_only_is_new_and_base_only_is_gone() {
        let p = run(&[], &[legacy("a", "rsa", "x.go", 3)]);
        assert_eq!((p[0].state, word(&p[0])), (State::New, "new"));
        let p = run(&[legacy("a", "rsa", "x.go", 3)], &[]);
        assert_eq!((p[0].state, word(&p[0])), (State::Gone, "gone"));
    }

    #[test]
    fn renamed_path_pairs_with_no_state() {
        let mut b = legacy("b", "rsa", "old.go", 3);
        b.function = Some("F".into());
        let mut h = legacy("h", "rsa", "new.go", 3);
        h.function = Some("F".into());
        let r = BTreeMap::from([("old.go".to_string(), "new.go".to_string())]);
        let p = match_findings(&[b], &[h], &r, &none);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].state, State::Same);
    }

    #[test]
    fn other_algorithm_in_same_function_is_changed() {
        let mut b = legacy("b", "rsa", "x.go", 3);
        b.function = Some("F".into());
        let mut h = legacy("h", "ecdsa", "x.go", 4);
        h.function = Some("F".into());
        h.matched = "other".into();
        let p = run(&[b], &[h]);
        assert_eq!(p.len(), 1);
        assert_eq!((p[0].state, word(&p[0])), (State::Changed, "changed"));
    }

    fn moved_pair() -> (Finding, Finding) {
        let mut b = legacy("b", "rsa", "x.go", 3);
        b.function = Some("old".into());
        let mut h = legacy("h", "rsa", "x.go", 9);
        h.function = Some("new".into());
        (b, h)
    }

    #[test]
    fn same_rule_and_text_in_renamed_function_is_moved() {
        let (b, h) = moved_pair();
        let fns = |s: Side, _: &str| match s {
            Side::Base => set(&["old"]),
            Side::Head => set(&["new"]),
        };
        let p = match_findings(&[b], &[h], &BTreeMap::new(), &fns);
        assert_eq!(p.len(), 1);
        assert_eq!((p[0].state, word(&p[0])), (State::Moved, "moved"));
    }

    #[test]
    fn use_in_a_function_that_existed_is_new_plus_gone() {
        let (b, h) = moved_pair();
        let fns = |s: Side, _: &str| match s {
            Side::Base => set(&["old", "new"]),
            Side::Head => set(&["new"]),
        };
        let p = match_findings(&[b], &[h], &BTreeMap::new(), &fns);
        let states: Vec<_> = p.iter().map(|p| p.state).collect();
        assert_eq!(states, vec![State::Gone, State::New]);
    }

    #[test]
    fn no_function_list_means_nothing_moves() {
        let (b, h) = moved_pair();
        let p = run(&[b], &[h]);
        assert_eq!(p.len(), 2);
    }

    #[test]
    fn move_into_a_new_file_is_moved() {
        let (b, mut h) = moved_pair();
        h.path = "y.go".into();
        let fns = |s: Side, p: &str| match (s, p) {
            (Side::Base, "x.go") => set(&["old"]),
            (Side::Head, "y.go") => set(&["new"]),
            (Side::Head, "x.go") | (Side::Base, "y.go") => set(&[]),
            _ => None,
        };
        let p = match_findings(&[b], &[h], &BTreeMap::new(), &fns);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].state, State::Moved);
    }

    #[test]
    fn any_missing_function_list_means_nothing_moves() {
        let lists = [
            (Side::Base, "x.go"),
            (Side::Head, "x.go"),
            (Side::Head, "y.go"),
            (Side::Base, "y.go"),
        ];
        for missing in lists {
            let (b, mut h) = moved_pair();
            h.path = "y.go".into();
            let fns = |s: Side, p: &str| {
                if (s, p) == missing {
                    return None;
                }
                match (s, p) {
                    (Side::Base, "x.go") => set(&["old"]),
                    (Side::Head, "y.go") => set(&["new"]),
                    _ => set(&[]),
                }
            };
            let p = match_findings(&[b], &[h], &BTreeMap::new(), &fns);
            let st: Vec<_> = p.iter().map(|p| p.state).collect();
            assert_eq!(st, vec![State::Gone, State::New], "missing {missing:?}");
        }
    }

    #[test]
    fn screened_hit_does_not_pair_with_a_syntax_use_as_changed() {
        let mut b = legacy("b", "rsa", "x.go", 3);
        b.function = Some("F".into());
        b.evidence = crate::model::Evidence::Screened;
        let mut h = legacy("h", "rsa", "x.go", 4);
        h.function = Some("F".into());
        h.rule = "go-rsa-keygen".into();
        let st: Vec<_> = run(&[b], &[h]).iter().map(|p| p.state).collect();
        assert_eq!(st, vec![State::Gone, State::New]);
    }

    #[test]
    fn selection_with_another_algorithm_is_changed() {
        let b = f(
            "s",
            Kind::Selection,
            SymmetricCipher,
            "AES-256",
            "a.yaml",
            1,
        );
        let mut h = b.clone();
        h.algorithm = Some("AES-128".into());
        let p = run(&[b], &[h]);
        assert_eq!((p[0].state, word(&p[0])), (State::Changed, "changed"));
    }

    #[test]
    fn key_size_change_is_changed() {
        let mut b = legacy("a", "rsa", "x.go", 3);
        b.key_size = Some(KeySize::Bits(2048));
        let mut h = b.clone();
        h.key_size = Some(KeySize::Bits(4096));
        assert_eq!(run(&[b], &[h])[0].state, State::Changed);
    }

    #[test]
    fn capability_states() {
        use crate::model::CapabilityValue::*;
        let st = |a, b| run(&[cap("c", a, "s")], &[cap("c", b, "s")])[0].state;
        assert_eq!(st(PqAvailable, PqOn), State::Raised);
        assert_eq!(st(PqAvailable, ClassicalOnly), State::Lowered);
        assert_eq!(st(PqAvailable, Unknown), State::Other);
        assert_eq!(st(Unknown, PqOn), State::Other);
        assert_eq!(st(PqOn, PqOn), State::Same);
        let p = run(&[cap("c", PqOn, "list one")], &[cap("c", PqOn, "list two")]);
        assert_eq!(p[0].state, State::Other);
    }

    #[test]
    fn words_for_removed_and_pqc_added() {
        let p = run(&[cap("c", CapabilityValue::PqOn, "s")], &[]);
        assert_eq!((p[0].state, word(&p[0])), (State::Gone, "removed"));
        let pq = f("p", Kind::PqcUse, KeyEstablishment, "ML-KEM-768", "x.go", 1);
        let p = run(&[], std::slice::from_ref(&pq));
        assert_eq!(word(&p[0]), "pqc-added");
        let p = run(&[pq], &[]);
        assert_eq!(word(&p[0]), "pqc-removed");
    }

    #[test]
    fn trust_store_with_another_algorithm_set_is_changed() {
        let mut b = f("t", Kind::TrustStore, Signature, "x", "ca.pem", 1);
        b.algorithms = vec!["rsa".into(), "ecdsa".into()];
        let mut same = b.clone();
        same.algorithms = vec!["ecdsa".into(), "rsa".into()];
        assert_eq!(run(&[b.clone()], &[same])[0].state, State::Same);
        let mut h = b.clone();
        h.algorithms = vec!["rsa".into(), "ml-dsa-65".into()];
        assert_eq!(run(&[b], &[h])[0].state, State::Changed);
    }

    #[test]
    fn reclassified_flags_a_matched_pair() {
        let b = legacy("a", "rsa", "x.go", 3);
        let mut h = b.clone();
        h.asset = Some("api".into());
        let p = run(std::slice::from_ref(&b), &[h]);
        assert_eq!(p[0].state, State::Same);
        assert!(p[0].reclassified);
        let mut h = b.clone();
        h.path_class = crate::model::PathClass::Test;
        assert!(run(&[b], &[h])[0].reclassified);
    }

    #[test]
    fn output_is_ordered_and_deterministic() {
        let b = [
            legacy("b2", "rsa", "b.go", 1),
            legacy("b1", "rsa", "a.go", 9),
        ];
        let h = [
            legacy("h2", "rsa", "c.go", 1),
            f("h1", Kind::LegacyUse, Hash, "md5", "a.go", 2),
        ];
        let p = run(&b, &h);
        let key: Vec<_> = p
            .iter()
            .map(|p| {
                let x = p.base.as_ref().or(p.head.as_ref()).unwrap();
                (x.path.clone(), x.line)
            })
            .collect();
        assert_eq!(
            key,
            vec![
                ("a.go".into(), 2),
                ("a.go".into(), 9),
                ("b.go".into(), 1),
                ("c.go".into(), 1)
            ]
        );
        let q = run(&b, &h);
        assert_eq!(format!("{p:?}"), format!("{q:?}"));
        let br = [b[1].clone(), b[0].clone()];
        assert_eq!(format!("{p:?}"), format!("{:?}", run(&br, &h)));
    }
}
