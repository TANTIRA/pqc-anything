//! Judging a fix (Plan 7, decision 6): `check` on the tree before and the tree after, with no git,
//! accepts an edit only when it sees exactly the expected change.
use pqc_anything::config::load_control;
use pqc_anything::fix::judge::{Expected, accept};
use pqc_anything::gate::check_trees;
use pqc_anything::gate::matching::{Pair, State};
use pqc_anything::gate::rules::{Code, Decision, Reason, Verdict, pqc_unidentified};
use pqc_anything::model::{Kind, finding_id};
use pqc_anything::tree::{Entry, EntryKind, Tree, overlay};

const AS_OF: &str = "2026-12-04";
const NGINX: &str = "deploy/nginx.conf";
const GO: &str = "cmd/main.go";
const GO_PLAIN: &str = "package main\n\nfunc main() {}\n";

/// A tree held in memory: no disk, no git.
struct Mem(Vec<Entry>, Vec<Vec<u8>>);

impl Mem {
    fn new(files: &[(&str, &str)]) -> Mem {
        let entries = files
            .iter()
            .map(|(p, t)| Entry {
                path: p.to_string(),
                kind: EntryKind::File,
                size: t.len() as u64,
            })
            .collect();
        Mem(
            entries,
            files.iter().map(|(_, t)| t.as_bytes().to_vec()).collect(),
        )
    }
}

impl Tree for Mem {
    fn entries(&self) -> &[Entry] {
        &self.0
    }
    fn read(&self, path: &str) -> std::io::Result<Vec<u8>> {
        let i = self.0.iter().position(|e| e.path == path);
        i.map(|i| self.1[i].clone())
            .ok_or_else(|| std::io::ErrorKind::NotFound.into())
    }
    fn is_git(&self) -> bool {
        false
    }
}

/// An asset `web` over the whole tree, one nginx file and one Go file.
fn base(nginx: &str) -> Mem {
    Mem::new(&[
        (
            ".pqc-anything/config.yaml",
            "assets:\n  - name: web\n    paths: [\"**\"]\n",
        ),
        (NGINX, nginx),
        (GO, GO_PLAIN),
    ])
}

/// `check_trees` on `base` and `head`, under the base control.
fn judge(base: &dyn Tree, head: &dyn Tree) -> (Vec<Pair>, Decision) {
    let control = load_control(base, None).unwrap();
    check_trees(base, head, &control, AS_OF).unwrap()
}

fn target_id(t: &dyn Tree, rule: &str) -> String {
    let control = load_control(t, None).unwrap();
    let r = pqc_anything::scan::scan(t, &control, AS_OF);
    let f = r
        .findings
        .iter()
        .find(|f| f.kind == Kind::Capability && f.rule == rule);
    f.expect("a capability finding").id.clone()
}

fn groups<'a>(id: &'a str) -> Expected<'a> {
    Expected {
        target: id,
        state: State::Raised,
        path: NGINX,
        adds: Some("X25519MLKEM768"),
    }
}

const CURVE: &str = "ssl_ecdh_curve X25519;\n";
const CURVE_FIXED: &str = "ssl_ecdh_curve X25519MLKEM768:X25519;\n";

#[test]
fn the_groups_fix_is_accepted() {
    let b = base(CURVE);
    let h = overlay(&b, NGINX, CURVE_FIXED.into());
    let (pairs, d) = judge(&b, &h);
    assert_eq!(d.verdict, Verdict::Allow, "{:?}", d.reasons);
    let id = target_id(&b, "tls-groups");
    let target: Vec<_> = pairs
        .iter()
        .filter(|p| p.base.as_ref().is_some_and(|f| f.id == id))
        .collect();
    assert_eq!(target.len(), 1);
    assert_eq!(pqc_anything::gate::matching::word(target[0]), "raised");
    let added: Vec<_> = pairs
        .iter()
        .filter(|p| pqc_anything::gate::matching::word(p) == "pqc-added")
        .map(|p| p.head.as_ref().unwrap().algorithm.clone().unwrap())
        .collect();
    assert_eq!(added, ["X25519MLKEM768"]);
    assert_eq!(accept(&groups(&id), &pairs, &d), Ok(()));
}

#[test]
fn the_protocols_fix_is_accepted_with_its_target_removed() {
    let b = base("ssl_protocols TLSv1.2;\n");
    let h = overlay(&b, NGINX, "ssl_protocols TLSv1.2 TLSv1.3;\n".into());
    let (pairs, d) = judge(&b, &h);
    let id = target_id(&b, "tls-protocols");
    let e = Expected {
        target: &id,
        state: State::Gone,
        path: NGINX,
        adds: None,
    };
    // A4 asks on every removed capability: only the target's own A4 is excused.
    assert_eq!(d.verdict, Verdict::Ask);
    assert_eq!(d.reasons.len(), 1);
    assert_eq!(d.reasons[0].code, Code::A4);
    assert_eq!(accept(&e, &pairs, &d), Ok(()));
    let t = pairs
        .iter()
        .find(|p| p.base.as_ref().is_some_and(|f| f.id == id));
    assert_eq!(pqc_anything::gate::matching::word(t.unwrap()), "removed");
    let raised = Expected {
        state: State::Raised,
        ..e
    };
    let lines = accept(&raised, &pairs, &d).unwrap_err();
    assert!(
        lines[0].starts_with("A4 capability ssl_protocols removed"),
        "{lines:?}"
    );
    assert_eq!(
        lines[1],
        "removed tls-protocols deploy/nginx.conf:1 (ssl_protocols): not part of this fix"
    );
}

#[test]
fn a_head_that_also_adds_an_rsa_key_is_rejected_with_d1() {
    let b = base(CURVE);
    let rsa = "package main\n\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\n\nfunc main() {\n\trsa.GenerateKey(rand.Reader, 2048)\n}\n";
    let one = overlay(&b, NGINX, CURVE_FIXED.into());
    let h = overlay(&one, GO, rsa.into());
    let (pairs, d) = judge(&b, &h);
    assert_eq!(d.verdict, Verdict::Deny);
    let lines = accept(&groups(&target_id(&b, "tls-groups")), &pairs, &d).unwrap_err();
    assert!(lines[0].starts_with("D1 "), "{lines:?}");
    assert!(
        lines.contains(
            &"new go-rsa-generate-key cmd/main.go:9 (rsa.GenerateKey): not part of this fix"
                .to_string()
        ),
        "{lines:?}"
    );
}

#[test]
fn a_head_that_adds_a_second_directive_is_rejected() {
    let b = base(CURVE);
    let h = overlay(&b, NGINX, format!("{CURVE_FIXED}{CURVE}").into());
    let (pairs, d) = judge(&b, &h);
    let lines = accept(&groups(&target_id(&b, "tls-groups")), &pairs, &d).unwrap_err();
    assert!(
        lines.contains(
            &"new tls-groups deploy/nginx.conf:2 (ssl_ecdh_curve): not part of this fix"
                .to_string()
        ),
        "{lines:?}"
    );
}

#[test]
fn a_head_that_adds_a_pqc_use_of_another_algorithm_is_rejected() {
    let b = base(CURVE);
    let mlkem =
        "package main\n\nimport \"crypto/mlkem\"\n\nfunc main() {\n\tmlkem.GenerateKey1024()\n}\n";
    let one = overlay(&b, NGINX, CURVE_FIXED.into());
    let h = overlay(&one, GO, mlkem.into());
    let (pairs, d) = judge(&b, &h);
    let lines = accept(&groups(&target_id(&b, "tls-groups")), &pairs, &d).unwrap_err();
    assert_eq!(
        lines,
        ["pqc-added go-mlkem-1024 cmd/main.go:6 (mlkem.GenerateKey1024): not part of this fix"],
        "{:?}",
        d.reasons
    );
}

#[test]
fn an_ask_with_a_perfect_pair_set_is_rejected_with_its_reasons() {
    let b = base(CURVE);
    let h = overlay(&b, NGINX, CURVE_FIXED.into());
    let (pairs, _) = judge(&b, &h);
    let d = Decision {
        verdict: Verdict::Ask,
        reasons: vec![Reason {
            code: Code::A11,
            text: "chooses_in file changed: deploy/nginx.conf".into(),
            paths: vec![NGINX.into()],
            lowers: false,
            lines: vec![],
        }],
        notices: vec![],
        notes: vec![],
    };
    let lines = accept(&groups(&target_id(&b, "tls-groups")), &pairs, &d).unwrap_err();
    assert_eq!(lines, ["A11 chooses_in file changed: deploy/nginx.conf"]);
}

/// A new group in Go source gets A13 (the tool names no library): the fix's own A13 is excused,
/// and no other.
#[test]
fn only_the_a13_of_the_use_the_fix_added_is_excused() {
    let go = |list: &str| {
        format!(
            "package main\n\nimport \"crypto/tls\"\n\nvar C = &tls.Config{{CurvePreferences: []tls.CurveID{{{list}}}}}\n"
        )
    };
    let b = Mem::new(&[
        (
            ".pqc-anything/config.yaml",
            "assets:\n  - name: web\n    paths: [\"**\"]\n",
        ),
        (GO, &go("tls.X25519")),
    ]);
    let h = overlay(&b, GO, go("tls.X25519MLKEM768, tls.X25519").into());
    let (pairs, d) = judge(&b, &h);
    assert_eq!(d.verdict, Verdict::Ask);
    assert_eq!(d.reasons.len(), 1, "{:?}", d.reasons);
    assert_eq!(d.reasons[0].code, Code::A13);
    let id = target_id(&b, "tls-groups");
    let e = Expected {
        target: &id,
        state: State::Raised,
        path: GO,
        adds: Some("X25519MLKEM768"),
    };
    assert_eq!(accept(&e, &pairs, &d), Ok(()));

    // The same reason for a use from another rule (so another id) is not the fix's.
    let mut other = pairs
        .iter()
        .find_map(|p| p.head.clone().filter(|h| h.kind == Kind::PqcUse))
        .unwrap();
    other.rule = "mine-pqc".into();
    other.id = finding_id(&other.rule, &other.path, None, &other.matched, 0);
    let mut d2 = d.clone();
    d2.reasons[0].text = pqc_unidentified(&other);
    let lines = accept(&e, &pairs, &d2).unwrap_err();
    assert!(
        lines[0].starts_with("A13 new PQC use X25519MLKEM768"),
        "{lines:?}"
    );

    // A fix that says it adds another group excuses nothing.
    let mlkem = Expected {
        adds: Some("MLKEM1024"),
        ..e
    };
    let lines = accept(&mlkem, &pairs, &d).unwrap_err();
    assert!(lines[0].starts_with("A13 "), "{lines:?}");
}

#[test]
fn a_head_equal_to_the_base_is_rejected_because_the_target_did_not_move() {
    let b = base(CURVE);
    let (pairs, d) = judge(&b, &b);
    let lines = accept(&groups(&target_id(&b, "tls-groups")), &pairs, &d).unwrap_err();
    assert_eq!(
        lines,
        ["unchanged tls-groups deploy/nginx.conf:1 (ssl_ecdh_curve): not part of this fix"]
    );
}

/// A tree that lists every file of `Mem` but cannot read `DATA`.
struct Broken(Mem);
const DATA: &str = "deploy/app.yaml";

impl Tree for Broken {
    fn entries(&self) -> &[Entry] {
        self.0.entries()
    }
    fn read(&self, path: &str) -> std::io::Result<Vec<u8>> {
        if path == DATA {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
        self.0.read(path)
    }
    fn is_git(&self) -> bool {
        false
    }
}

/// The changed lines of a screened hit come from both sides: a side that fails to read is an
/// error, not an empty file.
#[test]
fn a_listed_file_that_cannot_be_read_is_an_error_not_an_empty_file() {
    let config = (
        ".pqc-anything/config.yaml",
        "assets:\n  - name: web\n    paths: [\"**\"]\n",
    );
    let b = Broken(Mem::new(&[config, (DATA, "cipher: aes-256-gcm\n")]));
    let h = Mem::new(&[config, (DATA, "cipher: aes-128-gcm\n")]);
    let control = load_control(&h, None).unwrap();
    let e = check_trees(&b, &h, &control, AS_OF).unwrap_err();
    assert!(
        format!("{e:#}").contains("cannot read deploy/app.yaml"),
        "{e:#}"
    );
}

#[test]
fn a_changed_pair_that_holds_no_finding_is_rejected() {
    let b = base(CURVE);
    let h = overlay(&b, NGINX, CURVE_FIXED.into());
    let (mut pairs, d) = judge(&b, &h);
    pairs.push(Pair {
        state: State::Changed,
        base: None,
        head: None,
        reclassified: false,
    });
    let id = target_id(&b, "tls-groups");
    let lines = accept(&groups(&id), &pairs, &d).unwrap_err();
    assert_eq!(
        lines,
        ["changed a pair without a finding: not part of this fix"]
    );
}
