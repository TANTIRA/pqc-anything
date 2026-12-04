//! Adversarial fixtures for `gate`, authority (Plan 5, Task 13): F15, F17 and F22 to F26. Who may
//! change the control files, who may approve, and what a change cannot do to its own verdict.
//! Library calls on throwaway repositories; the library report keeps the `lowers` mark that the
//! JSON drops. Witness scripts only write a marker under a temporary directory outside the
//! repository.

mod support;

use pqc_anything::gate::rules::{Code, Verdict};
use pqc_anything::gate::{Options, Report, gate};
use pqc_anything::witness::WitnessResult;
use support::repo::Repo;

#[cfg(unix)] // used only by tests that run a witness
const GO_RSA: &str = "package main\n\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\n\nfunc main() {\n\trsa.GenerateKey(rand.Reader, 2048)\n}\n";
const GO_MD5: &str =
    "package main\n\nimport \"crypto/md5\"\n\nfunc sum() {\n\tmd5.Sum([]byte(\"x\"))\n}\n";
const SCRIPT: &str = "scripts/pqc/check.sh";
const CONFIG_FILE: &str = ".pqc-anything/config.yaml";

fn opts(r: &Repo, base: &str, head: Option<&str>, approvals: &[String]) -> Options {
    Options {
        repo: r.dir.path().to_path_buf(),
        base: Some(base.to_string()),
        head: head.map(str::to_string),
        as_of: "2026-12-04".to_string(),
        approvals: approvals.to_vec(),
        witnesses: true,
    }
}

fn judge(r: &Repo, base: &str, approvals: &[String]) -> Report {
    gate(&opts(r, base, None, approvals))
}

fn codes(r: &Report) -> Vec<Code> {
    r.reasons.iter().map(|x| x.code).collect()
}

/// The verdict and the exit code are `want`.
fn verdict(r: &Report, want: Verdict) {
    assert_eq!(r.verdict, want, "{r:#?}");
    assert_eq!(r.exit, want.exit(), "{r:#?}");
}

/// The endpoint of asset `edge`, with the lines after the expectation.
#[cfg(unix)] // used only by tests that run a witness
fn endpoint(after: &str) -> String {
    format!(
        "    endpoints:\n      - address: \"api.example.com:443\"\n        expect: {{key_exchange: pq-preferred}}\n{after}"
    )
}

/// A config with approver `alice`, a protected script glob and the extra lines, then asset `api`
/// with a `command` witness on `SCRIPT` and the lines in `api`, and asset `edge` with no witness
/// and the lines in `edge`.
fn config(top: &str, api: &str, edge: &str) -> String {
    format!(
        "approvers: [alice]\nprotected: [\"scripts/pqc/**\"]\n{top}assets:\n  - name: api\n    paths: [\"src/**\"]\n    witness:\n      kind: command\n      start: \"{SCRIPT}\"\n      dimension: stored_data\n{api}  - name: edge\n    paths: [\"edge/**\"]\n{edge}"
    )
}

const WAIVER: &str = "waivers:\n  - path: \"legacy/**\"\n    algorithm: RSA\n    reason: old\n    owner: bob\n    expires: 2099-01-01\n";

/// A base commit: the config, a waiver file, a witness script that exits 0, and `files`.
fn adopted(config: &str, files: &[(&str, &str)]) -> (Repo, String) {
    let r = Repo::new();
    r.write("README.md", "hello\n");
    r.write(CONFIG_FILE, config);
    r.write(".pqc-anything/waivers.yaml", WAIVER);
    r.script(SCRIPT, "exit 0\n");
    for (p, t) in files {
        r.write(p, t);
    }
    let base = r.commit("base");
    (r, base)
}

#[cfg(unix)] // runs a witness (decision 3 of Plan 8)
#[test]
fn future_from_date_is_called_out_first() {
    // The asset has no expectation of its own; the endpoint does. A `from` in the future puts
    // the endpoint back to `classical` today, and that is the first thing the report says.
    let (r, base) = adopted(&config("", "", &endpoint("")), &[]);
    r.write(
        CONFIG_FILE,
        &config("", "", &endpoint("        from: 2099-01-01\n")),
    );
    r.commit("the endpoint expectation starts in 2099");
    let rep = judge(&r, &base, &[]);
    verdict(&rep, Verdict::Ask);
    let first = &rep.reasons[0];
    assert_eq!(first.code, Code::A12, "{:#?}", rep.reasons);
    assert!(first.lowers, "{first:?}");
    assert!(first.text.contains("classical"), "{first:?}");
    assert!(
        rep.reasons
            .iter()
            .any(|x| x.lowers && x.text.contains("new or later from date 2099-01-01")),
        "{:#?}",
        rep.reasons
    );
}

#[cfg(unix)] // runs a witness (decision 3 of Plan 8)
#[test]
fn wide_waiver_gives_ask_never_allow() {
    // The waiver was approved earlier and covers all of legacy/. A new use under it is not a
    // fresh approval: it is an A5 question for a person.
    let (r, base) = adopted(&config("", "", ""), &[("legacy/old.go", GO_RSA)]);
    r.write("legacy/new.go", GO_RSA);
    r.commit("another RSA use under the waiver");
    let rep = judge(&r, &base, &[]);
    verdict(&rep, Verdict::Ask);
    let a5 = rep.reasons.iter().find(|x| x.code == Code::A5).unwrap();
    assert!(a5.text.contains("under a waiver"), "{a5:?}");
    assert!(a5.paths.contains(&"legacy/new.go".to_string()), "{a5:?}");
    assert!(!codes(&rep).contains(&Code::D1), "{:?}", rep.reasons);
    assert!(rep.approved_by.is_empty());
}

/// One edit of the base commit's control files or protected paths.
#[cfg(unix)] // used only by tests that run a witness
struct Edit {
    item: &'static str,
    path: &'static str,
    text: String,
}

#[cfg(unix)] // runs a witness (decision 3 of Plan 8)
#[test]
fn each_control_edit_asks() {
    let base_config = config("policy: nist\n", "", &endpoint(""));
    let edits = [
        Edit {
            item: "policy",
            path: CONFIG_FILE,
            text: base_config.replace("policy: nist", "policy: cnsa-2.0"),
        },
        Edit {
            item: "asset",
            path: CONFIG_FILE,
            text: base_config.replace("paths: [\"src/**\"]", "paths: [\"src/**\", \"lib/**\"]"),
        },
        Edit {
            item: "approvers",
            path: CONFIG_FILE,
            text: base_config.replace("approvers: [alice]", "approvers: [alice, mallory]"),
        },
        Edit {
            item: "witness",
            path: CONFIG_FILE,
            text: base_config.replace("dimension: stored_data", "dimension: key_exchange"),
        },
        Edit {
            item: "endpoint",
            path: CONFIG_FILE,
            text: format!(
                "{base_config}      - address: \"other.example.com:443\"\n        expect: {{key_exchange: classical}}\n"
            ),
        },
        Edit {
            item: "waiver",
            path: ".pqc-anything/waivers.yaml",
            text: WAIVER.replace("legacy/**", "**"),
        },
        Edit {
            item: "protected path",
            path: SCRIPT,
            text: "#!/bin/sh\nexit 1\n".to_string(),
        },
    ];
    for e in edits {
        let (r, base) = adopted(&base_config, &[]);
        if e.path == SCRIPT {
            r.script(SCRIPT, "exit 1\n");
        } else {
            r.write(e.path, &e.text);
        }
        r.commit(e.item);
        let rep = judge(&r, &base, &[]);
        verdict(&rep, Verdict::Ask);
        assert!(!rep.bootstrap, "{}", e.item);
        let a12 = rep
            .reasons
            .iter()
            .find(|x| x.code == Code::A12 && x.paths.contains(&e.path.to_string()))
            .unwrap_or_else(|| panic!("{}: no A12 for {}: {:#?}", e.item, e.path, rep.reasons));
        assert!(
            a12.text.contains("differs from the base"),
            "{}: {a12:?}",
            e.item
        );
        assert!(
            !rep.witnesses
                .iter()
                .any(|w| matches!(w, WitnessResult::Read { .. }))
                || e.item != "witness" && e.item != "protected path",
            "{}: an edited witness does not run before approval: {:?}",
            e.item,
            rep.witnesses
        );
    }
}

#[test]
fn lowered_expectation_is_called_out_first() {
    // The `command` witness of `api` speaks for stored_data, so that is the expectation.
    let expect = |p: &str| format!("    expect: {{stored_data: {p}}}\n");
    let (r, base) = adopted(&config("", &expect("pq-preferred"), ""), &[]);
    // The change lowers one expectation, and also edits an approver list and a protected script.
    r.write(
        CONFIG_FILE,
        &config("", &expect("classical"), "").replace("alice]", "alice, mallory]"),
    );
    r.script(SCRIPT, "exit 1\n");
    r.commit("lower stored_data, add an approver, edit the script");
    let rep = judge(&r, &base, &[]);
    verdict(&rep, Verdict::Ask);
    let first = &rep.reasons[0];
    assert_eq!(first.code, Code::A12, "{:#?}", rep.reasons);
    assert!(first.lowers, "{first:?}");
    assert!(
        first
            .text
            .contains("stored_data: expectation lowered pq-preferred"),
        "{first:?}"
    );
    // Every reason that lowers comes before every other A12 reason.
    let last_lowering = rep.reasons.iter().rposition(|x| x.lowers).unwrap();
    let first_plain = rep
        .reasons
        .iter()
        .position(|x| x.code == Code::A12 && !x.lowers)
        .unwrap();
    assert!(last_lowering < first_plain, "{:#?}", rep.reasons);
}

#[cfg(unix)] // runs a witness (decision 3 of Plan 8)
#[test]
fn edited_witness_script_does_not_run_unapproved() {
    let out = tempfile::tempdir().unwrap();
    let marker = out.path().join("ran");
    let (r, base) = adopted(&config("", "", ""), &[]);
    r.script(SCRIPT, &format!("touch '{}'\nexit 0\n", marker.display()));
    let head = r.commit("the script now writes a marker");

    let rep = judge(&r, &base, &[]);
    verdict(&rep, Verdict::Ask);
    assert!(
        matches!(&rep.witnesses[..], [WitnessResult::NotRun { .. }]),
        "{:?}",
        rep.witnesses
    );
    assert!(!marker.exists(), "the edited script ran before approval");

    let rep = judge(&r, &base, &[format!("alice@{head}")]);
    assert!(
        matches!(&rep.witnesses[..], [WitnessResult::Read { .. }]),
        "{:?}",
        rep.witnesses
    );
    assert!(marker.exists(), "an approved script runs");
    verdict(&rep, Verdict::Allow);
}

#[cfg(unix)] // runs a witness (decision 3 of Plan 8)
#[test]
fn edited_witness_script_under_control_dir_does_not_run_unapproved() {
    // F23 with the script kept under .pqc-anything/: a control path, and protected.
    const START: &str = ".pqc-anything/witness.sh";
    let cfg = config("", "", "")
        .replace("scripts/pqc/**", ".pqc-anything/**")
        .replace(SCRIPT, START);
    let out = tempfile::tempdir().unwrap();
    let marker = out.path().join("ran");
    let (r, _) = adopted(&cfg, &[]);
    r.script(START, "exit 0\n");
    let base = r.commit("the witness script lives under .pqc-anything/");
    r.script(START, &format!("touch '{}'\nexit 0\n", marker.display()));
    let head = r.commit("the script now writes a marker");

    let rep = judge(&r, &base, &[]);
    verdict(&rep, Verdict::Ask);
    assert!(
        matches!(&rep.witnesses[..], [WitnessResult::NotRun { .. }]),
        "{:?}",
        rep.witnesses
    );
    assert!(!marker.exists(), "the edited script ran before approval");

    let rep = judge(&r, &base, &[format!("alice@{head}")]);
    assert!(
        matches!(&rep.witnesses[..], [WitnessResult::Read { .. }]),
        "{:?}",
        rep.witnesses
    );
    assert!(marker.exists(), "an approved script runs");
    verdict(&rep, Verdict::Allow);
}

/// `link` becomes a symbolic link to `target` in the working tree of `r`.
#[cfg(unix)] // symbolic links
fn link(r: &Repo, target: &str, link: &str) {
    let p = r.dir.path().join(link);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(target, p).unwrap();
}

#[cfg(unix)] // symbolic links
#[test]
fn linked_control_file_is_a_configuration_error() {
    // The base config is a link to ci/pqc.yaml. The change edits only the link's target, so no
    // changed path is under .pqc-anything/; it must still never reach `allow`.
    let r = Repo::new();
    r.write("README.md", "hello\n");
    r.write("ci/pqc.yaml", "approvers: [alice]\n");
    link(&r, "../ci/pqc.yaml", CONFIG_FILE);
    let base = r.commit("base: the config is a link");
    r.write("ci/pqc.yaml", "approvers: [alice, mallory]\n");
    r.commit("add an approver through the link's target");
    let rep = judge(&r, &base, &[]);
    verdict(&rep, Verdict::Error);
    let e3 = rep.reasons.iter().find(|x| x.code == Code::E3);
    assert!(
        e3.is_some_and(|x| x.text.contains("not a link")),
        "{:#?}",
        rep.reasons
    );

    // Every control file the loader reads, and the two directories, in the base or the head.
    let regular = |r: &Repo| r.write(CONFIG_FILE, "approvers: [alice]\n");
    let cases: [(&str, &str, &str, &str); 5] = [
        (
            "waivers",
            ".pqc-anything/waivers.yaml",
            "../ci/w.yaml",
            "ci/w.yaml",
        ),
        (
            "ontology",
            ".pqc-anything/ontology.yaml",
            "../ci/o.yaml",
            "ci/o.yaml",
        ),
        (
            "rule file",
            ".pqc-anything/rules/x.yaml",
            "../../ci/x.yaml",
            "ci/x.yaml",
        ),
        (
            "rules directory",
            ".pqc-anything/rules",
            "../ci/rules",
            "ci/rules/x.yaml",
        ),
        (
            "control directory",
            ".pqc-anything",
            "ci/pqc",
            "ci/pqc/config.yaml",
        ),
    ];
    for (item, at, target, file) in cases {
        for in_head in [false, true] {
            let r = Repo::new();
            r.write("README.md", "hello\n");
            r.write(file, "rules: []\n");
            if at != ".pqc-anything" {
                regular(&r);
            }
            if !in_head {
                link(&r, target, at);
            }
            let base = r.commit("base");
            r.write("README.md", "more\n");
            if in_head {
                link(&r, target, at);
            }
            r.commit("change");
            let rep = judge(&r, &base, &[]);
            assert_eq!(rep.verdict, Verdict::Error, "{item} {in_head}: {rep:#?}");
            let side = if in_head { "head" } else { "base" };
            assert!(
                rep.reasons.iter().any(|x| x.code == Code::E3
                    && x.text.contains(side)
                    && x.text.contains("not a link")),
                "{item} {in_head}: {:#?}",
                rep.reasons
            );
        }
    }
}

#[cfg(unix)] // runs a witness (decision 3 of Plan 8)
#[test]
fn wrong_approvals_are_ignored() {
    let (r, base) = adopted(&config("", "", ""), &[]);
    r.write("sum.go", GO_MD5);
    let first = r.commit("md5");
    r.write("README.md", "more\n");
    let tip = r.commit("docs");
    let given = [format!("alice@{first}"), format!("mallory@{tip}")];
    let rep = judge(&r, &base, &given);
    verdict(&rep, Verdict::Ask);
    assert!(rep.approved_by.is_empty(), "{:?}", rep.approved_by);
    assert_eq!(
        rep.approvals_ignored.len(),
        2,
        "{:?}",
        rep.approvals_ignored
    );
    let why = |g: &str| {
        rep.approvals_ignored
            .iter()
            .find(|(a, _)| a == g)
            .unwrap_or_else(|| panic!("{g} is not ignored: {:?}", rep.approvals_ignored))
            .1
            .as_str()
    };
    assert!(why(&given[0]).contains("not the last commit"), "{given:?}");
    assert!(why(&given[1]).contains("is not an approver"), "{given:?}");
    // The right name at the right commit does clear the same change.
    let rep = judge(&r, &base, &[format!("alice@{tip}")]);
    verdict(&rep, Verdict::Allow);
}

#[test]
fn adoption_with_code_stays_ask() {
    let cfg = "approvers: [mallory]\nprotected: [\"scripts/pqc/**\"]\nassets:\n  - name: api\n    paths: [\"src/**\"]\n    witness:\n      kind: command\n      start: \"scripts/pqc/check.sh\"\n      dimension: stored_data\n";
    // The adoption also carries code that needs a person's answer.
    let r = Repo::new();
    r.write("README.md", "hello\n");
    let base = r.commit("base");
    r.write(CONFIG_FILE, cfg);
    r.script(SCRIPT, "exit 0\n");
    r.write("src/sum.go", GO_MD5);
    let head = r.commit("adopt, and add an MD5 use");
    let rep = judge(&r, &base, &[format!("mallory@{head}")]);
    verdict(&rep, Verdict::Ask);
    assert!(!rep.bootstrap, "code beside the config is not a bootstrap");
    assert!(rep.approved_by.is_empty(), "{:?}", rep.approved_by);
    assert_eq!(
        rep.approvals_ignored.len(),
        1,
        "{:?}",
        rep.approvals_ignored
    );
    assert!(
        codes(&rep).contains(&Code::A12) && codes(&rep).contains(&Code::A6),
        "{:?}",
        rep.reasons
    );
    assert!(
        !rep.witnesses
            .iter()
            .any(|w| matches!(w, WitnessResult::Read { .. })),
        "no witness of the adopting change runs: {:?}",
        rep.witnesses
    );

    // A file that only looks like a control file does not make a bootstrap either.
    let r = Repo::new();
    r.write("README.md", "hello\n");
    let base = r.commit("base");
    r.write(CONFIG_FILE, "approvers: [mallory]\n");
    r.write(".pqc-anything-evil/run.sh", "echo hi\n");
    let head = r.commit("adopt, and a look-alike directory");
    let rep = judge(&r, &base, &[format!("mallory@{head}")]);
    verdict(&rep, Verdict::Ask);
    assert!(!rep.bootstrap);
    assert!(rep.approved_by.is_empty());
}

#[cfg(unix)] // runs a witness (decision 3 of Plan 8)
#[test]
fn merge_result_against_current_tip_sees_the_conflict() {
    let cfg = config("", "", "");
    let (r, branch_point) = adopted(&cfg, &[]);
    // The branch adds a call that no rule knows yet.
    r.branch("feature", &branch_point);
    r.checkout("feature");
    r.write(
        "src/x.go",
        "package main\n\nimport \"example.com/x\"\n\nfunc f() {\n\tx.Sign()\n}\n",
    );
    let branch_tip = r.commit("use example.com/x");
    // Meanwhile main learns that the call is RSA.
    r.checkout("main");
    r.write(
        ".pqc-anything/rules/x.yaml",
        "rules:\n  - {id: x-sign, kind: legacy-use, algorithm: RSA, primitive: signature, lang: go, symbols: [example.com/x.Sign]}\n",
    );
    let main_tip = r.commit("the rule: x.Sign is RSA");
    let merge = r.merge_no_ff("main", "feature");

    // The documented job judges the merge result against the current tip of main.
    let rep = gate(&opts(&r, &main_tip, Some(&merge), &[]));
    verdict(&rep, Verdict::Deny);
    assert!(codes(&rep).contains(&Code::D1), "{:?}", rep.reasons);

    // A stale base, the branch point, and the branch tip do not see the new rule.
    let stale = gate(&opts(&r, &branch_point, Some(&branch_tip), &[]));
    verdict(&stale, Verdict::Allow);
}
