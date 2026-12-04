//! `gate` assembled: authority of the control files, approvals, witness selection and the verdict
//! (Plan 5, Task 10). Library calls on throwaway repositories.

mod support;

use pqc_anything::gate::rules::{Code, Verdict};
use pqc_anything::gate::{Options, Report, gate, gate_with};
use pqc_anything::witness::WitnessResult;
use support::repo::{Repo, exit_0_witness};

const GO_RSA: &str = "package main\n\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\n\nfunc main() {\n\trsa.GenerateKey(rand.Reader, 2048)\n}\n";
const GO_MD5: &str =
    "package main\n\nimport \"crypto/md5\"\n\nfunc sum() {\n\tmd5.Sum([]byte(\"x\"))\n}\n";
const NO_APPROVERS: &str =
    "no approvers: the gate is advisory until .pqc-anything/config.yaml exists";
const SCRIPT: &str = "scripts/pqc/check.sh";

fn opts(r: &Repo, base: &str, head: Option<&str>, approvals: &[&str]) -> Options {
    Options {
        repo: r.dir.path().to_path_buf(),
        base: Some(base.to_string()),
        head: head.map(str::to_string),
        as_of: "2026-12-04".to_string(),
        approvals: approvals.iter().map(|s| s.to_string()).collect(),
        witnesses: true,
    }
}

/// `gate` with a stub witness that reads what the `exit 0` script reads.
fn stubbed(o: &Options) -> Report {
    gate_with(o, &exit_0_witness)
}

fn codes(r: &Report) -> Vec<Code> {
    r.reasons.iter().map(|x| x.code).collect()
}

fn verdict(r: &Report, v: Verdict) {
    assert_eq!(r.verdict, v, "{:#?}", r);
    assert_eq!(r.exit, v.exit());
}

/// A config with `approvers`, a `command` witness on asset `store` and the given extra lines.
fn config(approvers: &str, extra: &str) -> String {
    format!(
        "approvers: [{approvers}]\nprotected: [\"scripts/pqc/**\"]\n{extra}assets:\n  - name: store\n    paths: [\"store/**\"]\n    witness:\n      kind: command\n      start: \"{SCRIPT}\"\n      dimension: stored_data\n"
    )
}

/// A base commit with `config` and a witness script that exits 0.
fn adopted(config: &str) -> (Repo, String) {
    let r = Repo::new();
    r.write("README.md", "hello\n");
    r.write(".pqc-anything/config.yaml", config);
    r.script(SCRIPT, "exit 0\n");
    let base = r.commit("base");
    (r, base)
}

#[test]
fn a_readme_change_with_no_control_files_is_allow() {
    let r = Repo::new();
    r.write("README.md", "hello\n");
    let base = r.commit("base");
    r.write("README.md", "hello again\n");
    r.commit("docs");
    let rep = gate(&opts(&r, &base, None, &[]));
    verdict(&rep, Verdict::Allow);
    assert!(!rep.bootstrap);
}

#[test]
fn a_new_rsa_call_with_no_control_files_is_deny() {
    let r = Repo::new();
    r.write("README.md", "hello\n");
    let base = r.commit("base");
    r.write("main.go", GO_RSA);
    r.commit("rsa");
    let rep = gate(&opts(&r, &base, None, &[]));
    verdict(&rep, Verdict::Deny);
    assert!(codes(&rep).contains(&Code::D1), "{:?}", rep.reasons);
}

#[test]
fn a_new_tier_5_md5_use_with_no_control_files_asks_and_says_the_gate_is_advisory() {
    let r = Repo::new();
    r.write("README.md", "hello\n");
    let base = r.commit("base");
    r.write("sum.go", GO_MD5);
    r.commit("md5");
    let rep = gate(&opts(&r, &base, None, &["alice@HEAD"]));
    verdict(&rep, Verdict::Ask);
    assert!(codes(&rep).contains(&Code::A6), "{:?}", rep.reasons);
    assert!(
        rep.notes.iter().any(|n| n == NO_APPROVERS),
        "{:?}",
        rep.notes
    );
    assert!(rep.approved_by.is_empty());
    assert_eq!(rep.approvals_ignored.len(), 1);
}

#[test]
fn a_dirty_working_tree_is_error_e2_naming_the_file() {
    let r = Repo::new();
    r.write("README.md", "hello\n");
    let base = r.commit("base");
    r.write("README.md", "hello again\n");
    r.commit("docs");
    r.write("notes.txt", "untracked\n");
    let rep = gate(&opts(&r, &base, None, &[]));
    verdict(&rep, Verdict::Error);
    let e2 = rep.reasons.iter().find(|x| x.code == Code::E2).unwrap();
    assert!(e2.text.contains("notes.txt"), "{e2:?}");
    assert!(e2.paths.contains(&"notes.txt".to_string()));
}

#[test]
fn an_unknown_base_is_error_e1() {
    let r = Repo::new();
    r.write("README.md", "hello\n");
    r.commit("base");
    let rep = gate(&opts(&r, "no-such-branch", None, &[]));
    verdict(&rep, Verdict::Error);
    assert_eq!(codes(&rep), vec![Code::E1]);
}

#[test]
fn an_invalid_control_file_is_error_e3() {
    let r = Repo::new();
    r.write("README.md", "hello\n");
    let base = r.commit("base");
    r.write(
        ".pqc-anything/config.yaml",
        "approvers: [\"not a login\"]\n",
    );
    r.commit("bad config");
    let rep = gate(&opts(&r, &base, None, &[]));
    verdict(&rep, Verdict::Error);
    assert_eq!(codes(&rep), vec![Code::E3]);
}

#[cfg(unix)] // runs a witness (decision 3 of Plan 8)
#[test]
fn the_nightly_run_has_no_pairs_and_runs_witnesses_even_when_touched() {
    let (r, base) = adopted(&config("alice", "witnesses: touched\n"));
    let rep = gate(&opts(&r, &base, Some(&base), &[]));
    assert!(rep.pairs.is_empty());
    assert!(
        rep.witnesses
            .iter()
            .any(|w| matches!(w, WitnessResult::Read { asset, .. } if asset == "store")),
        "{:?}",
        rep.witnesses
    );
    // Above the (classical) expectation on the same commit: record this posture.
    assert!(codes(&rep).contains(&Code::A14), "{:?}", rep.reasons);
}

#[test]
fn witnesses_touched_skips_them_for_an_unrelated_change() {
    let (r, base) = adopted(&config("alice", "witnesses: touched\n"));
    r.write("README.md", "hello again\n");
    r.commit("docs");
    let rep = gate(&opts(&r, &base, None, &[]));
    verdict(&rep, Verdict::Allow);
    assert!(rep.witnesses.is_empty(), "{:?}", rep.witnesses);
    assert!(
        rep.notes
            .iter()
            .any(|n| n == "witnesses skipped (witnesses: touched)"),
        "{:?}",
        rep.notes
    );
}

#[test]
fn an_approval_binds_to_the_second_parent_of_a_merge_and_not_to_the_merge() {
    let (r, base) = adopted(&config("alice", ""));
    r.branch("feature", &base);
    r.checkout("feature");
    r.write("sum.go", GO_MD5);
    let tip = r.commit("md5");
    let merge = r.merge_no_ff("main", "feature");

    let rep = stubbed(&opts(&r, &base, Some(&merge), &[&format!("alice@{tip}")]));
    verdict(&rep, Verdict::Allow);
    assert_eq!(rep.last_commit, tip);
    assert_eq!(rep.approved_by.len(), 1);
    assert_eq!(rep.approved_by[0].name, "alice");

    let rep = stubbed(&opts(&r, &base, Some(&merge), &[&format!("alice@{merge}")]));
    verdict(&rep, Verdict::Ask);
    assert!(rep.approved_by.is_empty());
    assert_eq!(rep.approvals_ignored.len(), 1);
    assert!(
        rep.approvals_ignored[0].1.contains("last commit"),
        "{:?}",
        rep.approvals_ignored
    );
}

#[test]
fn an_approval_bound_to_an_older_commit_of_the_branch_is_ignored() {
    let (r, base) = adopted(&config("alice", ""));
    r.write("sum.go", GO_MD5);
    let first = r.commit("md5");
    r.write("README.md", "more\n");
    r.commit("docs");
    let rep = stubbed(&opts(&r, &base, None, &[&format!("alice@{first}")]));
    verdict(&rep, Verdict::Ask);
    assert!(rep.approved_by.is_empty());
    let (given, why) = &rep.approvals_ignored[0];
    assert_eq!(given, &format!("alice@{first}"));
    assert!(why.contains("not the last commit"), "{why}");
}

#[test]
fn an_approval_by_a_ref_name_is_ignored() {
    let (r, base) = adopted(&config("alice", ""));
    r.write("sum.go", GO_MD5);
    r.commit("md5");
    let rep = stubbed(&opts(&r, &base, None, &["alice@HEAD", "alice", "alice@"]));
    verdict(&rep, Verdict::Ask);
    assert_eq!(
        rep.approvals_ignored.len(),
        3,
        "{:?}",
        rep.approvals_ignored
    );
}

#[test]
fn an_approval_never_turns_deny_into_allow() {
    let (r, base) = adopted(&config("alice", ""));
    r.write("main.go", GO_RSA);
    let head = r.commit("rsa");
    let rep = stubbed(&opts(&r, &base, None, &[&format!("alice@{head}")]));
    verdict(&rep, Verdict::Deny);
    assert_eq!(
        rep.approved_by.len(),
        1,
        "the approval is valid, still deny"
    );
}

#[test]
fn a_change_that_adds_its_own_approver_cannot_approve_itself() {
    let (r, base) = adopted(&config("bob", ""));
    r.write(".pqc-anything/config.yaml", &config("bob, mallory", ""));
    r.write("sum.go", GO_MD5);
    let head = r.commit("md5 and a new approver");
    let rep = stubbed(&opts(&r, &base, None, &[&format!("mallory@{head}")]));
    verdict(&rep, Verdict::Ask);
    assert!(!rep.bootstrap);
    assert!(rep.approved_by.is_empty());
    assert!(
        rep.approvals_ignored[0].1.contains("not an approver"),
        "{:?}",
        rep.approvals_ignored
    );
    assert!(codes(&rep).contains(&Code::A12));
    // A base approver can still approve it.
    let rep = stubbed(&opts(&r, &base, None, &[&format!("bob@{head}")]));
    verdict(&rep, Verdict::Allow);
}

#[test]
fn removing_a_protected_glob_and_editing_its_file_still_asks() {
    let (r, base) = adopted(&config("alice", ""));
    let unprotected = config("alice", "").replace("protected: [\"scripts/pqc/**\"]\n", "");
    // The witness start must be protected, so the head also drops the witness.
    let unprotected = unprotected
        .split("    witness:")
        .next()
        .unwrap()
        .to_string();
    r.write(".pqc-anything/config.yaml", &unprotected);
    r.script(SCRIPT, "exit 1\n");
    r.commit("drop the glob, edit the script");
    let rep = gate(&opts(&r, &base, None, &[]));
    verdict(&rep, Verdict::Ask);
    let a12: Vec<_> = rep.reasons.iter().filter(|x| x.code == Code::A12).collect();
    assert!(
        a12.iter().any(|x| x.paths.contains(&SCRIPT.to_string())),
        "the edited script is still protected by the base glob: {a12:?}"
    );
    assert!(rep.under_base_config.is_some());
    // The witness definition was edited: it does not run before approval.
    assert!(
        !rep.witnesses
            .iter()
            .any(|w| matches!(w, WitnessResult::Read { .. })),
        "{:?}",
        rep.witnesses
    );
}

#[cfg(unix)] // runs a witness (decision 3 of Plan 8)
#[test]
fn an_edited_witness_script_runs_only_once_approved_and_must_still_meet_the_expectation() {
    let (r, base) = adopted(&config("alice", ""));
    r.write(
        ".pqc-anything/config.yaml",
        &(config("alice", "") + "    expect: {stored_data: pq-preferred}\n"),
    );
    r.script(SCRIPT, "exit 1\n");
    let head = r.commit("raise the expectation, break the script");
    let rep = gate(&opts(&r, &base, None, &[]));
    verdict(&rep, Verdict::Ask);
    assert!(
        matches!(&rep.witnesses[..], [WitnessResult::NotRun { .. }]),
        "{:?}",
        rep.witnesses
    );
    let rep = gate(&opts(&r, &base, None, &[&format!("alice@{head}")]));
    verdict(&rep, Verdict::Deny);
    assert!(codes(&rep).contains(&Code::D2), "{:?}", rep.reasons);
}

#[test]
fn an_edited_control_file_gives_a12_and_the_verdict_under_the_base_config() {
    let raised = "    expect: {stored_data: pq-preferred}\n";
    let (r, base) = adopted(&(config("alice", "") + raised));
    r.write(".pqc-anything/config.yaml", &config("alice", ""));
    r.commit("lower the expectation");
    let rep = stubbed(&opts(&r, &base, None, &[]));
    verdict(&rep, Verdict::Ask);
    let a12: Vec<_> = rep.reasons.iter().filter(|x| x.code == Code::A12).collect();
    assert!(
        a12.iter()
            .any(|x| x.paths.contains(&".pqc-anything/config.yaml".to_string())),
        "{a12:?}"
    );
    assert!(
        a12.iter().any(|x| x.lowers && x.text.contains("store")),
        "a lowered expectation is called out: {a12:?}"
    );
    // The lowering reason comes before the plain control-file reason.
    assert!(
        rep.reasons.iter().position(|x| x.lowers)
            < rep
                .reasons
                .iter()
                .position(|x| x.code == Code::A12 && !x.lowers)
    );
    let under = rep.under_base_config.as_ref().unwrap();
    assert_eq!(under.verdict, Verdict::Allow, "{under:?}");
}

#[test]
fn the_first_adoption_is_bootstrap_and_takes_approvers_from_the_head() {
    let r = Repo::new();
    r.write("README.md", "hello\n");
    let base = r.commit("base");
    r.write(".pqc-anything/config.yaml", "approvers: [alice]\n");
    let head = r.commit("adopt");
    let rep = gate(&opts(&r, &base, None, &[&format!("alice@{head}")]));
    assert!(rep.bootstrap);
    verdict(&rep, Verdict::Allow);
    assert_eq!(rep.approved_by.len(), 1);
}

#[test]
fn an_adoption_that_carries_other_files_is_not_bootstrap() {
    let r = Repo::new();
    r.write("README.md", "hello\n");
    let base = r.commit("base");
    r.write(".pqc-anything/config.yaml", "approvers: [alice]\n");
    r.write("README.md", "hello again\n");
    let head = r.commit("adopt and more");
    let rep = gate(&opts(&r, &base, None, &[&format!("alice@{head}")]));
    assert!(!rep.bootstrap);
    verdict(&rep, Verdict::Ask);
    assert!(rep.approved_by.is_empty());
}

#[test]
fn a_panic_inside_a_witness_is_error_e4_not_a_crash() {
    let (r, base) = adopted(&config("alice", ""));
    r.write("store/data.txt", "x\n");
    r.commit("data");
    let rep = gate_with(&opts(&r, &base, None, &[]), &|_, _, _, _| {
        panic!("witness blew up")
    });
    verdict(&rep, Verdict::Error);
    assert!(codes(&rep).contains(&Code::E4), "{:?}", rep.reasons);
}

/// Decision 3 of Plan 8, through `gate`: a link in the head, which Windows cannot export, does not
/// hide where witnesses run.
#[cfg(windows)]
#[test]
fn on_windows_a_witness_is_e4_that_says_where_witnesses_run() {
    let (r, base) = adopted(&config("alice", ""));
    r.write("store/data.txt", "x\n");
    // The link is made in the index, so the test needs no right to make links on Windows.
    r.write("link", "store/data.txt");
    let blob = r.git(&["hash-object", "-w", "link"]);
    r.git(&[
        "update-index",
        "--add",
        "--cacheinfo",
        &format!("120000,{blob},link"),
    ]);
    r.git(&["add", "store/data.txt"]);
    r.git(&["commit", "-q", "-m", "data and a link"]);
    r.git(&["reset", "-q", "--hard"]);
    let rep = gate(&opts(&r, &base, None, &[]));
    verdict(&rep, Verdict::Error);
    let e4: Vec<&str> = (rep.reasons.iter())
        .filter(|x| x.code == Code::E4)
        .map(|x| x.text.as_str())
        .collect();
    assert_eq!(
        e4,
        [format!(
            "the witness of asset store failed: {}",
            pqc_anything::witness::NOT_ON_WINDOWS
        )],
        "{rep:#?}"
    );
}

#[cfg(unix)] // runs a witness (decision 3 of Plan 8)
#[test]
fn a_witness_runs_on_an_exported_head_and_leaves_the_repository_alone() {
    let (r, base) = adopted(&config("alice", ""));
    r.write("store/data.txt", "x\n");
    r.commit("data");
    let seen = std::sync::Mutex::new(None);
    let rep = gate_with(&opts(&r, &base, None, &[]), &|a, w, c, env| {
        *seen.lock().unwrap() = Some(env.tree.clone());
        assert!(env.tree.join("store/data.txt").is_file());
        pqc_anything::witness::run_witness(a, w, c, env)
    });
    let tree = seen.lock().unwrap().clone().unwrap();
    assert!(!tree.starts_with(r.dir.path()));
    assert!(!tree.exists(), "the temporary directory is removed");
    assert!(matches!(rep.witnesses[0], WitnessResult::Read { .. }));
    let status = std::process::Command::new("git")
        .args(["status", "--porcelain"])
        .current_dir(r.dir.path())
        .output()
        .unwrap();
    assert!(status.stdout.is_empty());
}

#[test]
fn two_runs_give_equal_json_once_witness_readings_are_removed() {
    let (r, base) = adopted(&config("alice", ""));
    r.write("sum.go", GO_MD5);
    r.write("main.go", GO_RSA);
    r.write("store/data.txt", "x\n");
    r.commit("change");
    let json = || {
        let mut v = serde_json::to_value(gate(&opts(&r, &base, None, &["bob@1234567"]))).unwrap();
        v.as_object_mut().unwrap().remove("witnesses");
        v
    };
    let (a, b) = (json(), json());
    assert_eq!(a, b);
    // No temporary path reaches the report.
    let temp = std::env::temp_dir();
    let temp = temp.to_str().unwrap().trim_end_matches('/');
    assert!(!a.to_string().contains(temp), "{a}");
}

// ---- Fix round 1 ----

const WAIVE_ALL: &str = "waivers:\n  - path: \"src/**\"\n    algorithm: RSA\n    reason: adoption\n    owner: mallory\n    expires: 2099-01-01\n";

#[test]
fn an_adoption_that_protects_everything_cannot_approve_its_own_code() {
    let r = Repo::new();
    r.write("README.md", "hello\n");
    let base = r.commit("base");
    r.write(
        ".pqc-anything/config.yaml",
        "approvers: [mallory]\nprotected: [\"**\"]\n",
    );
    r.write(".pqc-anything/waivers.yaml", WAIVE_ALL);
    r.write("src/main.go", GO_RSA);
    r.write("src/sum.go", GO_MD5);
    let tip = r.commit("adopt and add code");
    let rep = gate(&opts(&r, &base, None, &[&format!("mallory@{tip}")]));
    assert!(!rep.bootstrap);
    assert_ne!(rep.verdict, Verdict::Allow, "{rep:#?}");
    verdict(&rep, Verdict::Ask);
    assert!(rep.approved_by.is_empty());
    assert!(
        rep.notes.iter().any(|n| n == NO_APPROVERS),
        "{:?}",
        rep.notes
    );
    // The head waiver is in effect only with A12, and the base view shows the deny.
    assert!(codes(&rep).contains(&Code::A12));
    let under = rep.under_base_config.as_ref().unwrap();
    assert_eq!(under.verdict, Verdict::Deny, "{under:?}");
}

#[test]
fn an_adoption_that_adds_a_workflow_is_not_a_bootstrap() {
    let r = Repo::new();
    r.write("README.md", "hello\n");
    let base = r.commit("base");
    r.write(
        ".pqc-anything/config.yaml",
        "approvers: [alice]\nprotected: [\".github/**\"]\n",
    );
    r.write(".github/workflows/pqc-gate.yml", "name: gate\n");
    let tip = r.commit("adopt with a workflow");
    let rep = gate(&opts(&r, &base, None, &[&format!("alice@{tip}")]));
    assert!(!rep.bootstrap);
    verdict(&rep, Verdict::Ask);
    assert!(rep.approved_by.is_empty());
}

#[test]
fn approver_names_ignore_case_and_a_repeated_approval_counts_once() {
    let (r, base) = adopted(&config("Alice", ""));
    r.write("sum.go", GO_MD5);
    let tip = r.commit("md5");
    let rep = stubbed(&opts(
        &r,
        &base,
        None,
        &[&format!("alice@{tip}"), &format!("ALICE@{tip}")],
    ));
    verdict(&rep, Verdict::Allow);
    assert_eq!(rep.approved_by.len(), 1);
    assert_eq!(rep.approved_by[0].name, "Alice", "as written in the config");
}

#[cfg(unix)] // runs a witness (decision 3 of Plan 8)
#[test]
fn witnesses_touched_in_the_head_only_does_not_skip_witnesses() {
    let (r, base) = adopted(&config("alice", ""));
    r.write(
        ".pqc-anything/config.yaml",
        &config("alice", "witnesses: touched\n"),
    );
    r.write("README.md", "hello again\n");
    r.commit("switch to touched");
    let rep = gate(&opts(&r, &base, None, &[]));
    assert!(
        rep.witnesses
            .iter()
            .any(|w| matches!(w, WitnessResult::Read { asset, .. } if asset == "store")),
        "{:?}",
        rep.witnesses
    );
    assert!(!rep.notes.iter().any(|n| n.contains("witnesses skipped")));
    verdict(&rep, Verdict::Ask);
}

#[test]
fn deleting_the_control_directory_asks_and_runs_no_witness() {
    let (r, base) = adopted(&config("alice", ""));
    r.remove(".pqc-anything/config.yaml");
    r.commit("drop the config");
    let rep = gate(&opts(&r, &base, None, &[]));
    verdict(&rep, Verdict::Ask);
    assert!(!rep.bootstrap);
    assert!(
        rep.reasons
            .iter()
            .any(|x| x.code == Code::A12 && x.paths.contains(&".pqc-anything/config.yaml".into())),
        "{:?}",
        rep.reasons
    );
    assert!(
        !rep.witnesses
            .iter()
            .any(|w| matches!(w, WitnessResult::Read { .. })),
        "{:?}",
        rep.witnesses
    );
    assert!(rep.under_base_config.is_some());
}

#[test]
fn a_finding_that_the_edited_config_makes_disappear_is_called_out() {
    let rule = "rules:\n  - {id: mine-sha1, kind: legacy-use, algorithm: SHA-1, primitive: hash, lang: go, symbols: [example.com/x.Sum]}\n";
    let (r, base) = adopted(&config("alice", ""));
    r.write(".pqc-anything/rules/mine.yaml", rule);
    r.write(
        "src/x.go",
        "package main\n\nimport \"example.com/x\"\n\nfunc f() {\n\tx.Sum()\n}\n",
    );
    let base2 = r.commit("rule and code");
    let _ = base;
    r.remove(".pqc-anything/rules/mine.yaml");
    r.commit("drop the rule");
    let rep = gate(&opts(&r, &base2, None, &[]));
    assert!(
        rep.reasons.iter().any(|x| x.code == Code::A12
            && x.text.contains("no longer found")
            && x.paths.contains(&"src/x.go".to_string())),
        "{:?}",
        rep.reasons
    );
}

// ---- Fix round 2 ----

#[test]
fn no_witness_runs_at_bootstrap_even_with_a_self_approval() {
    let r = Repo::new();
    r.write("README.md", "hello\n");
    let base = r.commit("base");
    r.write(".pqc-anything/config.yaml", &config("alice", ""));
    let tip = r.commit("adopt with a witness");
    let rep = gate_with(
        &opts(&r, &base, None, &[&format!("alice@{tip}")]),
        &|_, _, _, _| panic!("no witness may run at bootstrap"),
    );
    assert!(rep.bootstrap);
    verdict(&rep, Verdict::Allow);
    assert!(
        matches!(&rep.witnesses[..], [WitnessResult::NotRun { asset, why }]
            if asset == "store" && why.contains("bootstrap")),
        "{:?}",
        rep.witnesses
    );
    assert!(
        rep.notes
            .iter()
            .any(|n| n.contains("do not run at bootstrap")),
        "{:?}",
        rep.notes
    );
}

#[test]
fn a_bootstrap_approval_does_not_lift_a_reason_other_than_a12() {
    let r = Repo::new();
    r.write("README.md", "hello\n");
    let base = r.commit("base");
    r.write(
        ".pqc-anything/config.yaml",
        "approvers: [mallory]\nassets:\n  - name: algo\n    chooses_in: [\".pqc-anything/**\"]\n",
    );
    let tip = r.commit("adopt");
    let rep = gate(&opts(&r, &base, None, &[&format!("mallory@{tip}")]));
    assert!(rep.bootstrap);
    assert!(codes(&rep).contains(&Code::A11), "{:?}", rep.reasons);
    assert_eq!(rep.approved_by.len(), 1, "the approval is valid");
    verdict(&rep, Verdict::Ask);
}
