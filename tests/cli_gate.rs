//! `pqc-anything gate` and `pqc-anything check` (Plan 5, Task 11). The built binary runs in
//! throwaway git repositories.

mod support;

use std::collections::BTreeMap;
use std::process::Output;
use support::repo::Repo;

const GO_RSA: &str = "package main\n\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\n\nfunc main() {\n\trsa.GenerateKey(rand.Reader, 2048)\n}\n";
const GO_MD5: &str =
    "package main\n\nimport \"crypto/md5\"\n\nfunc sum() {\n\tmd5.Sum([]byte(\"x\"))\n}\n";
const SCRIPT: &str = "scripts/pqc/check.sh";

fn code(o: &Output) -> i32 {
    o.status.code().unwrap()
}

fn out(o: &Output) -> String {
    String::from_utf8(o.stdout.clone()).unwrap()
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// A repository with one commit.
fn base_repo() -> (Repo, String) {
    let r = Repo::new();
    r.write("README.md", "hello\n");
    let base = r.commit("base");
    (r, base)
}

/// A base commit with approver `alice`, a protected script and a `command` witness (exit 0, so
/// it reads `pq-preferred`) on asset `store`.
fn adopted() -> (Repo, String) {
    let r = Repo::new();
    r.write("README.md", "hello\n");
    r.write(
        ".pqc-anything/config.yaml",
        &format!(
            "approvers: [alice]\nprotected: [\"scripts/pqc/**\"]\nassets:\n  - name: store\n    paths: [\"store/**\"]\n    witness:\n      kind: command\n      start: \"{SCRIPT}\"\n      dimension: stored_data\n"
        ),
    );
    r.script(SCRIPT, "exit 0\n");
    let base = r.commit("base");
    (r, base)
}

#[test]
fn allow_deny_ask_and_error_exit_with_their_codes() {
    let (r, base) = base_repo();
    r.write("README.md", "hello again\n");
    r.commit("docs");
    let o = r.gate(&["gate", "--base", &base, "--as-of", "2026-12-04"]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert!(
        out(&o).starts_with("gate: allow (exit 0)  base "),
        "{}",
        out(&o)
    );
    assert!(
        out(&o)
            .lines()
            .next()
            .unwrap()
            .ends_with("as of 2026-12-04")
    );

    r.write("main.go", GO_RSA);
    r.commit("rsa");
    let o = r.gate(&["gate", "--base", &base]);
    assert_eq!(code(&o), 1);
    let text = out(&o);
    assert!(text.starts_with("gate: deny (exit 1)"), "{text}");
    assert!(text.contains("\nreasons\n  D1 "), "{text}");

    let (r2, base2) = base_repo();
    r2.write("sum.go", GO_MD5);
    r2.commit("md5");
    let o = r2.gate(&["gate", "--base", &base2]);
    assert_eq!(code(&o), 2);
    assert!(out(&o).starts_with("gate: ask (exit 2)"), "{}", out(&o));

    let o = r.gate(&["gate", "--base", "no-such-branch"]);
    assert_eq!(code(&o), 3);
    let text = out(&o);
    assert!(text.starts_with("gate: error (exit 3)"), "{text}");
    assert!(text.contains("  E1 "), "{text}");
}

#[test]
fn an_approval_of_the_last_commit_turns_ask_into_allow() {
    // No witness, so the test runs on Windows too (decision 3 of Plan 8).
    let r = Repo::new();
    r.write(".pqc-anything/config.yaml", "approvers: [alice]\n");
    let base = r.commit("base");
    r.write("sum.go", GO_MD5);
    let head = r.commit("md5");
    let o = r.gate(&["gate", "--base", &base]);
    assert_eq!(code(&o), 2, "{}", out(&o));
    let arg = format!("alice@{head}");
    let o = r.gate(&["gate", "--base", &base, "--approved-by", &arg]);
    assert_eq!(code(&o), 0, "{}", out(&o));
    let text = out(&o);
    assert!(text.contains("\napproved by\n  alice@"), "{text}");
    // An approver who is not in the base list is ignored, with the reason, and the verdict stays.
    let bad = format!("mallory@{head}");
    let o = r.gate(&["gate", "--base", &base, "--approved-by", &bad]);
    assert_eq!(code(&o), 2);
    let text = out(&o);
    assert!(text.contains("\napprovals ignored\n  mallory@"), "{text}");
    assert!(text.contains("not an approver"), "{text}");
}

#[test]
fn an_approval_without_an_at_sign_is_exit_3() {
    let (r, base) = base_repo();
    let o = r.gate(&["gate", "--base", &base, "--approved-by", "alice"]);
    assert_eq!(code(&o), 3);
    assert!(
        err(&o).contains("not of the form NAME@COMMIT"),
        "{}",
        err(&o)
    );
    assert_eq!(out(&o), "");
}

#[test]
fn an_impossible_date_is_exit_3() {
    let (r, base) = base_repo();
    let o = r.gate(&["gate", "--base", &base, "--as-of", "2026-02-30"]);
    assert_eq!(code(&o), 3);
    assert!(err(&o).contains("2026-02-30"), "{}", err(&o));
    assert_eq!(out(&o), "");
}

#[test]
fn a_usage_error_is_exit_3() {
    let (r, _) = base_repo();
    assert_eq!(code(&r.gate(&["gate", "--no-such-flag"])), 3);
    assert_eq!(code(&r.gate(&["check"])), 3);
}

// Windows refuses a control character in a file name.
#[cfg(unix)]
#[test]
fn text_from_the_tree_is_escaped_in_text_and_kept_in_json() {
    let (r, base) = base_repo();
    let name = "src/\u{1b}[31mevil.go";
    r.write(name, GO_RSA);
    r.commit("rsa");
    let o = r.gate(&["gate", "--base", &base]);
    assert_eq!(code(&o), 1);
    let text = out(&o);
    assert!(!text.contains('\u{1b}'), "{text:?}");
    assert!(text.contains("src/\\u{1b}[31mevil.go"), "{text}");

    let o = r.gate(&["gate", "--base", &base, "--json"]);
    assert_eq!(code(&o), 1);
    let json: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    let paths: Vec<&str> = json["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|x| x["paths"].as_array().unwrap())
        .map(|p| p.as_str().unwrap())
        .collect();
    assert!(paths.contains(&name), "{paths:?}");
    assert_eq!(json["verdict"], "deny");
    assert_eq!(json["exit"], 1);
}

#[test]
fn json_is_the_same_bytes_twice() {
    let (r, base) = base_repo();
    r.write("main.go", GO_RSA);
    r.commit("rsa");
    let args = ["gate", "--base", &base, "--as-of", "2026-12-04", "--json"];
    let (a, b) = (r.gate(&args), r.gate(&args));
    assert_eq!(code(&a), 1);
    assert!(!a.stdout.is_empty());
    assert_eq!(a.stdout, b.stdout);
    let (a, b) = (
        r.gate(&["gate", "--base", &base, "--as-of", "2026-12-04"]),
        r.gate(&["gate", "--base", &base, "--as-of", "2026-12-04"]),
    );
    assert_eq!(a.stdout, b.stdout);
}

#[cfg(unix)] // runs a witness (decision 3 of Plan 8)
#[test]
fn sections_appear_in_the_design_order_and_only_when_not_empty() {
    let (r, base) = adopted();
    r.write("sum.go", GO_MD5);
    r.commit("md5");
    let bad = "bob@deadbeef";
    let o = r.gate(&["gate", "--base", &base, "--approved-by", bad]);
    assert_eq!(code(&o), 2);
    let text = out(&o);
    let at = |h: &str| {
        text.find(&format!("\n{h}\n"))
            .unwrap_or_else(|| panic!("no section {h}: {text}"))
    };
    let order = [
        "reasons",
        "notices",
        "approvals ignored",
        "witnesses",
        "debt by tier",
    ];
    let places: Vec<usize> = order.iter().map(|h| at(h)).collect();
    assert!(places.windows(2).all(|w| w[0] < w[1]), "{text}");
    // The witness line shows its reading beside the expectation.
    assert!(
        text.contains("read pq-preferred expected classical"),
        "{text}"
    );
    for empty in [
        "approved by",
        "waivers applied",
        "changed files only screened",
        "under the base configuration",
        "bootstrap",
    ] {
        assert!(!text.contains(&format!("\n{empty}")), "{empty}: {text}");
    }
}

#[test]
fn an_edited_control_file_shows_the_verdict_under_the_base_configuration() {
    let (r, base) = adopted();
    r.write(
        ".pqc-anything/config.yaml",
        "approvers: [alice, bob]\nprotected: [\"scripts/pqc/**\"]\n",
    );
    r.commit("edit config");
    let o = r.gate(&["gate", "--base", &base]);
    assert_eq!(code(&o), 2, "{}", out(&o));
    assert!(
        out(&o).contains("\nunder the base configuration\n  verdict "),
        "{}",
        out(&o)
    );
}

#[test]
fn the_first_adoption_of_the_control_files_is_labelled_bootstrap() {
    let (r, base) = base_repo();
    r.write(".pqc-anything/config.yaml", "approvers: [alice]\n");
    r.commit("adopt");
    let o = r.gate(&["gate", "--base", &base]);
    assert_eq!(code(&o), 2, "{}", out(&o));
    assert!(out(&o).contains("\nbootstrap"), "{}", out(&o));
}

fn finding_id(r: &Repo, path: &str) -> String {
    let o = r.gate(&["scan", "--json"]);
    let json: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["path"] == path)
        .unwrap_or_else(|| panic!("no finding in {path}: {json}"))["id"]
        .as_str()
        .unwrap()
        .to_string()
}

/// A feature branch with an uncommitted RSA call, and the finding's id.
fn rsa_in_the_working_tree() -> (Repo, String) {
    let (r, base) = base_repo();
    r.branch("feature", &base);
    r.checkout("feature");
    r.write("main.go", GO_RSA);
    let id = finding_id(&r, "main.go");
    (r, id)
}

#[test]
fn check_of_a_new_rsa_call_says_new_and_d1_and_exits_0() {
    let (r, id) = rsa_in_the_working_tree();
    let o = r.gate(&["check", &id]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    let text = out(&o);
    assert!(
        text.starts_with(&format!("check: new  {id}  base ")),
        "{text}"
    );
    assert!(text.contains("\nreasons\n  D1 "), "{text}");
    assert!(
        text.trim_end()
            .ends_with("partial: no witness ran; only gate gives a verdict"),
        "{text}"
    );

    let (c, json) = r.gate_json(&["check", &id, "--json"]);
    assert_eq!(c, 0);
    assert_eq!(json["state"], "new");
    assert_eq!(json["id"], id.as_str());
    assert_eq!(json["reasons"][0]["code"], "D1");
    assert_eq!(
        json["partial"],
        "partial: no witness ran; only gate gives a verdict"
    );
}

#[test]
fn check_of_an_unchanged_finding_says_unchanged_with_no_reasons() {
    let (r, _) = base_repo();
    r.write("main.go", GO_RSA);
    r.commit("rsa on main");
    let id = finding_id(&r, "main.go");
    let o = r.gate(&["check", &id]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert!(
        out(&o).starts_with(&format!("check: unchanged  {id}")),
        "{}",
        out(&o)
    );
    assert!(!out(&o).contains("reasons"), "{}", out(&o));
}

#[test]
fn check_of_an_unknown_id_is_exit_3_naming_the_id() {
    let (r, _) = rsa_in_the_working_tree();
    let o = r.gate(&["check", "f-0000000000"]);
    assert_eq!(code(&o), 3);
    assert!(err(&o).contains("f-0000000000"), "{}", err(&o));
    assert_eq!(out(&o), "");
}

/// Every file of the directory, `.git` included, with its bytes.
fn listing(dir: &std::path::Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(dir: &std::path::Path, root: &std::path::Path, into: &mut BTreeMap<String, Vec<u8>>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            let rel = p
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if p.is_dir() {
                into.insert(format!("{rel}/"), vec![]);
                walk(&p, root, into);
            } else {
                into.insert(rel, std::fs::read(&p).unwrap());
            }
        }
    }
    let mut m = BTreeMap::new();
    walk(dir, dir, &mut m);
    m
}

#[test]
fn check_writes_nothing_in_the_tree_or_in_git() {
    let (r, id) = rsa_in_the_working_tree();
    // A tracked file whose time stamp changed with the same content: `git status` would refresh
    // the index for it, and `check` must not.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    r.write("README.md", "hello\n");
    let before = listing(r.dir.path());
    assert!(before.contains_key(".git/index"));
    let o = r.gate(&["check", &id]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    let o = r.gate(&["check", &id, "--json"]);
    assert_eq!(code(&o), 0);
    let after = listing(r.dir.path());
    let changed: Vec<&String> = before
        .keys()
        .chain(after.keys())
        .filter(|k| before.get(*k) != after.get(*k))
        .collect();
    assert!(changed.is_empty(), "check wrote: {changed:?}");
}

#[test]
fn check_and_gate_give_the_same_answer_from_a_subdirectory() {
    let (r, base) = base_repo();
    r.write("sub/main.go", GO_RSA);
    r.commit("rsa");
    let id = finding_id(&r, "sub/main.go");
    let sub = r.dir.path().join("sub");
    let run = |dir: &std::path::Path, args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_pqc-anything"))
            .args(args)
            .current_dir(dir)
            .output()
            .unwrap()
    };
    let (a, b) = (
        run(r.dir.path(), &["check", &id]),
        run(&sub, &["check", &id]),
    );
    assert_eq!((code(&a), out(&a)), (code(&b), out(&b)), "{}", err(&b));
    assert!(out(&b).starts_with(&format!("check: unchanged  {id}")));
    let args = ["gate", "--base", &base, "--as-of", "2026-12-04"];
    let (a, b) = (run(r.dir.path(), &args), run(&sub, &args));
    assert_eq!(code(&a), 1);
    assert_eq!((code(&a), out(&a)), (code(&b), out(&b)), "{}", err(&b));
}

#[test]
fn outside_a_repository_gate_and_check_are_exit_3() {
    let d = tempfile::tempdir().unwrap();
    for args in [&["gate"][..], &["check", "x"][..]] {
        let o = std::process::Command::new(env!("CARGO_BIN_EXE_pqc-anything"))
            .args(args)
            .current_dir(d.path())
            .output()
            .unwrap();
        assert_eq!(code(&o), 3);
        assert!(
            err(&o).contains("not inside a git work tree"),
            "{}",
            err(&o)
        );
    }
}

#[test]
fn an_approval_with_a_sha256_commit_id_counts() {
    let Some(r) = Repo::new_sha256() else {
        eprintln!("skipped: the installed git cannot make a SHA-256 repository");
        return;
    };
    r.write("README.md", "hello\n");
    r.write(".pqc-anything/config.yaml", "approvers: [alice]\n");
    let base = r.commit("base");
    r.write("sum.go", GO_MD5);
    let head = r.commit("md5");
    assert_eq!(head.len(), 64, "{head}");
    let o = r.gate(&["gate", "--base", &base]);
    assert_eq!(code(&o), 2, "{}", out(&o));

    let arg = format!("alice@{head}");
    let o = r.gate(&["gate", "--base", &base, "--approved-by", &arg]);
    assert_eq!(code(&o), 0, "{}", out(&o));
    assert!(out(&o).contains("\napproved by\n  alice@"), "{}", out(&o));

    // 65 hex digits, or 64 with one that is not hex: not a commit id, and the verdict stays.
    for bad in [format!("alice@{head}0"), format!("alice@{}g", &head[..63])] {
        let o = r.gate(&["gate", "--base", &base, "--approved-by", &bad]);
        assert_eq!(code(&o), 2, "{bad}: {}", out(&o));
        assert!(out(&o).contains("is not a commit id"), "{bad}: {}", out(&o));
    }
}
