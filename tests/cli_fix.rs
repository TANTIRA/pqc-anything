//! `fix <ID>` from the command line (Plan 7, Task 7): the exit test's first half. Each codemod
//! turns its fixture into the expected file, a second run has nothing to fix, and the patch on
//! stdout or in `--out` gives the same bytes through `git apply`. Every run works on a copy.
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tempfile::TempDir;

const AS_OF: &str = "2026-12-04";
const ALLOW: &str = "judged as check judges a change: allow\n";
const ASK: &str = "judged as check judges a change: ask\n";
const PARTIAL: &str = "partial: no witness ran; only gate gives a verdict\n";

/// Fixture, rule, the setting's name, and how the judgment reads.
const CODEMODS: [(&str, &str, &str, &str); 5] = [
    ("nginx-groups", "tls-groups", "ssl_ecdh_curve", ALLOW),
    ("nginx-protocols", "tls-protocols", "ssl_protocols", ASK),
    ("sshd-kex", "ssh-kex", "KexAlgorithms", ALLOW),
    (
        "go-curve-preferences",
        "tls-groups",
        "CurvePreferences",
        ASK,
    ),
    ("node-ecdh-curve", "tls-groups", "ecdhCurve", ASK),
];

fn fixture(name: &str, side: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/fix")
        .join(name)
        .join(side)
}

fn copy(name: &str) -> TempDir {
    let td = tempfile::tempdir().unwrap();
    let from = fixture(name, "before");
    for e in walkdir::WalkDir::new(&from) {
        let e = e.unwrap();
        let dest = td.path().join(e.path().strip_prefix(&from).unwrap());
        if e.file_type().is_dir() {
            std::fs::create_dir_all(&dest).unwrap();
        } else {
            std::fs::copy(e.path(), &dest).unwrap();
        }
    }
    td
}

/// Every file under `root`, by its path relative to `root`, with its bytes.
fn files(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    walkdir::WalkDir::new(root)
        .into_iter()
        .map(|e| e.unwrap())
        .filter(|e| e.file_type().is_file())
        .map(|e| {
            let rel = e.path().strip_prefix(root).unwrap().to_path_buf();
            (rel, std::fs::read(e.path()).unwrap())
        })
        .collect()
}

fn bin(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pqc-anything"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap()
}

/// `fix <id> --as-of AS_OF` with more arguments, run in `dir`.
fn fix(dir: &Path, id: &str, more: &[&str]) -> Output {
    let mut args = vec!["fix", id, "--as-of", AS_OF];
    args.extend(more);
    bin(dir, &args)
}

fn err(o: &Output) -> String {
    String::from_utf8(o.stderr.clone()).unwrap()
}

fn out(o: &Output) -> String {
    String::from_utf8(o.stdout.clone()).unwrap()
}

/// The ids `scan --json` gives for `rule` and `matched`, in scan order.
fn ids(dir: &Path, rule: &str, matched: &str) -> Vec<String> {
    let o = bin(dir, &["scan", "--json", "--as-of", AS_OF]);
    assert_eq!(o.status.code(), Some(0), "{}", err(&o));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == rule && f["matched"] == matched)
        .map(|f| f["id"].as_str().unwrap().to_string())
        .collect()
}

fn git_apply(dir: &Path, patch: &Path) {
    let o = Command::new("git")
        .current_dir(dir)
        // Git for Windows sets core.autocrlf, which would rewrite the whole file with CRLF.
        .args(["-c", "core.autocrlf=false", "apply", "--whitespace=nowarn"])
        .arg(patch)
        .output()
        .unwrap();
    assert!(o.status.success(), "git apply: {}", err(&o));
}

fn has_git() -> bool {
    Command::new("git").arg("--version").output().is_ok()
}

#[test]
fn each_codemod_turns_its_fixture_into_the_expected_file() {
    for (name, rule, matched, judged) in CODEMODS {
        let after = files(&fixture(name, "after"));

        // Steps 1 to 5: --write, the expected files, then nothing to fix.
        let work = copy(name);
        let ids = ids(work.path(), rule, matched);
        let want = if name == "go-curve-preferences" { 2 } else { 1 };
        assert_eq!(ids.len(), want, "{name}: {ids:?}");
        for id in &ids {
            let o = fix(work.path(), id, &["--write"]);
            assert_eq!(o.status.code(), Some(0), "{name}: {}", err(&o));
            assert!(out(&o).is_empty(), "{name}: --write printed a patch");
            let e = err(&o);
            assert!(e.starts_with(&format!("fix {id}: {name} ")), "{name}: {e}");
            assert!(e.contains(&format!("{judged}{PARTIAL}")), "{name}: {e}");
            // Why gate still asks is said once, in the warning.
            let asks = e.matches("asks a human").count();
            assert_eq!(asks, usize::from(judged == ASK), "{name}: {e}");
            assert!(
                e.lines().last().unwrap().starts_with("written "),
                "{name}: {e}"
            );
        }
        assert_eq!(
            files(work.path()),
            after,
            "{name}: the copy differs from after/"
        );
        for id in &ids {
            let o = fix(work.path(), id, &["--write"]);
            assert!(out(&o).is_empty());
            // Listing TLSv1.3 removes the finding itself, so its id is gone: an error, no write.
            if name == "nginx-protocols" {
                assert_eq!(o.status.code(), Some(3), "{name}: {}", err(&o));
                assert!(err(&o).contains(&format!("unknown id {id}")), "{}", err(&o));
                continue;
            }
            assert_eq!(o.status.code(), Some(0), "{name}: {}", err(&o));
            assert!(
                err(&o).starts_with("nothing to fix: "),
                "{name}: {}",
                err(&o)
            );
        }
        assert_eq!(
            files(work.path()),
            after,
            "{name}: a second run changed bytes"
        );

        // Steps 6 and 7: the patch on stdout and in --out, applied with git.
        if !has_git() {
            eprintln!("git is not on PATH: skipping the git apply steps for {name}");
            continue;
        }
        let fresh = copy(name);
        let outside = tempfile::tempdir().unwrap();
        for (i, id) in ids.iter().enumerate() {
            let before = files(fresh.path());
            let o = fix(fresh.path(), id, &[]);
            assert_eq!(o.status.code(), Some(0), "{name}: {}", err(&o));
            let patch = o.stdout.clone();
            assert!(patch.starts_with(b"--- a/"), "{name}: {}", out(&o));
            assert!(!err(&o).contains("written "), "{name}: {}", err(&o));
            assert_eq!(
                files(fresh.path()),
                before,
                "{name}: no flag wrote the tree"
            );

            let p = outside.path().join(format!("p{i}.diff"));
            let o = fix(fresh.path(), id, &["--out", p.to_str().unwrap()]);
            assert_eq!(o.status.code(), Some(0), "{name}: {}", err(&o));
            assert!(out(&o).is_empty(), "{name}: --out also printed");
            assert_eq!(std::fs::read(&p).unwrap(), patch, "{name}: --out differs");
            assert!(err(&o).contains("written "), "{name}: {}", err(&o));
            git_apply(fresh.path(), &p);
        }
        assert_eq!(
            files(fresh.path()),
            after,
            "{name}: git apply differs from after/"
        );
    }
}

#[test]
fn the_output_flags_are_checked_before_anything_is_written() {
    let work = copy("nginx-groups");
    let id = &ids(work.path(), "tls-groups", "ssl_ecdh_curve")[0];
    let before = files(work.path());

    let o = fix(work.path(), id, &["--out", "inside.diff"]);
    assert_eq!(o.status.code(), Some(3), "{}", err(&o));
    assert!(err(&o).contains("--out"), "{}", err(&o));

    let outside = tempfile::tempdir().unwrap();
    let p = outside.path().join("p.diff");
    let o = fix(work.path(), id, &["--write", "--out", p.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(3), "{}", err(&o));
    assert!(!p.exists());

    let o = fix(work.path(), "0000deadbeef", &[]);
    assert_eq!(o.status.code(), Some(3));
    assert!(err(&o).contains("0000deadbeef"), "{}", err(&o));
    assert!(out(&o).is_empty());

    assert_eq!(files(work.path()), before);
}

#[test]
fn a_plain_directory_with_no_git_works_and_path_is_an_argument() {
    let work = copy("sshd-kex");
    assert!(!work.path().join(".git").exists());
    let id = &ids(work.path(), "ssh-kex", "KexAlgorithms")[0];
    let elsewhere = tempfile::tempdir().unwrap();
    let root = work.path().to_str().unwrap();
    let o = bin(
        elsewhere.path(),
        &["fix", id, root, "--as-of", AS_OF, "--write"],
    );
    assert_eq!(o.status.code(), Some(0), "{}", err(&o));
    assert!(err(&o).contains("sshd -t"), "{}", err(&o));
    assert_eq!(files(work.path()), files(&fixture("sshd-kex", "after")));
}

#[test]
fn the_nginx_groups_warning_names_nginx_t() {
    let work = copy("nginx-groups");
    let id = &ids(work.path(), "tls-groups", "ssl_ecdh_curve")[0];
    let o = fix(work.path(), id, &[]);
    assert_eq!(o.status.code(), Some(0), "{}", err(&o));
    let e = err(&o);
    let lines: Vec<&str> = e.lines().collect();
    assert_eq!(
        lines[0],
        format!("fix {id}: nginx-groups deploy/nginx.conf:8 adds X25519MLKEM768")
    );
    assert!(lines[1].contains("nginx -t"), "{e}");
    assert_eq!(format!("{}\n", lines[2]), ALLOW);
    assert_eq!(format!("{}\n", lines[3]), PARTIAL);
    assert_eq!(lines.len(), 4, "{e}");
}

// Windows refuses an escape character in a file name.
#[cfg(unix)]
#[test]
fn a_path_with_a_terminal_escape_is_escaped_in_the_refusal() {
    let work = copy("nginx-groups");
    let bad = work.path().join("deploy/x\x1b[31m");
    std::fs::create_dir(&bad).unwrap();
    std::fs::rename(
        work.path().join("deploy/nginx.conf"),
        bad.join("nginx.conf"),
    )
    .unwrap();
    let id = &ids(work.path(), "tls-groups", "ssl_ecdh_curve")[0];
    let o = fix(work.path(), id, &["--write"]);
    assert_eq!(o.status.code(), Some(3), "{}", err(&o));
    let e = err(&o);
    assert!(!e.contains('\x1b'), "raw escape on stderr: {e:?}");
    assert!(e.contains("x\\u{1b}[31m"), "{e}");
}
