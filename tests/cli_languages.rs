//! Syntax rules per language, read through the CLI on small fixtures.
use serde_json::Value;
use std::path::Path;
use std::process::Command;

const LANG: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/lang");

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let (src, dst) = (e.path(), to.join(e.file_name()));
        if e.file_type().unwrap().is_dir() {
            copy_dir(&src, &dst);
        } else {
            std::fs::copy(&src, &dst).unwrap();
        }
    }
}

/// A copy of `tests/fixtures/lang/<name>`, so the scan writes nothing into the repository.
fn fixture(name: &str) -> tempfile::TempDir {
    let t = tempfile::tempdir().unwrap();
    copy_dir(&Path::new(LANG).join(name), t.path());
    t
}

fn scan_json(dir: &Path) -> Value {
    let out = Command::new(env!("CARGO_BIN_EXE_pqc-anything"))
        .arg("scan")
        .arg(dir)
        .args(["--as-of", "2026-12-04", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

fn findings(v: &Value) -> &Vec<Value> {
    v["findings"].as_array().unwrap()
}

/// The rule id and line of every finding of `scan --json`, sorted.
fn rules_found(dir: &Path) -> Vec<(String, u32)> {
    let v = scan_json(dir);
    let mut out: Vec<(String, u32)> = findings(&v)
        .iter()
        .map(|f| {
            let line = f["line"].as_u64().unwrap() as u32;
            (f["rule"].as_str().unwrap().to_string(), line)
        })
        .collect();
    out.sort();
    out
}

fn found(list: &[(&str, u32)]) -> Vec<(String, u32)> {
    let mut out: Vec<_> = list.iter().map(|(r, l)| (r.to_string(), *l)).collect();
    out.sort();
    out
}

#[test]
fn java_positive_and_negative() {
    let t = fixture("java/positive");
    assert_eq!(
        rules_found(t.path()),
        found(&[
            ("java-rsa-key-pair", 11),
            ("java-ecdsa-signature", 12),
            ("java-ml-kem", 13),
            ("java-spec-ml-kem-768", 14),
            ("java-md5", 15),
            ("java-cipher-selection", 16),
        ])
    );

    let t = fixture("java/negative");
    let v = scan_json(t.path());
    let bad: Vec<_> = findings(&v)
        .iter()
        .filter(|f| f["kind"] == "legacy-use" || f["kind"] == "selection")
        .collect();
    assert!(bad.is_empty(), "{bad:#?}");
    let notes = v["not_assessed"].to_string();
    assert!(
        !notes.contains("Java") && !notes.contains(".java"),
        "{notes}"
    );
}
