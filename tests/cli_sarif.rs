mod support;

use serde_json::{Value, json};
use std::path::Path;
use std::process::{Command, Output};
use support::schema::validate_sarif;

const MIXED: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/mixed");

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

/// A completed copy of the mixed fixture.
fn fixture() -> tempfile::TempDir {
    let t = tempfile::tempdir().unwrap();
    copy_dir(Path::new(MIXED), t.path());
    support::complete_mixed(t.path());
    t
}

fn scan(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pqc-anything"))
        .arg("scan")
        .arg(dir)
        .args(args)
        .output()
        .unwrap()
}

/// The SARIF log and the JSON report of one scan of `dir`.
fn sarif_and_json(dir: &Path, as_of: &str) -> (Value, Value) {
    let out = tempfile::tempdir().unwrap();
    let file = out.path().join("out.sarif");
    let ok = scan(dir, &["--as-of", as_of, "--sarif", file.to_str().unwrap()]);
    assert_eq!(
        ok.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let sarif = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    let json = scan(dir, &["--as-of", as_of, "--json"]);
    (sarif, serde_json::from_slice(&json.stdout).unwrap())
}

fn result_of<'a>(s: &'a Value, f: &Value) -> &'a Value {
    let id = f["id"].as_str().unwrap();
    s["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["partialFingerprints"]["pqcAnythingFindingId/v1"] == id)
        .unwrap()
}

#[test]
fn mixed_validates_and_matches_the_findings() {
    let t = fixture();
    let (s, v) = sarif_and_json(t.path(), "2026-12-03");
    validate_sarif(&s).unwrap_or_else(|e| panic!("{e:#?}"));
    assert_eq!(s["version"], "2.1.0");
    assert_eq!(
        s["$schema"],
        "https://json.schemastore.org/sarif-2.1.0.json"
    );
    let driver = &s["runs"][0]["tool"]["driver"];
    assert_eq!(driver["name"], "pqc-anything");
    assert_eq!(
        driver["informationUri"],
        "https://github.com/TANTIRA/pqc-anything"
    );
    assert_eq!(driver["version"], env!("CARGO_PKG_VERSION"));

    let findings = v["findings"].as_array().unwrap();
    let results = s["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results.len(), findings.len());
    let rules: Vec<&str> = driver["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    assert!(
        rules.windows(2).all(|w| w[0] < w[1]),
        "sorted, distinct: {rules:?}"
    );
    for (r, f) in results.iter().zip(findings) {
        assert_eq!(r["ruleId"], f["rule"]);
        assert_eq!(r["partialFingerprints"]["pqcAnythingFindingId/v1"], f["id"]);
        let loc = &r["locations"][0]["physicalLocation"];
        assert_eq!(loc["artifactLocation"]["uriBaseId"], "%SRCROOT%");
        assert_eq!(loc["artifactLocation"]["uri"], f["path"]);
        assert_eq!(loc["region"]["startLine"], f["line"]);
        assert!(rules.contains(&r["ruleId"].as_str().unwrap()));
        let text = r["message"]["text"].as_str().unwrap();
        let (head, matched) = text
            .split_once(": ")
            .expect("<what> <kind words>: <matched>");
        assert!(matched.contains(f["matched"].as_str().unwrap()), "{text}");
        let algorithm = f["algorithm"].as_str().unwrap_or("unknown algorithm");
        assert!(head.starts_with(algorithm), "{text}");
        let p = &r["properties"];
        assert_eq!(p["kind"], f["kind"]);
        assert_eq!(p["dimension"], f["dimension"]);
        assert_eq!(p["tier"], f["tier"]);
        assert_eq!(p["labels"], f["labels"]);
        assert_eq!(p["path_class"], f["path_class"]);
    }
}

#[test]
fn levels_follow_the_decision() {
    let t = fixture();
    let level = |s: &Value, v: &Value, rule: &str, path: &str| {
        let f = v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["rule"] == rule && f["path"] == path)
            .unwrap();
        result_of(s, f)["level"].as_str().unwrap().to_string()
    };
    let (s, v) = sarif_and_json(t.path(), "2026-12-03");
    assert_eq!(
        level(&s, &v, "go-rsa-generate-key", "src/server/main.go"),
        "error"
    );
    assert_eq!(
        level(&s, &v, "go-ecdsa", "tests/fixtures/key_test.go"),
        "note"
    );
    assert_eq!(
        level(&s, &v, "tls-groups", "deploy/nginx/nginx.conf"),
        "note"
    );
    // Before the target date the same legacy use in a product path is a warning.
    let (s, v) = sarif_and_json(t.path(), "2020-01-01");
    assert_eq!(
        level(&s, &v, "go-rsa-generate-key", "src/server/main.go"),
        "warning"
    );
}

#[test]
fn path_is_percent_encoded() {
    let t = fixture();
    let dir = t.path().join("a b");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("é.py"),
        "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n\
         c = Cipher(algorithms.AES(k), modes.GCM(i))\n",
    )
    .unwrap();
    let (s, v) = sarif_and_json(t.path(), "2026-12-03");
    validate_sarif(&s).unwrap_or_else(|e| panic!("{e:#?}"));
    let f = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["path"] == "a b/é.py")
        .expect("a finding in a b/é.py");
    let uri = &result_of(&s, f)["locations"][0]["physicalLocation"]["artifactLocation"]["uri"];
    assert_eq!(uri, "a%20b/%C3%A9.py");
}

#[test]
fn not_assessed_become_notifications() {
    let t = fixture();
    let (s, v) = sarif_and_json(t.path(), "2026-12-03");
    let inv = &s["runs"][0]["invocations"][0];
    assert_eq!(inv["executionSuccessful"], true);
    let notes = inv["toolExecutionNotifications"].as_array().unwrap();
    let na = v["not_assessed"].as_array().unwrap();
    assert!(!na.is_empty());
    assert_eq!(notes.len(), na.len());
    for (n, a) in notes.iter().zip(na) {
        assert_eq!(n["level"], "warning");
        let text = n["message"]["text"].as_str().unwrap();
        assert!(text.contains(a["what"].as_str().unwrap()), "{text}");
        assert!(text.contains(a["closes_with"].as_str().unwrap()), "{text}");
        for p in a["paths"].as_array().unwrap() {
            assert!(text.contains(p.as_str().unwrap()), "{text}");
        }
    }
}

#[test]
fn empty_directory_is_a_valid_run() {
    let t = tempfile::tempdir().unwrap();
    let (s, _) = sarif_and_json(t.path(), "2026-12-03");
    validate_sarif(&s).unwrap_or_else(|e| panic!("{e:#?}"));
    assert_eq!(s["runs"][0]["results"], json!([]));
}

#[test]
fn same_input_gives_the_same_bytes() {
    let t = fixture();
    let out = tempfile::tempdir().unwrap();
    let (a, b) = (out.path().join("a.sarif"), out.path().join("b.sarif"));
    for f in [&a, &b] {
        scan(
            t.path(),
            &["--as-of", "2026-12-03", "--sarif", f.to_str().unwrap()],
        );
    }
    assert_eq!(std::fs::read(&a).unwrap(), std::fs::read(&b).unwrap());
}

#[test]
fn sarif_inside_the_scanned_tree_is_refused() {
    let t = fixture();
    let inside = t.path().join("out.sarif");
    let out = scan(t.path(), &["--sarif", inside.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--sarif"));
    assert!(!inside.exists());
}

#[cfg(unix)]
#[test]
fn a_hard_link_to_a_file_in_the_tree_is_refused() {
    let t = fixture();
    let inner = t.path().join("go.mod");
    let before = std::fs::read(&inner).unwrap();
    let out_dir = tempfile::tempdir().unwrap();
    let link = out_dir.path().join("hl.sarif");
    std::fs::hard_link(&inner, &link).unwrap();
    let out = scan(t.path(), &["--sarif", link.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(3));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("--sarif") && err.contains("has other hard links"),
        "{err}"
    );
    assert_eq!(std::fs::read(&inner).unwrap(), before);
}

#[test]
fn cbom_and_sarif_to_the_same_file_is_refused() {
    let t = fixture();
    let out_dir = tempfile::tempdir().unwrap();
    let file = out_dir.path().join("x.json");
    let f = file.to_str().unwrap();
    let out = scan(t.path(), &["--cbom", f, "--sarif", f]);
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("same file"));
    assert!(!file.exists());
}

/// F8: two flags that name one file by a different case, where the file system folds case.
#[test]
fn cbom_and_sarif_that_differ_only_in_case_are_refused_where_case_folds() {
    let t = fixture();
    let out_dir = tempfile::tempdir().unwrap();
    std::fs::write(out_dir.path().join("probe.tmp"), b"").unwrap();
    if !out_dir.path().join("PROBE.TMP").exists() {
        eprintln!("note: this file system is case-sensitive; the case test is skipped");
        return;
    }
    let (lower, upper) = (
        out_dir.path().join("out.json"),
        out_dir.path().join("OUT.json"),
    );
    let args = [
        "--cbom",
        lower.to_str().unwrap(),
        "--sarif",
        upper.to_str().unwrap(),
    ];
    let out = scan(t.path(), &args);
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("same file"));
    assert!(!lower.exists());
    // An existing file is kept as it was.
    std::fs::write(&lower, b"keep").unwrap();
    let out = scan(t.path(), &args);
    assert_eq!(out.status.code(), Some(3));
    assert_eq!(std::fs::read(&lower).unwrap(), b"keep");
}

/// A FIFO as the output: refused at once, never a write that waits for a reader.
#[cfg(unix)]
#[test]
fn a_fifo_as_the_output_is_refused_without_waiting() {
    let t = fixture();
    let out_dir = tempfile::tempdir().unwrap();
    let fifo = out_dir.path().join("out.sarif");
    assert!(
        Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    let mut child = Command::new(env!("CARGO_BIN_EXE_pqc-anything"))
        .arg("scan")
        .arg(t.path())
        .args(["--sarif", fifo.to_str().unwrap()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let start = std::time::Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        if start.elapsed() > std::time::Duration::from_secs(20) {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("scan waited on the FIFO");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    let mut err = String::new();
    std::io::Read::read_to_string(&mut child.stderr.take().unwrap(), &mut err).unwrap();
    assert_eq!(status.code(), Some(3), "{err}");
    assert!(
        err.contains("--sarif") && err.contains("not a regular file"),
        "{err}"
    );
}

#[test]
fn schema_rejects_line_zero_and_a_log_without_runs() {
    let t = tempfile::tempdir().unwrap();
    let (mut s, _) = sarif_and_json(t.path(), "2026-12-03");
    s["runs"][0]["results"] = json!([{
        "ruleId": "r",
        "message": { "text": "m" },
        "locations": [{ "physicalLocation": {
            "artifactLocation": { "uri": "a" },
            "region": { "startLine": 0 },
        } }],
    }]);
    assert!(validate_sarif(&s).is_err(), "startLine 0 must fail");
    s["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] =
        json!(1);
    validate_sarif(&s).unwrap();
    s.as_object_mut().unwrap().remove("runs");
    assert!(validate_sarif(&s).is_err(), "no runs must fail");
}
