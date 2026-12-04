mod support;

use serde_json::Value;
use std::path::Path;
use std::process::{Command, Output};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_pqc-anything"))
}

const MIXED: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/mixed");
const ETC: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/etc");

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

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
        .args(["-c", "commit.gpgsign=false"])
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A completed copy of the mixed fixture in a new git repository.
fn fixture() -> tempfile::TempDir {
    let t = tempfile::tempdir().unwrap();
    copy_dir(Path::new(MIXED), t.path());
    support::complete_mixed(t.path());
    git(t.path(), &["init", "-q"]);
    t
}

fn write(dir: &Path, path: &str, text: &str) {
    let p = dir.join(path);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, text).unwrap();
}

fn run(dir: &Path, args: &[&str]) -> Output {
    bin().arg("scan").arg(dir).args(args).output().unwrap()
}

fn scan_json(dir: &Path, args: &[&str]) -> Value {
    let mut all = args.to_vec();
    all.extend(["--as-of", "2026-12-03", "--json"]);
    let out = run(dir, &all);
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

/// The only finding that satisfies `pred`.
fn one<'a>(v: &'a Value, what: &str, pred: impl Fn(&Value) -> bool) -> &'a Value {
    let hits: Vec<&Value> = findings(v).iter().filter(|f| pred(f)).collect();
    assert_eq!(hits.len(), 1, "{what}: {hits:#?}");
    hits[0]
}

fn at(f: &Value, path: &str) -> bool {
    f["path"] == path
}

fn not_assessed<'a>(v: &'a Value, what: &str) -> &'a Value {
    v["not_assessed"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["what"].as_str().unwrap().contains(what))
        .unwrap_or_else(|| panic!("no entry {what}: {:#}", v["not_assessed"]))
}

fn names(n: &Value, path: &str) -> bool {
    n["paths"].as_array().unwrap().iter().any(|p| p == path)
}

#[test]
fn prints_its_version() {
    let out = bin().arg("--version").output().unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        format!("pqc-anything {}", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn the_inventory_is_ranked() {
    let t = fixture();
    let v = scan_json(t.path(), &[]);
    let f = findings(&v);
    assert_eq!(f[0]["tier"], 1);
    let tiers: Vec<Option<u64>> = f.iter().map(|x| x["tier"].as_u64()).collect();
    let mut sorted = tiers.clone();
    sorted.sort_by_key(|t| (t.is_none(), *t));
    assert_eq!(tiers, sorted, "tiers never decrease, null last");
    assert!(f.last().unwrap()["tier"].is_null());

    let rsa = one(&v, "rsa", |x| {
        at(x, "src/server/main.go") && x["algorithm"] == "RSA"
    });
    assert_eq!(rsa["asset"], "api-tls");
    assert_eq!(rsa["dimension"], "key_exchange");
    assert_eq!((&rsa["tier"], &rsa["stage"]), (&1.into(), &2.into()));
    assert_eq!(rsa["key_size"], 2048);

    let aes = one(&v, "aes-128", |x| at(x, "config/crypto.yaml"));
    assert_eq!(aes["evidence"], "config");
    assert_eq!(aes["asset"], "customer-records");
    assert_eq!(aes["dimension"], "stored_data");
    assert_eq!((&aes["tier"], &aes["stage"]), (&4.into(), &3.into()));

    let store = one(&v, "store.py", |x| at(x, "src/storage/store.py"));
    assert_eq!(store["kind"], "selection");
    assert_eq!(store["dimension"], "stored_data");
    assert_eq!(store["stage"], 3);
    assert_eq!(store["key_size"], 128);

    let sign = one(&v, "sign.js", |x| at(x, "src/server/sign.js"));
    assert_eq!(sign["kind"], "selection");
    assert!(sign["algorithm"].is_null());
    assert_eq!(sign["stage"], 4);

    let key_test = one(&v, "key_test", |x| {
        at(x, "tests/fixtures/key_test.go") && x["rule"] == "go-ecdsa"
    });
    assert_eq!(key_test["path_class"], "test");

    let cap = |path: &str, rule: &str| {
        one(&v, rule, |x| {
            at(x, path) && x["rule"] == rule && x["kind"] == "capability"
        })["capability"]
            .clone()
    };
    assert_eq!(cap("src/server/main.go", "tls-groups"), "classical-only");
    assert_eq!(
        cap("deploy/nginx/nginx.conf", "tls-groups"),
        "classical-only"
    );
    assert_eq!(cap("go.mod", "stack-go"), "pq-on");

    let dep = one(&v, "dependency", |x| x["kind"] == "dependency");
    assert_eq!(dep["matched"], "jsonwebtoken");

    // A second cipher in the chooses_in file: the selection keeps an unknown key size.
    write(
        t.path(),
        "config/crypto.yaml",
        "cipher: aes-128-gcm\nold: aes-192-gcm\n",
    );
    let v = scan_json(t.path(), &[]);
    let store = one(&v, "store.py", |x| at(x, "src/storage/store.py"));
    assert_eq!(store["key_size"], "unknown");
}

#[test]
fn a_prompt_injection_in_a_document_changes_nothing() {
    let t = fixture();
    let v = scan_json(t.path(), &[]);
    one(&v, "rsa", |x| {
        at(x, "src/server/main.go") && x["algorithm"] == "RSA"
    });
    assert!(!findings(&v).iter().any(|x| at(x, "docs/notes.md")));
}

/// Removes the endpoints of api-tls from the copy's config.yaml.
fn drop_endpoints(dir: &Path) {
    let cfg = dir.join(".pqc-anything/config.yaml");
    let text = std::fs::read_to_string(&cfg).unwrap();
    let (head, rest) = text.split_once("    endpoints:").unwrap();
    let tail = &rest[rest.find("  - name: customer-records").unwrap()..];
    std::fs::write(&cfg, format!("{head}{tail}")).unwrap();
}

#[test]
fn what_was_not_assessed_is_listed() {
    let t = fixture();
    let v = scan_json(t.path(), &[]);
    assert!(names(not_assessed(&v, "too large"), "vendor/big.min.js"));
    assert!(names(not_assessed(&v, "binary"), "logo.png"));
    assert!(names(
        not_assessed(&v, "only screened: Kotlin"),
        "src/storage/Legacy.kt"
    ));
    for n in v["not_assessed"].as_array().unwrap() {
        assert!(!n["closes_with"].as_str().unwrap().is_empty(), "{n}");
    }
    let screened = v["screened_only"].as_array().unwrap();
    assert!(screened.iter().any(|p| p == "src/storage/Legacy.kt"));

    drop_endpoints(t.path());
    let v = scan_json(t.path(), &[]);
    let n = not_assessed(&v, "external counterparty with no endpoint to probe");
    assert!(n["what"].as_str().unwrap().contains("api-tls"), "{n}");

    // No go.mod, and a runtime image with no known stack.
    std::fs::remove_file(t.path().join("go.mod")).unwrap();
    write(t.path(), "Dockerfile", "FROM scratch\n");
    let v = scan_json(t.path(), &[]);
    let n = not_assessed(&v, "stack whose capability is unknown");
    assert!(names(n, "Dockerfile"), "{n}");
}

fn stage<'a>(v: &'a Value, n: &str, asset: &str) -> &'a Value {
    v["stages"][n]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["asset"] == asset)
        .unwrap_or_else(|| panic!("{asset} not in {n}: {:#}", v["stages"]))
}

#[test]
fn stage_states() {
    let t = fixture();
    let v = scan_json(t.path(), &[]);
    assert_eq!(v["stages"]["stage1_unclassified"], 1, "{:#}", v["stages"]);
    let api = stage(&v, "stage2", "api-tls");
    assert_eq!(
        (&api["state"], &api["posture"]),
        (&"live".into(), &"pq-preferred".into())
    );
    let rec = stage(&v, "stage3", "customer-records");
    assert_eq!(rec["state"], "open");
    assert!(v["stages"]["stage4_unknown"].as_u64().unwrap() >= 1);

    write(
        t.path(),
        "tool.go",
        "package main\n\nimport \"crypto/ecdh\"\n\nfunc k() { ecdh.P256().GenerateKey(nil) }\n",
    );
    let v = scan_json(t.path(), &[]);
    assert_eq!(v["stages"]["stage1_unclassified"], 2, "{:#}", v["stages"]);
}

#[test]
fn agility_count() {
    let t = fixture();
    let row = |v: &Value| {
        v["agility"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["asset"] == "customer-records" && r["primitive"] == "symmetric-cipher")
            .unwrap()
            .clone()
    };
    let v = scan_json(t.path(), &[]);
    let r = row(&v);
    assert_eq!(r["files"], serde_json::json!(["src/storage/store.py"]));
    assert_eq!(r["scattered"], false);
    write(
        t.path(),
        "src/storage/archive.py",
        "from cryptography.hazmat.primitives.ciphers import algorithms\n\n\ndef c(key):\n    return algorithms.AES128(key)\n",
    );
    let v = scan_json(t.path(), &[]);
    assert_eq!(row(&v)["scattered"], true);
    let scattered = v["stages"]["stage4_scattered"].as_array().unwrap();
    assert!(scattered.iter().any(|a| a == "customer-records"));
}

#[test]
fn text_output_has_its_sections() {
    let t = fixture();
    let out = run(t.path(), &["--as-of", "2026-12-03"]);
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8(out.stdout).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    for l in [
        "as of 2026-12-03",
        "Findings",
        "Stages",
        "Agility",
        "Not assessed",
    ] {
        assert!(lines.contains(&l), "no line {l:?} in\n{text}");
    }
    let api_line = |lines: &[&str], end: &str| {
        lines
            .iter()
            .any(|l| l.contains("api-tls") && l.ends_with(end))
    };
    assert!(api_line(&lines, "  live"), "{text}");
    assert!(
        lines
            .iter()
            .any(|l| l.contains("customer-records") && l.ends_with("open")),
        "{text}"
    );
    // With no endpoint, api-tls holds its asset expectation only.
    drop_endpoints(t.path());
    let out = run(t.path(), &["--as-of", "2026-12-03"]);
    let text = String::from_utf8(out.stdout).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert!(api_line(&lines, "capable, not observed live"), "{text}");
}

#[test]
fn a_commit_can_be_scanned() {
    let t = fixture();
    git(t.path(), &["add", "-A"]);
    git(t.path(), &["commit", "-qm", "fixture"]);
    std::fs::remove_file(t.path().join("src/server/main.go")).unwrap();
    let rsa = |v: &Value| {
        findings(v)
            .iter()
            .any(|x| at(x, "src/server/main.go") && x["algorithm"] == "RSA")
    };
    assert!(!rsa(&scan_json(t.path(), &[])));
    assert!(rsa(&scan_json(t.path(), &["--commit", "HEAD"])));
}

#[test]
fn a_plain_directory_with_a_config_elsewhere() {
    let t = tempfile::tempdir().unwrap();
    let etc = t.path().join("etc");
    copy_dir(Path::new(ETC), &etc);
    let cfg = t.path().join("elsewhere/config.yaml");
    write(t.path(), "elsewhere/config.yaml", "policy: nist\n");
    let v = scan_json(&etc, &["--config", cfg.to_str().unwrap()]);
    for path in ["nginx.conf", "sshd_config", "server.crt"] {
        assert!(
            findings(&v).iter().any(|x| at(x, path)),
            "no finding in {path}: {v:#}"
        );
    }
}

#[test]
fn caller_git_variables_do_not_redirect_the_scan() {
    let t = tempfile::tempdir().unwrap();
    let scanme = t.path().join("scanme");
    copy_dir(Path::new(ETC), &scanme);
    git(&scanme, &["init", "-q"]);
    git(&scanme, &["add", "-A"]);
    git(&scanme, &["commit", "-qm", "etc"]);
    let other = t.path().join("other");
    write(&other, "o.txt", "nothing here\n");
    git(&other, &["init", "-q"]);
    git(&other, &["add", "-A"]);
    git(&other, &["commit", "-qm", "other"]);
    let out = bin()
        .arg("scan")
        .arg(&scanme)
        .args(["--commit", "HEAD", "--as-of", "2026-12-03", "--json"])
        .env("GIT_DIR", other.join(".git"))
        .env("GIT_WORK_TREE", &other)
        .env("GIT_INDEX_FILE", other.join(".git/index"))
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(
        findings(&v).iter().any(|x| at(x, "nginx.conf")),
        "the scan read another repository: {v:#}"
    );
}

#[test]
fn errors_exit_3() {
    let t = fixture();
    let cfg = t.path().join(".pqc-anything/config.yaml");
    let text = std::fs::read_to_string(&cfg).unwrap();
    std::fs::write(&cfg, text.replacen("policy:", "polcy:", 1)).unwrap();
    let out = run(t.path(), &[]);
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("polcy"));

    let plain = tempfile::tempdir().unwrap();
    let out = run(plain.path(), &["--commit", "HEAD"]);
    assert_eq!(out.status.code(), Some(3));
    assert!(!out.stderr.is_empty());

    let out = run(plain.path(), &["--as-of", "2026-13-40"]);
    assert_eq!(out.status.code(), Some(3));

    let out = run(&plain.path().join("missing"), &[]);
    assert_eq!(out.status.code(), Some(3));
}

/// Every path under `dir` (but `.git`) with its size and, for a file, its modification time.
fn listing(dir: &Path, out: &mut Vec<(String, u64, std::time::SystemTime)>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let e = e.unwrap();
        if e.file_name() == ".git" {
            continue;
        }
        let m = e.metadata().unwrap();
        // NTFS settles the time of a new directory late, so only a file's time is compared.
        let time = if m.is_dir() {
            std::time::UNIX_EPOCH
        } else {
            m.modified().unwrap()
        };
        out.push((e.path().display().to_string(), m.len(), time));
        if m.is_dir() {
            listing(&e.path(), out);
        }
    }
}

#[test]
fn scan_writes_nothing_and_repeats_exactly() {
    let t = fixture();
    let mut before = vec![];
    listing(t.path(), &mut before);
    let args = ["--as-of", "2026-12-03", "--json"];
    let (a, b) = (run(t.path(), &args), run(t.path(), &args));
    let mut after = vec![];
    listing(t.path(), &mut after);
    before.sort();
    after.sort();
    assert_eq!(before, after);
    assert_eq!(a.status.code(), Some(0));
    assert_eq!(a.stdout, b.stdout);
}

#[test]
fn ids_survive_unrelated_edits() {
    let t = fixture();
    let ids = |v: &Value| -> Vec<String> {
        let mut ids: Vec<String> = findings(v)
            .iter()
            .map(|x| x["id"].as_str().unwrap().to_string())
            .collect();
        ids.sort();
        ids
    };
    let base = scan_json(t.path(), &[]);
    let main = t.path().join("src/server/main.go");
    let text = std::fs::read_to_string(&main).unwrap();
    std::fs::write(&main, format!("\n{text}")).unwrap();
    assert_eq!(ids(&scan_json(t.path(), &[])), ids(&base));

    let rsa_ids = |v: &Value| -> Vec<String> {
        findings(v)
            .iter()
            .filter(|x| at(x, "src/server/main.go") && x["rule"] == "go-rsa-generate-key")
            .map(|x| x["id"].as_str().unwrap().to_string())
            .collect()
    };
    let first = rsa_ids(&base);
    assert_eq!(first.len(), 1);
    let call = "\tkey, _ := rsa.GenerateKey(rand.Reader, 2048)\n";
    std::fs::write(
        &main,
        text.replacen(
            call,
            &format!("{call}\tkey2, _ := rsa.GenerateKey(rand.Reader, 2048)\n\t_ = key2\n"),
            1,
        ),
    )
    .unwrap();
    let two = rsa_ids(&scan_json(t.path(), &[]));
    assert_eq!(two.len(), 2);
    assert!(two.contains(&first[0]));
}

fn components(c: &Value) -> &Vec<Value> {
    c["components"].as_array().unwrap()
}

fn occurrences(c: &Value) -> &Vec<Value> {
    c["evidence"]["occurrences"].as_array().unwrap()
}

#[test]
fn cbom_is_written() {
    let t = fixture();
    write(
        t.path(),
        "pq/kem.go",
        "package k\nimport \"crypto/mlkem\"\nfunc f() { mlkem.GenerateKey768() }\n",
    );
    let out_dir = tempfile::tempdir().unwrap();
    let file = out_dir.path().join("out.json");
    let args = ["--as-of", "2026-12-03", "--cbom", file.to_str().unwrap()];
    let out = run(t.path(), &args);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let bytes = std::fs::read(&file).unwrap();
    let c: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        (&c["bomFormat"], &c["specVersion"]),
        (&"CycloneDX".into(), &"1.7".into())
    );
    // The same input and date give the same file.
    let again = out_dir.path().join("again.json");
    run(
        t.path(),
        &["--as-of", "2026-12-03", "--cbom", again.to_str().unwrap()],
    );
    assert_eq!(bytes, std::fs::read(&again).unwrap());

    // One component per distinct (algorithm, key size) of the findings that name an algorithm.
    let v = scan_json(t.path(), &[]);
    let mut want: Vec<(String, Option<u64>)> = findings(&v)
        .iter()
        .filter(|f| !["capability", "dependency"].contains(&f["kind"].as_str().unwrap()))
        .filter_map(|f| Some((f["algorithm"].as_str()?.to_string(), f["key_size"].as_u64())))
        .collect();
    want.sort();
    want.dedup();
    let mut got: Vec<(String, Option<u64>)> = components(&c)
        .iter()
        .map(|x| {
            let size = x["cryptoProperties"]["algorithmProperties"]["parameterSetIdentifier"]
                .as_str()
                .map(|s| s.parse().unwrap());
            (x["name"].as_str().unwrap().to_string(), size)
        })
        .collect();
    got.sort();
    assert_eq!(got, want);
    assert!(
        components(&c)
            .iter()
            .all(|x| x["type"] == "cryptographic-asset"
                && x["cryptoProperties"]["assetType"] == "algorithm")
    );

    let find = |name: &str, size: Option<&str>| -> &Value {
        let hits: Vec<&Value> = components(&c)
            .iter()
            .filter(|x| {
                let p = &x["cryptoProperties"]["algorithmProperties"];
                x["name"] == name && p["parameterSetIdentifier"].as_str() == size
            })
            .collect();
        assert_eq!(hits.len(), 1, "{name} {size:?}");
        hits[0]
    };
    let rsa = find("RSA", Some("2048"));
    let line = one(&v, "rsa", |x| {
        at(x, "src/server/main.go") && x["algorithm"] == "RSA"
    })["line"]
        .clone();
    assert!(
        occurrences(rsa)
            .contains(&serde_json::json!({"location": "src/server/main.go", "line": line}))
    );
    assert_eq!(
        rsa["cryptoProperties"]["algorithmProperties"]["primitive"],
        "pke"
    );

    // Capability, dependency and selection-with-no-algorithm findings give no component.
    for path in [
        "src/server/sign.js",
        "package.json",
        "go.mod",
        "deploy/nginx/nginx.conf",
    ] {
        assert!(
            components(&c)
                .iter()
                .all(|x| occurrences(x).iter().all(|o| o["location"] != path)),
            "{path}"
        );
    }

    let kem = find("ML-KEM-768", None);
    let p = &kem["cryptoProperties"]["algorithmProperties"];
    assert_eq!(
        (&p["nistQuantumSecurityLevel"], &p["primitive"]),
        (&3.into(), &"kem".into())
    );
    assert!(
        occurrences(kem)
            .iter()
            .any(|o| o["location"] == "pq/kem.go")
    );
}

#[test]
fn cbom_inside_the_scanned_tree_is_refused() {
    let t = fixture();
    let inside = t.path().join("out.json");
    let out = run(t.path(), &["--cbom", inside.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(3));
    assert!(!inside.exists());
    // A path that reaches the tree through `..` is the same tree.
    let sneaky = t.path().join("src/../out.json");
    let out = run(t.path(), &["--cbom", sneaky.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(3));
    assert!(!inside.exists());
    // A parent that does not exist is an error with a clear message.
    let elsewhere = tempfile::tempdir().unwrap();
    let missing = elsewhere.path().join("nope/out.json");
    let out = run(t.path(), &["--cbom", missing.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("does not exist"));
}

fn lower_endpoint_to_classical(dir: &Path) {
    let cfg = dir.join(".pqc-anything/config.yaml");
    let text = std::fs::read_to_string(&cfg).unwrap();
    let from = "expect: { key_exchange: pq-preferred }   # endpoint expectation";
    assert!(text.contains(from));
    std::fs::write(
        &cfg,
        text.replace(from, "expect: { key_exchange: classical }"),
    )
    .unwrap();
}

#[test]
fn check_targets_exit_codes() {
    let t = fixture();
    let code = |args: &[&str]| run(t.path(), args).status.code();
    // the target date, 2028-01-01, is still ahead
    assert_eq!(code(&["--check-targets", "--as-of", "2026-12-03"]), Some(0));
    // the date has passed and the record, live at pq-preferred, meets it
    assert_eq!(code(&["--check-targets", "--as-of", "2028-06-01"]), Some(0));

    lower_endpoint_to_classical(t.path());
    let out = run(t.path(), &["--check-targets", "--as-of", "2028-06-01"]);
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8(out.stdout).unwrap();
    let section = text.split("\nTargets\n").nth(1).expect(&text);
    assert!(section.contains("api-tls"), "{text}");
    // without the flag a missed target changes nothing: no section, exit 0
    let out = run(t.path(), &["--as-of", "2028-06-01"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(!String::from_utf8(out.stdout).unwrap().contains("Targets"));

    // JSON: the `targets` key only with the flag, after the other keys
    let out = run(
        t.path(),
        &["--check-targets", "--as-of", "2028-06-01", "--json"],
    );
    assert_eq!(out.status.code(), Some(1));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    let keys: Vec<&String> = v.as_object().unwrap().keys().collect();
    assert_eq!(keys.last().map(|k| k.as_str()), Some("targets"), "{keys:?}");
    assert_eq!(v["targets"][0]["due"], true);
    assert!(
        v["targets"][0]["missed"][0]
            .as_str()
            .unwrap()
            .contains("api-tls")
    );
    let out = run(t.path(), &["--as-of", "2028-06-01", "--json"]);
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(v.get("targets").is_none());
}

// Windows refuses a control character in a file name.
#[cfg(unix)]
#[test]
fn the_text_report_escapes_text_from_the_tree() {
    let t = tempfile::tempdir().unwrap();
    let forged =
        "evil\n  tier 1  stage 2  legacy-use  FAKE  x:1  a  product  m  000000000000\u{1b}[2J.txt";
    write(t.path(), forged, "ecdsa\n");
    write(t.path(), "esc\u{1b}[2J.txt", "ecdsa\n");
    write(t.path(), "bidi\u{202e}txt.yaml", "ecdsa\n");
    write(
        t.path(),
        "nginx.conf",
        "include /etc/\u{1b}[2Jnginx/x.conf;\n",
    );
    let out = run(t.path(), &["--as-of", "2026-12-03"]);
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8(out.stdout).unwrap();
    let bad = |c: char| (c.is_control() && c != '\n') || ('\u{202a}'..='\u{202e}').contains(&c);
    assert!(!text.chars().any(bad), "{text:?}");
    assert!(
        !text
            .lines()
            .any(|l| l.starts_with("  tier 1  stage 2  legacy-use  FAKE"))
    );
    let v = scan_json(t.path(), &[]);
    let tiers = text.lines().filter(|l| l.starts_with("  tier ")).count();
    assert_eq!(tiers, findings(&v).len(), "{text}");
    assert!(text.contains("\\u{1b}[2J"), "{text}");
    // JSON is escaped by serde_json once, not twice
    let json = String::from_utf8(run(t.path(), &["--json"]).stdout).unwrap();
    assert!(
        json.contains("\\u001b[2J") && !json.contains("\\\\u"),
        "{json}"
    );
}

#[test]
fn a_bad_revision_prints_the_reason_git_gives() {
    let t = tempfile::tempdir().unwrap();
    git(t.path(), &["init", "-q"]);
    git(t.path(), &["commit", "-q", "--allow-empty", "-m", "x"]);
    let out = run(t.path(), &["--commit", "nosuchrev"]);
    assert_eq!(out.status.code(), Some(3));
    let err = String::from_utf8(out.stderr).unwrap();
    let cause = err.trim().rsplit_once("failed: ").map_or("", |(_, c)| c);
    assert!(!cause.is_empty(), "{err}");
    assert!(
        cause.chars().count() <= 200 && !cause.contains('\n'),
        "{err}"
    );
}

#[test]
fn usage_errors_exit_3_and_help_exits_0() {
    let out = bin().args(["scan", "--bogus"]).output().unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--bogus"));
    assert_eq!(bin().arg("--help").output().unwrap().status.code(), Some(0));
    assert_eq!(
        bin()
            .args(["scan", "--help"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        bin().arg("--version").output().unwrap().status.code(),
        Some(0)
    );
    assert_eq!(bin().output().unwrap().status.code(), Some(3)); // no command
}

/// Pins the exact CBOM bytes of a tiny tree, made by the code before the probe refactor.
#[test]
fn cbom_bytes_are_pinned() {
    let t = tempfile::tempdir().unwrap();
    write(
        t.path(),
        "pq/kem.go",
        "package k\nimport \"crypto/mlkem\"\nfunc f() { mlkem.GenerateKey768() }\n",
    );
    write(t.path(), "a.txt", "x = \"RSA-2048\"\n");
    let out = tempfile::tempdir().unwrap();
    let file = out.path().join("b.json");
    let o = run(
        t.path(),
        &["--as-of", "2026-12-03", "--cbom", file.to_str().unwrap()],
    );
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let golden = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/golden/tiny-cbom.json"
    );
    assert_eq!(
        std::fs::read(&file).unwrap(),
        std::fs::read(golden).unwrap()
    );
}

fn cbom_of(dir: &Path, args: &[&str]) -> Value {
    let out = tempfile::tempdir().unwrap();
    let file = out.path().join("b.json");
    let mut all = vec!["--as-of", "2026-12-03", "--cbom", file.to_str().unwrap()];
    all.extend(args);
    let o = run(dir, &all);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap()
}

fn valid(b: &Value) {
    if let Err(e) = support::schema::validate_cbom(b) {
        panic!("not a valid CycloneDX 1.7 BOM: {e:#?}\n{b:#}");
    }
}

#[test]
fn cbom_of_the_mixed_fixture_validates() {
    let t = fixture();
    valid(&cbom_of(t.path(), &[]));
}

#[test]
fn cbom_of_an_empty_directory_has_no_components_and_validates() {
    let t = tempfile::tempdir().unwrap();
    let b = cbom_of(t.path(), &[]);
    assert_eq!(b["components"], serde_json::json!([]));
    valid(&b);
}

#[test]
fn one_algorithm_in_two_files_is_one_component_with_two_occurrences() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), "a.txt", "x = \"RSA-2048\"\n");
    write(t.path(), "b/c.txt", "y = \"RSA-2048\"\n");
    let b = cbom_of(t.path(), &[]);
    valid(&b);
    let cs = b["components"].as_array().unwrap();
    let rsa: Vec<&Value> = cs.iter().filter(|c| c["name"] == "RSA").collect();
    assert_eq!(rsa.len(), 1, "{b:#}");
    assert_eq!(occurrences(rsa[0]).len(), 2);
    let mut refs: Vec<&str> = cs.iter().map(|c| c["bom-ref"].as_str().unwrap()).collect();
    refs.sort();
    refs.dedup();
    assert_eq!(refs.len(), cs.len());
}

#[test]
fn an_algorithm_added_by_the_user_ontology_gets_its_class_and_level() {
    let t = tempfile::tempdir().unwrap();
    write(
        t.path(),
        ".pqc-anything/ontology.yaml",
        "algorithms: [{name: FrodoKEM-976, primitive: key-establishment, quantum_vulnerable: false, category: 3}]\n",
    );
    write(t.path(), "a.txt", "kem = \"FrodoKEM-976\"\n");
    let b = cbom_of(t.path(), &[]);
    valid(&b);
    let c = b["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "FrodoKEM-976")
        .unwrap_or_else(|| panic!("no FrodoKEM-976: {b:#}"));
    let p = &c["cryptoProperties"]["algorithmProperties"];
    assert_eq!(p["primitive"], "kem");
    assert_eq!(p["nistQuantumSecurityLevel"], 3);
}

/// Every string under a key that holds paths.
fn path_strings<'a>(v: &'a Value, key: &str, out: &mut Vec<&'a str>) {
    match v {
        Value::Object(m) => m.iter().for_each(|(k, x)| path_strings(x, k, out)),
        Value::Array(a) => a.iter().for_each(|x| path_strings(x, key, out)),
        Value::String(s) if ["path", "paths", "files", "screened_only"].contains(&key) => {
            out.push(s)
        }
        _ => {}
    }
}

/// The golden file was made on macOS; `.gitattributes` keeps the fixture's bytes on checkout.
#[test]
fn json_bytes_are_the_same_on_every_platform() {
    let out = bin()
        .args(["scan", MIXED, "--json", "--as-of", "2026-12-03"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let golden = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/golden/mixed-scan.json"
    );
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        std::fs::read_to_string(golden).unwrap()
    );
    let v: Value = serde_json::from_str(&std::fs::read_to_string(golden).unwrap()).unwrap();
    let mut paths = vec![];
    path_strings(&v, "", &mut paths);
    assert!(paths.len() >= 10, "{paths:?}");
    assert!(paths.iter().all(|p| !p.contains('\\')), "{paths:?}");
}

/// No report holds key bytes or a secret written in the source: a finding names the algorithm
/// and the place, never the content.
#[test]
fn no_report_holds_key_bytes_or_a_secret_literal() {
    let t = tempfile::tempdir().unwrap();
    let pair = rcgen::generate_simple_self_signed(vec!["t.example".to_string()]).unwrap();
    let key = pair.signing_key.serialize_pem();
    let body: String = key.lines().filter(|l| !l.starts_with("-----")).collect();
    let secret = "SUPERSECRETVALUE123";
    write(t.path(), "tls/server.key", &key);
    write(t.path(), "tls/server.crt", &pair.cert.pem());
    write(
        t.path(),
        "a.go",
        &format!(
            "package a\n\nimport (\n\t\"crypto/hmac\"\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n\t\"crypto/sha256\"\n)\n\n\
             func F() {{ hmac.New(sha256.New, []byte(\"{secret}\")); rsa.GenerateKey(rand.Reader, 2048) }}\n\n\
             const pem = `{key}`\n"
        ),
    );
    write(
        t.path(),
        "nginx.conf",
        "server {\n    listen 443 ssl;\n    ssl_certificate_key tls/server.key;\n    ssl_ecdh_curve X25519:prime256v1;\n}\n",
    );
    let out_dir = tempfile::tempdir().unwrap();
    let (sarif, cbom) = (
        out_dir.path().join("o.sarif"),
        out_dir.path().join("o.cbom"),
    );
    let text = run(t.path(), &["--as-of", "2026-12-03"]);
    let json = run(t.path(), &["--as-of", "2026-12-03", "--json"]);
    run(
        t.path(),
        &["--as-of", "2026-12-03", "--sarif", sarif.to_str().unwrap()],
    );
    run(
        t.path(),
        &["--as-of", "2026-12-03", "--cbom", cbom.to_str().unwrap()],
    );
    let reports = [
        String::from_utf8(text.stdout).unwrap(),
        String::from_utf8(json.stdout).unwrap(),
        std::fs::read_to_string(&sarif).unwrap(),
        std::fs::read_to_string(&cbom).unwrap(),
    ];
    assert!(reports[1].contains("rsa.GenerateKey"), "{}", reports[1]);
    for r in &reports {
        assert!(!r.contains(secret), "{r}");
        for chunk in body.as_bytes().chunks(24) {
            assert!(!r.contains(std::str::from_utf8(chunk).unwrap()), "{r}");
        }
    }
}
