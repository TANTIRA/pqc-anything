mod support;

use rcgen::PKCS_ECDSA_P256_SHA256;
use rustls::crypto::aws_lc_rs::kx_group;
use serde_json::Value;
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Command, Output};
use support::*;
use tempfile::TempDir;

fn bin(dir: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pqc-anything"));
    c.current_dir(dir).arg("probe");
    c
}

fn run(dir: &Path, args: &[&str]) -> Output {
    bin(dir).args(args).output().unwrap()
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap()
}

fn stdout(o: &Output) -> String {
    String::from_utf8(o.stdout.clone()).unwrap()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn ec() -> Pki {
    pki(&PKCS_ECDSA_P256_SHA256, &PKCS_ECDSA_P256_SHA256)
}

fn pure(p: &Pki) -> SocketAddr {
    tls_server(vec![kx_group::MLKEM768], p, ServerOpts::default())
}

fn hybrid(p: &Pki) -> SocketAddr {
    tls_server(
        vec![kx_group::X25519MLKEM768, kx_group::X25519],
        p,
        ServerOpts::default(),
    )
}

fn classical(p: &Pki) -> SocketAddr {
    tls_server(vec![kx_group::X25519], p, ServerOpts::default())
}

/// A TempDir with `ca.pem` (the CA certificate only) and, if given, `config.yaml`.
fn dir_with(p: &Pki, config: Option<&str>) -> TempDir {
    let d = tempfile::tempdir().unwrap();
    write_ca(d.path(), p);
    if let Some(c) = config {
        std::fs::create_dir_all(d.path().join(".pqc-anything")).unwrap();
        std::fs::write(d.path().join(".pqc-anything/config.yaml"), c).unwrap();
    }
    d
}

/// One asset with one endpoint and its key-exchange expectation; the CA comes from the TempDir.
fn expecting(addr: SocketAddr, posture: &str) -> String {
    format!(
        "assets:\n  - name: svc\n    endpoints:\n      - address: \"{addr}\"\n        ca: \"ca.pem\"\n        expect: {{ key_exchange: {posture} }}\n"
    )
}

fn json(o: &Output) -> Value {
    serde_json::from_str(&stdout(o)).unwrap_or_else(|e| panic!("{e}: {}", stdout(o)))
}

fn ten_server_file(p: &Pki, d: &Path) -> Vec<String> {
    let addrs: Vec<String> = (0..10)
        .map(|i| match i % 3 {
            0 => pure(p),
            1 => hybrid(p),
            _ => classical(p),
        })
        .map(|a| a.to_string())
        .collect();
    std::fs::write(d.join("targets.txt"), addrs.join("\n") + "\n").unwrap();
    addrs
}

// Roadmap row 1

#[test]
fn three_handshakes_read_each_kind() {
    let p = ec();
    let d = dir_with(&p, None);
    let (a, b, c) = (pure(&p), hybrid(&p), classical(&p));
    let (a, b, c) = (a.to_string(), b.to_string(), c.to_string());
    let o = run(d.path(), &[&a, &b, &c, "--ca", "ca.pem", "--json"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let v = json(&o);
    assert_eq!(v["policy"], "nist");
    let rows = v["endpoints"].as_array().unwrap();
    let want = [
        (&a, ["pqc", "refused", "pqc"], "MLKEM768", "pq-required"),
        (
            &b,
            ["pqc", "classical", "pqc"],
            "X25519MLKEM768",
            "pq-preferred",
        ),
        (
            &c,
            ["refused", "classical", "classical"],
            "x25519",
            "classical",
        ),
    ];
    assert_eq!(rows.len(), 3);
    for (row, (addr, hs, group, posture)) in rows.iter().zip(want) {
        assert_eq!(row["endpoint"], addr.as_str());
        let kx = &row["tls"]["key_exchange"];
        let got: Vec<&str> = kx["handshakes"]
            .as_array()
            .unwrap()
            .iter()
            .take(3)
            .map(|h| h.as_str().unwrap())
            .collect();
        assert_eq!(got, hs, "{row}");
        assert_eq!(kx["negotiated"], group, "{row}");
        assert_eq!(kx["posture"], posture, "{row}");
    }
}

#[test]
fn expect_exits_1_below_the_expectation() {
    let p = ec();
    let c = classical(&p);
    let d = dir_with(&p, Some(&expecting(c, "pq-preferred")));
    let o = run(d.path(), &["--expect"]);
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    let out = stdout(&o);
    assert!(
        out.contains(&c.to_string()) && out.contains("not met"),
        "{out}"
    );
    let o = run(d.path(), &[]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));

    let h = hybrid(&p);
    let d = dir_with(&p, Some(&expecting(h, "pq-preferred")));
    let o = run(d.path(), &["--expect"]);
    assert_eq!(code(&o), 0, "{}{}", stdout(&o), stderr(&o));
}

#[test]
fn plain_probe_says_above() {
    let p = ec();
    let h = hybrid(&p);
    let d = dir_with(&p, Some(&expecting(h, "pq-offered")));
    let o = run(d.path(), &[]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert!(stdout(&o).contains("above, record it"), "{}", stdout(&o));
}

// Roadmap row 2

#[test]
fn target_file_with_ten_servers() {
    let p = ec();
    let d = dir_with(&p, None);
    let addrs = ten_server_file(&p, d.path());
    let args = ["--targets", "targets.txt", "--ca", "ca.pem", "--json"];
    let one = run(d.path(), &args);
    assert_eq!(code(&one), 0, "{}", stderr(&one));
    let got: Vec<String> = json(&one)["endpoints"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["endpoint"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(got, addrs);
    let two = run(d.path(), &args);
    assert_eq!(mask_time(&stdout(&one)), mask_time(&stdout(&two)));
}

// Roadmap row 3

#[test]
fn ssh_server_is_read() {
    let addr = ssh_server(
        b"SSH-2.0-OpenSSH_10.0\r\n",
        &["mlkem768x25519-sha256", "curve25519-sha256"],
        &["ssh-ed25519"],
    );
    let d = tempfile::tempdir().unwrap();
    let o = run(d.path(), &["--ssh", &addr.to_string()]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert!(
        stdout(&o).contains("ssh  key_exchange pq-offered"),
        "{}",
        stdout(&o)
    );
}

#[test]
fn jobs_8_equals_jobs_1() {
    let p = ec();
    let d = dir_with(&p, None);
    ten_server_file(&p, d.path());
    let with = |jobs: &str| {
        let o = run(
            d.path(),
            &["--targets", "targets.txt", "--ca", "ca.pem", "--jobs", jobs],
        );
        assert_eq!(code(&o), 0, "{}", stderr(&o));
        mask_time(&stdout(&o))
    };
    assert_eq!(with("8"), with("1"));
}

#[test]
fn one_dead_host_does_not_stop_the_run() {
    let p = ec();
    let d = dir_with(&p, None);
    let list = [hybrid(&p), dead_addr(), classical(&p)].map(|a| a.to_string());
    std::fs::write(d.path().join("t.txt"), list.join("\n")).unwrap();
    let o = run(
        d.path(),
        &["--targets", "t.txt", "--ca", "ca.pem", "--json"],
    );
    assert_eq!(code(&o), 3, "{}", stderr(&o));
    let v = json(&o);
    let rows = v["endpoints"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    assert!(rows[1]["error"].is_string(), "{}", rows[1]);
    assert!(rows[0]["tls"].is_object() && rows[2]["tls"].is_object());
}

#[test]
fn an_unread_endpoint_with_an_expectation_shows_its_error() {
    let p = ec();
    let dead = dead_addr();
    let d = dir_with(&p, Some(&expecting(dead, "pq-preferred")));
    let o = run(d.path(), &["--expect", "--json"]);
    assert_eq!(code(&o), 3, "{}", stderr(&o));
    let v = json(&o);
    let row = &v["endpoints"][0];
    assert!(row["error"].is_string(), "{row}");
    assert_eq!(row["checks"], Value::Array(vec![]), "{row}");
    let o = run(d.path(), &["--expect"]);
    assert_eq!(code(&o), 3, "{}", stderr(&o));
    let out = stdout(&o);
    assert!(out.contains(&format!("{dead}  error: ")), "{out}");
}

// Inputs

#[test]
fn ranges_exit_3_without_connecting() {
    let d = tempfile::tempdir().unwrap();
    let o = run(d.path(), &["127.0.0.0/8:443"]);
    assert_eq!(code(&o), 3);
    assert!(stderr(&o).contains("127.0.0.0/8:443"), "{}", stderr(&o));
    assert!(o.stdout.is_empty());
}

#[test]
fn ssh_with_expect_is_refused() {
    let d = tempfile::tempdir().unwrap();
    let o = run(d.path(), &["--ssh", "--expect", "h.test:22"]);
    assert_eq!(code(&o), 3, "{}", stderr(&o));
    assert!(stderr(&o).contains("--ssh"), "{}", stderr(&o));
    assert!(o.stdout.is_empty());
}

#[test]
fn bad_jobs_and_timeout_exit_3() {
    let d = tempfile::tempdir().unwrap();
    for args in [
        ["--jobs", "0"],
        ["--jobs", "65"],
        ["--timeout", "50"],
        ["--timeout", "120001"],
    ] {
        let o = run(d.path(), &[&args[..], &["h.test:443"]].concat());
        assert_eq!(code(&o), 3, "{args:?}: {}", stderr(&o));
        // Refused while the arguments are read: nothing was probed or printed.
        assert!(o.stdout.is_empty(), "{args:?}: {}", stdout(&o));
        assert!(stderr(&o).contains(args[0]), "{args:?}: {}", stderr(&o));
    }
}

fn git(dir: &Path, args: &[&str]) {
    let o = Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
        .args(["-c", "commit.gpgsign=false"])
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
}

#[test]
fn a_git_ignored_ca_is_read() {
    let p = ec();
    let h = hybrid(&p);
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(d.path().join("certs")).unwrap();
    write_ca(&d.path().join("certs"), &p);
    let config = expecting(h, "pq-preferred").replace("\"ca.pem\"", "\"certs/ca.pem\"");
    std::fs::create_dir_all(d.path().join(".pqc-anything")).unwrap();
    std::fs::write(d.path().join(".pqc-anything/config.yaml"), config).unwrap();
    std::fs::write(d.path().join(".gitignore"), "certs/\n").unwrap();
    git(d.path(), &["init", "-q"]);
    git(d.path(), &["add", "."]);
    git(d.path(), &["commit", "-q", "-m", "c"]);
    let o = run(d.path(), &["--expect"]);
    assert_eq!(code(&o), 0, "{}{}", stdout(&o), stderr(&o));
    assert!(
        stdout(&o).contains("key_exchange pq-preferred"),
        "{}",
        stdout(&o)
    );
}

#[test]
fn a_ca_outside_the_directory_is_refused() {
    let p = ec();
    let h = hybrid(&p);
    let outer = tempfile::tempdir().unwrap();
    write_ca(outer.path(), &p);
    let d = outer.path().join("work");
    std::fs::create_dir_all(d.join(".pqc-anything")).unwrap();
    let config = expecting(h, "pq-preferred").replace("\"ca.pem\"", "\"../ca.pem\"");
    std::fs::write(d.join(".pqc-anything/config.yaml"), config).unwrap();
    let o = run(&d, &[]);
    assert_eq!(code(&o), 3, "{}{}", stdout(&o), stderr(&o));
    assert!(stderr(&o).contains("../ca.pem"), "{}", stderr(&o));
    assert!(o.stdout.is_empty());
}

#[cfg(unix)]
#[test]
fn a_config_linked_outside_the_directory_is_refused() {
    let outer = tempfile::tempdir().unwrap();
    std::fs::write(outer.path().join("config.yaml"), "policy: nist\n").unwrap();
    let d = outer.path().join("work");
    std::fs::create_dir_all(d.join(".pqc-anything")).unwrap();
    std::os::unix::fs::symlink("../../config.yaml", d.join(".pqc-anything/config.yaml")).unwrap();
    let o = run(&d, &["h.test:443"]);
    assert_eq!(code(&o), 3, "{}{}", stdout(&o), stderr(&o));
    assert!(stderr(&o).contains("leaves the root"), "{}", stderr(&o));
}

#[test]
fn an_ssh_banner_is_escaped_in_text() {
    let addr = ssh_server(
        "SSH-2.0-a\u{1b}[31mb\u{202e}c\r\n".as_bytes(),
        &["curve25519-sha256"],
        &["ssh-ed25519"],
    );
    let d = tempfile::tempdir().unwrap();
    let o = run(d.path(), &["--ssh", &addr.to_string()]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let out = stdout(&o);
    assert!(
        out.contains("\\u{1b}") && out.contains("\\u{202e}"),
        "{out}"
    );
    assert!(!o.stdout.contains(&0x1b), "{out}");
}

#[test]
fn works_without_a_git_repository() {
    let p = ec();
    let h = hybrid(&p);
    let d = tempfile::tempdir().unwrap();
    write_ca(d.path(), &p);
    std::fs::write(d.path().join("probe.yaml"), expecting(h, "pq-preferred")).unwrap();
    let o = run(d.path(), &["--expect", "--config", "probe.yaml"]);
    assert_eq!(code(&o), 0, "{}{}", stdout(&o), stderr(&o));
    assert!(stdout(&o).starts_with("probe as of "), "{}", stdout(&o));
}

#[test]
fn probe_cbom_inside_the_current_directory_is_refused() {
    let d = tempfile::tempdir().unwrap();
    // A listener that must see no connection: the refusal comes before any connect.
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let o = run(d.path(), &["--cbom", "out.json", &addr]);
    assert_eq!(code(&o), 3, "{}", stderr(&o));
    assert!(
        stderr(&o).contains("inside the directory being read"),
        "{}",
        stderr(&o)
    );
    assert_eq!(
        l.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert!(!d.path().join("out.json").exists());
}

fn components(b: &Value) -> Vec<(String, Value)> {
    b["components"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| (c["name"].as_str().unwrap().to_string(), c.clone()))
        .collect()
}

#[test]
fn probe_cbom_is_written() {
    let p = ec();
    let addr = hybrid(&p);
    let d = dir_with(&p, None);
    let out = tempfile::tempdir().unwrap();
    let file = out.path().join("b.json");
    let args = ["--ca", "ca.pem", "--cbom", file.to_str().unwrap()];
    let o = run(
        d.path(),
        &[&addr.to_string(), args[0], args[1], args[2], args[3]],
    );
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let text = std::fs::read_to_string(&file).unwrap();
    let b: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(b["bomFormat"], "CycloneDX");
    assert_eq!(b["specVersion"], "1.7");
    let cs = components(&b);
    let kx = &cs.iter().find(|(n, _)| n == "X25519MLKEM768").unwrap().1;
    assert_eq!(
        kx["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"],
        3
    );
    let occ = &kx["evidence"]["occurrences"][0];
    assert_eq!(occ["location"], format!("tls://{addr}"));
    assert!(occ.get("line").is_none());
    let ecdsa = &cs.iter().find(|(n, _)| n == "ECDSA").unwrap().1;
    assert_eq!(
        ecdsa["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"],
        0
    );
    // Deterministic: a second run gives the same bytes, the date is fixed with --as-of.
    let file2 = out.path().join("b2.json");
    let o = run(
        d.path(),
        &[
            &addr.to_string(),
            "--ca",
            "ca.pem",
            "--as-of",
            "2026-01-01",
            "--cbom",
            file2.to_str().unwrap(),
        ],
    );
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let o = run(
        d.path(),
        &[
            &addr.to_string(),
            "--ca",
            "ca.pem",
            "--as-of",
            "2026-01-01",
            "--cbom",
            file.to_str().unwrap(),
        ],
    );
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(
        std::fs::read(&file).unwrap(),
        std::fs::read(&file2).unwrap()
    );
}

#[test]
fn probe_cbom_skips_an_error_row_and_reads_ssh() {
    let d = tempfile::tempdir().unwrap();
    let out = tempfile::tempdir().unwrap();
    let file = out.path().join("b.json");
    let dead = dead_addr().to_string();
    let o = run(
        d.path(),
        &[&dead, "--timeout", "100", "--cbom", file.to_str().unwrap()],
    );
    // An unread endpoint exits 3, and still gets its CBOM, with no component.
    assert_eq!(code(&o), 3, "{}", stderr(&o));
    let b: Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    assert!(b["components"].as_array().unwrap().is_empty());
    let props = b["metadata"]["properties"].as_array().unwrap();
    assert_eq!(props.len(), 1);
    assert_eq!(props[0]["name"], "pqc-anything:not-assessed");
    assert!(
        props[0]["value"]
            .as_str()
            .unwrap()
            .starts_with(&format!("{dead}: "))
    );

    let ssh = ssh_server(
        b"SSH-2.0-t\r\n",
        &[
            "mlkem768x25519-sha256",
            "madeup-kex@example.invalid",
            "ext-info-s",
            "kex-strict-s-v00@openssh.com",
        ],
        &["ssh-ed25519"],
    );
    let o = run(
        d.path(),
        &["--ssh", &ssh.to_string(), "--cbom", file.to_str().unwrap()],
    );
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let b: Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    let cs = components(&b);
    let k = &cs
        .iter()
        .find(|(n, _)| n == "mlkem768x25519-sha256")
        .unwrap()
        .1;
    assert_eq!(
        k["evidence"]["occurrences"][0]["location"],
        format!("ssh://{ssh}")
    );
    let m = &cs
        .iter()
        .find(|(n, _)| n == "madeup-kex@example.invalid")
        .unwrap()
        .1;
    assert_eq!(
        m["cryptoProperties"]["algorithmProperties"]["primitive"],
        "unknown"
    );
    assert!(
        cs.iter()
            .all(|(n, _)| !n.starts_with("ext-info") && !n.starts_with("kex-strict"))
    );
    assert!(b["metadata"].get("properties").is_none());
}

#[test]
fn no_endpoints_says_where_to_list_them() {
    let d = tempfile::tempdir().unwrap();
    let o = run(d.path(), &[]);
    assert_eq!(code(&o), 3, "{}{}", stdout(&o), stderr(&o));
    assert!(
        stderr(&o).contains(
            "no endpoints to probe: type host:port, give --targets <file>, or list endpoints \
under an asset in .pqc-anything/config.yaml"
        ),
        "{}",
        stderr(&o)
    );
}

/// A closed local port: nothing in these tests is meant to be reached.
const NOWHERE: &str = "127.0.0.1:9";

#[cfg(unix)]
#[test]
fn an_ontology_linked_outside_the_directory_is_refused() {
    let outer = tempfile::tempdir().unwrap();
    std::fs::write(outer.path().join("ontology.yaml"), "OUTSIDE-SECRET: [\n").unwrap();
    for with_config in [true, false] {
        let d = outer.path().join(format!("work-{with_config}"));
        std::fs::create_dir_all(d.join(".pqc-anything")).unwrap();
        if with_config {
            std::fs::write(d.join(".pqc-anything/config.yaml"), "policy: nist\n").unwrap();
        }
        std::os::unix::fs::symlink("../../ontology.yaml", d.join(".pqc-anything/ontology.yaml"))
            .unwrap();
        let o = run(&d, &[NOWHERE]);
        assert_eq!(code(&o), 3, "{with_config}: {}{}", stdout(&o), stderr(&o));
        assert!(!stdout(&o).contains("OUTSIDE-SECRET"), "{}", stdout(&o));
        assert!(!stderr(&o).contains("OUTSIDE-SECRET"), "{}", stderr(&o));
        // Refused while the control files load: nothing was probed.
        assert!(o.stdout.is_empty(), "{with_config}: {}", stdout(&o));
        assert!(stderr(&o).contains("leaves the root"), "{}", stderr(&o));
    }
}

#[test]
fn an_invalid_rule_file_is_an_error() {
    for with_config in [true, false] {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join(".pqc-anything/rules")).unwrap();
        if with_config {
            std::fs::write(d.path().join(".pqc-anything/config.yaml"), "policy: nist\n").unwrap();
        }
        std::fs::write(d.path().join(".pqc-anything/rules/x.yaml"), "rules: [[[\n").unwrap();
        let o = run(d.path(), &[NOWHERE]);
        assert_eq!(code(&o), 3, "{with_config}: {}{}", stdout(&o), stderr(&o));
        assert!(o.stdout.is_empty(), "{with_config}: {}", stdout(&o));
        assert!(stderr(&o).contains("x.yaml"), "{}", stderr(&o));
    }
}

fn valid(b: &Value) {
    if let Err(e) = support::schema::validate_cbom(b) {
        panic!("not a valid CycloneDX 1.7 BOM: {e:#?}\n{b:#}");
    }
}

#[test]
fn probe_cbom_of_three_handshakes_and_a_dead_endpoint_validates() {
    let p = ec();
    let d = dir_with(&p, None);
    let out = tempfile::tempdir().unwrap();
    let file = out.path().join("b.json");
    let (a, b, c) = (pure(&p), hybrid(&p), classical(&p));
    let dead = dead_addr().to_string();
    let o = run(
        d.path(),
        &[
            &a.to_string(),
            &b.to_string(),
            &c.to_string(),
            &dead,
            "--ca",
            "ca.pem",
            "--timeout",
            "500",
            "--cbom",
            file.to_str().unwrap(),
        ],
    );
    assert_eq!(code(&o), 3, "{}", stderr(&o));
    let bom: Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    valid(&bom);
    assert!(!bom["components"].as_array().unwrap().is_empty());
    let props = bom["metadata"]["properties"].as_array().unwrap();
    assert_eq!(props.len(), 1);
    assert_eq!(props[0]["name"], "pqc-anything:not-assessed");
    assert!(props[0]["value"].as_str().unwrap().starts_with(&dead));
}

#[test]
fn probe_cbom_with_an_unknown_ssh_name_validates() {
    let d = tempfile::tempdir().unwrap();
    let out = tempfile::tempdir().unwrap();
    let file = out.path().join("b.json");
    let ssh = ssh_server(
        b"SSH-2.0-t\r\n",
        &["madeup-kex@example.invalid"],
        &["ssh-ed25519"],
    );
    let o = run(
        d.path(),
        &["--ssh", &ssh.to_string(), "--cbom", file.to_str().unwrap()],
    );
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let bom: Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    valid(&bom);
    let cs = components(&bom);
    let m = &cs
        .iter()
        .find(|(n, _)| n == "madeup-kex@example.invalid")
        .unwrap()
        .1;
    let props = &m["cryptoProperties"]["algorithmProperties"];
    assert_eq!(props["primitive"], "unknown");
    assert!(props.get("nistQuantumSecurityLevel").is_none());
}
