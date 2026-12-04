//! Every JSON document the tool prints validates against its schema in `docs/schema/`, starts
//! with `schema_version`, and fails validation with one key the schema does not list.
mod support;

use jsonschema::{Registry, Validator};
use pqc_anything::report::json::SCHEMA_VERSION;
use rustls::crypto::aws_lc_rs::kx_group;
use serde_json::{Value, json};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use support::repo::Repo;

const MIXED: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/mixed");
const GO_RSA: &str = "package main\n\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\n\nfunc main() {\n\trsa.GenerateKey(rand.Reader, 2048)\n}\n";

fn schema_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/schema")
}

fn schema_files() -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(schema_dir())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.ends_with(".schema.json"))
        .collect();
    names.sort();
    names
}

/// A validator for `reference` (a file name, with an optional `#` pointer). Every schema file is
/// registered under the default base `json-schema:///`, so a relative `$ref` between them
/// resolves offline.
fn validator(reference: &str) -> Validator {
    let mut registry = Registry::new();
    for name in schema_files() {
        let text = std::fs::read_to_string(schema_dir().join(&name)).unwrap();
        let schema: Value = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{name}: {e}"));
        registry = registry
            .add(format!("json-schema:///{name}"), schema)
            .unwrap();
    }
    jsonschema::options()
        .offline()
        .with_registry(&registry.prepare().unwrap())
        .build(&json!({ "$ref": reference }))
        .unwrap_or_else(|e| panic!("{reference}: {e}"))
}

fn errors(v: &Validator, doc: &Value) -> Vec<String> {
    v.iter_errors(doc)
        .map(|e| format!("{}: {e}", e.instance_path()))
        .collect()
}

/// The pointer of every object in `v`.
fn objects(v: &Value, at: String, out: &mut Vec<String>) {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                objects(
                    x,
                    format!("{at}/{}", k.replace('~', "~0").replace('/', "~1")),
                    out,
                );
            }
            out.push(at);
        }
        Value::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                objects(x, format!("{at}/{i}"), out);
            }
        }
        _ => {}
    }
}

/// `doc` validates against `reference`, and one key the schema does not list, put in any object
/// of it, fails.
fn assert_valid(reference: &str, doc: &Value) {
    let v = validator(reference);
    let errs = errors(&v, doc);
    assert!(errs.is_empty(), "{reference}: {errs:#?}\n{doc:#}");
    let mut at = vec![];
    objects(doc, String::new(), &mut at);
    for p in at {
        let mut copy = doc.clone();
        copy.pointer_mut(&p)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert("not_in_the_schema".into(), json!(true));
        assert!(
            !v.is_valid(&copy),
            "{reference}: an extra key at {p:?} is accepted"
        );
    }
}

/// A document the CLI printed: `schema_version` is its first key, in the raw text.
fn assert_cli_doc(schema: &str, stdout: &[u8]) -> Value {
    let text = std::str::from_utf8(stdout).unwrap();
    assert!(
        text.starts_with(&format!("{{\n  \"schema_version\": {SCHEMA_VERSION},\n")),
        "{schema}: {}",
        &text[..text.len().min(200)]
    );
    let doc: Value = serde_json::from_str(text).unwrap();
    assert_valid(schema, &doc);
    doc
}

fn bin(dir: &Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_pqc-anything"))
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap()
}

/// Runs the CLI and checks its exit code is one of `codes`.
fn cli(dir: &Path, args: &[&str], codes: &[i32]) -> Vec<u8> {
    let o = bin(dir, args);
    let code = o.status.code().unwrap();
    assert!(
        codes.contains(&code),
        "{args:?} exit {code}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    o.stdout
}

#[test]
fn scan() {
    let d = Path::new(MIXED);
    let out = cli(d, &["scan", MIXED, "--json", "--as-of", "2026-12-03"], &[0]);
    let v = assert_cli_doc("scan.schema.json", &out);
    assert!(!v["findings"].as_array().unwrap().is_empty());
    assert!(!v["not_assessed"].as_array().unwrap().is_empty());
    assert!(!v["agility"].as_array().unwrap().is_empty());
}

#[test]
fn scan_with_targets() {
    let d = Path::new(MIXED);
    for as_of in ["2026-12-03", "2028-06-01"] {
        let args = ["scan", MIXED, "--check-targets", "--json", "--as-of", as_of];
        let out = cli(d, &args, &[0, 1]);
        let v = assert_cli_doc("scan-targets.schema.json", &out);
        assert!(!v["targets"].as_array().unwrap().is_empty());
    }
}

#[test]
fn list_rules() {
    let d = Path::new(MIXED);
    let out = cli(d, &["scan", MIXED, "--list-rules", "--json"], &[0]);
    let v = assert_cli_doc("rules.schema.json", &out);
    let rules = v["rules"].as_array().unwrap();
    assert!(rules.iter().any(|r| r["algorithm"].is_null()));
    assert!(rules.iter().any(|r| r["algorithm"].is_string()));
}

#[test]
fn pcap() {
    let file =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/pcap/three-sessions.pcap");
    let d = tempfile::tempdir().unwrap();
    let out = cli(d.path(), &["pcap", file.to_str().unwrap(), "--json"], &[0]);
    let v = assert_cli_doc("pcap.schema.json", &out);
    assert_eq!(v["sessions"].as_array().unwrap().len(), 3);
    // A cut capture adds the `error` key.
    let bytes = std::fs::read(&file).unwrap();
    let cut = d.path().join("cut.pcap");
    std::fs::write(&cut, &bytes[..bytes.len() - 7]).unwrap();
    let out = cli(
        d.path(),
        &["pcap", cut.to_str().unwrap(), "--json"],
        &[0, 3],
    );
    let v = assert_cli_doc("pcap.schema.json", &out);
    assert!(v["error"].is_string(), "{v}");
}

#[test]
fn probe() {
    let p = support::pki(
        &rcgen::PKCS_ECDSA_P256_SHA256,
        &rcgen::PKCS_ECDSA_P256_SHA256,
    );
    let hybrid = support::tls_server(
        vec![kx_group::X25519MLKEM768, kx_group::X25519],
        &p,
        support::ServerOpts::default(),
    );
    let classical = support::tls_server(vec![kx_group::X25519], &p, support::ServerOpts::default());
    let d = tempfile::tempdir().unwrap();
    support::write_ca(d.path(), &p);
    std::fs::create_dir_all(d.path().join(".pqc-anything")).unwrap();
    std::fs::write(
        d.path().join(".pqc-anything/config.yaml"),
        format!(
            "assets:\n  - name: svc\n    endpoints:\n      - address: \"{hybrid}\"\n        ca: \"ca.pem\"\n        expect: {{ key_exchange: pq-preferred }}\n"
        ),
    )
    .unwrap();
    // One dead endpoint among live ones: its row carries `error`.
    let list = [hybrid, support::dead_addr(), classical].map(|a| a.to_string());
    std::fs::write(d.path().join("t.txt"), list.join("\n")).unwrap();
    let args = ["probe", "--targets", "t.txt", "--ca", "ca.pem", "--json"];
    let v = assert_cli_doc("probe.schema.json", &cli(d.path(), &args, &[3]));
    assert!(v["endpoints"][1]["error"].is_string(), "{v}");
    // The config's endpoint with its expectation: the row carries `checks`.
    let args = ["probe", "--expect", "--json"];
    let v = assert_cli_doc("probe.schema.json", &cli(d.path(), &args, &[0]));
    assert!(
        !v["endpoints"][0]["checks"].as_array().unwrap().is_empty(),
        "{v}"
    );
    // An SSH endpoint: the row carries `ssh`.
    let ssh = support::ssh_server(
        b"SSH-2.0-OpenSSH_10.0\r\n",
        &["mlkem768x25519-sha256", "curve25519-sha256"],
        &["ssh-ed25519"],
    );
    let args = ["probe", "--ssh", &ssh.to_string(), "--json"];
    let v = assert_cli_doc("probe.schema.json", &cli(d.path(), &args, &[0]));
    assert!(v["endpoints"][0]["ssh"].is_object(), "{v}");
}

fn finding_id(dir: &Path) -> String {
    let out = cli(dir, &["scan", ".", "--json"], &[0]);
    let v: Value = serde_json::from_slice(&out).unwrap();
    v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["path"] == "main.go")
        .unwrap_or_else(|| panic!("no finding in main.go: {v}"))["id"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn gate_check_and_plan() {
    // The change adds only the control files: a bootstrap, at which the witness does not run.
    let r = Repo::new();
    r.write("README.md", "hello\n");
    r.write("main.go", GO_RSA);
    r.script("scripts/witness.sh", "exit 0\n");
    r.commit("base");
    r.branch("work", "main");
    r.checkout("work");
    r.write(
        ".pqc-anything/config.yaml",
        "approvers: [alice]\nprotected: [\"scripts/**\"]\nassets:\n  - name: svc\n    paths: [\"**\"]\n    counterparty: external\n    persisted: false\n    expect: { key_exchange: pq-preferred }\n    witness:\n      kind: command\n      start: \"scripts/witness.sh\"\n      dimension: key_exchange\n",
    );
    r.commit("adopt");
    let d = r.dir.path();

    let args = [
        "gate",
        "--base",
        "main",
        "--approved-by",
        "nobody@HEAD",
        "--json",
    ];
    let v = assert_cli_doc("gate.schema.json", &cli(d, &args, &[1, 2, 3]));
    assert!(!v["pairs"].as_array().unwrap().is_empty(), "{v}");
    assert!(!v["witnesses"].as_array().unwrap().is_empty(), "{v}");
    assert!(
        !v["approvals_ignored"].as_array().unwrap().is_empty(),
        "{v}"
    );

    let id = finding_id(d);
    let v = assert_cli_doc(
        "check.schema.json",
        &cli(d, &["check", &id, "--json"], &[0, 1, 2]),
    );
    assert_eq!(v["id"], id.as_str());
    let v = assert_cli_doc("plan.schema.json", &cli(d, &["plan", &id, "--json"], &[0]));
    assert_eq!(v["id"], id.as_str());
    let args = ["plan", &id, "--probe", "--json"];
    let v = assert_cli_doc("plan.schema.json", &cli(d, &args, &[0]));
    assert!(v["probe_note"].is_string(), "{v}");
}

// MCP: the `structuredContent` of each tool result.

fn mcp(dir: &Path, calls: &[(&str, Value)]) -> Vec<String> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_pqc-anything"))
        .arg("mcp")
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for (i, (name, args)) in calls.iter().enumerate() {
        let line = json!({"jsonrpc": "2.0", "id": i, "method": "tools/call",
            "params": {"name": name, "arguments": args}});
        writeln!(stdin, "{line}").unwrap();
    }
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

/// A tool result whose `structuredContent` starts with `schema_version`, in the raw line, and
/// validates against the tool's definition in `mcp.schema.json`.
fn assert_mcp_doc(tool: &str, line: &str) -> Value {
    assert!(
        line.contains(&format!(
            "\"structuredContent\":{{\"schema_version\":{SCHEMA_VERSION},"
        )),
        "{tool}: {line}"
    );
    let v: Value = serde_json::from_str(line).unwrap();
    let sc = v["result"]["structuredContent"].clone();
    assert_valid(&format!("mcp.schema.json#/$defs/{tool}"), &sc);
    assert_valid("mcp.schema.json", &sc);
    sc
}

#[test]
fn mcp_scan_plan_check_and_gate() {
    let r = Repo::new();
    r.write("README.md", "hello\n");
    r.commit("base");
    r.branch("work", "main");
    r.checkout("work");
    r.write("main.go", GO_RSA);
    r.commit("rsa");
    let d = r.dir.path();
    let out = mcp(d, &[("scan", json!({})), ("gate", json!({}))]);
    let sc = assert_mcp_doc("scan", &out[0]);
    assert_mcp_doc("gate", &out[1]);
    let id = sc["scan"]["findings"][0]["id"].as_str().unwrap().to_owned();
    let out = mcp(
        d,
        &[("plan", json!({"id": id})), ("check", json!({"id": id}))],
    );
    assert_mcp_doc("plan", &out[0]);
    assert_mcp_doc("check", &out[1]);
}

#[test]
fn mcp_probe() {
    let p = support::pki(
        &rcgen::PKCS_ECDSA_P256_SHA256,
        &rcgen::PKCS_ECDSA_P256_SHA256,
    );
    let a = support::tls_server(
        vec![kx_group::X25519MLKEM768, kx_group::X25519],
        &p,
        support::ServerOpts::default(),
    );
    let r = Repo::new();
    support::write_ca(r.dir.path(), &p);
    r.write(
        ".pqc-anything/config.yaml",
        &format!("assets:\n  - name: svc\n    endpoints:\n      - address: \"{a}\"\n        ca: \"ca.pem\"\n"),
    );
    r.commit("base");
    let out = mcp(r.dir.path(), &[("probe", json!({}))]);
    let sc = assert_mcp_doc("probe", &out[0]);
    assert!(sc["endpoints"][0]["tls"].is_object(), "{sc}");
}

#[test]
fn mcp_fix_and_its_refusal() {
    let r = Repo::new();
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fix/nginx-groups/before");
    copy(&src, &src, &r);
    r.commit("base");
    let d = r.dir.path();
    let out = mcp(d, &[("scan", json!({}))]);
    let sc = assert_mcp_doc("scan", &out[0]);
    let id = sc["scan"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == "tls-groups" && f["kind"] == "capability")
        .unwrap_or_else(|| panic!("{sc}"))["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let out = mcp(
        d,
        &[
            ("fix", json!({"id": id})),
            ("fix", json!({"id": "no-such-id"})),
        ],
    );
    let ok = assert_mcp_doc("fix", &out[0]);
    assert_eq!(ok["fix"]["state"], "changed", "{ok}");
    let refused = assert_mcp_doc("fix", &out[1]);
    assert!(refused["refused"].is_string(), "{refused}");
}

fn copy(root: &Path, dir: &Path, r: &Repo) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            copy(root, &p, r);
        } else {
            let rel = p
                .strip_prefix(root)
                .unwrap()
                .to_str()
                .unwrap()
                .replace('\\', "/");
            r.write_bytes(&rel, &std::fs::read(&p).unwrap());
        }
    }
}

#[test]
fn every_schema_is_listed_in_the_json_output_page() {
    let page =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/json-output.md"))
            .unwrap();
    let names = schema_files();
    for want in [
        "scan",
        "scan-targets",
        "probe",
        "pcap",
        "gate",
        "check",
        "plan",
        "rules",
        "mcp",
    ] {
        assert!(names.contains(&format!("{want}.schema.json")), "{names:?}");
    }
    for n in &names {
        assert!(page.contains(&format!("schema/{n}")), "{n} is not linked");
        let v: Value =
            serde_json::from_str(&std::fs::read_to_string(schema_dir().join(n)).unwrap()).unwrap();
        assert_eq!(
            v["$schema"], "https://json-schema.org/draft/2020-12/schema",
            "{n}"
        );
    }
}
