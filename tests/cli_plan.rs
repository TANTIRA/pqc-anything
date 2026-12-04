//! `plan <ID>`: one finding per row of the design's table (decision 17), `--probe` on row 3 and
//! elsewhere, an unknown id, and that `plan` writes nothing. Servers bind 127.0.0.1:0.
mod support;

use rcgen::PKCS_ECDSA_P256_SHA256;
use rustls::crypto::aws_lc_rs::kx_group;
use serde_json::Value;
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Output};
use support::*;
use tempfile::TempDir;

const HINT: &str = "the payments gateway verifies these signatures";

fn bin(dir: &Path, cmd: &str, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pqc-anything"))
        .current_dir(dir)
        .arg(cmd)
        .args(args)
        .output()
        .unwrap()
}

fn stdout(o: &Output) -> String {
    String::from_utf8(o.stdout.clone()).unwrap()
}

fn json(o: &Output) -> Value {
    serde_json::from_str(&stdout(o)).unwrap_or_else(|e| panic!("{e}: {}", stdout(o)))
}

/// A plain directory (no git) with one file per row. `edge` and `store` list the given endpoints.
fn fixture(edge: &[String], store: &[String]) -> TempDir {
    let d = tempfile::tempdir().unwrap();
    let eps = |list: &[String]| {
        if list.is_empty() {
            return String::new();
        }
        let mut s = "    endpoints:\n".to_string();
        for a in list {
            s += &format!("      - address: \"{a}\"\n        ca: \"ca.pem\"\n");
        }
        s
    };
    let config = [
        "assets:\n",
        "  - name: web\n    paths: [\"web/**\"]\n",
        "  - name: edge\n    paths: [\"edge/**\"]\n",
        &eps(edge),
        "  - name: store\n    paths: [\"store/**\"]\n    persisted: true\n",
        &eps(store),
        "  - name: own\n    paths: [\"own/**\"]\n    counterparty: self\n",
        "  - name: partners\n    paths: [\"partners/**\"]\n",
    ]
    .concat();
    let files = [
        (".pqc-anything/config.yaml", config),
        (
            ".pqc-anything/rules/corp.yaml",
            format!(
                "rules:\n  - {{id: corp-rsa-sign, kind: legacy-use, algorithm: RSA, primitive: signature, lang: python, symbols: [corplib.rsa_sign], counterparty_hint: \"{HINT}\", observers: [command]}}\n"
            ),
        ),
        (
            "loose/keys.py",
            "import corplib\n\ndef make(d):\n    return corplib.rsa_sign(d)\n".into(),
        ),
        (
            "partners/sign.py",
            "import corplib\n\ndef sign(d):\n    return corplib.rsa_sign(d)\n".into(),
        ),
        (
            "web/nginx.conf",
            "server {\n  server_name a;\n  ssl_ecdh_curve X25519;\n}\n".into(),
        ),
        (
            "edge/agree.py",
            "from cryptography.hazmat.primitives.asymmetric import ec\n\ndef agree(k, p):\n    return k.exchange(ec.ECDH(), p)\n".into(),
        ),
        (
            "store/vault.py",
            "from cryptography.hazmat.primitives.ciphers import algorithms\n\ndef cipher(key):\n    return algorithms.AES128(key)\n".into(),
        ),
        (
            "own/sign.py",
            "from cryptography.hazmat.primitives.asymmetric import ec\n\ndef key():\n    return ec.generate_private_key(ec.SECP256R1())\n".into(),
        ),
        (
            "edge/kem.py",
            "from cryptography.hazmat.primitives.asymmetric import mlkem\n\ndef key():\n    return mlkem.MLKEM768PrivateKey.generate()\n".into(),
        ),
        (
            "own/pq.py",
            "from cryptography.hazmat.primitives.asymmetric import mldsa\n\ndef key():\n    return mldsa.MLDSA65PrivateKey.generate()\n".into(),
        ),
        (
            "own/sign.go",
            "package main\n\nimport \"crypto/ecdsa\"\n\nfunc Sign(k *ecdsa.PrivateKey, h []byte) ([]byte, error) {\n\treturn ecdsa.SignASN1(nil, k, h)\n}\n".into(),
        ),
    ];
    for (p, t) in files {
        let full = d.path().join(p);
        std::fs::create_dir_all(full.parent().unwrap()).unwrap();
        std::fs::write(full, t).unwrap();
    }
    d
}

/// The id `scan` gives the finding of `rule` in `path`.
fn id_of(dir: &Path, rule: &str, path: &str) -> String {
    let o = bin(dir, "scan", &["--json", "--as-of", "2026-12-04"]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let v = json(&o);
    let f = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == rule && f["path"] == path);
    f.unwrap_or_else(|| panic!("no {rule} in {path}: {v:#}"))["id"]
        .as_str()
        .unwrap()
        .to_string()
}

fn plan(dir: &Path, id: &str, extra: &[&str]) -> Value {
    let mut args = vec![id, "--json", "--as-of", "2026-12-04"];
    args.extend_from_slice(extra);
    let o = bin(dir, "plan", &args);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    json(&o)
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_string())
        .collect()
}

#[test]
fn each_row_of_the_table() {
    let d = fixture(&[], &[]);
    let p = d.path();

    let a = plan(p, &id_of(p, "corp-rsa-sign", "loose/keys.py"), &[]);
    assert_eq!(
        (a["row"].as_u64(), a["eligibility"].as_str()),
        (Some(1), Some("needs-classification"))
    );
    assert!(
        strings(&a["questions"]).iter().any(|q| q.contains(HINT)),
        "{a:#}"
    );

    let a = plan(p, &id_of(p, "tls-groups", "web/nginx.conf"), &[]);
    assert_eq!(
        (a["row"].as_u64(), a["eligibility"].as_str()),
        (Some(2), Some("agent"))
    );

    let a = plan(p, &id_of(p, "python-ec-ecdh", "edge/agree.py"), &[]);
    assert_eq!(
        (a["row"].as_u64(), a["eligibility"].as_str()),
        (Some(3), Some("agent-side-by-side"))
    );
    assert_eq!(a["raise"]["asset"], "edge");
    assert_eq!(a["raise"]["dimension"], "key_exchange");
    assert_eq!(a["raise"]["to"], "pq-preferred");

    let a = plan(p, &id_of(p, "python-aes128", "store/vault.py"), &[]);
    assert_eq!(
        (a["row"].as_u64(), a["eligibility"].as_str()),
        (Some(4), Some("agent-side-by-side"))
    );
    assert!(
        strings(&a["do_not_touch"])
            .iter()
            .any(|s| s.contains("the old records and the old read path")),
        "{a:#}"
    );

    let a = plan(p, &id_of(p, "python-ec", "own/sign.py"), &[]);
    assert_eq!(
        (a["row"].as_u64(), a["eligibility"].as_str()),
        (Some(5), Some("agent-side-by-side"))
    );
    assert!(
        strings(&a["libraries"]).contains(&"cryptography".to_string()),
        "{a:#}"
    );

    let a = plan(p, &id_of(p, "corp-rsa-sign", "partners/sign.py"), &[]);
    assert_eq!(
        (a["row"].as_u64(), a["eligibility"].as_str()),
        (Some(6), Some("manual-only"))
    );
    let blocked = strings(&a["blocked_on"]);
    assert!(blocked.iter().any(|b| b.contains(HINT)), "{a:#}");
}

#[test]
fn a_go_signature_without_a_confirmed_library_takes_the_protocol_route() {
    let d = fixture(&[], &[]);
    let a = plan(d.path(), &id_of(d.path(), "go-ecdsa", "own/sign.go"), &[]);
    assert_eq!(a["row"], 5);
    assert!(strings(&a["libraries"]).is_empty(), "{a:#}");
    assert!(
        strings(&a["steps"])
            .iter()
            .any(|s| s == "no library for Go is confirmed: use the protocol-level route"),
        "{a:#}"
    );
}

#[test]
fn text_output_names_the_row() {
    let d = fixture(&[], &[]);
    let id = id_of(d.path(), "python-aes128", "store/vault.py");
    let o = bin(d.path(), "plan", &[&id]);
    assert_eq!(o.status.code(), Some(0));
    let t = stdout(&o);
    assert!(
        t.contains("row 4") && t.contains("agent-side-by-side"),
        "{t}"
    );
    assert!(t.contains("the old records and the old read path"), "{t}");
}

#[test]
fn an_unknown_id_exits_3() {
    let d = fixture(&[], &[]);
    let o = bin(d.path(), "plan", &["000000000000"]);
    assert_eq!(o.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&o.stderr).contains("000000000000"));
}

#[test]
fn probe_on_row_3_lists_which_endpoints_use_a_pqc_group() {
    let p = pki(&PKCS_ECDSA_P256_SHA256, &PKCS_ECDSA_P256_SHA256);
    let hybrid = tls_server(
        vec![kx_group::X25519MLKEM768, kx_group::X25519],
        &p,
        ServerOpts::default(),
    )
    .to_string();
    let classical = tls_server(vec![kx_group::X25519], &p, ServerOpts::default()).to_string();
    let d = fixture(&[hybrid.clone(), classical.clone()], &[]);
    write_ca(d.path(), &p);
    let a = plan(
        d.path(),
        &id_of(d.path(), "python-ec-ecdh", "edge/agree.py"),
        &["--probe"],
    );
    let rows = a["probe"].as_array().unwrap_or_else(|| panic!("{a:#}"));
    assert_eq!(rows.len(), 2, "{a:#}");
    assert_eq!(rows[0]["endpoint"], hybrid.as_str());
    assert_eq!(rows[0]["group"], "X25519MLKEM768");
    assert_eq!(rows[0]["pqc"], true);
    assert_eq!(rows[1]["endpoint"], classical.as_str());
    assert_eq!(rows[1]["group"], "x25519");
    assert_eq!(rows[1]["pqc"], false);
}

/// A listener that accepts nothing on its own; `connected` says whether anyone tried.
fn quiet_listener() -> TcpListener {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    l
}

fn connected(l: &TcpListener) -> bool {
    l.accept().is_ok()
}

#[test]
fn probe_on_row_4_contacts_nothing() {
    let l = quiet_listener();
    let d = fixture(&[], &[l.local_addr().unwrap().to_string()]);
    write_ca(
        d.path(),
        &pki(&PKCS_ECDSA_P256_SHA256, &PKCS_ECDSA_P256_SHA256),
    );
    let id = id_of(d.path(), "python-aes128", "store/vault.py");
    let a = plan(d.path(), &id, &["--probe"]);
    assert_eq!(
        a["probe_note"],
        "--probe applies to key exchange in an asset that is not persisted"
    );
    let o = bin(d.path(), "plan", &[&id, "--probe"]);
    assert!(
        stdout(&o).contains("--probe applies to key exchange in an asset that is not persisted")
    );
    assert!(!connected(&l), "plan --probe connected to a row 4 endpoint");
}

#[test]
fn probe_on_row_3_without_endpoints_contacts_no_other_asset() {
    let l = quiet_listener();
    let d = fixture(&[], &[l.local_addr().unwrap().to_string()]);
    write_ca(
        d.path(),
        &pki(&PKCS_ECDSA_P256_SHA256, &PKCS_ECDSA_P256_SHA256),
    );
    let a = plan(
        d.path(),
        &id_of(d.path(), "python-ec-ecdh", "edge/agree.py"),
        &["--probe"],
    );
    assert_eq!(a["probe"].as_array().map(Vec::len), Some(0), "{a:#}");
    assert!(
        !connected(&l),
        "plan --probe connected to another asset's endpoint"
    );
}

/// Every file under `dir` with its bytes.
fn snapshot(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else {
                out.push((p.display().to_string(), std::fs::read(&p).unwrap()));
            }
        }
    }
    out.sort();
    out
}

#[test]
fn plan_writes_nothing() {
    let d = fixture(&[], &[]);
    let id = id_of(d.path(), "python-ec", "own/sign.py");
    let before = snapshot(d.path());
    for args in [
        vec![id.as_str()],
        vec![id.as_str(), "--json"],
        vec![id.as_str(), "--probe"],
    ] {
        assert_eq!(bin(d.path(), "plan", &args).status.code(), Some(0));
    }
    assert_eq!(snapshot(d.path()), before);
}

const NO_CHANGE: &str = "already post-quantum: nothing to migrate";

#[test]
fn a_finding_that_is_already_post_quantum_needs_no_change() {
    let d = fixture(&[], &[]);
    let p = d.path();
    for (rule, path) in [
        ("python-mlkem-768", "edge/kem.py"),
        ("python-mldsa-65", "own/pq.py"),
    ] {
        let id = id_of(p, rule, path);
        let a = plan(p, &id, &[]);
        assert_eq!(a["row"], 0, "{a:#}");
        assert_eq!(a["eligibility"], "no-change", "{a:#}");
        assert_eq!(strings(&a["steps"]), [NO_CHANGE], "{a:#}");
        assert!(a["raise"].is_null() && a["stage"].is_null(), "{a:#}");
        for k in ["do_not_touch", "blocked_on", "questions", "libraries"] {
            assert!(strings(&a[k]).is_empty(), "{k}: {a:#}");
        }
        let o = bin(p, "plan", &[&id]);
        let t = stdout(&o);
        assert!(
            t.contains("row 0") && t.contains("no-change") && t.contains(NO_CHANGE),
            "{t}"
        );
    }
}

#[test]
fn probe_on_a_post_quantum_finding_contacts_nothing() {
    let l = quiet_listener();
    let d = fixture(&[l.local_addr().unwrap().to_string()], &[]);
    write_ca(
        d.path(),
        &pki(&PKCS_ECDSA_P256_SHA256, &PKCS_ECDSA_P256_SHA256),
    );
    let a = plan(
        d.path(),
        &id_of(d.path(), "python-mlkem-768", "edge/kem.py"),
        &["--probe"],
    );
    assert_eq!(
        a["probe_note"],
        "--probe applies to key exchange in an asset that is not persisted"
    );
    assert!(a["probe"].is_null(), "{a:#}");
    assert!(
        !connected(&l),
        "plan --probe connected for a post-quantum finding"
    );
}
