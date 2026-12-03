//! Configuration packs for Kubernetes manifests and Terraform, read through the CLI on small fixtures.
use serde_json::Value;
use std::path::Path;
use std::process::Command;

const PACKS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/packs");

/// A copy of `tests/fixtures/packs/<name>`, so the scan writes nothing into the repository.
fn fixture(name: &str) -> tempfile::TempDir {
    let t = tempfile::tempdir().unwrap();
    for e in std::fs::read_dir(Path::new(PACKS).join(name)).unwrap() {
        let e = e.unwrap();
        std::fs::copy(e.path(), t.path().join(e.file_name())).unwrap();
    }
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

/// `(rule, line, capability or algorithm)` of every finding, sorted.
fn found(v: &Value) -> Vec<(String, u64, String)> {
    let mut out: Vec<_> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let what = f["capability"].as_str().or(f["algorithm"].as_str());
            (
                f["rule"].as_str().unwrap().to_string(),
                f["line"].as_u64().unwrap(),
                what.unwrap_or("-").to_string(),
            )
        })
        .collect();
    out.sort();
    out
}

fn expect(list: &[(&str, u64, &str)]) -> Vec<(String, u64, String)> {
    let mut out: Vec<_> = list
        .iter()
        .map(|(r, l, w)| (r.to_string(), *l, w.to_string()))
        .collect();
    out.sort();
    out
}

#[test]
fn ingress_positive_and_negative() {
    let v = scan_json(fixture("ingress/positive").path());
    assert_eq!(
        found(&v),
        expect(&[
            ("tls-groups", 8, "classical-only"),
            ("tls-protocols", 9, "classical-only"),
            ("ingress-config", 16, "RSA"),
            ("ingress-config", 16, "AES-128"),
        ]),
        "{v:#}"
    );
    assert!(v["screened_only"].as_array().unwrap().is_empty(), "{v:#}");

    let v = scan_json(fixture("ingress/negative").path());
    assert_eq!(
        found(&v),
        expect(&[
            ("tls-groups", 7, "pq-on"),
            ("tls-groups", 7, "X25519MLKEM768"),
        ]),
        "{v:#}"
    );
}

#[test]
fn cert_manager_positive_and_negative() {
    let v = scan_json(fixture("cert-manager/positive").path());
    assert_eq!(
        found(&v),
        expect(&[
            ("cert-manager-key", 11, "RSA"),
            ("cert-manager-key", 15, "RSA"),
            ("cert-manager-key", 32, "ECDSA"),
        ]),
        "{v:#}"
    );
    for f in v["findings"].as_array().unwrap() {
        assert_eq!(f["kind"], "legacy-use", "{f:#}");
        assert_eq!(f["long_lived"], true, "{f:#}");
    }

    let v = scan_json(fixture("cert-manager/negative").path());
    assert!(v["findings"].as_array().unwrap().is_empty(), "{v:#}");
    assert!(v["not_assessed"].as_array().unwrap().is_empty(), "{v:#}");
}

#[test]
fn a_workflow_file_is_screened() {
    let t = tempfile::tempdir().unwrap();
    let write = |p: &str, text: &str| {
        let p = t.path().join(p);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    };
    write(
        ".github/workflows/ci.yml",
        "name: ci\non: [push]\njobs:\n  sign:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo \"sign with RSA\" ${{ secrets.KEY }}\n",
    );
    write(
        "chart/templates/certificate.yaml",
        "{{- if .Values.tls }}\napiVersion: cert-manager.io/v1\nkind: Certificate\nmetadata:\n  name: {{ .Release.Name }}\nspec:\n  privateKey:\n    algorithm: RSA\n{{- end }}\n",
    );
    let v = scan_json(t.path());
    assert_eq!(
        found(&v),
        expect(&[("screen-RSA", 7, "RSA"), ("screen-RSA", 8, "RSA")]),
        "{v:#}"
    );
    let screened = v["screened_only"].to_string();
    assert!(screened.contains("ci.yml") && screened.contains("certificate.yaml"));
    let notes = v["not_assessed"].as_array().unwrap();
    let paths = |what: &str| -> Vec<String> {
        notes
            .iter()
            .find(|n| n["what"] == what)
            .map(|n| serde_json::from_value(n["paths"].clone()).unwrap())
            .unwrap_or_default()
    };
    assert_eq!(
        paths("only screened: Helm template"),
        ["chart/templates/certificate.yaml"],
        "{v:#}"
    );
    assert_eq!(
        paths("only screened: no syntax or configuration rules for this file type"),
        [".github/workflows/ci.yml"],
        "{v:#}"
    );
}

#[test]
fn terraform_positive_and_negative() {
    let v = scan_json(fixture("terraform/positive").path());
    assert_eq!(
        found(&v),
        expect(&[
            ("screen-RSA", 1, "RSA"),
            ("terraform-tls-policy", 6, "classical-only"),
            ("terraform-tls-policy", 19, "unknown"),
            ("terraform-config", 23, "RSA"),
            ("terraform-kms-key-spec", 25, "RSA"),
            ("terraform-kms-key-spec", 30, "ECDSA"),
        ]),
        "{v:#}"
    );
    assert!(v["screened_only"].as_array().unwrap().is_empty(), "{v:#}");
    let notes: Vec<&str> = v["not_assessed"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["what"].as_str().unwrap())
        .collect();
    assert_eq!(
        notes,
        ["Terraform file: resource aws_lb_listener.api: ssl_policy not a string literal"],
        "{v:#}"
    );

    let v = scan_json(fixture("terraform/negative").path());
    assert_eq!(
        found(&v),
        expect(&[
            ("terraform-tls-policy", 5, "pq-on"),
            ("terraform-kms-key-spec", 22, "ML-DSA-65"),
        ]),
        "{v:#}"
    );
    for f in v["findings"].as_array().unwrap() {
        assert_ne!(f["kind"], "legacy-use", "{f:#}");
        assert_ne!(f["capability"], "classical-only", "{f:#}");
    }
    assert!(v["not_assessed"].as_array().unwrap().is_empty(), "{v:#}");
    assert!(v["screened_only"].as_array().unwrap().is_empty(), "{v:#}");
}
