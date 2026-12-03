//! The committed CycloneDX 1.7 and SARIF 2.1.0 schemas, and the validators built on them.
mod support;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::Path;
use support::schema::{validate_cbom, validate_sarif};

fn bom() -> Value {
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "version": 1,
        "components": [{
            "type": "cryptographic-asset",
            "name": "ML-KEM-768",
            "bom-ref": "alg-1",
            "cryptoProperties": { "assetType": "algorithm" }
        }]
    })
}

fn sarif() -> Value {
    json!({
        "version": "2.1.0",
        "runs": [{ "tool": { "driver": { "name": "pqc-anything" } }, "results": [] }]
    })
}

#[test]
fn minimal_bom_passes() {
    validate_cbom(&bom()).unwrap();
}

#[test]
fn bom_with_unknown_spec_version_fails() {
    let mut v = bom();
    v["specVersion"] = json!("9.9");
    assert!(validate_cbom(&v).is_err());
}

#[test]
fn bom_with_quantum_security_level_7_fails() {
    let mut v = bom();
    v["components"][0]["cryptoProperties"]["algorithmProperties"] =
        json!({ "nistQuantumSecurityLevel": 7 });
    let errors = validate_cbom(&v).unwrap_err();
    assert!(
        errors
            .iter()
            .any(|e| e.contains("nistQuantumSecurityLevel")),
        "{errors:?}"
    );
    v["components"][0]["cryptoProperties"]["algorithmProperties"] =
        json!({ "nistQuantumSecurityLevel": 3 });
    validate_cbom(&v).unwrap();
}

#[test]
fn bom_formats_are_checked() {
    let mut v = bom();
    v["metadata"] = json!({ "timestamp": "yesterday" });
    assert!(validate_cbom(&v).is_err());
    v["metadata"] = json!({ "timestamp": "2026-12-04T00:00:00Z" });
    validate_cbom(&v).unwrap();
}

#[test]
fn minimal_sarif_passes() {
    validate_sarif(&sarif()).unwrap();
}

#[test]
fn sarif_with_version_2_0_0_fails() {
    let mut v = sarif();
    v["version"] = json!("2.0.0");
    assert!(validate_sarif(&v).is_err());
}

#[test]
fn schema_files_match_sources_md() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/schema");
    let sources = std::fs::read_to_string(dir.join("SOURCES.md")).unwrap();
    for name in [
        "bom-1.7.schema.json",
        "cryptography-defs.schema.json",
        "jsf-0.82.schema.json",
        "sarif-schema-2.1.0.json",
        "spdx.schema.json",
    ] {
        let hash: String = Sha256::digest(std::fs::read(dir.join(name)).unwrap())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let line = sources
            .lines()
            .find(|l| l.contains(name))
            .unwrap_or_else(|| panic!("{name} is not in SOURCES.md"));
        assert!(
            line.contains(&hash),
            "{name}: SHA-256 differs from SOURCES.md"
        );
    }
}
