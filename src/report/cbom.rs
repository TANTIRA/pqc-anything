//! The CycloneDX 1.7 CBOM: one `cryptographic-asset` component per distinct (algorithm, key size).
//! Schema: https://raw.githubusercontent.com/CycloneDX/specification/master/schema/bom-1.7.schema.json
//! (id http://cyclonedx.org/schema/bom-1.7.schema.json). Names taken from it: `bomFormat`,
//! `specVersion`, `version`, `metadata.timestamp`, `components[].type` ("cryptographic-asset"),
//! `bom-ref`, `name`, `cryptoProperties.assetType` ("algorithm"), `.algorithmProperties`
//! {`primitive`, `parameterSetIdentifier`, `nistQuantumSecurityLevel` (0 to 6)}, and
//! `evidence.occurrences[]` {`location`, `line`}.
use crate::model::{KeySize, Kind, Primitive};
use crate::ontology::Ontology;
use crate::scan::ScanResult;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub fn cbom(r: &ScanResult) -> Value {
    // shortcut: the embedded ontology only; an algorithm a user config added gets primitive
    // "unknown" and no level, until the loaded ontology is passed in.
    let ont = Ontology::embedded();
    let mut groups = BTreeMap::new();
    for f in &r.findings {
        let Some(name) = f.algorithm.as_deref() else {
            continue;
        };
        if matches!(f.kind, Kind::Capability | Kind::Dependency) {
            continue;
        }
        let size = match f.key_size {
            Some(KeySize::Bits(n)) => Some(n),
            _ => None,
        };
        groups
            .entry((name, size))
            .or_insert_with(BTreeSet::new)
            .insert((&f.path, f.line));
    }
    let components: Vec<Value> = groups
        .into_iter()
        .map(|((name, size), places)| {
            let a = ont.algorithm(name);
            let primitive = match a.map(|a| (&a.primitive, a.quantum_vulnerable)) {
                Some((Primitive::KeyEstablishment, true)) => "key-agree",
                Some((Primitive::KeyEstablishment, false)) => "kem",
                Some((Primitive::PublicKeyEncryption, _)) => "pke",
                Some((Primitive::Signature, _)) => "signature",
                Some((Primitive::Hash, _)) => "hash",
                Some((Primitive::SymmetricCipher | Primitive::Protocol, _)) => "other",
                None => "unknown",
            };
            let mut props = json!({ "primitive": primitive });
            if let Some(n) = size {
                props["parameterSetIdentifier"] = n.to_string().into();
            }
            // A quantum-vulnerable algorithm meets no NIST category: the schema's 0.
            let level = a.and_then(|a| a.category.or(a.quantum_vulnerable.then_some(0)));
            if let Some(l) = level {
                props["nistQuantumSecurityLevel"] = l.into();
            }
            let occurrences: Vec<Value> = places
                .into_iter()
                .map(|(location, line)| json!({ "location": location, "line": line }))
                .collect();
            let bom_ref = match size {
                Some(n) => format!("crypto/algorithm/{name}/{n}"),
                None => format!("crypto/algorithm/{name}"),
            };
            json!({
                "type": "cryptographic-asset",
                "bom-ref": bom_ref,
                "name": name,
                "cryptoProperties": { "assetType": "algorithm", "algorithmProperties": props },
                "evidence": { "occurrences": occurrences },
            })
        })
        .collect();
    // No serialNumber (optional in the schema, and a random one would break repeatability); the
    // timestamp is the `--as-of` date.
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "version": 1,
        "metadata": { "timestamp": format!("{}T00:00:00Z", r.as_of) },
        "components": components,
    })
}
