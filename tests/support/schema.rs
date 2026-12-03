//! JSON Schema validators for CycloneDX 1.7 and SARIF 2.1.0, from the schemas committed in
//! `tests/fixtures/schema/`. Nothing here touches the network: the CycloneDX files reference
//! each other by relative `$ref`, so each is registered under its own `$id`.
use jsonschema::{Registry, Validator};
use serde_json::Value;
use std::path::Path;
use std::sync::OnceLock;

fn read(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/schema")
        .join(name);
    serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap()
}

fn build(schema: &Value, registry: Option<&Registry<'_>>) -> Validator {
    let mut options = jsonschema::options()
        .offline()
        .should_validate_formats(true);
    if let Some(registry) = registry {
        options = options.with_registry(registry);
    }
    options.build(schema).unwrap()
}

fn cbom_validator() -> &'static Validator {
    static V: OnceLock<Validator> = OnceLock::new();
    V.get_or_init(|| {
        let mut registry = Registry::new();
        for name in [
            "spdx.schema.json",
            "jsf-0.82.schema.json",
            "cryptography-defs.schema.json",
        ] {
            registry = registry
                .add(format!("http://cyclonedx.org/schema/{name}"), read(name))
                .unwrap();
        }
        build(
            &read("bom-1.7.schema.json"),
            Some(&registry.prepare().unwrap()),
        )
    })
}

fn sarif_validator() -> &'static Validator {
    static V: OnceLock<Validator> = OnceLock::new();
    V.get_or_init(|| build(&read("sarif-schema-2.1.0.json"), None))
}

fn check(validator: &Validator, v: &Value) -> Result<(), Vec<String>> {
    let errors: Vec<String> = validator
        .iter_errors(v)
        .map(|e| format!("{}: {e}", e.instance_path()))
        .collect();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Validates against bom-1.7.schema.json; Err lists each error as "<instance path>: <message>".
pub fn validate_cbom(v: &Value) -> Result<(), Vec<String>> {
    let mut errors = check(cbom_validator(), v).err().unwrap_or_default();
    // The schema only types `specVersion` as a string, so it would accept "9.9".
    if v.get("specVersion").and_then(Value::as_str) != Some("1.7") {
        errors.push("/specVersion: must be \"1.7\"".to_string());
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Validates against sarif-schema-2.1.0.json.
pub fn validate_sarif(v: &Value) -> Result<(), Vec<String>> {
    check(sarif_validator(), v)
}
