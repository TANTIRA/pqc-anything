//! A SARIF 2.1.0 log of a scan, for GitHub code scanning and other SARIF readers.
use crate::model::{Finding, Kind, Label, PathClass};
use crate::scan::ScanResult;
use serde_json::{Value, json};
use std::collections::BTreeSet;

const REPOSITORY: &str = "https://github.com/TANTIRA/pqc-anything";

/// Every byte outside RFC 3986 `unreserved` and `/` becomes `%XX`, on the UTF-8 bytes.
fn percent_encode(path: &str) -> String {
    let mut s = String::with_capacity(path.len());
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/') {
            s.push(char::from(b));
        } else {
            s.push_str(&format!("%{b:02X}"));
        }
    }
    s
}

fn kind_words(k: &Kind) -> &'static str {
    match k {
        Kind::LegacyUse => "legacy use",
        Kind::PqcUse => "post-quantum use",
        Kind::Capability => "capability",
        Kind::Selection => "selection",
        Kind::Dependency => "dependency",
        Kind::TrustStore => "trust store",
    }
}

fn level(f: &Finding) -> &'static str {
    if f.path_class != PathClass::Product || f.labels.contains(&Label::Waived) {
        "note"
    } else if f.labels.contains(&Label::Overdue) {
        "error"
    } else if f.kind == Kind::LegacyUse {
        "warning"
    } else {
        "note"
    }
}

fn result(f: &Finding) -> Value {
    let mut physical = json!({
        "artifactLocation": { "uri": percent_encode(&f.path), "uriBaseId": "%SRCROOT%" }
    });
    if f.line >= 1 {
        physical["region"] = json!({ "startLine": f.line });
    }
    json!({
        "ruleId": f.rule,
        "level": level(f),
        "message": { "text": format!(
            "{} {}: {}",
            f.algorithm.as_deref().unwrap_or("unknown algorithm"),
            kind_words(&f.kind),
            f.matched
        ) },
        "locations": [{ "physicalLocation": physical }],
        "partialFingerprints": { "pqcAnythingFindingId/v1": f.id },
        "properties": {
            "kind": f.kind,
            "dimension": f.dimension,
            "tier": f.tier,
            "labels": f.labels,
            "path_class": f.path_class,
        },
    })
}

/// One run: results in finding order, one rule per distinct rule id, and the not-assessed
/// entries as notifications so that nothing is dropped.
pub fn sarif(r: &ScanResult) -> Value {
    let rules: BTreeSet<&str> = r.findings.iter().map(|f| f.rule.as_str()).collect();
    let rules: Vec<Value> = rules
        .into_iter()
        .map(|id| json!({ "id": id, "shortDescription": { "text": id } }))
        .collect();
    let notifications: Vec<Value> = r
        .not_assessed
        .iter()
        .map(|n| {
            json!({
                "level": "warning",
                "message": { "text": format!(
                    "{}: {}; closes with: {}", n.what, n.paths.join(", "), n.closes_with
                ) },
            })
        })
        .collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "pqc-anything",
                "informationUri": REPOSITORY,
                "version": env!("CARGO_PKG_VERSION"),
                "rules": rules,
            } },
            "invocations": [{
                "executionSuccessful": true,
                "toolExecutionNotifications": notifications,
            }],
            "results": r.findings.iter().map(result).collect::<Vec<_>>(),
        }],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::classify::blank;
    use crate::model::Primitive;

    #[test]
    fn encodes_every_byte_outside_unreserved_and_slash() {
        assert_eq!(percent_encode("a b/é.py"), "a%20b/%C3%A9.py");
        assert_eq!(percent_encode("x-._~/y"), "x-._~/y");
        assert_eq!(percent_encode("a#b?c%d"), "a%23b%3Fc%25d");
    }

    fn lvl(kind: Kind, class: PathClass, labels: &[Label]) -> &'static str {
        let mut f = blank(kind, Primitive::KeyEstablishment, Some("RSA"), "p");
        f.path_class = class;
        f.labels = labels.to_vec();
        level(&f)
    }

    #[test]
    fn levels_follow_waivers_and_path_class() {
        use Label::{Overdue, Waived};
        use PathClass::{Doc, Product, Test, Vendor};
        let legacy = Kind::LegacyUse;
        assert_eq!(lvl(legacy.clone(), Product, &[Overdue]), "error");
        assert_eq!(lvl(legacy.clone(), Product, &[]), "warning");
        assert_eq!(lvl(Kind::Dependency, Product, &[Overdue]), "error");
        assert_eq!(lvl(legacy.clone(), Product, &[Overdue, Waived]), "note");
        assert_eq!(lvl(legacy.clone(), Test, &[Overdue]), "note");
        assert_eq!(lvl(legacy.clone(), Product, &[Waived]), "note");
        assert_eq!(lvl(legacy.clone(), Vendor, &[]), "note");
        assert_eq!(lvl(legacy.clone(), Doc, &[]), "note");
        assert_eq!(lvl(Kind::PqcUse, Product, &[]), "note");
    }

    #[test]
    fn line_zero_has_no_region() {
        let mut f = blank(Kind::Dependency, Primitive::KeyEstablishment, None, "p.txt");
        f.line = 0;
        assert!(
            result(&f)["locations"][0]["physicalLocation"]
                .get("region")
                .is_none()
        );
        f.line = 3;
        assert_eq!(
            result(&f)["locations"][0]["physicalLocation"]["region"]["startLine"],
            3
        );
    }
}
