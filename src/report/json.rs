use crate::pcap::Analysis;
use crate::probe::Row;
use crate::rules::RuleRow;
use crate::scan::ScanResult;
use crate::targets::TargetResult;
use serde::Serialize;

/// The version of every JSON document the tool prints (`docs/json-output.md`). It goes up when a
/// document loses or renames a key or a key changes its type; a new key leaves it.
pub const SCHEMA_VERSION: u32 = 1;

/// A document with `schema_version` as its first key, then the keys of `doc` in their order.
#[derive(Serialize)]
pub struct Versioned<T> {
    schema_version: u32,
    #[serde(flatten)]
    doc: T,
}

pub fn versioned<T: Serialize>(doc: T) -> Versioned<T> {
    Versioned {
        schema_version: SCHEMA_VERSION,
        doc,
    }
}

/// `ScanResult` through serde; keys follow the order of the struct fields.
pub fn render(r: &ScanResult) -> String {
    pretty(r)
}

/// The same, with the target check as a last key `targets`.
pub fn render_with_targets(r: &ScanResult, targets: &[TargetResult]) -> String {
    #[derive(Serialize)]
    struct Checked<'a> {
        #[serde(flatten)]
        result: &'a ScanResult,
        targets: &'a [TargetResult],
    }
    pretty(&Checked { result: r, targets })
}

/// The `probe` report: `{"as_of", "policy", "endpoints": [Row..]}`.
pub fn render_probe(rows: &[Row], as_of: &str, policy: &str) -> String {
    #[derive(Serialize)]
    struct Probe<'a> {
        as_of: &'a str,
        policy: &'a str,
        endpoints: &'a [Row],
    }
    pretty(&Probe {
        as_of,
        policy,
        endpoints: rows,
    })
}

/// The `pcap` report: `{"file", "sessions", "counts", "error"?}`.
pub fn render_pcap(file: &str, a: &Analysis) -> String {
    #[derive(Serialize)]
    struct Pcap<'a> {
        file: &'a str,
        #[serde(flatten)]
        analysis: &'a Analysis,
    }
    pretty(&Pcap { file, analysis: a })
}

/// `scan --list-rules --json`: `{"rules": [RuleRow..]}`.
pub fn render_rules(rows: &[RuleRow]) -> String {
    #[derive(Serialize)]
    struct Rules<'a> {
        rules: &'a [RuleRow],
    }
    pretty(&Rules { rules: rows })
}

/// The `gate` report as serde writes it: strings from the tree stay as they are.
pub fn render_gate_json(r: &crate::gate::Report) -> String {
    pretty(r)
}

/// The `check` answer as JSON.
pub fn render_check_json(c: &crate::gate::CheckReport) -> String {
    pretty(c)
}

/// The `plan` answer as JSON.
pub fn render_plan_json(r: &crate::plan::Report) -> String {
    pretty(r)
}

#[expect(
    clippy::expect_used,
    reason = "a report holds strings, numbers and lists only; serializing it cannot fail"
)]
fn pretty<T: Serialize>(x: &T) -> String {
    serde_json::to_string_pretty(&versioned(x)).expect("a report serializes") + "\n"
}
