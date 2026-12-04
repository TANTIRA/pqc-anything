use crate::pcap::Analysis;
use crate::probe::Row;
use crate::scan::ScanResult;
use crate::targets::TargetResult;
use serde::Serialize;

/// `ScanResult` through serde; keys follow the order of the struct fields.
#[expect(
    clippy::expect_used,
    reason = "a scan result holds strings, numbers and lists only; serializing it cannot fail"
)]
pub fn render(r: &ScanResult) -> String {
    serde_json::to_string_pretty(r).expect("a scan result serializes") + "\n"
}

/// The same, with the target check as a last key `targets`.
#[expect(
    clippy::expect_used,
    reason = "a scan result holds strings, numbers and lists only; serializing it cannot fail"
)]
pub fn render_with_targets(r: &ScanResult, targets: &[TargetResult]) -> String {
    #[derive(Serialize)]
    struct Checked<'a> {
        #[serde(flatten)]
        result: &'a ScanResult,
        targets: &'a [TargetResult],
    }
    serde_json::to_string_pretty(&Checked { result: r, targets }).expect("a scan result serializes")
        + "\n"
}

/// The `probe` report: `{"as_of", "policy", "endpoints": [Row..]}`.
#[expect(
    clippy::expect_used,
    reason = "probe rows hold strings, numbers and lists only; serializing them cannot fail"
)]
pub fn render_probe(rows: &[Row], as_of: &str, policy: &str) -> String {
    #[derive(Serialize)]
    struct Probe<'a> {
        as_of: &'a str,
        policy: &'a str,
        endpoints: &'a [Row],
    }
    let p = Probe {
        as_of,
        policy,
        endpoints: rows,
    };
    serde_json::to_string_pretty(&p).expect("probe rows serialize") + "\n"
}

/// The `pcap` report: `{"file", "sessions", "counts", "error"?}`.
#[expect(
    clippy::expect_used,
    reason = "an analysis holds strings, numbers and lists only; serializing it cannot fail"
)]
pub fn render_pcap(file: &str, a: &Analysis) -> String {
    #[derive(Serialize)]
    struct Pcap<'a> {
        file: &'a str,
        #[serde(flatten)]
        analysis: &'a Analysis,
    }
    serde_json::to_string_pretty(&Pcap { file, analysis: a }).expect("an analysis serializes")
        + "\n"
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
    serde_json::to_string_pretty(x).expect("a report serializes") + "\n"
}
