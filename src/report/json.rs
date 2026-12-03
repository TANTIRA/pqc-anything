use crate::scan::ScanResult;
use crate::targets::TargetResult;
use serde::Serialize;

/// `ScanResult` through serde; keys follow the order of the struct fields.
pub fn render(r: &ScanResult) -> String {
    serde_json::to_string_pretty(r).expect("a scan result serializes") + "\n"
}

/// The same, with the target check as a last key `targets`.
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
