use crate::scan::ScanResult;

/// `ScanResult` through serde; keys follow the order of the struct fields.
pub fn render(r: &ScanResult) -> String {
    serde_json::to_string_pretty(r).expect("a scan result serializes") + "\n"
}
