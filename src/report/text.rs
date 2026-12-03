use crate::config::Control;
use crate::model::{Finding, KeySize, Kind};
use crate::probe::Row;
use crate::probe::tls::DimReading;
use crate::record::RecordState;
use crate::scan::{AssetState, ScanResult};
use crate::targets::{TargetResult, wanted};
use serde::Serialize;
use std::fmt::Write;

/// The spec's spelling of an enumerated value.
pub(crate) fn word<T: Serialize>(x: &T) -> String {
    serde_json::to_value(x)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default()
}

/// Text read from the tree, safe for a terminal: control characters (C0, DEL, C1), the
/// bidirectional controls, the line and paragraph separators and the backslash itself become
/// `\u{..}`, so that one finding stays one line and no name can imitate an escape.
pub(crate) fn escape(s: &str) -> String {
    let special = |c: char| matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{2028}' | '\u{2029}' | '\\');
    s.chars()
        .map(|c| {
            if c.is_control() || special(c) {
                c.escape_unicode().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

fn or_dash(n: Option<u8>) -> String {
    n.map_or("-".to_string(), |n| n.to_string())
}

/// One finding: only what a rule matched, never the line it sits on.
fn finding(f: &Finding) -> String {
    let what = match (&f.capability, &f.algorithm, &f.key_size) {
        (Some(c), _, _) => word(c),
        _ if f.kind == Kind::Dependency => f.rule.clone(),
        _ if f.kind == Kind::TrustStore => f.algorithms.join(", "),
        (None, a, k) => {
            let a = a.as_deref().unwrap_or("unknown algorithm");
            match k {
                Some(KeySize::Bits(n)) => format!("{a} {n}"),
                Some(KeySize::Unknown) => format!("{a}, key size unknown"),
                None => a.to_string(),
            }
        }
    };
    let labels: Vec<String> = f.labels.iter().map(word).collect();
    let mut line = format!(
        "  tier {}  stage {}  {}  {what}  {}:{}  {}  {}  {}  {}",
        or_dash(f.tier),
        or_dash(f.stage),
        word(&f.kind),
        f.path,
        f.line,
        f.asset.as_deref().unwrap_or("unclassified"),
        word(&f.path_class),
        f.matched,
        f.id,
    );
    if !labels.is_empty() {
        line += &format!("  [{}]", labels.join(", "));
    }
    line
}

fn asset_state(a: &AssetState) -> String {
    let state = match a.state {
        RecordState::Open => "open",
        RecordState::Capable => "capable, not observed live",
        RecordState::Live => "live",
    };
    let unseen = if a.not_observable {
        "  not observable in this release"
    } else {
        ""
    };
    format!("    {}  {}{unseen}  {state}", a.asset, word(&a.posture))
}

pub fn render(r: &ScanResult) -> String {
    let mut s = String::new();
    // `writeln!` into a String cannot fail. Every line is escaped: the tool's own words hold no
    // control character, so only text from the tree changes.
    let mut put = |line: String| {
        let _ = writeln!(s, "{}", escape(&line));
    };
    put(format!("as of {}", r.as_of));
    put(String::new());
    put("Findings".into());
    if r.findings.is_empty() {
        put("  none".into());
    }
    for f in &r.findings {
        put(finding(f));
    }
    put(String::new());
    put("Stages".into());
    let st = &r.stages;
    put(format!(
        "  stage 1: {} finding(s) need an asset",
        st.stage1_unclassified
    ));
    for (n, list) in [(2, &st.stage2), (3, &st.stage3)] {
        put(format!(
            "  stage {n}:{}",
            if list.is_empty() { " none" } else { "" }
        ));
        for a in list {
            put(asset_state(a));
        }
    }
    let scattered = if st.stage4_scattered.is_empty() {
        "none".to_string()
    } else {
        st.stage4_scattered.join(", ")
    };
    put(format!(
        "  stage 4: scattered: {scattered}; selections with an unknown algorithm: {}",
        st.stage4_unknown
    ));
    put(String::new());
    put("Agility".into());
    if r.agility.is_empty() {
        put("  none".into());
    }
    for a in &r.agility {
        put(format!(
            "  {}  {}  {} file(s){}",
            a.asset,
            word(&a.primitive),
            a.files.len(),
            if a.scattered { "  scattered" } else { "" }
        ));
    }
    put(String::new());
    put("Not assessed".into());
    if r.not_assessed.is_empty() {
        put("  none".into());
    }
    for n in &r.not_assessed {
        put(format!("  {}", n.what));
        for p in &n.paths {
            put(format!("    {p}"));
        }
        put(format!("    closes with: {}", n.closes_with));
    }
    s
}

/// The section for `--check-targets`, to follow `render`.
pub fn render_targets(control: &Control, checked: &[TargetResult]) -> String {
    let mut s = String::from("\nTargets\n");
    if checked.is_empty() {
        s += "  none\n";
    }
    for c in checked {
        let t = &control.targets[c.target];
        let want = word(&wanted(t));
        let of = t
            .asset
            .as_ref()
            .map_or(String::new(), |a| format!(" of {}", escape(a)));
        let status = match (c.due, c.missed.is_empty()) {
            (false, _) => "not due",
            (true, true) => "met",
            (true, false) => "missed",
        };
        s += &format!(
            "  {}{of} by {}, {want}: {status}\n",
            word(&t.dimension),
            t.date
        );
        for m in &c.missed {
            s += &format!("    {}\n", escape(m));
        }
        for a in &c.capable_only {
            s += &format!("    {}: capable, not observed live\n", escape(a));
        }
        for a in &c.left_out {
            s += &format!(
                "    {}: left out, not observable in this release\n",
                escape(a)
            );
        }
    }
    s
}

fn posture_or_not(p: &Option<crate::model::Posture>) -> String {
    p.as_ref().map_or("not-assessed".to_string(), word)
}

/// One dimension of a TLS reading as indented lines.
fn dim_lines(name: &str, d: &DimReading, out: &mut Vec<String>) {
    if let Some(n) = &d.negotiated {
        let alg = d.algorithm.as_deref().unwrap_or("unknown algorithm");
        out.push(format!(
            "  {name} negotiated {n} ({alg})  category {}",
            or_dash(d.category)
        ));
    }
    if !d.offered.is_empty() {
        out.push(format!("  {name} offered {}", d.offered.join(", ")));
    }
    if !d.handshakes.is_empty() {
        out.push(format!("  {name} handshakes {}", d.handshakes.join(", ")));
    }
    for n in &d.notes {
        out.push(format!("  {name} note: {n}"));
    }
}

/// The `probe` report. Every line goes through `escape`: servers supply much of this text.
pub fn render_probe(rows: &[Row], as_of: &str, policy: &str) -> String {
    let mut lines = vec![format!("probe as of {as_of}, policy {policy}")];
    for r in rows {
        lines.push(String::new());
        let head = match (&r.error, &r.tls, &r.ssh) {
            (Some(e), _, _) => format!("{}  error: {e}", r.endpoint),
            (None, Some(t), _) => format!(
                "{}  tls  key_exchange {}  signature {}  lowest {}",
                r.endpoint,
                posture_or_not(&t.key_exchange.posture),
                posture_or_not(&t.signature.posture),
                t.lowest_version.as_deref().unwrap_or("-")
            ),
            (None, None, Some(s)) => {
                format!("{}  ssh  key_exchange {}", r.endpoint, word(&s.posture))
            }
            (None, None, None) => format!("{}  error: nothing was read", r.endpoint),
        };
        lines.push(head);
        if let Some(a) = &r.asset {
            lines.push(format!("  asset {a}"));
        }
        if let Some(t) = &r.tls {
            dim_lines("key_exchange", &t.key_exchange, &mut lines);
            dim_lines("signature", &t.signature, &mut lines);
            if !t.chain.is_empty() {
                lines.push(format!("  chain {}", t.chain.join(", ")));
            }
            lines.extend(t.notes.iter().map(|n| format!("  note: {n}")));
        }
        if let Some(s) = &r.ssh {
            lines.push(format!("  identification {}", s.identification));
            lines.push(format!("  kex {}", s.kex.join(", ")));
            lines.push(format!("  host_key {}", s.host_key.join(", ")));
            if !s.pq_kex.is_empty() {
                lines.push(format!("  pq_kex {}", s.pq_kex.join(", ")));
            }
            lines.extend(s.notes.iter().map(|n| format!("  note: {n}")));
        }
        for c in &r.checks {
            let verdict = match (c.met, c.above) {
                (false, _) => "not met",
                (true, true) => "above, record it",
                (true, false) => "met",
            };
            lines.push(format!(
                "  expectation {} {}: {verdict}",
                word(&c.dimension),
                word(&c.expected)
            ));
        }
        lines.push(format!("  time {}", r.time));
    }
    lines.iter().map(|l| escape(l) + "\n").collect()
}

#[cfg(test)]
mod tests {
    use super::escape;

    #[test]
    fn escape_leaves_ordinary_text_and_escapes_the_rest() {
        assert_eq!(
            escape("caf\u{e9} \u{65e5}\u{672c} a.go"),
            "caf\u{e9} \u{65e5}\u{672c} a.go"
        );
        // a literal `\u{1b}` in a name must not read like an escaped ESC
        assert_eq!(escape("a\\u{1b}b"), "a\\u{5c}u{1b}b");
        assert_eq!(escape("\u{1b}"), "\\u{1b}");
        assert_eq!(escape("a\u{2028}b\u{2029}"), "a\\u{2028}b\\u{2029}");
    }
}
