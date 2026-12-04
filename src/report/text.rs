use crate::config::Control;
use crate::model::{Finding, KeySize, Kind};
use crate::pcap::flow::{MAX_BUFFERED, MAX_OPEN, STREAM_CAP};
use crate::pcap::{Analysis, Counts, Negotiated, Session};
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
pub fn escape(s: &str) -> String {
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

/// A path the user gave, for a message: `/` on every platform, then `escape`.
pub fn shown_path(p: &std::path::Path) -> String {
    escape(
        &p.display()
            .to_string()
            .replace(std::path::MAIN_SEPARATOR, "/"),
    )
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

/// One dimension of a capture session: its reading, or why there is none.
pub(crate) fn negotiated(name: &str, n: &Option<Negotiated>, s: &Session) -> String {
    match n {
        Some(n) => format!("  {name} {} ({})", n.name, n.kind),
        None => format!("  {name} not-assessed: {}", s.not_assessed.join("; ")),
    }
}

/// What the tool did not read in a capture, each line with its number. A line is shown only when
/// its number is not zero.
pub(crate) fn unread(c: &Counts) -> Vec<(u64, String)> {
    vec![
        (
            c.not_a_handshake,
            "connections were not TLS or SSH handshakes (captured mid-stream, STARTTLS, other \
             protocols, or connections with no data such as port scans)"
                .to_string(),
        ),
        (
            c.unreadable,
            "connections could not be read: their first bytes are missing from the capture or \
             over the buffer limit"
                .to_string(),
        ),
        (
            c.connections_dropped,
            format!("connections were not read: more than {MAX_OPEN} open at once"),
        ),
        (
            c.bytes_dropped,
            format!(
                "bytes were not read: the {} MiB buffer limit was reached",
                MAX_BUFFERED / (1024 * 1024)
            ),
        ),
        (c.not_tcp, "packets were not TCP".to_string()),
        (c.fragments, "IP fragments were not read".to_string()),
        (c.malformed, "packets were malformed".to_string()),
        (
            c.link_not_read,
            "packets had a link type that is not read".to_string(),
        ),
        (
            c.streams_capped,
            format!(
                "streams were longer than {} KiB before the handshake ended",
                STREAM_CAP / 1024
            ),
        ),
        (
            c.streams_refused,
            format!(
                "streams were refused: the capture has more open connections than the {} MiB buffer limit holds",
                MAX_BUFFERED / (1024 * 1024)
            ),
        ),
    ]
}

/// The `pcap` report. Every line goes through `escape`: the capture supplies much of this text.
pub fn render_pcap(file: &str, a: &Analysis) -> String {
    let n = a.sessions.len();
    let mut lines = vec![format!(
        "pcap {file}: {n} {}",
        if n == 1 { "session" } else { "sessions" }
    )];
    for s in &a.sessions {
        lines.push(String::new());
        let mut head = format!(
            "#{} {} -> {}  {}",
            s.first_packet,
            s.client,
            s.server,
            word(&s.protocol)
        );
        if let Some(v) = &s.version {
            head += &format!(" {v}");
        }
        if let Some(n) = &s.server_name {
            head += &format!("  server_name {n}");
        }
        lines.push(head);
        lines.push(negotiated("key_exchange", &s.key_exchange, s));
        lines.push(negotiated("signature", &s.signature, s));
        if !s.offered.is_empty() {
            lines.push(format!("  offered {}", s.offered.join(", ")));
        }
        // With both readings present, the reasons have no not-assessed line to go on.
        if s.key_exchange.is_some() && s.signature.is_some() {
            lines.extend(s.not_assessed.iter().map(|r| format!("  note {r}")));
        }
        lines.extend(s.notes.iter().map(|n| format!("  note {n}")));
    }
    let counts: Vec<String> = std::iter::once((a.counts.packets, "packets were read".to_string()))
        .chain(unread(&a.counts))
        .filter(|(n, _)| *n > 0)
        .map(|(n, what)| format!("{n} {what}"))
        .collect();
    if !counts.is_empty() {
        lines.push(String::new());
        lines.extend(counts);
    }
    if let Some(e) = &a.error {
        lines.push(String::new());
        lines.push(format!("error: {e}"));
    }
    lines.iter().map(|l| escape(l) + "\n").collect()
}

fn sha12(sha: &str) -> String {
    if sha.is_empty() {
        "-".to_string()
    } else {
        sha.chars().take(12).collect()
    }
}

/// `  <code> <text>` for each reason, each further line of a reason indented under its text,
/// then its paths. Everything from the tree is escaped.
pub(crate) fn reason_lines(s: &mut String, reasons: &[crate::gate::rules::Reason]) {
    for r in reasons {
        let code = word(&r.code);
        let (first, more) = r.lines.split_first().unwrap_or((&r.text, &[]));
        let _ = writeln!(s, "  {code} {}", escape(first));
        for l in more {
            let _ = writeln!(s, "{:w$}{}", "", escape(l), w = code.len() + 3);
        }
        for p in &r.paths {
            let _ = writeln!(s, "    {}", escape(p));
        }
    }
}

fn section(s: &mut String, heading: &str, lines: Vec<String>) {
    if !lines.is_empty() {
        let _ = writeln!(s, "{heading}");
        for l in lines {
            let _ = writeln!(s, "{l}");
        }
    }
}

/// The `gate` report: the verdict line, then each section that has something to say, in the
/// order of the design. Every string that comes from the tree passes through `escape`.
pub fn render_gate(r: &crate::gate::Report) -> String {
    use crate::witness::WitnessResult;
    let mut s = format!(
        "gate: {} (exit {})  base {}  head {}  as of {}\n",
        word(&r.verdict),
        r.exit,
        sha12(&r.base),
        sha12(&r.head),
        escape(&r.as_of)
    );
    if r.bootstrap {
        s += "bootstrap  first adoption of the control files; this run is advisory\n";
    }
    let mut reasons = String::new();
    reason_lines(&mut reasons, &r.reasons);
    s += &format!(
        "{}{}",
        if reasons.is_empty() { "" } else { "reasons\n" },
        reasons
    );
    if let Some(d) = &r.under_base_config {
        s += "under the base configuration\n";
        let _ = writeln!(s, "  verdict {}", word(&d.verdict));
        reason_lines(&mut s, &d.reasons);
        for n in &d.notices {
            let _ = writeln!(s, "  notice {}", escape(n));
        }
    }
    let lines = |v: &[String]| v.iter().map(|x| format!("  {}", escape(x))).collect();
    section(&mut s, "notices", lines(&r.notices));
    let approved = r
        .approved_by
        .iter()
        .map(|a| format!("  {}@{}", escape(&a.name), sha12(&a.commit)))
        .collect();
    section(&mut s, "approved by", approved);
    let ignored = r
        .approvals_ignored
        .iter()
        .map(|(given, why)| format!("  {}: {}", escape(given), escape(why)))
        .collect();
    section(&mut s, "approvals ignored", ignored);
    let mut witnesses = vec![];
    for w in &r.witnesses {
        match w {
            WitnessResult::Read {
                asset,
                kind,
                readings,
                notes,
            } => {
                witnesses.push(format!("  {}  {}", escape(asset), word(kind)));
                for (dim, got) in readings {
                    let want = r.expected.get(asset).and_then(|m| m.get(dim));
                    witnesses.push(format!(
                        "    {}  read {} expected {}",
                        word(dim),
                        word(got),
                        want.map_or_else(String::new, word)
                    ));
                }
                witnesses.extend(notes.iter().map(|n| format!("    note {}", escape(n))));
            }
            WitnessResult::Failed { asset, why } => {
                witnesses.push(format!("  {}  failed: {}", escape(asset), escape(why)))
            }
            WitnessResult::NotRun { asset, why } => {
                witnesses.push(format!("  {}  not run: {}", escape(asset), escape(why)))
            }
        }
    }
    section(&mut s, "witnesses", witnesses);
    let debt = r
        .debt_by_tier
        .iter()
        .map(|(t, n)| format!("  tier {t}  {n}"))
        .collect();
    section(&mut s, "debt by tier", debt);
    section(&mut s, "waivers applied", lines(&r.waivers_applied));
    section(
        &mut s,
        "changed files only screened",
        lines(&r.screened_only_changed),
    );
    let mut na = vec![];
    for n in &r.not_assessed {
        na.push(format!("  {}", escape(&n.what)));
        na.extend(n.paths.iter().map(|p| format!("    {}", escape(p))));
        na.push(format!("    closes with: {}", escape(&n.closes_with)));
    }
    section(&mut s, "not assessed", na);
    section(&mut s, "notes", lines(&r.notes));
    s
}

/// The `check` answer: the state, the reasons, and the label that says it is partial.
pub fn render_check(c: &crate::gate::CheckReport) -> String {
    let mut s = format!(
        "check: {}  {}  base {}\n",
        c.state,
        escape(&c.id),
        sha12(&c.base)
    );
    if !c.reasons.is_empty() {
        s += "reasons\n";
        reason_lines(&mut s, &c.reasons);
    }
    s + c.partial + "\n"
}

/// The `plan` answer. Every line from the tree or the network passes through `escape`.
pub fn render_plan(r: &crate::plan::Report) -> String {
    let a = &r.advice;
    let mut s = format!(
        "plan: {}  row {}  {}\n",
        escape(&a.id),
        a.row,
        word(&a.eligibility)
    );
    s += &format!(
        "stage: {}  dimension: {}\n",
        a.stage.map_or("none".to_string(), |n| n.to_string()),
        a.dimension.as_ref().map_or("none".to_string(), word)
    );
    for (title, list) in [
        ("steps", &a.steps),
        ("do not touch", &a.do_not_touch),
        ("blocked on", &a.blocked_on),
        ("questions", &a.questions),
        ("libraries", &a.libraries),
    ] {
        if !list.is_empty() {
            s += title;
            s += "\n";
            for l in list {
                s += &format!("  - {}\n", escape(l));
            }
        }
    }
    if !a.observed_by.is_empty() {
        let o: Vec<String> = a.observed_by.iter().map(word).collect();
        s += &format!("observed by: {}\n", o.join(", "));
    }
    if let Some(x) = &a.raise {
        s += &format!(
            "raise: {} {} to {}\n",
            escape(&x.asset),
            word(&x.dimension),
            word(&x.to)
        );
    }
    if let Some(rows) = &r.probe {
        s += "probe\n";
        for p in rows {
            let what = match (&p.error, p.pqc) {
                (Some(e), _) => format!("not read: {}", escape(e)),
                (None, true) => "uses a PQC group".to_string(),
                (None, false) => "does not use a PQC group".to_string(),
            };
            s += &format!(
                "  {}  {}  {what}\n",
                escape(&p.endpoint),
                escape(p.group.as_deref().unwrap_or("-"))
            );
        }
    }
    if let Some(n) = &r.probe_note {
        s += &format!("{}\n", escape(n));
    }
    s
}

/// The `fix` messages for stderr; the patch itself goes to stdout. Every line through `escape`.
pub fn render_fix(r: &crate::fix::FixReport) -> String {
    use crate::fix::FixState;
    use crate::gate::rules::Verdict;
    let mut s = String::new();
    let line = |s: &mut String, l: &str| {
        s.push_str(&escape(l));
        s.push('\n');
    };
    match r.state {
        FixState::NothingToFix => r.reasons.iter().for_each(|l| line(&mut s, l)),
        FixState::Rejected => {
            s += "fix rejected: nothing written\n";
            r.reasons.iter().for_each(|l| line(&mut s, l));
        }
        FixState::Changed => {
            let adds = r
                .adds
                .as_ref()
                .map_or(String::new(), |g| format!(" adds {g}"));
            let head = format!(
                "fix {}: {} {}:{}{adds}",
                r.id,
                serde_json::json!(r.codemod).as_str().unwrap_or_default(),
                r.path,
                r.line
            );
            line(&mut s, &head);
            r.warnings.iter().for_each(|l| line(&mut s, l));
            // A warning above already says why gate still asks a human.
            s += match r.verdict {
                Some(Verdict::Allow) => "judged as check judges a change: allow\n",
                _ => "judged as check judges a change: ask\n",
            };
            line(&mut s, r.partial);
            if let Some(w) = &r.written {
                line(&mut s, &format!("written {w}"));
            }
        }
    }
    s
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
