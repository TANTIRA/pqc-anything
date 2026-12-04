//! Decision 12 of Plan 8: every error literal under `src/` says what was wrong, then `; `, then
//! what to do. A literal that only wraps an inner error that already carries advice ends a line
//! of its call with `// error-advice: inner`.

use std::path::{Path, PathBuf};

const CONSTRUCTS: [&str; 6] = [
    "bail!(",
    "anyhow!(",
    ".context(",
    ".with_context(",
    "Err(format!(",
    "Err(\"",
];
const MARKER: &str = "// error-advice: inner";

/// Files whose `Err` texts are not errors but reasons a report shows: why a file is not assessed
/// (the scan packs), why a packet is counted as malformed (never printed), why a TLS dimension
/// was not read (a note), and why an SSH stream was not read (a `pcap` reason; `probe_ssh` adds
/// the advice when one becomes a probe row's error). They say why, not what to do.
const REASON_FILES: [&str; 7] = [
    "src/pcap/net.rs",
    "src/probe/posture.rs",
    "src/probe/ssh.rs",
    "src/scan/chooses_in.rs",
    "src/scan/k8s.rs",
    "src/scan/stack.rs",
    "src/scan/terraform.rs",
];
/// The reasons a gate verdict lists under "approvals ignored": a verdict line, not an error.
const REASON_LITERALS: [(&str, &str); 4] = [
    ("src/gate/mod.rs", "not of the form NAME@COMMIT"),
    ("src/gate/mod.rs", "{name} is not an approver in {side}"),
    ("src/gate/mod.rs", "{commit} is not a commit id"),
    (
        "src/gate/mod.rs",
        "{commit} is not the last commit of the change ({last})",
    ),
];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// The text with each `#[cfg(test)]` item blanked out (newlines kept, so line numbers hold):
/// test code is not what the user sees.
fn without_tests(src: &str) -> String {
    let mut out = src.to_string();
    let mut from = 0;
    while let Some(i) = out[from..].find("#[cfg(test)]") {
        let start = from + i;
        let Some(open) = out[start..].find('{').map(|j| start + j) else {
            break;
        };
        let mut depth = 0;
        let mut end = out.len();
        for (j, c) in out[open..].char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = open + j + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        let blank: String = out[start..end]
            .chars()
            .map(|c| {
                if c == '\n' {
                    "\n".to_string()
                } else {
                    " ".repeat(c.len_utf8())
                }
            })
            .collect();
        out.replace_range(start..end, &blank);
        from = end;
    }
    out
}

/// The first string literal inside the call that opens at `at` (just after its `(`), as source
/// text, with the byte offset where it starts. `None` when the call has no literal (a constant
/// or a variable).
fn first_literal(src: &str, at: usize) -> Option<(usize, &str)> {
    let b = src.as_bytes();
    let mut depth = 1;
    let mut i = at;
    while i < b.len() {
        match b[i] {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return None;
                }
            }
            b'\'' if i + 2 < b.len() && b[i + 2] == b'\'' => i += 2,
            b'"' => {
                let mut j = i + 1;
                while j < b.len() && b[j] != b'"' {
                    j += if b[j] == b'\\' { 2 } else { 1 };
                }
                return Some((i, &src[i + 1..j.min(b.len())]));
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn has_advice(literal: &str) -> bool {
    literal
        .split_once("; ")
        .is_some_and(|(_, after)| !after.trim().is_empty())
}

#[test]
fn every_error_literal_says_what_to_do() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    files.sort();
    let mut failing = Vec::new();
    for file in &files {
        let rel = file.strip_prefix(root).unwrap().to_string_lossy();
        let rel = rel.replace('\\', "/");
        if REASON_FILES.contains(&rel.as_str()) {
            continue;
        }
        let raw = std::fs::read_to_string(file).unwrap();
        let src = without_tests(&raw);
        let lines: Vec<&str> = raw.lines().collect();
        let line_of = |offset: usize| src[..offset].matches('\n').count();
        for construct in CONSTRUCTS {
            for (start, _) in src.match_indices(construct) {
                let line = line_of(start);
                if lines[line].trim_start().starts_with("//") {
                    continue;
                }
                let open = start + construct.len() - usize::from(construct.ends_with('"'));
                let Some((lit_at, literal)) = first_literal(&src, open) else {
                    continue;
                };
                let lit_line = line_of(lit_at);
                if (line..=lit_line).any(|l| lines[l].trim_end().ends_with(MARKER)) {
                    continue;
                }
                if !has_advice(literal) && !REASON_LITERALS.contains(&(rel.as_str(), literal)) {
                    failing.push(format!("{rel}:{}: {literal}", lit_line + 1));
                }
            }
        }
    }
    failing.sort();
    failing.dedup();
    assert!(
        failing.is_empty(),
        "{} error literals have no `; <what to do>`:\n{}",
        failing.len(),
        failing.join("\n")
    );
}

#[test]
fn the_scan_reads_a_literal_after_a_construct() {
    let src = r#"bail!("no; do this"); x.context("only what"); Err(format!("{a}; ok {b}"))"#;
    let got: Vec<_> = ["bail!(", ".context(", "Err(format!("]
        .iter()
        .map(|c| {
            let at = src.find(c).unwrap() + c.len();
            has_advice(first_literal(src, at).unwrap().1)
        })
        .collect();
    assert_eq!(got, [true, false, true]);
    assert_eq!(first_literal("bail!(NOT_ON_WINDOWS)", 6), None);
    assert!(
        without_tests("a\n#[cfg(test)]\nmod t { bail!(\"x\") }\n")
            .trim()
            .eq("a")
    );
}
