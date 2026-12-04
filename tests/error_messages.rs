//! Decision 12 of Plan 8: every error text under `src/` says what was wrong, then `; `, then what
//! to do, as an instruction. A call that only wraps an inner error that already carries advice
//! ends a line of its call with `// error-advice: inner`.

use std::path::{Path, PathBuf};

/// The calls whose text can reach the user as an error.
const CONSTRUCTS: [&str; 10] = [
    "bail!(",
    "anyhow!(",
    ".context(",
    ".with_context(",
    "Err(format!(",
    "Err(\"",
    ".ok_or(",
    ".ok_or_else(",
    ".map_err(",
    "Error::new(",
];
const MARKER: &str = "// error-advice: inner";

/// The first word of the advice: what the user does.
const ACTIONS: [&str; 32] = [
    "add", "call", "check", "commit", "convert", "correct", "create", "decide", "declare", "drop",
    "edit", "fill", "fix", "follow", "give", "install", "leave", "list", "lower", "make", "name",
    "nest", "raise", "read", "remove", "rename", "replace", "run", "save", "start", "use", "write",
];
/// Advice that is not an instruction to the user but says who acts, or under which condition.
const OTHER_ADVICE: [&str; 7] = [
    "a human ",
    "if ",
    "probe sends none, so ",
    "send ",
    "set ",
    "this clone is shallow: fetch ",
    "this is a bug, report it ",
];
/// The calls whose string argument is not a message: a literal inside one is data.
const NOT_MESSAGES: [&str; 9] = [
    "contains(",
    "starts_with(",
    "ends_with(",
    "find(",
    "split(",
    "replace(",
    "strip_prefix(",
    "trim_matches(",
    "join(",
];

/// Texts that are not errors by themselves, named by file. They say why, not what to do: a
/// report shows them as reasons or notes, or a caller wraps them in an error with its own advice.
const REASONS: [(&str, &[&str]); 14] = [
    // The verdict's "approvals ignored" lines.
    (
        "src/gate/mod.rs",
        &[
            "not of the form NAME@COMMIT",
            "{name} is not an approver in {side}",
            "{commit} is not a commit id",
            "{commit} is not the last commit of the change ({last})",
        ],
    ),
    // Packet texts: `pcap` shows them as reasons; a damaged file gets the error's advice.
    (
        "src/pcap/file.rs",
        &["packet names an interface that was not described"],
    ),
    (
        "src/pcap/net.rs",
        &[
            "packet too short",
            "unknown IP version",
            "IPv4 header length below 20",
            "IPv4 total length below header length",
            "too many IPv6 extension headers",
            "TCP header cut short",
            "TCP data offset below 20",
            "TCP data offset past the IP length",
        ],
    ),
    // SSH reader texts: `pcap` session reasons; `probe --ssh` adds the advice.
    (
        "src/probe/ssh.rs",
        &[
            "the server does not speak SSH 2.0",
            "no identification line in the first 32 lines",
            "packet length {len} is outside 16 to 35000",
            "padding length {padding} does not fit packet length {len}",
            "the first packet is not SSH_MSG_KEXINIT",
            "a field runs past the end of the packet",
            "a length field is not four bytes",
            "an algorithm name is empty or not printable ASCII",
        ],
    ),
    // A note of the TLS dimension; the witness adds its own advice.
    ("src/probe/posture.rs", &["no handshake succeeded"]),
    // The cause inside "cannot connect: ...; check the host, the port and the network".
    ("src/probe/tls.rs", &["the name has no address"]),
    // Scan reasons: why a file or a finding is not assessed.
    (
        "src/scan/chooses_in.rs",
        &["nested too deep", "not parsed", "format not known"],
    ),
    ("src/scan/deps.rs", &["manifest not parsed"]),
    (
        "src/scan/k8s.rs",
        &["privateKey MLDSA: behind a feature gate, not in a released cert-manager"],
    ),
    (
        "src/scan/stack.rs",
        &["over the size cap", "not read", "binary file", "not parsed"],
    ),
    (
        "src/scan/terraform.rs",
        &[
            "{}: not a key spec the provider lists",
            "not a string literal",
        ],
    ),
    // Tree read texts: scan reasons; config, fix and gate add advice with `tree::read_error`.
    (
        "src/tree.rs",
        &[
            "not an entry of this tree",
            "entry cannot be read",
            "link leaves the root",
            "not a regular file",
            "link target is not a file",
            "must be a relative path inside the directory, without . or ..",
            "larger than the 1 MiB size cap: not read",
        ],
    ),
    // Certificate notes: a witness reading is `classical` with the note.
    (
        "src/witness/file.rs",
        &[
            "the certificate {e}",
            "the certificate does not parse as X.509",
            "the certificate names two different signature algorithms",
            "signature algorithm {oid} is not in the ontology",
            "a {name} signature cannot be verified by this tool",
            "the issuer certificate {e}",
            "the issuer certificate does not parse as X.509",
            "the issuer key is not {name}",
            "no {name} verifier in the crypto provider",
            "signature does not verify with the issuer's public key",
            "file is empty",
            "file has no certificate in PEM",
        ],
    ),
    // Why a configuration file was left alone; `setup` adds "edit it by hand to add".
    (
        "src/setup.rs",
        &[
            "the value that should hold `{k}` is not an object",
            "`{}` is not an object",
            "`{k}` is not a table",
            "the new text could not be made ({e})",
            "it does not parse as plain JSON, and setup does not edit comments or trailing commas ({e})",
            "it does not parse as TOML, line {}: {}",
            "it does not parse as TOML: {}",
        ],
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

/// The end (exclusive) of the string or char literal, or comment, that starts at `i`; `None`
/// when none starts there.
fn skip(b: &[u8], i: usize) -> Option<usize> {
    let end_of = |from: usize, close: &[u8]| {
        let mut j = from;
        while j < b.len() && !b[j..].starts_with(close) {
            j += if b[j] == b'\\' && close == b"\"" {
                2
            } else {
                1
            };
        }
        (j + close.len()).min(b.len())
    };
    match b[i] {
        b'"' => Some(end_of(i + 1, b"\"")),
        b'r' if b[i + 1..].starts_with(b"\"") || b[i + 1..].starts_with(b"#") => {
            let hashes = b[i + 1..].iter().take_while(|&&c| c == b'#').count();
            if b.get(i + 1 + hashes) != Some(&b'"') {
                return None;
            }
            let close: Vec<u8> = std::iter::once(b'"')
                .chain(std::iter::repeat_n(b'#', hashes))
                .collect();
            Some(end_of(i + 2 + hashes, &close))
        }
        b'/' if b.get(i + 1) == Some(&b'/') => Some(end_of(i, b"\n")),
        b'\'' if b.get(i + 2) == Some(&b'\'') => Some(i + 3),
        b'\'' if b.get(i + 1) == Some(&b'\\') => Some(end_of(i + 2, b"'")),
        _ => None,
    }
}

/// The text with each test-only item blanked out (`#[cfg(test)]`, `#[cfg(all(test, ...))]`),
/// newlines and byte offsets kept: test code is not what the user sees.
fn without_tests(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = b.to_vec();
    let mut i = 0;
    while i < b.len() {
        if let Some(end) = skip(b, i) {
            i = end;
            continue;
        }
        let test_attr = [&b"#[cfg(test)]"[..], b"#[cfg(all(test,"]
            .iter()
            .any(|a| b[i..].starts_with(a));
        if !test_attr {
            i += 1;
            continue;
        }
        let start = i;
        let mut depth = 0;
        let mut end = b.len();
        let mut j = i;
        while j < b.len() {
            if let Some(e) = skip(b, j) {
                j = e;
                continue;
            }
            match b[j] {
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = j + 1;
                        break;
                    }
                }
                b';' if depth == 0 => {
                    end = j + 1;
                    break;
                }
                _ => {}
            }
            j += 1;
        }
        for c in &mut out[start..end] {
            if *c != b'\n' {
                *c = b' ';
            }
        }
        i = end;
    }
    String::from_utf8(
        out.iter()
            .map(|&c| if c < 0x80 { c } else { b' ' })
            .collect(),
    )
    .unwrap()
}

/// The message literals inside the call that opens at `at` (just after its `(`), or with `closure`,
/// inside the closure that starts at `at` and ends at its `;`: each as `(byte offset, source
/// text)`. A literal without a space is a name, not a message, and a literal passed to a string
/// method is data.
fn messages(src: &str, at: usize, closure: bool) -> Vec<(usize, &str)> {
    let b = src.as_bytes();
    let mut depth = 1;
    let mut i = at;
    let mut out = Vec::new();
    while i < b.len() {
        if b[i] == b'"' || (b[i] == b'r' && matches!(b.get(i + 1), Some(b'"' | b'#'))) {
            let end = skip(b, i).unwrap_or(i + 1);
            let open = src[i..end].find('"').map_or(i, |q| i + q + 1);
            let text = &src[open..end.saturating_sub(1).max(open)];
            let data = NOT_MESSAGES.iter().any(|m| src[..i].ends_with(m));
            if text.contains(' ') && !data {
                out.push((i, text.trim_end_matches('#').trim_end_matches('"')));
            }
            i = end;
            continue;
        }
        if let Some(end) = skip(b, i) {
            i = end;
            continue;
        }
        match b[i] {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    break;
                }
            }
            b';' if closure && depth == 1 => break,
            _ => {}
        }
        i += 1;
    }
    out
}

/// The calls to check in `src`: each as `(start, where its text begins, closure)`. A closure
/// passed by name, as in `.map_err(cannot)`, is checked where the nearest `let cannot = |..|` before it defines it.
fn calls(src: &str) -> Vec<(usize, usize, bool)> {
    let mut out = Vec::new();
    for construct in CONSTRUCTS {
        for (start, _) in src.match_indices(construct) {
            let open = start + construct.len() - usize::from(construct.ends_with('"'));
            out.push((start, open, false));
        }
    }
    for (at, _) in src.match_indices(".map_err(") {
        let rest = &src[at + ".map_err(".len()..];
        let name: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        let let_at = (!name.is_empty() && rest[name.len()..].starts_with(')'))
            .then(|| src[..at].rfind(&format!("let {name} = |")))
            .flatten();
        if let Some(start) = let_at {
            out.push((start, start + format!("let {name} = ").len(), true));
        }
    }
    out.sort();
    out.dedup();
    out
}

/// The text of `const NAME: &str = "...";` in `src`, for advice that is a named constant.
fn constant<'a>(src: &'a str, name: &str) -> Option<&'a str> {
    let at = src.find(&format!("const {name}: &str"))?;
    let rest = &src[at..];
    let open = rest.find('"')? + 1;
    let close = rest[open..].find('"')?;
    Some(&rest[open..open + close])
}

/// The literal with each `{NAME}` of a `const NAME: &str` in `src` replaced by its text.
fn resolved(literal: &str, src: &str) -> String {
    let mut out = String::new();
    let mut rest = literal;
    while let Some(open) = rest.find('{') {
        let close = rest[open..].find('}').map_or(rest.len(), |c| open + c + 1);
        let name = &rest[open + 1..close.saturating_sub(1)];
        let text = name.chars().all(|c| c.is_ascii_uppercase() || c == '_') && !name.is_empty();
        out += &rest[..open];
        out += match constant(src, name) {
            Some(t) if text => t,
            _ => &rest[open..close],
        };
        rest = &rest[close..];
    }
    out + rest
}

/// The advice after the first `; `, when it is an instruction.
fn has_advice(literal: &str, src: &str) -> bool {
    let literal = resolved(literal, src);
    let Some((_, after)) = literal.split_once("; ") else {
        return false;
    };
    let first = after.split([' ', ',', '`']).next().unwrap_or("");
    ACTIONS.contains(&first) || OTHER_ADVICE.iter().any(|o| after.starts_with(o))
}

#[test]
fn every_error_text_says_what_to_do() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    files.sort();
    let mut failing = Vec::new();
    let mut reasons_seen = Vec::new();
    for file in &files {
        let rel = file.strip_prefix(root).unwrap().to_string_lossy();
        let rel = rel.replace('\\', "/");
        let raw = std::fs::read_to_string(file).unwrap();
        let src = without_tests(&raw);
        let lines: Vec<&str> = raw.lines().collect();
        let line_of = |offset: usize| src[..offset].matches('\n').count();
        for (start, open, closure) in calls(&src) {
            let line = line_of(start);
            for (lit_at, literal) in messages(&src, open, closure) {
                let lit_line = line_of(lit_at);
                if (line..=lit_line).any(|l| lines[l].trim_end().ends_with(MARKER)) {
                    continue;
                }
                let named = REASONS
                    .iter()
                    .any(|(f, l)| *f == rel && l.contains(&literal));
                if named {
                    reasons_seen.push((rel.clone(), literal.to_string()));
                    continue;
                }
                if !has_advice(literal, &src) {
                    failing.push(format!("{rel}:{}: {literal}", lit_line + 1));
                }
            }
        }
    }
    failing.sort();
    failing.dedup();
    assert!(
        failing.is_empty(),
        "{} error texts have no `; <what to do>`:\n{}",
        failing.len(),
        failing.join("\n")
    );
    let stale: Vec<_> = REASONS
        .iter()
        .flat_map(|(f, ls)| ls.iter().map(move |l| (*f, *l)))
        .filter(|(f, l)| !reasons_seen.iter().any(|(g, m)| g == f && m == l))
        .collect();
    assert!(
        stale.is_empty(),
        "named reasons no longer in src/: {stale:?}"
    );
}

#[test]
fn the_scan_reads_messages_and_advice() {
    let src = r#"bail!("no; do this"); x.context("only what"); Err(format!("{a}; check {b}"))"#;
    let got: Vec<_> = ["bail!(", ".context(", "Err(format!("]
        .iter()
        .map(|c| {
            let at = src.find(c).unwrap() + c.len();
            messages(src, at, false)
                .iter()
                .all(|(_, m)| has_advice(m, src))
        })
        .collect();
    assert_eq!(got, [false, false, true]);
    assert!(messages("bail!(NOT_ON_WINDOWS)", 6, false).is_empty());
    assert!(messages(r#"map_err(|e| err(f, "(file)", why))"#, 8, false).is_empty());
    assert!(
        messages(
            r#"map_err(|e| if m.contains("a b") { x } else { y })"#,
            8,
            false
        )
        .is_empty()
    );
    assert_eq!(
        messages(r#"ok_or("no word here")?"#, 6, false)[0].1,
        "no word here"
    );
    let named = "let cannot = |e| format!(\"no {e}\");\nx.map_err(cannot)?;";
    let (start, open, closure) = calls(named)[0];
    assert_eq!((start, closure), (0, true));
    assert_eq!(messages(named, open, true)[0].1, "no {e}");
    let n = "const N: &str = \"is gone; check the path\";";
    assert!(has_advice("the dir {N}", n));
    assert!(!has_advice("x; the commit cannot be exported here", n));
    let c = "const A: &str = \"run it\";\nbail!(\"x; {A}\")";
    assert!(has_advice("x; {A}", c));
    let t = "a\n#[cfg(all(test, unix))]\nmod t { bail!(\"}\") }\nb\n";
    assert_eq!(
        without_tests(t).split_whitespace().collect::<Vec<_>>(),
        ["a", "b"]
    );
}
