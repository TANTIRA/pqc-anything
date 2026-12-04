//! Decision 12 of Plan 8: one bad invocation per command. Each exits 3 and prints one line
//! `error: <what was wrong>; <what to do>`. `pcap` and `gate` print a report on stdout that
//! carries the error (the pcap report's error line, the verdict's E1 line), so those rows read
//! stdout.

mod support;

use std::path::Path;
use std::process::Command;
use support::repo::Repo;

enum Out {
    Stderr,
    /// The stdout line that holds this text.
    StdoutLine(&'static str),
}

fn run(dir: &Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_pqc-anything"))
        .args(args)
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap()
}

/// The text after the first `; `, or `None` when there is none or it is empty.
fn advice(line: &str) -> Option<&str> {
    line.split_once("; ")
        .map(|(_, a)| a.trim())
        .filter(|a| !a.is_empty())
}

/// `None` when the row holds, else what is wrong with it.
fn check(name: &str, dir: &Path, args: &[&str], out: Out) -> Option<String> {
    let o = run(dir, args);
    let (stdout, stderr) = (
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr),
    );
    if o.status.code() != Some(3) {
        return Some(format!(
            "{name}: exit {:?}: {stdout}{stderr}",
            o.status.code()
        ));
    }
    let line = match out {
        Out::Stderr => {
            let lines: Vec<&str> = stderr.lines().collect();
            if lines.len() != 1 || !lines[0].starts_with("error: ") {
                return Some(format!("{name}: not one `error: ` line: {stderr}"));
            }
            lines[0].to_string()
        }
        Out::StdoutLine(holds) => match stdout.lines().find(|l| l.contains(holds)) {
            Some(l) => l.to_string(),
            None => return Some(format!("{name}: no line with {holds:?}: {stdout}")),
        },
    };
    advice(&line)
        .is_none()
        .then(|| format!("{name}: no `; <what to do>`: {line}"))
}

#[test]
fn every_command_says_what_was_wrong_and_what_to_do() {
    let empty = tempfile::tempdir().unwrap();
    let e = empty.path();
    std::fs::write(e.join("README.md"), "# not a capture\n").unwrap();

    let bad_config = tempfile::tempdir().unwrap();
    let c = bad_config.path().join(".pqc-anything");
    std::fs::create_dir_all(c.join("rules")).unwrap();
    std::fs::write(c.join("config.yaml"), "colour: blue\n").unwrap();

    let dup_rule = tempfile::tempdir().unwrap();
    let r = dup_rule.path().join(".pqc-anything/rules");
    std::fs::create_dir_all(&r).unwrap();
    std::fs::write(
        r.join("mine.yaml"),
        "rules:\n  - {id: go-rsa, kind: legacy-use, algorithm: RSA, primitive: public-key-encryption, lang: go, symbols: [\"x.Y\"]}\n",
    )
    .unwrap();

    let repo = Repo::new();
    repo.write("main.go", "package main\n");
    repo.commit("one");
    let g = repo.dir.path();

    let mut failing = Vec::new();
    failing.extend(check(
        "scan, missing path",
        e,
        &["scan", "/no/such/dir"],
        Out::Stderr,
    ));
    failing.extend(check(
        "scan, bad date",
        e,
        &["scan", "--as-of", "2026-13-01"],
        Out::Stderr,
    ));
    failing.extend(check(
        "scan, CBOM inside the tree",
        e,
        &["scan", ".", "--cbom", "./inside.json"],
        Out::Stderr,
    ));
    failing.extend(check(
        "scan, unknown config key",
        bad_config.path(),
        &["scan", "."],
        Out::Stderr,
    ));
    failing.extend(check(
        "scan, duplicate rule id",
        dup_rule.path(),
        &["scan", "."],
        Out::Stderr,
    ));
    failing.extend(check(
        "probe, a range",
        e,
        &["probe", "10.0.0.0/8:443"],
        Out::Stderr,
    ));
    failing.extend(check(
        "probe, --expect with --ssh",
        e,
        &["probe", "--ssh", "--expect", "host:22"],
        Out::Stderr,
    ));
    failing.extend(check("probe, no endpoint", e, &["probe"], Out::Stderr));
    // A port just freed on loopback: nothing listens there.
    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .unwrap()
        .to_string();
    failing.extend(check(
        "probe --ssh, closed port",
        e,
        &["probe", "--ssh", &closed],
        Out::StdoutLine("error: "),
    ));
    failing.extend(check(
        "pcap, missing file",
        e,
        &["pcap", "/no/such/file"],
        Out::Stderr,
    ));
    failing.extend(check(
        "pcap, not a capture",
        e,
        &["pcap", "README.md"],
        Out::StdoutLine("error: "),
    ));
    failing.extend(check(
        "check, unknown id",
        g,
        &["check", "no-such-id"],
        Out::Stderr,
    ));
    failing.extend(check(
        "plan, unknown id",
        g,
        &["plan", "no-such-id"],
        Out::Stderr,
    ));
    failing.extend(check(
        "fix, unknown id",
        g,
        &["fix", "no-such-id"],
        Out::Stderr,
    ));
    failing.extend(check(
        "gate, unknown base",
        g,
        &["gate", "--base", "no-such-rev"],
        Out::StdoutLine("E1 "),
    ));
    failing.extend(check(
        "mcp, missing root",
        e,
        &["mcp", "--root", "/no/such/dir"],
        Out::Stderr,
    ));
    assert!(failing.is_empty(), "{}", failing.join("\n"));
}
