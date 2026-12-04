//! Every command that README.md shows is checked (decision 7 of Plan 8). Each shell block (see
//! below) follows a marker `<!-- readme-test: <class> [key=value ...] [flag ...] -->`:
//!
//! - `run`: each line runs with the built binary in a temporary directory, a copy of
//!   `tests/fixtures/<fixture>` when `fixture=` is given; it must exit with `exit=` (default 0).
//! - `output`: the `$ ` line runs as for `run`, and its stdout must equal the rest of the block;
//!   with `stderr=N` the last N lines are its stderr, compared on their own. Both after the
//!   replacements in `replace=`: `port`,
//!   `time` and `date`. `server=tls` starts a loopback TLS server and writes its CA as `ca.pem`;
//!   the flag `config` writes the nearest `yaml` block above as `.pqc-anything/config.yaml`.
//!   `8443` in the command and the config becomes the server's real port. `copy=<path>` copies
//!   one file of the repository to the same path in the temporary directory.
//! - `parse`: each line is parsed with `Cli::try_parse_from` and contacts nobody.
//! - `install`: the block is `INSTALL_COMMAND`.
//! - `external`: another tool's command, never run; its first word is `npx` or `claude`.
//!
//! Every run sets `HOME` and `XDG_CONFIG_HOME` to the temporary directory, so `setup --dry-run`
//! reads no real configuration, and on Unix an empty `PATH`. The checker refuses a `run` or
//! `output` block that runs anything but `pqc-anything`, runs `setup` without `--dry-run`, or
//! names a host other than loopback; a `parse` block may name only loopback or reserved names.
//!
//! Fences may be indented and use ``` or ~~~. A block is checked when its info string is a
//! shell (`bash`, `sh`, `console`, `shell`, `zsh`) or any line starts with `pqc-anything` or `$ `.
//! `yaml` blocks are configuration and are not checked.

mod support;

use clap::Parser;
use pqc_anything::cli::Cli;
use rcgen::PKCS_ECDSA_P256_SHA256;
use rustls::crypto::aws_lc_rs::kx_group;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use support::{ServerOpts, mask_time, pki, tls_server, write_ca};

/// Decision 6: the one documented install command.
const INSTALL_COMMAND: &str =
    "cargo install --locked --git https://github.com/TANTIRA/pqc-anything pqc-anything";

const CLASSES: [&str; 5] = ["run", "output", "parse", "install", "external"];

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn readme() -> String {
    std::fs::read_to_string(root().join("README.md")).unwrap()
}

#[derive(Debug, Default)]
struct Marker {
    class: String,
    keys: BTreeMap<String, String>,
    flags: Vec<String>,
}

#[derive(Debug)]
struct Block {
    /// The line of the opening fence, counted from 1.
    line: usize,
    marker: Marker,
    body: Vec<String>,
    /// The body of the nearest `yaml` block above this one.
    yaml_above: Option<String>,
}

fn parse_marker(line: &str) -> Option<Result<Marker, String>> {
    let inner = line
        .trim()
        .strip_prefix("<!-- readme-test:")?
        .strip_suffix("-->")?;
    let mut words = inner.split_whitespace();
    let mut m = Marker {
        class: words.next().unwrap_or("").to_string(),
        ..Marker::default()
    };
    if !CLASSES.contains(&m.class.as_str()) {
        return Some(Err(format!("unknown class {:?}", m.class)));
    }
    for w in words {
        match w.split_once('=') {
            Some((k @ ("exit" | "stderr"), v)) if v.parse::<u8>().is_err() => {
                return Some(Err(format!("{k}={v} is not a number")));
            }
            Some((k, v))
                if ["fixture", "copy", "exit", "replace", "server", "stderr"].contains(&k) =>
            {
                m.keys.insert(k.to_string(), v.to_string());
            }
            None if w == "config" => m.flags.push(w.to_string()),
            _ => return Some(Err(format!("unknown marker word {w:?}"))),
        }
    }
    Some(Ok(m))
}

/// The fenced blocks the test must check, each with its marker. A block without one is an error
/// that names its line.
fn blocks(text: &str) -> Result<Vec<Block>, String> {
    let lines: Vec<&str> = text.lines().collect();
    let (mut out, mut yaml_above, mut i) = (vec![], None, 0);
    while i < lines.len() {
        // A fence may be indented (inside a list item) and may use ``` or ~~~.
        let trimmed = lines[i].trim_start();
        let indent = lines[i].len() - trimmed.len();
        let Some(fence) = ["```", "~~~"].into_iter().find(|f| trimmed.starts_with(f)) else {
            i += 1;
            continue;
        };
        let info = trimmed[3..].trim().to_ascii_lowercase();
        let start = i;
        let end = (start + 1..lines.len())
            .find(|&j| lines[j].trim_start().starts_with(fence))
            .ok_or(format!("README.md:{}: a block that never ends", start + 1))?;
        let body: Vec<String> = lines[start + 1..end]
            .iter()
            .map(|l| match l.get(..indent) {
                Some(pad) if pad.trim().is_empty() => l[indent..].to_string(),
                _ => l.trim_start().to_string(),
            })
            .collect();
        i = end + 1;
        if info == "yaml" {
            yaml_above = Some(body.join("\n") + "\n");
            continue;
        }
        // Beyond decision 7's forms: any shell info string, and any block with a line that starts
        // like a command, so a block cannot escape the check by its info string.
        let shell = ["bash", "sh", "console", "shell", "zsh"].contains(&info.as_str())
            || body.iter().any(|l| {
                let l = l.trim_start();
                l.starts_with("pqc-anything") || l.starts_with("$ ")
            });
        if !shell {
            continue;
        }
        let above = lines[..start].iter().rev().find(|l| !l.trim().is_empty());
        let marker = match above.and_then(|l| parse_marker(l)) {
            Some(Ok(m)) => m,
            Some(Err(e)) => return Err(format!("README.md:{}: {e}", start + 1)),
            None => {
                return Err(format!(
                    "README.md:{}: a shell block without a `<!-- readme-test: <class> -->` marker; \
                     add one",
                    start + 1
                ));
            }
        };
        out.push(Block {
            line: start + 1,
            marker,
            body,
            yaml_above: yaml_above.clone(),
        });
    }
    Ok(out)
}

/// Splits a command line into words as a POSIX shell does for plain, '...' and "..." words.
fn words(line: &str) -> Vec<String> {
    let (mut out, mut cur, mut quote, mut any) = (vec![], String::new(), None, false);
    for c in line.chars() {
        match (quote, c) {
            (None, '\'' | '"') => {
                quote = Some(c);
                any = true;
            }
            (Some(q), c) if c == q => quote = None,
            (None, c) if c.is_whitespace() => {
                if any {
                    out.push(std::mem::take(&mut cur));
                    any = false;
                }
            }
            (_, c) => {
                cur.push(c);
                any = true;
            }
        }
    }
    if any {
        out.push(cur);
    }
    out
}

/// The hosts a command or a config names: `host:port` and `[v6]:port` words, and the
/// `address:` values of a config.
fn hosts(text: &str) -> Vec<String> {
    let mut out = vec![];
    for w in words(&text.replace("address:", " ")) {
        if w.starts_with('-') {
            continue;
        }
        let host = match w.strip_prefix('[') {
            Some(rest) => rest.split_once("]:").map(|(h, _)| h),
            None => w
                .rsplit_once(':')
                .filter(|(_, p)| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
                .map(|(h, _)| h),
        };
        if let Some(h) = host.filter(|h| !h.is_empty() && !h.contains('/')) {
            out.push(h.to_ascii_lowercase());
        }
    }
    out
}

fn loopback(host: &str) -> bool {
    ["localhost", "127.0.0.1", "::1"].contains(&host)
}

/// Names reserved for documentation (RFC 2606, RFC 6761, RFC 3849): they reach nobody real
/// when copied.
fn reserved(host: &str) -> bool {
    ["example.com", "example.test"].contains(&host)
        || [".example.com", ".test", ".example"]
            .iter()
            .any(|s| host.ends_with(s))
        || host.starts_with("2001:db8:")
}

/// What a `run` or `output` block may run: `pqc-anything` only, never `setup` without
/// `--dry-run`, and no host other than loopback (decision 7: the test contacts no real host).
fn safe_to_run(at: &str, command: &str) -> Result<(), String> {
    let w = words(command);
    match w.first().map(String::as_str) {
        Some("claude" | "npx") => {
            return Err(format!(
                "{at}: a block that runs must not run claude or npx: {command}"
            ));
        }
        Some("pqc-anything") => {}
        _ => {
            return Err(format!(
                "{at}: a block that runs must run pqc-anything: {command}"
            ));
        }
    }
    if w.get(1).map(String::as_str) == Some("setup") && !w.iter().any(|x| x == "--dry-run") {
        return Err(format!(
            "{at}: setup runs only with --dry-run here: {command}"
        ));
    }
    if let Some(h) = hosts(command).into_iter().find(|h| !loopback(h)) {
        return Err(format!(
            "{at}: a block that runs may contact only loopback, not {h}"
        ));
    }
    Ok(())
}

/// The checks that run no process: markers, `parse`, `install` and `external`, and the safety
/// of `run` and `output` blocks.
fn check_static(b: &Block) -> Result<(), String> {
    let at = format!("README.md:{}", b.line);
    let lines: Vec<&String> = b.body.iter().filter(|l| !l.trim().is_empty()).collect();
    if lines.is_empty() {
        return Err(format!("{at}: an empty block"));
    }
    match b.marker.class.as_str() {
        "parse" => {
            for l in lines {
                let w = words(l);
                if w.first().map(String::as_str) != Some("pqc-anything") {
                    return Err(format!(
                        "{at}: a parse line must start with pqc-anything: {l}"
                    ));
                }
                Cli::try_parse_from(&w).map_err(|e| format!("{at}: {l}: {e}"))?;
                if let Some(h) = hosts(l).into_iter().find(|h| !loopback(h) && !reserved(h)) {
                    return Err(format!(
                        "{at}: {h} is not a reserved name; use example.com or example.test"
                    ));
                }
            }
        }
        "install" => {
            if lines.len() != 1 || lines[0].trim() != INSTALL_COMMAND {
                return Err(format!(
                    "{at}: the install block is not the documented command {INSTALL_COMMAND}"
                ));
            }
        }
        "external" => {
            for l in lines {
                if !["npx", "claude"].contains(&words(l).first().map_or("", String::as_str)) {
                    return Err(format!(
                        "{at}: an external line must start with npx or claude: {l}"
                    ));
                }
            }
        }
        "run" => {
            for l in lines {
                safe_to_run(&at, l)?;
            }
        }
        "output" => {
            let Some(command) = lines[0].strip_prefix("$ ") else {
                return Err(format!(
                    "{at}: an output block starts with `$ pqc-anything`"
                ));
            };
            safe_to_run(&at, command)?;
            if b.marker.flags.iter().any(|f| f == "config")
                && let Some(h) = b
                    .yaml_above
                    .as_deref()
                    .map(hosts)
                    .unwrap_or_default()
                    .into_iter()
                    .find(|h| !loopback(h))
            {
                return Err(format!("{at}: the config may list only loopback, not {h}"));
            }
        }
        _ => unreachable!(),
    }
    Ok(())
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let target = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &target);
        } else {
            std::fs::copy(e.path(), &target).unwrap();
        }
    }
}

/// Every `YYYY-MM-DD` becomes `D`.
fn mask_date(s: &str) -> String {
    let b = s.as_bytes();
    let is_date = |w: &[u8]| {
        w.len() >= 10
            && w[..10].iter().enumerate().all(|(i, c)| {
                if i == 4 || i == 7 {
                    *c == b'-'
                } else {
                    c.is_ascii_digit()
                }
            })
    };
    let (mut out, mut i) = (Vec::new(), 0);
    while i < b.len() {
        if is_date(&b[i..]) {
            out.push(b'D');
            i += 10;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

/// Line ends and path separators as on Linux, then the marker's replacements.
fn normalise(s: &str, replace: &[&str], port: Option<u16>) -> String {
    let mut s = s.replace("\r\n", "\n").replace('\\', "/");
    if let (true, Some(p)) = (replace.contains(&"port"), port) {
        s = s.replace(&format!(":{p}"), ":8443");
    }
    if replace.contains(&"time") {
        s = mask_time(&s);
    }
    if replace.contains(&"date") {
        s = mask_date(&s);
    }
    s
}

/// Runs a `run` or `output` block.
fn check_running(b: &Block) -> Result<(), String> {
    let at = format!("README.md:{}", b.line);
    let m = &b.marker;
    let td = tempfile::tempdir().unwrap();
    let dir = td.path().join("work");
    match m.keys.get("fixture") {
        Some(f) => copy_dir(&root().join("tests/fixtures").join(f), &dir),
        None => std::fs::create_dir_all(&dir).unwrap(),
    }
    if let Some(rel) = m.keys.get("copy") {
        let to = dir.join(rel);
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        std::fs::copy(root().join(rel), to).unwrap();
    }
    let port = match m.keys.get("server").map(String::as_str) {
        None => None,
        Some("tls") => {
            let p = pki(&PKCS_ECDSA_P256_SHA256, &PKCS_ECDSA_P256_SHA256);
            let addr = tls_server(
                vec![kx_group::X25519MLKEM768, kx_group::X25519],
                &p,
                ServerOpts::default(),
            );
            write_ca(&dir, &p);
            Some(addr.port())
        }
        Some(s) => return Err(format!("{at}: unknown server {s}")),
    };
    let with_port = |s: &str| match port {
        Some(p) => s.replace("8443", &p.to_string()),
        None => s.to_string(),
    };
    if m.flags.iter().any(|f| f == "config") {
        let yaml = b
            .yaml_above
            .as_ref()
            .ok_or(format!("{at}: `config` but no yaml block above"))?;
        std::fs::create_dir_all(dir.join(".pqc-anything")).unwrap();
        std::fs::write(dir.join(".pqc-anything/config.yaml"), with_port(yaml)).unwrap();
    }
    let run = |line: &str| {
        let w = words(&with_port(line));
        let mut c = Command::new(env!("CARGO_BIN_EXE_pqc-anything"));
        c.args(&w[1..])
            .current_dir(&dir)
            .env("HOME", td.path())
            .env("XDG_CONFIG_HOME", td.path().join(".config"));
        // Nothing the binary could start (`claude`, `git`) is found. Windows keeps its PATH,
        // which its system libraries need.
        #[cfg(unix)]
        c.env("PATH", "");
        c.output().unwrap()
    };
    let want_exit: i32 = m.keys.get("exit").map_or(0, |e| e.parse().unwrap_or(-1));
    let lines: Vec<&String> = b.body.iter().filter(|l| !l.trim().is_empty()).collect();
    if m.class == "run" {
        for l in lines {
            let o = run(l);
            if o.status.code() != Some(want_exit) {
                return Err(format!(
                    "{at}: {l} exited with {:?}, not {want_exit}: {}",
                    o.status.code(),
                    String::from_utf8_lossy(&o.stderr)
                ));
            }
        }
        return Ok(());
    }
    let command = &b.body[0]["$ ".len()..];
    let o = run(command);
    if o.status.code() != Some(want_exit) {
        return Err(format!(
            "{at}: {command} exited with {:?}, not {want_exit}: {}",
            o.status.code(),
            String::from_utf8_lossy(&o.stderr)
        ));
    }
    let replace: Vec<&str> = m
        .keys
        .get("replace")
        .map_or(vec![], |r| r.split(',').collect());
    // `stderr=N`: the last N lines of the block are stderr, the lines before them stdout. Without
    // it, stderr is not compared. Each stream is compared on its own.
    let n: usize = m.keys.get("stderr").map_or(0, |n| n.parse().unwrap_or(0));
    let shown = &b.body[1..];
    if n > shown.len() {
        return Err(format!(
            "{at}: stderr={n} but the block shows {} lines",
            shown.len()
        ));
    }
    let (want_out, want_err) = shown.split_at(shown.len() - n);
    let joined = |l: &[String]| l.iter().map(|x| x.clone() + "\n").collect::<String>();
    let mut pairs = vec![("stdout", &o.stdout, joined(want_out))];
    if n > 0 {
        pairs.push(("stderr", &o.stderr, joined(want_err)));
    }
    for (stream, got, want) in pairs {
        let got = String::from_utf8_lossy(got);
        if normalise(&got, &replace, port) != normalise(&want, &replace, None) {
            // Shown with only the port put back, so that it can go into README.md as it is.
            let shown = normalise(&got, &["port"], port);
            return Err(format!(
                "{at}: the {stream} of {command} is not what README.md shows\n--- README.md\n{want}--- the tool\n{shown}"
            ));
        }
    }
    Ok(())
}

/// Checks every block of `text`: first the markers and the checks that run nothing, then the
/// blocks that run. Returns the number of blocks of each class.
fn check(text: &str) -> Result<BTreeMap<String, usize>, String> {
    let bs = blocks(text)?;
    for b in &bs {
        check_static(b)?;
    }
    let mut counts = BTreeMap::new();
    for b in &bs {
        if ["run", "output"].contains(&b.marker.class.as_str()) {
            check_running(b)?;
        }
        *counts.entry(b.marker.class.clone()).or_insert(0) += 1;
    }
    Ok(counts)
}

#[test]
fn every_command_in_the_readme_runs() {
    let counts = check(&readme()).unwrap_or_else(|e| panic!("{e}"));
    eprintln!("README blocks by class: {counts:?}");
    for class in CLASSES {
        assert!(
            counts.get(class).is_some_and(|n| *n > 0),
            "no {class} block: {counts:?}"
        );
    }
}

#[test]
fn an_unmarked_block_fails() {
    let text = readme();
    let fence = blocks(&text)
        .unwrap()
        .into_iter()
        .find(|b| b.marker.class == "output")
        .expect("an output block")
        .line;
    let mut lines: Vec<&str> = text.lines().collect();
    let marker = (0..fence - 1)
        .rev()
        .find(|&i| !lines[i].trim().is_empty())
        .unwrap();
    lines.remove(marker);
    let copy = lines.join("\n");
    let err = check(&copy).expect_err("a block without a marker passed");
    // The fence moved up one line with the marker gone.
    assert!(
        err.starts_with(&format!("README.md:{}: ", fence - 1)),
        "{err}"
    );
    assert!(err.contains("without a `<!-- readme-test"), "{err}");
}

#[test]
fn a_renamed_flag_fails() {
    let text = readme();
    let parse_with_jobs = blocks(&text)
        .unwrap()
        .into_iter()
        .any(|b| b.marker.class == "parse" && b.body.iter().any(|l| l.contains("--jobs ")));
    assert!(parse_with_jobs, "no parse block uses --jobs");
    let err = check(&text.replace("--jobs ", "--jobz ")).expect_err("--jobz passed");
    assert!(err.contains("--jobz"), "{err}");
}

#[test]
fn a_marked_block_must_fit_its_class() {
    let block = |marker: &str, body: &str| format!("{marker}\n\n```bash\n{body}\n```\n");
    let cases = [
        block("<!-- readme-test: parse -->", "pqc-anything probe --nope"),
        block("<!-- readme-test: parse -->", "curl https://example.com"),
        block(
            "<!-- readme-test: install -->",
            "cargo install pqc-anything",
        ),
        block("<!-- readme-test: external -->", "pqc-anything scan ."),
        block("<!-- readme-test: shell -->", "pqc-anything scan ."),
        block("<!-- readme-test: run fast -->", "pqc-anything scan ."),
        block("<!-- not a marker -->", "pqc-anything scan ."),
        "```\n$ pqc-anything scan .\n```\n".to_string(),
        "- a list item:\n\n  ```bash\n  pqc-anything scan .\n  ```\n".to_string(),
        "~~~\npqc-anything scan .\n~~~\n".to_string(),
        "```text\nsome words\npqc-anything scan .\n```\n".to_string(),
        block("<!-- readme-test: run exit=x -->", "pqc-anything scan ."),
        block(
            "<!-- readme-test: output stderr=x -->",
            "$ pqc-anything scan .",
        ),
    ];
    for c in cases {
        assert!(check(&c).is_err(), "passed: {c}");
    }
    let ok = block(
        "<!-- readme-test: parse -->",
        "pqc-anything probe '[2001:db8::1]:8443'",
    );
    assert_eq!(check(&ok).unwrap()["parse"], 1);
    assert!(
        check("```yaml\na: 1\n```\n```\nplain text\n```\n")
            .unwrap()
            .is_empty()
    );
    assert_eq!(words(r#"a 'b c' "d" e''"#), ["a", "b c", "d", "e"]);
    assert_eq!(mask_date("as of 2026-12-04, 2026-1-2"), "as of D, 2026-1-2");
}

#[test]
fn the_install_command_is_the_one_ci_runs() {
    let text = readme();
    let installs: Vec<Block> = blocks(&text)
        .unwrap()
        .into_iter()
        .filter(|b| b.marker.class == "install")
        .collect();
    assert!(!installs.is_empty(), "the README shows no install command");
    for b in &installs {
        check_static(b).unwrap_or_else(|e| panic!("{e}"));
    }
    let ci: serde_yaml_ng::Value = serde_yaml_ng::from_str(
        &std::fs::read_to_string(root().join(".github/workflows/ci.yml")).unwrap(),
    )
    .unwrap();
    let local = INSTALL_COMMAND.replace(
        "--git https://github.com/TANTIRA/pqc-anything pqc-anything",
        "--path .",
    );
    assert_eq!(local, "cargo install --locked --path .");
    for job in ["install", "demo"] {
        let runs: Vec<&str> = ci["jobs"][job]["steps"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|s| s["run"].as_str())
            .collect();
        assert!(
            runs.contains(&local.as_str()),
            "{job} does not run {local}: {runs:?}"
        );
    }
}

/// The fence line of the first block whose body has `needle`.
fn fence_of(text: &str, needle: &str) -> usize {
    blocks(text)
        .unwrap()
        .into_iter()
        .find(|b| b.body.iter().any(|l| l.contains(needle)))
        .unwrap_or_else(|| panic!("no block has {needle}"))
        .line
}

/// `changed` must fail at the fence of the block that holds `needle` in `changed`.
fn refused(changed: &str, needle: &str, why: &str) {
    let line = fence_of(changed, needle);
    let err = check(changed).expect_err("the changed README passed");
    assert!(err.starts_with(&format!("README.md:{line}: ")), "{err}");
    assert!(err.contains(why), "{err}");
}

#[test]
fn setup_without_dry_run_is_refused() {
    let changed = readme().replace(
        "pqc-anything setup cursor --dry-run",
        "pqc-anything setup cursor",
    );
    refused(&changed, "pqc-anything setup cursor", "only with --dry-run");
}

#[test]
fn a_run_block_with_npx_is_refused() {
    let text = readme();
    let at = text.find("npx skills add").unwrap();
    let marker = text[..at].rfind("<!-- readme-test: external -->").unwrap();
    let mut changed = text.clone();
    changed.replace_range(
        marker..marker + "<!-- readme-test: external -->".len(),
        "<!-- readme-test: run -->",
    );
    refused(&changed, "npx skills add", "must not run claude or npx");
}

#[test]
fn a_run_block_with_a_real_host_is_refused() {
    let text = readme();
    let at = text.find("pqc-anything probe example.com:443").unwrap();
    let marker = text[..at].rfind("<!-- readme-test: parse -->").unwrap();
    let mut changed = text.clone();
    changed.replace_range(
        marker..marker + "<!-- readme-test: parse -->".len(),
        "<!-- readme-test: run -->",
    );
    refused(
        &changed,
        "probe example.com:443",
        "only loopback, not example.com",
    );
}

#[test]
fn a_parse_block_with_an_unreserved_host_is_refused() {
    let changed = readme().replace(
        "pqc-anything probe example.com:443",
        "pqc-anything probe github.com:443",
    );
    refused(
        &changed,
        "probe github.com:443",
        "github.com is not a reserved name",
    );
}

#[test]
fn a_config_with_a_real_host_is_refused() {
    let changed = readme().replace(
        "      - address: \"127.0.0.1:8443\"",
        "      - address: \"github.com:443\"",
    );
    refused(
        &changed,
        "$ pqc-anything probe --expect",
        "only loopback, not github.com",
    );
}

#[test]
fn a_message_on_the_wrong_stream_fails() {
    // The README shows four stderr lines after the diff; claim five, so the last diff line is
    // expected on stderr.
    let changed = readme().replace("stderr=4 -->", "stderr=5 -->");
    let err = check(&changed).expect_err("a line on the wrong stream passed");
    assert!(err.contains("the stdout of pqc-anything fix"), "{err}");
}

#[test]
fn the_release_targets_are_the_ones_release_yml_builds() {
    let release: serde_yaml_ng::Value = serde_yaml_ng::from_str(
        &std::fs::read_to_string(root().join(".github/workflows/release.yml")).unwrap(),
    )
    .unwrap();
    let built: Vec<&str> = release["jobs"]["build"]["strategy"]["matrix"]["include"]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|e| e["target"].as_str().unwrap())
        .collect();
    let text = readme();
    let section = text
        .split("\n## Download a release\n")
        .nth(1)
        .and_then(|s| s.split("\n## ").next())
        .expect("a Download a release section");
    // The first column of the table: "| `<target>` | <platform> |".
    let listed: Vec<&str> = section
        .lines()
        .filter_map(|l| l.strip_prefix("| `"))
        .filter_map(|l| l.split_once('`').map(|(t, _)| t))
        .collect();
    assert!(built.len() >= 3, "{built:?}");
    assert_eq!(
        listed, built,
        "README.md lists other release targets than release.yml"
    );
}
