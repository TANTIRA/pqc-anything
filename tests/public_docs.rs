//! The public documents: security policy, changelog, and the brief for the outside review.

use pqc_anything::config::is_date;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(root().join(rel)).unwrap_or_else(|e| panic!("cannot read {rel}: {e}"))
}

/// `## [Unreleased]`, or `## [<x.y.z>] - <YYYY-MM-DD>`: the form the release workflow reads.
fn heading_ok(line: &str) -> bool {
    let Some(rest) = line.strip_prefix("## [") else {
        return false;
    };
    let Some((name, tail)) = rest.split_once(']') else {
        return false;
    };
    if name == "Unreleased" {
        return tail.is_empty();
    }
    let Some(date) = tail.strip_prefix(" - ") else {
        return false;
    };
    let parts: Vec<&str> = name.split('.').collect();
    let numeric = |p: &&str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
    parts.len() == 3 && parts.iter().all(numeric) && is_date(date)
}

#[test]
fn the_heading_format_is_checked_strictly() {
    assert!(heading_ok("## [Unreleased]"));
    assert!(heading_ok("## [0.1.0] - 2026-12-05"));
    assert!(!heading_ok("## [0.1.0] 2026-12-05"));
    assert!(!heading_ok("## [0.1.0] - 2026-13-05"));
    assert!(!heading_ok("## [v0.1.0] - 2026-12-05"));
    assert!(!heading_ok("## [0.1] - 2026-12-05"));
    assert!(!heading_ok("## 0.1.0 - 2026-12-05"));
    assert!(!heading_ok("## [Unreleased] - 2026-12-05"));
}

#[test]
fn security_md_says_how_to_report_and_what_is_in_scope() {
    let s = read("SECURITY.md");
    assert!(
        s.contains("private vulnerability reporting"),
        "reporting path"
    );
    assert!(s.contains("Report a vulnerability"), "the button to press");
    assert!(s.contains("7 days"), "a response time");
    assert!(s.contains("## Supported versions"), "supported versions");
    assert!(s.contains("latest release"), "which version is supported");
    assert!(s.contains("`gate`"), "gate is in scope");
    assert!(
        !s.contains('@'),
        "no email address and no handle in a public policy"
    );
}

#[test]
fn changelog_follows_keep_a_changelog() {
    let c = read("CHANGELOG.md");
    assert!(
        c.contains("keepachangelog.com"),
        "names the layout it follows"
    );
    let headings: Vec<&str> = c.lines().filter(|l| l.starts_with("## ")).collect();
    assert_eq!(headings.first(), Some(&"## [Unreleased]"));
    for h in &headings {
        assert!(heading_ok(h), "release heading is not in the format: {h}");
    }
    assert!(c.contains("### Added"), "an Added list under Unreleased");
}

#[test]
fn the_review_brief_has_what_a_reviewer_needs() {
    let b = read("docs/review/cheat-the-gate.md");
    assert!(b.contains("allow"), "the goal is an allow verdict");
    assert!(
        b.contains("mvp-design.md"),
        "links the adversarial fixture list"
    );
    assert!(b.contains("plan5-gate.md"), "links the fixture map");
    assert!(b.contains("SECURITY.md"), "says how to report");
    assert!(b.contains("## Rules"), "the rules of the review");
    assert!(b.contains("## In scope") && b.contains("## Out of scope"));
    // The spec link must resolve: it is in this repository.
    assert!(
        root()
            .join("docs/superpowers/specs/2026-12-03-pqc-anything-mvp-design.md")
            .exists()
    );
}

#[test]
fn the_readme_and_contributing_point_to_the_documents() {
    let readme = read("README.md");
    for link in [
        "(SECURITY.md)",
        "(CHANGELOG.md)",
        "(docs/review/cheat-the-gate.md)",
    ] {
        assert!(readme.contains(link), "README does not link {link}");
    }
    assert!(read("CONTRIBUTING.md").contains("CHANGELOG.md"));
    for rel in [
        "SECURITY.md",
        "CHANGELOG.md",
        "docs/review/cheat-the-gate.md",
    ] {
        assert!(Path::new(&root().join(rel)).exists(), "{rel} is missing");
    }
}

/// The targets in a document that point into the repository: Markdown `](target)` links and the
/// values of HTML `src` and `srcset` attributes.
fn relative_links(text: &str) -> Vec<&str> {
    let markdown = text
        .split("](")
        .skip(1)
        .filter_map(|rest| rest.split_once(')').map(|(t, _)| t));
    let html = [" src=\"", "srcset=\""]
        .into_iter()
        .flat_map(|attr| text.split(attr).skip(1))
        .filter_map(|rest| rest.split_once('"').map(|(t, _)| t));
    markdown
        .chain(html)
        .map(|t| t.split('#').next().unwrap_or(t))
        .filter(|t| !t.is_empty() && !t.contains("://") && !t.starts_with("mailto:"))
        .collect()
}

/// The links of `text`, a document at `doc`, that do not resolve to a tracked file.
fn dead_links(doc: &str, text: &str, tracked: &HashSet<String>) -> Vec<String> {
    let dir = Path::new(doc).parent().unwrap_or(Path::new(""));
    let mut dead = vec![];
    for target in relative_links(text) {
        let mut parts: Vec<&str> = dir.iter().filter_map(|c| c.to_str()).collect();
        for part in target.split('/') {
            match part {
                "." => {}
                ".." => {
                    parts.pop();
                }
                p => parts.push(p),
            }
        }
        if !tracked.contains(&parts.join("/")) {
            dead.push(target.to_string());
        }
    }
    dead
}

#[test]
fn every_relative_link_in_the_public_documents_is_a_tracked_file() {
    let out = std::process::Command::new("git")
        .args(["ls-files"])
        .current_dir(root())
        .output()
        .expect("git runs");
    assert!(out.status.success(), "git ls-files failed");
    let tracked: HashSet<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_string)
        .collect();
    let docs: Vec<&String> = tracked
        .iter()
        .filter(|p| {
            p.ends_with(".md")
                && (!p.contains('/')
                    || p.starts_with("docs/review/")
                    || *p == "docs/json-output.md")
        })
        .collect();
    assert!(docs.len() >= 6, "the documents were not found: {docs:?}");
    for doc in docs {
        let dead = dead_links(doc, &read(doc), &tracked);
        assert!(
            dead.is_empty(),
            "{doc} has links to no tracked file: {dead:?}"
        );
    }
}

#[test]
fn a_dead_link_is_reported() {
    let tracked: HashSet<String> = ["docs/a.md", "assets/logo.png", "README.md"]
        .map(String::from)
        .into();
    let text = "[ok](a.md#top) [dead](gone.md) <img src=\"../assets/logo.png\"> \
                <img srcset=\"../assets/missing.png\"> [up](../README.md)";
    assert_eq!(
        dead_links("docs/b.md", text, &tracked),
        ["gone.md", "../assets/missing.png"]
    );
}

#[test]
fn links_are_read_without_their_anchor_and_without_web_addresses() {
    let text = "[a](docs/x.md#top) [b](https://example.com/y) [c](#here) [d](mailto:a@b.c)";
    assert_eq!(relative_links(text), ["docs/x.md"]);
}

/// The labels of TANTIRA/pqc-anything: GitHub's defaults and the ones created on 2026-12-04.
const LABELS: [&str; 18] = [
    "bug",
    "documentation",
    "duplicate",
    "enhancement",
    "good first issue",
    "help wanted",
    "invalid",
    "question",
    "wontfix",
    "scan-rule",
    "codemod",
    "ontology",
    "gate",
    "mcp",
    "security",
    "tests",
    "performance",
    "ci",
];

fn yaml(rel: &str) -> serde_yaml_ng::Value {
    serde_yaml_ng::from_str(&read(rel)).unwrap_or_else(|e| panic!("{rel} is not YAML: {e}"))
}

#[test]
fn the_pull_request_template_asks_what_was_verified() {
    let t = read(".github/pull_request_template.md");
    for h in [
        "## What and why",
        "## Verified",
        "## Not verified",
        "## Checklist",
    ] {
        assert!(t.lines().any(|l| l == h), "no heading {h}");
    }
    let checklist = t.split("## Checklist").nth(1).unwrap();
    for item in [
        "cargo fmt --check",
        "cargo clippy --all-targets -- -D warnings",
        "cargo test",
        "fails without",
        "CHANGELOG.md",
        "Unreleased",
    ] {
        assert!(
            checklist
                .lines()
                .any(|l| l.starts_with("- [ ] ") && l.contains(item)),
            "no checklist item for {item}"
        );
    }
}

/// The body item of an issue form with this `id`.
fn form_item<'a>(form: &'a serde_yaml_ng::Value, id: &str) -> &'a serde_yaml_ng::Value {
    form["body"]
        .as_sequence()
        .expect("a body list")
        .iter()
        .find(|i| i["id"].as_str() == Some(id))
        .unwrap_or_else(|| panic!("no item {id}"))
}

#[test]
fn the_bug_form_requires_a_reproduction_and_warns_about_secrets() {
    let f = yaml(".github/ISSUE_TEMPLATE/bug_report.yml");
    assert!(f["name"].as_str().is_some() && f["description"].as_str().is_some());
    assert_eq!(f["labels"][0].as_str(), Some("bug"));
    for id in ["what-happened", "reproduce", "version", "command"] {
        assert_eq!(
            form_item(&f, id)["validations"]["required"].as_bool(),
            Some(true),
            "{id} is not required"
        );
    }
    assert!(
        form_item(&f, "version")["attributes"]["label"]
            .as_str()
            .unwrap()
            .contains("pqc-anything --version")
    );
    let text = read(".github/ISSUE_TEMPLATE/bug_report.yml");
    for w in ["private key", "token", "private code", "SECURITY.md"] {
        assert!(text.contains(w), "the warning does not name {w}");
    }
}

#[test]
fn the_feature_form_and_the_chooser_parse() {
    let f = yaml(".github/ISSUE_TEMPLATE/feature_request.yml");
    assert!(f["name"].as_str().is_some() && f["description"].as_str().is_some());
    assert!(!f["body"].as_sequence().unwrap().is_empty());
    for l in f["labels"].as_sequence().unwrap() {
        assert!(LABELS.contains(&l.as_str().unwrap()));
    }
    let c = yaml(".github/ISSUE_TEMPLATE/config.yml");
    let urls: Vec<&str> = c["contact_links"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(|l| l["url"].as_str())
        .collect();
    assert!(
        urls.contains(&"https://github.com/TANTIRA/pqc-anything/security/advisories/new"),
        "{urls:?}"
    );
}

/// The text of `## `/`### ` section `heading` of a Markdown document, up to the next heading.
fn section<'a>(doc: &'a str, heading: &str) -> &'a str {
    let start = doc
        .find(&format!("\n{heading}\n"))
        .unwrap_or_else(|| panic!("no heading {heading}"));
    let body = &doc[start + heading.len() + 2..];
    let end = body.find("\n#").unwrap_or(body.len());
    &body[..end]
}

/// The labels a text names, written as "label `name`".
fn labels_named(text: &str) -> Vec<&str> {
    text.split("label `")
        .skip(1)
        .filter_map(|r| r.split_once('`').map(|(l, _)| l))
        .collect()
}

#[test]
fn contributing_has_a_section_for_each_small_change() {
    let c = read("CONTRIBUTING.md");
    for (h, label) in [
        ("### Add a scan rule", "scan-rule"),
        ("### Add an ontology entry", "ontology"),
        ("### Add a codemod", "codemod"),
        ("### Add a language", "scan-rule"),
        ("### Report a wrong finding", "bug"),
    ] {
        let s = section(&c, h);
        assert_eq!(labels_named(s).first(), Some(&label), "{h}: its label");
        // Each section names the file its test goes in, and the file exists.
        let files: Vec<&str> = s
            .split('`')
            .filter(|w| w.ends_with(".rs") && !w.contains('<') && !w.contains(' '))
            .collect();
        assert!(!files.is_empty(), "{h}: names no test file");
        for f in files {
            assert!(root().join(f).exists(), "{h}: {f} does not exist");
        }
    }
    assert!(section(&c, "### Add an ontology entry").contains("source"));
    let all = labels_named(&c);
    assert!(all.len() >= 7, "{all:?}");
    for l in all {
        assert!(
            LABELS.contains(&l),
            "CONTRIBUTING.md names a label the repository lacks: {l}"
        );
    }
}

#[test]
fn contributing_says_how_a_release_is_made() {
    let c = read("CONTRIBUTING.md");
    let r = section(&c, "## Releases");
    for fact in [
        "`v*` tag",
        "organization admin",
        "Re-run failed jobs",
        "Re-run all jobs",
        "crates.io",
        "git checkout",
    ] {
        assert!(r.contains(fact), "Releases does not say {fact}");
    }
}

#[test]
fn a_section_ends_at_the_next_heading() {
    let doc = "# T\n\n## A\none\n### B\ntwo label `x` and label `y`\n## C\n";
    assert_eq!(section(doc, "## A"), "one");
    assert_eq!(labels_named(section(doc, "### B")), ["x", "y"]);
}
