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
