//! The public documents: security policy, changelog, and the brief for the outside review.

use pqc_anything::config::is_date;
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
