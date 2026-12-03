//! The code-scanning workflow of decision 9 of Plan 4.

use serde_yaml_ng::Value;

fn workflow() -> Value {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/.github/workflows/code-scanning.yml"
    );
    serde_yaml_ng::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn steps(w: &Value) -> Vec<&Value> {
    w["jobs"]["scan"]["steps"]
        .as_sequence()
        .unwrap()
        .iter()
        .collect()
}

fn run_of<'a>(s: &'a [&Value], needle: &str) -> &'a str {
    s.iter()
        .filter_map(|s| s["run"].as_str())
        .find(|r| r.contains(needle))
        .unwrap_or_else(|| panic!("no step runs {needle}"))
}

#[test]
fn triggers_and_permissions() {
    let w = workflow();
    // YAML 1.1 readers may turn the key `on` into a boolean; the parser here keeps it a string.
    let on = &w["on"];
    assert_eq!(on["push"]["branches"][0], "main");
    assert!(on.get("pull_request").is_some());
    assert!(on.get("workflow_dispatch").is_some());
    assert_eq!(w["permissions"]["contents"], "read");
    assert_eq!(w["permissions"]["security-events"], "write");
    assert_eq!(w["permissions"].as_mapping().unwrap().len(), 2);
    assert_eq!(w["jobs"]["scan"]["runs-on"], "ubuntu-latest");
}

#[test]
fn every_action_is_pinned_by_full_sha() {
    let w = workflow();
    let s = steps(&w);
    let uses: Vec<&str> = s.iter().filter_map(|s| s["uses"].as_str()).collect();
    assert!(uses.len() >= 2);
    for u in uses {
        let (_, r) = u.split_once('@').unwrap_or_else(|| panic!("{u}"));
        assert!(
            r.len() == 40 && r.bytes().all(|b| b.is_ascii_hexdigit()),
            "{u}"
        );
    }
}

#[test]
fn builds_scans_and_uploads_in_order() {
    let w = workflow();
    let s = steps(&w);
    let pos = |f: &dyn Fn(&Value) -> bool| s.iter().position(|x| f(x)).unwrap();
    let checkout = pos(&|x| {
        x["uses"]
            .as_str()
            .is_some_and(|u| u.starts_with("actions/checkout@"))
    });
    let build = pos(&|x| {
        x["run"]
            .as_str()
            .is_some_and(|r| r.contains("cargo build --release --locked"))
    });
    let scan = pos(&|x| {
        x["run"]
            .as_str()
            .is_some_and(|r| r.contains("pqc-anything scan"))
    });
    let upload = pos(&|x| {
        x["uses"]
            .as_str()
            .is_some_and(|u| u.starts_with("github/codeql-action/upload-sarif@"))
    });
    assert!(checkout < build && build < scan && scan < upload);

    let cmd = run_of(&s, "pqc-anything scan");
    assert!(cmd.contains("target/release/pqc-anything scan ."), "{cmd}");
    assert!(cmd.contains("--as-of \"$(date -u +%F)\""), "{cmd}");
    assert!(
        cmd.contains("--sarif \"$RUNNER_TEMP/pqc-anything.sarif\""),
        "{cmd}"
    );

    let with = &s[upload]["with"];
    assert_eq!(with["sarif_file"], "${{ runner.temp }}/pqc-anything.sarif");
    assert_eq!(with["category"], "pqc-anything");
    // A fork pull request has a read-only token, so the upload would fail there.
    assert_eq!(
        s[upload]["if"],
        "github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository"
    );
}
