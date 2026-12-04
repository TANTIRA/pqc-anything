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

// The gate workflow of decision 18 of Plan 5, and its advisory preview (decision 0b).

fn load(name: &str) -> Value {
    let p = format!("{}/.github/workflows/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_yaml_ng::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn job_steps<'a>(w: &'a Value, job: &str) -> Vec<&'a Value> {
    w["jobs"][job]["steps"]
        .as_sequence()
        .unwrap_or_else(|| panic!("no job {job}"))
        .iter()
        .collect()
}

fn keys(v: &Value) -> Vec<&str> {
    let mut k: Vec<&str> = v
        .as_mapping()
        .unwrap()
        .keys()
        .map(|k| k.as_str().unwrap())
        .collect();
    k.sort();
    k
}

fn assert_pinned_and_secret_free(w: &Value, text: &str) {
    for job in w["jobs"].as_mapping().unwrap().values() {
        for s in job["steps"].as_sequence().unwrap() {
            if let Some(u) = s["uses"].as_str() {
                let (_, r) = u.split_once('@').unwrap_or_else(|| panic!("{u}"));
                assert!(
                    r.len() == 40 && r.bytes().all(|b| b.is_ascii_hexdigit()),
                    "{u}"
                );
            }
        }
    }
    assert!(!text.contains("secrets."), "a step reads a secret");
}

/// Checks the steps of a pull request job up to the gate step, and returns the gate step's script.
fn pr_steps_until_gate<'a>(s: &[&'a Value]) -> &'a str {
    let checkouts: Vec<&Value> = s
        .iter()
        .copied()
        .filter(|x| {
            x["uses"]
                .as_str()
                .is_some_and(|u| u.starts_with("actions/checkout@"))
        })
        .collect();
    assert_eq!(checkouts.len(), 2);
    for c in &checkouts {
        assert_eq!(c["with"]["persist-credentials"], false);
    }
    let merge = checkouts
        .iter()
        .find(|c| c["with"]["path"] == "repo")
        .expect("merge checkout into repo/");
    assert_eq!(
        merge["with"]["ref"],
        "refs/pull/${{ github.event.pull_request.number }}/merge"
    );
    assert_eq!(merge["with"]["fetch-depth"], 0);
    let base = checkouts
        .iter()
        .find(|c| c["with"]["path"] == "tool")
        .expect("base checkout into tool/");
    assert_eq!(base["with"]["ref"], "${{ env.BASE }}");

    let first_parent = s
        .iter()
        .find(|x| x["run"].as_str().is_some_and(|r| r.contains("BASE=")))
        .expect("a step reads BASE");
    assert_eq!(first_parent["working-directory"], "repo");
    assert!(
        first_parent["run"]
            .as_str()
            .unwrap()
            .contains("git rev-parse HEAD^1")
    );

    let build = s
        .iter()
        .find(|x| {
            x["run"]
                .as_str()
                .is_some_and(|r| r.contains("cargo build --release --locked"))
        })
        .expect("a build step");
    assert_eq!(build["working-directory"], "tool");

    let with_token: Vec<&&Value> = s
        .iter()
        .filter(|x| x["env"].get("GH_TOKEN").is_some())
        .collect();
    assert_eq!(with_token.len(), 1, "only the reviews step has GH_TOKEN");
    let reviews = with_token[0];
    assert_eq!(reviews["env"]["GH_TOKEN"], "${{ github.token }}");
    let r = reviews["run"].as_str().unwrap();
    assert!(r.contains("gh api --paginate"), "{r}");
    assert!(r.contains("pulls/$PR/reviews"), "{r}");
    assert!(r.contains(r#".state == "APPROVED""#), "{r}");
    assert!(r.contains(".commit_id == env.HEAD_SHA"), "{r}");
    assert!(r.contains("--approved-by"), "{r}");
    assert_eq!(
        reviews["env"]["HEAD_SHA"],
        "${{ github.event.pull_request.head.sha }}"
    );

    let gate = s.last().unwrap();
    assert_eq!(gate["working-directory"], "repo");
    let g = gate["run"].as_str().unwrap();
    assert!(g.contains("set -o pipefail"), "{g}");
    assert!(
        g.contains("../tool/target/release/pqc-anything gate --base \"$BASE\" --head HEAD"),
        "{g}"
    );
    assert!(g.contains("$(cat ../approvals)"), "{g}");
    assert!(g.contains("| tee -a \"$GITHUB_STEP_SUMMARY\""), "{g}");
    g
}

#[test]
fn gate_job_is_out_of_reach_of_the_change() {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/.github/workflows/pqc-gate.yml"
    ))
    .unwrap();
    let w = load("pqc-gate.yml");
    assert_eq!(keys(&w["on"]), ["pull_request_target", "schedule"]);
    assert_eq!(w["on"]["pull_request_target"]["branches"][0], "main");
    assert_eq!(w["on"]["schedule"][0]["cron"], "17 3 * * *");
    assert_eq!(keys(&w["permissions"]), ["contents", "pull-requests"]);
    assert_eq!(w["permissions"]["contents"], "read");
    assert_eq!(w["permissions"]["pull-requests"], "read");
    assert_pinned_and_secret_free(&w, &text);

    let s = job_steps(&w, "gate");
    assert_eq!(
        w["jobs"]["gate"]["if"],
        "github.event_name == 'pull_request_target'"
    );
    let g = pr_steps_until_gate(&s);
    // The authoritative job fails on deny (1), ask (2) and error (3): the exit code is the gate's.
    assert!(!g.contains("status"), "{g}");

    let n = job_steps(&w, "nightly");
    assert_eq!(
        w["jobs"]["nightly"]["if"],
        "github.event_name == 'schedule'"
    );
    let checkout = n[0];
    assert_eq!(checkout["with"]["ref"], "main");
    assert_eq!(checkout["with"]["fetch-depth"], 0);
    assert_eq!(checkout["with"]["persist-credentials"], false);
    assert!(n.iter().all(|x| x.get("env").is_none()));
    let last = n.last().unwrap()["run"].as_str().unwrap();
    assert!(last.contains("set -o pipefail"), "{last}");
    assert!(
        last.contains(
            "target/release/pqc-anything gate --base HEAD | tee -a \"$GITHUB_STEP_SUMMARY\""
        ),
        "{last}"
    );
}

#[test]
fn preview_is_advisory_and_fails_only_on_error() {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/.github/workflows/pqc-gate-preview.yml"
    ))
    .unwrap();
    let w = load("pqc-gate-preview.yml");
    assert_eq!(keys(&w["on"]), ["pull_request"]);
    assert_eq!(keys(&w["permissions"]), ["contents", "pull-requests"]);
    assert_pinned_and_secret_free(&w, &text);
    let jobs = w["jobs"].as_mapping().unwrap();
    assert_eq!(jobs.len(), 1);
    let job = jobs.values().next().unwrap();
    assert!(job["name"].as_str().unwrap().contains("advisory"));

    let s: Vec<&Value> = job["steps"].as_sequence().unwrap().iter().collect();
    let g = pr_steps_until_gate(&s);
    // Exit 1 (deny) and 2 (ask) leave the job green; only 3 (error) fails it.
    assert!(g.contains("|| status=$?"), "{g}");
    assert!(g.contains(r#"[ "$status" -ne 3 ]"#), "{g}");

    // The same steps as the authoritative job, up to the gate step.
    let main = load("pqc-gate.yml");
    let m = job_steps(&main, "gate");
    assert_eq!(s[..s.len() - 1], m[..m.len() - 1]);
}
