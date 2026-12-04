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
    // No `security-events`: this repository keeps its own SARIF as an artifact (see the workflow).
    assert_eq!(w["permissions"].as_mapping().unwrap().len(), 1);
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
fn builds_scans_and_keeps_the_sarif_in_order() {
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
            .is_some_and(|u| u.starts_with("actions/upload-artifact@"))
    });
    assert!(checkout < build && build < scan && scan < upload);

    let cmd = run_of(&s, "pqc-anything scan");
    assert!(cmd.contains("target/release/pqc-anything scan ."), "{cmd}");
    assert!(cmd.contains("--as-of \"$(date -u +%F)\""), "{cmd}");
    assert!(
        cmd.contains("--sarif \"$RUNNER_TEMP/pqc-anything.sarif\""),
        "{cmd}"
    );

    assert_eq!(
        s[upload]["with"]["path"],
        "${{ runner.temp }}/pqc-anything.sarif"
    );
    // The alerts of this repository are its own vocabulary, so nothing uploads to code scanning.
    assert!(
        !std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/.github/workflows/code-scanning.yml"
        ))
        .unwrap()
        .contains("upload-sarif@")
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

/// The boundary of both gate workflows: pinned actions, no secrets, no `${{` in a script (author
/// text would become shell code), the token in one step only, and no `env` or `permissions`
/// above the steps except the workflow's read-only `permissions`.
fn assert_boundary(w: &Value, text: &str) {
    // A failed `gh` must fail the reviews step, not hand `jq` half of the pages.
    assert!(
        text.contains("set -o pipefail\n          gh api --paginate"),
        "{text}"
    );
    assert_eq!(keys(&w["permissions"]), ["contents", "pull-requests"]);
    assert_eq!(w["permissions"]["contents"], "read");
    assert_eq!(w["permissions"]["pull-requests"], "read");
    assert!(w.get("env").is_none(), "workflow-level env");
    assert!(!text.contains("secrets."), "a step reads a secret");
    let mut token_steps = 0;
    for (name, job) in w["jobs"].as_mapping().unwrap() {
        assert!(job.get("env").is_none(), "job-level env in {name:?}");
        assert!(
            job.get("permissions").is_none(),
            "job-level permissions in {name:?}"
        );
        assert!(
            job.get("continue-on-error").is_none(),
            "job-level continue-on-error in {name:?}"
        );
        for s in job["steps"].as_sequence().unwrap() {
            assert_ne!(
                s["continue-on-error"].as_bool(),
                Some(true),
                "a step of {name:?} ignores its failure: {s:?}"
            );
            if let Some(u) = s["uses"].as_str() {
                let (_, r) = u.split_once('@').unwrap_or_else(|| panic!("{u}"));
                assert!(
                    r.len() == 40 && r.bytes().all(|b| b.is_ascii_hexdigit()),
                    "{u}"
                );
            }
            if let Some(r) = s["run"].as_str() {
                assert!(!r.contains("${{"), "an expression in a script: {r}");
            }
            if s["env"].get("GH_TOKEN").is_some() {
                assert_eq!(s["name"], "reviews");
                token_steps += 1;
            }
        }
    }
    assert!(token_steps <= 1);
    assert_eq!(
        text.matches("GH_TOKEN").count(),
        token_steps,
        "GH_TOKEN outside the reviews step"
    );
}

/// The steps of a pull request gate job, in order. Nothing from the change runs before the gate.
const PR_STEPS: [&str; 6] = [
    "checkout change",
    "base",
    "checkout base",
    "build",
    "reviews",
    "gate",
];

/// The jq filter of the reviews step, kept in its `env` so that a test can run it.
fn approval_filter<'a>(s: &[&'a Value]) -> &'a str {
    s.iter()
        .find(|x| x["name"] == "reviews")
        .and_then(|x| x["env"]["FILTER"].as_str())
        .expect("the reviews step keeps its jq filter in env FILTER")
}

/// Checks the steps of a pull request job up to the gate step, and returns the gate step's script.
fn pr_steps_until_gate<'a>(s: &[&'a Value]) -> &'a str {
    let names: Vec<&str> = s.iter().map(|x| x["name"].as_str().unwrap_or("")).collect();
    assert_eq!(names, PR_STEPS);
    for (i, x) in s.iter().enumerate() {
        let checkout = x["uses"]
            .as_str()
            .is_some_and(|u| u.starts_with("actions/checkout@"));
        assert_eq!(checkout, i == 0 || i == 2, "step {i}");
        assert_eq!(x.get("uses").is_some(), checkout, "step {i}");
    }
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
    // `--jq` would filter each page on its own: all pages go to one `jq -s`.
    assert!(!r.contains("--jq"), "{r}");
    assert!(r.contains(r#"| jq -rs "$FILTER" > approvals"#), "{r}");
    let f = approval_filter(s);
    assert!(f.contains(r#".state == "APPROVED""#), "{f}");
    assert!(f.contains(".commit_id == env.HEAD_SHA"), "{f}");
    assert!(f.contains("group_by(.user.login)"), "{f}");
    assert!(f.contains("--approved-by"), "{f}");
    assert_eq!(
        reviews["env"]["HEAD_SHA"],
        "${{ github.event.pull_request.head.sha }}"
    );

    let gate = s.last().unwrap();
    assert_eq!(gate["working-directory"], "repo");
    // Nothing may turn the gate step's failure into a pass, or skip it.
    assert!(gate.get("continue-on-error").is_none(), "{gate:?}");
    assert!(gate.get("if").is_none(), "{gate:?}");
    let g = gate["run"].as_str().unwrap();
    assert!(g.contains("set -o pipefail"), "{g}");
    assert!(
        g.contains("read -d '' -ra approvals < ../approvals || true"),
        "{g}"
    );
    assert!(
        g.contains("../tool/target/release/pqc-anything gate --base \"$BASE\" --head HEAD"),
        "{g}"
    );
    assert!(g.contains(r#"--head HEAD "${approvals[@]}""#), "{g}");
    assert!(!g.contains("$(cat"), "{g}");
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
    assert_boundary(&w, &text);

    let s = job_steps(&w, "gate");
    assert_eq!(
        w["jobs"]["gate"]["if"],
        "github.event_name == 'pull_request_target'"
    );
    let g = pr_steps_until_gate(&s);
    // The authoritative job fails on deny (1), ask (2) and error (3): the exit code is the gate's.
    assert!(!g.contains("status"), "{g}");

    let n = job_steps(&w, "nightly");
    assert_eq!(n.len(), 3);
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
fn preview_is_advisory_and_fails_only_on_an_error() {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/.github/workflows/pqc-gate-preview.yml"
    ))
    .unwrap();
    let w = load("pqc-gate-preview.yml");
    assert_eq!(keys(&w["on"]), ["pull_request"]);
    assert_boundary(&w, &text);
    let jobs = w["jobs"].as_mapping().unwrap();
    assert_eq!(jobs.len(), 1);
    let job = jobs.values().next().unwrap();
    assert!(job["name"].as_str().unwrap().contains("advisory"));

    let s: Vec<&Value> = job["steps"].as_sequence().unwrap().iter().collect();
    let g = pr_steps_until_gate(&s);
    // Exit 1 (deny) and 2 (ask) leave the job green; 3 (error) and any crash (101, 127, 137) fail it.
    assert!(g.contains("|| status=$?"), "{g}");
    assert_eq!(g.trim_end().lines().last(), Some(r#"[ "$status" -le 2 ]"#));

    // The same steps as the authoritative job, up to the gate step.
    let main = load("pqc-gate.yml");
    let m = job_steps(&main, "gate");
    assert_eq!(s[..s.len() - 1], m[..m.len() - 1]);
}

/// The gate step's `read` line turns the approvals file into one word per argument, and an
/// empty file into no argument.
#[cfg(unix)]
#[test]
fn gate_step_reads_the_approvals_into_words() {
    let w = load("pqc-gate.yml");
    let g = job_steps(&w, "gate").last().unwrap()["run"]
        .as_str()
        .unwrap()
        .to_string();
    let line = g
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("read -d '' -ra approvals"))
        .expect("a read line")
        .to_string();
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    let words = |file: &str| {
        std::fs::write(td.path().join("approvals"), file).unwrap();
        let o = std::process::Command::new("bash")
            .args(["-eo", "pipefail", "-c"])
            .arg(format!("{line}\nprintf '[%s]' \"${{approvals[@]}}\""))
            .current_dir(&repo)
            .output()
            .unwrap();
        assert!(o.status.success(), "{o:?}");
        String::from_utf8(o.stdout).unwrap()
    };
    assert_eq!(
        words("--approved-by bob@a1\n--approved-by *@b2\n"),
        "[--approved-by][bob@a1][--approved-by][*@b2]"
    );
    assert_eq!(words(""), "[]");
}

#[test]
fn approval_filter_counts_each_reviewers_latest_review() {
    if std::process::Command::new("jq")
        .arg("--version")
        .output()
        .is_err()
    {
        eprintln!(
            "SKIPPED approval_filter_counts_each_reviewers_latest_review: jq is not installed"
        );
        return;
    }
    let w = load("pqc-gate.yml");
    let filter = approval_filter(&job_steps(&w, "gate")).to_string();
    let head = "a".repeat(40);
    let older = "b".repeat(40);
    let review = |login: &str, state: &str, commit: &str| {
        format!(r#"{{"user":{{"login":"{login}"}},"state":"{state}","commit_id":"{commit}"}}"#)
    };
    // Two pages, as `gh api --paginate` prints them. alice approves the head on page 1 and asks
    // for changes on page 2; bob approves the head, then only comments; carol approved an older
    // commit; dave's review is pending; erin's approval was dismissed.
    let pages = format!(
        "[{},{}]\n[{},{},{},{},{},{}]\n",
        review("alice", "APPROVED", &head),
        review("carol", "APPROVED", &older),
        review("bob", "APPROVED", &head),
        review("bob", "COMMENTED", &head),
        review("alice", "CHANGES_REQUESTED", &head),
        review("dave", "PENDING", &head),
        review("erin", "APPROVED", &head),
        review("erin", "DISMISSED", &head),
    );
    let mut child = std::process::Command::new("jq")
        .args(["-rs", &filter])
        .env("HEAD_SHA", &head)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(&mut child.stdin.take().unwrap(), pages.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let got = String::from_utf8(out.stdout).unwrap();
    // A native jq.exe ends its lines with CRLF.
    let got = if cfg!(windows) {
        got.replace("\r\n", "\n")
    } else {
        got
    };
    assert_eq!(got, format!("--approved-by bob@{head}\n"));
}

// The CI workflow of decision 1 of Plan 8.

const RUNNERS: [&str; 3] = ["ubuntu-latest", "macos-latest", "windows-latest"];

fn runs(w: &Value, job: &str) -> Vec<String> {
    job_steps(w, job)
        .iter()
        .filter_map(|s| s["run"].as_str().map(str::to_string))
        .collect()
}

#[test]
fn ci_runs_on_three_platforms() {
    let w = load("ci.yml");
    assert_eq!(
        keys(&w["on"]),
        ["pull_request", "push", "workflow_dispatch"]
    );
    assert_eq!(w["on"]["push"]["branches"][0], "main");
    assert_eq!(keys(&w["permissions"]), ["contents"]);
    assert_eq!(w["permissions"]["contents"], "read");
    assert_eq!(
        keys(&w["jobs"]),
        ["actionlint", "demo", "install", "lint", "msrv", "test"]
    );

    for job in ["test", "install"] {
        let j = &w["jobs"][job];
        assert_eq!(j["runs-on"], "${{ matrix.os }}", "{job}");
        assert_eq!(j["strategy"]["fail-fast"], false, "{job}");
        let os: Vec<&str> = j["strategy"]["matrix"]["os"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(os, RUNNERS, "{job}");
        assert_eq!(keys(&j["strategy"]["matrix"]), ["os"], "{job}");
    }
    assert_eq!(w["jobs"]["lint"]["runs-on"], "ubuntu-latest");

    let toolchain = "rustup toolchain install stable --profile minimal --component clippy,rustfmt";
    assert_eq!(
        runs(&w, "test"),
        [
            toolchain,
            "cargo build --locked",
            // Without it, Windows stops at the first failing test binary.
            "cargo test --locked --no-fail-fast"
        ]
    );
    assert_eq!(
        runs(&w, "lint"),
        [
            "bash scripts/check-secrets.sh",
            toolchain,
            "cargo fmt --check",
            "cargo clippy --locked --all-targets -- -D warnings"
        ]
    );
    assert_eq!(
        runs(&w, "install"),
        [
            toolchain,
            "cargo install --locked --path .",
            "pqc-anything --version"
        ]
    );

    for (name, job) in w["jobs"].as_mapping().unwrap() {
        for s in job["steps"].as_sequence().unwrap() {
            // `cargo fmt` reads no lock file and has no `--locked`.
            if let Some(r) = s["run"].as_str() {
                for line in r.lines().filter(|l| l.contains("cargo ")) {
                    assert!(
                        line.contains("--locked") || line.starts_with("cargo fmt"),
                        "{name:?}: {line}"
                    );
                }
            }
            if let Some(u) = s["uses"].as_str() {
                let (_, r) = u.split_once('@').unwrap_or_else(|| panic!("{u}"));
                assert!(
                    r.len() == 40 && r.bytes().all(|b| b.is_ascii_hexdigit()),
                    "{u}"
                );
            }
        }
    }
}

// The CI hardening of decision 18 of Plan 8.

fn step_named<'a>(w: &'a Value, job: &str, name: &str) -> &'a Value {
    job_steps(w, job)
        .into_iter()
        .find(|s| s["name"] == name)
        .unwrap_or_else(|| panic!("{job}: no step named {name}"))
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

#[test]
fn ci_cancels_an_older_run_of_the_same_pull_request_only() {
    let w = load("ci.yml");
    let c = &w["concurrency"];
    assert_eq!(keys(c), ["cancel-in-progress", "group"]);
    assert_eq!(
        c["group"],
        "${{ github.workflow }}-${{ github.event.pull_request.number || github.run_id }}"
    );
    assert_eq!(
        c["cancel-in-progress"],
        "${{ github.event_name == 'pull_request' }}"
    );
}

#[test]
fn msrv_job_checks_with_the_rust_version_of_cargo_toml() {
    let manifest: toml::Value = toml::from_str(
        &std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap(),
    )
    .unwrap();
    let v = manifest["package"]["rust-version"].as_str().unwrap();
    let w = load("ci.yml");
    assert_eq!(w["jobs"]["msrv"]["runs-on"], "ubuntu-latest");
    assert_eq!(
        runs(&w, "msrv"),
        [
            format!("rustup toolchain install {v} --profile minimal"),
            format!("cargo +{v} check --locked --all-targets"),
        ]
    );
}

#[test]
fn actionlint_is_pinned_and_checked_before_it_runs() {
    let w = load("ci.yml");
    assert_eq!(w["jobs"]["actionlint"]["runs-on"], "ubuntu-latest");
    let s = step_named(&w, "actionlint", "actionlint");
    let version = s["env"]["VERSION"].as_str().unwrap();
    let parts: Vec<&str> = version.split('.').collect();
    assert!(
        parts.len() == 3 && parts.iter().all(|p| p.parse::<u32>().is_ok()),
        "{version}"
    );
    assert!(is_hex(s["env"]["SHA256"].as_str().unwrap(), 64), "{s:?}");
    let r = s["run"].as_str().unwrap();
    assert!(r.starts_with("set -euo pipefail\n"), "{r}");
    assert!(!r.contains("${{"), "an expression in a script: {r}");
    let at = |needle: &str| r.find(needle).unwrap_or_else(|| panic!("{needle}: {r}"));
    let download = at("https://github.com/rhysd/actionlint/releases/download/v${VERSION}/");
    let check = at("sha256sum -c");
    let unpack = at("tar -xzf");
    let run = at("/actionlint -color");
    assert!(download < check && check < unpack && unpack < run, "{r}");
}

#[test]
fn demo_job_installs_runs_the_quick_start_and_one_fix_loop() {
    let w = load("ci.yml");
    assert_eq!(w["jobs"]["demo"]["runs-on"], "ubuntu-latest");
    let r = runs(&w, "demo");
    assert!(r.contains(&"cargo install --locked --path .".to_string()));
    let quick = step_named(&w, "demo", "quick start")["run"]
        .as_str()
        .unwrap();
    for cmd in [
        "pqc-anything --version",
        "pqc-anything setup cursor --dry-run",
        "pqc-anything scan .",
        "pqc-anything probe ",
    ] {
        assert!(quick.contains(cmd), "{cmd}: {quick}");
    }
    let fix = step_named(&w, "demo", "fix loop")["run"].as_str().unwrap();
    let at = |needle: &str| {
        fix.find(needle)
            .unwrap_or_else(|| panic!("{needle}: {fix}"))
    };
    let steps = [
        at("set -euo pipefail"),
        at("cp -R tests/fixtures/fix/nginx-groups/before"),
        at("git init"),
        at("git commit"),
        at("pqc-anything scan --json"),
        at("test \"$(printf '%s\\n' \"$id\" | wc -l)\" -eq 1"),
        at("pqc-anything fix \"$id\" --write"),
        at("git commit -qam"),
        at("pqc-anything gate --base HEAD~1"),
    ];
    assert!(steps.windows(2).all(|p| p[0] < p[1]), "{fix}");
    assert!(fix.contains("maintenance.auto false"), "{fix}");
}

#[test]
fn dependabot_updates_cargo_and_actions_weekly_in_groups() {
    let d: Value = serde_yaml_ng::from_str(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/.github/dependabot.yml"
        ))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(d["version"], 2);
    let u = d["updates"].as_sequence().unwrap();
    let eco: Vec<&str> = u
        .iter()
        .map(|x| x["package-ecosystem"].as_str().unwrap())
        .collect();
    assert_eq!(eco, ["cargo", "github-actions"]);
    for x in u {
        assert_eq!(x["directory"], "/", "{x:?}");
        assert_eq!(x["schedule"]["interval"], "weekly", "{x:?}");
        let groups = x["groups"].as_mapping().unwrap();
        assert_eq!(groups.len(), 1, "{x:?}");
        let (_, g) = groups.iter().next().unwrap();
        assert_eq!(g["patterns"][0], "*", "{x:?}");
        // A major update gets its own pull request, so it blocks no other update.
        assert_eq!(g["update-types"][0], "minor", "{x:?}");
        assert_eq!(g["update-types"][1], "patch", "{x:?}");
    }
}

/// Runs `scripts/check-secrets.sh` in `dir` and returns its exit code and stderr.
#[cfg(unix)]
fn check_secrets(dir: &std::path::Path) -> (Option<i32>, String) {
    let o = std::process::Command::new("bash")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/scripts/check-secrets.sh"
        ))
        .current_dir(dir)
        .output()
        .unwrap();
    (o.status.code(), String::from_utf8(o.stderr).unwrap())
}

/// A git repository in a temporary directory with `files` added to the index.
#[cfg(unix)]
fn repo_with(files: &[(&str, &str)]) -> tempfile::TempDir {
    let td = tempfile::tempdir().unwrap();
    let git = |args: &[&str]| {
        let o = std::process::Command::new("git")
            .current_dir(td.path())
            .args(args)
            .output()
            .unwrap();
        assert!(o.status.success(), "git {args:?}: {o:?}");
    };
    git(&["init", "-q"]);
    git(&["config", "maintenance.auto", "false"]);
    git(&["config", "gc.auto", "0"]);
    for (path, text) in files {
        let p = td.path().join(path);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }
    // -f: a global ignore file may skip `*.key`.
    git(&["add", "-A", "-f"]);
    td
}

/// On Unix only: on a Windows runner `bash` may be the WSL launcher; the `lint` job runs the
/// script on Linux.
#[cfg(unix)]
#[test]
fn check_secrets_fails_on_a_key_or_a_token_and_honours_a_reasoned_allowlist() {
    if std::process::Command::new("bash")
        .arg("--version")
        .output()
        .is_err()
    {
        eprintln!("SKIPPED check_secrets: bash is not installed");
        return;
    }
    // Built from parts, so this file holds no key block and no token for the script to find.
    let key = format!(
        "-----BEGIN {0} KEY-----\nQUJD\n-----END {0} KEY-----\n",
        "PRIVATE"
    );
    let token = format!("token = \"gh{}_{}\"\n", "p", "A1b2".repeat(9));

    let (code, err) = check_secrets(repo_with(&[("README.md", "nothing here\n")]).path());
    assert_eq!(code, Some(0), "{err}");

    let (code, err) = check_secrets(repo_with(&[("deploy/server.key", &key)]).path());
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("deploy/server.key:1"), "{err}");
    assert!(
        !err.contains("QUJD"),
        "the script printed the secret: {err}"
    );

    let (code, err) = check_secrets(repo_with(&[("src/config.py", &token)]).path());
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("src/config.py:1"), "{err}");
    assert!(
        !err.contains("A1b2"),
        "the script printed the secret: {err}"
    );

    let (code, err) = check_secrets(
        repo_with(&[
            ("tests/k.pem", &key),
            (
                "scripts/check-secrets.allow",
                "# path reason\ntests/k.pem  a fake key the parser test reads\n",
            ),
        ])
        .path(),
    );
    assert_eq!(code, Some(0), "{err}");

    let (code, err) = check_secrets(
        repo_with(&[
            ("tests/k.pem", &key),
            ("scripts/check-secrets.allow", "tests/k.pem\n"),
        ])
        .path(),
    );
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("no reason"), "{err}");

    let (code, err) = check_secrets(
        repo_with(&[
            ("tests/k.pem", &key),
            (
                "scripts/check-secrets.allow",
                "./tests/k.pem  a stale path\n",
            ),
        ])
        .path(),
    );
    assert_eq!(code, Some(1), "{err}");
    assert!(
        err.contains("./tests/k.pem is not a tracked file;"),
        "{err}"
    );

    // Outside a repository nothing can be checked: that is an error, not a pass.
    let plain = tempfile::tempdir().unwrap();
    let (code, err) = check_secrets(plain.path());
    assert_eq!(code, Some(2), "{err}");
    assert!(err.contains("not inside a git working tree"), "{err}");

    let (code, err) = check_secrets(std::path::Path::new(env!("CARGO_MANIFEST_DIR")));
    assert_eq!(code, Some(0), "this repository: {err}");
}

// The release workflow of decisions 4, 5 and 18 of Plan 8.

const RELEASE_TARGETS: [(&str, &str); 5] = [
    ("x86_64-unknown-linux-gnu", "ubuntu-22.04"),
    ("aarch64-unknown-linux-gnu", "ubuntu-22.04-arm"),
    ("aarch64-apple-darwin", "macos-latest"),
    ("x86_64-apple-darwin", "macos-latest"),
    ("x86_64-pc-windows-msvc", "windows-latest"),
];

fn release_text() -> String {
    std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/.github/workflows/release.yml"
    ))
    .unwrap()
}

fn needs(job: &Value) -> Vec<&str> {
    match &job["needs"] {
        Value::String(s) => vec![s.as_str()],
        v => v
            .as_sequence()
            .map(|s| s.iter().map(|x| x.as_str().unwrap()).collect())
            .unwrap_or_default(),
    }
}

#[test]
fn release_needs_the_owners_tag() {
    let text = release_text();
    let w = load("release.yml");
    assert_eq!(keys(&w["on"]), ["push", "workflow_dispatch"]);
    assert_eq!(keys(&w["on"]["push"]), ["tags"]);
    let tags: Vec<&str> = w["on"]["push"]["tags"]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(tags, ["v*"]);
    // A mapping, never missing (the default may be write) nor a string such as `write-all`.
    let top = w["permissions"]
        .as_mapping()
        .expect("a top-level permissions mapping");
    for (_, p) in top {
        assert_ne!(p, "write", "a top-level write permission");
    }
    assert_eq!(
        keys(&w["jobs"]),
        ["build", "check", "crates", "mcp", "npm", "release"]
    );

    // Permissions: write only where it is used.
    for (name, job) in w["jobs"].as_mapping().unwrap() {
        let name = name.as_str().unwrap();
        let p = &job["permissions"];
        let contents_write = p["contents"] == "write";
        let id_token = p["id-token"] == "write";
        assert_eq!(contents_write, name == "release", "{name}: {p:?}");
        assert_eq!(
            id_token,
            ["crates", "npm", "mcp"].contains(&name),
            "{name}: {p:?}"
        );
        for (k, v) in p.as_mapping().unwrap() {
            if v == "write" {
                assert!(k == "contents" || k == "id-token", "{name}: {k:?}");
            }
        }
        let on_tag = ["release", "crates", "npm", "mcp"].contains(&name);
        assert_eq!(
            job["if"] == "github.event_name == 'push'",
            on_tag,
            "{name}: {:?}",
            job["if"]
        );
    }
    for job in ["crates", "npm"] {
        assert!(needs(&w["jobs"][job]).contains(&"release"), "{job}");
        assert_eq!(
            keys(&w["jobs"][job]["permissions"]),
            ["contents", "id-token"]
        );
        assert_eq!(w["jobs"][job]["permissions"]["contents"], "read");
    }
    // The trusted publishers name the `release` environment; only the publishing jobs use it.
    // The `mcp` job calls mcp-registry.yml, whose job names the environment.
    for (name, job) in w["jobs"].as_mapping().unwrap() {
        let name = name.as_str().unwrap();
        if name == "mcp" {
            continue;
        }
        let publishes = name == "crates" || name == "npm";
        assert_eq!(job["environment"] == "release", publishes, "{name}");
        assert_eq!(job.get("environment").is_some(), publishes, "{name}");
    }
    assert_eq!(keys(&w["jobs"]["release"]["permissions"]), ["contents"]);
    assert!(needs(&w["jobs"]["build"]).contains(&"check"));
    assert!(needs(&w["jobs"]["release"]).contains(&"build"));

    // The check job compares the tag with every versioned file and reads the CHANGELOG section.
    let check = runs(&w, "check").join("\n");
    for needle in [
        "GITHUB_REF_NAME",
        "Cargo.toml",
        "npm/package.json",
        "server.json",
        "CHANGELOG.md",
    ] {
        assert!(check.contains(needle), "check job lacks {needle}: {check}");
    }
    // On a tag push, the tagged commit must already be on main.
    let checkout = &job_steps(&w, "check")[0];
    assert_eq!(checkout["with"]["fetch-depth"], 0);
    assert_eq!(checkout["with"]["persist-credentials"], false);
    let on_main = job_steps(&w, "check")
        .into_iter()
        .find(|s| s["name"] == "on main")
        .expect("check: a step named on main");
    assert_eq!(on_main["if"], "github.event_name == 'push'");
    assert!(
        on_main["run"]
            .as_str()
            .unwrap()
            .contains("git merge-base --is-ancestor \"$GITHUB_SHA\" origin/main"),
        "{on_main:?}"
    );

    // The build matrix: exactly five targets, each on its runner.
    let b = &w["jobs"]["build"];
    assert_eq!(b["runs-on"], "${{ matrix.runner }}");
    assert_eq!(b["strategy"]["fail-fast"], false);
    assert_eq!(keys(&b["strategy"]["matrix"]), ["include"]);
    let got: Vec<(&str, &str)> = b["strategy"]["matrix"]["include"]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|e| {
            assert_eq!(keys(e), ["runner", "target"]);
            (e["target"].as_str().unwrap(), e["runner"].as_str().unwrap())
        })
        .collect();
    assert_eq!(got, RELEASE_TARGETS);
    let br = runs(&w, "build");
    let test = br.iter().position(|r| r.contains("cargo test --locked"));
    let build = br
        .iter()
        .position(|r| r.contains("cargo build --release --locked --target \"$TARGET\""));
    assert!(test.is_some() && build.is_some() && test < build, "{br:?}");
    // The cross build's comment says whose tests ran.
    assert!(
        text.contains("x86_64-apple-darwin") && text.contains("tests of the host build"),
        "the x86_64-apple-darwin build says it runs the host build's tests"
    );

    // The release job: checksums over the five archives, then a published release.
    let rel = runs(&w, "release").join("\n");
    assert!(rel.contains("SHA256SUMS"), "{rel}");
    assert!(
        rel.contains("-eq 5"),
        "SHA256SUMS covers five archives: {rel}"
    );
    let create = rel
        .lines()
        .find(|l| l.contains("gh release create"))
        .expect("gh release create");
    assert!(create.contains("--verify-tag"), "{create}");
    assert!(create.contains("--notes-file"), "{create}");
    assert!(!rel.contains("--draft"), "{rel}");

    // Publishing: only in its own job, after a check that the version is not there yet.
    for (name, job) in w["jobs"].as_mapping().unwrap() {
        let name = name.as_str().unwrap();
        let Some(steps) = job["steps"].as_sequence() else {
            assert_eq!(name, "mcp", "{name}: a job without steps");
            continue;
        };
        for s in steps {
            let r = s["run"].as_str().unwrap_or("");
            // A command, not a message that names it.
            let runs_cmd = |c: &str| r.lines().any(|l| l.trim_start().starts_with(c));
            let publish = s["name"] == "publish";
            assert_eq!(
                runs_cmd("cargo publish"),
                name == "crates" && publish,
                "{name}: {r}"
            );
            assert_eq!(
                runs_cmd("npm publish"),
                name == "npm" && publish,
                "{name}: {r}"
            );
            if let Some(u) = s["uses"].as_str() {
                let (_, r) = u.split_once('@').unwrap_or_else(|| panic!("{u}"));
                assert!(
                    r.len() == 40 && r.bytes().all(|b| b.is_ascii_hexdigit()),
                    "{u}"
                );
            }
        }
    }
    let crates = job_steps(&w, "crates");
    let exists = crates
        .iter()
        .position(|s| s["name"] == "published")
        .expect("crates: a step checks whether the version exists");
    let auth = crates
        .iter()
        .position(|s| {
            s["uses"]
                .as_str()
                .is_some_and(|u| u.starts_with("rust-lang/crates-io-auth-action@"))
        })
        .expect("crates: trusted publishing");
    let publish = crates.iter().position(|s| s["name"] == "publish").unwrap();
    assert!(exists < auth && auth < publish);
    let e = crates[exists]["run"].as_str().unwrap();
    assert!(
        e.contains("https://crates.io/api/v1/crates/pqc-anything/$VERSION"),
        "{e}"
    );
    assert!(e.contains("skip=true"), "{e}");
    for i in [auth, publish] {
        assert_eq!(crates[i]["if"], "steps.published.outputs.skip == 'false'");
    }
    assert_eq!(
        crates[publish]["env"]["CARGO_REGISTRY_TOKEN"],
        "${{ steps.auth.outputs.token }}"
    );
    assert!(
        crates[publish]["run"]
            .as_str()
            .unwrap()
            .contains("cargo publish --locked")
    );
    let npm = runs(&w, "npm").join("\n");
    let view = npm
        .find("npm view")
        .expect("npm: a check that the version exists");
    let publish = npm
        .find("npm publish --provenance --access public")
        .unwrap();
    // A version that npm already has is skipped by `continue`, between the check and the publish.
    let skip = npm[view..]
        .find("continue")
        .map(|i| view + i)
        .expect("npm: a skip");
    assert!(view < skip && skip < publish, "{npm}");
    assert!(npm.contains("scripts/npm-packages.mjs"), "{npm}");
    // npm reads a bare `npm-out/x` as the GitHub repository npm-out/x, so the folder starts with ./
    assert!(
        npm.contains(r#"npm publish --provenance --access public "./$dir""#),
        "{npm}"
    );

    // No secret but the job's own token.
    let mut rest = text.as_str();
    assert!(!text.contains("secrets["), "a step reads a secret by index");
    while let Some(i) = rest.find("secrets.") {
        rest = &rest[i + "secrets.".len()..];
        assert!(
            rest.starts_with("GITHUB_TOKEN"),
            "a step reads a secret: {rest}"
        );
    }
    assert!(!text.contains("NPM_TOKEN") && !text.contains("CARGO_REGISTRY_TOKEN: ${{ secrets"));

    // The registry entry names the npm package, so it comes after npm, on the pushed tag.
    let mcp = &w["jobs"]["mcp"];
    assert_eq!(mcp["uses"], "./.github/workflows/mcp-registry.yml");
    assert_eq!(mcp["with"]["tag"], "${{ github.ref_name }}");
    assert!(needs(mcp).contains(&"npm"), "{mcp:?}");
    assert_eq!(keys(&mcp["permissions"]), ["contents", "id-token"]);
    assert_eq!(mcp["permissions"]["contents"], "read");
}

#[test]
fn mcp_registry_publishes_a_tag_of_main_through_oidc() {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/.github/workflows/mcp-registry.yml"
    ))
    .unwrap();
    let w = load("mcp-registry.yml");
    assert_eq!(keys(&w["on"]), ["workflow_call", "workflow_dispatch"]);
    for on in ["workflow_call", "workflow_dispatch"] {
        assert_eq!(keys(&w["on"][on]["inputs"]), ["tag"], "{on}");
        assert_eq!(w["on"][on]["inputs"]["tag"]["required"], true, "{on}");
    }
    assert_eq!(keys(&w["permissions"]), ["contents"]);
    assert_eq!(w["permissions"]["contents"], "read");
    assert_eq!(keys(&w["jobs"]), ["publish"]);
    let job = &w["jobs"]["publish"];
    assert_eq!(job["environment"], "release");
    assert_eq!(keys(&job["permissions"]), ["contents", "id-token"]);
    assert_eq!(job["permissions"]["contents"], "read");
    assert_eq!(job["permissions"]["id-token"], "write");
    // The tag reaches the shell only through the environment, never inside `run:`.
    assert_eq!(job["env"]["TAG"], "${{ inputs.tag }}");
    let s = job_steps(&w, "publish");
    for st in &s {
        let r = st["run"].as_str().unwrap_or("");
        assert!(!r.contains("${{"), "an expression inside run: {r}");
        if let Some(u) = st["uses"].as_str() {
            let (_, r) = u.split_once('@').unwrap();
            assert!(is_hex(r, 40), "{u}");
        }
    }
    assert_eq!(s[0]["with"]["persist-credentials"], false);
    assert_eq!(s[0]["with"]["fetch-depth"], 0);
    let at = |n: &str| {
        s.iter()
            .position(|st| st["name"] == n)
            .unwrap_or_else(|| panic!("a step named {n}"))
    };
    let (tag, published, publisher, publish) =
        (at("tag"), at("published"), at("publisher"), at("publish"));
    assert!(tag < published && published < publisher && publisher < publish);
    let t = s[tag]["run"].as_str().unwrap();
    for needle in [
        "refs/tags/$TAG",
        "git merge-base --is-ancestor \"refs/tags/$TAG\" origin/main",
        "\"$TAG\" != \"v$version\"",
    ] {
        assert!(t.contains(needle), "tag step lacks {needle}: {t}");
    }
    assert!(
        s[published]["run"].as_str().unwrap().contains("skip=true"),
        "a version the registry has is skipped"
    );
    for i in [publisher, publish] {
        assert_eq!(s[i]["if"], "steps.published.outputs.skip == 'false'");
    }
    // The publisher binary is pinned by version and checked by its SHA-256.
    assert!(is_hex(job["env"]["PUBLISHER_SHA256"].as_str().unwrap(), 64));
    assert!(
        s[publisher]["run"]
            .as_str()
            .unwrap()
            .contains("sha256sum -c")
    );
    let p = s[publish]["run"].as_str().unwrap();
    assert!(p.contains("mcp-publisher login github-oidc"), "{p}");
    assert!(p.contains("mcp-publisher publish"), "{p}");
    assert!(!text.contains("secrets."), "no secret: OIDC only");
}

/// Runs the check job's version step on a copy of the versioned files.
#[cfg(unix)]
#[test]
fn release_check_step_compares_versions() {
    if std::process::Command::new("jq")
        .arg("--version")
        .output()
        .is_err()
    {
        eprintln!("SKIPPED release_check_step_compares_versions: jq is not installed");
        return;
    }
    let w = load("release.yml");
    let s = job_steps(&w, "check");
    let step = s
        .iter()
        .find(|x| x["name"] == "versions")
        .expect("check: a step named versions");
    let script = step["run"].as_str().unwrap().to_string();
    let changelog = "# Changelog\n\n## [Unreleased]\n\n## [1.2.3] - 2027-01-02\n\n### Added\n\n- A thing.\n\n## [1.2.2] - 2026-12-30\n\n- Old.\n";
    let run = |tag: &str, event: &str, npm: &str, log: &str| {
        let d = tempfile::tempdir().unwrap();
        let p = d.path();
        std::fs::write(p.join("Cargo.toml"), "[package]\nname = \"x\"\nversion = \"1.2.3\"\n\n[dependencies]\nfoo = { version = \"9.9.9\" }\n").unwrap();
        std::fs::create_dir(p.join("npm")).unwrap();
        std::fs::write(
            p.join("npm/package.json"),
            format!(r#"{{"version":"{npm}"}}"#),
        )
        .unwrap();
        std::fs::write(
            p.join("server.json"),
            r#"{"version":"1.2.3","packages":[{"version":"1.2.3"}]}"#,
        )
        .unwrap();
        std::fs::write(p.join("CHANGELOG.md"), log).unwrap();
        let out = std::process::Command::new("bash")
            .args(["-e", "-c", &script])
            .current_dir(p)
            .env("GITHUB_REF_NAME", tag)
            .env("GITHUB_EVENT_NAME", event)
            .env("GITHUB_OUTPUT", p.join("out"))
            .output()
            .unwrap();
        let notes = std::fs::read_to_string(p.join("notes.md")).unwrap_or_default();
        let outputs = std::fs::read_to_string(p.join("out")).unwrap_or_default();
        (
            out.status.success(),
            notes,
            outputs,
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    };
    let (ok, notes, outputs, _) = run("v1.2.3", "push", "1.2.3", changelog);
    assert!(ok);
    assert_eq!(notes.trim(), "### Added\n\n- A thing.");
    assert!(outputs.contains("version=1.2.3"), "{outputs}");
    assert!(
        !run("v1.2.4", "push", "1.2.3", changelog).0,
        "a tag that is not the version"
    );
    assert!(
        !run("v1.2.3", "push", "1.2.2", changelog).0,
        "npm/package.json differs"
    );
    // A file that does not parse stops the step: jq's failure is not lost in a `for` list.
    assert!(
        !run("v1.2.3", "push", "1.2.3\"", changelog).0,
        "a malformed npm/package.json"
    );
    let no_section = "# Changelog\n\n## [Unreleased]\n";
    assert!(
        !run("v1.2.3", "push", "1.2.3", no_section).0,
        "no CHANGELOG section"
    );
    // A dry run from a branch builds without a section and says so.
    let (ok, _, _, stdout) = run("main", "workflow_dispatch", "1.2.3", no_section);
    assert!(ok);
    assert!(stdout.contains("::warning::"), "{stdout}");
}
