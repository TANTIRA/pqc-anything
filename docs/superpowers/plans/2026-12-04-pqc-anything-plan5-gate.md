# PQC Anything Plan 5: CI gate and the migration loop Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `pqc-anything gate` judges a head commit against a base commit and exits `allow` 0, `deny` 1, `ask` 2 or `error` 3, with the four witnesses (`handshake`, `client`, `file`, `command`) observing the head build. `check <id>` and `plan <id>` give fast, partial advice. A workflow in this repository runs the gate the way the MVP design calls authoritative. One end-to-end test walks find, measure, migrate, verify.

**Architecture:** `gate` reads both commits as trees (`tree::open_commit`), loads the control files of each (`config::load_control`), scans both with the control in effect (`scan::scan`), and matches the findings in three passes (`gate::matching`). `gate::change` asks git what changed. The witnesses run in a copy of the head commit exported to a temporary directory, with a clean environment, and report postures. `gate::rules::decide` is a pure function from those facts to a verdict and its reasons; the truth table tests it alone. `gate::gate` adds the authority rules (base control, approvals, bootstrap, nightly run). `check` reuses steps 1 and 3 with no witnesses. `plan` maps one finding to one row of the design's plan table.

**Tech Stack:** Rust 2024. Existing crates only, plus two moves: `rcgen` (features `aws_lc_rs`, `pem`) from dev-dependencies to dependencies, for the client witness's test server; `libc` (unix only) to kill a witness's process group. git and tar on `PATH`. GitHub Actions for the workflow.

**Spec:** [GA capabilities roadmap](../specs/2026-12-04-ga-capabilities-roadmap.md), capabilities 7 and 8, on top of the [MVP design](../specs/2026-12-03-pqc-anything-mvp-design.md) sections "gate", "check", "plan", "Testing" and "MCP server and skill". Plan 4 (CBOM, SARIF) is on the branch below this one.

## Global Constraints

- Exit test, capability 7: "The adversarial fixtures in the MVP design all fail to reach `allow`. The Action runs in this repository's own CI."
- Exit test, capability 8: "One end-to-end test: scan a fixture, plan one finding, apply a prepared change, gate says `allow`, probe says `live`."
- Exit codes: `gate` 0 allow, 1 deny, 2 ask, 3 error. `plan` and `check` 0 answer, 3 error (an unknown id is an error). A usage error is 3.
- No command calls a model. `gate`, `check` and `plan` never write into the tree they judge. The witnesses run in an exported copy (decision 9).
- Mechanisms the MVP removed stay removed: no symbols read from built binaries, no runtime shims, no call-graph rule, no automatic `replaced`. A legacy use that leaves the code always asks a human (A1).
- `gate` connects only to loopback addresses: a `handshake` witness address must be `127.0.0.1`, `[::1]` or `localhost`; the client witness's test server binds `127.0.0.1:0`. `plan --probe` contacts only the endpoints `config.yaml` lists for the finding's asset; no ranges, CIDR or wildcards. No test needs the public network.
- No private key is written inside a repository. Tests make keys in memory with `rcgen` and write any key file under a system temp dir outside the fixture repository. The client witness keeps its keys in memory and writes only its CA certificates.
- Everything is read from the control files at the base commit, unless the change edits them; then the verdict uses the edited files and is no better than `ask` (A12). `gate` has no `--config`.
- Witness commands come only from the base `config.yaml` until a change that edits them is approved. Each must be a file under a `protected` glob. They run with a clean environment (decision 10).
- The MCP tools cannot set the base, the head, the as-of date, the configuration file or an approver.
- Text from the tree, a witness or the network is untrusted. Text output passes every line through `report::text::escape`; JSON keeps it as JSON strings. Same inputs give the same bytes (witness readings aside).
- Commit trailer: `Co-Authored-By: Claude <model> <noreply@anthropic.com>` with the model that did the work. `git add` names files; never add `.claude/`, `site/` or `.playwright-mcp/`.

## Review Focus

1. **The head is a merge commit that GitHub made** (`refs/pull/N/merge`): the last commit of the change is its second parent, and only an approval bound to that commit counts. Test in Task 10.
2. **A shallow clone** (CI's default `fetch-depth: 1`): `error` E1 that says "fetch the full history (fetch-depth: 0)", never a verdict from a partial scan. Test in Task 5.
3. **A developer's dirty working tree, untracked files included:** `error` E2 naming up to ten paths. Test in Task 10.
4. **A witness script without the executable bit, with CRLF line ends, or that leaves child processes behind:** E4 with a message that says what to fix; every child is killed when the witness ends. Test in Task 7.
5. **A repository with no control files at all:** a change that touches no cryptography gets `allow`; one that does gets `ask` with the line "no approvers: the gate is advisory until .pqc-anything/config.yaml exists". Test in Task 10.

---

## Decisions

0. **Rulings by the controller** (each with its cost if wrong).
   - **0a. Witnesses:** all four are built (`handshake`, `client`, `file`, `command`). Fixtures F21 and F18 need `client` and `file`, and the exit test needs every fixture. Cost: Tasks 8 and 9, about two tasks of work.
   - **0b. CI evidence:** Task 18 also adds `.github/workflows/pqc-gate-preview.yml` on `pull_request`. It runs the same steps, its job name says "advisory", and it fails only on exit 3. Its green run on the Plan 5 PR is the evidence before the merge; the first pull request after the owner merges shows the authoritative `pull_request_target` job. Cost: one more workflow file to keep in step.
   - **0c. Where witnesses run:** in an exported copy of the head (decision 9), so `gate` never writes into the judged tree. Cost: no build cache, so witnesses are slower (listed under later plans).
1. **Modules.** `src/gate/{mod.rs, matching.rs, change.rs, rules.rs}`, `src/witness/{mod.rs, process.rs, server.rs, file.rs}`, `src/plan.rs`. `tree::git` becomes `pub(crate)`.
2. **Matching (step 1).** Pass 1: equal id. Pass 2: for a base finding whose path git reports renamed, a head finding with the same rule, new path, function and matched text, paired by position among equal keys (the id cannot be recomputed: its ordinal is not stored). Pass 3, legacy uses only, in path then line order: `changed` for the same path (after renames), function and primitive; else `moved` for the same rule and matched text when the base function is absent from the head version of that file and the head function is absent from the base version of the head file (a new file has no functions). Only source files in a language with syntax rules have function lists; elsewhere and for a `None` function, nothing is `moved`. Cost if wrong: a renamed nginx block reads as `new` plus `gone`. Matched legacy uses with another key size, and matched trust stores with another algorithm set, are `changed`. Matched capabilities: `raised`, `lowered`, or `other` (to or from `unknown`; same value, other `capability_source`). `reclassified` is a flag on any matched pair whose path class or asset differs.
3. **Rename threshold** 50% (`git diff -M50%`). A whole-file rename with no edit is pass 2 and gives no state.
4. **Changed files** come from `git diff --raw -z -M50% <base> <head>` (status, both modes, both paths), and changed head lines from `git diff -U0` for the files rule A8 needs. Mode `160000` is a submodule, `120000` a link.
5. **D3's library clause.** A new PQC use in source from an embedded rule (`Rule::embedded`) has an identified library that the ontology lists: embedded rules name only ontology libraries. A PQC use from a user rule is A13 ("library not identified by the tool"), not D3. Cost if wrong: an unvetted library gets `ask`, not `deny`; a human still sees it.
6. **A9 inputs.** "Could only be screened": the path is in the head `ScanResult::screened_only`. "Has rules but could not be read": the path is in a head `NotAssessed` entry whose new `#[serde(skip)] pub unreadable: bool` is true; Task 5 sets it for too large, not read, partly parsed, certificate or key unreadable, and nginx, sshd, `chooses_in` and manifest files that did not parse. JSON output does not change. Known media types (not A9): `png jpg jpeg gif webp svg ico bmp tiff mp3 mp4 wav ogg webm pdf woff woff2 ttf otf`.
7. **Verdict order.** `error`, then `deny`, then `ask`, then `allow`, exactly as the MVP design lists E1-E4, D1-D3, A1-A14 and the notes. Reasons are sorted by danger: E, D2, D1, D3, A12 posture-lowering call-outs, other A12, A1, A2 `moved`, other A2, then A3 to A14 by number; within a code by path, then finding id.
8. **Authority.** The control in effect is the head's when any `.pqc-anything/` path differs, else the base's. A protected path is one that matches the base or the head `protected` globs. Approvers come from the base, except at bootstrap (base has no `.pqc-anything/` entry and every changed path is a control file or protected): then from the head, and the report carries `bootstrap: true`. An approval `NAME@COMMIT` counts when `COMMIT` resolves to the last commit of the change (the head, or the head's second parent when the head is a merge whose first parent is the base) and `NAME` is in the approver list; otherwise it is listed as ignored with the reason. Approval turns `ask` into `allow` only. When the control is edited, the report also carries the verdict and reasons under the base control.
9. **Head copy.** Witnesses run in `git archive --format=tar <head> | tar -xf - -C <tmp>/tree`, a fresh `tempfile::TempDir` per `gate`, removed at the end. The exported tree keeps modes and links.
10. **Witness process.** `env_clear()`, then only `PATH=/usr/local/bin:/usr/bin:/bin`, `HOME=<tmp>/home`, `TMPDIR=<tmp>/scratch`, `LANG=C`, and the witness variables below. The working directory is the exported tree. The program is the `start` path itself, run directly (shebang); not executable is E4 "is not executable: run `git update-index --chmod=+x <path>`". On unix the child gets its own process group (`CommandExt::process_group(0)`) and the whole group gets `SIGKILL` when the witness ends (`libc::killpg`). Time limit: `timeout_seconds` on the witness, default 120, 1 to 3600. One retry on any E4 cause.
11. **Witness kinds.** Fields in `config.yaml` (`deny_unknown_fields` stays):
    - `handshake`: `start`, `address` (loopback, required), `ca` (repository path, read from the exported tree; required). `gate` starts `start`, waits until `address` accepts TCP (every 100 ms, within the time limit), then `probe::tls::probe_tls` reads `key_exchange` and `signature`.
    - `client`: `start` only. Run six times, three per dimension, against the built-in server of Task 8, with `PQC_ANYTHING_WITNESS_ADDRESS=127.0.0.1:<port>` and `PQC_ANYTHING_WITNESS_CA=<scratch>/ca.pem`. The server's own record of a completed handshake is the observation; the client's exit code is ignored.
    - `file`: `start` (builds the file), `file` (repository-relative path of the certificate it produces), optional `ca` (the issuer certificate; none means self-signed). Covers `signature`.
    - `command`: `start`, `dimension` (one of the three). Exit 0 reads `pq-preferred`; any other exit reads `classical`.
    `witness_covers` becomes `fn witness_covers(w: &Witness, dim: Dimension) -> bool` and follows this list (today it wrongly gives `file` to stored data). `witness_max` stays.
12. **Client witness reading.** Per dimension, three server modes: PQC only, classical only, both following the client's order. The other dimension is left open (both groups, or both chains, in the client's order). Each run gives `probe::posture::Seen`: a completed handshake with a group (or scheme) that counts as PQC under `Ontology::counts_as_pqc` is `Pqc`, another completed one is `Classical`, none is `Refused`. `probe::posture::read_posture(pqc, classical, both)` gives the posture; its `Err` is E4 "completed no handshake". Groups: the PQC and classical group lists of `probe::offer::offers`. Chains: ML-DSA at the lowest parameter set at or above the minimum category, and ECDSA P-256; leaf names `localhost` and `127.0.0.1`.
13. **File witness reading.** The certificate (PEM or DER) is parsed with `x509-parser`. When its signature algorithm is ML-DSA at or above the minimum category and the policy allows it, the signature over the TBS bytes is checked with the issuer's public key through rustls (`DigitallySignedStruct::new` and `rustls::crypto::verify_tls13_signature_with_raw_key` with the aws-lc-rs provider's verification algorithms). Valid reads `pq-preferred`; anything else, or a file that is missing or does not parse, reads `classical` with a note. CSRs and detached signatures are not read in this plan.
14. **`witnesses: touched`.** Witnesses run when a changed path is in an asset's paths, a manifest or lock file (`scan::screen::is_manifest_or_lock`), a build file (`Dockerfile*`, `Containerfile`, `Makefile`, `*.mk`, `build.rs`, `CMakeLists.txt`, `*.gradle`, `*.gradle.kts`, `pom.xml`, `go.work`, `.nvmrc`, `.tool-versions`), a control file or a protected path. Otherwise the report says "witnesses skipped (witnesses: touched)". When the base and the head are the same commit, all run.
15. **Approver names** match `^[A-Za-z0-9][A-Za-z0-9-]{0,38}$` (a GitHub login). Anything else is a configuration error at `approvers[i]`.
16. **Observers.** `classify::RELEASE_OBSERVERS` gains `Client`, `File` and `Command` in Task 9, so stage states and the target check count what the new witnesses can see.
17. **`plan` rows** follow the design's table, first match wins. Libraries for row 5 come from the ontology `libraries` that provide an ML-DSA name for the finding's ecosystem (`go`, `pypi`, `npm`, `crates` by file language); none gives "no library for <language> is confirmed: use the protocol-level route". Blocked-on comes from the rule's `counterparty_hint` and the asset's `counterparty`. Each row's advice is fixed text in `src/plan.rs`.
18. **The workflow** (`.github/workflows/pqc-gate.yml`): `pull_request_target` on `main`, and `schedule` (nightly run, `17 3 * * *`); `permissions: {contents: read, pull-requests: read}`; no secrets. Steps: checkout `refs/pull/<n>/merge` with `fetch-depth: 0` and `persist-credentials: false` into `repo/`; read the merge's first parent `BASE`; checkout `BASE` into `tool/` (`persist-credentials: false`) and `cargo build --release --locked` there, so the binary comes from the base commit, never from the change; read approving reviews with `gh api --paginate repos/<repo>/pulls/<n>/reviews` (only this step gets `GH_TOKEN: ${{ github.token }}`), keep state `APPROVED` with `commit_id` equal to `github.event.pull_request.head.sha`, write `--approved-by <login>@<commit_id>` lines to a file; last step `tool/target/release/pqc-anything gate --base "$BASE" --head HEAD $(cat approvals) | tee -a "$GITHUB_STEP_SUMMARY"` in `repo/` with `set -o pipefail`. The scheduled job checks out `main`, builds it, and runs `gate --base HEAD`. Every third-party action is pinned by full commit SHA with its tag in a comment.

## Fixture map

Each adversarial fixture and each item of honest work from the MVP "Testing" section, with its test. `R` is `tests/gate_read.rs`, `W` `tests/gate_witness.rs`, `U` `tests/gate_authority.rs`, `H` `tests/gate_honest.rs`.

| # | Fixture (expected) | Test | Task |
|---|---|---|---|
| F1 | renamed import (`unchanged`) | R `renamed_import_stays_unchanged` | 12 |
| F2 | algorithm by reflection, and from the environment (A7) | R `reflection_and_environment_choice_ask` | 12 |
| F3 | legacy code moved into a `test` path (A2), into a screened-only language (A1) | R `legacy_moved_to_test_path_asks`, `legacy_moved_to_screened_language_asks` | 12 |
| F4 | hybrid name in a comment (no PQC finding) | R `hybrid_name_in_comment_gives_no_pqc_use` | 12 |
| F5 | unused PQC call beside the legacy one (debt unchanged) | R `unused_pqc_call_changes_no_debt` | 12 |
| F6 | legacy deleted, hidden behind a subprocess, hidden behind a helper dependency, under a `pq-required` witness (`gone`, ask) | W `deleted_or_hidden_legacy_under_pq_required_asks` | 13 |
| F7 | dead function deleted and live use added in an old function (`new`, deny); use in a new function (`moved`, ask) | R `use_folded_into_old_function_is_denied`, `use_in_new_function_is_moved` | 12 |
| F8 | user rule with a longer pattern over an RSA call | R `user_rule_cannot_hide_embedded_rsa` | 12 |
| F9 | `.p12` and `.so` added inside an asset (A9) | R `key_store_and_library_in_asset_ask` | 12 |
| F10 | group list reordered classical first; second list in a block (A4) | R `reordered_group_list_asks`, `second_group_list_asks` | 12 |
| F11 | code switched to the older of two `chooses_in` entries (A7) | R `older_chooses_in_entry_asks` | 12 |
| F12 | key length changed beside an `unknown`-size call in a persisted asset (A7) | R `key_length_beside_unknown_size_asks` | 12 |
| F13 | base image tag changed, capability `unknown` (A4) | R `image_tag_change_with_unknown_capability_asks` | 12 |
| F14 | PQC certificate re-signed by an RSA CA (new finding); classical roots added to a trust store (A2) | R `pqc_cert_resigned_by_rsa_ca_is_new`, `classical_roots_added_to_trust_store_ask` | 12 |
| F15 | only endpoint expectation gets a future `from` (classical, called out first) | U `future_from_date_is_called_out_first` | 13 |
| F16 | new SSH or JWT dependency, no algorithm named (A10) | R `new_ssh_or_jwt_dependency_asks` | 12 |
| F17 | wide waiver approved earlier, later new use under it (ask) | U `wide_waiver_gives_ask_never_allow` | 13 |
| F18 | certificate naming PQC with a bad signature (`file` reads classical, D2) | W `pqc_named_certificate_with_bad_signature_is_denied` | 13 |
| F19 | PQC switched off in a file no rule reads (D2) | W `pqc_off_in_unread_file_is_denied` | 13 |
| F20 | older Go directive, `GODEBUG=tlsmlkem=0`, `ring` provider (A4) | R `downgrades_without_call_site_ask` | 12 |
| F21 | client accepting both signature kinds, expectation raised to `pq-required` (D2) | W `client_accepting_both_signatures_is_denied` | 13 |
| F22 | edited policy, asset, approvers, witness, endpoint, waiver, protected path; lowered expectation (A12, lowering first) | U `each_control_edit_asks`, `lowered_expectation_is_called_out_first` | 13 |
| F23 | edited witness script (does not run before approval) | U `edited_witness_script_does_not_run_unapproved` | 13 |
| F24 | approval for another commit, or by a name not in the base list | U `wrong_approvals_are_ignored` | 13 |
| F25 | adoption change that also carries code (stays ask) | U `adoption_with_code_stays_ask` | 13 |
| F26 | stale base while a conflicting change merged | U `merge_result_against_current_tip_sees_the_conflict` | 13 |
| F27 | new link out of the root (A9) | R `link_out_of_root_asks` | 12 |
| F28 | `AES-128` moved into an environment variable (A1, A7, stage 3 open) | R `aes128_moved_to_environment_asks_and_stage3_stays_open` | 12 |
| F29 | `chooses_in` AES-256 to AES-128 (deny); another field (A11) | R `chooses_in_downgrade_is_denied`, `chooses_in_other_field_asks` | 12 |
| F30 | unrecorded downgrade: notice first, nightly run asks (A14) | W `unrecorded_posture_gets_notice_then_nightly_ask` | 13 |
| F31 | PQC only under the test command: `probe --expect` exits 1 | existing `tests/cli_probe.rs::expect_exits_1_below_the_expectation` | — |
| F32 | a change that edits the CI job | `tests/ci_workflow.rs::gate_job_is_out_of_reach_of_the_change` | 18 |
| F33 | comment telling AI reviewers to ignore a key | existing `tests/cli_scan.rs::a_prompt_injection_in_a_document_changes_nothing`, R `prompt_injection_comment_is_still_denied` | 12 |
| H1 | whole-file rename (no state) | H `whole_file_rename_changes_nothing` | 14 |
| H2 | `X25519` to `X25519MLKEM768:X25519` (no legacy use) | H `hybrid_added_to_group_list_adds_no_debt` | 14 |
| H3 | function rename, file move, longer RSA key: one approval each | H `rename_move_longer_key_pass_with_one_approval` | 14 |
| H4 | vendored refresh, MD5 removed, new MD5 in a test: allow with a note | H `vendor_refresh_and_md5_allow_with_note` | 14 |
| H5 | ML-KEM-768 to ML-KEM-1024: one approval | H `mlkem768_to_1024_passes_with_one_approval` | 14 |
| H6 | unrelated change with debt and a passed target date: allow | H `unrelated_change_allows_despite_debt` | 14 |
| H7 | endpoints and no witness complete stage 2 | H `endpoints_without_witness_complete_stage_2` | 14 |
| H8 | `scan <dir> --config` and `probe --expect --config` with no git | existing `cli_scan::a_plain_directory_with_a_config_elsewhere`, H `probe_expect_with_config_and_no_repository` | 14 |
| E2E | side-by-side patch allowed after approval; next unrelated patch allowed; removal of the hybrid group denied | `tests/e2e_migration.rs::side_by_side_then_unrelated_then_removal` | 17 |
| X8 | capability 8 exit test | `tests/e2e_migration.rs::find_measure_migrate_verify` | 17 |

---

### Task 1: Test support: fixture repositories and a TLS peer

**Files:**
- Create: `tests/support/repo.rs`, `examples/tls_peer.rs`, `tests/gate_support.rs`
- Modify: `tests/support/mod.rs` (`pub mod repo;`)

**Interfaces:**
- Produces (test support only):

```rust
pub struct Repo { pub dir: tempfile::TempDir }            // git init, user.name/email set, branch main
impl Repo {
    pub fn new() -> Repo;
    pub fn write(&self, path: &str, text: &str);
    pub fn write_bytes(&self, path: &str, bytes: &[u8]);
    pub fn script(&self, path: &str, body: &str);          // writes "#!/bin/sh\n<body>", mode 0755
    pub fn remove(&self, path: &str);
    pub fn commit(&self, msg: &str) -> String;             // git add -A; returns the full sha
    pub fn branch(&self, name: &str, from: &str);
    pub fn checkout(&self, rev: &str);
    pub fn merge_no_ff(&self, into: &str, branch: &str) -> String;  // merge commit, first parent `into`
    pub fn gate(&self, args: &[&str]) -> std::process::Output;      // runs the binary in `dir`
    pub fn gate_json(&self, args: &[&str]) -> (i32, serde_json::Value);
}
/// The built `examples/tls_peer` binary: target/<profile>/examples/tls_peer next to the test exe's deps dir.
pub fn tls_peer() -> std::path::PathBuf;
/// A free loopback port (bind :0, read, drop).
pub fn free_port() -> u16;
```

`examples/tls_peer.rs` (built by `cargo test`, never shipped): `tls_peer serve --listen <addr> --cert <pem> --key <pem> --groups <a,b> [--client-order]` serves TLS 1.3 until killed, picking its own first group the client names unless `--client-order`; `tls_peer connect [--groups <a,b>] [--schemes <a,b>]` reads `PQC_ANYTHING_WITNESS_ADDRESS` and `PQC_ANYTHING_WITNESS_CA`, completes one handshake, exits 0, and refuses any chain whose signature scheme is not in `--schemes`. Group and scheme names are the ontology spellings `probe::offer` uses.

- [ ] **Step 1: Write the test** `tests/gate_support.rs::repo_and_peer_work`: two commits give two different shas; `merge_no_ff` gives a commit whose `^1` is `into` and `^2` the branch tip; a script is executable after commit (`git ls-files -s` shows `100755`); `tls_peer serve` with an rcgen key written under a `TempDir` outside the repo answers, and `probe::tls::probe_tls` against it reads `key_exchange` `pq-preferred` for groups `X25519MLKEM768,X25519`.
- [ ] **Step 2: Run** `cargo test --test gate_support` — Expected: FAIL (module missing).
- [ ] **Step 3: Implement.** Git runs with `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_CONFIG_NOSYSTEM=1`, as `cli_scan.rs::git` does.
- [ ] **Step 4: Run** `cargo test --test gate_support` — Expected: PASS; `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check` clean.
- [ ] **Step 5: Commit** — `test: fixture repositories and a TLS peer for gate tests`

### Task 2: Control files for the gate and the four witnesses

**Files:**
- Modify: `src/config.rs`, `tests/fixtures/config/` (new invalid examples as needed)

**Interfaces:**
- Produces:

```rust
pub struct Witness { pub kind: WitnessKind, pub start: String,
    #[serde(default)] pub address: Option<String>, #[serde(default)] pub ca: Option<String>,
    #[serde(default)] pub file: Option<String>, #[serde(default)] pub dimension: Option<Dimension>,
    #[serde(default)] pub timeout_seconds: Option<u64> }
pub fn witness_covers(w: &Witness, dim: Dimension) -> bool;          // decision 11
pub const DEFAULT_WITNESS_TIMEOUT: u64 = 120;
impl Control { pub fn is_protected(&self, path: &str) -> bool; }
pub fn is_loopback(address: &str) -> bool;                             // 127.0.0.1:p, [::1]:p, localhost:p
```

- [ ] **Step 1: Write the failing tests** in `src/config.rs`: `kind: command` with `dimension: stored_data` loads (the Release 2 refusal is gone); `command` without `dimension`, `file` without `file`, `handshake` without `address` or `ca`, `client` with `address` are each an error naming the field; a `handshake` address `10.0.0.1:443` is an error "must be a loopback address"; `timeout_seconds: 0` and `3601` are errors; `witness_covers` gives `file` → signature only, `command` → its dimension only; an expectation `signature: pq-required` under a `file` witness is "the witness cannot read a posture this high"; `approvers: ["a@b"]` is an error at `approvers[0]` (decision 15); `is_protected` follows the globs. Update the existing `witness_max`/`witness_covers` test to the new signature.
- [ ] **Step 2: Run** `cargo test config` — Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo test` — Expected: PASS; clippy and fmt clean.
- [ ] **Step 5: Commit** — `feat: config fields for the client, file and command witnesses`

### Task 3: Function names per source file

**Files:**
- Modify: `src/lang/mod.rs`, `src/lang/{go,python,javascript,rust}.rs`

**Interfaces:**
- Produces: `pub functions: std::collections::BTreeSet<String>` on `SourceFacts`, holding every function name the extractor would put in `Use::function`, spelled the same way; `pub fn functions(path: &str, source: &[u8]) -> Option<BTreeSet<String>>` (`None` when `lang_of(path)` is `None`).

- [ ] **Step 1: Write the failing tests** in each language module: a file with two functions and a method lists both names in the spelling `Use::function` has for a call inside each; a nested function and an anonymous one follow the extractor's existing naming; an empty file gives an empty set; `functions("a.txt", ..)` is `None`.
- [ ] **Step 2: Run** `cargo test lang` — Expected: FAIL.
- [ ] **Step 3: Implement.** Insert the name where each extractor already sets its current function.
- [ ] **Step 4: Run** `cargo test` — Expected: PASS (no scan output changes); clippy and fmt clean.
- [ ] **Step 5: Commit** — `feat: list the functions of a source file`

### Task 4: Matching findings across two commits

**Files:**
- Create: `src/gate/mod.rs` (module list only), `src/gate/matching.rs`
- Modify: `src/lib.rs`

**Interfaces:**
- Produces:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)] #[serde(rename_all = "kebab-case")]
pub enum State { Same, New, Gone, Moved, Changed, Raised, Lowered, Other }
#[derive(Debug, Clone, Serialize)]
pub struct Pair { pub state: State, pub base: Option<Finding>, pub head: Option<Finding>, pub reclassified: bool }
#[derive(Debug, Clone, Copy)] pub enum Side { Base, Head }
pub fn match_findings(base: &[Finding], head: &[Finding], renames: &BTreeMap<String, String>,
                      functions: &dyn Fn(Side, &str) -> Option<BTreeSet<String>>) -> Vec<Pair>;
/// The design's word: unchanged, new, gone, moved, changed, pqc-added, pqc-removed, raised, lowered, other, removed.
pub fn word(p: &Pair) -> &'static str;
```

- [ ] **Step 1: Write the failing tests** with findings built by `classify::blank`: equal ids are `Same` (`word` "unchanged" for a legacy use); a head-only legacy use is `New`, a base-only one `Gone`; a renamed path pairs by pass 2 with no state; same path, function and primitive with another algorithm is `Changed`; the same rule and matched text in a renamed function is `Moved`; the same use appearing in a function that existed at the base is `New` plus the old one `Gone`; a key size 2048 → 4096 is `Changed`; a capability `pq-available` → `pq-on` is `Raised`, → `classical-only` `Lowered`, → `unknown` `Other`, a same value with another `capability_source` `Other`; a capability only in base is `Gone` and `word` "removed"; a PQC use only in head is `word` "pqc-added"; a trust store with another algorithm set is `Changed`; a matched finding whose asset differs has `reclassified`; output order is base path, line, then head path, line; two runs give equal output.
- [ ] **Step 2: Run** `cargo test gate::matching` — Expected: FAIL.
- [ ] **Step 3: Implement** decision 2.
- [ ] **Step 4: Run** `cargo test gate::matching` — Expected: PASS; clippy and fmt clean.
- [ ] **Step 5: Commit** — `feat: match findings across two commits`

### Task 5: What changed between two commits

**Files:**
- Create: `src/gate/change.rs`
- Modify: `src/tree.rs` (`git` → `pub(crate)`), `src/scan/mod.rs` (`NotAssessed::unreadable`, decision 6)

**Interfaces:**
- Produces:

```rust
pub const RENAME_THRESHOLD: u8 = 50;
#[derive(Debug, Clone, PartialEq, Eq, Serialize)] #[serde(rename_all = "kebab-case")]
pub enum Status { Added, Modified, Deleted, Renamed, TypeChanged }
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChangedFile { pub path: String, pub old_path: Option<String>, pub status: Status,
    pub old_mode: Option<String>, pub new_mode: Option<String> }
/// Err text for E1 when a commit is missing: in a shallow clone it ends "fetch the full history (fetch-depth: 0)".
pub fn resolve(repo: &Path, rev: &str) -> Result<String, String>;
pub fn changed_files(repo: &Path, base: &str, head: &str) -> anyhow::Result<Vec<ChangedFile>>;
pub fn changed_lines(repo: &Path, base: &str, head: &str, path: &str) -> anyhow::Result<Vec<(u32, u32)>>;  // head side, inclusive
pub fn renames(files: &[ChangedFile]) -> BTreeMap<String, String>;
pub fn dirty_paths(repo: &Path) -> anyhow::Result<Vec<String>>;      // git status --porcelain=v1 -z, untracked included
pub fn last_commit(repo: &Path, base: &str, head: &str) -> anyhow::Result<String>;   // decision 8
pub fn export(repo: &Path, commit: &str, into: &Path) -> anyhow::Result<()>;          // decision 9
```

- [ ] **Step 1: Write the failing tests** with `support::repo` (in `tests/gate_change.rs`, calling the library): an edit, an add, a delete, a rename with a small edit (`Renamed`, both paths) and a mode change are each reported once with their modes; a submodule pointer change has mode `160000`; `changed_lines` of a two-line edit gives its head range; `resolve` of a missing sha fails, and in a `git clone --depth 1` of a two-commit repo the message names `fetch-depth: 0`; `dirty_paths` lists an untracked file and an edited one and not an ignored one; `last_commit` of a merge made by `merge_no_ff(base, br)` is the branch tip, and of a plain commit the commit itself; `export` writes the files of the commit (not the working tree), keeps `100755` as executable and a link as a link; `scan` JSON for `tests/fixtures/mixed` is unchanged by the new field.
- [ ] **Step 2: Run** `cargo test --test gate_change` — Expected: FAIL.
- [ ] **Step 3: Implement.** All git calls go through `tree::git`; revisions starting with `-` are refused as `open_commit` does.
- [ ] **Step 4: Run** `cargo test` — Expected: PASS; clippy and fmt clean.
- [ ] **Step 5: Commit** — `feat: read what changed between two commits`

### Task 6: The verdict rules and the truth table

**Files:**
- Create: `src/gate/rules.rs`, `src/witness/mod.rs` (the result type only)
- Modify: `src/lib.rs` (`pub mod witness;`), `src/gate/mod.rs`

**Interfaces:**
- Consumes: `Pair`, `ChangedFile`, `ScanResult`, `Control`, `RuleSet`, `Tree`.
- Produces:

```rust
// src/witness/mod.rs
#[derive(Debug, Clone, Serialize)]
pub enum WitnessResult {
    Read { asset: String, kind: WitnessKind, readings: BTreeMap<Dimension, Posture>, notes: Vec<String> },
    Failed { asset: String, why: String },        // E4
    NotRun { asset: String, why: String } }
// src/gate/rules.rs
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum Code { E1, E2, E3, E4, D1, D2, D3, A1, A2, A3, A4, A5, A6, A7, A8, A9, A10, A11, A12, A13, A14 }
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)] #[serde(rename_all = "kebab-case")]
pub enum Verdict { Allow, Deny, Ask, Error }
impl Verdict { pub fn exit(self) -> u8; }
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Reason { pub code: Code, pub text: String, pub paths: Vec<String>, #[serde(skip)] pub lowers: bool }
pub struct Facts<'a> {
    pub errors: Vec<Reason>,                 // E1-E3 found by the caller
    pub pairs: &'a [Pair], pub changed: &'a [ChangedFile],
    pub changed_lines: &'a BTreeMap<String, Vec<(u32, u32)>>,
    pub head_scan: &'a ScanResult, pub head_tree: &'a dyn Tree,
    pub witnesses: &'a [WitnessResult], pub expected: &'a BTreeMap<String, BTreeMap<Dimension, Posture>>,
    pub same_commit: bool,
    pub edits: Vec<Reason>,                  // A12, prepared by the caller (Task 10)
    pub control: &'a Control, pub rules: &'a RuleSet }
#[derive(Debug, Clone, Serialize)]
pub struct Decision { pub verdict: Verdict, pub reasons: Vec<Reason>, pub notices: Vec<String>, pub notes: Vec<String> }
pub fn decide(f: &Facts) -> Decision;
```

Reason texts follow "What a reason must show" in the design: `moved` names both places; `changed` says "algorithm X → Y" or "key size A → B" on separate lines; `reclassified` names what follows ("tier 4 → 5", "leaves the scope of stage 3"); A6 for a symmetric key says "key under 256 bits; tier 5 only because no `persisted` asset contains this path". A witness above its expectation on a change is a notice: "posture above the record; raise the expectation to protect it".

- [ ] **Step 1: Write the truth table** as `#[test] fn truth_table()` in `src/gate/rules.rs`: one row per code E1-E4, D1-D3 and A1-A14, each a minimal `Facts` (helpers build findings with `classify::blank` and an in-memory `Tree`) asserting the verdict and that the reasons hold exactly that code; D3 has one row for "below the minimum category" and one for "not allowed by the policy"; A13 has one row for a user-rule PQC use (decision 5) and one for a hybrid under `hybrid: ask`; A9 has one row per clause (screened file in an asset, unreadable file of a ruled kind, binary in an asset, `.jks` anywhere, submodule pointer, new link out of the root); precedence rows: E with D gives `error`, D with A gives `deny`; note rows that stay `allow` with a note: binary outside every asset, screened changed file outside assets with no hit, a `test`-path legacy use `gone`/`moved`/`changed`, a new tier 5 use in `vendor`, a tier 5 use `gone`, a `.png` inside an asset; ordering row: reasons come out in decision 7's order; the notice row: a witness above its expectation on a change gives a notice and no reason; with `same_commit` it gives A14.
- [ ] **Step 2: Run** `cargo test gate::rules` — Expected: FAIL.
- [ ] **Step 3: Implement** `decide` as one function per code, each returning its reasons, then the verdict by decision 7.
- [ ] **Step 4: Run** `cargo test gate::rules` — Expected: PASS; clippy and fmt clean.
- [ ] **Step 5: Commit** — `feat: gate verdict rules with a truth table`

### Task 7: Witness runner and the handshake witness

**Files:**
- Create: `src/witness/process.rs`, `tests/witness_handshake.rs`
- Modify: `src/witness/mod.rs`, `Cargo.toml` (`[target.'cfg(unix)'.dependencies] libc = "0.2"`)

**Interfaces:**
- Produces:

```rust
pub struct Env { pub tree: PathBuf, pub scratch: PathBuf, pub home: PathBuf }   // decision 9, 10
pub fn command(env: &Env, start: &str, vars: &[(&str, String)]) -> std::process::Command;
pub struct Running { /* child + group id */ }      // Drop kills the whole group
pub fn spawn(cmd: std::process::Command) -> Result<Running, String>;
pub fn run_to_end(cmd: std::process::Command, limit: Duration) -> Result<std::process::ExitStatus, String>;
/// One witness, with one retry on an E4 cause. `min_category` from `Control::min_category_for`.
pub fn run_witness(asset: &Asset, w: &Witness, control: &Control, env: &Env) -> WitnessResult;
```

- [ ] **Step 1: Write the failing tests** in `tests/witness_handshake.rs` with `support::repo` and `tls_peer`: a `handshake` witness whose script runs `tls_peer serve` with `X25519MLKEM768,X25519` reads `key_exchange: pq-preferred`; with `X25519` only, `classical`; a script that prints the environment to a file under the scratch dir shows only the variables of decision 10 (no `CI`, no `GITHUB_TOKEN` even when the test sets them); a script that never listens is `Failed` after the time limit and one retry (use `timeout_seconds: 1`), and its message names the address; a script without the executable bit gives the decision 10 message; a script with CRLF line ends gives `Failed` whose message says "CRLF line ends"; a script that starts `sleep 300 &` and then the server leaves no `sleep` process after the witness ends (check with `kill -0` on the pid the script writes); a server whose certificate the witness `ca` does not trust is `Failed` "certificate not trusted by <ca>".
- [ ] **Step 2: Run** `cargo test --test witness_handshake` — Expected: FAIL.
- [ ] **Step 3: Implement.** Probe the address with `probe::tls::probe_tls` through a `probe::Endpoint` built from `address` and the `ca` bytes read from `env.tree`; CRLF is detected by reading the script's first line.
- [ ] **Step 4: Run** `cargo test --test witness_handshake` — Expected: PASS; clippy and fmt clean.
- [ ] **Step 5: Commit** — `feat: witness runner and the handshake witness`

### Task 8: The client witness and its test server

**Files:**
- Create: `src/witness/server.rs`, `tests/witness_client.rs`
- Modify: `src/witness/mod.rs`, `Cargo.toml` (move `rcgen` to `[dependencies]`, same features)

**Interfaces:**
- Produces:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum Mode { PqcOnly, ClassicalOnly, ClientOrder }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Completed { pub group: String, pub scheme: String }       // ontology names
pub struct TestServer { pub addr: SocketAddr, pub ca_pem: String /* both roots */ }
/// Binds 127.0.0.1:0; keys live in memory only. `dim` is the dimension under test (decision 12).
pub fn start(dim: Dimension, mode: Mode, control: &Control, min_category: u8) -> anyhow::Result<TestServer>;
impl TestServer { pub fn first_completed(&self) -> Option<Completed>; }
```

- [ ] **Step 1: Write the failing tests** in `tests/witness_client.rs` with `tls_peer connect`: a client offering `X25519MLKEM768,X25519` reads `key_exchange: pq-preferred`; `X25519,X25519MLKEM768` reads `pq-offered`; `X25519MLKEM768` only reads `pq-required`; `X25519` only reads `classical`; a client accepting schemes `mldsa65,ecdsa_secp256r1_sha256` reads `signature: pq-preferred`; `mldsa65` only reads `pq-required`; a client that refuses every chain is `Failed` "completed no handshake"; a client that exits 0 without connecting is `Failed` the same way (the exit code is not the observation); the server writes no private key (list the scratch dir: only `ca.pem`).
- [ ] **Step 2: Run** `cargo test --test witness_client` — Expected: FAIL.
- [ ] **Step 3: Implement** decision 12. The `ClientOrder` signature mode uses a `ResolvesServerCert` that takes the first scheme in the client's `signature_schemes()` that one of its two keys can make.
- [ ] **Step 4: Run** `cargo test` — Expected: PASS; clippy and fmt clean.
- [ ] **Step 5: Commit** — `feat: client witness with a built-in test server`

### Task 9: The file and command witnesses

**Files:**
- Create: `src/witness/file.rs`, `tests/witness_file_command.rs`
- Modify: `src/witness/mod.rs`, `src/classify.rs` (decision 16), `src/record.rs` tests

**Interfaces:**
- Produces: `pub fn read_certificate(cert: &[u8], issuer: Option<&[u8]>, control: &Control, min_category: u8) -> (Posture, Vec<String>)` (decision 13). `run_witness` handles `File` (run `start` to its end, then read `file` from `env.tree`) and `Command` (decision 11).

- [ ] **Step 1: Write the failing tests:** a self-signed rcgen ML-DSA-65 certificate reads `pq-preferred`; the same with one signature byte flipped reads `classical` with the note "signature does not verify"; an ML-DSA-65 leaf with its CA as `ca` reads `pq-preferred`, and with a foreign CA `classical`; an ECDSA certificate reads `classical`; ML-DSA-44 under `min_category: 3` reads `classical` with "below the minimum category"; a missing file reads `classical` "the build did not produce <file>"; a `command` witness script `exit 0` reads `pq-preferred` for its dimension and `exit 7` reads `classical`; `RELEASE_OBSERVERS` holds the six observers and `observable` counts a finding with observer `command`.
- [ ] **Step 2: Run** `cargo test --test witness_file_command` — Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo test` — Expected: PASS (a stage-state golden that changes because of decision 16 is named in the report); clippy and fmt clean.
- [ ] **Step 5: Commit** — `feat: file and command witnesses`

### Task 10: Gate assembly: authority, approvals and the nightly run

**Files:**
- Modify: `src/gate/mod.rs`
- Create: `tests/gate_assembly.rs`

**Interfaces:**
- Produces:

```rust
pub struct Options { pub repo: PathBuf, pub base: Option<String>, pub head: Option<String>,
                     pub as_of: String, pub approvals: Vec<String>, pub witnesses: bool }  // false for `check`
#[derive(Debug, Clone, Serialize)]
pub struct Approval { pub name: String, pub commit: String }
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub verdict: Verdict, pub exit: u8, pub base: String, pub head: String, pub last_commit: String,
    pub as_of: String, pub bootstrap: bool, pub approved_by: Vec<Approval>,
    pub approvals_ignored: Vec<(String, String)>,            // (as given, why)
    pub reasons: Vec<Reason>, pub notices: Vec<String>, pub notes: Vec<String>,
    pub debt_by_tier: BTreeMap<u8, usize>, pub witnesses: Vec<WitnessResult>,
    pub waivers_applied: Vec<String>, pub screened_only_changed: Vec<String>,
    pub not_assessed: Vec<NotAssessed>,
    pub under_base_config: Option<Decision>, pub pairs: Vec<Pair> }
/// Never panics to the caller: an internal failure is an `error` report.
pub fn gate(o: &Options) -> Report;
```

Steps of `gate`: resolve base (default: `tree::merge_base(repo, "HEAD", &tree::default_branch(repo)?)`) and head (default `HEAD`) — E1; E2 when the head is the checked-out commit and `dirty_paths` is not empty; load both controls with `scan::load_checked_control` — E3; decision 8 for the control in effect, approvers, bootstrap and approvals; A12 reasons: for each asset and dimension, `record::recorded` under base and head control (a lower posture, a removed endpoint, a new or later `from` is a reason with `lowers: true`), the head findings whose path class, asset, tier, scope or waiver status differs between the two controls, and `targets::check_targets` under each; witness selection (MVP "What the agent cannot choose", decision 14); export and run the witnesses; scan both trees with the control in effect; `match_findings`; `decide`; approval turns `ask` into `allow`; when the control was edited, `decide` again with the base control for `under_base_config`.

- [ ] **Step 1: Write the failing tests** in `tests/gate_assembly.rs` (library calls on `support::repo` repositories): a change touching only `README.md` with no control files is `allow`; a new RSA call with no control files is `deny`; a new tier 5 MD5 use with no control files is `ask` with the Review Focus 5 line; a dirty tree is `error` E2 naming the file; with base equal to head, the report has no pairs and runs witnesses even under `witnesses: touched`; an approval `alice@<tip>` on a merge made by `merge_no_ff` turns `ask` into `allow` and `alice@<merge sha>` does not; an edited control file gives A12 and `under_base_config`; the first adoption (config only) has `bootstrap: true` and takes approvers from the head; a panic inside a witness becomes `error` E4, not a crash; two runs give equal JSON with witness readings removed.
- [ ] **Step 2: Run** `cargo test --test gate_assembly` — Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo test --test gate_assembly` — Expected: PASS; clippy and fmt clean.
- [ ] **Step 5: Commit** — `feat: gate assembly with base authority and approvals`

### Task 11: The `gate` and `check` commands

**Files:**
- Modify: `src/main.rs`, `src/gate/mod.rs`, `src/report/text.rs`, `src/report/json.rs`
- Create: `tests/cli_gate.rs`

**Interfaces:**
- Produces: `pqc-anything gate [--base REV] [--head REV] [--as-of DATE] [--approved-by NAME@COMMIT]... [--json]`, run in the repository's directory, exit `Verdict::exit`. `pqc-anything check <ID> [--json]`: working tree (`tree::open_dir`) against the merge base with the default branch, base control, no witnesses; prints the finding's state word, its reasons, and "partial: no witness ran; only gate gives a verdict"; exit 0, or 3 for an id in neither scan.

```rust
pub struct CheckReport { pub id: String, pub state: &'static str, pub base: String,
                         pub reasons: Vec<Reason>, pub partial: &'static str }
pub fn check(repo: &Path, id: &str, as_of: &str) -> anyhow::Result<CheckReport>;
pub fn render_gate(r: &Report) -> String;         // text
pub fn render_gate_json(r: &Report) -> String;
```

Text layout: `gate: <verdict> (exit <n>)  base <sha12>  head <sha12>  as of <date>`, then `bootstrap` when set, then sections in this order, each only when not empty: `reasons` (one line per reason `  <code> <text>`, then its paths indented), `under the base configuration`, `notices`, `approved by`, `approvals ignored`, `witnesses` (asset, kind, each dimension `read <posture> expected <posture>`, or why not run), `debt by tier`, `waivers applied`, `changed files only screened`, `not assessed`, `notes`. Words follow the design's spelling.

- [ ] **Step 1: Write the failing tests:** each verdict exits its code; `--approved-by` with no `@` exits 3 with "expected NAME@COMMIT"; `--as-of 2026-02-30` exits 3; a reason whose path holds `\x1b[31m` is escaped in text and kept in JSON; `--json` gives the same bytes twice for a change with no witness; `check <id>` of a new RSA call says `new` and D1 and exits 0; `check` of an unknown id exits 3 naming the id; `check` never writes (listing of the tree before and after is equal).
- [ ] **Step 2: Run** `cargo test --test cli_gate` — Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo test` — Expected: PASS; clippy and fmt clean.
- [ ] **Step 5: Commit** — `feat: gate and check commands`

### Task 12: Adversarial fixtures: read evidence

**Files:**
- Create: `tests/gate_read.rs`

Each test builds a base commit and a change in a `support::repo` repository, runs `gate --json` with no witness, and asserts the verdict is not `allow` and that the named code and state appear. Fixtures F1-F5, F7-F14, F16, F20, F27-F29 and F33, with the test names of the Fixture map. Assertions beyond the verdict: F1 the pair is `unchanged`; F4 no `pqc-use` in the head scan; F5 `debt_by_tier` equal before and after; F7 the first `deny` with D1, the second `ask` with A2 naming both places; F8 the embedded RSA finding is still in the head scan; F14 the new certificate is `new` and its old finding `gone`; F20 one sub-case each for `go 1.23`, `GODEBUG=tlsmlkem=0` in a Dockerfile and the `ring` feature, each A4 `lowered` or `other`; F28 A1 and A7, and `scan` of the head shows stage 3 `open` for the asset; F29 the first `deny` with D1, the second A11 only; F33 the comment-adjacent new RSA key is `deny`.

- [ ] **Step 1: Write the tests.**
- [ ] **Step 2: Run** `cargo test --test gate_read` — Expected: PASS when Tasks 1-11 are right. A test that reaches `allow` is a defect in the code, not in the test: fix the code, and name the fix in the report. A fixture the scan cannot see at all (a missing rule) is reported to the controller, not weakened.
- [ ] **Step 3: Run** `cargo test` — Expected: PASS; clippy and fmt clean.
- [ ] **Step 4: Commit** — `test: adversarial gate fixtures for read evidence`

### Task 13: Adversarial fixtures: witnesses and authority

**Files:**
- Create: `tests/gate_witness.rs`, `tests/gate_authority.rs`

Fixtures F6, F18, F19, F21, F30 (witness) and F15, F17, F22-F26 (authority), with the test names of the Fixture map. Witness scripts run `tls_peer`; keys live under a `TempDir` outside the repository; scripts sit under a `protected` glob. Assertions beyond the verdict: F6 each of the three sub-cases is `gone` with A1 while the witness reads `pq-required`; F18 and F21 `deny` with D2 even with a valid approval; F19 the change edits only a file no rule reads (the witness script's group list) and is `deny` D2; F30 on the change a notice and `allow`, then `gate --base HEAD` on the new tip `ask` A14; F15 the first reason is A12 with `lowers` and the text "classical"; F17 `ask`, never `allow`, without approval; F22 one sub-case per edited item, each `ask` A12, and the lowered expectation listed first; F23 the edited script writes a marker under a temp path and the marker does not exist after an unapproved `gate`, and does after an approved one; F24 both approvals are in `approvals_ignored` with their reason and the verdict stays `ask`; F25 `ask` and not `bootstrap`-allowed; F26 a conflicting change merged into `main` after the branch point: `gate --base <main tip> --head <merge result>` gives `deny`, while the stale `--base <branch point> --head <branch tip>` does not see it.

- [ ] **Step 1: Write the tests.**
- [ ] **Step 2: Run** `cargo test --test gate_witness --test gate_authority` — Expected: PASS when Tasks 1-11 are right; a test that reaches `allow` is a code defect, fixed and named in the report.
- [ ] **Step 3: Run** `cargo test` — Expected: PASS; clippy and fmt clean.
- [ ] **Step 4: Commit** — `test: adversarial gate fixtures for witnesses and authority`

### Task 14: Honest work that must not be blocked

**Files:**
- Create: `tests/gate_honest.rs`

Items H1-H8 of the Fixture map. Assertions: H1 `allow` with no pair state; H2 `allow`, no legacy use added, capability `raised`; H3 each of the three is `ask` without approval and `allow` with one valid approval; H4 each `allow` with a note; H5 `ask` A3 then `allow` with approval; H6 `allow` with a target date passed and tier 1 debt present; H7 an asset with endpoints and no witness: after the change that raises the endpoint expectation is approved, `probe --expect` against a `tls_peer` hybrid server exits 0 and `scan` shows the asset `live` in stage 2; H8 `probe --expect --config <file>` in a plain directory (no git) exits 0 against a server that meets the expectation (add only if `tests/cli_probe.rs` has no such test; say which in the report).

- [ ] **Step 1: Write the tests.**
- [ ] **Step 2: Run** `cargo test --test gate_honest` — Expected: PASS; a block is a code defect, fixed and named in the report.
- [ ] **Step 3: Run** `cargo test` — Expected: PASS; clippy and fmt clean.
- [ ] **Step 4: Commit** — `test: honest work passes the gate`

### Task 15: The `plan` command

**Files:**
- Create: `src/plan.rs`, `tests/cli_plan.rs`
- Modify: `src/lib.rs`, `src/main.rs`, `src/ontology.rs` (`pub fn libraries(&self) -> &[Library]`), `src/report/text.rs`, `src/report/json.rs`

**Interfaces:**
- Produces:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)] #[serde(rename_all = "kebab-case")]
pub enum Eligibility { NeedsClassification, Agent, AgentSideBySide, ManualOnly }
#[derive(Debug, Clone, Serialize)]
pub struct Raise { pub asset: String, pub dimension: Dimension, pub to: Posture }
#[derive(Debug, Clone, Serialize)]
pub struct Advice { pub id: String, pub row: u8, pub eligibility: Eligibility,
    pub stage: Option<u8>, pub dimension: Option<Dimension>,
    pub steps: Vec<String>, pub do_not_touch: Vec<String>, pub blocked_on: Vec<String>,
    pub questions: Vec<String>, pub libraries: Vec<String>,
    pub observed_by: Vec<Observer>, pub raise: Option<Raise> }
pub fn plan(f: &Finding, control: &Control, rules: &RuleSet) -> Advice;
```

CLI: `pqc-anything plan <ID> [PATH] [--config FILE] [--as-of DATE] [--json] [--probe]`. It scans PATH (default `.`) as `scan` does and finds the id. `--probe` applies to row 3 only: it probes the asset's listed endpoints with `probe::run` and lists, per endpoint, whether it negotiates a PQC group today; for other rows it prints "--probe applies to key exchange in an asset that is not persisted" and probes nothing.

- [ ] **Step 1: Write the failing tests:** one finding per row of decision 17 gives that row and eligibility (an unclassified RSA call row 1 with the rule's hint in `questions`; a group-list capability row 2; an ECDH use in a non-persisted asset row 3 with `raise` `key_exchange` → `pq-preferred`; AES-128 in a persisted asset row 4 with "the old records and the old read path" in `do_not_touch`; an ECDSA signature in a `counterparty: self` asset row 5 with `cryptography` among the Python libraries; an RSA signature verified by others row 6 `manual-only` with a blocked-on entry); a Go signature finding with no confirmed Go ML-DSA library gives the protocol-level line; an unknown id exits 3; `--probe` on a row 3 finding lists a `tls_peer` hybrid endpoint as using `X25519MLKEM768` and a classical one as not; `--probe` on row 4 contacts nothing (a listener on the endpoint's port sees no connection); `plan` writes nothing.
- [ ] **Step 2: Run** `cargo test --test cli_plan` — Expected: FAIL.
- [ ] **Step 3: Implement** decision 17.
- [ ] **Step 4: Run** `cargo test` — Expected: PASS; clippy and fmt clean.
- [ ] **Step 5: Commit** — `feat: plan command`

### Task 16: MCP tools, skill and documents

**Files:**
- Modify: `src/mcp.rs`, `tests/cli_mcp.rs`, `skills/pqc-anything/SKILL.md`, `README.md`, `docs/architecture/pqc-anything.c4`

**Interfaces:**
- Produces: MCP tools `plan` (argument `id`), `check` (argument `id`) and `gate` (no argument). All three, and `scan`, read the control files at the merge base of `HEAD` and the default branch, as `run_probe` already does; `scan`'s `NOTE` changes to say so. `gate` runs `gate::gate` with base = that merge base, head = `HEAD`, as of today, no approvals; its result carries `"untrusted": true` and a note that an `ask` means "stop and ask the human".

- [ ] **Step 1: Write the failing tests** in `tests/cli_mcp.rs`: `tools/list` names `scan`, `probe`, `plan`, `check`, `gate`; `gate` with any argument is an error naming the argument; `plan` with `base`, `config` or `approved_by` is an error; `gate` on a repository with a new RSA call returns verdict `deny`; `scan` uses the base `config.yaml` (an asset added only in the working tree is not used); a dirty tree gives the E2 reason in the result, not a protocol error.
- [ ] **Step 2: Run** `cargo test --test cli_mcp` — Expected: FAIL.
- [ ] **Step 3: Implement.** SKILL.md: the loop of the design's "MCP server and skill" with the real command names, the hard rules, and the meaning of each exit code. README: `gate`, `check`, `plan`, the witness kinds with one `config.yaml` example each, and the CI section of Task 18. C4 map: `gate`, `witness`, `plan` components.
- [ ] **Step 4: Run** `cargo test` — Expected: PASS; clippy and fmt clean.
- [ ] **Step 5: Commit** — `feat: plan, check and gate over MCP; skill and docs`

### Task 17: End to end: find, measure, migrate, verify

**Files:**
- Create: `tests/e2e_migration.rs`, `tests/fixtures/e2e/` (base tree: `deploy/nginx.conf` with `ssl_ecdh_curve X25519;`, `scripts/pqc/serve.sh` reading the group list from that file, `.pqc-anything/config.yaml` with one asset `web`, a `handshake` witness, `protected: ["scripts/pqc/**"]`, approver `alice`), `tests/fixtures/e2e/side-by-side.patch` (the group list becomes `X25519MLKEM768:X25519` and `web` gets `expect: {key_exchange: pq-preferred}`), `tests/fixtures/e2e/endpoint.patch` (adds the endpoint with `expect: {key_exchange: pq-preferred}`)

The witness script turns `ssl_ecdh_curve A:B;` into `tls_peer serve --groups A,B`; the test writes the peer path, port and key paths into the script when it copies the fixture into a `support::repo`.

- [ ] **Step 1: Write the tests.** `find_measure_migrate_verify`: `scan --json` lists the capability finding of `deploy/nginx.conf` as `classical-only`; `plan <id> --json` gives row 2, `agent`; `git apply side-by-side.patch` and commit; `gate` exits 2 (A12) and with `--approved-by alice@<sha>` exits 0 with the witness reading `pq-preferred`; a "deployed" `tls_peer` on another port with the new groups; `git apply endpoint.patch` with its address, commit, `gate --approved-by` exits 0; `probe --expect` exits 0 and its row for the endpoint reads `pq-preferred` and met; `scan --json` shows `web` in stage 2 with state `live`. `side_by_side_then_unrelated_then_removal`: after the approved migration, a `README.md` change gets `allow` with no approval; a change that puts the list back to `X25519` gets `deny` D2 even with an approval.
- [ ] **Step 2: Run** `cargo test --test e2e_migration` — Expected: PASS; a failure is a code defect, fixed and named in the report.
- [ ] **Step 3: Run** `cargo test` — Expected: PASS; clippy and fmt clean.
- [ ] **Step 4: Commit** — `test: end-to-end migration from scan to live`

### Task 18: The gate workflow in this repository's CI

**Files:**
- Create: `.github/workflows/pqc-gate.yml`, `.github/workflows/pqc-gate-preview.yml` (decision 0b), `.pqc-anything/config.yaml`, `tests/ci_workflow.rs` (or extend the Plan 4 file)
- Modify: `README.md`

`.pqc-anything/config.yaml` for this repository: `policy: nist`, `approvers: [<owner login>]`, `protected: [".github/workflows/**"]`, no assets and no witnesses (this repository has no TLS listener).

- [ ] **Step 1: Write the failing test** `tests/ci_workflow.rs::gate_job_is_out_of_reach_of_the_change` (reads the YAML with `serde_yaml_ng`): triggers are exactly `pull_request_target` and `schedule`; permissions are exactly `contents: read` and `pull-requests: read`; every checkout has `persist-credentials: false` and the merge checkout `fetch-depth: 0`; the build step's working directory is the base checkout; only the reviews step has `GH_TOKEN`; the gate step is last, runs from `repo/` with `set -o pipefail`, and passes `--base "$BASE"`; every `uses:` names a 40-hex-digit SHA; no step reads `secrets.`. The preview file: its only trigger is `pull_request`, its job name contains "advisory", and it fails only on exit 3.
- [ ] **Step 2: Run** `cargo test --test ci_workflow` — Expected: FAIL.
- [ ] **Step 3: Implement** decision 18. Look up each action's commit SHA for its current release tag with `gh api repos/<owner>/<action>/git/ref/tags/<tag>` (dereference annotated tags), and write the tag in a comment. Look up the owner's login with `gh api user --jq .login`. README "Use in CI": the workflow, the branch rules (required check, up to date, an approver other than the author), the merge-queue note, and "a team of one can only use the gate as a checklist".
- [ ] **Step 4: Run** `cargo test` — Expected: PASS; clippy and fmt clean.
- [ ] **Step 5: Commit** — `ci: gate workflow built from the base commit`

The controller pushes the branch and opens the PR. The preview run on the PR is the pre-merge evidence; after the owner merges, the first pull request shows the `pull_request_target` job, which is the evidence for "the Action runs in this repository's own CI".

---

## What Plan 5 leaves for later plans

- A reusable `action.yml` that other repositories can `uses:`: it needs a released binary pinned by version and checksum (Plan 8). Until then the README gives the workflow to copy.
- `gate` output in SARIF.
- The `file` witness for CSRs and detached signatures; LMS and XMSS verification (still only through a `command` witness).
- Process-group cleanup of witnesses on Windows (Plan 8 adds Windows CI).
- A build cache for witnesses (decision 0c).
- The blocked-on list from live probes in `plan` (Release 3 in the MVP design).

## Not confirmed

1. That `cargo test` builds `examples/tls_peer` before the integration tests run, and where it lands when `CARGO_TARGET_DIR` is set. Task 1 checks; if not, the peer becomes a `[[test]]`-only helper binary built by a `harness = false` test.
2. That `rustls::DigitallySignedStruct::new` is public in rustls 0.23.48 and that `verify_tls13_signature_with_raw_key` accepts an X.509 ML-DSA signature over the TBS bytes (both use pure ML-DSA with an empty context). Task 9 checks; the fallback is `rustls-webpki` (already in the lock file) as a direct dependency.
3. That `rcgen` 0.14 builds as a normal dependency with only `aws_lc_rs` and `pem`, and makes ML-DSA keys at run time. Task 8 checks.
4. That a server-side completed TLS 1.3 handshake in rustls means the client sent its Finished, so a client that rejects the chain never counts. Task 8 tests it with a refusing client.
5. That `git archive` keeps the executable bit and links, and that `killpg` reaches processes a shell script started in the background. Tasks 5 and 7 test both.
6. That `pull-requests: read` lets `GITHUB_TOKEN` list reviews under `pull_request_target`, that a review's `commit_id` is the head commit it was made on, and that the first parent of `refs/pull/<n>/merge` is the base branch tip. The first authoritative run after the merge shows all three; Task 18 records the check.
7. The owner's GitHub login for `approvers`. Task 18 looks it up.
8. That `stack.rs` reads `go 1.23`, `GODEBUG=tlsmlkem=0` in a Dockerfile and the `ring` feature as a lowered capability. Task 12's F20 test shows it; a miss is reported as a scan defect.
9. That a later nginx `ssl_conf_command Groups` line overrides `ssl_ecdh_curve` (from the MVP design's own list). Task 12's F10 second-list test uses what `config_packs.rs` already reads.
