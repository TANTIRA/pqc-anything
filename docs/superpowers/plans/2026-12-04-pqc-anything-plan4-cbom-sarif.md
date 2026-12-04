# PQC Anything Plan 4: CBOM and SARIF Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `--cbom <FILE>` on `scan`, `probe` and `pcap` writes a CycloneDX 1.7 CBOM that validates against the committed CycloneDX 1.7 schema, and `scan --sarif <FILE>` writes a SARIF 2.1.0 log that validates against the committed SARIF schema and that GitHub code scanning accepts in this repository's own CI.

**Architecture:** The official schemas are committed under `tests/fixtures/schema/`. A test helper compiles them once with the `jsonschema` crate (a dev-dependency, no network) and every CBOM and SARIF test validates its output with it. `report::cbom` gains `pcap_cbom` and takes the loaded ontology instead of the embedded one. A new `report::sarif` turns a `ScanResult` into one SARIF run. A GitHub Actions workflow builds the binary, scans this repository, and uploads the SARIF file to code scanning.

**Tech Stack:** Rust 2024, `serde_json` (already used), `jsonschema` (dev-dependency only), GitHub Actions with `github/codeql-action/upload-sarif` pinned by commit SHA.

**Spec:** [GA capabilities roadmap](../specs/2026-12-04-ga-capabilities-roadmap.md), capabilities 5 and 6, on top of the [MVP design](../specs/2026-12-03-pqc-anything-mvp-design.md). Plan 3 (`pcap`) is on the branch below this one.

## Global Constraints

- Exit test, capability 5: "Output validates against the CycloneDX 1.7 JSON schema, which is committed as a fixture." This holds for `scan --cbom`, `probe --cbom` and `pcap --cbom`.
- Exit test, capability 6: "Output validates against the SARIF 2.1.0 schema, which is committed as a fixture. GitHub code scanning accepts the file in this repository's own CI."
- The CBOM stays at CycloneDX 1.7 (roadmap decision 7). `specVersion` is `"1.7"`.
- No test needs the network. The schema files are read from disk; any `$ref` to another schema resolves to a committed file, never to a URL.
- The same input gives the same output bytes on every run. No random serial number, no wall-clock time: timestamps come from `--as-of` (scan, probe) and are absent for pcap.
- No command writes into the directory it reads. `--cbom` and `--sarif` files are checked by the existing `check_cbom_target` rule (renamed `check_output_target`): outside the scanned tree, not a symbolic link, parent directory exists. For `pcap`, the output file must not be the capture file itself.
- Text from the scanned tree, an endpoint or a capture is untrusted. In JSON it stays a JSON string; nothing is interpolated into a URI scheme or key without escaping by `serde_json`.
- Commit trailer: `Co-Authored-By: Claude <model> <noreply@anthropic.com>` with the model that did the work. `git add` names files; never add `.claude/`, `site/` or `.playwright-mcp/`.

## Review Focus

1. **A finding on line 0 or a path with spaces or non-ASCII characters:** SARIF needs `startLine >= 1` and a valid URI reference. A path is percent-encoded per RFC 3986; a line below 1 omits `region`. Test in Task 4.
2. **An algorithm the ontology does not know:** the CBOM component has `primitive: "unknown"` and no `nistQuantumSecurityLevel`, and still validates. Test in Task 2.
3. **An empty result** (no findings, no sessions, no endpoints read): a valid CBOM with `components: []` and a valid SARIF run with `results: []`. Tests in Tasks 2, 3 and 4.
4. **Two findings that share algorithm and key size but differ in location:** one component with two occurrences, and `bom-ref` values unique across the BOM. Test in Task 2.
5. **A capture name or SNI with control characters or quotes:** kept as a JSON string, output still validates. Test in Task 3.

---

## Decisions

1. **Schemas.** Committed as downloaded, unedited, under `tests/fixtures/schema/`: `bom-1.7.schema.json`, `spdx.schema.json`, `jsf-0.82.schema.json`, `cryptography-defs.schema.json` from `github.com/CycloneDX/specification` tag `1.7`, directory `schema/`; `sarif-schema-2.1.0.json` from `github.com/oasis-tcs/sarif-spec`, `sarif-2.1/schema/`. `tests/fixtures/schema/SOURCES.md` lists each file's URL, the date and its SHA-256. The CycloneDX files are under the Apache 2.0 licence; SARIF's schema is OASIS; `SOURCES.md` says so.
2. **Validator.** `jsonschema` as a dev-dependency with default features off (no HTTP resolver). The referenced CycloneDX schemas are registered by their `$id` as local resources, so validation never touches the network. `format` keywords are validated (`date-time`, `uri`, `iri-reference`).
3. **Ontology.** `cbom`, `probe_cbom` and `pcap_cbom` take `&Ontology`. `scan` and `probe` pass the ontology they loaded (embedded plus `config.yaml` additions); `pcap` passes the embedded one. This removes the `shortcut:` comment in `src/report/cbom.rs` and the Plan 2 deferred item "the probe CBOM uses the embedded ontology".
4. **pcap CBOM.** One component per negotiated name (key exchange and signature) across all sessions, sorted by name. Each occurrence: `location` `"tls://<server>"` or `"ssh://<server>"` (the server's `ip:port`), `additionalContext` `"packet <first_packet>"`. Offered-only names are not components: the CBOM lists what was used. Each session that is not assessed, and each non-zero count other than `packets`, becomes a `metadata.properties` entry named `pqc-anything:not-assessed` with the same words the text output uses. No `metadata.timestamp` (a capture has no `--as-of`). `pcap` writes the CBOM file only with `--cbom`; it still never connects.
5. **SARIF shape.** `version` `"2.1.0"`, `$schema` `"https://json.schemastore.org/sarif-2.1.0.json"`, one run. `tool.driver`: `name` `"pqc-anything"`, `informationUri` the repository URL, `version` the crate version, `rules` one per distinct `Finding.rule`, sorted, each with `id` and `shortDescription.text` equal to the rule id (rule files carry no description). Results in `ScanResult.findings` order.
6. **SARIF result.** `ruleId` the finding's rule; `message.text`: `<algorithm or "unknown algorithm"> <kind words>: <matched>` (kind words: legacy use, post-quantum use, capability, selection, dependency, trust store); `locations[0].physicalLocation`: `artifactLocation` `{ "uri": <path, percent-encoded>, "uriBaseId": "%SRCROOT%" }` and `region.startLine` when the line is at least 1; `partialFingerprints` `{ "pqcAnythingFindingId/v1": <finding id> }`; `properties` with `kind`, `dimension`, `tier`, `labels`, `path_class` as the JSON output names them.
7. **SARIF level.** `error` when the finding has the `overdue` label; `warning` for a legacy use in a product path; `note` for everything else (post-quantum uses, capabilities, dependencies, test, vendor and doc paths, waived findings).
8. **Not assessed in SARIF.** Each `ScanResult.not_assessed` entry is a `toolExecutionNotifications` item (level `warning`) in `runs[0].invocations[0]`, with `executionSuccessful: true`. Nothing is dropped silently.
9. **CI.** `.github/workflows/code-scanning.yml` runs on push to `main`, on pull requests and on manual dispatch, on `ubuntu-latest`, with `permissions: contents: read, security-events: write`. Steps: checkout, `cargo build --release --locked`, `target/release/pqc-anything scan . --as-of <today> --sarif "$RUNNER_TEMP/pqc-anything.sarif"`, then `github/codeql-action/upload-sarif` with `category: pqc-anything`. Every third-party action is pinned by full commit SHA with its tag in a comment. Plan 8 adds the three-platform test workflow; this one only proves the upload.

---

### Task 1: Committed schemas and the validator

**Files:**
- Create: `tests/fixtures/schema/` (five schema files, `SOURCES.md`), `tests/support/schema.rs`, `tests/schema_fixtures.rs`
- Modify: `Cargo.toml` (`[dev-dependencies]` `jsonschema`), `tests/support/mod.rs`

**Interfaces:**
- Produces (test support):

```rust
/// Validates against bom-1.7.schema.json; Err lists each error as "<instance path>: <message>".
pub fn validate_cbom(v: &serde_json::Value) -> Result<(), Vec<String>>;
/// Validates against sarif-schema-2.1.0.json.
pub fn validate_sarif(v: &serde_json::Value) -> Result<(), Vec<String>>;
```

- [ ] **Step 1: Write the failing tests** in `tests/schema_fixtures.rs`: a minimal BOM (`bomFormat`, `specVersion` "1.7", `version` 1, one `cryptographic-asset` component with `cryptoProperties.assetType` "algorithm") passes; the same with `specVersion` "9.9" fails; a component with `nistQuantumSecurityLevel` 7 fails; a minimal SARIF log (version, one run, `tool.driver.name`, empty `results`) passes; one with `version` "2.0.0" fails; the SHA-256 of each schema file equals the value in `SOURCES.md`.
- [ ] **Step 2: Run** `cargo test --test schema_fixtures` — Expected: FAIL.
- [ ] **Step 3: Download and implement.** Download the five files (decision 1), unedited. Compile each validator once (`std::sync::OnceLock`), registering the referenced CycloneDX schemas by `$id`.
- [ ] **Step 4: Run** `cargo test --test schema_fixtures` — Expected: PASS; clippy and fmt clean; `cargo test` has no network access need (check with the network off if you can, else say so in the report).
- [ ] **Step 5: Commit** — `test: committed CycloneDX 1.7 and SARIF 2.1.0 schemas with a validator`

### Task 2: scan and probe CBOMs validate

**Files:**
- Modify: `src/report/cbom.rs`, `src/main.rs`, `src/mcp.rs` if it builds a CBOM, `tests/cli_scan.rs`, `tests/cli_probe.rs`

**Interfaces:**
- Produces: `pub fn cbom(r: &ScanResult, ont: &Ontology) -> Value`, `pub fn probe_cbom(rows: &[Row], as_of: &str, ont: &Ontology) -> Value`, `pub fn check_output_target(root: &Path, file: &Path, flag: &str) -> anyhow::Result<()>` (the old `check_cbom_target`, with the flag name in each message).

- [ ] **Step 1: Write the failing tests:** `scan --cbom` on `tests/fixtures/mixed` validates (decision 3 changes nothing there; the pinned golden bytes stay the same unless a schema fix requires a change, which the report names); `scan --cbom` on an empty directory gives `components: []` and validates; two findings with the same algorithm and key size in two files give one component with two occurrences and unique `bom-ref`s, validated; an algorithm added only in `config.yaml` gets its primitive and level from the loaded ontology; `probe --cbom` on the three-handshake loopback servers plus one dead endpoint validates and lists the dead endpoint under `pqc-anything:not-assessed`; an unknown SSH name gives `primitive: "unknown"` and validates.
- [ ] **Step 2: Run** `cargo test --test cli_scan --test cli_probe` — Expected: FAIL.
- [ ] **Step 3: Implement** decision 3 and the rename; fix whatever the schema rejects, field by field, naming each change and its schema path in the report.
- [ ] **Step 4: Run** `cargo test` — Expected: PASS; clippy and fmt clean.
- [ ] **Step 5: Commit** — `feat: scan and probe CBOMs validate against CycloneDX 1.7`

### Task 3: `pcap --cbom`

**Files:**
- Modify: `src/report/cbom.rs`, `src/main.rs`, `tests/cli_pcap.rs`, `README.md`

**Interfaces:**
- Consumes: `pcap::Analysis`, `report::text` count wording.
- Produces: `pub fn pcap_cbom(a: &Analysis, ont: &Ontology) -> Value`; `pqc-anything pcap <FILE> [--json] [--cbom <OUT>]`.

- [ ] **Step 1: Write the failing tests:** the committed fixture with `--cbom` writes a BOM that validates and has exactly the components `ECDSA`, `P-256`, `X25519MLKEM768`, `mlkem768x25519-sha256`, `ssh-ed25519`, sorted, with the occurrences of decision 4; two runs give the same bytes; a capture cut in the middle still writes a valid BOM with the sessions read and a `pqc-anything:not-assessed` property for the error, and exits 3; an empty capture (header only) gives `components: []`, valid; `--cbom` naming the capture file itself is refused with exit 3 and the file is unchanged; a session whose SNI holds `\x1b[31m"` gives a valid BOM (the SNI is not in the BOM, but the test proves no field breaks).
- [ ] **Step 2: Run** `cargo test --test cli_pcap` — Expected: FAIL.
- [ ] **Step 3: Implement** decision 4; README: one line under "Read a packet capture" for `--cbom`.
- [ ] **Step 4: Run** `cargo test` — Expected: PASS; clippy and fmt clean.
- [ ] **Step 5: Commit** — `feat: pcap --cbom`

### Task 4: `scan --sarif`

**Files:**
- Create: `src/report/sarif.rs`, `tests/cli_sarif.rs`
- Modify: `src/report/mod.rs`, `src/main.rs`, `README.md`

**Interfaces:**
- Produces: `pub fn sarif(r: &ScanResult) -> Value`; `pqc-anything scan [PATH] --sarif <FILE>` (with or alongside `--json` and `--cbom`).

- [ ] **Step 1: Write the failing tests** in `tests/cli_sarif.rs`: `scan tests/fixtures/mixed --sarif` validates against the SARIF schema; one result per finding, in finding order, with `ruleId`, `partialFingerprints` holding the finding id, and `uriBaseId` `%SRCROOT%`; every `ruleId` is in `tool.driver.rules`; levels follow decision 7 (one product legacy use is `warning`, one test-path use is `note`, an overdue finding with `--as-of` past its target date is `error`); a file named `a b/é.py` gives the URI `a%20b/%C3%A9.py`; a finding on line 0 has no `region`; not-assessed entries appear as notifications (decision 8); an empty directory gives a valid run with `results: []`; two runs give the same bytes; `--sarif` inside the scanned tree is refused with exit 3.
- [ ] **Step 2: Run** `cargo test --test cli_sarif` — Expected: FAIL.
- [ ] **Step 3: Implement** decisions 5-8. Percent-encode every byte outside RFC 3986 `unreserved` and `/`.
- [ ] **Step 4: Run** `cargo test` — Expected: PASS; clippy and fmt clean.
- [ ] **Step 5: Commit** — `feat: scan --sarif writes SARIF 2.1.0`

### Task 5: Code scanning in CI, and the docs

**Files:**
- Create: `.github/workflows/code-scanning.yml`, `tests/ci_workflow.rs`
- Modify: `README.md`, `skills/pqc-anything/SKILL.md`, `docs/architecture/pqc-anything.c4`

- [ ] **Step 1: Write the failing test** `tests/ci_workflow.rs` (reads the YAML with `serde_yaml_ng`, already a dependency): the workflow has the triggers, permissions and steps of decision 9; every `uses:` names a 40-hex-digit SHA; the scan step passes `--sarif` to a path under `$RUNNER_TEMP`.
- [ ] **Step 2: Run** `cargo test --test ci_workflow` — Expected: FAIL.
- [ ] **Step 3: Implement.** Look up the commit SHA for each action's current release tag with `gh api` and write the tag in a comment. README: a "Use in CI" section with the workflow; SKILL.md: `--sarif` and `pcap --cbom` in the command list; C4 map: `report` description names SARIF.
- [ ] **Step 4: Run** `cargo test` — Expected: PASS; clippy and fmt clean.
- [ ] **Step 5: Commit** — `ci: upload scan results to GitHub code scanning`

The controller pushes the branch, opens the PR, and checks that the workflow run is green and that `gh api repos/TANTIRA/pqc-anything/code-scanning/analyses` lists an analysis with tool `pqc-anything` for the PR's ref. That is the evidence for "GitHub code scanning accepts the file".

## What Plan 4 leaves for later plans

- Three-platform build and test CI, and release workflow (Plan 8).
- `gate` and `check` outputs in SARIF (Plan 5, if needed).

## Not confirmed

- The `jsonschema` crate's current version, its feature to switch off remote `$ref` resolution, and its API for registering local resources. Task 1 checks and names them in its report.
- Whether the CycloneDX 1.7 schema references `cryptography-defs.schema.json` by `$ref`, and which draft it declares. Task 1 checks.
- Whether GitHub code scanning on a pull request from a branch of the same repository accepts the upload with `security-events: write` only. Task 5's PR run shows it.
