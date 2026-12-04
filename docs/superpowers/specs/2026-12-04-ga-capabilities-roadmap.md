# PQC Anything: capabilities for general availability

Date: 2026-12-04. Status: intent set by the owner. This document adds to the
[MVP design](2026-12-03-pqc-anything-mvp-design.md). Where the two disagree,
the "Decisions" section below says which one holds.

## Intent

The owner compared PQC Anything with two open-source tools, `pqcutils`
(network audit) and `pqc-tools` (readiness tool set). The owner wants PQC
Anything to have their capabilities at general-availability grade, and to
keep what makes it different: it judges whether a migration really happened.

The owner's measure is **public use, not an MVP**: a person who has never
seen this repository can install the tool, run it on their own system, read
its output, and trust what it says. A capability that does not serve that
measure is left out, even when another tool has it.

## The capabilities

Each capability is done when its exit test passes in `cargo test`, on a
fixture or on a server that the test starts on the loopback address. No test
may need the public network.

| # | Capability | Command | Plan | Exit test |
|---|---|---|---|---|
| 1 | Probe an endpoint | `probe` | 2 | Three handshakes against local TLS servers give `pqc`, `hybrid`, `classical` and `refused` correctly. `--expect` exits 1 on a server below its expectation. |
| 2 | Network audit: which hosts support PQC | `probe --targets <file>` | 2 | A target file with ten local servers gives one row per host, in the order of the file, with the same bytes on every run. |
| 3 | TLS and SSH, target list, concurrent | `probe --ssh`, `--jobs <n>` | 2 | An SSH server on loopback is read from its key-exchange message. A run with `--jobs 8` gives the same output as `--jobs 1`. One dead host does not stop the run. |
| 4 | PCAP analysis | `pcap <file>` | 3 | A committed capture with a hybrid TLS session, a classical TLS session and an SSH session gives the right group for each. A cut-off or malformed capture is an error or a not-assessed entry, never a crash. |
| 5 | CBOM | `--cbom` on `scan`, `probe`, `pcap` | 4 | Output validates against the CycloneDX 1.7 JSON schema, which is committed as a fixture. |
| 6 | SARIF | `--sarif` on `scan` | 4 | Output validates against the SARIF 2.1.0 schema, which is committed as a fixture. GitHub code scanning accepted the file from this repository's own CI in every run up to 2026-12-04. The owner then turned the upload off for this repository (see "Paths left out of a scan" below); its CI now keeps the file as a build artifact. |
| 7 | CI gate | `gate`, `check`, a GitHub Action | 5 | The adversarial fixtures in the MVP design all fail to reach `allow`. The Action runs in this repository's own CI. |
| 8 | Find, measure, migrate, verify | `scan`, `plan`, `probe`, `gate` | 5 | One end-to-end test: scan a fixture, plan one finding, apply a prepared change, gate says `allow`, probe says `live`. |
| 9 | More languages | `scan` | 6 | Syntax rules for Java, C/C++ and C#, as the MVP design requires for general availability. Each has a rule file, a positive fixture and a negative fixture. Recall on the labelled corpus is printed by a test. |
| 10 | More configuration rule packs | `scan` | 6 | Kubernetes Ingress, cert-manager, and Terraform for TLS policies and KMS key specs: the packs whose result `probe` or `gate` can observe. Each has a positive fixture and a negative fixture. `scan --list-rules` prints every rule. |
| 11 | Codemods | `fix` | 7 | A codemod turns a fixture into its expected file. A fix that `check` rejects is never written. |

Plan 8 makes the tool fit for public use. It is done when all of these hold:

- CI builds and tests on Linux, macOS and Windows.
- A tagged release builds binaries for those three platforms, with
  checksums, from a workflow in this repository. The owner makes the tag.
- A person can install with one documented command and run `scan` and
  `probe` from the README alone. A test runs every command in the README.
- Every error message says what was wrong and what to do. No panic reaches
  the user: a fuzz-style test feeds each parser malformed input.
- JSON output carries a schema version, and the schema is documented.
- `SECURITY.md` says how to report a problem. `CHANGELOG.md` exists.
- The recall number on the labelled corpus is published.
- One review by an outside party who tries to cheat the gate. This item
  waits for the owner.

## Decisions

These change the MVP design. The owner asked for the capability; the
decision is how to add it without losing the referee.

1. **`fix` is the only command that changes files.** The MVP design says the
   tool never changes the user's code. That stays true for `scan`, `probe`,
   `pcap`, `plan`, `check` and `gate`. `fix` writes a patch file by default
   and changes the working tree only with `--write`. `gate` judges a change
   made by `fix` exactly as it judges any other change. A fix is not
   evidence of a migration.
2. **No command calls a model.** The MVP design says the tool makes no LLM
   calls, and that stays true. `fix` has deterministic codemods only. The
   user of this tool is already a coding agent; a model client inside the
   tool would repeat that agent's work and would need a key and a network
   connection.
3. **SSH probing moves from Release 3 to Plan 2.** The owner asked for it
   now.
4. **`probe` still contacts only listed endpoints.** A target file is a
   list. Address ranges and wildcards are refused. The tool does not
   discover hosts.
5. **Coverage follows what can be observed, not a count.** The first
   request named fourteen languages, thirty-six detectors and OpenVEX,
   which are the numbers of another tool. They are left out. A language or
   a rule pack is added when its result can be observed by `probe` or
   `gate`, or when a user asks for it. OpenVEX states the status of a
   numbered vulnerability; a quantum-vulnerable algorithm is not one.
6. **Mechanisms that the MVP design removed stay removed.** No reading of
   symbols from built binaries, no runtime shims, no call-graph rule, no
   automatic "replaced".
7. **The CBOM stays at CycloneDX 1.7.**

## How the work is done

The owner asked for no approval stops inside this goal.

- Each plan is written to `docs/superpowers/plans/`, then built task by
  task. A fresh agent builds each task. A second fresh agent reviews it.
- A decision that the plan and the design do not answer is made on the
  spot and recorded, with its cost if wrong.
- Each plan gets its own branch and its own pull request. A later branch
  starts from the earlier one, so work does not wait for a merge.
- Three things still wait for the owner: a merge to `main`, a release to
  crates.io or npm, and any real API key.

## After GA

Not part of the eleven capabilities. The owner decided each of these on the date given.

- **Tailscale observer** (2026-12-04). Tailscale v1.106.3 adds ML-KEM-768 to WireGuard handshakes between peers on v1.106 or later, and v1.106.4 makes it visible: `tailscale status --json` reports `"Protocol": "wg-v1-ts-pqh-v1"` for such a connection, and `tailscale status --verbose` shows `hybrid-pq` ([changelog](https://tailscale.com/changelog#2026-12-02)). `probe` reads that output on the local machine and reports a posture per peer. It contacts no network. Open before a plan: the real shape of the JSON, and what a peer with no active connection reports.
- **Paths left out of a scan** (2026-12-04). This repository's own scan made 2587 code scanning alerts, none of them a finding: its rule files, ontology, scanner and tests name every algorithm. The upload from this repository was stopped and the old analyses were deleted. The tool has no way to leave a path out; a path class only lowers the level to a note, and a note is still an alert. Plan: an `exclude` list of globs in `config.yaml`. Each excluded path must still appear as a not-assessed entry in every report, so that an exclusion cannot hide a finding without a trace, and a change to the list is a change to a control file that the gate asks about. Open: whether the SARIF output should also be able to leave out text-screen findings.
