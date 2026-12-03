# PQC Anything: capabilities for general availability

Date: 2026-12-04. Status: intent set by the owner. This document adds to the
[MVP design](2026-12-03-pqc-anything-mvp-design.md). Where the two disagree,
the "Decisions" section below says which one holds.

## Intent

The owner compared PQC Anything with two open-source tools, `pqcutils`
(network audit) and `pqc-tools` (readiness tool set). The owner wants PQC
Anything to have their capabilities at general-availability grade, and to
keep what makes it different: it judges whether a migration really happened.

## The eleven capabilities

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
| 6 | SARIF and OpenVEX | `--sarif`, `--vex` | 4 | Output validates against the SARIF 2.1.0 schema and the OpenVEX 0.2.0 schema, both committed as fixtures. |
| 7 | CI gate | `gate`, `check`, a GitHub Action | 5 | The adversarial fixtures in the MVP design all fail to reach `allow`. The Action runs in this repository's own CI. |
| 8 | Find, measure, migrate, verify | `scan`, `plan`, `probe`, `gate` | 5 | One end-to-end test: scan a fixture, plan one finding, apply a prepared change, gate says `allow`, probe says `live`. |
| 9 | Fourteen languages | `scan` | 6 | Each language has a rule file, a positive fixture and a negative fixture. Recall on the labelled corpus is printed by a test. |
| 10 | Thirty-six configuration detectors | `scan` | 6 | Each detector has a positive fixture and a negative fixture. The list of detectors is printed by `scan --list-rules`. |
| 11 | Codemods and fixes through an LLM | `fix` | 7 | A codemod turns a fixture into its expected file. An LLM fix is tested against a fake model server on loopback. A fix that the gate rejects is never written. |

Plan 8 is hardening for general availability: Linux and Windows in CI,
release binaries, the recall number, and one review by an outside party.

## Decisions

These change the MVP design. The owner asked for the capability; the
decision is how to add it without losing the referee.

1. **`fix` is the only command that changes files.** The MVP design says the
   tool never changes the user's code. That stays true for `scan`, `probe`,
   `pcap`, `plan`, `check` and `gate`. `fix` writes a patch file by default
   and changes the working tree only with `--write`. `gate` judges a change
   made by `fix` exactly as it judges any other change. A fix is not
   evidence of a migration.
2. **Only `fix --llm` calls a model.** The MVP design says the tool makes no
   LLM calls. That stays true for every other command, and for `fix`
   without `--llm`. The key comes from an environment variable that the
   owner sets. The tool sends only the lines a rule matched and the lines
   around them, after it removes literals that look like key material. The
   model proposes a patch; the tool applies it only if `check` passes on the
   result.
3. **SSH probing moves from Release 3 to Plan 2.** The owner asked for it
   now.
4. **`probe` still contacts only listed endpoints.** A target file is a
   list. Address ranges and wildcards are refused. The tool does not
   discover hosts.
5. **Languages beyond the seven with syntax rules get text rules.** Their
   findings are marked `screened`, which ranks below a syntax finding. The
   report says which kind each finding is.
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
