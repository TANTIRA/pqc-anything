# Changelog

All notable changes to PQC Anything are written here. The layout follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). No version is
released yet.

## [Unreleased]

### Added

- `scan` lists the cryptography in a git working tree, at a commit, or in any
  directory. It ranks the findings by urgency and lists what it did not
  assess. It reads Go, Python, JavaScript, TypeScript and Rust source, web
  server and SSH configuration, certificates, and dependency files.
- `scan --check-targets` exits with code 1 when a target date has passed and
  its target is missed.
- `probe` connects to TLS or SSH endpoints and reports the key exchange and
  the signature each one uses. `probe --expect` exits with code 1 when an
  endpoint is below the expectation in `config.yaml`.
- `pcap` reads the TLS and SSH handshakes in a pcap or pcapng capture file.
  It connects to nothing.
- `--cbom FILE` on `scan` and `probe` writes a CycloneDX 1.7 cryptographic bill
  of materials.
- `--sarif FILE` on `scan` writes a SARIF 2.1.0 log for GitHub code scanning.
- `--json` on `scan`, `probe` and `pcap` prints JSON instead of text.
- `gate` judges a head commit against a base commit and gives the verdict
  allow (exit 0), deny (exit 1), ask (exit 2) or error (exit 3).
- Witnesses let `gate` observe what the build of the head really does. There
  are four kinds: `handshake`, `client`, `file` and `command`.
- `check ID` shows the state of one finding in the working tree against the
  merge base. It runs no witness, so its answer is partial.
- `plan ID` says whether an agent should change one finding, and how. It reads
  only.
- `fix ID` applies one additive codemod to one finding. It prints a patch by
  default, and `--write` edits the file. There are five codemods: `nginx-groups`,
  `nginx-protocols`, `sshd-kex`, `go-curve-preferences` and `node-ecdh-curve`.
- `mcp` serves the `scan` and `probe` tools to an agent over MCP.
- The MCP tools `plan`, `check`, `gate` and `fix`. The `fix` tool returns the
  patch and never writes.
- An agent skill that teaches the migration flow.

### Fixed

- A bug that the tool did not expect no longer prints a Rust backtrace. It
  prints one `error: internal error: ...` line that says how to report it, and
  exits with code 3.
- A DER certificate that holds a PEM marker in its bytes is read as DER.
