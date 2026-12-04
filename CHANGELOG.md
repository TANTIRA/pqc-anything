# Changelog

All notable changes to PQC Anything are written here. The layout follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.1.3] - 2026-12-05

### Added

- The release workflow publishes `server.json` to the MCP Registry after the
  npm packages, so `io.github.TANTIRA/pqc-anything` follows each release.

## [0.1.2] - 2026-12-05

### Changed

- The npm package with the Windows binary is now `pqc-anything-windows-x64`.
  npm refused the name `pqc-anything-win32-x64`, so 0.1.1 has no npm
  packages for Windows.

## [0.1.1] - 2026-12-04

### Fixed

- The release workflow passes each npm package to `npm publish` as a folder.
  In 0.1.0 npm read the folder name as a GitHub repository and the npm
  publish failed.

## [0.1.0] - 2026-12-04

### Added

- `scan` lists the cryptography in a git working tree, at a commit, or in any
  directory. It ranks the findings by urgency and lists what it did not
  assess. It reads Go, Python, JavaScript, TypeScript, Rust, Java, C, C++ and
  C# source, plus configuration, certificates and manifests.
- `scan` reads Kubernetes Ingress, cert-manager and Terraform files.
- `scan --list-rules` prints every rule that the scan applies.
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
- `plan ID` says whether an agent should change one finding, and how. It
  writes nothing.
- `fix ID` applies one additive codemod to one finding. It prints a patch by
  default, and `--write` edits the file. There are five codemods: `nginx-groups`,
  `nginx-protocols`, `sshd-kex`, `go-curve-preferences` and `node-ecdh-curve`.
- `mcp` serves the tools `scan`, `probe`, `plan`, `check`, `gate` and `fix` to
  an agent over MCP. The `fix` tool returns the patch and never writes.
- An agent skill that teaches the migration flow.
- Every JSON output, and the `structuredContent` of every MCP tool result,
  starts with `schema_version`. Each document has a JSON Schema under
  `docs/schema/`; [docs/json-output.md](docs/json-output.md) lists them.
- Each release has binaries for Linux (x86_64, arm64), macOS (arm64,
  x86_64) and Windows (x86_64), with a `SHA256SUMS` file. The same release
  goes to crates.io and npm: `npx pqc-anything mcp` starts the MCP server
  with no install.

### Changed

- `scan --list-rules --json` prints an object with `schema_version` and
  `rules`, not a bare array.

### Fixed

- A bug that the tool did not expect no longer prints a Rust backtrace. It
  prints one `error: internal error: ...` line that says how to report it, and
  exits with code 3.
- Paths in error messages use `/` on every platform, Windows included.
- A DER certificate that holds a PEM marker in its bytes is read as DER.
