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
- `--json` on `scan`, `probe` and `pcap` prints JSON instead of text.
- `mcp` serves the `scan` and `probe` tools to an agent over MCP.
- An agent skill that teaches the migration flow.

### Fixed

- A bug that the tool did not expect no longer prints a Rust backtrace. It
  prints one `error: internal error: ...` line that says how to report it, and
  exits with code 3.
