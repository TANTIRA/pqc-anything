<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-light.png">
    <img src="assets/logo-dark.png" alt="PQC Anything logo" width="225">
  </picture>
</p>

# PQC Anything

A referee for post-quantum cryptography migrations done by coding agents.

Your agent (Claude Code, Codex) writes the migration. PQC Anything measures
what the change actually did and returns a verdict: **allow**, **ask** a
human, or **deny**. When it cannot judge at all, it returns an **error**,
never a silent pass.

> **Status: early development.** `scan` is built, as a CLI command and as an
> MCP tool. `probe`, `plan`, `check` and `gate` are designed and not built.
> Read the design in
> [docs/superpowers/specs](docs/superpowers/specs/2026-12-03-pqc-anything-mvp-design.md).

## Why

In December 2026 the NSA was reported to have urged faster migration to
post-quantum cryptography, and eight technology companies backed US
government guidance to adopt the NIST standards and to speed up the switch.
Traffic captured today can be decrypted later, so the clock is already
running.

Tools that inventory cryptography in code already exist. None tells you
whether a migration really happened, or whether the old cryptography only
became harder to see. That judgement is what this project is for.

## The migration flow

Three targets: **ML-KEM** (FIPS 203) for key exchange, **ML-DSA** (FIPS 204)
for signatures, **AES-256** for stored data.

1. **Map** every place that uses RSA or another quantum-vulnerable
   algorithm: code, web server and SSH configuration, certificates, code
   signing, deployed websites and servers.
2. **Move the wire** to TLS 1.3 with the hybrid group X25519MLKEM768
   (OpenSSL 3.5 or newer, or another stack that offers it), or with the
   group your policy requires where its minimum is higher.
3. **Protect stored data** with AES-256.
4. **Build crypto agility**, so the next change of algorithm is a
   configuration change.

The agent skill teaches this flow, so an agent works the same way in any
repository.

## How it is meant to work

```
scan    inventory the cryptography in a repository or any directory, ranked by urgency
probe   observe what listed endpoints really negotiate, and check it against what you expect
plan    for one finding: can an agent do this, with what, and what must a human decide?
check   fast, partial feedback while the agent works
gate    compare a change with its base commit: allow / ask / deny
```

One Rust binary, usable as a CLI, as an MCP server, and through an agent
skill that teaches the loop.

## Install the agent skill

The skill teaches an agent the migration flow. It is ready now. The CLI is
in development. Its `scan` command works, and the MCP server offers `scan`
as a tool.

Any agent that the [skills CLI](https://www.skills.sh/docs/cli) supports
(Claude Code, Codex, Cursor, GitHub Copilot, Gemini and others):

```bash
npx skills add TANTIRA/pqc-anything
```

Claude Code, as a plugin:

```bash
claude plugin marketplace add TANTIRA/pqc-anything
```

```bash
claude plugin install pqc-anything@pqc-anything
```

The plugin also starts the MCP server as
`pqc-anything mcp --root <project directory>`, so the `scan` tool scans the
project that Claude Code has open. The plugin does not install the binary.
Install it first from a clone of this repository (there is no crates.io
release):

```bash
cargo install --path .
```

To start the server yourself, run `pqc-anything mcp` in the repository to
scan. It reads requests on stdin and writes replies on stdout.

## Principles

- **A ratchet, not a wall.** New legacy cryptography and regressions are
  blocked. What was already there is reported as debt and never blocks a
  change. You can set target dates, which a scheduled check enforces.
- **Only what is observed counts.** New post-quantum code in the source is
  not a migration, and legacy code that is gone from the source is not a
  fix. A posture counts where a check observes it.
- **Two moments of judgement.** Before merge, the gate runs a check on the
  build and says it is capable. After deployment, the probe says the real
  endpoint does it. The tool never claims the second from the first.
- **Nothing is skipped silently.** What the tool could not assess is listed
  in every verdict, and leads to "ask" where it touches cryptography.
- **Old and new side by side is valid for key exchange** during a
  transition. For signatures it is progress but still debt, until the
  verifier refuses the old kind.
- **A human approves every step.** The agent does the work. A named
  approver confirms each raised expectation and each legacy use that leaves
  the code. After that the tool holds the recorded posture without help.
  In CI, a change that loses it is denied. On a deployed endpoint, the
  scheduled probe fails.
- **All five NIST security categories.** Every algorithm carries its NIST
  category (1 to 5). You set the minimum you require, up to category 5
  (ML-KEM-1024, ML-DSA-87), per repository or per asset.
- **No home-made cryptography.** The tool recommends only libraries that
  implement published standards: FIPS 203, 204 and 205, the stateful hash
  signatures of NIST SP 800-208, and the IETF hybrid groups. Its own checks
  use such a library. Where that library cannot check an algorithm
  (SLH-DSA, LMS and XMSS today), the tool says so and runs a command you
  supply instead, which counts for less than its own check.
- **It never edits your code.**

## Limits you should know

- The gate is authoritative only in a CI job that the change cannot edit.
  Anywhere else its verdict is advice.
- The tool sees only the files, endpoints and exports it is given.
- A posture is protected from the moment it is recorded, not before.

## Not affiliated

This project is not part of, or endorsed by, the Post-Quantum Cryptography
Alliance (PQCA) of the Linux Foundation.

## Support the project

Donations are welcome and optional. Send SOL or USDC only, on the Solana network, to:

```
GPf6gMQWDxPwADKdAbz39JV2owoz3ZyjnamMCEKmENSx
```

Check every character of the address before you send. A transfer cannot be
undone.

## License

Apache-2.0. See [LICENSE](LICENSE).
