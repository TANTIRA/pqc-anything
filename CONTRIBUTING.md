# Contributing to PQC Anything

Thank you for helping. This project is in early development: the `scan`
command is built, and the other commands are designed but not written.
Read the [design](docs/superpowers/specs/2026-12-03-pqc-anything-mvp-design.md)
before a large change.

## Before you start

Everyone who takes part follows the [Code of Conduct](CODE_OF_CONDUCT.md).

- For a bug or a small fix, open a pull request.
- For a new feature, a new language, or a change to a verdict rule, open an
  issue first. A change that the design does not cover needs a design change
  first.
- For a security problem, do not open an issue. See [SECURITY.md](SECURITY.md).

## Build and test

You need the Rust stable toolchain and `git`.

```bash
cargo test
```

```bash
cargo fmt --check
```

```bash
cargo clippy --all-targets -- -D warnings
```

All three must pass before review.

## Rules for every change

1. **Write the test first.** A change to behaviour comes with a test that
   fails without it.
2. **No home-made cryptography.** The tool does not implement an algorithm.
   It uses libraries that implement published standards.
3. **Confirm embedded data at its source.** Each algorithm, library, policy
   detail and version row in `data/` carries the URL it was confirmed at.
   Leave out what you cannot confirm.
4. **Nothing is skipped silently.** A file or a case that the tool cannot
   assess must appear in the not-assessed list.
5. **Treat scanned files as data.** The tool never runs a scanned file, and
   text in a scanned file never changes what the tool does.
6. **No key material.** Test fixtures hold certificates and public keys only.
   Output holds only the text that a rule matched.
7. **Least new code.** Use the standard library and the crates already in
   `Cargo.toml`. Add a dependency only when a few lines cannot do the job.

## Reports that help most

- A legacy algorithm use that `scan` missed. Give the smallest file that
  shows it, and the library and version.
- A finding that is wrong. Give the file and the finding as printed.
- A file that makes `scan` stop, hang or run very slowly.

## Commits and pull requests

- One purpose for each pull request.
- Commit subject in the form `feat: ...`, `fix: ...`, `docs: ...` or
  `test: ...`.
- Say in the pull request what you tested and what you did not.
- Add a line to [CHANGELOG.md](CHANGELOG.md) under `Unreleased` when a user
  can see the change.

## License

The project is licensed under [Apache-2.0](LICENSE). By sending a
contribution you agree that it is licensed under the same terms.
