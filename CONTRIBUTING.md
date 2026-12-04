# Contributing to PQC Anything

Thank you for helping. PQC Anything is a Rust command-line tool and an MCP
server. Read the [design](docs/superpowers/specs/2026-12-03-pqc-anything-mvp-design.md)
before a large change.

## Before you start

Everyone who takes part follows the [Code of Conduct](CODE_OF_CONDUCT.md).

- For a bug or a small fix, open a pull request. The pull request form asks
  what you checked and what you did not.
- For a new feature, a new language, or a change to a verdict rule, open an
  issue first with the feature form. A change that the design does not cover
  needs a design change first.
- For a security problem, do not open an issue. See [SECURITY.md](SECURITY.md).
- Never paste a private key, a token, private code or private configuration
  into an issue or a pull request.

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

## Small contributions

Each kind of small change below says where the code lives, which test to
add, and which label the pull request gets. A maintainer adds the label if
you can't.

### Add a scan rule

Use the label `scan-rule`.

Source rules live in `data/rules/<language>.yaml`, one file per language.
They are compiled into the binary. A rule names the symbols or imports it
matches, its `kind` (`legacy-use`, `pqc-use` or `selection`), the algorithm
and the primitive. The algorithm must be a name that `data/ontology.yaml`
lists, or the rules don't load. Put the page where you confirmed the API in
the comment at the top of the file. `go.yaml` explains how symbols,
`key_size` and the argument matches are spelled.

Add a test in `src/scan/source.rs` that scans a few lines of code and checks
the rule id, the algorithm and the line. Add a second one where the same
name is used for something else and nothing is found. For Java, C, C++ or
C#, also add a line to the labelled corpus in `tests/fixtures/corpus/` with
an `// expect: <rule-id>` comment; `tests/cli_languages.rs` measures recall
on it. See `tests/fixtures/corpus/README.md`.

You don't need a pull request to try a rule on your own code. Put it in
`.pqc-anything/rules/<name>.yaml` in your repository, in the same format.

### Add an ontology entry

Use the label `ontology`.

`data/ontology.yaml` lists the algorithms, the policies, the libraries that
offer post-quantum algorithms (`libraries`) and the libraries that bring
classical ones (`legacy_bearing`). Every entry names its source. A library
entry has a `source` field with the URL. An algorithm entry gets its URL in
the comment block above the list, next to the others. Write only what the
source says. If you can't confirm a detail, leave it out and say so in the
comment.

Add a test in `src/ontology.rs` that loads the embedded ontology and finds
the new entry by its name, an alias or an OID, with the fields you set.

### Add a codemod

Use the label `codemod`.

Codemods live in `src/fix/codemods.rs`. A codemod is a pure function: it
takes the finding, the file text, the scan result and the policy's minimum
category, and gives one insertion. It removes nothing, so the classical
entry stays beside the new one. When it can't edit the file safely it
refuses and says why. Add a variant to `Codemod`, and choose it in
`codemod_for`.

Add a fixture in `tests/fixtures/fix/<codemod-name>/` with a `before/` tree
and an `after/` tree. The two trees hold the same files, and only the file
the codemod edits differs. The test in `tests/fix_codemods.rs` scans
`before/`, runs the codemod and compares the result with `after/` byte for
byte. Add a second test for a file it must refuse.

### Add a language

Use the label `scan-rule`. Open an issue first: a language needs a new
tree-sitter grammar crate, and a new dependency needs a reason.

A language has an extractor in `src/lang/<language>.rs` that turns the
syntax tree into calls, imports and arguments. It needs a value in `Lang`
in `src/rules.rs`, its file extensions in `lang_of` in `src/lang/mod.rs`,
and a rule file `data/rules/<language>.yaml` listed in `EMBEDDED` in
`src/rules.rs`.

Add `positive/` and `negative/` fixtures in `tests/fixtures/lang/<language>/`
and a test in `tests/cli_languages.rs` that scans both: the expected findings in
the first, nothing is found in the second. Then add labelled code to the corpus
so recall is measured for the language too.

### Report a wrong finding

Use the label `bug`. Open the bug form and give the smallest file that shows
the finding, and the finding as printed. Cut out anything private first.

If you fix it yourself, add a test that fails before the fix. A source
finding goes in `src/scan/source.rs`; a finding in a configuration file,
a certificate or a dependency list goes in `tests/cli_scan.rs`. Never fix
a miss by changing the labelled corpus.

While the fix waits, a waiver in `.pqc-anything/config.yaml` keeps the
finding out of your own CI. A waiver names a reason, an owner and an expiry
date.

### Other labels

A change to the gate gets the label `gate`. A change to the MCP server gets
the label `mcp`. A change that adds or fixes tests only gets the label
`tests`. A change to a workflow in `.github/workflows/` gets the label `ci`.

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

## Releases

A release is made only by pushing a `v*` tag, such as `v0.1.0`. Only an
organization admin can create one. The tag starts `release.yml`, which
builds the binaries and creates the GitHub release, then publishes to
crates.io and npm.

If a job of a release fails, use "Re-run failed jobs". Don't use
"Re-run all jobs": it fails at the step that creates the GitHub release,
because that release already exists. The publishing jobs skip a version that is already
on its registry, so running them again is safe.

The crate on crates.io holds no `tests/` folder, so `cargo test` on a
downloaded crate does not compile. Run the tests from a git checkout.

## License

The project is licensed under [Apache-2.0](LICENSE). By sending a
contribution you agree that it is licensed under the same terms.
