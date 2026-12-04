# Recall on the labelled corpus

Recall is the share of the cryptography in a set of source files that `scan` finds. On the
labelled corpus in this repository, `scan` finds 257 of 258 labelled uses: 99.6%.

This number is measured on code that the same project wrote and labelled. It is an upper bound
for code from elsewhere, not a promise. The sections below say what is counted, what is not
counted, and every case that the count leaves out.

## The corpus

The corpus is in [tests/fixtures/corpus](../tests/fixtures/corpus/README.md). It holds 34 source
files in seven languages, one directory for each. The files are written the way the code is found
in services: a Go TLS server, a Python JWT helper that uses `cryptography`, a Node key generator,
a TypeScript signer that uses `jose`, a Rust setup with `rsa`, `ring` and `rustls`, and code for
Java, C, C++ and C#. They include hard cases: import aliases, names re-exported from another
module, calls split over several lines, algorithm names held in a file constant, and TLS settings
set by assignment.

No file holds a key. A file that needs a key makes it at run time or reads it from a path or an
environment variable.

The seven languages and their directories:

| Language | Directory | What the directory holds |
| --- | --- | --- |
| Go | `go` | `.go` files |
| Python | `python` | `.py` files |
| JavaScript and TypeScript | `javascript` | `.js`, `.mjs` and `.ts` files, read by one extractor |
| Rust | `rust` | `.rs` files |
| Java | `java` | `.java` files |
| C and C++ | `c` | `.c` and `.cpp` files, read by one extractor |
| C# | `csharp` | `.cs` files |

## How a label is counted

A label is a comment at the end of a line: `// expect: <rule>`, or `# expect: <rule>` in Python.
It names the rule that must report that line. A line with two uses names two rules, separated by
a comma. A call split over several lines is labelled on the line that names the call.

A label is a line that a careful reviewer would call a use of cryptography, where a rule of the
tool covers that use. Run `pqc-anything scan --list-rules` to see the rules. A type in a function
signature, such as a parameter of type `rsa.PublicKey`, is labelled too, because the rules cover
references as well as calls.

A label is found when `scan` reports a finding with the same file, line and rule. Recall is the
number of labels found divided by the number of labels.

## The result

| Language | Directory | Files | Labels | Found | Recall | Unlabelled findings |
| --- | --- | --- | --- | --- | --- | --- |
| Go | `go` | 5 | 37 | 37 | 100.0% | 0 |
| Python | `python` | 6 | 31 | 31 | 100.0% | 0 |
| JavaScript and TypeScript | `javascript` | 4 | 25 | 25 | 100.0% | 3 |
| Rust | `rust` | 4 | 35 | 34 | 97.1% | 1 |
| Java | `java` | 5 | 43 | 43 | 100.0% | 7 |
| C and C++ | `c` | 4 | 58 | 58 | 100.0% | 1 |
| C# | `csharp` | 6 | 29 | 29 | 100.0% | 0 |
| Total |  | 34 | 258 | 257 | 99.6% | 12 |

The table was computed on 2026-12-04, on the tree that follows commit 896f2a4. The test
`recall_on_the_labelled_corpus` in `tests/cli_languages.rs` computes every row again and fails when
a row here is different. So on any commit where the tests pass, this table is current. The test
also fails when total recall is below 95%. To see each miss and each unlabelled finding, run:

    cargo test recall -- --nocapture

## What recall does not measure

Recall counts only the uses that were labelled. It says nothing about these:

- **Precision.** A finding with no label is not counted in recall. The last column counts these
  findings: 12 in the corpus. Each one is listed under "Unlabelled findings" below.
- **Uses that no rule covers.** A line that uses cryptography in a way no rule covers has no
  label. These lines are listed under "Known limits" below.
- **Code from elsewhere.** The corpus was written by the people who also fixed the misses it
  showed. Code that nobody here has read will have forms the corpus does not have.
- **Configuration, certificates and manifests.** The corpus is source code only.

## Known misses

These labels are counted, and `scan` does not find them.

- `rust/hashes.rs` line 8: `md5::compute` inside a `format!` macro. The Rust reader does not read
  the body of a macro. `scan` says so in its output: the file is listed as not fully assessed.

## Known limits

These lines use cryptography, but no rule covers the use, so they have no label.

- A method called on a key object, such as `key.sign(...)` or `pub.verify(...)` in Python, and
  `key.sign(...)` in Rust. The key's type is known only at run time. The line that makes or loads
  the key is labelled. Examples: `python/jwt_helper.py` lines 35 and 44, `rust/token_keys.rs`
  line 24, `rust/pq_exchange.rs` lines 42 and 47.
- A name re-exported from another file of the project. `python/reports.py` lines 6 and 10 call
  `legacy_digest` and `new_report_key`, which `python/crypto_compat.py` imports from `hashlib` and
  `cryptography`. Each file is read alone, so the call is not found. The import in
  `crypto_compat.py` is labelled and found.
- `jose` calls. `jose` has no rule. The algorithm name in a string, such as `'ES256'`, is found by
  the text screen and labelled where the string is written: `javascript/jose_signer.ts` line 7.
  The calls that read the constant, lines 10 and 20, have no label.
- Go cipher suite lists: `go/tls_server.go` lines 33 to 35. No rule reads `CipherSuites`.
- Go certificate creation: `go/tls_server.go` line 61, `x509.CreateCertificate`. The key it signs
  with is labelled where it is made, line 50.
- Rust `rustls` settings: `rust/tls_setup.rs` lines 16 and 33 (`kx_groups`) and 20. No rule reads
  `rustls` settings in Rust source. The `rustls` version in `Cargo.toml` is read, but the corpus has
  no manifest. Lines 16 and 33 are also inside a `vec!` macro, which the Rust reader does not read.
- AES-256 is the target for stored data, so no rule reports it: `python/kem_service.py` lines 40
  and 42, `javascript/hashing.mjs` line 38, `rust/hashes.rs` line 34.

## Unlabelled findings

These findings have no label. Each one is counted in the last column of the table.

- `javascript/keygen.js` line 18: `screen-P-256`. The text screen reads `'P-256'` in the options
  of a call that a rule already reports on the same line.
- `javascript/tls_server.ts` line 7: `screen-P-256` and `screen-P-384`. The text screen reads a
  constant that holds a curve list. The call that uses the constant, line 23, is labelled.
- `rust/pq_exchange.rs` line 4: `rust-aws-lc-kem`. The `use` line brings `DecapsulationKey`,
  which no rule names, so the import is reported although lines 18 and 24 already report ML-KEM
  from the same module.
- `java/JwtSigner.java` lines 34, 36, 38, 40 and 43, `java/LegacyPayloadCipher.java` lines 23
  and 29, and `c/pq_channel.cpp` line 43: an algorithm name in a string that no rule reads. The
  [corpus README](../tests/fixtures/corpus/README.md) explains each one.
