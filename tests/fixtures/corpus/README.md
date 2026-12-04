# Labelled corpus

Service code in Go (`go/`), Python (`python/`), JavaScript and TypeScript (`javascript/`), Rust
(`rust/`), Java (`java/`), C and C++ (`c/`) and C# (`csharp/`), written the way it is found in
services, with every line that a rule in `data/rules/` is meant to catch labelled. The test
`recall_on_the_labelled_corpus` in `tests/cli_languages.rs` scans each directory and prints the
recall per language and in total; it fails below 95%, and it fails when a row of the table in
[docs/recall.md](../../../docs/recall.md) differs from the computed one. Run it with
`cargo test recall -- --nocapture` to see the misses, the unlabelled findings and the rows.

## Label format

A label is a trailing comment on the line the finding must be on:

    KeyPairGenerator.getInstance("RSA"); // expect: java-rsa-key-pair

In Python the comment starts with `#`. A line with two uses names both rules, separated by a
comma: `// expect: tls-groups, tls-protocols`. A call split over several lines is labelled on the
line that names the call: its first line, or in a chain written over several lines, the line of
`.createHash(`. A type in a signature is labelled too, as the rules cover references.

Every finding that a rule reports from a library name is labelled, except the `use` line of
`rust/pq_exchange.rs` (line 4), listed below. A line that names two library
items gets two labels: `rust/tls_setup.rs` line 61 names `ring`'s verify API `UnparsedPublicKey`
(`rust-ring-signature`) and the RSA parameters `RSA_PKCS1_2048_8192_SHA256`
(`rust-ring-signature-rsa`); line 68 names `EphemeralPrivateKey::generate` (`rust-ring-agreement`)
and the curve `X25519` (`rust-ring-agreement-x25519`). A text-screen finding (`screen-*`, an
algorithm name in a string) is labelled only when no rule reports that use: the JWT algorithm
strings in `python/jwt_helper.py` and `javascript/jose_signer.ts` are labelled, while the Java JWS
`case` labels below are not, because the `Signature.getInstance` call next to each reports the
same use. A name in an error message is not labelled. Java, Python, TypeScript and the other
directories all follow this rule.

A label counts as found when a finding has the same path (relative to the scanned language
directory), line and rule. A finding of any kind with no label is printed as `unlabelled` and
counted in the last column of the table, so a false positive is visible.

## The rule

The corpus measures the tool; it is not tailored to it. A missed label is fixed in the extractor
or the rule file, never by deleting or moving the label or by rewriting the corpus code. A miss
that cannot reasonably be fixed is listed below under "Known misses" and stays counted.

## Known misses

- `rust/hashes.rs` line 8: `md5::compute` inside `format!`. Rust macro bodies are not read; the
  scan lists the file as not fully assessed.

The recall is measured on code written by the same task that tuned the extractors, so it
overstates recall on code from elsewhere. Forms added after the Plan 6 final review, each with
labelled lines: C# `global using` (`csharp/GlobalUsings.cs`, `csharp/ReceiptSigner.cs`) and Java
`XDH`, `X448`, `EdDSA`, `Ed448` and `NamedParameterSpec` curve constants
(`java/PeerKeyAgreement.java`). Lines that use cryptography in a way no rule covers have no label;
[docs/recall.md](../../../docs/recall.md) lists them under "Known limits".

## Known false positives

The text screen reports an algorithm name in a string no rule reads. These lines are printed as
`unlabelled`; each is a real mention of a classical algorithm, but not a use a rule can name:

- `java/JwtSigner.java` lines 34, 36, 38, 40, 43: the JWS names `RS256`, `PS256`, `ES256`,
  `ES384` and `EdDSA` in `case` labels (`screen-RSA`, `screen-ECDSA`, `screen-Ed25519`). The
  `Signature.getInstance` call on the next line is the labelled finding.
- `java/LegacyPayloadCipher.java` lines 23 and 29: the algorithm name of a `SecretKeySpec`
  (`screen-DES`, `screen-RC4`). The `Cipher.getInstance` call two lines up is the labelled finding.
- `c/pq_channel.cpp` line 43: an error message that names ML-DSA-65 (`screen-ML-DSA-65`).
- `javascript/keygen.js` line 18: `'P-256'` in the options of the labelled call (`screen-P-256`).
- `javascript/tls_server.ts` line 7: a constant curve list (`screen-P-256`, `screen-P-384`); the
  `tls.connect` call that reads it, line 23, is the labelled finding.
- `rust/pq_exchange.rs` line 4: the `use` of `aws_lc_rs::kem` (`rust-aws-lc-kem`). It brings
  `DecapsulationKey`, which no rule names, so the import is reported beside the ML-KEM findings.

A Java file constant (`static final String KEY_ALG = "RSA";`) read by a call is claimed by that
call and not screened again. A constant that no call reads, or that a parameter or local of the
same name shadows, is still read as the field's literal: a false finding, never a missed one.
