# Labelled corpus

Service code in Java (`java/`), C and C++ (`c/`) and C# (`csharp/`), written the way it is found in
services, with every line that a rule in `data/rules/` is meant to catch labelled. The test
`recall_on_the_labelled_corpus` in `tests/cli_languages.rs` scans each directory and prints the
recall per language and in total; it fails below 95%. Run it with
`cargo test recall -- --nocapture` to see the misses and the unlabelled findings.

## Label format

A label is a trailing comment on the line the finding must be on:

    KeyPairGenerator.getInstance("RSA"); // expect: java-rsa-key-pair

One label per line, naming one rule id. A call split over several lines is labelled on its
first line. A label counts as found when a finding has the same path (relative to the scanned
language directory), line and rule. A `legacy-use` or `pqc-use` finding with no label is printed
as `unlabelled`, so a false positive is visible.

## The rule

The corpus measures the tool; it is not tailored to it. A missed label is fixed in the extractor
or the rule file, never by deleting or moving the label or by rewriting the corpus code. A miss
that cannot reasonably be fixed is listed below under "Known misses" and stays counted.

## Known misses

None in the corpus. Its recall is measured on code written by the same task that tuned the
extractors, so it overstates recall on code from elsewhere. Forms added after the final review,
each with labelled lines: C# `global using` (`csharp/GlobalUsings.cs`, `csharp/ReceiptSigner.cs`)
and Java `XDH`, `X448`, `EdDSA`, `Ed448` and `NamedParameterSpec` curve constants
(`java/PeerKeyAgreement.java`).

## Known false positives

The text screen reports an algorithm name in a string no rule reads. These lines are printed as
`unlabelled`; each is a real mention of a classical algorithm, but not a use a rule can name:

- `java/JwtSigner.java` lines 34, 36, 38, 40, 43: the JWS names `RS256`, `PS256`, `ES256`,
  `ES384` and `EdDSA` in `case` labels (`screen-RSA`, `screen-ECDSA`, `screen-Ed25519`). The
  `Signature.getInstance` call on the next line is the labelled finding.
- `java/LegacyPayloadCipher.java` lines 23 and 29: the algorithm name of a `SecretKeySpec`
  (`screen-DES`, `screen-RC4`). The `Cipher.getInstance` call two lines up is the labelled finding.
- `c/pq_channel.cpp` line 43: an error message that names ML-DSA-65 (`screen-ML-DSA-65`).

A Java file constant (`static final String KEY_ALG = "RSA";`) read by a call is claimed by that
call and not screened again. A constant that no call reads, or that a parameter or local of the
same name shadows, is still read as the field's literal: a false finding, never a missed one.
