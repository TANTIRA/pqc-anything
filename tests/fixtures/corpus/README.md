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

None.
