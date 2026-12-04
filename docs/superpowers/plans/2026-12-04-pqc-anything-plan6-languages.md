# Plan 6: Java, C/C++ and C# rules; Kubernetes, cert-manager and Terraform packs

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `scan` reads Java, C, C++ and C# with syntax rules, reads Kubernetes Ingress, cert-manager and Terraform files with configuration packs, prints its recall on a labelled corpus, and lists every rule with `scan --list-rules`.

**Architecture:** Each new language gets a tree-sitter extractor in `src/lang/` that fills the existing `SourceFacts`, and a rule file in `data/rules/` that the existing matcher in `src/scan/source.rs` reads. Each new pack is a reader in `src/scan/` that returns the existing `Outcome`, called from the dispatch in `src/scan/mod.rs` next to nginx and sshd. Rule ids that come from code, not YAML, are listed once in a table in `src/rules.rs`, which `--list-rules` prints with the YAML rules.

**Tech Stack:** Rust 2024; tree-sitter 0.27 with `tree-sitter-java` 0.23, `tree-sitter-c` 0.24, `tree-sitter-cpp` 0.23, `tree-sitter-c-sharp` 0.24; `serde_yaml_ng` for Kubernetes documents.

**Spec:** `docs/superpowers/specs/2026-12-04-ga-capabilities-roadmap.md` (rows 9 and 10, Decision 5), which adds to `docs/superpowers/specs/2026-12-03-pqc-anything-mvp-design.md` ("Build order" items 3 and 4, "General availability criteria", first row).

## Exit sentences

| Row | Exit sentence | Test that proves it |
|---|---|---|
| 9 | Syntax rules for Java, C/C++ and C# | `tests/cli_languages.rs::java_positive_and_negative`, `c_positive_and_negative`, `cpp_positive_and_negative`, `csharp_positive_and_negative` |
| 9 | Each has a rule file, a positive fixture and a negative fixture | same tests; files `data/rules/{java,c,csharp}.yaml`, `tests/fixtures/lang/<lang>/{positive,negative}/` |
| 9 | Recall on the labelled corpus is printed by a test | `tests/cli_languages.rs::recall_on_the_labelled_corpus` |
| 10 | Kubernetes Ingress, cert-manager, Terraform TLS policies and KMS key specs, each with a positive and a negative fixture | `tests/cli_packs.rs::ingress_positive_and_negative`, `cert_manager_positive_and_negative`, `terraform_positive_and_negative` |
| 10 | `scan --list-rules` prints every rule | `tests/cli_packs.rs::list_rules_prints_every_rule` |

## Global Constraints

- No test needs the public network. No private key is written to the repository.
- Mechanisms the MVP design removed stay removed: no reading of symbols from built binaries, no runtime shims, no call-graph rule, no automatic "replaced".
- Every library entry, capability rule and policy detail is checked against its upstream source before it ships; what cannot be confirmed is left out (MVP design, "Rule for the builder"). Each rule file names the page and date it was confirmed on, as `go.yaml` does.
- Coverage follows what can be observed (roadmap, Decision 5): every embedded rule names its `observers`, or is a hash rule listed in `UNOBSERVABLE` in `src/rules.rs`.
- Keep edits to `src/main.rs`, `src/lib.rs`, `data/ontology.yaml` and `README.md` small: another branch (Plan 3, `pcap`) changes them. Do not touch `src/pcap/`.
- Repository text is English. Commit trailer: `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` (or the model that did the work). `git add` named files only.
- `cargo test`, `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check` pass after every task.

## Rulings

Decisions the spec does not make, made here, each with its cost if wrong.

1. **Types brought by a wildcard import or a `using` namespace.** Java `import javax.crypto.*;` and every C# `using System.Security.Cryptography;` bring types without naming them, so one file cannot say which namespace `Cipher` or `RSA` comes from. The extractor gives such a use its written name as `symbol` and every candidate (`<namespace>.<written name>`, one per wildcard import or `using`, in file order) in a new field `Use::also`. The matcher tries `symbol`, then each name in `also`, and the first name a rule matches is the use's name from then on. *Cost if wrong:* a user type that shadows a library type of the same name (a class `RSA` in a file that also uses `System.Security.Cryptography`) is read as the library type: a false finding, never a missed one.
2. **C and C++ share one rule file.** `data/rules/c.yaml` has `lang: c`; its rules also apply to C++, as JavaScript rules apply to TypeScript. `.c` and `.h` are parsed with the C grammar; `.cc`, `.cpp`, `.cxx`, `.hpp`, `.hh`, `.hxx` with the C++ grammar. *Cost if wrong:* a C++ header named `.h` parses with errors, is marked partial and gets a note; nothing passes silently.
3. **C names.** A C call's symbol is the function name as written; a C++ qualified name keeps `::` (`Botan::RSA_PrivateKey`). `#include <openssl/rsa.h>` is an import use with symbol `openssl/rsa.h`. *Cost if wrong:* a macro that renames a call is not read; the text screen still sees string literals.
4. **Observable first** (Decision 5). Algorithm calls outside TLS name `observers: [command]`, as the Go rules do. TLS group lists are capability findings (`tls-groups`), seen by `handshake` and `tls-probe`: C `SSL_CTX_set1_groups_list` and its siblings; Kubernetes ingress-nginx `ssl-ecdh-curve`. A cert-manager key algorithm is seen by a TLS probe of the endpoint that serves the certificate. A Terraform load-balancer TLS policy is seen by a TLS probe. A KMS key spec is seen only by a `command` witness. Java `SSLParameters.setNamedGroups` and .NET cipher-suite policies are left out of this plan. *Cost if wrong:* a Java service that pins classical groups in code is found only through its probe; the owner can ask for the rule.
5. **The corpus covers the three new languages.** The labelled corpus is `tests/fixtures/corpus/{java,c,csharp}/`; labels are trailing comments `// expect: <rule-id>` on the line the finding must be on. Rust, Go, Python and JavaScript are not labelled in this plan. The test prints recall per language and in total and fails below the design's proposed bar of 95%. The corpus is written as ordinary code before the extractor is run on it, and a missed label is fixed in the extractor or rules, never by deleting the label. *Cost if wrong:* the published number covers three languages of seven until Plan 8 extends the corpus.
6. **Terraform is read line by line, not with an HCL parser.** A reader tracks `resource "<type>" "<name>" {` blocks by brace depth and reads `key = "literal"` lines. A value that is not a string literal (`var.policy`, a function call) is a capability `unknown` with a note. *Cost if wrong:* an attribute written on the same line as its block's opening brace is not read; the fixtures and a test pin the forms that are read, and one more form is a small change.
7. **Kubernetes files are YAML files whose documents have `apiVersion` and `kind`.** Every `.yaml`/`.yml` file outside `.pqc-anything/` and the `chooses_in` files is tried; a file with no such document goes on to the text screen as today. Helm templates (`{{ }}`) do not parse and are screened, with a note. *Cost if wrong:* a manifest kept as JSON is screened only.
8. **`--list-rules` is a flag of `scan`.** It loads the control files of PATH (so user rules are listed), prints one line per rule — `id`, source (`data/rules/java.yaml`, a user rule file, or `built-in`), kind, algorithm or `-` — sorted by source then id, and exits 0 without scanning. With `--json` it prints an array of objects with those four fields. *Cost if wrong:* a later `rules` subcommand would duplicate the flag.
9. **PR base.** PR #4 is merged into `main`, so `ga-plan2-probe` adds nothing over `main`. The PR is opened against `main`. *Cost if wrong:* the owner changes the base in one click.
10. **The mixed fixture's screened example becomes Kotlin.** `tests/fixtures/mixed/src/storage/Legacy.java` is now parsed, so the test that pins "only screened" moves to `Legacy.kt` with the same line. *Cost if wrong:* none to behaviour; Kotlin is still screened only.

## Review Focus

1. **A file that does not parse** (a C file full of macros, a C# file with a syntax error): the facts read before the error are kept, the file is marked partial and gets a note; no panic. Owned by Tasks 1–3 (`a_syntax_error_does_not_lose_the_rest` per extractor).
2. **Comments and docs naming algorithms** (`// uses RSA`, Javadoc, `///` XML docs): no finding from a comment. Owned by Tasks 1–3 (`comments_give_nothing` per extractor).
3. **A variable instead of a literal** (`Cipher.getInstance(alg)`, `SSL_CTX_set1_groups_list(ctx, groups)`, `ssl_policy = var.policy`): a selection finding or a capability `unknown`, never silence and never `pq-on`. Owned by Tasks 1, 2 and 6.
4. **A YAML file that is not Kubernetes** (a CI workflow, a Helm template, a multi-document file with one bad document): no crash; non-Kubernetes files go to the text screen; a bad document is a note and the other documents are read. Owned by Task 5 (`a_bad_document_does_not_stop_the_file`, `a_workflow_file_is_screened`).
5. **Deep nesting** (generated Java, deeply nested C expressions): the walk stops at `MAX_DEPTH`, the file is partial, no stack overflow. Owned by Tasks 1–3 (`deep_nesting_stops_and_is_partial`).

---

### Task 1: Lang plumbing, `Use::also`, and Java

**Files:**
- Modify: `Cargo.toml` (add the four grammar crates; Tasks 2 and 3 use theirs)
- Modify: `src/rules.rs` (`Lang` gets `Java`, `C`, `Cpp`, `CSharp`; `for_lang` applies `C` rules to `Cpp`; `EMBEDDED` gets `java.yaml`; Tasks 2 and 3 add theirs)
- Modify: `src/lang/mod.rs` (`Use::also: Vec<String>`, set empty by `push_use`; `lang_of` maps `java`; `extract` dispatches)
- Create: `src/lang/java.rs`, `data/rules/java.yaml`
- Modify: `src/scan/source.rs` (matching tries `also`; see Ruling 1)
- Modify: `src/scan/mod.rs` (remove `java` from `SCREENED_LANGS`; Tasks 2 and 3 remove theirs)
- Modify: `src/scan/groups.rs` (new `Lang` arms do nothing yet)
- Move: `tests/fixtures/mixed/src/storage/Legacy.java` → `Legacy.kt`; update `make.sh` comment and `tests/cli_scan.rs::what_was_not_assessed_is_listed` to `only screened: Kotlin` and `src/storage/Legacy.kt`
- Create: `tests/fixtures/lang/java/positive/Crypto.java`, `tests/fixtures/lang/java/negative/Plain.java`, `tests/cli_languages.rs`

**Interfaces:**
- Produces: `Lang::{Java, C, Cpp, CSharp}` (serde `java`, `c`, `cpp`, `csharp`); `Use::also: Vec<String>`; `pub fn java::extract(source: &[u8]) -> SourceFacts`; in `tests/cli_languages.rs` a helper `fn rules_found(dir: &Path) -> Vec<(String, u32)>` (rule id and line of every finding of `scan --json`, sorted) that Tasks 2–4 reuse.

Extractor shape: follow `src/lang/python.rs` (import table first, one walk, `MAX_DEPTH`, `partial` from `has_error()` or depth). Java specifics:
- `import a.b.C;` maps `C` → `a.b.C` and is an import use with symbol `a.b.C`; `import a.b.*;` is an import use with symbol `a.b` and adds `a.b` to the wildcard list; `import static a.b.C.m;` maps `m` → `a.b.C.m`.
- `method_invocation` → Call: `C.m(...)` with `C` imported → `a.b.C.m`; with `C` from a wildcard → symbol `C.m`, `also` = `[w.C.m for w in wildcards]`; a call on a local object → `?.m`. `object_creation_expression` `new C(...)` → Call with symbol `a.b.C` (or `C` + `also`). A `field_access` on an imported type (`NamedParameterSpec.ML_KEM_768`) → Ref, and as an argument → `Arg::Name`.
- `function` is `Class.method`; string literals are `StrLit` with `in_use`; comments and Javadoc give nothing; `canonical` is `C.m`.

Rules (`java.yaml`), confirmed against the JDK API docs (docs.oracle.com, `java.security`, `javax.crypto`, JDK 24 for ML-KEM and ML-DSA, JEP 496/497):
- `KeyPairGenerator.getInstance`, `KeyFactory.getInstance`, `Signature.getInstance`, `KeyAgreement.getInstance`, `Cipher.getInstance`, `MessageDigest.getInstance`, `KEM.getInstance` (`java.security.*` / `javax.crypto.*`), each with `arg: {index: 0, equals_any: [...]}` per algorithm: RSA (`RSA`, `RSA/*`, `*withRSA*`), DSA, EC → ECDSA (KeyPairGenerator `EC`, Signature `*withECDSA`), ECDH, DH/DiffieHellman, X25519, Ed25519, MD5, SHA-1 (`SHA-1`, `SHA1`, `SHA`), DES, DESede → 3DES, RC4/ARCFOUR, `AES_128/*` → AES-128; ML-KEM (`ML-KEM-512/768/1024`), ML-DSA (`ML-DSA-44/65/87`); bare `ML-KEM`/`ML-DSA` → pqc-use with no algorithm.
- A selection per factory method with `selector_arg: 0`; `Cipher.getInstance("AES/...")` is a selection with `key_size: unknown`.
- `NamedParameterSpec.ML_KEM_768` and siblings, `NamedParameterSpec.ML_DSA_65` and siblings → pqc-use with the parameter set.
- Hash rules have no observers and are added to `UNOBSERVABLE`; the rest `observers: [command]`.

- [ ] **Step 1: Write the failing unit tests in `src/lang/java.rs`** — `explicit_import_resolves` (`KeyPairGenerator.getInstance("RSA")` → symbol `java.security.KeyPairGenerator.getInstance`, `args[0] == Arg::Str("RSA")`, `function == Some("Keys.make")`), `wildcard_import_fills_also` (`import javax.crypto.*;` + `Cipher.getInstance("DES")` → symbol `Cipher.getInstance`, `also == ["javax.crypto.Cipher.getInstance"]`), `comments_give_nothing`, `a_syntax_error_does_not_lose_the_rest`, `deep_nesting_stops_and_is_partial`.
- [ ] **Step 2: Write the failing matcher test in `src/scan/source.rs`** — `a_use_matches_through_also`: a Java use with symbol `Cipher.getInstance` and `also` naming the `javax.crypto` form matches the DES rule; the finding's `matched` is `Cipher.getInstance`; a wildcard import `javax.crypto` is not a second finding.
- [ ] **Step 3: Write the fixtures and the failing `java_positive_and_negative` test.** `positive/Crypto.java` holds one call per rule family (RSA key pair, ECDSA signature, ML-KEM-768 via `NamedParameterSpec`, MD5, `Cipher.getInstance(alg)`); the test asserts the exact `(rule, line)` list. `negative/Plain.java` uses `java.util`, `MessageDigest.getInstance("SHA-256")`, `KeyGenerator` with AES-256 spelled `AES_256/GCM/NoPadding`, a class of its own named `Signature`, and comments naming RSA; the test asserts no finding of kind `legacy-use` or `selection` and nothing in `not_assessed` mentioning Java.
- [ ] **Step 4: Run** `cargo test java` — Expected: FAIL.
- [ ] **Step 5: Implement** the Lang variants, `Use::also`, the extractor, `java.yaml`, the matcher change, the `SCREENED_LANGS` change and the fixture move.
- [ ] **Step 6: Run** `cargo test && cargo clippy --all-targets -- -D warnings && cargo fmt --check` — Expected: all pass.
- [ ] **Step 7: Commit** `feat: Java syntax rules`.

### Task 2: C and C++

**Files:**
- Create: `src/lang/c.rs` (one extractor, `pub fn extract(lang: Lang, source: &[u8]) -> SourceFacts`, grammar chosen by `lang`), `data/rules/c.yaml`
- Modify: `src/lang/mod.rs` (`lang_of`: `c`, `h` → `C`; `cc`, `cpp`, `cxx`, `hpp`, `hh`, `hxx` → `Cpp`), `src/rules.rs` (`EMBEDDED`), `src/scan/mod.rs` (`SCREENED_LANGS` drops `c`, `h`, `cc`, `cpp`, `hpp`), `src/scan/groups.rs` (C arm)
- Create: `tests/fixtures/lang/c/{positive/tls.c,negative/plain.c}`, `tests/fixtures/lang/cpp/{positive/keys.cpp,negative/plain.cpp}`
- Modify: `tests/cli_languages.rs`

**Interfaces:**
- Consumes: `Lang::{C, Cpp}`, `rules_found` from Task 1.
- Produces: `c::extract`; `groups::C_GROUP_CALLS: &[&str]` = `SSL_CTX_set1_groups_list`, `SSL_set1_groups_list`, `SSL_CTX_set1_curves_list`, `SSL_set1_curves_list`.

Extractor: `preproc_include` → import use (path without `<>`/quotes); `call_expression` → Call with the callee as written (`qualified_identifier` keeps `::`; a call through a field or pointer → `?.name`); argument literals: string (concatenated adjacent literals joined), number, identifier → `Arg::Name` (so `NID_X9_62_prime256v1`, `EVP_PKEY_RSA` are readable); `function` is the enclosing function name (C++ `Class::method`). Comments give nothing.

Rules (`c.yaml`), confirmed against docs.openssl.org (3.5 man pages) and the liboqs API docs:
- OpenSSL legacy: `RSA_new`, `RSA_generate_key_ex` (key size `{arg: 1}`), `RSA_generate_key`, `EVP_RSA_gen`, `DSA_*`, `DH_*`, `EC_KEY_*`, `ECDSA_*`, `ECDH_compute_key`, `EVP_PKEY_CTX_new_id` with `arg: {index: 0, equals_any: [EVP_PKEY_RSA, EVP_PKEY_EC, EVP_PKEY_DH, EVP_PKEY_DSA, EVP_PKEY_X25519, EVP_PKEY_ED25519]}`, `EVP_PKEY_Q_keygen` and `EVP_PKEY_CTX_new_from_name` with the name string at their name argument (`RSA`, `EC`, `X25519`, `ED25519`, `DH`, `DSA`, and for pqc-use `ML-KEM-512/768/1024`, `ML-DSA-44/65/87`), with a selection when it is not a literal; `EVP_md5`, `MD5`, `EVP_sha1`, `SHA1` (hash, unobservable); `EVP_des_*`, `DES_*` → DES; `EVP_des_ede3*` → 3DES; `EVP_rc4*` → RC4; `EVP_aes_128_*` → AES-128 (`key_size: {fixed: 128}`).
- liboqs: `OQS_KEM_new` / `OQS_SIG_new` with `arg` naming `OQS_KEM_alg_ml_kem_768` and siblings, `OQS_SIG_alg_ml_dsa_65` and siblings → pqc-use; `OQS_KEM_alg_kyber_*` → Kyber pre-standard pqc-use.
- Imports: `openssl/rsa.h`, `openssl/dsa.h`, `openssl/dh.h`, `openssl/ec.h`, `openssl/md5.h`, `openssl/des.h` on the matching legacy rule.

Group lists: in `source_group_findings`, a `Lang::C | Lang::Cpp` arm reads the string at argument 1 of a `C_GROUP_CALLS` call, splits on `:`, and calls `list_findings(at, "tls-groups", <call name>, &groups, s, o)`; a non-literal argument gives `&[""]` (capability `unknown`, as Python does). `group_literals` in `src/scan/mod.rs` claims those literals so the screen does not report them again.

- [ ] **Step 1: Unit tests in `src/lang/c.rs`:** `include_and_call` (`#include <openssl/rsa.h>`, `RSA_generate_key_ex(rsa, 2048, e, NULL)` → import `openssl/rsa.h`, call with `args[1] == Arg::Int(2048)`), `cpp_qualified_call` (`Botan::RSA_PrivateKey(rng, 2048)` → symbol `Botan::RSA_PrivateKey`, function `Server::start`), `comments_give_nothing`, `a_syntax_error_does_not_lose_the_rest`, `deep_nesting_stops_and_is_partial`.
- [ ] **Step 2: Unit test in `src/scan/groups.rs`:** `c_group_list` — `SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519")` → one `tls-groups` capability `PqOn`, observers `[Handshake, TlsProbe]`; with `"X25519:P-256"` → `ClassicalOnly`; with a variable → `Unknown`.
- [ ] **Step 3: Fixtures and failing `c_positive_and_negative`, `cpp_positive_and_negative`** asserting exact `(rule, line)` lists. Negatives: SHA-256, AES-256 (`EVP_aes_256_gcm`), a local function named `rsa_like`, comments naming RSA.
- [ ] **Step 4: Run** `cargo test c_ cpp_` — Expected: FAIL.
- [ ] **Step 5: Implement.**
- [ ] **Step 6: Run** the three checks — Expected: pass.
- [ ] **Step 7: Commit** `feat: C and C++ syntax rules and OpenSSL group lists`.

### Task 3: C#

**Files:**
- Create: `src/lang/csharp.rs`, `data/rules/csharp.yaml`
- Modify: `src/lang/mod.rs` (`cs` → `CSharp`), `src/rules.rs` (`EMBEDDED`), `src/scan/mod.rs` (`SCREENED_LANGS` drops `cs`)
- Create: `tests/fixtures/lang/csharp/{positive/Keys.cs,negative/Plain.cs}`
- Modify: `tests/cli_languages.rs`

**Interfaces:**
- Consumes: `Lang::CSharp`, `Use::also` and its matching (Task 1), `rules_found`.
- Produces: `csharp::extract`.

Extractor: `using N;` → import use `N` and N joins the namespace list; `using A = N.T;` maps `A` → `N.T`; `using static N.T;` lets a bare `m(...)` resolve to `N.T.m`. `invocation_expression` with a `member_access_expression` callee → Call: fully written names are taken as they are; a type not aliased → symbol as written, `also` = `[ns + "." + written for each using]` (Ruling 1). `object_creation_expression` `new T(...)` → Call with symbol `T` and `also`. Member access used as a value (`MLKemAlgorithm.MLKem768`, `HashAlgorithmName.SHA1`) → Ref, and `Arg::Name` as an argument (the resolved candidate is in `also`; the matcher test for `arg` uses `Arg::Name` text, so the extractor puts the written form `MLKemAlgorithm.MLKem768` in the argument). `function` is `Class.Method`. Comments and `///` docs give nothing. File-scoped namespaces (`namespace X;`) and top-level statements parse.

Rules (`csharp.yaml`), confirmed against learn.microsoft.com (`System.Security.Cryptography`, .NET 10 for `MLKem`, `MLDsa`, `SlhDsa`): `RSA.Create` (key size `{arg: 0}`), `RSACryptoServiceProvider`, `RSACng`, `DSA.Create`, `DSACryptoServiceProvider`, `ECDsa.Create`, `ECDsaCng`, `ECDiffieHellman.Create`, `ECDiffieHellmanCng`, `MD5.Create`, `MD5.HashData`, `MD5CryptoServiceProvider`, `SHA1.Create`, `SHA1.HashData`, `SHA1Managed`, `DES.Create`, `TripleDES.Create`, `RC2.Create`; `Aes.Create` as a selection with `key_size: unknown`; `MLKem.GenerateKey` / `MLDsa.GenerateKey` / `SlhDsa.GenerateKey` with `arg: {index: 0, equals_any: [MLKemAlgorithm.MLKem768, ...]}` → pqc-use with the parameter set, and a selection otherwise; `Org.BouncyCastle.*` generators are left out unless confirmed. Symbols are written in full (`System.Security.Cryptography.RSA.Create`).

- [ ] **Step 1: Unit tests in `src/lang/csharp.rs`:** `using_fills_also` (`using System.Security.Cryptography;` + `RSA.Create(2048)` in `class Keys { void Make() }` → symbol `RSA.Create`, `also` contains `System.Security.Cryptography.RSA.Create`, `args[0] == Arg::Int(2048)`, function `Keys.Make`), `alias_resolves`, `new_object_is_a_call`, `comments_give_nothing`, `a_syntax_error_does_not_lose_the_rest`, `deep_nesting_stops_and_is_partial`.
- [ ] **Step 2: Fixtures and failing `csharp_positive_and_negative`** with exact `(rule, line)` lists. Negative: `SHA256.HashData`, `Aes` with a 256-bit key spelled through `AesGcm(key)` (no rule), a class of its own named `RSA` in a file with no `using System.Security.Cryptography`, comments naming RSA.
- [ ] **Step 3: Run** `cargo test csharp` — Expected: FAIL.
- [ ] **Step 4: Implement.**
- [ ] **Step 5: Run** the three checks — Expected: pass.
- [ ] **Step 6: Commit** `feat: C# syntax rules`.

### Task 4: Labelled corpus and recall

**Files:**
- Create: `tests/fixtures/corpus/java/` (at least 4 files, at least 25 labels), `tests/fixtures/corpus/c/` (C and C++, at least 4 files, at least 25 labels), `tests/fixtures/corpus/csharp/` (at least 4 files, at least 20 labels), `tests/fixtures/corpus/README.md` (the label format and the rule that a miss is fixed in code, never by removing a label)
- Modify: `tests/cli_languages.rs`

**Interfaces:**
- Consumes: `rules_found` (Task 1).

Corpus files are written the way the code is found in services: a JCA keystore helper, a JWT signer, an OpenSSL TLS server with a group list, a libcrypto file hasher, an ASP.NET data-protection helper, a .NET signer with ML-DSA. Each labelled line ends in `// expect: <rule-id>`. Some lines are deliberately hard (a wildcard import, a static import, an alias, a `new` expression, a call split over two lines, a literal built by concatenation); none is removed if it misses.

- [ ] **Step 1: Write the corpus files and `recall_on_the_labelled_corpus`:** for each language directory, scan it, read every `expect:` label as `(file, line, rule)`, count a label found when a finding has that path, line and rule; print `recall <lang>: <found>/<labelled> (<pct>%)` per language and `recall total: ...` with `println!`, and list each missed label. Assert total recall ≥ 95%. Also count findings of kind `legacy-use` or `pqc-use` with no label and print them as `unlabelled`, so a false positive is visible.
- [ ] **Step 2: Run** `cargo test recall -- --nocapture` and read the misses. Fix each miss in the extractor or rule file (in the task's own files, with a unit test for the case), not in the corpus.
- [ ] **Step 3: Run** the three checks — Expected: pass, recall printed.
- [ ] **Step 4: Commit** `test: labelled corpus for Java, C/C++ and C# with recall`.

### Task 5: Kubernetes Ingress and cert-manager packs

**Files:**
- Create: `src/scan/k8s.rs`
- Modify: `src/scan/mod.rs` (`pub mod k8s;` and dispatch before the screen: a `.yaml`/`.yml` file for which `k8s::is_kubernetes(&text)` is true goes to `k8s::k8s_findings`)
- Create: `tests/fixtures/packs/ingress/{positive,negative}/`, `tests/fixtures/packs/cert-manager/{positive,negative}/`, `tests/cli_packs.rs`

**Interfaces:**
- Consumes: `groups::{At, TLS_LISTENER, list_findings, capability}`, `Outcome`.
- Produces: `pub fn is_kubernetes(text: &str) -> bool` (some document parses as a map with string `apiVersion` and `kind`); `pub fn k8s_findings(path: &str, text: &str, ont: &Ontology, policy: &Policy, min_category: u8) -> Outcome`; group lists use the existing rule ids `tls-groups` and `tls-protocols`; the new rule ids are `cert-manager-key` and `ingress-config`.

Reads, each confirmed against its upstream docs before it ships (kubernetes.github.io/ingress-nginx ConfigMap and annotations pages; cert-manager.io `Certificate` API reference):
- ingress-nginx controller `ConfigMap` (`kind: ConfigMap` whose `data` has a key `ssl-ecdh-curve` or `ssl-protocols`): `ssl-ecdh-curve` → `list_findings` with `tls-groups`, matched `ssl-ecdh-curve`, split on `:`; `ssl-protocols` without `TLSv1.3` → `tls-protocols` `ClassicalOnly`. Line numbers: the line of the key in the file (find the key text after the document's start; serde does not give lines).
- `kind: Ingress`: annotations whose key starts with `nginx.ingress.kubernetes.io/` and whose value names an algorithm go to the word matcher as rule `ingress-config` (as nginx's other directives do); the confirmed per-Ingress TLS annotations, if the docs list any, are read like the ConfigMap keys.
- cert-manager `kind: Certificate` (`apiVersion: cert-manager.io/v1`): `spec.privateKey.algorithm` (`RSA`, `ECDSA`, `Ed25519`) and `spec.privateKey.size` → a `legacy-use` finding, rule `cert-manager-key`, primitive signature, key size from `size`, `long_lived: true`, observers `TLS_LISTENER`, function `Certificate <metadata.name>`. An absent algorithm is the documented default (RSA; size 2048 if the docs confirm it), with the line of `kind:`. A value that is not one of those names is a note.
- A document that does not parse is a note (`document N: not read`), and the other documents are read. A text with `{{` is a Helm template: not Kubernetes; it is screened with the note `only screened: Helm template`.

- [ ] **Step 1: Unit tests in `src/scan/k8s.rs`:** `configmap_group_list` (`X25519MLKEM768:X25519` → `PqOn`, line of the key), `configmap_protocols`, `certificate_rsa_with_size`, `certificate_default_is_rsa`, `certificate_ecdsa`, `a_bad_document_does_not_stop_the_file`, `not_kubernetes` (a GitHub workflow YAML → `is_kubernetes` false).
- [ ] **Step 2: Fixtures and failing `ingress_positive_and_negative`, `cert_manager_positive_and_negative`, `a_workflow_file_is_screened`** in `tests/cli_packs.rs`, asserting exact `(rule, line, capability or algorithm)`. Negatives: an ingress-nginx ConfigMap with `ssl-ecdh-curve: X25519MLKEM768` and `ssl-protocols: TLSv1.3` (no `classical-only`, no legacy use); for cert-manager, a `kind: Issuer` and a `ClusterIssuer` only (no finding).
- [ ] **Step 3: Run** `cargo test k8s ingress cert_manager` — Expected: FAIL.
- [ ] **Step 4: Implement.**
- [ ] **Step 5: Run** the three checks — Expected: pass.
- [ ] **Step 6: Commit** `feat: Kubernetes Ingress and cert-manager packs`.

### Task 6: Terraform pack

**Files:**
- Create: `src/scan/terraform.rs`
- Modify: `src/scan/mod.rs` (`pub mod terraform;`; `*.tf` files go to `terraform::terraform_findings`)
- Create: `tests/fixtures/packs/terraform/{positive/main.tf,negative/main.tf}`
- Modify: `tests/cli_packs.rs`

**Interfaces:**
- Consumes: `groups::{At, TLS_LISTENER, capability}`, `Outcome`.
- Produces: `pub fn terraform_findings(path: &str, text: &str, ont: &Ontology) -> Outcome`; rule ids `terraform-tls-policy`, `terraform-kms-key-spec`.

Reads (Ruling 6), each value list confirmed against the AWS documentation (Elastic Load Balancing security policies, including the post-quantum policies; CloudFront supported protocols and ciphers; AWS KMS key spec reference) and the Terraform AWS provider docs:
- `aws_lb_listener` / `aws_alb_listener` `ssl_policy`: a capability finding `terraform-tls-policy`, matched `ssl_policy`, `capability_source` the policy name: a policy the AWS docs list as offering a hybrid ML-KEM group → `PqOn`; a policy without TLS 1.3 → `ClassicalOnly`; any other listed policy → `ClassicalOnly`; a name not in the confirmed table or a non-literal → `Unknown` with a note. Observers `TLS_LISTENER`. Function `resource aws_lb_listener.<name>`.
- `aws_cloudfront_distribution` `viewer_certificate { minimum_protocol_version }`: read only if the AWS docs state what CloudFront offers per security policy; otherwise left out, with the reason written in the module comment.
- `aws_kms_key` `customer_master_key_spec` / `key_spec`: `RSA_2048/3072/4096` → RSA legacy-use with that key size; `ECC_NIST_P256/P384/P521` → ECDSA; `ECC_SECG_P256K1` → ECDSA; `ML_DSA_44/65/87` → pqc-use ML-DSA-*; `SYMMETRIC_DEFAULT`, `HMAC_*` → nothing. Rule `terraform-kms-key-spec`, `long_lived: true`, observers `[command]`.
- Every other string value goes to the word matcher, as nginx's other directives do, rule `terraform-config`.

- [ ] **Step 1: Unit tests in `src/scan/terraform.rs`:** `lb_policy_pq`, `lb_policy_classical`, `lb_policy_variable_is_unknown`, `kms_rsa_key_spec`, `kms_ml_dsa_key_spec`, `nested_blocks_and_comments` (`#`, `//`, `/* */` and a nested block inside a resource do not confuse the depth).
- [ ] **Step 2: Fixtures and failing `terraform_positive_and_negative`.** Negative: a PQ listener policy, a `SYMMETRIC_DEFAULT` key, an `ML_DSA_65` key: no legacy use, no `classical-only`.
- [ ] **Step 3: Run** `cargo test terraform` — Expected: FAIL.
- [ ] **Step 4: Implement.**
- [ ] **Step 5: Run** the three checks — Expected: pass.
- [ ] **Step 6: Commit** `feat: Terraform TLS policy and KMS key spec pack`.

### Task 7: `scan --list-rules`

**Files:**
- Modify: `src/rules.rs` (`pub const BUILT_IN: &[(&str, &str, &str)]` — id, kind, what it reads — one row per rule id set in code: `tls-groups`, `tls-protocols`, `nginx-config`, `ssh-kex`, `ssh-signature`, `ssh-config`, the certificate, chooses_in, stack, dependency and screen rule ids, `cert-manager-key`, `ingress-config`, `terraform-tls-policy`, `terraform-kms-key-spec`, `terraform-config`; and `pub fn list(set: &RuleSet) -> Vec<RuleRow>`)
- Modify: `src/main.rs` (one flag `--list-rules` on `Scan`, a few lines in `run`)
- Modify: `src/report/text.rs` and `src/report/json.rs` only if the row printing does not fit in `rules.rs` (prefer `rules.rs`)
- Modify: `README.md` (one sentence under `scan`: the languages read and `--list-rules`)
- Modify: `tests/cli_packs.rs`

**Interfaces:**
- Produces: `pub struct RuleRow { pub id: String, pub source: String, pub kind: String, pub algorithm: Option<String> }` (Serialize); YAML rules carry their source path (`Rule::source: String`, set by the loader like `embedded`).

- [ ] **Step 1: Failing test `list_rules_prints_every_rule`:** run `scan --list-rules --json` on a copy of the mixed fixture with a user rule file; assert every embedded YAML rule id, every `BUILT_IN` id and the user rule id appear once; then scan every fixture directory under `tests/fixtures/{mixed,lang,packs,corpus}` and `tests/fixtures/etc` with `--json` and assert every finding's `rule` is in the list. Text form: one line per rule, the four fields separated by two spaces, exit 0.
- [ ] **Step 2: Unit test in `src/rules.rs`:** `built_in_ids_are_unique_and_not_yaml_ids`.
- [ ] **Step 3: Run** `cargo test list_rules` — Expected: FAIL.
- [ ] **Step 4: Implement.** Grep `src/scan` for every rule id literal and put each in `BUILT_IN`.
- [ ] **Step 5: Run** the three checks — Expected: pass.
- [ ] **Step 6: Commit** `feat: scan --list-rules`.
