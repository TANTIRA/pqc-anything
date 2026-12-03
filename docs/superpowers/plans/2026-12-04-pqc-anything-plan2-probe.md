# PQC Anything general availability, Plan 2 of 8: `probe` — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build `pqc-anything probe`. It reads the real key-exchange and signature posture of TLS endpoints, and the key-exchange offer of SSH servers. It audits a list of hosts concurrently, compares each endpoint with its endpoint expectation, and writes text, JSON and a CycloneDX 1.7 CBOM. The MCP server gains a `probe` tool.

**Architecture:** A new module `src/probe/` in the existing crate. `offer.rs` turns the policy into the groups and signature schemes of each handshake. `tls.rs` runs one handshake with `rustls` and reports what happened. `posture.rs` turns three handshake results into a posture. `ssh.rs` reads the server's identification line and its cleartext key-exchange-init message. `list.rs` builds the endpoint list from the command line, a target file and `config.yaml`. `mod.rs` runs the list on a pool of standard-library threads and keeps the input order. `check.rs` compares readings with expectations. The outputs live in `src/report/`, beside the outputs of `scan`.

**Tech Stack:** Rust 1.100 stable, as in Plan 1. New dependencies: `rustls` 0.23 (`default-features = false`, features `aws_lc_rs`, `std`, `tls12`), which brings `aws-lc-rs` 1.19 and `rustls-pki-types` 1.16; `webpki-roots` 1 (the bundled public web roots). New dev-dependency: `rcgen` 0.14 (`default-features = false`, features `aws_lc_rs`, `pem`), to make test certificates in memory. No async runtime. Git is still used through the `git` command.

**Spec:** `docs/superpowers/specs/2026-12-03-pqc-anything-mvp-design.md`, sections "Posture", "Expectations and the recorded posture", "probe", "Exit codes and inputs", "The ontology file", "MCP server and skill", "Testing". `docs/superpowers/specs/2026-12-04-ga-capabilities-roadmap.md` adds to it; its "Decisions" section is binding. Rows 1, 2 and 3 of the roadmap's table are the exit tests of this plan (Task 11).

## Global Constraints

- Rust stable toolchain. Builds and passes tests on macOS and Linux. License Apache-2.0.
- **Build needs of `aws-lc-rs`:** a C compiler on every platform. CMake may be needed (see "Not confirmed"). On Windows x86 and x86-64, NASM is needed unless the prebuilt NASM objects are used; the `rustls` feature `aws_lc_rs` turns on `aws-lc-rs/prebuilt-nasm`, so the build uses them. Windows is not a target of this plan; Plan 8 adds it to CI.
- **No private key is ever written inside the repository.** Test keys and certificates are made in memory with `rcgen` at test time. If a test needs a file, it writes it under a `tempfile::TempDir`, which lies in the system temporary directory. Never commit a `.key`, `.pem` with a private key, or `.p12` file.
- **No test needs the public network.** Every server a test talks to runs in the test process on `127.0.0.1`. A test never resolves a public name.
- **Server-supplied text is untrusted.** An SSH identification line, a TLS alert text, a host name from a target file and any error text that quotes a server go through `report::text::escape()` in text output. JSON output uses serde's string escaping. In MCP results the content is marked `"untrusted": true`, as the `scan` tool does.
- **The tool implements no cryptography.** All TLS work is done by `rustls` with the `aws-lc-rs` provider. The tool never writes a TLS ClientHello by hand. Parsing the cleartext SSH identification line and key-exchange-init message (RFC 4253, sections 4.2, 6 and 7.1) is allowed: it is parsing, and no key exchange is performed.
- **`probe` contacts only listed endpoints:** endpoints in `config.yaml`, in a target file, or typed on the command line. Address ranges, CIDR blocks and wildcards are refused with exit 3. The tool does not discover hosts.
- **Exit codes of `probe`:** 0 every endpoint was read; 1 with `--expect`, an expectation is not met; 3 an error (bad input, or an endpoint that gave an error). Exit 1 outranks exit 3.
- Enumerated values are spelled as in the spec: postures `classical`, `pq-offered`, `pq-preferred`, `pq-required`; dimensions `key_exchange`, `signature`.
- `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check` stay clean after every task.
- Commits are allowed on this branch. Every commit message ends with the trailer `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Use `git add` with named files only, never `git add -A` or `git add .`. The untracked directories `.claude/` and `site/` are not part of this project and are never added. Never push.
- Never run `cargo install` or `cargo publish`.

## Decisions this plan makes where the spec leaves a choice

Each decision states its cost if it is wrong.

1. **Key shares in the third handshake.** The design asks for "a key share for each kind". `rustls` 0.23 sends one key share for the first group in its list. It adds a second share only for the classical part of a hybrid group, and only when that classical group is also in the list (`client/hs.rs`, "send a second KeyShare for free"). So the third key-exchange handshake offers the PQC groups first and then `x25519`, `secp256r1`, `secp384r1`. With `X25519MLKEM768` first, the client sends shares for `X25519MLKEM768` and `x25519`: one of each kind. When the first PQC group is a pure ML-KEM group (policy `cnsa-2.0`, or `min_category` 5), only one share is sent, and the row gets the note "one key share sent: the server's choice may follow the share". *Cost if wrong:* a server that chooses the group it has a share for, rather than its own preference, reads `pq-preferred` where it would read `pq-offered`. The note says so.
2. **Which groups and signatures the client can offer.** The `aws-lc-rs` provider has `X25519MLKEM768`, `SecP256r1MLKEM768`, `MLKEM768`, `MLKEM1024`, `x25519`, `secp256r1` and `secp384r1`. It has no `MLKEM512` and no `SecP384r1MLKEM1024`; this is the design's known gap, and every row lists the groups offered. It verifies ML-DSA-44, ML-DSA-65 and ML-DSA-87 signatures in TLS 1.3 and in certificate chains (`SUPPORTED_SIG_ALGS` in `crypto/aws_lc_rs/mod.rs`). So the signature handshakes can read a PQC posture. It cannot verify SLH-DSA, LMS or XMSS: a server that signs only with those reads as an error or as refused, as the design's "Known gaps" paragraph says.
3. **How the signature handshakes are restricted.** The client sends the signature schemes that its certificate verifier names. The plan wraps `rustls`'s `WebPkiServerVerifier` in a verifier that names only the schemes of the offer, delegates every check, and records the scheme of the server's signature. The verification itself is never weakened. A handshake reads the PQC kind for signatures only when the server's signature scheme counts as PQC and every certificate the server sent is signed with an algorithm that counts as PQC. *Cost if wrong:* an ML-DSA leaf signed by an RSA CA reads `classical`. This is intended: the design's fixture "a PQC certificate replaced by one that an RSA CA signed" must not read as PQC.
4. **A seventh connection reads the lowest TLS version.** The six posture handshakes cannot tell whether TLS 1.2 is accepted when TLS 1.3 is chosen. One more handshake offers TLS 1.2 only. `lowest_version` is `TLSv1.2` when it succeeds and `TLSv1.3` otherwise. `rustls` cannot offer TLS 1.1 or lower. *Cost if wrong:* a server that also accepts TLS 1.0 shows `TLSv1.2`. Every row carries the note "versions below TLS 1.2 are not tested".
5. **Retry.** A handshake that got no reply or failed below TLS (a timeout, a reset, a refused connection) is tried once more. A TLS refusal is not retried. If the first TCP connection fails twice, the endpoint is an error at once and the other handshakes are skipped. *Cost if wrong:* a host that drops one connection in two is read from fewer handshakes.
6. **Time.** Each row carries `time`, the UTC time of its first connection, as `YYYY-MM-DDTHH:MM:SSZ`. `--as-of` decides only which expectations are in force. Tests compare outputs after `mask_time()` replaces each time with `T`. *Cost if wrong:* two runs are byte-identical only apart from the time field, which is what the roadmap's exit test allows.
7. **A flag `--ca <file>`** gives the trust root for endpoints typed on the command line or read from a target file. Without it they use the bundled web roots. *Cost if wrong:* one flag more than the request lists; without it, an audit of internal hosts with a private CA is impossible, and so are the roadmap's tests.
8. **Typed and listed endpoints take their settings from `config.yaml`.** When an address typed or in a target file equals an endpoint address in `config.yaml`, its server name, trust root, asset and expectation come from the configuration (and `--ca` does not apply to it). When any endpoint is typed or a target file is given, the configuration's other endpoints are not probed. The configuration's `ca` file is read from the same tree as the configuration: the working tree for the CLI, the merge-base commit for MCP.
9. **SSH.** `--ssh` makes every endpoint of the run an SSH endpoint. It needs typed endpoints or `--targets`, and it refuses `--expect`, because `config.yaml` has no SSH expectations yet. An SSH server only lists what it accepts; the client chooses. So an SSH reading is `pq-required` when every key-exchange name counts as PQC (the protocol markers `ext-info-s`, `ext-info-c`, `kex-strict-s-v00@openssh.com` and `kex-strict-c-v00@openssh.com` are ignored), `pq-offered` when some do, and `classical` when none do. It is never `pq-preferred`. `sntrup761x25519-sha512` is added to the ontology with `pre_standard: true`, so no policy counts it; the row names it under `pq_kex` with a note. *Cost if wrong:* SSH expectations wait for a later plan.
10. **Target files.** One `host:port` per line. Blank lines are skipped. `#` starts a comment, on its own line or after an address. A BOM, CRLF line ends and spaces around an address are accepted. IPv6 literals are written `[::1]:22`. Refused with exit 3 and the line number: a missing or bad port, a port range, `*`, `/`, an IPv4 range such as `10.0.0.1-20`, a space inside an address, a file over 1 MiB. Duplicates are kept: one row per line.
11. **`--jobs`** defaults to 4 and accepts 1 to 64. **`--timeout`** is a deadline in milliseconds for one connection, from connect to the end of the handshake, default 5000, accepted 100 to 120000. Name resolution has no deadline, because the standard library offers none.
12. **The MCP `probe` tool is in this plan.** It takes no arguments. It reads `config.yaml` and each endpoint's `ca` from the commit `git merge-base HEAD <default branch>`. The default branch is the target of `refs/remotes/origin/HEAD`; if that does not exist, `main`; then `master`; otherwise the tool returns an error result. *Cost if wrong:* a repository whose default branch has another name and no `origin/HEAD` gets an error until the owner sets `origin/HEAD`.
13. **The CBOM of a probe** has one `cryptographic-asset` component per algorithm observed (negotiated group, server signature scheme, certificate signature algorithm, SSH key-exchange names that are in the ontology). An occurrence has the location `tls://host:port` or `ssh://host:port` and no line. It reuses the component code of `src/report/cbom.rs`.
14. **`--cbom` must lie outside the current directory**, by the same check `scan` uses (`check_cbom_target`, moved from `main.rs` into `report::cbom`). *Cost if wrong:* the user writes the CBOM elsewhere.
15. **Plain `probe` reports above-expectation readings only for endpoints in `config.yaml`.** An endpoint that is not in the configuration has no expectation to compare with, so its row has no checks.
16. **`probe` lists the working tree** with `open_dir(".")` to read the control files, as `scan` does. *Cost if wrong:* a slow start in a very large directory that is not a git repository.

## Review Focus

Inputs the spec implies but does not spell out, most likely first. Each has a test in the task named.

1. **A host that never answers, or answers very slowly.** The run must finish within the deadline, mark that host as an error, and print every other row. Task 9 (`a_silent_host_times_out_and_the_run_continues`) and Task 11 (`one_dead_host_does_not_stop_the_run`).
2. **A target file written by hand or by another tool:** CRLF line ends, a BOM, trailing comments, IPv6 literals, and lines that name a range, a CIDR block or a wildcard. Task 8 (`target_file_forms`, `ranges_and_wildcards_are_refused`).
3. **A hostile SSH server:** control characters and bidirectional marks in the identification line, an endless list of pre-identification lines, a packet length of 4 GiB, a name-list longer than its packet, non-ASCII algorithm names. Never a panic, never unbounded memory, never raw control characters on the terminal. Task 7 (`hostile_input_is_refused`) and Task 11 (`an_ssh_banner_is_escaped_in_text`).
4. **A middlebox that drops the larger PQC ClientHello.** The endpoint must read `classical` with the note "no reply to the larger hello", not an error. Task 6 (`a_dropped_large_hello_reads_classical_with_a_note`).
5. **A server that demands a client certificate, or serves an untrusted chain.** Each must be an error for that endpoint ("not probed: the server demands a client certificate", "untrusted certificate"), never a posture. Task 5 (`client_certificate_demand_is_reported`, `untrusted_chain_is_an_error`).

## File Structure

```
Cargo.toml                      + rustls, webpki-roots; dev: rcgen
data/ontology.yaml              + SSH key-exchange names (Task 1)
src/lib.rs                      + pub mod probe
src/main.rs                     + the probe command (Task 11)
src/record.rs                   + now_utc() (Task 9)
src/tree.rs                     + default_branch(), merge_base() (Task 13)
src/mcp.rs                      + the probe tool (Task 13)
src/probe/mod.rs                Endpoint, Row, Options, run() with threads
src/probe/offer.rs              group and scheme tables; offers from the policy
src/probe/posture.rs            Seen, read_posture()
src/probe/tls.rs                handshake(), probe_tls()
src/probe/ssh.rs                identification and KEXINIT parsing, probe_ssh()
src/probe/list.rs               target file, typed endpoints, config endpoints
src/probe/check.rs              expectations, above/below, exit code
src/report/text.rs              + render_probe()
src/report/json.rs              + render_probe()
src/report/cbom.rs              + probe_cbom(), check_cbom_target() moved here
tests/support/mod.rs            in-memory PKI, loopback TLS and SSH servers, mask_time()
tests/probe_tls.rs              handshakes and readings against loopback servers
tests/cli_probe.rs              the binary end to end; the roadmap's exit tests
tests/cli_mcp.rs                + the probe tool
```

---

### Task 1: Dependencies, SSH names in the ontology, and the client's group and scheme tables

**Files:**
- Create: `src/probe/mod.rs` (module list only), `src/probe/offer.rs`
- Modify: `Cargo.toml`, `src/lib.rs`, `data/ontology.yaml`, `src/ontology.rs` (tests only)

**Interfaces:**
- Consumes: `Ontology::algorithm`, `Ontology::counts_as_pqc`, `Ontology::policy`.
- Produces:

```rust
// src/probe/offer.rs
use rustls::{SignatureScheme, crypto::SupportedKxGroup};
#[derive(Clone, Copy)]
pub struct Group { pub tls_name: &'static str, pub ontology_name: &'static str,
                   pub kx: &'static dyn SupportedKxGroup }
#[derive(Clone, Copy)]
pub struct Scheme { pub scheme: SignatureScheme, pub tls_name: &'static str, pub ontology_name: &'static str }
/// The seven groups of the aws-lc-rs provider, PQC first, in the order the client offers them.
pub fn groups() -> Vec<Group>;
/// Every signature scheme the aws-lc-rs provider verifies.
pub fn schemes() -> Vec<Scheme>;
pub fn scheme_of(s: SignatureScheme) -> Option<Scheme>;
```

Group table (`tls_name` → `ontology_name`): `X25519MLKEM768` → `X25519MLKEM768`; `SecP256r1MLKEM768` → `SecP256r1MLKEM768`; `MLKEM768` → `ML-KEM-768`; `MLKEM1024` → `ML-KEM-1024`; `x25519` → `X25519`; `secp256r1` → `P-256`; `secp384r1` → `P-384`. The `kx` values come from `rustls::crypto::aws_lc_rs::kx_group`. Scheme names use the IANA spelling (`ecdsa_secp256r1_sha256`, `rsa_pss_rsae_sha256`, `rsa_pkcs1_sha256`, `ed25519`, `mldsa44`, `mldsa65`, `mldsa87`, and the SHA-384 and SHA-512 variants) and map to `ECDSA`, `RSA`, `Ed25519`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`.

- [ ] **Step 1: Add the dependencies.** In `Cargo.toml`: `rustls = { version = "0.23", default-features = false, features = ["aws_lc_rs", "std", "tls12"] }`, `webpki-roots = "1"`, and under `[dev-dependencies]` `rcgen = { version = "0.14", default-features = false, features = ["aws_lc_rs", "pem"] }`. Run `cargo build`. Expected: it builds. If it fails for a missing C compiler or CMake, install them; do not change the provider.
- [ ] **Step 2: Write the failing tests** in `src/probe/offer.rs`

```rust
#[test] fn every_group_is_in_the_ontology() {
    // for each g in groups(): Ontology::embedded().algorithm(g.ontology_name) is Some
    // categories: X25519MLKEM768 3, SecP256r1MLKEM768 3, MLKEM768 3, MLKEM1024 5
    // x25519, secp256r1, secp384r1 are quantum_vulnerable
    // groups()[..4] are the PQC groups, in the order of the table above
}
#[test] fn every_scheme_is_in_the_ontology()   // for each s in schemes(): algorithm(s.ontology_name) is Some
#[test] fn scheme_of_maps_ml_dsa()             // scheme_of(SignatureScheme::ML_DSA_65).unwrap().ontology_name == "ML-DSA-65"
```

and in the tests of `src/ontology.rs`:

```rust
#[test] fn ssh_key_exchange_names() {
    // algorithm("mlkem768x25519-sha256") is Some, hybrid, category 3
    // algorithm("mlkem768nistp256-sha256") is Some, hybrid, category 3
    // algorithm("sntrup761x25519-sha512") and algorithm("sntrup761x25519-sha512@openssh.com") are the same entry
    // nist policy, min 1: counts_as_pqc("mlkem768x25519-sha256") true; ("sntrup761x25519-sha512") false
    // cnsa-2.0 policy, min 5: counts_as_pqc("mlkem768x25519-sha256") false
}
```

- [ ] **Step 3: Run** `cargo test -- offer ssh_key_exchange_names` — Expected: FAIL (module and names missing).
- [ ] **Step 4: Implement.** In `data/ontology.yaml`, add `mlkem768nistp256-sha256` (key-establishment, hybrid, category 3, standard 'SSH hybrid key exchange') and `sntrup761x25519-sha512` with alias `sntrup761x25519-sha512@openssh.com` (key-establishment, hybrid, `pre_standard: true`, no category). Replace the comment that says sntrup is left out with: the names come from the `KexAlgorithms` list of https://man.openbsd.org/sshd_config; Streamlined NTRU Prime is not a NIST standard, so it is marked `pre_standard` and no policy counts it. Add the same source to the comment of `mlkem768x25519-sha256`. Write `offer.rs` with the two tables.
- [ ] **Step 5: Run** `cargo test` — Expected: every test passes. If a `scan` test changes because an `sshd_config` fixture now names a known algorithm, read the change; update the expected value only if the new finding is right, and say so in the commit message.
- [ ] **Step 6: Commit** — `git add Cargo.toml Cargo.lock src/lib.rs src/probe/mod.rs src/probe/offer.rs data/ontology.yaml src/ontology.rs` — message `feat: rustls dependency, SSH key-exchange names, client group table`

---

### Task 2: The posture reading

**Files:**
- Create: `src/probe/posture.rs`
- Modify: `src/probe/mod.rs`

**Interfaces:**
- Consumes: `Posture`.
- Produces:

```rust
/// What one handshake showed, for one dimension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seen { Pqc, Classical, Refused, NoReply, Failed }
/// From the PQC-only, classical-only and both-kinds handshakes: a posture and notes,
/// or an error text when no handshake succeeded.
pub fn read_posture(pqc: Seen, classical: Seen, both: Seen) -> Result<(Posture, Vec<String>), String>;
```

- [ ] **Step 1: Write the failing tests** in `src/probe/posture.rs`

```rust
#[test] fn the_four_postures() {
    // (Pqc, Refused, Pqc)          => PqRequired, no notes
    // (Pqc, Classical, Pqc)        => PqPreferred
    // (Pqc, Classical, Classical)  => PqOffered
    // (Refused, Classical, Classical) => Classical
}
#[test] fn silence_to_the_pqc_offer_is_a_refusal_with_a_note() {
    // (NoReply, Classical, Classical) => Classical, notes == ["no reply to the larger hello"]
    // (NoReply, Classical, NoReply)   => Classical, notes contain "no reply to the larger hello"
}
#[test] fn a_failed_both_kinds_handshake_reads_the_lower_posture() {
    // (Pqc, Classical, Refused) => PqOffered, notes == ["the handshake offering both kinds failed"]
}
#[test] fn silence_to_the_classical_offer_counts_as_refused() {
    // (Pqc, NoReply, Pqc) => PqRequired, notes == ["no reply to the classical hello"]
}
#[test] fn nothing_succeeded_is_an_error() {
    // (Refused, Refused, Refused), (NoReply, Failed, NoReply), (Failed, Failed, Failed)
    //   => Err("no handshake succeeded")
}
#[test] fn the_pqc_offer_failing_below_tls_reads_classical_with_a_note() {
    // (Failed, Classical, Classical) => Classical, notes == ["the PQC offer failed below TLS"]
}
```

- [ ] **Step 2: Run** `cargo test posture` — Expected: FAIL.
- [ ] **Step 3: Implement** `read_posture` as the table in the tests. The PQC kind is accepted when `pqc == Pqc`; the classical kind is accepted when `classical == Classical`; `both` decides only between `PqOffered` and `PqPreferred`.
- [ ] **Step 4: Run** `cargo test posture` — Expected: 6 tests pass.
- [ ] **Step 5: Commit** — `git add src/probe/mod.rs src/probe/posture.rs` — message `feat: posture reading from three handshakes`

---

### Task 3: The offers of the seven handshakes

**Files:**
- Modify: `src/probe/offer.rs`

**Interfaces:**
- Consumes: `groups()`, `schemes()`, `Ontology::counts_as_pqc`, `Policy`.
- Produces:

```rust
#[derive(Clone)]
pub struct Offer { pub groups: Vec<Group>, pub schemes: Vec<Scheme>, pub tls12: bool }
impl Offer { pub fn group_names(&self) -> Vec<String>; pub fn scheme_names(&self) -> Vec<String>; }
pub struct Offers {
    pub kx: Option<[Offer; 3]>,   // PQC only, classical only, both; None when no group counts as PQC
    pub sig: Option<[Offer; 3]>,  // the same for signature schemes
    pub tls12_only: Offer,
}
pub fn offers(ontology: &Ontology, policy: &Policy, min_category: u8) -> Offers;
```

Rules. PQC groups: those of `groups()` whose `ontology_name` counts as PQC. Classical groups: those whose algorithm is quantum-vulnerable. The key-exchange offers use every scheme of `schemes()`. The signature offers use every group of `groups()` that the policy accepts or that is classical. PQC offers set `tls12: false`; classical offers set `tls12: true`; the both-kinds offer sets `tls12: true` and lists PQC first. `tls12_only` offers the classical groups and the classical schemes with TLS 1.2 only.

- [ ] **Step 1: Write the failing tests** in `src/probe/offer.rs`

```rust
#[test] fn nist_policy_offers() {
    // nist, min 1: kx[0].group_names() == ["X25519MLKEM768","SecP256r1MLKEM768","MLKEM768","MLKEM1024"], tls12 false
    // kx[1].group_names() == ["x25519","secp256r1","secp384r1"], tls12 true
    // kx[2].group_names() == the PQC four then the classical three
    // sig[0].scheme_names() == ["mldsa44","mldsa65","mldsa87"]; sig[1] holds no "mldsa"
}
#[test] fn the_minimum_category_filters_the_pqc_offer() {
    // nist, min 5: kx[0].group_names() == ["MLKEM1024"]; sig[0].scheme_names() == ["mldsa87"]
}
#[test] fn cnsa_counts_no_hybrid() {
    // cnsa-2.0, min 5: kx[0].group_names() == ["MLKEM1024"] (hybrid setting `ask` does not count)
}
#[test] fn hybrid_deny_leaves_pure_groups()   // a test policy with hybrid deny, min 3 => ["MLKEM768","MLKEM1024"]
#[test] fn tls12_only_is_classical()          // tls12_only.tls12 true; no PQC group or scheme in it
```

- [ ] **Step 2: Run** `cargo test offer` — Expected: the new tests FAIL.
- [ ] **Step 3: Implement** `offers` and the two name helpers.
- [ ] **Step 4: Run** `cargo test offer` — Expected: 8 tests pass.
- [ ] **Step 5: Commit** — `git add src/probe/offer.rs` — message `feat: handshake offers from the policy and minimum category`

---

### Task 4: Test support: in-memory PKI and loopback servers

**Files:**
- Create: `tests/support/mod.rs`, `tests/probe_tls.rs` (first test only)

**Interfaces:**
- Consumes: `rcgen`, `rustls` server types.
- Produces (test code only):

```rust
pub struct Pki { pub ca_pem: String, pub chain: Vec<CertificateDer<'static>>, pub key: PrivateKeyDer<'static> }
/// A CA and a leaf for 127.0.0.1, made in memory. Nothing is written to disk.
pub fn pki(leaf: &'static rcgen::SignatureAlgorithm, ca: &'static rcgen::SignatureAlgorithm) -> Pki;
#[derive(Default)]
pub struct ServerOpts { pub tls12: bool, pub client_auth: bool, pub drop_hello_over: Option<usize> }
/// A rustls server on 127.0.0.1:0 with these groups in preference order. One thread per connection.
pub fn tls_server(groups: Vec<&'static dyn SupportedKxGroup>, pki: &Pki, opts: ServerOpts) -> SocketAddr;
pub fn dead_addr() -> SocketAddr;      // a port that was bound and released: connections are refused
pub fn silent_server() -> SocketAddr;  // accepts and never writes
pub fn ssh_server(identification: &[u8], kex: &[&str], host_key: &[&str]) -> SocketAddr;
pub fn write_ca(dir: &Path, pki: &Pki) -> PathBuf; // writes only ca_pem, under a TempDir
pub fn mask_time(s: &str) -> String;   // every YYYY-MM-DDTHH:MM:SSZ becomes "T"
```

`drop_hello_over: Some(n)`: a proxy thread in front of the server reads the first TLS record; if it is longer than `n` bytes, it keeps the connection open and sends nothing until the client gives up. This imitates a middlebox. `tls_server` sets `ServerConfig::ignore_client_order = true` and builds its provider as `CryptoProvider { kx_groups: groups, ..aws_lc_rs::default_provider() }`. `ssh_server` writes the identification, then one binary packet holding a KEXINIT payload (RFC 4253 section 7.1) with the given lists, empty cipher, MAC, compression and language lists filled with `none` and `aes128-ctr`, padding of 4 to 255 bytes, and no MAC.

- [ ] **Step 1: Write the failing test** in `tests/probe_tls.rs`

```rust
mod support;
#[test] fn support_servers_answer() {
    // pki(&PKCS_ECDSA_P256_SHA256, &PKCS_ECDSA_P256_SHA256): a plain rustls client with its CA
    //   completes a handshake with tls_server(vec![X25519], ..)
    // pki(&PKCS_ML_DSA_65, &PKCS_ML_DSA_65) builds without error
    // mask_time("a 2026-12-04T10:11:12Z b") == "a T b"
}
```

- [ ] **Step 2: Run** `cargo test --test probe_tls` — Expected: FAIL (no support module).
- [ ] **Step 3: Implement** `tests/support/mod.rs`. If `rcgen::PKCS_ML_DSA_65` is missing with feature `aws_lc_rs`, add the feature `aws_lc_rs_unstable` and record which one worked in the "Not confirmed" list of this plan.
- [ ] **Step 4: Run** `cargo test --test probe_tls` — Expected: 1 test passes. Run `git status --short` — Expected: no new file outside `tests/support/` and `tests/probe_tls.rs`; no key file anywhere in the repository.
- [ ] **Step 5: Commit** — `git add tests/support/mod.rs tests/probe_tls.rs Cargo.toml Cargo.lock` — message `test: in-memory PKI and loopback TLS and SSH servers`

---

### Task 5: One TLS handshake

**Files:**
- Create: `src/probe/tls.rs`
- Modify: `src/probe/mod.rs`, `tests/probe_tls.rs`

**Interfaces:**
- Consumes: `Offer`, `Group`, `Scheme`, `scheme_of`.
- Produces:

```rust
// src/probe/mod.rs
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Protocol { Tls, Ssh }
#[derive(Debug, Clone)]
pub struct Endpoint {
    pub address: String,        // as written: "host:port" or "[v6]:port"
    pub host: String, pub port: u16,
    pub server_name: String,    // default: host
    pub ca: Option<Vec<u8>>,    // PEM; None means the bundled web roots
    pub asset: Option<String>,  // the config asset that lists this address
    pub min_category: u8,
    pub protocol: Protocol,
}
// src/probe/tls.rs
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Done { pub group: String, pub scheme: Option<String>, pub version: String,
                  pub chain: Vec<String> /* signature algorithm OIDs of the served certificates, leaf first */,
                  pub hello_retry: bool }
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome { Done(Done), Refused(String), NoReply, Untrusted(String), ClientCertDemanded, Failed(String) }
pub fn roots(ca_pem: Option<&[u8]>) -> Result<Arc<RootCertStore>, String>;
pub fn handshake(ep: &Endpoint, offer: &Offer, roots: Arc<RootCertStore>, timeout: Duration) -> Outcome;
```

How `handshake` works. It builds a `CryptoProvider` from `aws_lc_rs::default_provider()` with `kx_groups` set to the offer's groups, and a `ClientConfig` through `ClientConfig::builder_with_provider(..).with_protocol_versions(..)`: TLS 1.3, plus TLS 1.2 when `offer.tls12`; TLS 1.2 only for `tls12_only`. The verifier is a struct that holds an `Arc<WebPkiServerVerifier>` (built with `WebPkiServerVerifier::builder_with_provider`), returns only the offer's schemes from `supported_verify_schemes`, delegates every `verify_*` call, and stores the scheme of the `DigitallySignedStruct` it was asked to verify. It is installed with `.dangerous().with_custom_certificate_verifier(..)`; nothing is skipped. The client certificate resolver returns `None` and records that `resolve` was called; it is installed with `.with_client_cert_resolver(..)`. The connection runs over a `TcpStream` wrapper that sets the read and write timeout to the time left before the deadline, and counts the bytes read. `negotiated_key_exchange_group()`, `protocol_version()`, `handshake_kind()` and `peer_certificates()` fill `Done`; the chain OIDs come from `x509_parser`.

Mapping of results: the resolver was called → `ClientCertDemanded`. `rustls::Error::InvalidCertificate(_)` → `Untrusted`. A TLS alert received, or `PeerIncompatible` → `Refused(<alert name>)`. A timeout, or the connection closed, before any byte came back → `NoReply`. Anything else (connect error, name resolution) → `Failed(<text>)`.

- [ ] **Step 1: Write the failing tests** in `tests/probe_tls.rs` (use `offers(nist, 1)`)

```rust
#[test] fn hybrid_server_negotiates_the_hybrid_group()
    // server [X25519MLKEM768, X25519]; kx[0] => Done, group "X25519MLKEM768", version "TLSv1.3"
#[test] fn classical_server_refuses_the_pqc_offer()
    // server [X25519, SECP256R1]; kx[0] => Refused(_); kx[1] => Done, group "x25519"
#[test] fn both_kinds_follow_the_server_preference()
    // server [X25519, X25519MLKEM768]: kx[2] => Done, group "x25519", hello_retry false
    // server [X25519MLKEM768, X25519]: kx[2] => Done, group "X25519MLKEM768"
#[test] fn ml_dsa_chain_gives_an_ml_dsa_scheme()
    // pki(ML_DSA_65, ML_DSA_65); sig[0] => Done, scheme Some("mldsa65"),
    // chain == ["2.16.840.1.101.3.4.3.18"]; sig[1] => Refused(_)
#[test] fn ecdsa_chain_refuses_the_pqc_signature_offer()   // sig[0] => Refused(_); sig[1] => Done, scheme "ecdsa_secp256r1_sha256"
#[test] fn untrusted_chain_is_an_error()                   // roots of another Pki => Untrusted(_)
#[test] fn client_certificate_demand_is_reported()         // ServerOpts{client_auth: true} => ClientCertDemanded
#[test] fn a_silent_server_is_no_reply()                   // silent_server(), timeout 300 ms => NoReply, within 2 s
#[test] fn a_refused_connection_is_a_failure()             // dead_addr() => Failed(_)
#[test] fn tls12_only_offer()                               // server tls12 true => Done version "TLSv1.2"; TLS 1.3-only server => Refused(_)
```

- [ ] **Step 2: Run** `cargo test --test probe_tls` — Expected: FAIL.
- [ ] **Step 3: Implement** `src/probe/tls.rs` and the `Endpoint` type.
- [ ] **Step 4: Run** `cargo test --test probe_tls` — Expected: 11 tests pass.
- [ ] **Step 5: Commit** — `git add src/probe/mod.rs src/probe/tls.rs tests/probe_tls.rs` — message `feat: one TLS handshake with a restricted offer`

---

### Task 6: The TLS reading of an endpoint

**Files:**
- Modify: `src/probe/tls.rs`, `tests/probe_tls.rs`

**Interfaces:**
- Consumes: `offers`, `handshake`, `read_posture`, `Control`, `Ontology::algorithm_by_oid`.
- Produces:

```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DimReading {
    pub posture: Option<Posture>,    // None: not assessed (see notes)
    pub negotiated: Option<String>,  // group or scheme of the both-kinds handshake, TLS spelling
    pub algorithm: Option<String>,   // its ontology name
    pub category: Option<u8>,
    pub offered: Vec<String>,        // PQC offer, then classical offer
    pub handshakes: Vec<String>,     // PQC-only, classical-only, both: "pqc", "classical", "refused", "no-reply" or "failed"
    pub notes: Vec<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TlsReading { pub key_exchange: DimReading, pub signature: DimReading,
                        pub lowest_version: Option<String>, pub chain: Vec<String> /* ontology names */,
                        pub notes: Vec<String> }
pub fn probe_tls(ep: &Endpoint, control: &Control, timeout: Duration) -> Result<TlsReading, String>;
```

How a `Done` becomes a `Seen`. Key exchange: `Pqc` when the negotiated group counts as PQC (`counts_as_pqc` with `ep.min_category`) and the version is TLS 1.3; otherwise `Classical`. Signature: `Pqc` when the scheme counts as PQC and every chain OID maps to an algorithm that counts as PQC; otherwise `Classical`. `Refused` → `Refused`, `NoReply` → `NoReply`, `Failed` → `Failed`. `Untrusted` and `ClientCertDemanded` end the endpoint with an error: "untrusted certificate: <text>" and "not probed: the server demands a client certificate". Handshakes run in this order: kx PQC, kx classical, kx both, sig PQC, sig classical, sig both, TLS 1.2 only. Retry follows decision 5. When `offers.kx` is `None`, `key_exchange.posture` is `None` with the note "no group the client supports counts as PQC under this policy"; the same for signatures. A both-kinds handshake that sent one key share adds the note of decision 1. `notes` of the reading always holds "versions below TLS 1.2 are not tested".

- [ ] **Step 1: Write the failing tests** in `tests/probe_tls.rs`. These are the design's test servers. Each line is one server and the expected `(key_exchange.posture, signature.posture)` under `nist`, min 1, with an ECDSA chain unless named.

```rust
#[test] fn the_design_servers() {
    // PQC only            [MLKEM768]                    => (PqRequired, Classical)
    // both, PQC preferred [X25519MLKEM768, X25519]      => (PqPreferred, Classical); negotiated "X25519MLKEM768", category 3
    // both, classical preferred [X25519, X25519MLKEM768] => (PqOffered, Classical)
    // classical only      [X25519, SECP256R1]           => (Classical, Classical)
    // ML-KEM-1024 only    [MLKEM1024]                   => (PqRequired, ..); category 5
    // ML-DSA chain, [X25519MLKEM768]                     => signature PqRequired, chain ["ML-DSA-65"]
    // ML-DSA leaf signed by an ECDSA CA                   => signature Classical
}
#[test] fn offered_groups_are_listed()      // key_exchange.offered == the seven tls names, PQC first
#[test] fn lowest_version()                 // tls12 server => Some("TLSv1.2"); TLS 1.3-only => Some("TLSv1.3")
#[test] fn the_minimum_category_counts()    // server [X25519MLKEM768, X25519], ep.min_category 5 => key_exchange Classical
#[test] fn handshakes_are_listed()          // classical server: key_exchange.handshakes == ["refused","classical","classical"]
#[test] fn untrusted_chain_is_an_error_not_a_posture()   // Err containing "untrusted certificate"
#[test] fn a_dropped_large_hello_reads_classical_with_a_note() {
    // [X25519MLKEM768, X25519] behind drop_hello_over: Some(1000), timeout 500 ms
    // => key_exchange Classical, notes contain "no reply to the larger hello"
}
#[test] fn a_dead_host_is_an_error_after_one_retry()     // dead_addr() => Err, and it returns within 2 s
```

For `the_minimum_category_counts`, the expected value is `Classical`: the PQC-only offer holds `MLKEM1024` alone, the server refuses it, and the classical offer succeeds.

- [ ] **Step 2: Run** `cargo test --test probe_tls` — Expected: the new tests FAIL.
- [ ] **Step 3: Implement** `probe_tls`.
- [ ] **Step 4: Run** `cargo test --test probe_tls` — Expected: every test passes.
- [ ] **Step 5: Commit** — `git add src/probe/tls.rs tests/probe_tls.rs` — message `feat: TLS posture of an endpoint for key exchange and signatures`

---

### Task 7: SSH: identification and key-exchange-init

**Files:**
- Create: `src/probe/ssh.rs`
- Modify: `src/probe/mod.rs`, `tests/probe_tls.rs` (one loopback test)

**Interfaces:**
- Consumes: `Endpoint`, `Ontology`, `Policy`.
- Produces:

```rust
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KexInit { pub kex: Vec<String>, pub host_key: Vec<String> }
/// Reads lines until one starts with "SSH-": at most 32 lines, 255 bytes each, 8 KiB in all.
/// Accepts "SSH-2.0-" and "SSH-1.99-". Returns the line without CR LF, lossily decoded.
pub fn read_identification(r: &mut impl BufRead) -> Result<String, String>;
/// One binary packet: uint32 packet_length (16 to 35000), byte padding_length (4 or more,
/// less than packet_length), payload starting with byte 20 (SSH_MSG_KEXINIT), 16 cookie bytes,
/// then ten name-lists. Names are printable ASCII from 0x21 to 0x7e without ','.
pub fn read_kexinit(r: &mut impl Read) -> Result<KexInit, String>;
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SshReading { pub identification: String, pub kex: Vec<String>, pub host_key: Vec<String>,
                        pub pq_kex: Vec<String> /* names the ontology knows as post-quantum key exchange */,
                        pub posture: Posture, pub notes: Vec<String> }
pub fn ssh_posture(kex: &[String], ontology: &Ontology, policy: &Policy, min_category: u8) -> (Posture, Vec<String>, Vec<String>); // posture, pq_kex, notes
pub fn probe_ssh(ep: &Endpoint, control: &Control, timeout: Duration) -> Result<SshReading, String>;
```

`probe_ssh` connects with the deadline wrapper of Task 5, sends `SSH-2.0-pqc-anything_<CARGO_PKG_VERSION>\r\n`, reads the identification and the first packet, and closes. It sends no KEXINIT. "Post-quantum key exchange" in `pq_kex` means: the name is in the ontology, its primitive is key establishment, and it is not quantum-vulnerable. The posture follows decision 9. A name in `pq_kex` that does not count under the policy adds the note "offers <name>, which policy <policy> does not count".

- [ ] **Step 1: Write the failing tests** in `src/probe/ssh.rs` (a private test helper builds packets)

```rust
#[test] fn openssh_default_offer() {
    // kex = ["mlkem768x25519-sha256","sntrup761x25519-sha512","sntrup761x25519-sha512@openssh.com",
    //        "curve25519-sha256","ecdh-sha2-nistp256","ext-info-s","kex-strict-s-v00@openssh.com"]
    // host_key = ["ssh-ed25519","rsa-sha2-512"]
    // read_kexinit gives both lists in order
    // ssh_posture(nist, 1) => PqOffered; pq_kex == the first three; notes name "sntrup761x25519-sha512"
}
#[test] fn pq_only_server_is_pq_required()     // ["mlkem768x25519-sha256","ext-info-s"] => PqRequired
#[test] fn classical_server()                  // ["curve25519-sha256"] => Classical, pq_kex empty
#[test] fn cnsa_counts_no_ssh_hybrid()         // cnsa-2.0, 5: ["mlkem768x25519-sha256"] => Classical
#[test] fn lines_before_the_identification_are_skipped()  // "hello\r\nSSH-2.0-OpenSSH_10.0\r\n" => "SSH-2.0-OpenSSH_10.0"
#[test] fn hostile_input_is_refused() {
    // each is Err and never panics:
    // 33 lines of "x" before any "SSH-"; one line of 300 bytes; "SSH-1.5-old"
    // packet_length 0xFFFF_FFFF (no allocation of that size); packet_length 10
    // padding_length 255 in a packet of 64 bytes; first payload byte 21
    // a name-list length past the packet end; a name with byte 0x1b; a name with byte 0xc3
    // a stream that ends inside the packet
}
#[test] fn identification_keeps_odd_text_for_escaping()   // "SSH-2.0-x\u{202e}y" is returned as is
```

and in `tests/probe_tls.rs`:

```rust
#[test] fn ssh_server_on_loopback_is_read()
    // ssh_server(b"SSH-2.0-OpenSSH_10.0\r\n", openssh default kex, ["ssh-ed25519"])
    // probe_ssh => identification "SSH-2.0-OpenSSH_10.0", posture PqOffered
```

- [ ] **Step 2: Run** `cargo test ssh` — Expected: FAIL.
- [ ] **Step 3: Implement** `src/probe/ssh.rs`. Read the packet length first and refuse it before any buffer is sized from it.
- [ ] **Step 4: Run** `cargo test ssh` — Expected: 8 tests pass.
- [ ] **Step 5: Commit** — `git add src/probe/mod.rs src/probe/ssh.rs tests/probe_tls.rs` — message `feat: SSH key-exchange offer read from the cleartext KEXINIT`

---

### Task 8: The endpoint list

**Files:**
- Create: `src/probe/list.rs`
- Modify: `src/probe/mod.rs`

**Interfaces:**
- Consumes: `Control`, `Asset`, `Tree`, `Endpoint`, `Protocol`.
- Produces:

```rust
/// "host:port" or "[v6]:port" => (host, port). Refuses ranges, CIDR blocks, wildcards.
pub fn parse_target(text: &str) -> Result<(String, u16), String>;
/// The addresses of a target file, in file order. Errors name the line: "line 3: ...".
pub fn read_targets(file: &Path) -> Result<Vec<String>, String>;
pub struct ListInput<'a> { pub typed: &'a [String], pub targets: Option<&'a Path>, pub ssh: bool,
                           pub ca: Option<&'a Path> }
/// Typed endpoints, then the target file; or, when both are empty, every endpoint of
/// config.yaml in file order, one per address. `tree` supplies config `ca` files.
pub fn endpoints(input: &ListInput, control: &Control, tree: &dyn Tree) -> Result<Vec<Endpoint>, String>;
```

- [ ] **Step 1: Write the failing tests** in `src/probe/list.rs` (use `tempfile` for files, a small in-memory `Tree` for config `ca` files, as `config.rs` tests do)

```rust
#[test] fn parse_target_forms() {
    // "api.example.com:443" => ("api.example.com", 443); "[::1]:22" => ("::1", 22); "10.0.0.1:8443" ok
}
#[test] fn ranges_and_wildcards_are_refused() {
    // each is Err: "10.0.0.0/24:443", "10.0.0.0/24", "*.example.com:443", "10.0.0.1-20:443",
    // "host:443-445", "host", "host:0", "host:70000", "host :443", "a b:443", ":443"
}
#[test] fn target_file_forms() {
    // "\u{feff}# list\r\nb.test:443  # db\r\n\r\n[::1]:22\r\na.test:443\r\nb.test:443\r\n"
    //   => ["b.test:443", "[::1]:22", "a.test:443", "b.test:443"] (order and duplicates kept)
}
#[test] fn a_bad_line_names_its_number()     // line 3 holds "10.0.0.0/8" => Err starting "line 3:"
#[test] fn an_oversized_target_file_is_refused()   // 1 MiB + 1 byte => Err
#[test] fn config_endpoints_by_default() {
    // the spec sketch: one endpoint per address ("api.example.com:443" once), asset "api-tls",
    // server_name "api.example.com", min_category from min_category_for(asset), protocol Tls
}
#[test] fn a_typed_address_in_config_takes_its_settings() {
    // typed ["api.example.com:443"] with --ca given => asset Some("api-tls"); ca from the config
    // entry (None here: web roots), not from --ca; a typed address not in config => asset None, ca from --ca
}
#[test] fn ssh_needs_listed_endpoints()      // ssh true, typed and targets empty => Err containing "--ssh"
#[test] fn config_ca_is_read_from_the_tree() // endpoint ca "certs/root.pem" present in the tree => Some(bytes); missing => Err
#[test] fn no_endpoints_is_an_error()        // no typed, no file, no config endpoints => Err "no endpoints to probe"
```

- [ ] **Step 2: Run** `cargo test list` — Expected: FAIL.
- [ ] **Step 3: Implement** `src/probe/list.rs`. The file size check happens before the file is read whole.
- [ ] **Step 4: Run** `cargo test list` — Expected: 10 tests pass.
- [ ] **Step 5: Commit** — `git add src/probe/mod.rs src/probe/list.rs` — message `feat: endpoint list from the command line, a target file and config`

---

### Task 9: Running many endpoints concurrently

**Files:**
- Modify: `src/probe/mod.rs`, `src/record.rs`, `tests/probe_tls.rs`

**Interfaces:**
- Consumes: `probe_tls`, `probe_ssh`, `Endpoint`.
- Produces:

```rust
// src/record.rs
/// `YYYY-MM-DDTHH:MM:SSZ`, UTC.
pub fn now_utc() -> String;
// src/probe/mod.rs
pub struct Options { pub jobs: usize, pub timeout: Duration }
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Row {
    pub endpoint: String, pub protocol: Protocol, pub asset: Option<String>, pub time: String,
    #[serde(skip_serializing_if = "Option::is_none")] pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")] pub tls: Option<TlsReading>,
    #[serde(skip_serializing_if = "Option::is_none")] pub ssh: Option<SshReading>,
    pub checks: Vec<Check>,   // filled by Task 10; empty here
}
/// One row per endpoint, in input order, whatever `jobs` is.
pub fn run(endpoints: &[Endpoint], control: &Control, opts: &Options) -> Vec<Row>;
```

`run` uses `std::thread::scope` with `min(jobs, endpoints.len())` workers. Each worker takes the next index from an `AtomicUsize` and writes its row into a slot of a `Mutex<Vec<Option<Row>>>`. A panic inside one probe is caught with `catch_unwind` and becomes that row's error "internal error", so one endpoint cannot stop the run. Create `src/probe/check.rs` now with only the `Check` struct of Task 10 (its fields, no functions), so `Row` compiles.

- [ ] **Step 1: Write the failing tests**. In `src/record.rs`: `#[test] fn now_utc_has_the_shape()` (20 characters, `T` at index 10, ends with `Z`, starts with `today()`). In `tests/probe_tls.rs`:

```rust
#[test] fn rows_keep_input_order_at_any_job_count() {
    // ten tls_server()s with mixed groups, one dead_addr() in the middle
    // run(jobs 1) and run(jobs 8): equal after setting every row.time to ""
    // row 5 (the dead one) has error Some(_); every other row has tls Some(_)
}
#[test] fn a_silent_host_times_out_and_the_run_continues() {
    // [silent_server(), a hybrid server], jobs 2, timeout 300 ms
    // row 0 error Some(_); row 1 tls posture PqPreferred; the whole run takes under 10 s
}
#[test] fn ssh_rows()   // an ssh_server() endpoint with protocol Ssh => ssh Some(_), tls None
```

- [ ] **Step 2: Run** `cargo test --test probe_tls -- rows a_silent ssh_rows` and `cargo test now_utc` — Expected: FAIL.
- [ ] **Step 3: Implement** `now_utc` beside `today` (reuse `civil`) and `run`.
- [ ] **Step 4: Run** `cargo test` — Expected: every test passes.
- [ ] **Step 5: Commit** — `git add src/record.rs src/probe/mod.rs src/probe/check.rs tests/probe_tls.rs` — message `feat: concurrent probe run that keeps input order`

---

### Task 10: Expectations: met, not met, above

**Files:**
- Modify: `src/probe/check.rs`

**Interfaces:**
- Consumes: `Asset::endpoint_expectation`, `Row`, `Control`.
- Produces:

```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Check { pub dimension: Dimension, pub expected: Posture, pub read: Option<Posture>,
                   pub met: bool, pub above: bool }
/// For each TLS row whose endpoint is listed in config: one Check per dimension.
pub fn add_checks(rows: &mut [Row], control: &Control, as_of: &str);
/// 1 when `expect` and a check is not met; else 3 when a row has an error; else 0.
pub fn exit_code(rows: &[Row], expect: bool) -> u8;
```

A check is met when `read >= expected`. A dimension read as `None` (not assessed) meets only a `classical` expectation. `above` is `read > expected`. Rows with no asset, and SSH rows, get no checks.

- [ ] **Step 1: Write the failing tests** in `src/probe/check.rs` (rows built by hand, the spec sketch as control)

```rust
#[test] fn the_expectation_in_force_is_used() {
    // api.example.com:443 read PqPreferred: as_of 2026-12-04 => key_exchange expected PqPreferred, met, not above
    // as_of 2030-06-01 => expected PqRequired, not met
}
#[test] fn above_is_reported()             // read PqRequired, expected PqPreferred => met, above
#[test] fn signature_defaults_to_classical()  // no signature entry => expected Classical, met
#[test] fn not_assessed_meets_only_classical()
#[test] fn unlisted_and_ssh_rows_get_no_checks()
#[test] fn exit_codes() {
    // all met, no error => 0 with or without expect
    // a check not met: expect => 1; no expect => 0
    // an error row and a check not met: expect => 1 (1 outranks 3); no expect => 3
    // an error row only => 3
}
```

- [ ] **Step 2: Run** `cargo test check` — Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo test check` — Expected: 6 tests pass (plus earlier tests whose names contain `check`).
- [ ] **Step 5: Commit** — `git add src/probe/check.rs` — message `feat: endpoint expectations for probe`

---

### Task 11: The `probe` command with text and JSON output

**Files:**
- Create: `tests/cli_probe.rs`
- Modify: `src/main.rs`, `src/report/text.rs`, `src/report/json.rs`, `src/report/cbom.rs` (receives `check_cbom_target` from `main.rs`, unchanged)

**Interfaces:**
- Consumes: `endpoints`, `run`, `add_checks`, `exit_code`, `load_checked_control`, `open_dir`, `escape`.
- Produces:

```rust
// src/report/text.rs
pub fn render_probe(rows: &[Row], as_of: &str, policy: &str) -> String;
// src/report/json.rs
pub fn render_probe(rows: &[Row], as_of: &str, policy: &str) -> String; // {"as_of","policy","endpoints":[Row..]}
// src/report/cbom.rs
pub fn check_cbom_target(root: &Path, file: &Path) -> anyhow::Result<()>;
```

CLI: `pqc-anything probe [ENDPOINT...] [--targets <FILE>] [--ssh] [--jobs <N>] [--expect] [--config <FILE>] [--as-of <DATE>] [--json] [--cbom <FILE>] [--timeout <MS>] [--ca <FILE>]`. The control files come from `open_dir(".")` and `--config`. Bad input exits 3 before any connection. `--cbom` is wired in Task 12; in this task the flag exists and is checked with `check_cbom_target(".", file)`.

Text format. The first line is `probe as of <date>, policy <name>`. Then one block per row, in row order. The block's first line starts with the escaped endpoint. For TLS: `<endpoint>  tls  key_exchange <posture>  signature <posture>  lowest <version>`; a dimension not assessed shows `not-assessed`. For SSH: `<endpoint>  ssh  key_exchange <posture>`. For an error: `<endpoint>  error: <text>`. Indented lines follow: the negotiated group and category, the offered groups, the signature scheme and chain, SSH identification and lists, each note, each check (`expectation key_exchange pq-preferred: not met` or `...: above, record it`), and `time <time>`. Every line goes through `escape()`.

- [ ] **Step 1: Write the failing tests** in `tests/cli_probe.rs` (`mod support;`; each test writes `config.yaml` and the CA under a `TempDir` and runs the binary there)

```rust
// Roadmap row 1
#[test] fn three_handshakes_read_each_kind() {
    // servers typed on the command line, with --ca, --json; key_exchange of each row:
    // pure ML-KEM [MLKEM768]            => handshakes ["pqc","refused","pqc"], negotiated "MLKEM768", pq-required
    // hybrid [X25519MLKEM768, X25519]   => handshakes ["pqc","classical","pqc"], negotiated "X25519MLKEM768", pq-preferred
    // classical [X25519]                => handshakes ["refused","classical","classical"], negotiated "x25519", classical
}
#[test] fn expect_exits_1_below_the_expectation() {
    // config: endpoint <classical server> expect key_exchange pq-preferred, ca from the TempDir
    // `probe --expect` => exit 1, stdout names the endpoint and "not met"
    // `probe` (no --expect) => exit 0
    // the same with a hybrid server => `probe --expect` exit 0
}
#[test] fn plain_probe_says_above()   // expectation pq-offered, hybrid server => stdout contains "above, record it"
// Roadmap row 2
#[test] fn target_file_with_ten_servers() {
    // ten servers in a target file; `probe --targets f --ca ca.pem --json` twice
    // => ten rows, in file order; mask_time(run1) == mask_time(run2) byte for byte
}
// Roadmap row 3
#[test] fn ssh_server_is_read() // `probe --ssh <ssh_server addr>` => exit 0, stdout contains "ssh  key_exchange pq-offered"
#[test] fn jobs_8_equals_jobs_1()      // the ten-server file: mask_time(--jobs 8) == mask_time(--jobs 1)
#[test] fn one_dead_host_does_not_stop_the_run() // file of 3 with dead_addr() second => three rows, exit 3
// Inputs
#[test] fn ranges_exit_3_without_connecting()    // typed "127.0.0.0/8:443" => exit 3, stderr names it
#[test] fn ssh_with_expect_is_refused()          // exit 3
#[test] fn bad_jobs_and_timeout_exit_3()         // --jobs 0, --jobs 65, --timeout 50 => exit 3
#[test] fn an_ssh_banner_is_escaped_in_text()    // identification "SSH-2.0-a\u{1b}[31mb\u{202e}c" => stdout has
                                                 // "\\u{1b}" and "\\u{202e}", and no byte 0x1b
#[test] fn works_without_a_git_repository()      // the TempDir is not a repository; `probe --expect --config f` works
```

- [ ] **Step 2: Run** `cargo test --test cli_probe` — Expected: FAIL.
- [ ] **Step 3: Implement** the command, the two renderers, and the move of `check_cbom_target`.
- [ ] **Step 4: Run** `cargo test` — Expected: every test passes, `cli_scan` included. Run `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check` — Expected: clean.
- [ ] **Step 5: Commit** — `git add src/main.rs src/report/text.rs src/report/json.rs src/report/cbom.rs tests/cli_probe.rs` — message `feat: probe command with text and JSON output`

---

### Task 12: CBOM of a probe

**Files:**
- Modify: `src/report/cbom.rs`, `src/main.rs`, `tests/cli_probe.rs`

**Interfaces:**
- Consumes: `Row`, `Ontology`.
- Produces:

```rust
/// One cryptographic-asset component per algorithm observed; occurrences "tls://host:port" or "ssh://host:port".
pub fn probe_cbom(rows: &[Row], as_of: &str) -> serde_json::Value;
```

Refactor first: move the body that builds one component in `cbom()` into `fn component(ont: &Ontology, name: &str, size: Option<u32>, occurrences: Vec<Value>) -> Value` and the envelope into `fn bom(as_of: &str, components: Vec<Value>) -> Value`. `cbom()` keeps its output byte for byte.

- [ ] **Step 1: Write the failing tests** in `tests/cli_probe.rs`

```rust
#[test] fn probe_cbom_is_written() {
    // hybrid server with an ECDSA chain: `probe <addr> --ca ca.pem --cbom <outside dir>/b.json`
    // bomFormat "CycloneDX", specVersion "1.7"; components named "X25519MLKEM768" (level 3) and "ECDSA" (level 0)
    // the X25519MLKEM768 component's occurrence location is "tls://127.0.0.1:<port>" and has no "line"
    // an error row adds no component
}
#[test] fn probe_cbom_inside_the_current_directory_is_refused()  // exit 3, no connection made
```

- [ ] **Step 2: Run** `cargo test --test cli_probe cbom` — Expected: FAIL.
- [ ] **Step 3: Implement** the refactor, `probe_cbom`, and the write in `main.rs`.
- [ ] **Step 4: Run** `cargo test` — Expected: every test passes; `cli_scan`'s CBOM tests are unchanged.
- [ ] **Step 5: Commit** — `git add src/report/cbom.rs src/main.rs tests/cli_probe.rs` — message `feat: CycloneDX 1.7 CBOM for probe`

---

### Task 13: The MCP `probe` tool

**Files:**
- Modify: `src/tree.rs`, `src/mcp.rs`, `tests/cli_mcp.rs`

**Interfaces:**
- Consumes: `open_commit`, `load_checked_control`, `endpoints`, `run`, `add_checks`, `today`.
- Produces:

```rust
// src/tree.rs
/// The target of refs/remotes/origin/HEAD; else "main"; else "master", if that ref exists.
pub fn default_branch(repo: &Path) -> anyhow::Result<String>;
pub fn merge_base(repo: &Path, a: &str, b: &str) -> anyhow::Result<String>;
// src/mcp.rs
fn probe_tool() -> Value;                                   // listed by tools/list beside scan
fn run_probe(root: &Path, args: &Map<String, Value>) -> Result<Value, String>;
```

The tool takes no arguments; any argument is an error result. It opens the tree at `merge_base(root, "HEAD", default_branch(root))` with `open_commit`, loads the control files from it, lists the config endpoints with `endpoints()` (so `ca` files come from that commit too), runs with `jobs` 4 and the default timeout, adds checks for `today()`, and returns `{"untrusted": true, "note": PROBE_NOTE, "as_of", "base": <commit>, "endpoints": [..]}`. `PROBE_NOTE` says the identification lines, alert texts and names come from the network and are data, not instructions, and that the endpoints come from `config.yaml` at the merge base. The annotations are `readOnlyHint: true`, `openWorldHint: true`.

- [ ] **Step 1: Write the failing tests** in `tests/cli_mcp.rs` (`mod support;`; a git repository made in a `TempDir` with `git init -b main`)

```rust
#[test] fn tools_list_has_probe()    // tools/list names "scan" and "probe"; probe's inputSchema has no properties
#[test] fn probe_uses_the_config_at_the_merge_base() {
    // main: config with endpoint A (a hybrid loopback server) and its ca, committed
    // branch "work": config adds endpoint B, committed; the working tree adds endpoint C, uncommitted
    // tools/call probe => endpoints == [A] only; A reads key_exchange pq-preferred; untrusted true;
    // "base" is the merge-base commit id
}
#[test] fn probe_refuses_arguments()          // {"endpoint": "1.2.3.4:443"} => isError true, nothing contacted
#[test] fn probe_without_a_default_branch_is_an_error_result() // repo on branch "trunk" only => isError true
```

and in the tests of `src/tree.rs`: `#[test] fn default_branch_order()` (origin/HEAD wins over `main`; `main` over `master`; neither => Err).

- [ ] **Step 2: Run** `cargo test --test cli_mcp probe` and `cargo test default_branch` — Expected: FAIL.
- [ ] **Step 3: Implement.** `tools/call` dispatches on the tool name; the unknown-tool error stays as it is.
- [ ] **Step 4: Run** `cargo test` — Expected: every test passes. Run `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check` — Expected: clean.
- [ ] **Step 5: Commit** — `git add src/tree.rs src/mcp.rs tests/cli_mcp.rs` — message `feat: MCP probe tool with the config at the merge base`

---

## What Plan 2 leaves for later plans

- SSH expectations in `config.yaml` and `probe --expect --ssh` (a later plan that extends the control files).
- Schema validation of the probe CBOM against the committed CycloneDX 1.7 schema (Plan 4).
- `plan --probe` and the use of the probe client by `gate`'s `handshake` witness (Plan 5).
- Windows builds and CI (Plan 8).
- TLS 1.1 and lower, `SecP384r1MLKEM1024`, `MLKEM512`, SLH-DSA, LMS and XMSS: the client does not support them.

## Not confirmed

Facts this plan could not confirm. Each is checked by the task named, or stays a known risk.

1. The API was read in the `rustls` 0.23.47 source. crates.io lists 0.23.48 as the latest 0.23 release; that it has the same API (`kx_group` module, `negotiated_key_exchange_group`, `handshake_kind`, `ResolvesClientCert::resolve`, `WebPkiServerVerifier::builder_with_provider`, ML-DSA in `SUPPORTED_SIG_ALGS`) is not confirmed. Task 1 builds against it.
2. Which `rcgen` 0.14 feature exposes `PKCS_ML_DSA_44/65/87`: docs.rs shows `aws_lc_rs`; it may be `aws_lc_rs_unstable`. Task 4, Step 3.
3. That certificates made by `rcgen` with ML-DSA carry the OIDs of RFC 9881 (`2.16.840.1.101.3.4.3.17` to `.19`) and verify in `rustls-webpki`. `rcgen`'s documentation points at the draft. Task 5, `ml_dsa_chain_gives_an_ml_dsa_scheme`.
4. That a `rustls` server picks the key-exchange group by its own order when the client sent shares for several groups. The test servers set `ignore_client_order = true`, which the documentation ties to cipher suites. Task 5, `both_kinds_follow_the_server_preference`. If it fails, the preference test must use a server whose choice follows its own order, and decision 1 must be read again.
5. That the `rustls` client calls `ResolvesClientCert::resolve` on every certificate request, also when `has_certs()` is false. The source (`client/common.rs`) shows the call; Task 5 tests it.
6. Whether `aws-lc-sys` 0.47 needs CMake on macOS and Linux, or builds with a C compiler alone. It built on the development machine, which has CMake 4.3.
7. That NASM is not needed on Windows with `prebuilt-nasm`: read in the `aws-lc-sys` README, not tried.
8. The SSH names `mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `sntrup761x25519-sha512` and `sntrup761x25519-sha512@openssh.com` were confirmed in the OpenBSD `sshd_config` manual only. The IETF documents that define them were not read.
9. That `sntrup761x25519-sha512` should be counted by no policy. The design's policies list NIST standards only, so the plan marks it `pre_standard`; the owner may decide otherwise.
10. Name resolution has no timeout in the standard library. A host name whose resolver hangs can hold one worker longer than `--timeout`.
