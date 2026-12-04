# PQC Anything Plan 7: Codemods Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `pqc-anything fix <id>` makes one deterministic, additive edit for one finding: it adds the post-quantum key-exchange group beside the classical ones (or TLS 1.3 beside the older versions). It judges the edit the way `check` judges a change, and it writes the edit only when that judgment accepts it. By default it writes a patch; it changes the working tree only with `--write`.

**Architecture:** `fix` scans the directory as `scan` does and finds the id. It asks `plan` whether an agent may touch the finding, and picks the codemod for the finding's rule. The codemod gives one insertion (a byte offset and the text to insert). Nothing is ever removed. `fix` applies the insertion to an in-memory copy of the tree (`tree::Overlay`) and judges it with `gate::check_trees`, which is `check` on two trees. If the judgment accepts the fix, the edit goes out as a unified diff (stdout or `--out`), or with `--write` into the file. If the judgment rejects the fix, nothing is written anywhere.

**Tech Stack:** Rust 2024. Existing crates only (`sha2` for the file hash; tree-sitter extractors already present). git on `PATH` for tests only (`git apply`).

**Spec:** [GA capabilities roadmap](../specs/2026-12-04-ga-capabilities-roadmap.md), capability 11, Decisions 1 and 2, on top of the [MVP design](../specs/2026-12-03-pqc-anything-mvp-design.md) sections "The migration flow", "plan", "check", "gate", "Anti-goals", "Known limits". Plan 5 (`check`, `plan`, `gate`, `src/plan.rs`, `src/gate/*`) is on the branch below this one. Plan 6 (Java, C/C++, C#, more packs) runs in parallel on another branch; this plan adds no codemod for those languages or packs.

## Global Constraints

- Exit test (roadmap, capability 11): "A codemod turns a fixture into its expected file. A fix that `check` rejects is never written."
- `fix` is the only command that changes files (roadmap decision 1). It changes the working tree only with `--write`. `scan`, `probe`, `pcap`, `plan`, `check` and `gate` still write nothing.
- No model call, no network access (roadmap decision 2). A codemod is a pure function of the finding, the file bytes, the scan result and the policy.
- A fix is not evidence of a migration. `fix` prints "partial: no witness ran; only gate gives a verdict" with every accepted fix, and `gate` judges the resulting change like any other change.
- Every codemod is one insertion. It never removes or reorders text, so the classical kind always stays (anti-goal "Advising unsafe swaps"). Line ends, indentation and the trailing newline outside the inserted text are kept byte for byte.
- Exit codes for `fix`: 0 when a fix was produced or there is nothing to fix; 1 when the judgment rejects the fix (nothing written); 3 on any error, including an unknown id and a finding with no codemod. A usage error is 3.
- stdout carries the patch only. Every message goes to stderr. Text from the tree (paths, reasons) passes through `report::text::escape`.
- Commit trailer: `Co-Authored-By: Claude <model> <noreply@anthropic.com>` with the model that did the work. `git add` names files; never add `.claude/`, `site/` or `.playwright-mcp/`.

## Review Focus

1. **Byte-exact edits:** an nginx file with CRLF line ends, tab indentation, a quoted list and no trailing newline comes out equal to its expected file, and `git apply` of the patch gives the same bytes. Test in Task 7 (`nginx-groups` fixture), unit test in Task 2.
2. **Idempotence:** a second `fix` of the same id says "nothing to fix", exits 0, writes no patch and no file. Test in Task 7.
3. **A file that changes between the read and the write:** `--write` fails with exit 3 and the file keeps the other writer's bytes. Test in Task 6.
4. **Paths `fix` must not touch:** a path with a symbolic link anywhere between the root and the file, a `vendor` path, a `protected` path, and an `--out` file inside the tree are each refused with exit 3 before any write. Test in Task 6.
5. **A rejected fix leaves no trace:** a hostile codemod that inserts an RSA call is rejected with D1. The patch is empty, the `--out` file does not exist, and the working tree is unchanged. Test in Task 6.

---

## Decisions

Ruled by the controller on 2026-12-04: every decision below stands as written. The costs if wrong: decision 5, `fix` does nothing in a repository with no `config.yaml` (it follows `plan` strictly, which is the safer side); decision 1, Python, rustls and the Plan 6 languages get no codemod; decision 10, the rejection half of the exit test is proved at library level with a hostile codemod; the rest, a task of rework each. If Plan 5 changes the names this plan uses, Tasks 3 and 6 follow Plan 5.

1. **Which codemods.** Five. Each one acts on a `capability` finding that `plan` puts in row 2 (`agent`), and each one adds the new kind beside the old one:

   | Codemod | Finding | Insertion |
   |---|---|---|
   | `nginx-groups` | rule `tls-groups` in an nginx file (`ssl_ecdh_curve`, `ssl_conf_command Groups` or `Curves`) | `<group>:` at the start of the list word, after an opening quote if there is one |
   | `nginx-protocols` | rule `tls-protocols` in an nginx file (`ssl_protocols` without `TLSv1.3`) | ` TLSv1.3` after the last word |
   | `sshd-kex` | rule `ssh-kex` in an sshd file | `mlkem768x25519-sha256,` at the start of the value |
   | `go-curve-preferences` | rule `tls-groups`, matched `CurvePreferences`, Go | `<pkg>.X25519MLKEM768, ` before the first element. If the first element starts its own line: `<pkg>.X25519MLKEM768,` then the line end and the indentation of that line |
   | `node-ecdh-curve` | rule `tls-groups`, matched `ecdhCurve`, JavaScript or TypeScript | `<group>:` after the opening quote of the string literal |

   Left out, each with its reason. Python `set_ecdh_curve` takes one name, so there is no list to add to. Rust and rustls have no group finding; the rustls capability comes from Cargo features, and changing a feature changes `Cargo.lock`, which a codemod cannot make again without the network. Go `MaxVersion` and Node `maxVersion` pins are removals, not additions. Legacy-use findings in code (plan rows 3 to 5) need an API change in the user's code, which is not a byte insertion. Rows 1 and 6 are never fixed. Java, C/C++, C#, Kubernetes and Terraform wait for Plan 6.
2. **Which group.** Candidates per syntax, in order. The codemod takes the first candidate whose ontology category is at least the finding's minimum category (`Control::min_category_for`). This follows the migration flow: "X25519MLKEM768 ... or the group the policy requires where its minimum is higher (ML-KEM-1024 under `cnsa-2.0`)".
   - OpenSSL syntax (nginx, Node): `X25519MLKEM768`, then `MLKEM1024`.
   - sshd: `mlkem768x25519-sha256` only.
   - Go: `X25519MLKEM768` only.

   When no candidate reaches the minimum, the result is an error that names the minimum. The policy's `hybrid` setting is not checked here. The judgment (decision 6) checks it.
3. **When a codemod refuses** (exit 3, with the reason): the capability is `unknown` (the list holds a name the tool cannot read); an sshd value starts with `+`, `-` or `^` (it edits the built-in default, which the file does not show); an OpenSSL list uses the 3.5 tuple syntax (a name starting with `*`, `?` or `-`, or a `/` in the list); the list is split over several nginx words; more than one place matches the finding (decision 5); the file is not UTF-8. A Go or Node codemod also refuses when the toolchain does not know the group: there must be a `stack-go` (or `stack-node`) finding in the scan whose file is in the nearest directory above the edited file, with capability `pq-on` or `pq-available`. Otherwise the message says to raise the `go` directive to 1.24, or Node to 22.20 or 24.5, first. nginx and sshd versions live outside the repository, so these two codemods do not refuse. They print a warning: run `nginx -t` (or `sshd -t`) before a reload, because an older OpenSSL or OpenSSH refuses a name it does not know.
4. **Nothing to fix.** A list whose capability is `pq-on` or `pq-available` already offers a PQC group: `fix` says "nothing to fix: the list already offers <group>", exits 0 and writes nothing. Moving a PQC group to the front is a reorder, and no codemod makes it. The finding id does not change when the list changes (the id hashes the rule, path, function and the directive name in `matched`, not the list), so a second run finds the same finding and stops here. That is the idempotence of Review Focus 2.
5. **Locating the edit.** A finding has a line, not a byte offset. The extractors and the two config readers gain byte spans (Task 1). A codemod takes the place on the finding's line whose setting name equals `matched` and whose list as written equals `capability_source`. For Node: the `ecdhCurve` string literal inside the span of the TLS call on the finding's line, with the value `capability_source`. Exactly one place must match; otherwise the codemod refuses with "ambiguous".
6. **The judgment.** `fix` judges its edit with `gate::check_trees`: the steps of `check` with no witness, where the base is the tree as it is now and the head is the same tree with the edit applied in memory. The base is the current tree and not the merge base, so that `fix` judges its own edit and not other uncommitted work, and so that `fix` works in a directory with no git. The fix is accepted only when all of these hold:
   - the verdict is `allow`;
   - the target pair is `raised` (`removed` for `nginx-protocols`, whose finding disappears once TLS 1.3 is listed);
   - every other pair is `unchanged`, except new PQC uses in the same file whose algorithm is the group added.

   Any other outcome is a rejection. Its reasons are the decision's reasons plus one line per unexpected pair. Exit 1, and nothing is written: no patch on stdout, no `--out` file, no edit. A rejection means a codemod is wrong or the policy says no; the exit test proves the guard with a hostile codemod passed to `fix::fix_with` (Task 6), because no shipped codemod and policy pair is rejected.
7. **Who may be fixed.** The finding must have `plan` eligibility `agent` or `agent-side-by-side`. An `unclassified` finding gets row 1 (`needs-classification`) and is refused with "declare the asset in .pqc-anything/config.yaml first". The path class must be `product`: vendored files come from upstream, and a test or doc path is not debt. The path must not match a `protected` glob (`Control::is_protected`), and control files are never edited. No path component from the root to the file may be a symbolic link (checked with `symlink_metadata` on each component).
8. **Output.** With no flag, the patch goes to stdout. With `--out FILE`, it goes to that file, after `report::cbom::check_output_target(root, file, "--out")` (outside the tree, existing parent, not a link). `--write` edits the working tree. `--write` and `--out` together are a usage error. The patch is a git-style unified diff (`--- a/<path>`, `+++ b/<path>`, three lines of context, `\ No newline at end of file` where needed), written by hand in `src/fix/diff.rs`; no new crate. A path with a control character or a `"` is refused, because the patch could not name it.
9. **The write.** `fix --write` re-reads the file from disk and compares its SHA-256 with the bytes the scan read. If they differ: exit 3, "<path> changed since it was read: run fix again". Then it writes a new file in the same directory (`create_new`, name `.<file>.pqc-anything-fix`), gives it the old file's permissions, and renames it over the old file. A file edited by hand meanwhile is never overwritten.
10. **MCP.** A `fix` tool with one argument, `id`. It returns the patch and the report, and never writes: there is no `write` and no `out` argument. Like the other tools after Plan 5, it reads the control files at the merge base of `HEAD` and the default branch.

---

### Task 1: Byte spans for the codemods

**Files:**
- Modify: `src/lang/mod.rs`, `src/lang/{go,javascript,python,rust}.rs`, `src/scan/config_packs.rs`

**Interfaces:**
- Produces:

```rust
// src/lang/mod.rs — each set where the node is read; hand-built values in tests add the field
pub struct Use    { /* … */ pub span: std::ops::Range<usize> }   // bytes of the call or reference
pub struct Field  { /* … */ pub span: std::ops::Range<usize> }   // bytes of the value
pub struct StrLit { /* … */ pub span: std::ops::Range<usize> }   // bytes of the literal, quotes included
// src/scan/config_packs.rs
pub(crate) struct Directive { pub words: Vec<String>, pub spans: Vec<std::ops::Range<usize>>,
                              pub line: u32, pub server: Option<usize> }   // a quoted word's span holds its quotes
pub(crate) fn nginx_directives(text: &str) -> (Vec<Directive>, Vec<Option<String>>, bool);
pub(crate) struct SshdEntry { pub line: u32, pub key: String, pub value: String,
                              pub span: std::ops::Range<usize> }           // the value as sshd_findings trims it
pub(crate) fn sshd_entries(text: &str) -> Vec<SshdEntry>;                  // sshd_findings reads through this
```

- [ ] **Step 1: Write the failing tests:** for each language, `&source[span]` of a call, of a Go `CurvePreferences` value and of a string literal is the text as written; a multi-line Go list's span starts at `[]tls.CurveID{` and ends at its `}`; a JS `ecdhCurve` literal inside `tls.createServer({...})` lies inside the call's span; nginx: `&text[spans[1]]` of `ssl_ecdh_curve "X25519:P-256";` is `"X25519:P-256"` with quotes, on a CRLF file and in a nested block; sshd: `KexAlgorithms=a,b`, `KexAlgorithms "a,b"` and a CRLF line give the span of `a,b`.
- [ ] **Step 2: Run** `cargo test lang scan::config_packs` — Expected: FAIL.
- [ ] **Step 3: Implement.** Spans come from `Node::byte_range()`. nginx records each word's start and end byte in the existing loop. sshd walks `text.split_inclusive('\n')` and keeps the byte offset of each line start.
- [ ] **Step 4: Run** `cargo test` — Expected: PASS, and no scan output changes; `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check` clean.
- [ ] **Step 5: Commit** — `feat: byte spans in source facts and config readers`

### Task 2: In-memory edit and the unified diff

**Files:**
- Create: `src/fix/mod.rs` (module list only), `src/fix/diff.rs`
- Modify: `src/lib.rs`, `src/tree.rs`

**Interfaces:**
- Produces:

```rust
// src/tree.rs — the tree with one file's bytes replaced; nothing touches the disk
pub struct Overlay<'a> { /* inner, path, bytes, entries with the new size */ }
pub fn overlay<'a>(inner: &'a dyn Tree, path: &str, bytes: Vec<u8>) -> Overlay<'a>;
impl Tree for Overlay<'_> { /* entries, read, is_git from inner */ }
// src/fix/diff.rs — "" when equal; one hunk per run of changed lines, three lines of context
pub fn unified(path: &str, before: &str, after: &str) -> String;
```

- [ ] **Step 1: Write the failing tests:** `overlay` returns the new bytes and size for its path and the inner bytes for every other path; `unified` of equal texts is empty; an insertion inside line 1, line 5 of 10, and the last line give the right `@@` header and context; a last line with no newline carries `\ No newline at end of file` on both sides; CRLF lines keep their `\r`; a path with a space. **Each case is applied with `git apply` in a `TempDir`** (with `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_CONFIG_NOSYSTEM=1`), and the result is checked byte for byte against `after`.
- [ ] **Step 2: Run** `cargo test tree fix::diff` — Expected: FAIL.
- [ ] **Step 3: Implement.** `unified` splits both texts with `split_inclusive('\n')`, keeps the common leading and trailing lines, and writes one hunk around the rest.
- [ ] **Step 4: Run** `cargo test tree fix::diff` — Expected: PASS; clippy and fmt clean.
- [ ] **Step 5: Commit** — `feat: tree overlay and unified diff for fix`

### Task 3: Judging a fix

**Files:**
- Create: `src/fix/judge.rs`, `tests/fix_judge.rs`
- Modify: `src/gate/mod.rs` (Plan 5's `check` calls the new function; its behaviour does not change)

**Interfaces:**
- Consumes: Plan 5's `match_findings`, `decide`, `Facts`, `Pair`, `State`, `Decision`, `word`, `lang::functions`.
- Produces:

```rust
// src/gate/mod.rs — `check` steps on two trees, no witness, no renames
pub fn check_trees(base: &dyn Tree, head: &dyn Tree, control: &Control, as_of: &str)
    -> anyhow::Result<(Vec<Pair>, Decision)>;
// src/fix/judge.rs — decision 6
pub struct Expected<'a> { pub target: &'a str, pub state: State, pub path: &'a str, pub adds: Option<&'a str> }
pub fn accept(e: &Expected, pairs: &[Pair], d: &Decision) -> Result<(), Vec<String>>;
```

- [ ] **Step 1: Write the failing tests** in `tests/fix_judge.rs` (trees built with an in-memory `Tree` and `overlay`, an asset `web` declared): nginx `ssl_ecdh_curve X25519;` → `X25519MLKEM768:X25519;` is accepted (target `raised`, one new PQC use `X25519MLKEM768`, verdict `allow`); `ssl_protocols TLSv1.2;` → `TLSv1.2 TLSv1.3;` is accepted with target `removed`; a head that also adds `rsa.GenerateKey` to a Go file is rejected, with a D1 line and a line naming the new pair; a head that adds a second `ssl_ecdh_curve X25519;` directive is rejected; a head that adds a PQC use of another algorithm is rejected; a decision `ask` with an otherwise perfect pair set is rejected, with its reasons; Plan 5's `tests/cli_gate.rs` still passes unchanged.
- [ ] **Step 2: Run** `cargo test --test fix_judge` — Expected: FAIL.
- [ ] **Step 3: Implement.** Move the steps of `check` after loading the trees into `check_trees`. `accept` writes each rejection line as `<word> <rule> <path>:<line> (<matched>): not part of this fix`, after the reasons as `<code> <text>`.
- [ ] **Step 4: Run** `cargo test` — Expected: PASS; clippy and fmt clean.
- [ ] **Step 5: Commit** — `feat: judge a fix with check on two trees`

### Task 4: Codemods for nginx and sshd

**Files:**
- Create: `src/fix/codemods.rs`, `tests/fix_codemods.rs`, `tests/fixtures/fix/{nginx-groups,nginx-protocols,sshd-kex}/{before,after}/`
- Modify: `src/fix/mod.rs`

**Interfaces:**
- Produces:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)] #[serde(rename_all = "kebab-case")]
pub enum Codemod { NginxGroups, NginxProtocols, SshdKex, GoCurvePreferences, NodeEcdhCurve }
/// One insertion; `adds` is the ontology name of the group added (None for nginx-protocols).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edit { pub at: usize, pub insert: String, pub adds: Option<String> }
pub struct Context<'a> { pub scan: &'a ScanResult, pub ont: &'a Ontology, pub min_category: u8 }
pub fn codemod_for(f: &Finding) -> Option<Codemod>;                     // decision 1, by rule, path and matched
pub fn name(c: Codemod) -> &'static str;                                 // "nginx-groups", …
/// (as written in this syntax, ontology name); decision 2.
pub fn group_for(c: Codemod, ont: &Ontology, min_category: u8) -> Option<(&'static str, &'static str)>;
/// Ok(None): nothing to fix (decision 4). Err: why it refuses (decision 3).
pub fn edit(c: Codemod, f: &Finding, text: &str, cx: &Context) -> Result<Option<Edit>, String>;
pub fn warning(c: Codemod) -> Option<&'static str>;                     // decision 3, nginx and sshd
pub fn apply(text: &str, e: &Edit) -> String;
```

Fixtures (each `before/` holds `.pqc-anything/config.yaml` with one asset `web` whose paths cover the file; `after/` is the whole tree after the fix):
- `nginx-groups`: `deploy/nginx.conf` with CRLF line ends, tab indentation, two `server` blocks, `ssl_ecdh_curve "X25519:prime256v1";` in the second, and no trailing newline.
- `nginx-protocols`: `deploy/nginx.conf` with `ssl_protocols TLSv1.2;`.
- `sshd-kex`: `etc/ssh/sshd_config` with `KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256` and a comment line that names `KexAlgorithms`.

- [ ] **Step 1: Write the failing tests** in `tests/fix_codemods.rs`: for each of the three fixtures, scan `before/`, take the finding of the codemod's rule, and check that `apply(text, edit(..))` equals the bytes of the `after/` file; `group_for` gives `X25519MLKEM768` at minimum 1 and 3, `MLKEM1024` (ontology `ML-KEM-1024`) at minimum 5 for nginx, and `None` for sshd at 5; `ssl_conf_command Groups X25519` gets `X25519MLKEM768:X25519`; refusals, each with its message: `KexAlgorithms +curve25519-sha256`, `Groups *X25519/P-256`, a list holding `$curves`, two identical directives on one line ("ambiguous"); `nothing to fix`: `ssl_ecdh_curve X25519:X25519MLKEM768;` and a `pq-on` list give `Ok(None)`; `codemod_for` gives `None` for an RSA legacy use and for Python `set_ecdh_curve`; `warning` names `nginx -t` and `sshd -t`.
- [ ] **Step 2: Run** `cargo test --test fix_codemods` — Expected: FAIL.
- [ ] **Step 3: Implement** decisions 1 to 5 for the three codemods, with the Task 1 spans.
- [ ] **Step 4: Run** `cargo test --test fix_codemods` — Expected: PASS; clippy and fmt clean.
- [ ] **Step 5: Commit** — `feat: nginx and sshd codemods with fixtures`

### Task 5: Codemods for Go and Node

**Files:**
- Modify: `src/fix/codemods.rs`, `tests/fix_codemods.rs`
- Create: `tests/fixtures/fix/{go-curve-preferences,node-ecdh-curve}/{before,after}/`

Fixtures: `go-curve-preferences`: `go.mod` with `go 1.24`, and `server/tls.go` with two `tls.Config` literals, one list on one line (`[]tls.CurveID{tls.X25519, tls.CurveP256}`) and one list over several lines with one element per line. The asset covers `server/**`. There is one finding per list, and the exit test fixes both in turn. `node-ecdh-curve`: `.nvmrc` holding the lowest Node version that `data/stacks.yaml` maps to OpenSSL 3.5, and `src/server.ts` with `https.createServer({ ecdhCurve: 'X25519:P-256', key, cert })`, where the option is on the line after the call.

- [ ] **Step 1: Write the failing tests:** both fixtures turn into their `after/` files (Go: one list at a time, so the second finding is read from the scan after the first fix); the multi-line Go list gets its own line with the copied indentation and line end; an import alias (`import t "crypto/tls"`) gives `t.X25519MLKEM768`; `go 1.23` in `go.mod`, and no `go.mod` at all, are refused with the decision 3 message; Node with `.nvmrc` `22.19.0` is refused; Node with no `.nvmrc` and no `engines.node` is refused; a template literal `` `X25519:${x}` `` is refused (capability `unknown`); two `ecdhCurve` literals with the same value in one call are refused ("ambiguous"); the edit of a Go file keeps `gofmt -l` silent when `gofmt` is on `PATH` (skip the check otherwise, and say so in the task report).
- [ ] **Step 2: Run** `cargo test --test fix_codemods` — Expected: FAIL.
- [ ] **Step 3: Implement.** Go: from `Field.span`, the first byte after `{` that is not whitespace starts the first element. If a `/` comes first, the codemod refuses ("comment before the first element"). The package qualifier is the text of the first element before its last `.`. Node: the `StrLit` whose span lies inside the call's `Use.span` and whose value is `capability_source`.
- [ ] **Step 4: Run** `cargo test --test fix_codemods` — Expected: PASS; clippy and fmt clean.
- [ ] **Step 5: Commit** — `feat: Go and Node codemods with fixtures`

### Task 6: Fix assembly: eligibility, paths, judgment and the write

**Files:**
- Modify: `src/fix/mod.rs`
- Create: `tests/fix_assembly.rs`

**Interfaces:**
- Consumes: `scan::scan`, Plan 5's `plan::plan` and `Eligibility`, `Control::is_protected`, `Control::min_category_for`, `rules::load_rules`, `gate::check_trees`, `report::cbom::check_output_target`.
- Produces:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)] #[serde(rename_all = "kebab-case")]
pub enum FixState { Changed, NothingToFix, Rejected }
#[derive(Debug, Clone, Serialize)]
pub struct FixReport { pub id: String, pub path: String, pub line: u32, pub codemod: Codemod,
    pub state: FixState, pub adds: Option<String>,
    pub patch: String,                 // empty unless Changed
    pub reasons: Vec<String>,          // rejection lines, or why there is nothing to fix
    pub warnings: Vec<String>, pub written: Option<String>,
    pub partial: &'static str }        // "partial: no witness ran; only gate gives a verdict"
impl FixReport { pub fn exit(&self) -> u8; }          // Changed, NothingToFix 0; Rejected 1
pub enum Target { Patch, File(PathBuf), WorkingTree } // decision 8
pub type EditFn<'a> = &'a dyn Fn(Codemod, &Finding, &str, &Context) -> Result<Option<Edit>, String>;
/// `root` is the directory `tree` reads. Err is exit 3.
pub fn fix(root: &Path, tree: &dyn Tree, control: &Control, id: &str, as_of: &str, target: &Target)
    -> anyhow::Result<FixReport>;
/// `fix` with another edit function; the exit test passes a hostile one.
#[doc(hidden)]
pub fn fix_with(root: &Path, tree: &dyn Tree, control: &Control, id: &str, as_of: &str, target: &Target,
                edit: EditFn) -> anyhow::Result<FixReport>;
pub fn check_path(root: &Path, path: &str) -> anyhow::Result<()>;                        // decision 7
pub fn write_checked(root: &Path, path: &str, before: &[u8], after: &[u8]) -> anyhow::Result<()>;  // decision 9
```

Order inside `fix_with`: check the target (`check_output_target` for `File`); scan; find the id ("unknown id <id>: run scan to list the ids"); `codemod_for` ("no codemod for rule <rule>: run plan <id> for what to do"); eligibility, path class, protected, control file, `check_path`, path characters (decisions 7 and 8); read the bytes through `tree`; `edit`; `None` gives `NothingToFix`; `overlay`, `check_trees`, `accept`; a rejection gives `Rejected` and returns before any output; otherwise `unified`, then write the target.

- [ ] **Step 1: Write the failing tests** in `tests/fix_assembly.rs`, each on a copy of a Task 4 or Task 5 fixture in a `TempDir`. **Exit test, second half, `a_fix_that_check_rejects_is_never_written`:** `fix_with` and a hostile edit function that inserts `\n\tk, _ := rsa.GenerateKey(rand.Reader, 2048)\n\t_ = k\n` into the Go function gives `Rejected` with a D1 line, exit 1, an empty patch, and `written` None. It is run once per target: with `Target::Patch`; with `Target::File(<outside>/p.diff)`, where the file does not exist afterwards; and with `Target::WorkingTree`, where every file of the copy has its old bytes. A hostile edit that inserts a second `ssl_ecdh_curve X25519;` directive is rejected the same way. Refusals (Err, and the tree unchanged): unknown id; an RSA finding (message names `plan`); the `nginx-groups` fixture without its config (needs classification); the file moved under `vendor/`; the file matched by `protected: ["deploy/**"]`; (unix) `deploy` replaced by a link to a copy of the directory; `Target::File` inside the root. `write_checked` with `before` bytes that no longer match the disk fails "changed since it was read", and the file keeps the bytes written by the test; (unix) `WorkingTree` keeps mode `0640`, and no `.pqc-anything-fix` file is left behind; a second `fix` after a `WorkingTree` fix is `NothingToFix`.
- [ ] **Step 2: Run** `cargo test --test fix_assembly` — Expected: FAIL.
- [ ] **Step 3: Implement** in the order above.
- [ ] **Step 4: Run** `cargo test` — Expected: PASS; clippy and fmt clean.
- [ ] **Step 5: Commit** — `feat: fix assembly with judgment before any write`

### Task 7: The `fix` command and the exit test

**Files:**
- Modify: `src/main.rs`, `src/report/text.rs`
- Create: `tests/cli_fix.rs`

**Interfaces:**
- Produces: `pqc-anything fix <ID> [PATH] [--config FILE] [--as-of DATE] [--write | --out FILE]`. It opens PATH (default `.`) and loads the control as `scan` does. stdout is the patch for `Target::Patch`, and empty otherwise. The stderr lines are:
  - `fix <id>: <codemod> <path>:<line> adds <group>`;
  - each warning;
  - `judged as check judges a change: allow`, then the `partial` line;
  - `written <path>`.

  On a rejection: `fix rejected: nothing written`, then each reason. On nothing to fix: `nothing to fix: <why>`. The exit code is `FixReport::exit`, or 3 for an error.

```rust
pub fn render_fix(r: &FixReport) -> String;   // the stderr text; every line through escape()
```

- [ ] **Step 1: Write the failing tests.** **Exit test, first half, `each_codemod_turns_its_fixture_into_the_expected_file`:** for each of the five fixtures:
  1. copy `before/` to a `TempDir`;
  2. take the id from `scan --json` by rule and matched;
  3. run `fix <id> --write` (exit 0);
  4. check that the copy holds exactly the files of `after/`, each with equal bytes (for the Go fixture, after both ids are fixed);
  5. run `fix <id> --write` again: exit 0, stderr has "nothing to fix", the bytes are unchanged;
  6. in a fresh copy, `fix <id>` puts a patch on stdout, and `git apply` of it gives the `after/` bytes;
  7. `fix <id> --out <outside>/p.diff` writes the same patch, and stdout is empty.

  Also:
  - `--out` inside the tree exits 3;
  - `--write --out x` exits 3;
  - an unknown id exits 3 naming it;
  - a plain directory with no git works;
  - a path holding `\x1b[31m` in a refusal message is escaped;
  - the `nginx-groups` warning names `nginx -t`.
- [ ] **Step 2: Run** `cargo test --test cli_fix` — Expected: FAIL.
- [ ] **Step 3: Implement** the command and `render_fix`.
- [ ] **Step 4: Run** `cargo test` — Expected: PASS (both exit-test halves: `cli_fix` and `fix_assembly`); clippy and fmt clean.
- [ ] **Step 5: Commit** — `feat: fix command`

### Task 8: MCP tool, skill and documents

**Files:**
- Modify: `src/mcp.rs`, `tests/cli_mcp.rs`, `skills/pqc-anything/SKILL.md`, `README.md`, `docs/architecture/pqc-anything.c4`

**Interfaces:**
- Produces: MCP tool `fix` (argument `id`), which calls `fix::fix` with `Target::Patch`, the working tree, and the control at the merge base, as Plan 5's MCP `plan` does. Its result is the `FixReport` as JSON, with `"untrusted": true`.

- [ ] **Step 1: Write the failing tests** in `tests/cli_mcp.rs`: `tools/list` names `fix`; `fix` with `write`, `out`, `config` or `path` is an error naming the argument; `fix` on the `nginx-groups` fixture (committed in a `support::repo`) returns state `changed` and a patch, and the file on disk is unchanged; a rejected or refused fix is a tool result, not a protocol error.
- [ ] **Step 2: Run** `cargo test --test cli_mcp` — Expected: FAIL.
- [ ] **Step 3: Implement.** SKILL.md: in the loop, "if `agent`, add the new kind beside the old one" becomes "run `fix <id>`; if it has a codemod, review and apply its patch, otherwise edit by hand". The hard rules gain: a `fix` patch still goes through `check` and `gate`, and an exit 1 means stop and ask the human. README: a `fix` section with the five codemods, what each adds, the warnings, the exit codes, and one example. C4 map: a `fix` component that reads `scan`, `plan` and `gate::check_trees`.
- [ ] **Step 4: Run** `cargo test` — Expected: PASS; clippy and fmt clean.
- [ ] **Step 5: Commit** — `feat: fix over MCP (patch only); skill and docs`

---

## What Plan 7 leaves for later plans

- Codemods for Java, C/C++, C#, Kubernetes Ingress, cert-manager and Terraform, after Plan 6 lands (each needs a rule that gives a byte span).
- A codemod that moves a PQC group to the front of a list (`pq-available` to `pq-on`), and codemods that remove pins (`MaxVersion`, `maxVersion`, `ssl_protocols` without 1.2). Each is a reorder or a removal, so each needs its own ruling.
- rustls feature codemods (they need a new `Cargo.lock`, and so the network).
- Code changes for plan rows 3 to 5 (versioned formats, dual verify). These stay with the agent.
- `fix --all` and `--json` on the CLI (MCP already returns JSON).
- Windows: renaming over an open file, and the permission copy (Plan 8 adds Windows CI).

## Not confirmed

1. Plan 5 gives `check(repo, id, as_of)` and no function on two trees. Task 3 adds `gate::check_trees` and makes `check` call it. That `check`'s steps after loading the trees separate cleanly, without git, is checked there.
2. That Plan 5's `decide` gives `allow` with no reason for a `raised` group-list capability plus a `pqc-added` use in an asset with expectations and no witness run (Plan 5's H2 says `allow` under `gate`). Also that a capability `removed` (nginx-protocols) gives no reason. Task 3 tests both; if `check` asks, the controller rules on whether that reason is accepted.
3. The exact Plan 5 names `Control::is_protected`, `Control::min_category_for`, `plan::plan`, `Eligibility::{Agent, AgentSideBySide}`, `gate::matching::word`, and that `plan` puts a capability finding in an asset in row 2. Task 6 checks.
4. That the Go constant is `tls.X25519MLKEM768` from Go 1.24 (`data/stacks.yaml` lists it as a default group from 1.24). Task 5 builds the fixture with `go vet` when Go is on `PATH`.
5. That Node 22.20+ and 24.5+ accept `X25519MLKEM768` in `ecdhCurve`, and that nginx and OpenSSL 3.5 accept `MLKEM1024` in `ssl_ecdh_curve`. Neither is run in tests; the warnings in decision 3 cover a version that refuses the name.
6. That `git apply` reads the hand-written diff for CRLF files, a missing final newline and a path with a space. Task 2 tests each case with git.
7. That the JavaScript extractor records a string literal inside an options object (it walks `pair` values today) with a span inside the call's span, for TypeScript too. Task 5 checks.
