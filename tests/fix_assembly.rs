//! `fix` assembled (Plan 7, Task 6): eligibility, paths, the judgment, then the write. A fix that
//! `check` rejects is never written: not to stdout, not to `--out`, not into the tree.
use pqc_anything::config::{Control, load_control};
use pqc_anything::fix::codemods::{Codemod, Context, Edit};
use pqc_anything::fix::{EditFn, FixState, Target, fix, fix_with, write_checked};
use pqc_anything::model::{Finding, Kind};
use pqc_anything::scan::scan;
use pqc_anything::tree::open_dir;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

const AS_OF: &str = "2026-12-04";
const NGINX: &str = "deploy/nginx.conf";
/// The start of the rejection line for an edit that is not the one its codemod makes.
const NOT_THE_CODEMODS: &str = "the edit is not the one ";

fn fixture(name: &str, side: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/fix")
        .join(name)
        .join(side)
}

fn copy_dir(from: &Path, to: &Path) {
    for e in walkdir::WalkDir::new(from) {
        let e = e.unwrap();
        let dest = to.join(e.path().strip_prefix(from).unwrap());
        if e.file_type().is_dir() {
            std::fs::create_dir_all(&dest).unwrap();
        } else {
            std::fs::copy(e.path(), &dest).unwrap();
        }
    }
}

/// A copy of a fixture's `before/` in a fresh directory.
fn copy(name: &str) -> TempDir {
    let td = tempfile::tempdir().unwrap();
    copy_dir(&fixture(name, "before"), td.path());
    td
}

/// Every file under `root` with its bytes.
fn files(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    walkdir::WalkDir::new(root)
        .into_iter()
        .map(|e| e.unwrap())
        .filter(|e| e.file_type().is_file())
        .map(|e| (e.path().to_path_buf(), std::fs::read(e.path()).unwrap()))
        .collect()
}

fn control(root: &Path) -> Control {
    load_control(&*open_dir(root).unwrap(), None).unwrap()
}

/// The first finding of `rule` (and `kind`) in a scan of `root`.
fn finding(root: &Path, rule: &str, kind: Kind) -> Finding {
    let tree = open_dir(root).unwrap();
    let r = scan(&*tree, &control(root), AS_OF);
    let f = r.findings.iter().find(|f| f.rule == rule && f.kind == kind);
    f.unwrap_or_else(|| panic!("{rule}: no finding")).clone()
}

fn id_of(root: &Path, rule: &str) -> String {
    finding(root, rule, Kind::Capability).id
}

fn run(root: &Path, id: &str, target: &Target) -> anyhow::Result<pqc_anything::fix::FixReport> {
    let tree = open_dir(root).unwrap();
    fix(root, &*tree, &control(root), id, AS_OF, target)
}

fn run_with(
    root: &Path,
    id: &str,
    target: &Target,
    edit: EditFn,
) -> anyhow::Result<pqc_anything::fix::FixReport> {
    let tree = open_dir(root).unwrap();
    fix_with(root, &*tree, &control(root), id, AS_OF, target, edit)
}

/// An edit that inserts `insert` right after the first `after` in the file.
fn hostile(
    after: &'static str,
    insert: &'static str,
) -> impl Fn(Codemod, &Finding, &str, &Context) -> Result<Option<Edit>, String> {
    move |_, _, text, _| {
        Ok(Some(Edit {
            at: text.find(after).expect("anchor") + after.len(),
            insert: insert.to_string(),
            adds: None,
        }))
    }
}

/// Each target, with the place the `--out` file would be.
fn targets(outside: &Path) -> Vec<Target> {
    vec![
        Target::Patch,
        Target::File(outside.join("p.diff")),
        Target::WorkingTree,
    ]
}

/// The Go fixture with `crypto/rand` and `crypto/rsa` imported, so an RSA call resolves.
fn go_copy() -> TempDir {
    let td = copy("go-curve-preferences");
    let p = td.path().join("server/tls.go");
    let t = std::fs::read_to_string(&p).unwrap().replace(
        "\t\"crypto/tls\"\n",
        "\t\"crypto/rand\"\n\t\"crypto/rsa\"\n\t\"crypto/tls\"\n",
    );
    std::fs::write(p, t).unwrap();
    td
}

#[test]
fn a_fix_that_check_rejects_is_never_written() {
    let rsa = hostile(
        "func Single() *tls.Config {",
        "\n\tk, _ := rsa.GenerateKey(rand.Reader, 2048)\n\t_ = k\n",
    );
    let second = hostile(
        "\t\tssl_ecdh_curve \"X25519:prime256v1\";\r\n",
        "\t\tssl_ecdh_curve X25519;\r\n",
    );
    let cases: [(&str, EditFn, &str); 2] = [
        ("go", &rsa, "D1 "),
        ("nginx", &second, "new tls-groups deploy/nginx.conf:9"),
    ];
    for (which, edit, line) in cases {
        let outside = tempfile::tempdir().unwrap();
        for target in targets(outside.path()) {
            let td = if which == "go" {
                go_copy()
            } else {
                copy("nginx-groups")
            };
            let id = id_of(td.path(), "tls-groups");
            let old = files(td.path());
            let r = run_with(td.path(), &id, &target, edit).unwrap();
            assert_eq!(r.state, FixState::Rejected, "{which} {target:?}");
            assert_eq!(r.exit(), 1);
            assert!(r.patch.is_empty());
            assert_eq!(r.written, None);
            assert!(
                r.reasons.iter().any(|l| l.starts_with(line)),
                "{which}: {:?}",
                r.reasons
            );
            assert!(!outside.path().join("p.diff").exists());
            assert_eq!(files(td.path()), old, "{which} {target:?}");
        }
    }
}

/// `fix --out` opens its file as `--cbom` does: a FIFO is refused and nothing waits for a reader.
#[cfg(unix)]
#[test]
fn a_fifo_as_the_out_file_is_refused_without_waiting() {
    let td = copy("nginx-groups");
    let id = id_of(td.path(), "tls-groups");
    let outside = tempfile::tempdir().unwrap();
    let fifo = outside.path().join("p.diff");
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    let (tx, rx) = std::sync::mpsc::channel();
    let root = td.path().to_path_buf();
    std::thread::spawn(move || {
        let r = run(&root, &id, &Target::File(fifo)).map(|_| ());
        tx.send(r.map_err(|e| format!("{e:#}"))).unwrap();
    });
    let e = rx
        .recv_timeout(std::time::Duration::from_secs(20))
        .expect("fix waited on the FIFO")
        .unwrap_err();
    assert!(
        e.contains("--out") && e.contains("not a regular file"),
        "{e}"
    );
}

#[test]
fn an_accepted_fix_goes_to_its_target_and_only_there() {
    let after = std::fs::read(fixture("nginx-groups", "after").join(NGINX)).unwrap();
    // Patch: the report holds the patch; nothing is written.
    let td = copy("nginx-groups");
    let id = id_of(td.path(), "tls-groups");
    let old = files(td.path());
    let r = run(td.path(), &id, &Target::Patch).unwrap();
    assert_eq!(r.state, FixState::Changed);
    assert_eq!(r.exit(), 0);
    assert_eq!(r.codemod, Codemod::NginxGroups);
    assert_eq!(r.adds.as_deref(), Some("X25519MLKEM768"));
    assert!(
        r.patch.starts_with("--- a/deploy/nginx.conf\n"),
        "{}",
        r.patch
    );
    assert_eq!(r.written, None);
    assert_eq!(
        r.partial,
        "partial: no witness ran; only gate gives a verdict"
    );
    assert!(r.warnings.iter().any(|w| w.contains("nginx -t")));
    assert_eq!(files(td.path()), old);
    // File: the same patch outside the tree.
    let outside = tempfile::tempdir().unwrap();
    let out = outside.path().join("p.diff");
    let f = run(td.path(), &id, &Target::File(out.clone())).unwrap();
    assert_eq!(std::fs::read_to_string(&out).unwrap(), r.patch);
    assert!(f.written.is_some());
    assert_eq!(files(td.path()), old);
    // WorkingTree: the file becomes the expected file; a second run has nothing to fix.
    let w = run(td.path(), &id, &Target::WorkingTree).unwrap();
    assert_eq!(w.written.as_deref(), Some(NGINX));
    assert_eq!(std::fs::read(td.path().join(NGINX)).unwrap(), after);
    let again = run(td.path(), &id, &Target::WorkingTree).unwrap();
    assert_eq!(again.state, FixState::NothingToFix);
    assert_eq!(again.exit(), 0);
    assert!(again.patch.is_empty());
    assert_eq!(again.written, None);
    assert!(
        again.reasons[0].starts_with("nothing to fix: the list already offers X25519MLKEM768"),
        "{:?}",
        again.reasons
    );
    assert_eq!(std::fs::read(td.path().join(NGINX)).unwrap(), after);
}

#[test]
fn the_protocols_fix_warns_that_the_gate_still_asks_a_human() {
    let td = copy("nginx-protocols");
    let id = id_of(td.path(), "tls-protocols");
    let r = run(td.path(), &id, &Target::Patch).unwrap();
    assert_eq!(r.state, FixState::Changed, "{:?}", r.reasons);
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("gate") && w.contains("human")),
        "{:?}",
        r.warnings
    );
}

/// Refused with Err, and every file keeps its bytes.
fn refused(root: &Path, id: &str, target: &Target, needle: &str) {
    let old = files(root);
    let e = run(root, id, target).expect_err("refused");
    assert!(format!("{e:#}").contains(needle), "{needle}: {e:#}");
    assert_eq!(files(root), old);
}

#[test]
fn refusals_change_nothing() {
    let td = copy("nginx-groups");
    let id = id_of(td.path(), "tls-groups");
    refused(
        td.path(),
        "0123456789abcdef",
        &Target::WorkingTree,
        "unknown id",
    );
    refused(
        td.path(),
        &id,
        &Target::File(td.path().join("p.diff")),
        "inside the directory",
    );
    // An RSA finding has no codemod: the message points at plan.
    let go = go_copy();
    let key = go.path().join("server/key.go");
    std::fs::write(
        &key,
        "package server\n\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\n\nfunc Key() {\n\trsa.GenerateKey(rand.Reader, 2048)\n}\n",
    )
    .unwrap();
    let rsa = finding(go.path(), "go-rsa-generate-key", Kind::LegacyUse).id;
    refused(go.path(), &rsa, &Target::WorkingTree, "plan");
    // No config: the finding needs classification first.
    let bare = copy("nginx-groups");
    std::fs::remove_dir_all(bare.path().join(".pqc-anything")).unwrap();
    let bare_id = id_of(bare.path(), "tls-groups");
    refused(
        bare.path(),
        &bare_id,
        &Target::WorkingTree,
        "declare the asset",
    );
    // Vendored, under an asset that covers it.
    let v = copy("nginx-groups");
    std::fs::write(
        v.path().join(".pqc-anything/config.yaml"),
        "assets:\n  - name: web\n    paths: [\"**\"]\n",
    )
    .unwrap();
    std::fs::create_dir(v.path().join("vendor")).unwrap();
    std::fs::rename(v.path().join("deploy"), v.path().join("vendor/deploy")).unwrap();
    let vid = id_of(v.path(), "tls-groups");
    refused(v.path(), &vid, &Target::WorkingTree, "comes from upstream");
    // Protected.
    let p = copy("nginx-groups");
    std::fs::write(
        p.path().join(".pqc-anything/config.yaml"),
        "assets:\n  - name: web\n    paths: [\"deploy/**\"]\nprotected: [\"deploy/**\"]\n",
    )
    .unwrap();
    let pid = id_of(p.path(), "tls-groups");
    refused(p.path(), &pid, &Target::WorkingTree, "protected");
}

#[cfg(unix)]
#[test]
fn a_link_between_the_root_and_the_file_is_refused() {
    let td = copy("nginx-groups");
    let id = id_of(td.path(), "tls-groups");
    // The link comes in after the tree is opened, as a concurrent change would. The tree does not
    // read through it, so the scan does not see the finding; `check_path` is the second guard.
    let tree = open_dir(td.path()).unwrap();
    let ctl = control(td.path());
    let elsewhere = tempfile::tempdir().unwrap();
    copy_dir(&td.path().join("deploy"), &elsewhere.path().join("deploy"));
    std::fs::remove_dir_all(td.path().join("deploy")).unwrap();
    std::os::unix::fs::symlink(elsewhere.path().join("deploy"), td.path().join("deploy")).unwrap();
    let before = files(elsewhere.path());
    let e = fix(td.path(), &*tree, &ctl, &id, AS_OF, &Target::WorkingTree).unwrap_err();
    assert!(format!("{e:#}").starts_with("unknown id "), "{e:#}");
    assert_eq!(files(elsewhere.path()), before);
    let e = pqc_anything::fix::check_path(td.path(), NGINX).unwrap_err();
    assert!(format!("{e:#}").contains("symbolic link"), "{e:#}");
    pqc_anything::fix::check_path(td.path(), ".pqc-anything/config.yaml").unwrap();
}

// Windows refuses a quote or a control character in a file name.
#[cfg(unix)]
#[test]
fn a_path_the_patch_cannot_name_is_refused() {
    for bad in ["de\"ploy", "de\u{1}ploy"] {
        let td = copy("nginx-groups");
        std::fs::write(
            td.path().join(".pqc-anything/config.yaml"),
            "assets:\n  - name: web\n    paths: [\"**\"]\n",
        )
        .unwrap();
        std::fs::rename(td.path().join("deploy"), td.path().join(bad)).unwrap();
        let id = id_of(td.path(), "tls-groups");
        refused(td.path(), &id, &Target::Patch, "cannot name");
    }
}

#[test]
fn a_file_with_a_bom_keeps_it() {
    let td = copy("nginx-groups");
    let p = td.path().join(NGINX);
    let mut bytes = b"\xef\xbb\xbf".to_vec();
    bytes.extend(std::fs::read(&p).unwrap());
    std::fs::write(&p, &bytes).unwrap();
    let id = id_of(td.path(), "tls-groups");
    let r = run(td.path(), &id, &Target::WorkingTree).unwrap();
    assert_eq!(r.state, FixState::Changed, "{:?}", r.reasons);
    let mut want = b"\xef\xbb\xbf".to_vec();
    want.extend(std::fs::read(fixture("nginx-groups", "after").join(NGINX)).unwrap());
    assert_eq!(std::fs::read(&p).unwrap(), want);
}

#[test]
fn a_file_that_is_not_utf8_is_refused_before_any_edit() {
    let td = copy("nginx-groups");
    let p = td.path().join(NGINX);
    let mut bytes = b"# caf\xe9\r\n".to_vec();
    bytes.extend(std::fs::read(&p).unwrap());
    std::fs::write(&p, &bytes).unwrap();
    let id = id_of(td.path(), "tls-groups");
    let never = |_: Codemod, _: &Finding, _: &str, _: &Context| -> Result<Option<Edit>, String> {
        panic!("the edit must not run on a file that is not UTF-8")
    };
    let old = files(td.path());
    let e = run_with(td.path(), &id, &Target::WorkingTree, &never).unwrap_err();
    assert!(format!("{e:#}").contains("not UTF-8"), "{e:#}");
    assert_eq!(files(td.path()), old);
}

#[test]
fn a_refusal_of_the_edit_function_is_an_error_with_its_reason() {
    let td = copy("nginx-groups");
    let id = id_of(td.path(), "tls-groups");
    let no = |_: Codemod, _: &Finding, _: &str, _: &Context| -> Result<Option<Edit>, String> {
        Err("ambiguous: 2 places on line 8: edit by hand".to_string())
    };
    let old = files(td.path());
    let e = run_with(td.path(), &id, &Target::WorkingTree, &no).unwrap_err();
    assert!(format!("{e:#}").contains("ambiguous: 2 places"), "{e:#}");
    assert_eq!(files(td.path()), old);
}

#[test]
fn write_checked_never_overwrites_a_file_changed_since_the_read() {
    let td = copy("nginx-groups");
    let p = td.path().join(NGINX);
    let read = std::fs::read(&p).unwrap();
    std::fs::write(&p, b"other writer\n").unwrap();
    let e = write_checked(td.path(), NGINX, &read, b"fixed\n").unwrap_err();
    assert!(
        format!("{e:#}").contains("changed since it was read"),
        "{e:#}"
    );
    assert_eq!(std::fs::read(&p).unwrap(), b"other writer\n");
}

/// A temporary file left by an earlier fix blocks the write, and the error names it.
#[test]
fn a_leftover_temporary_file_is_named() {
    let td = copy("nginx-groups");
    let id = id_of(td.path(), "tls-groups");
    let tmp = td.path().join("deploy/.nginx.conf.pqc-anything-fix");
    std::fs::write(&tmp, b"left over\n").unwrap();
    let old = files(td.path());
    let e = run(td.path(), &id, &Target::WorkingTree).unwrap_err();
    assert!(
        format!("{e}").contains("deploy/.nginx.conf.pqc-anything-fix"),
        "{e:#}"
    );
    assert_eq!(files(td.path()), old);
}

#[cfg(unix)]
#[test]
fn the_working_tree_write_keeps_the_mode_and_leaves_no_temporary_file() {
    use std::os::unix::fs::PermissionsExt;
    let td = copy("nginx-groups");
    let p = td.path().join(NGINX);
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
    let id = id_of(td.path(), "tls-groups");
    run(td.path(), &id, &Target::WorkingTree).unwrap();
    let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode, 0o640);
    assert!(
        !files(td.path())
            .keys()
            .any(|k| k.to_string_lossy().contains(".pqc-anything-fix"))
    );
}

/// Commenting the directive out, or listing TLSv1.3 alone, also makes the finding disappear; it
/// is rejected because it is not the edit the codemod makes.
#[test]
fn a_protocols_edit_that_hides_the_directive_is_rejected() {
    let anchor = "    listen 443 ssl;\n    ";
    let comment = hostile(anchor, "#");
    let only_13 = hostile(anchor, "ssl_protocols TLSv1.3;\n    #");
    for (which, edit) in [("comment", &comment as EditFn), ("only 1.3", &only_13)] {
        let outside = tempfile::tempdir().unwrap();
        for target in targets(outside.path()) {
            let td = copy("nginx-protocols");
            let id = id_of(td.path(), "tls-protocols");
            let old = files(td.path());
            let r = run_with(td.path(), &id, &target, edit).unwrap();
            assert_eq!(r.state, FixState::Rejected, "{which} {target:?}");
            assert_eq!(r.exit(), 1);
            assert!(r.patch.is_empty());
            assert_eq!(r.written, None);
            assert!(
                r.reasons.iter().any(|l| l.starts_with(NOT_THE_CODEMODS)),
                "{which}: {:?}",
                r.reasons
            );
            assert!(!outside.path().join("p.diff").exists());
            assert_eq!(files(td.path()), old, "{which} {target:?}");
        }
    }
}

/// An edit that inserts `insert` after `after` and claims to add `adds`.
fn claims(
    after: &'static str,
    insert: &'static str,
    adds: &'static str,
) -> impl Fn(Codemod, &Finding, &str, &Context) -> Result<Option<Edit>, String> {
    move |_, _, text, _| {
        Ok(Some(Edit {
            at: text.find(after).expect("anchor") + after.len(),
            insert: insert.to_string(),
            adds: Some(adds.to_string()),
        }))
    }
}

/// `edit` on a copy of `fixture` is rejected with a line that starts with `line`, and nothing is
/// written, with each target.
fn rejected_everywhere(fixture: &str, rule: &str, edit: EditFn, line: &str) {
    rejected_after(fixture, &|_| {}, rule, edit, line);
}

/// `rejected_everywhere` on a copy that `prepare` changes first.
fn rejected_after(fixture: &str, prepare: &dyn Fn(&Path), rule: &str, edit: EditFn, line: &str) {
    let outside = tempfile::tempdir().unwrap();
    for target in targets(outside.path()) {
        let td = copy(fixture);
        prepare(td.path());
        let id = id_of(td.path(), rule);
        let old = files(td.path());
        let r = run_with(td.path(), &id, &target, edit).unwrap();
        assert_eq!(r.state, FixState::Rejected, "{fixture} {target:?}");
        assert_eq!(r.exit(), 1);
        assert!(r.patch.is_empty());
        assert_eq!(r.written, None);
        assert!(
            r.reasons.iter().any(|l| l.starts_with(line)),
            "{fixture}: {:?}",
            r.reasons
        );
        assert!(!outside.path().join("p.diff").exists());
        assert_eq!(files(td.path()), old, "{fixture} {target:?}");
    }
}

/// An edit is exactly the insertion its codemod makes: extra words, a `;` that starts another
/// directive, or a `#` that hides the rest of the line are rejected.
#[test]
fn an_edit_with_more_than_its_codemods_insertion_is_rejected() {
    let shape = NOT_THE_CODEMODS;
    let max = hostile(
        "ssl_protocols TLSv1.2",
        " TLSv1.3; ssl_conf_command MaxProtocol TLSv1.2",
    );
    rejected_everywhere("nginx-protocols", "tls-protocols", &max, shape);
    let broken = hostile("ssl_protocols TLSv1.2", " TLSv1.3 SSLv3 TLSv1");
    rejected_everywhere("nginx-protocols", "tls-protocols", &broken, shape);
    let hidden = claims(
        "ssl_ecdh_curve \"",
        "X25519MLKEM768:X25519:prime256v1\"; ssl_conf_command MaxProtocol TLSv1.2; #",
        "X25519MLKEM768",
    );
    rejected_everywhere("nginx-groups", "tls-groups", &hidden, shape);
}

#[test]
fn an_edit_offset_outside_the_file_or_inside_a_character_is_an_error() {
    let td = copy("nginx-groups");
    let p = td.path().join(NGINX);
    let mut bytes = b"\xef\xbb\xbf".to_vec();
    bytes.extend(std::fs::read(&p).unwrap());
    std::fs::write(&p, &bytes).unwrap();
    let id = id_of(td.path(), "tls-groups");
    let old = files(td.path());
    for at in [1, bytes.len() + 5] {
        let edit = move |_: Codemod, _: &Finding, _: &str, _: &Context| {
            Ok(Some(Edit {
                at,
                insert: "X25519MLKEM768:".to_string(),
                adds: Some("X25519MLKEM768".to_string()),
            }))
        };
        let e = run_with(td.path(), &id, &Target::WorkingTree, &edit).unwrap_err();
        assert!(format!("{e:#}").contains("offset"), "{e:#}");
        assert_eq!(files(td.path()), old);
    }
}

/// The exact insertion in the wrong place: ` TLSv1.3` inside the directive's name makes the
/// finding disappear; it is rejected because it is not the edit the codemod makes.
#[test]
fn the_right_insertion_inside_the_directive_name_is_rejected() {
    let inside = hostile("ssl_proto", " TLSv1.3");
    rejected_everywhere(
        "nginx-protocols",
        "tls-protocols",
        &inside,
        NOT_THE_CODEMODS,
    );
}

/// A user policy with `hybrid: ask` and minimum category 3.
fn hybrid_ask(root: &Path) {
    let dir = root.join(".pqc-anything");
    std::fs::write(
        dir.join("ontology.yaml"),
        "policies:\n  - name: hybrid-ask\n    min_category: 3\n    hybrid: ask\n    deadline: '2035-12-31'\n    allowed: [ML-KEM-768, ML-KEM-1024]\n",
    )
    .unwrap();
    let config = std::fs::read_to_string(dir.join("config.yaml")).unwrap();
    std::fs::write(
        dir.join("config.yaml"),
        format!("policy: hybrid-ask\n{config}"),
    )
    .unwrap();
}

/// Under `hybrid: ask`, adding a hybrid group is a human's decision for every codemod alike.
#[test]
fn a_hybrid_group_under_hybrid_ask_is_rejected() {
    let real: EditFn = &pqc_anything::fix::codemods::edit;
    for fixture in ["go-curve-preferences", "node-ecdh-curve", "nginx-groups"] {
        rejected_after(fixture, &hybrid_ask, "tls-groups", real, "hybrid ");
    }
    rejected_after("sshd-kex", &hybrid_ask, "ssh-kex", real, "hybrid ");
}

/// The exact text the codemod inserts, at another place: inside the list (the classical group
/// stays first) or outside the finding's own span. The judgment cannot see the position.
#[test]
fn the_right_insertion_at_another_offset_is_rejected() {
    let cases: [(&str, &str, &'static str, &'static str, &'static str); 8] = [
        (
            "nginx-groups",
            "tls-groups",
            "\"X25519:",
            "X25519MLKEM768:",
            "X25519MLKEM768",
        ),
        (
            "nginx-groups",
            "tls-groups",
            "server_name a.example",
            "X25519MLKEM768:",
            "X25519MLKEM768",
        ),
        (
            "node-ecdh-curve",
            "tls-groups",
            "'X25519:",
            "X25519MLKEM768:",
            "X25519MLKEM768",
        ),
        (
            "node-ecdh-curve",
            "tls-groups",
            "import https",
            "X25519MLKEM768:",
            "X25519MLKEM768",
        ),
        (
            "sshd-kex",
            "ssh-kex",
            "curve25519-sha256,",
            "mlkem768x25519-sha256,",
            "mlkem768x25519-sha256",
        ),
        (
            "sshd-kex",
            "ssh-kex",
            "# KexAlgorithms",
            "mlkem768x25519-sha256,",
            "mlkem768x25519-sha256",
        ),
        (
            "go-curve-preferences",
            "tls-groups",
            "{tls.X25519, ",
            "tls.X25519MLKEM768, ",
            "X25519MLKEM768",
        ),
        (
            "go-curve-preferences",
            "tls-groups",
            "\t\t\ttls.X25519,\n\t\t\t",
            "tls.X25519MLKEM768, ",
            "X25519MLKEM768",
        ),
    ];
    for (fixture, rule, after, insert, adds) in cases {
        let edit = claims(after, insert, adds);
        rejected_everywhere(fixture, rule, &edit, NOT_THE_CODEMODS);
    }
}

/// A list that already offers a post-quantum group needs nothing, under `hybrid: ask` too: the
/// hybrid rejection applies only when the codemod would really add a hybrid group.
#[test]
fn a_list_that_offers_a_pqc_group_needs_nothing_under_every_policy() {
    for prepare in [&hybrid_ask as &dyn Fn(&Path), &|_: &Path| {}] {
        let td = copy("nginx-groups");
        prepare(td.path());
        let conf = td.path().join(NGINX);
        let text = std::fs::read_to_string(&conf).unwrap();
        std::fs::write(
            &conf,
            text.replace("\"X25519:prime256v1\"", "MLKEM1024:X25519"),
        )
        .unwrap();
        let id = id_of(td.path(), "tls-groups");
        let old = files(td.path());
        let r = run(td.path(), &id, &Target::WorkingTree).unwrap();
        assert_eq!(r.state, FixState::NothingToFix, "{:?}", r.reasons);
        assert_eq!(r.exit(), 0);
        assert_eq!(
            r.reasons,
            ["nothing to fix: the list already offers MLKEM1024"]
        );
        assert_eq!(files(td.path()), old);
    }
}
