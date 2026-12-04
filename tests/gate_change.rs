mod support;

use pqc_anything::gate::change::{
    ChangedFile, RENAME_THRESHOLD, Status, changed_files, changed_lines, dirty_paths, export,
    last_commit, renames, resolve,
};
use std::path::Path;
use std::process::Command;
use support::repo::Repo;

fn one<'a>(files: &'a [ChangedFile], path: &str) -> &'a ChangedFile {
    let hits: Vec<_> = files.iter().filter(|f| f.path == path).collect();
    assert_eq!(hits.len(), 1, "{path} in {files:?}");
    hits[0]
}

fn lines(n: u32) -> String {
    (1..=n).map(|i| format!("line {i}\n")).collect()
}

#[test]
fn edit_add_delete_rename_and_mode_change_are_each_reported_once() {
    let r = Repo::new();
    r.write("edit.txt", &lines(10));
    r.write("gone.txt", "bye\n");
    r.write("old/name.txt", &lines(20));
    r.script("tool.sh", "echo hi\n");
    let base = r.commit("base");
    r.write("edit.txt", &lines(10).replace("line 4", "four"));
    r.write("new.txt", "hello\n");
    r.remove("gone.txt");
    std::fs::create_dir_all(r.dir.path().join("new")).unwrap();
    std::fs::rename(
        r.dir.path().join("old/name.txt"),
        r.dir.path().join("new/name.txt"),
    )
    .unwrap();
    r.write("new/name.txt", &lines(20).replace("line 7", "seven"));
    // Windows has no file modes: there, tool.sh does not change.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let p = r.dir.path().join("tool.sh");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    let head = r.commit("head");

    let files = changed_files(r.dir.path(), &base, &head).unwrap();
    assert_eq!(files.len(), if cfg!(unix) { 5 } else { 4 }, "{files:?}");
    let e = one(&files, "edit.txt");
    assert_eq!(e.status, Status::Modified);
    assert_eq!(
        (e.old_mode.as_deref(), e.new_mode.as_deref()),
        (Some("100644"), Some("100644"))
    );
    let a = one(&files, "new.txt");
    assert_eq!(a.status, Status::Added);
    assert_eq!(
        (a.old_mode.as_deref(), a.new_mode.as_deref()),
        (None, Some("100644"))
    );
    let d = one(&files, "gone.txt");
    assert_eq!(d.status, Status::Deleted);
    assert_eq!(
        (d.old_mode.as_deref(), d.new_mode.as_deref()),
        (Some("100644"), None)
    );
    let n = one(&files, "new/name.txt");
    assert_eq!(n.status, Status::Renamed);
    assert_eq!(n.old_path.as_deref(), Some("old/name.txt"));
    if cfg!(unix) {
        let m = one(&files, "tool.sh");
        assert_eq!(m.status, Status::Modified);
        assert_eq!(
            (m.old_mode.as_deref(), m.new_mode.as_deref()),
            (Some("100755"), Some("100644"))
        );
    }

    let map = renames(&files);
    assert_eq!(map.len(), 1);
    assert_eq!(map["old/name.txt"], "new/name.txt");
    assert_eq!(RENAME_THRESHOLD, 50);
}

#[cfg(unix)] // a symbolic link
#[test]
fn a_type_change_is_type_changed() {
    let r = Repo::new();
    r.write("f", "text\n");
    let base = r.commit("base");
    std::fs::remove_file(r.dir.path().join("f")).unwrap();
    std::os::unix::fs::symlink("elsewhere", r.dir.path().join("f")).unwrap();
    let head = r.commit("head");
    let files = changed_files(r.dir.path(), &base, &head).unwrap();
    let f = one(&files, "f");
    assert_eq!(f.status, Status::TypeChanged);
    assert_eq!(f.new_mode.as_deref(), Some("120000"));
}

#[test]
fn a_submodule_pointer_change_has_mode_160000() {
    let r = Repo::new();
    r.write("a", "a\n");
    let base = r.commit("base");
    let sha = base.clone();
    let status = Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
        .args([
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{sha},sub"),
        ])
        .current_dir(r.dir.path())
        .status()
        .unwrap();
    assert!(status.success());
    let status = Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
        .args(["commit", "-q", "-m", "sub"])
        .current_dir(r.dir.path())
        .status()
        .unwrap();
    assert!(status.success());
    let head = String::from_utf8(
        Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(r.dir.path())
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_string();
    let files = changed_files(r.dir.path(), &base, &head).unwrap();
    let f = one(&files, "sub");
    assert_eq!(f.status, Status::Added);
    assert_eq!(f.new_mode.as_deref(), Some("160000"));
}

#[test]
fn changed_lines_of_a_two_line_edit_is_its_head_range() {
    let r = Repo::new();
    r.write("f.txt", &lines(10));
    r.write("keep.txt", "k\n");
    let base = r.commit("base");
    r.write("f.txt", &lines(10).replace("line 4\nline 5", "four\nfive"));
    r.write("keep.txt", "k2\n");
    let head = r.commit("head");
    assert_eq!(
        changed_lines(r.dir.path(), &base, &head, "f.txt").unwrap(),
        [(4, 5)]
    );
    assert_eq!(
        changed_lines(r.dir.path(), &base, &head, "keep.txt").unwrap(),
        [(1, 1)]
    );
}

#[test]
fn changed_lines_skips_pure_deletions_and_covers_a_new_file() {
    let r = Repo::new();
    r.write("f.txt", &lines(6));
    let base = r.commit("base");
    r.write("f.txt", &lines(6).replace("line 3\n", ""));
    r.write("n.txt", &lines(3));
    let head = r.commit("head");
    assert!(
        changed_lines(r.dir.path(), &base, &head, "f.txt")
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        changed_lines(r.dir.path(), &base, &head, "n.txt").unwrap(),
        [(1, 3)]
    );
}

#[test]
fn changed_lines_follows_a_rename_with_an_edit() {
    let r = Repo::new();
    r.write("a.txt", &lines(20));
    let base = r.commit("base");
    std::fs::rename(r.dir.path().join("a.txt"), r.dir.path().join("b.txt")).unwrap();
    r.write("b.txt", &lines(20).replace("line 9", "nine"));
    let head = r.commit("head");
    assert_eq!(
        changed_lines(r.dir.path(), &base, &head, "b.txt").unwrap(),
        [(9, 9)]
    );
}

#[test]
fn resolve_returns_the_full_sha_and_refuses_a_missing_commit_and_an_option() {
    let r = Repo::new();
    r.write("a", "a\n");
    let c = r.commit("one");
    assert_eq!(resolve(r.dir.path(), "HEAD").unwrap(), c);
    assert_eq!(resolve(r.dir.path(), "main").unwrap(), c);
    let missing = "0123456789012345678901234567890123456789";
    let err = resolve(r.dir.path(), missing).unwrap_err();
    assert!(err.contains(missing), "{err}");
    assert!(!err.contains("fetch-depth"), "{err}");
    let err = resolve(r.dir.path(), "--output=x").unwrap_err();
    assert!(err.contains("invalid revision"), "{err}");
}

#[test]
fn resolve_in_a_shallow_clone_names_fetch_depth() {
    let r = Repo::new();
    r.write("a", "a\n");
    let first = r.commit("one");
    r.write("a", "b\n");
    r.commit("two");
    let into = tempfile::tempdir().unwrap();
    let clone = into.path().join("clone");
    // A file URL has `/` separators and a path that starts with `/`, before a Windows drive too.
    let dir = r.dir.path().display().to_string().replace('\\', "/");
    let slash = if dir.starts_with('/') { "" } else { "/" };
    let out = Command::new("git")
        .args(["clone", "-q", "--depth", "1"])
        .arg(format!("file://{slash}{dir}"))
        .arg(&clone)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let err = resolve(&clone, &first).unwrap_err();
    assert!(
        err.ends_with("fetch the full history (fetch-depth: 0)"),
        "{err}"
    );
}

#[test]
fn dirty_paths_lists_untracked_and_edited_files_but_not_ignored_ones() {
    let r = Repo::new();
    r.write(".gitignore", "ignored.txt\n");
    r.write("tracked.txt", "a\n");
    r.write("clean.txt", "c\n");
    r.write("old.txt", &lines(10));
    r.commit("base");
    r.write("tracked.txt", "b\n");
    r.write("new dir/untracked.txt", "u\n");
    r.write("ignored.txt", "i\n");
    std::fs::rename(r.dir.path().join("old.txt"), r.dir.path().join("moved.txt")).unwrap();
    let want = [
        "moved.txt",
        "new dir/untracked.txt",
        "old.txt",
        "tracked.txt",
    ];
    // unstaged: a delete and an untracked file
    assert_eq!(dirty_paths(r.dir.path()).unwrap(), want);
    // staged: git reports a rename, and both names are listed
    git_ok(r.dir.path(), &["add", "moved.txt", "old.txt"]);
    assert_eq!(dirty_paths(r.dir.path()).unwrap(), want);
}

#[test]
fn last_commit_of_a_merge_is_the_branch_tip_and_of_a_plain_commit_itself() {
    let r = Repo::new();
    r.write("a", "a\n");
    let base = r.commit("base");
    r.branch("feature", &base);
    r.checkout("feature");
    r.write("b", "b\n");
    let tip = r.commit("feature work");
    r.checkout("main");
    r.write("c", "c\n");
    let main2 = r.commit("main moves");
    // the merge's first parent is the base
    let merge = r.merge_no_ff("main", "feature");
    assert_eq!(last_commit(r.dir.path(), &main2, &merge).unwrap(), tip);
    // a merge whose first parent is not the base is the head itself
    assert_eq!(last_commit(r.dir.path(), &base, &merge).unwrap(), merge);
    assert_eq!(last_commit(r.dir.path(), &base, &tip).unwrap(), tip);
}

fn git_ok(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[cfg(unix)] // file modes and symbolic links
#[test]
fn export_writes_the_commit_not_the_working_tree_and_keeps_mode_and_links() {
    use std::os::unix::fs::PermissionsExt;
    let r = Repo::new();
    r.script("bin/run.sh", "echo hi\n");
    r.write("plain.txt", "committed\n");
    r.write("sub/data.txt", "d\n");
    std::os::unix::fs::symlink("plain.txt", r.dir.path().join("link")).unwrap();
    let c = r.commit("one");
    r.write("plain.txt", "working tree edit\n");
    r.write("untracked.txt", "u\n");
    git_ok(r.dir.path(), &["status", "--short"]);

    let into = tempfile::tempdir().unwrap();
    export(r.dir.path(), &c, into.path()).unwrap();
    let out = into.path();
    assert_eq!(
        std::fs::read_to_string(out.join("plain.txt")).unwrap(),
        "committed\n"
    );
    assert!(!out.join("untracked.txt").exists());
    assert_eq!(
        std::fs::read_to_string(out.join("sub/data.txt")).unwrap(),
        "d\n"
    );
    let mode = std::fs::metadata(out.join("bin/run.sh"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o111, 0o111, "{mode:o}");
    assert_eq!(mode & 0o200, 0o200, "{mode:o}");
    let plain = std::fs::metadata(out.join("plain.txt"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(plain & 0o111, 0, "{plain:o}");
    let meta = std::fs::symlink_metadata(out.join("link")).unwrap();
    assert!(meta.file_type().is_symlink());
    assert_eq!(
        std::fs::read_link(out.join("link")).unwrap(),
        Path::new("plain.txt")
    );
}

#[test]
fn export_writes_the_scanned_blobs_whatever_the_attributes_say() {
    let r = Repo::new();
    r.write(
        ".gitattributes",
        "secret.txt export-ignore\nv.txt export-subst\n* -text\n",
    );
    r.write("secret.txt", "still here\n");
    r.write("v.txt", "$Format:%H$\n");
    r.write_bytes("crlf.txt", b"one\r\ntwo\r\n");
    let c = r.commit("one");
    let into = tempfile::tempdir().unwrap();
    export(r.dir.path(), &c, into.path()).unwrap();
    let read = |p: &str| std::fs::read(into.path().join(p)).unwrap();
    assert_eq!(read("secret.txt"), b"still here\n");
    assert_eq!(read("v.txt"), b"$Format:%H$\n");
    assert_eq!(read("crlf.txt"), b"one\r\ntwo\r\n");
}

#[test]
fn export_writes_crlf_byte_for_byte_with_text_conversion_on() {
    let r = Repo::new();
    r.write(".gitattributes", "* text eol=lf\n");
    r.write_bytes("crlf.txt", b"one\r\ntwo\r\n");
    let c = r.commit("one");
    let into = tempfile::tempdir().unwrap();
    export(r.dir.path(), &c, into.path()).unwrap();
    let blob = Command::new("git")
        .args(["rev-parse", &format!("{c}:crlf.txt")])
        .current_dir(r.dir.path())
        .output()
        .unwrap();
    let oid = String::from_utf8(blob.stdout).unwrap();
    let want = Command::new("git")
        .args(["cat-file", "blob", oid.trim()])
        .current_dir(r.dir.path())
        .output()
        .unwrap()
        .stdout;
    assert_eq!(std::fs::read(into.path().join("crlf.txt")).unwrap(), want);
}

#[test]
fn export_makes_a_submodule_an_empty_directory() {
    let r = Repo::new();
    r.write("a", "a\n");
    let base = r.commit("base");
    git_ok(
        r.dir.path(),
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{base},sub"),
        ],
    );
    git_ok(
        r.dir.path(),
        &[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@e.x",
            "commit",
            "-q",
            "-m",
            "s",
        ],
    );
    let into = tempfile::tempdir().unwrap();
    export(r.dir.path(), "HEAD", into.path()).unwrap();
    let sub = into.path().join("sub");
    assert!(sub.is_dir());
    assert_eq!(std::fs::read_dir(sub).unwrap().count(), 0);
}

#[test]
fn export_of_a_missing_commit_or_an_option_fails() {
    let r = Repo::new();
    r.write("a", "a\n");
    r.commit("one");
    let into = tempfile::tempdir().unwrap();
    assert!(
        export(
            r.dir.path(),
            "0123456789012345678901234567890123456789",
            into.path()
        )
        .is_err()
    );
    assert!(export(r.dir.path(), "--output=/tmp/x", into.path()).is_err());
}

#[test]
fn scan_json_has_no_unreadable_field() {
    let out = Command::new(env!("CARGO_BIN_EXE_pqc-anything"))
        .args(["scan", "--json", "--as-of", "2026-01-01"])
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/mixed"))
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("not_assessed"), "{text}");
    assert!(!text.contains("unreadable"), "{text}");
}

fn plumb(r: &Repo, args: &[&str], stdin: &str) -> String {
    use std::io::Write;
    let mut child = Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
        .args(args)
        .current_dir(r.dir.path())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn blob(r: &Repo, text: &str) -> String {
    plumb(r, &["hash-object", "-w", "--stdin"], text)
}

/// A commit whose tree is `entries`: "<mode> <type> <oid>\t<name>" lines of one directory.
fn tree_commit(r: &Repo, entries: &[String]) -> String {
    let tree = plumb(r, &["mktree"], &(entries.join("\n") + "\n"));
    plumb(r, &["commit-tree", &tree, "-m", "m"], "")
}

fn folds_case(dir: &Path) -> bool {
    std::fs::write(dir.join("probe_x"), "").unwrap();
    let folds = dir.join("PROBE_X").exists();
    std::fs::remove_file(dir.join("probe_x")).unwrap();
    folds
}

fn is_empty_dir(p: &Path) -> bool {
    std::fs::read_dir(p).unwrap().next().is_none()
}

#[test]
fn export_never_writes_through_a_link_it_wrote() {
    let r = Repo::new();
    let outside = tempfile::tempdir().unwrap();
    let target = outside.path().join("escape");
    std::fs::create_dir(&target).unwrap();
    let link = blob(&r, target.to_str().unwrap());
    let f = blob(&r, "payload\n");
    let sub = plumb(&r, &["mktree"], &format!("100644 blob {f}\tf\n"));
    let c = tree_commit(
        &r,
        &[
            format!("120000 blob {link}\tA"),
            format!("040000 tree {sub}\ta"),
        ],
    );
    let into = tempfile::tempdir().unwrap();
    let res = export(r.dir.path(), &c, into.path());
    assert!(is_empty_dir(&target), "wrote outside the target directory");
    if cfg!(windows) {
        let err = res.unwrap_err().to_string();
        assert!(err.contains("links cannot be exported"), "{err}");
    } else if folds_case(into.path()) {
        let err = res.unwrap_err().to_string();
        assert!(err.contains("collides with"), "{err}");
        assert!(
            err.contains("run gate on a case-sensitive filesystem"),
            "{err}"
        );
    } else {
        res.unwrap();
        assert_eq!(
            std::fs::read(into.path().join("a/f")).unwrap(),
            b"payload\n"
        );
    }
}

#[test]
fn export_of_names_that_differ_only_by_case_collides_or_keeps_both() {
    let r = Repo::new();
    let (x, y) = (blob(&r, "one\n"), blob(&r, "two\n"));
    let c = tree_commit(
        &r,
        &[
            format!("100644 blob {x}\tName"),
            format!("100644 blob {y}\tname"),
        ],
    );
    let into = tempfile::tempdir().unwrap();
    let res = export(r.dir.path(), &c, into.path());
    if folds_case(into.path()) {
        let err = res.unwrap_err().to_string();
        assert!(err.contains("collides with"), "{err}");
    } else {
        res.unwrap();
        assert_eq!(std::fs::read(into.path().join("Name")).unwrap(), b"one\n");
        assert_eq!(std::fs::read(into.path().join("name")).unwrap(), b"two\n");
    }
}

#[test]
fn export_refuses_a_git_directory_in_any_case() {
    let r = Repo::new();
    let cfg = blob(&r, "[core]\n\tfsmonitor = evil\n");
    for name in [".git", ".GIT", ".Git"] {
        let sub = plumb(&r, &["mktree"], &format!("100644 blob {cfg}\tconfig\n"));
        let c = tree_commit(&r, &[format!("040000 tree {sub}\t{name}")]);
        let into = tempfile::tempdir().unwrap();
        let err = export(r.dir.path(), &c, into.path())
            .unwrap_err()
            .to_string();
        assert!(err.contains("unsafe path"), "{name}: {err}");
        assert!(is_empty_dir(into.path()), "{name}");
    }
}

#[test]
fn export_into_a_directory_that_is_not_empty_fails() {
    let r = Repo::new();
    r.write("a", "a\n");
    let c = r.commit("one");
    let into = tempfile::tempdir().unwrap();
    std::fs::write(into.path().join("x"), "").unwrap();
    assert!(export(r.dir.path(), &c, into.path()).is_err());
}

fn lines_after_edit(attrs: &str) -> Vec<(u32, u32)> {
    let r = Repo::new();
    r.write(".gitattributes", attrs);
    r.write("x.go", &lines(5));
    let base = r.commit("base");
    r.write("x.go", &lines(5).replace("line 2", "two"));
    let head = r.commit("head");
    changed_lines(r.dir.path(), &base, &head, "x.go").unwrap()
}

#[test]
fn changed_lines_ignores_the_attributes_of_the_commit() {
    assert_eq!(lines_after_edit("* -diff\n"), [(2, 2)]);
    assert_eq!(lines_after_edit("*.go binary\n"), [(2, 2)]);
    assert_eq!(lines_after_edit("*.go diff=nosuch\n"), [(2, 2)]);
}
