//! What changed between two commits: files, lines, renames, a dirty working tree, the last commit
//! of a change, and a commit exported to a directory. Paths from git are untrusted bytes: they are
//! read with `-z` and never reach a shell.

use crate::tree::git;
use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// `git diff -M50%`: a file is a rename when at least this share of it is unchanged.
pub const RENAME_THRESHOLD: u8 = 50;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Status {
    Added,
    Modified,
    Deleted,
    Renamed,
    TypeChanged,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChangedFile {
    pub path: String,
    pub old_path: Option<String>,
    pub status: Status,
    /// `None` for an added file. `160000` is a submodule, `120000` a link.
    pub old_mode: Option<String>,
    /// `None` for a deleted file.
    pub new_mode: Option<String>,
}

fn escaped(s: &str) -> String {
    crate::report::text::escape(s).chars().take(200).collect()
}

fn refuse_option(rev: &str) -> Result<()> {
    if rev.starts_with('-') {
        bail!(
            "invalid revision {}: it starts with `-`; name a branch, tag or commit",
            escaped(rev)
        );
    }
    Ok(())
}

/// The full sha of the commit `rev` names. The error text is for the user; in a shallow clone it
/// says how to get the missing history.
pub fn resolve(repo: &Path, rev: &str) -> Result<String, String> {
    refuse_option(rev).map_err(|e| e.to_string())?;
    let spec = format!("{rev}^{{commit}}");
    match git(repo, &["rev-parse", "--verify", "-q", &spec]) {
        Ok(out) if !out.is_empty() => Ok(String::from_utf8_lossy(&out).trim().to_string()),
        _ => {
            let shallow = git(repo, &["rev-parse", "--is-shallow-repository"])
                .is_ok_and(|o| String::from_utf8_lossy(&o).trim() == "true");
            if shallow {
                return Err(format!(
                    "no commit {} in the repository; this clone is shallow: fetch the full history (fetch-depth: 0)",
                    escaped(rev)
                ));
            }
            Err(format!(
                "no commit {} in the repository; check the name with `git log --oneline`",
                escaped(rev)
            ))
        }
    }
}

fn sha_of(repo: &Path, rev: &str) -> Result<String> {
    resolve(repo, rev).map_err(anyhow::Error::msg)
}

/// `git diff --raw -z -M50%`: each changed path once, with both modes.
pub fn changed_files(repo: &Path, base: &str, head: &str) -> Result<Vec<ChangedFile>> {
    let (base, head) = (sha_of(repo, base)?, sha_of(repo, head)?);
    let rename = format!("-M{RENAME_THRESHOLD}%");
    let out = git(
        repo,
        &[
            "diff",
            "--raw",
            "-z",
            "--no-ext-diff",
            &rename,
            &base,
            &head,
        ],
    )?;
    parse_raw(&out)
}

/// `git diff` against the working tree, on a private copy of the index: `git diff` refreshes the
/// index it reads and writes it back, and `check` writes nothing in `.git`.
fn git_diff_private(repo: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let index = git(repo, &["rev-parse", "--git-path", "index"])?;
    let index = repo.join(String::from_utf8_lossy(&index).trim());
    let tmp = tempfile::tempdir().map_err(|e| {
        anyhow::anyhow!(
            "cannot create a temporary directory: {e}; check TMPDIR and the free disk space"
        )
    })?;
    let copy = tmp.path().join("index");
    if index.exists() {
        std::fs::copy(&index, &copy).map_err(|e| {
            anyhow::anyhow!("cannot copy the git index: {e}; check that you can read .git")
        })?;
    }
    let out = crate::tree::git_command(repo, args)
        .env("GIT_INDEX_FILE", &copy)
        .output()
        .map_err(crate::tree::no_git)?;
    if !out.status.success() {
        bail!(
            "git diff failed: {}; check that git works in this repository",
            escaped(String::from_utf8_lossy(&out.stderr).trim())
        );
    }
    Ok(out.stdout)
}

/// What `check` compares with the merge base: the working tree. Tracked paths come from
/// `git diff <base>`, untracked ones (ignored files not) count as added. Read only.
pub fn changed_files_worktree(repo: &Path, base: &str) -> Result<Vec<ChangedFile>> {
    let base = sha_of(repo, base)?;
    let rename = format!("-M{RENAME_THRESHOLD}%");
    let out = git_diff_private(
        repo,
        &["diff", "--raw", "-z", "--no-ext-diff", &rename, &base],
    )?;
    let mut files = parse_raw(&out)?;
    let others = git(repo, &["ls-files", "-z", "--others", "--exclude-standard"])?;
    for p in others.split(|&b| b == 0).filter(|f| !f.is_empty()) {
        files.push(ChangedFile {
            path: String::from_utf8_lossy(p).into_owned(),
            old_path: None,
            status: Status::Added,
            old_mode: None,
            new_mode: Some("100644".to_string()),
        });
    }
    Ok(files)
}

fn parse_raw(out: &[u8]) -> Result<Vec<ChangedFile>> {
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    let mode = |m: &str| (m != "000000").then(|| m.to_string());
    let mut fields = out.split(|&b| b == 0).filter(|f| !f.is_empty());
    let mut files = vec![];
    while let Some(meta) = fields.next() {
        // ":<old mode> <new mode> <old sha> <new sha> <status>"
        let meta = text(meta);
        let f: Vec<&str> = meta.trim_start_matches(':').split_whitespace().collect();
        let [old_mode, new_mode, _, _, status] = f[..] else {
            bail!("unreadable git diff output; this is a bug, report it as SECURITY.md says");
        };
        let mut next = || -> Result<String> {
            Ok(text(fields.next().context(
                "unreadable git diff output; this is a bug, report it as SECURITY.md says",
            )?))
        };
        let (status, path, old_path) = match status.chars().next() {
            Some('A') => (Status::Added, next()?, None),
            Some('M') => (Status::Modified, next()?, None),
            Some('D') => (Status::Deleted, next()?, None),
            Some('T') => (Status::TypeChanged, next()?, None),
            Some('R') => {
                let old = next()?;
                (Status::Renamed, next()?, Some(old))
            }
            _ => bail!(
                "unexpected git diff status {}; this is a bug, report it as SECURITY.md says",
                escaped(status)
            ),
        };
        files.push(ChangedFile {
            path,
            old_path,
            status,
            old_mode: mode(old_mode),
            new_mode: mode(new_mode),
        });
    }
    Ok(files)
}

/// The lines of `path` that the head changed, as inclusive ranges on the head side. A pure
/// deletion has none. A renamed file is compared with its old name.
pub fn changed_lines(repo: &Path, base: &str, head: &str, path: &str) -> Result<Vec<(u32, u32)>> {
    let (base, head) = (sha_of(repo, base)?, sha_of(repo, head)?);
    let old = changed_files(repo, &base, &head)?
        .into_iter()
        .find(|f| f.path == path)
        .and_then(|f| f.old_path);
    let rename = format!("-M{RENAME_THRESHOLD}%");
    let mut args = vec![
        "--literal-pathspecs",
        "diff",
        "-U0",
        "--text",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        &rename,
        &base,
        &head,
        "--",
        path,
    ];
    args.extend(old.as_deref());
    parse_hunks(&git(repo, &args)?)
}

/// `changed_lines` of the working tree against `base`, for `check`.
pub fn changed_lines_worktree(
    repo: &Path,
    base: &str,
    old: Option<&str>,
    path: &str,
) -> Result<Vec<(u32, u32)>> {
    let base = sha_of(repo, base)?;
    let rename = format!("-M{RENAME_THRESHOLD}%");
    let mut args = vec![
        "--literal-pathspecs",
        "diff",
        "-U0",
        "--text",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        &rename,
        &base,
        "--",
        path,
    ];
    args.extend(old);
    parse_hunks(&git_diff_private(repo, &args)?)
}

fn parse_hunks(out: &[u8]) -> Result<Vec<(u32, u32)>> {
    let mut ranges = vec![];
    for line in String::from_utf8_lossy(out).lines() {
        // "@@ -3,2 +3,2 @@": a content line always starts with +, - or a backslash.
        let Some(rest) = line.strip_prefix("@@ -") else {
            continue;
        };
        let Some(new) = rest.split(" +").nth(1).and_then(|s| s.split(' ').next()) else {
            continue;
        };
        let (start, count) = new.split_once(',').unwrap_or((new, "1"));
        let (Ok(start), Ok(count)) = (start.parse::<u32>(), count.parse::<u32>()) else {
            bail!("unreadable git diff hunk; this is a bug, report it as SECURITY.md says");
        };
        if count > 0 {
            ranges.push((start, start + count - 1));
        }
    }
    Ok(ranges)
}

/// Old path to new path of every rename.
pub fn renames(files: &[ChangedFile]) -> BTreeMap<String, String> {
    files
        .iter()
        .filter(|f| f.status == Status::Renamed)
        .filter_map(|f| Some((f.old_path.clone()?, f.path.clone())))
        .collect()
}

/// Paths with an uncommitted change, untracked files included and ignored files not. A rename
/// lists both names.
pub fn dirty_paths(repo: &Path) -> Result<Vec<String>> {
    let out = git(
        repo,
        &[
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=all",
            "--no-renames",
        ],
    )?;
    Ok(out
        .split(|&b| b == 0)
        .filter(|f| f.len() > 3)
        .map(|f| String::from_utf8_lossy(&f[3..]).into_owned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect())
}

/// The commit an approval must name: the head, or the head's second parent when the head is a
/// merge whose first parent is the base.
pub fn last_commit(repo: &Path, base: &str, head: &str) -> Result<String> {
    let (base, head) = (sha_of(repo, base)?, sha_of(repo, head)?);
    let out = git(repo, &["rev-list", "--parents", "-n", "1", &head])?;
    let line = String::from_utf8_lossy(&out);
    let parents: Vec<&str> = line.split_whitespace().skip(1).collect();
    Ok(match parents[..] {
        [first, second] if first == base => second.to_string(),
        _ => head,
    })
}

#[cfg(unix)]
fn os_path(bytes: &[u8]) -> std::path::PathBuf {
    use std::os::unix::ffi::OsStrExt;
    std::path::PathBuf::from(std::ffi::OsStr::from_bytes(bytes))
}

#[cfg(not(unix))]
fn os_path(bytes: &[u8]) -> std::path::PathBuf {
    std::path::PathBuf::from(String::from_utf8_lossy(bytes).into_owned())
}

#[cfg(unix)]
fn make_link(target: &[u8], at: &Path) -> Result<()> {
    Ok(std::os::unix::fs::symlink(os_path(target), at)?)
}

#[cfg(not(unix))]
fn make_link(_: &[u8], _: &Path) -> Result<()> {
    bail!("links cannot be exported on this system; run gate on Linux or macOS")
}

fn collision(rel: &Path, other: &Path) -> anyhow::Error {
    anyhow::anyhow!(
        "{} collides with {} on this filesystem; run gate on a case-sensitive filesystem, such as in a Linux CI job",
        escaped(&rel.to_string_lossy()),
        escaped(&other.to_string_lossy())
    )
}

/// Creates the directories above `rel` (and `rel` itself when `dir`), one at a time, looking at
/// each with `symlink_metadata`. A component that exists and is a link or not a directory is a
/// name that folds to another entry: nothing is ever written through it.
fn make_parents(into: &Path, rel: &Path, dir: bool) -> Result<()> {
    let n = rel.components().count().saturating_sub(usize::from(!dir));
    match crate::tree::first_non_dir(into, rel, n, |at: &Path| std::fs::create_dir(at))? {
        Some((shown, _)) => Err(collision(rel, &shown)),
        None => Ok(()),
    }
}

/// The name already on disk that `rel` folded into, for the error text.
fn existing_twin(into: &Path, rel: &Path) -> std::path::PathBuf {
    let (Some(parent), Some(name)) = (rel.parent(), rel.file_name()) else {
        return rel.to_path_buf();
    };
    let want = name.to_string_lossy().to_lowercase();
    std::fs::read_dir(into.join(parent))
        .ok()
        .and_then(|d| {
            d.flatten()
                .find(|e| e.file_name().to_string_lossy().to_lowercase() == want)
        })
        .map_or_else(|| rel.to_path_buf(), |e| parent.join(e.file_name()))
}

fn write_new(into: &Path, rel: &Path, dest: &Path, blob: &[u8], executable: bool) -> Result<()> {
    use std::io::Write;
    let mut open = std::fs::OpenOptions::new();
    open.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open.mode(if executable { 0o755 } else { 0o644 });
    }
    let _ = executable;
    let mut file = open.open(dest).map_err(|e| match e.kind() {
        std::io::ErrorKind::AlreadyExists => collision(rel, &existing_twin(into, rel)),
        _ => e.into(),
    })?;
    file.write_all(blob)?;
    #[cfg(unix)]
    {
        // The umask may have cleared bits: set the mode on the open file, not on the path.
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(if executable {
            0o755
        } else {
            0o644
        }))?;
    }
    Ok(())
}

/// Writes the files of `commit` (not the working tree) into the empty directory `into`: exactly
/// the blobs the scan reads, with no attributes, filters or text conversion. Modes 100644 and
/// 100755 are files, 120000 is a link, 160000 (a submodule) is an empty directory. Nothing is
/// written through a link or outside `into`, whatever the filesystem does with case or Unicode:
/// a name that collides with an earlier entry is an error.
pub fn export(repo: &Path, commit: &str, into: &Path) -> Result<()> {
    refuse_option(commit)?;
    let sha = sha_of(repo, commit)?;
    let shown = crate::report::text::shown_path(into);
    std::fs::create_dir_all(into).map_err(|e| {
        anyhow::anyhow!("cannot create {shown}: {e}; check that you can write there")
    })?;
    if std::fs::read_dir(into)?.next().is_some() {
        bail!("{shown} is not empty; this is a bug, report it as SECURITY.md says");
    }
    let listing = git(repo, &["ls-tree", "-r", "-z", &sha])?;
    for rec in listing.split(|&b| b == 0).filter(|r| !r.is_empty()) {
        // "<mode> <type> <oid>\t<path>"
        let tab = rec.iter().position(|&b| b == b'\t').context(
            "unreadable git ls-tree output; this is a bug, report it as SECURITY.md says",
        )?;
        let head = String::from_utf8_lossy(&rec[..tab]).into_owned();
        let [mode, _, oid] = head.split(' ').collect::<Vec<_>>()[..] else {
            bail!("unreadable git ls-tree output; this is a bug, report it as SECURITY.md says");
        };
        let raw = &rec[tab + 1..];
        let unsafe_part =
            |c: &[u8]| c.is_empty() || c == b"." || c == b".." || c.eq_ignore_ascii_case(b".git");
        if raw.split(|&b| b == b'/').any(unsafe_part) {
            bail!(
                "unsafe path in the commit: {}; rename it in the repository",
                escaped(&String::from_utf8_lossy(raw))
            );
        }
        let rel = os_path(raw);
        let dest = into.join(&rel);
        if mode == "160000" {
            make_parents(into, &rel, true)?;
            continue;
        }
        make_parents(into, &rel, false)?;
        let blob = git(repo, &["cat-file", "blob", oid])?;
        match mode {
            "100644" | "100755" => write_new(into, &rel, &dest, &blob, mode == "100755")?,
            "120000" => {
                make_link(&blob, &dest).map_err(|e| match e.downcast_ref::<std::io::Error>() {
                    Some(io) if io.kind() == std::io::ErrorKind::AlreadyExists => {
                        collision(&rel, &existing_twin(into, &rel))
                    }
                    _ => e,
                })?
            }
            _ => bail!(
                "unexpected mode {} in the commit; this is a bug, report it as SECURITY.md says",
                escaped(mode)
            ),
        }
    }
    Ok(())
}
