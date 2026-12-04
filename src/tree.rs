//! One way to read the files of a scanned tree: a plain directory, a git
//! working tree, or a git commit. Every path is resolved inside the root.

use anyhow::{Context, Result, bail};
use std::collections::HashMap;
use std::io::{Error, ErrorKind};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Looks at the first `n` components of `rel` under `root` one at a time with `symlink_metadata`,
/// so no link is ever followed. Returns the first that exists and is not a real directory (a link,
/// a file), as the part of `rel` up to it with its type. `missing` handles a component that does
/// not exist: create it, or return an error.
pub(crate) fn first_non_dir(
    root: &Path,
    rel: &Path,
    n: usize,
    mut missing: impl FnMut(&Path) -> std::io::Result<()>,
) -> std::io::Result<Option<(PathBuf, std::fs::FileType)>> {
    let parts: Vec<_> = rel.components().take(n).collect();
    let mut at = root.to_path_buf();
    for (i, part) in parts.iter().enumerate() {
        at.push(part);
        match std::fs::symlink_metadata(&at) {
            Ok(m) if m.file_type().is_dir() => {}
            Ok(m) => return Ok(Some((parts[..=i].iter().collect(), m.file_type()))),
            Err(e) if e.kind() == ErrorKind::NotFound => missing(&at)?,
            Err(e) => return Err(e),
        }
    }
    Ok(None)
}

pub const SIZE_CAP: u64 = 1_048_576;
/// A link target is a path; a longer link blob in a commit is not read.
const LINK_CAP: u64 = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    LinkInside,
    LinkOutside,
    Submodule,
    /// Listed but not assessable: odd file name, special file, unreadable metadata.
    Unreadable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Relative to the root, '/' separated.
    pub path: String,
    pub kind: EntryKind,
    pub size: u64,
}

pub trait Tree {
    fn entries(&self) -> &[Entry];
    /// Fails for `LinkOutside`, `Submodule` and paths that are not entries.
    fn read(&self, path: &str) -> std::io::Result<Vec<u8>>;
    fn is_git(&self) -> bool;
}

/// A tree with one file's bytes replaced. Nothing touches the disk.
pub struct Overlay<'a> {
    inner: &'a dyn Tree,
    path: String,
    bytes: Vec<u8>,
    entries: Vec<Entry>,
}

pub fn overlay<'a>(inner: &'a dyn Tree, path: &str, bytes: Vec<u8>) -> Overlay<'a> {
    let mut entries = inner.entries().to_vec();
    if let Some(e) = entries.iter_mut().find(|e| e.path == path) {
        e.size = bytes.len() as u64;
    }
    Overlay {
        inner,
        path: path.to_string(),
        bytes,
        entries,
    }
}

impl Tree for Overlay<'_> {
    fn entries(&self) -> &[Entry] {
        &self.entries
    }

    fn read(&self, path: &str) -> std::io::Result<Vec<u8>> {
        if path == self.path {
            return Ok(self.bytes.clone());
        }
        self.inner.read(path)
    }

    fn is_git(&self) -> bool {
        self.inner.is_git()
    }
}

/// A binary file has a NUL byte in its first 8,000 bytes.
pub fn is_binary(bytes: &[u8]) -> bool {
    bytes.iter().take(8000).any(|&b| b == 0)
}

enum Source {
    /// `root` is canonical.
    Dir { root: PathBuf },
    /// `blobs` maps an entry path to the blob to read (a link maps to its target's blob).
    Commit {
        repo: PathBuf,
        blobs: HashMap<String, String>,
    },
}

struct Snapshot {
    entries: Vec<Entry>,
    source: Source,
    git: bool,
}

impl Snapshot {
    fn find(&self, path: &str) -> Option<&Entry> {
        let i = self
            .entries
            .binary_search_by(|e| e.path.as_str().cmp(path))
            .ok()?;
        Some(&self.entries[i])
    }
}

impl Tree for Snapshot {
    fn entries(&self) -> &[Entry] {
        &self.entries
    }

    fn is_git(&self) -> bool {
        self.git
    }

    fn read(&self, path: &str) -> std::io::Result<Vec<u8>> {
        let entry = self
            .find(path)
            .ok_or_else(|| Error::new(ErrorKind::NotFound, "not an entry of this tree"))?;
        match entry.kind {
            EntryKind::Unreadable => {
                let why = if path.contains('\u{FFFD}') {
                    "name is not valid UTF-8".to_string()
                } else if let Source::Dir { root } = &self.source {
                    match std::fs::symlink_metadata(root.join(path)) {
                        Ok(m) if m.is_dir() => "directory: its files cannot be listed".to_string(),
                        Ok(_) => "not a regular file (special file or directory)".to_string(),
                        Err(e) => format!("cannot read metadata: {e}"),
                    }
                } else {
                    "not a readable file".to_string()
                };
                return Err(Error::new(ErrorKind::InvalidInput, why));
            }
            EntryKind::LinkOutside | EntryKind::Submodule => {
                return Err(Error::new(
                    ErrorKind::PermissionDenied,
                    "entry cannot be read",
                ));
            }
            EntryKind::File | EntryKind::LinkInside => {}
        }
        match &self.source {
            Source::Dir { root } => {
                // Resolve again at read time: a link must still point inside the root.
                let real = std::fs::canonicalize(root.join(path))?;
                if !real.starts_with(root) {
                    return Err(Error::new(
                        ErrorKind::PermissionDenied,
                        "link leaves the root",
                    ));
                }
                if !std::fs::metadata(&real)?.is_file() {
                    return Err(Error::new(ErrorKind::InvalidInput, "not a regular file"));
                }
                std::fs::read(real)
            }
            Source::Commit { repo, blobs } => {
                let oid = blobs
                    .get(path)
                    .ok_or_else(|| Error::new(ErrorKind::NotFound, "link target is not a file"))?;
                git(repo, &["cat-file", "blob", oid]).map_err(Error::other)
            }
        }
    }
}

/// Files under a directory, read from disk only when asked. It lists only the control files (the
/// direct children of `.pqc-anything/` and `.pqc-anything/rules/` that are not directories) and
/// never runs git, so it sees git-ignored files and costs nothing in a large directory. `probe`
/// uses it.
pub struct OnDemand {
    /// Canonical.
    root: PathBuf,
    entries: Vec<Entry>,
}

/// The non-directory children of `root/dir`, as entries. A missing directory lists nothing.
/// Links are listed too, so that `read` refuses one that leaves the root instead of skipping it.
fn control_children(root: &Path, dir: &str) -> Result<Vec<Entry>> {
    let rd = match std::fs::read_dir(root.join(dir)) {
        Ok(rd) => rd,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => bail!("cannot list {dir}: {e}; check that you can read the directory"),
    };
    let mut out = Vec::new();
    for e in rd {
        let e = e.map_err(|e| {
            anyhow::anyhow!("cannot list {dir}: {e}; check that you can read the directory")
        })?;
        if e.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        // A link is marked as one: `load_control` refuses a control file that is a link.
        let link = e.file_type().is_ok_and(|t| t.is_symlink());
        out.push(Entry {
            path: format!("{dir}/{}", e.file_name().to_string_lossy()),
            kind: if link {
                EntryKind::LinkInside
            } else {
                EntryKind::File
            },
            // Not followed: a link's target is checked by `read`, which also caps the size.
            size: e.metadata().map_or(0, |m| m.len()),
        });
    }
    Ok(out)
}

/// An `OnDemand` tree rooted at `root`.
pub fn open_on_demand(root: &Path) -> Result<Box<dyn Tree>> {
    let root = open_root(root)?;
    let mut entries = control_children(&root, ".pqc-anything")?;
    // `read_dir` follows a linked control directory; list the link so the loader refuses it.
    if std::fs::symlink_metadata(root.join(".pqc-anything")).is_ok_and(|m| m.is_symlink()) {
        entries.push(Entry {
            path: ".pqc-anything".to_string(),
            kind: EntryKind::LinkInside,
            size: 0,
        });
    }
    entries.extend(control_children(&root, ".pqc-anything/rules")?);
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(Box::new(OnDemand { root, entries }))
}

impl Tree for OnDemand {
    /// The control files only.
    fn entries(&self) -> &[Entry] {
        &self.entries
    }

    fn is_git(&self) -> bool {
        false
    }

    /// `path` is relative, with plain names only: no `/` at the start, no `.` or `..`.
    /// The file, links resolved, must lie inside the root and be at most `SIZE_CAP` bytes.
    fn read(&self, path: &str) -> std::io::Result<Vec<u8>> {
        use std::io::Read;
        use std::path::Component;
        let plain = Path::new(path)
            .components()
            .all(|c| matches!(c, Component::Normal(_)));
        if path.is_empty() || !plain {
            return Err(Error::new(
                ErrorKind::PermissionDenied,
                "must be a relative path inside the directory, without . or ..",
            ));
        }
        let real = std::fs::canonicalize(self.root.join(path))?;
        if !real.starts_with(&self.root) {
            return Err(Error::new(
                ErrorKind::PermissionDenied,
                "link leaves the root",
            ));
        }
        let file = std::fs::File::open(&real)?;
        if !file.metadata()?.is_file() {
            return Err(Error::new(ErrorKind::InvalidInput, "not a regular file"));
        }
        let mut bytes = Vec::new();
        file.take(SIZE_CAP + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > SIZE_CAP {
            return Err(Error::new(
                ErrorKind::FileTooLarge,
                "larger than the 1 MiB size cap: not read",
            ));
        }
        Ok(bytes)
    }
}

/// The start of the error when git cannot be started; `open_dir` matches it.
const NO_GIT: &str = "cannot run git";

pub(crate) fn no_git(e: impl std::fmt::Display) -> anyhow::Error {
    anyhow::anyhow!("{NO_GIT}: {e}; install git and put it on PATH")
}

/// Runs git without a shell and returns stdout. See `git_run`.
pub(crate) fn git(dir: &Path, args: &[&str]) -> Result<Vec<u8>> {
    Ok(git_run(dir, args, &[])?.stdout)
}

/// Runs git without a shell, with `input` on stdin. Settings inside the scanned repository must
/// not run commands, and the caller's `GIT_*` variables must not point git at another repository.
/// The C locale keeps git's messages in English: `open_dir` matches some of them.
fn git_run(dir: &Path, args: &[&str], input: &[u8]) -> Result<std::process::Output> {
    let mut cmd = git_command(dir, args);
    let out = if input.is_empty() {
        cmd.output().map_err(no_git)?
    } else {
        git_with_input(cmd, input)?
    };
    git_output(out, args)
}

/// The hardened git command of `git_run`, not yet started.
pub(crate) fn git_command(dir: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new("git");
    cmd.arg("-C")
        .arg(dir)
        .args(["-c", "core.fsmonitor=false"])
        .args(args)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("LC_ALL", "C")
        .env_remove("LANGUAGE");
    for v in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_COMMON_DIR",
        "GIT_NAMESPACE",
        "GIT_PREFIX",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
    ] {
        cmd.env_remove(v);
    }
    cmd
}

fn git_with_input(mut cmd: Command, input: &[u8]) -> Result<std::process::Output> {
    cmd.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().map_err(no_git)?;
    let mut stdin = child.stdin.take().ok_or_else(|| {
        anyhow::anyhow!(
            "git has no pipe to its input; this is a bug, report it as SECURITY.md says"
        )
    })?;
    let input = input.to_vec();
    // Written from a thread: git answers while it reads, and a full pipe would block both.
    let writer = std::thread::spawn(move || std::io::Write::write_all(&mut stdin, &input));
    let out = child.wait_with_output().map_err(no_git)?;
    let written = writer.join().map_err(|_| {
        anyhow::anyhow!("git input writer failed; this is a bug, report it as SECURITY.md says")
    })?;
    // When git failed, its own message says why; a broken pipe would not.
    if out.status.success() {
        written?;
    }
    Ok(out)
}

/// `out` when git succeeded, else an error with git's message: one line, bounded, escaped,
/// because the message can quote text from the repository.
pub(crate) fn git_output(out: std::process::Output, args: &[&str]) -> Result<std::process::Output> {
    if !out.status.success() {
        let why = String::from_utf8_lossy(&out.stderr);
        let why: String = crate::report::text::escape(why.trim())
            .chars()
            .take(200)
            .collect();
        bail!(
            "git {} failed: {why}; check the repository and the names given to git",
            args.first().copied().unwrap_or("")
        );
    }
    Ok(out)
}

fn nul_fields(bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    bytes.split(|&b| b == 0).filter(|s| !s.is_empty())
}

enum Class {
    Normal,
    Submodule,
    BadName,
}

/// The canonical path of the directory `root`, or the error that names it.
fn open_root(root: &Path) -> Result<PathBuf> {
    let shown = crate::report::text::shown_path(root);
    let canonical = std::fs::canonicalize(root)
        .map_err(|e| anyhow::anyhow!("cannot open {shown}: {e}; check the path"))?;
    if !canonical.is_dir() {
        bail!("{shown} is not a directory; give the path of a directory");
    }
    Ok(canonical)
}

pub fn open_dir(root: &Path) -> Result<Box<dyn Tree>> {
    let root = open_root(root)?;
    let mut git_tree = match git(&root, &["rev-parse", "--is-inside-work-tree"]) {
        Ok(o) => o.starts_with(b"true"),
        // Only "no repository" and "no git" mean a plain directory.
        Err(e)
            if e.to_string().contains("not a git repository") || e.to_string().contains(NO_GIT) =>
        {
            false
        }
        Err(e) => return Err(e),
    };
    let (mut tracked, mut prefix) = (Vec::new(), String::new());
    if git_tree {
        tracked = git(&root, &["ls-files", "-z", "-s"])?;
        let p = git(&root, &["rev-parse", "--show-prefix"])?;
        prefix = String::from_utf8_lossy(p.trim_ascii()).into_owned();
        // Inside an outer work tree with no tracked file, the outer ignore rules may drop the
        // whole directory: walk it plainly instead, so its files are not lost without a word.
        git_tree = !(tracked.is_empty() && !prefix.is_empty());
    }
    let mut paths: Vec<(String, Class)> = Vec::new();
    if git_tree {
        for rec in nul_fields(&tracked) {
            // "<mode> <oid> <stage>\t<path>"
            let Some(tab) = rec.iter().position(|&b| b == b'\t') else {
                continue;
            };
            let class = match std::str::from_utf8(&rec[tab + 1..]) {
                Ok(_) if rec.starts_with(b"160000") => Class::Submodule,
                Ok(_) => Class::Normal,
                Err(_) => Class::BadName,
            };
            paths.push((String::from_utf8_lossy(&rec[tab + 1..]).into_owned(), class));
        }
        let others = git_run(
            &root,
            &["ls-files", "-z", "--others", "--exclude-standard"],
            &[],
        )?;
        // git skips a directory it cannot open with a warning and still succeeds.
        // The path is relative to the repository top, quoted as is.
        for l in String::from_utf8_lossy(&others.stderr).lines() {
            if let Some(rest) = l.strip_prefix("warning: could not open directory '")
                && let Some((dir, _)) = rest.rsplit_once("': ")
            {
                let dir = dir.trim_end_matches('/');
                let dir = dir.strip_prefix(prefix.as_str()).unwrap_or(dir);
                paths.push((dir.to_string(), Class::Normal));
            }
        }
        for rec in nul_fields(&others.stdout) {
            let path = String::from_utf8_lossy(rec).into_owned();
            let class = if std::str::from_utf8(rec).is_err() {
                Class::BadName
            } else if let Some(dir) = path.strip_suffix('/') {
                // An untracked nested repository is printed as "dir/".
                paths.push((dir.to_string(), Class::Submodule));
                continue;
            } else {
                Class::Normal
            };
            paths.push((path, class));
        }
    } else {
        // A `.git` directory is a repository's store, not files of the tree.
        let walk = walkdir::WalkDir::new(&root).into_iter();
        for item in walk.filter_entry(|e| !(e.file_type().is_dir() && e.file_name() == ".git")) {
            let item = match item {
                Ok(i) => i,
                Err(e) => {
                    // An unreadable directory below the root is one entry; the walk goes on.
                    let Some(p) = e.path().filter(|p| *p != root) else {
                        return Err(e.into());
                    };
                    let rel = p.strip_prefix(&root)?.to_string_lossy();
                    let rel = rel.replace(std::path::MAIN_SEPARATOR, "/");
                    paths.push((rel, Class::Normal));
                    continue;
                }
            };
            if item.file_type().is_dir() {
                continue;
            }
            let rel = item.path().strip_prefix(&root)?;
            match rel.to_str() {
                Some(r) => paths.push((r.replace(std::path::MAIN_SEPARATOR, "/"), Class::Normal)),
                None => paths.push((
                    rel.to_string_lossy()
                        .replace(std::path::MAIN_SEPARATOR, "/"),
                    Class::BadName,
                )),
            }
        }
    }
    let mut entries = Vec::new();
    for (path, class) in paths {
        let simple = |kind| Entry {
            path: path.clone(),
            kind,
            size: 0,
        };
        match class {
            Class::Submodule => {
                entries.push(simple(EntryKind::Submodule));
                continue;
            }
            Class::BadName => {
                entries.push(simple(EntryKind::Unreadable));
                continue;
            }
            Class::Normal => {}
        }
        let full = root.join(&path);
        let meta = match std::fs::symlink_metadata(&full) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => continue, // tracked but deleted
            Err(_) => {
                entries.push(simple(EntryKind::Unreadable));
                continue;
            }
        };
        if meta.is_symlink() {
            match std::fs::canonicalize(&full) {
                Ok(real) if real.starts_with(&root) => {
                    let size = std::fs::metadata(&real).map_or(0, |m| m.len());
                    entries.push(Entry {
                        path,
                        kind: EntryKind::LinkInside,
                        size,
                    });
                }
                _ => entries.push(simple(EntryKind::LinkOutside)),
            }
        } else if meta.is_file() {
            entries.push(Entry {
                path,
                kind: EntryKind::File,
                size: meta.len(),
            });
        } else {
            entries.push(simple(EntryKind::Unreadable));
        }
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    entries.dedup_by(|a, b| a.path == b.path);
    Ok(Box::new(Snapshot {
        entries,
        source: Source::Dir { root },
        git: git_tree,
    }))
}

/// Resolves a link target against the link's directory without touching a disk.
/// None when it is absolute or leaves the root.
fn resolve_lexical(link_path: &str, target: &str) -> Option<String> {
    if target.starts_with('/') {
        return None;
    }
    let mut parts: Vec<&str> = link_path.split('/').collect();
    parts.pop();
    for c in target.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            c => parts.push(c),
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

/// The top of the work tree that holds `dir`. `gate` and `check` work from it, so that a path
/// means the same in every scan and every `git diff`, wherever the command runs.
pub fn repo_root(dir: &Path) -> Result<PathBuf> {
    let not_inside = || {
        anyhow::anyhow!(
            "{} is not inside a git work tree; run this command in the repository",
            crate::report::text::shown_path(dir)
        )
    };
    let out = git(dir, &["rev-parse", "--show-toplevel"]).map_err(|_| not_inside())?;
    let root = String::from_utf8_lossy(&out)
        .trim_end_matches('\n')
        .to_string();
    if root.is_empty() {
        return Err(not_inside());
    }
    Ok(PathBuf::from(root))
}

/// The target of refs/remotes/origin/HEAD; else "main"; else "master", if that ref exists.
pub fn default_branch(repo: &Path) -> Result<String> {
    if let Ok(out) = git(
        repo,
        &["symbolic-ref", "-q", "--short", "refs/remotes/origin/HEAD"],
    ) {
        let name = String::from_utf8_lossy(&out).trim().to_string();
        if !name.is_empty() {
            return Ok(name);
        }
    }
    for name in ["main", "master"] {
        let r = format!("refs/heads/{name}");
        if git(repo, &["rev-parse", "-q", "--verify", &r]).is_ok() {
            return Ok(name.to_string());
        }
    }
    bail!(
        "no default branch in {}: no origin/HEAD, main or master; run `git remote set-head origin --auto`, or create a branch main",
        crate::report::text::shown_path(repo)
    )
}

/// A read error of a `Tree`, with what to do. A scan shows the bare text as a reason; config, fix
/// and gate show it as an error.
pub(crate) fn read_error(e: &std::io::Error) -> String {
    let advice = match e.kind() {
        ErrorKind::FileTooLarge => "make the file smaller than 1 MiB",
        ErrorKind::InvalidData => "save it as UTF-8 text",
        ErrorKind::InvalidInput => "make it a regular file with a UTF-8 name",
        ErrorKind::PermissionDenied if e.raw_os_error().is_none() => {
            "make it a regular file inside the directory"
        }
        _ => "check that you can read it",
    };
    format!("{e}; {advice}")
}

/// The commit id of the best common ancestor of `a` and `b`.
pub fn merge_base(repo: &Path, a: &str, b: &str) -> Result<String> {
    if a.starts_with('-') || b.starts_with('-') {
        bail!("invalid revision: it starts with `-`; name a branch, tag or commit");
    }
    let out = git(repo, &["merge-base", a, b])?;
    let sha = String::from_utf8_lossy(&out).trim().to_string();
    if sha.is_empty() {
        bail!(
            "no merge base of {} and {}; if this clone is shallow, fetch the full history (fetch-depth: 0)",
            crate::report::text::escape(a),
            crate::report::text::escape(b)
        );
    }
    Ok(sha)
}

pub fn open_commit(repo: &Path, rev: &str) -> Result<Box<dyn Tree>> {
    if rev.starts_with('-') {
        bail!(
            "invalid revision {}: it starts with `-`; name a branch, tag or commit",
            crate::report::text::escape(rev)
        );
    }
    let spec = format!("{rev}^{{commit}}");
    let named = format!(
        "{} in {}",
        crate::report::text::escape(rev),
        crate::report::text::shown_path(repo)
    );
    let out = git(repo, &["rev-parse", "--verify", &spec])
        .with_context(|| format!("no commit {named}"))?; // error-advice: inner
    let sha = String::from_utf8_lossy(&out).trim().to_string();
    if sha.is_empty() {
        bail!("no commit {named}; check the name with `git log --oneline`");
    }
    let listing = git(repo, &["ls-tree", "-r", "-z", "-l", &sha])?;

    #[derive(PartialEq)]
    enum RawKind {
        Unreadable,
        Submodule,
        Link,
        File,
    }
    struct Raw {
        path: String,
        oid: String,
        kind: RawKind,
        size: u64,
    }
    let mut raw: HashMap<String, Raw> = HashMap::new();
    for rec in nul_fields(&listing) {
        // "<mode> <type> <oid> <size>\t<path>", size is "-" for a submodule
        let Some(tab) = rec.iter().position(|&b| b == b'\t') else {
            continue;
        };
        let path = String::from_utf8_lossy(&rec[tab + 1..]);
        let bad_name = std::str::from_utf8(&rec[tab + 1..]).is_err();
        let head = String::from_utf8_lossy(&rec[..tab]).into_owned();
        let f: Vec<&str> = head.split_whitespace().collect();
        if f.len() < 4 {
            continue;
        }
        let size = f[3].parse().unwrap_or(0);
        let kind = match (f[0], f[1]) {
            _ if bad_name => RawKind::Unreadable,
            ("160000", _) => RawKind::Submodule,
            ("120000", _) if size > LINK_CAP => RawKind::Unreadable,
            ("120000", _) => RawKind::Link,
            (_, "blob") => RawKind::File,
            _ => continue,
        };
        raw.insert(
            path.to_string(),
            Raw {
                path: path.to_string(),
                oid: f[2].to_string(),
                kind,
                size,
            },
        );
    }

    // Every link target in one git process: "<oid> <type> <size>\n<bytes>\n" per object.
    let input: String = raw
        .values()
        .filter(|r| r.kind == RawKind::Link)
        .map(|r| format!("{}\n", r.oid))
        .collect();
    let batch = git_run(repo, &["cat-file", "--batch"], input.as_bytes())?.stdout;
    let mut targets: HashMap<String, String> = HashMap::new();
    let mut rest = batch.as_slice();
    while let Some(nl) = rest.iter().position(|&b| b == b'\n') {
        let head = String::from_utf8_lossy(&rest[..nl]).into_owned();
        rest = &rest[nl + 1..];
        let [oid, _, size] = head.split(' ').collect::<Vec<_>>()[..] else {
            continue; // "<oid> missing"
        };
        let Some(body) = size.parse().ok().and_then(|n: usize| rest.get(..n)) else {
            break;
        };
        if let Ok(t) = std::str::from_utf8(body) {
            targets.insert(oid.to_string(), t.to_string());
        }
        rest = rest.get(body.len() + 1..).unwrap_or_default();
    }

    let mut entries = Vec::new();
    let mut blobs = HashMap::new();
    for r in raw.values() {
        let mut entry = Entry {
            path: r.path.clone(),
            kind: EntryKind::File,
            size: r.size,
        };
        match r.kind {
            RawKind::Unreadable => {
                entry = Entry {
                    kind: EntryKind::Unreadable,
                    size: 0,
                    ..entry
                }
            }
            RawKind::Submodule => {
                entry = Entry {
                    kind: EntryKind::Submodule,
                    size: 0,
                    ..entry
                }
            }
            RawKind::File => {
                blobs.insert(r.path.clone(), r.oid.clone());
            }
            RawKind::Link => {
                // Follow a chain of links to a file, still lexically and inside the root.
                // A cycle or a chain longer than 40 links never leaves the root: it stays inside.
                entry.kind = EntryKind::LinkInside;
                entry.size = 0;
                let mut cur = r;
                for _ in 0..40 {
                    let Some(next) = targets
                        .get(&cur.oid)
                        .and_then(|t| resolve_lexical(&cur.path, t))
                    else {
                        entry.kind = EntryKind::LinkOutside;
                        break;
                    };
                    match raw.get(&next) {
                        Some(n) if n.kind == RawKind::Link => cur = n,
                        Some(n) if n.kind == RawKind::File => {
                            entry.size = n.size;
                            blobs.insert(r.path.clone(), n.oid.clone());
                            break;
                        }
                        _ => break, // inside the root, but not a readable file
                    }
                }
            }
        }
        entries.push(entry);
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(Box::new(Snapshot {
        entries,
        source: Source::Commit {
            repo: repo.to_path_buf(),
            blobs,
        },
        git: true,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn a_read_error_gets_advice_for_its_cause() {
        let mut text = String::new();
        let not_utf8 = std::io::Read::read_to_string(&mut &b"\xff\xfe"[..], &mut text).unwrap_err();
        assert!(read_error(&not_utf8).ends_with("; save it as UTF-8 text"));
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("big"), vec![b'a'; SIZE_CAP as usize + 1]).unwrap();
        let big = open_on_demand(dir.path()).unwrap().read("big").unwrap_err();
        assert!(
            read_error(&big).ends_with("; make the file smaller than 1 MiB"),
            "{big}"
        );
    }

    fn git_in(dir: &Path, args: &[&str]) {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@example.invalid",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn commit_all(dir: &Path, msg: &str) {
        git_in(dir, &["add", "-A"]);
        git_in(dir, &["commit", "-m", msg]);
    }

    #[test]
    fn overlay_replaces_one_file_and_nothing_on_disk() {
        let td = tempfile::tempdir().unwrap();
        fs::create_dir(td.path().join("d")).unwrap();
        fs::write(td.path().join("d/a.conf"), "old").unwrap();
        fs::write(td.path().join("b.txt"), "keep").unwrap();
        let inner = open_dir(td.path()).unwrap();
        let o = overlay(&*inner, "d/a.conf", b"new bytes".to_vec());
        assert_eq!(o.read("d/a.conf").unwrap(), b"new bytes");
        assert_eq!(o.read("b.txt").unwrap(), b"keep");
        let size = |t: &dyn Tree, p: &str| t.entries().iter().find(|e| e.path == p).unwrap().size;
        assert_eq!(size(&o, "d/a.conf"), 9);
        assert_eq!(size(&o, "b.txt"), 4);
        assert_eq!(size(&*inner, "d/a.conf"), 3);
        assert_eq!(o.entries().len(), inner.entries().len());
        assert_eq!(o.is_git(), inner.is_git());
        assert!(o.read("missing").is_err());
        assert_eq!(fs::read(td.path().join("d/a.conf")).unwrap(), b"old");
    }

    fn init() -> tempfile::TempDir {
        let td = tempfile::tempdir().unwrap();
        git_in(td.path(), &["init"]);
        td
    }

    fn kind_of(t: &dyn Tree, path: &str) -> EntryKind {
        t.entries()
            .iter()
            .find(|e| e.path == path)
            .unwrap_or_else(|| panic!("{path} missing"))
            .kind
    }

    fn paths(t: &dyn Tree) -> Vec<&str> {
        t.entries().iter().map(|e| e.path.as_str()).collect()
    }

    #[test]
    fn plain_directory_lists_relative_paths() {
        let td = tempfile::tempdir().unwrap();
        fs::create_dir(td.path().join("a")).unwrap();
        fs::write(td.path().join("a/b.txt"), "x").unwrap();
        let t = open_dir(td.path()).unwrap();
        assert_eq!(
            t.entries(),
            &[Entry {
                path: "a/b.txt".into(),
                kind: EntryKind::File,
                size: 1
            }]
        );
        assert!(!t.is_git());
        assert_eq!(t.read("a/b.txt").unwrap(), b"x");
    }

    #[test]
    fn gitignore_cannot_hide_a_tracked_file() {
        let td = init();
        let p = td.path();
        fs::write(p.join(".gitignore"), "*.log\n").unwrap();
        fs::write(p.join("tracked.log"), "t").unwrap();
        git_in(p, &["add", "-f", "tracked.log", ".gitignore"]);
        git_in(p, &["commit", "-m", "init"]);
        fs::write(p.join("untracked.log"), "u").unwrap();
        fs::write(p.join("fresh.txt"), "f").unwrap();
        let t = open_dir(p).unwrap();
        assert!(t.is_git());
        let got = paths(t.as_ref());
        assert!(got.contains(&"tracked.log"));
        assert!(!got.contains(&"untracked.log"));
        assert!(got.contains(&"fresh.txt"));
    }

    #[test]
    fn commit_tree_reads_the_committed_bytes() {
        let td = init();
        let p = td.path();
        fs::write(p.join("f.txt"), "v1").unwrap();
        commit_all(p, "v1");
        fs::write(p.join("f.txt"), "v2").unwrap();
        let c = open_commit(p, "HEAD").unwrap();
        assert!(c.is_git());
        assert_eq!(c.read("f.txt").unwrap(), b"v1");
        assert_eq!(c.entries()[0].size, 2);
        assert_eq!(open_dir(p).unwrap().read("f.txt").unwrap(), b"v2");
        assert!(c.read("nope.txt").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn link_inside_is_followed_link_outside_is_not() {
        use std::os::unix::fs::symlink;
        let td = tempfile::tempdir().unwrap();
        let root = td.path().join("root");
        fs::create_dir_all(root.join("d")).unwrap();
        fs::write(root.join("real.txt"), "real").unwrap();
        fs::write(td.path().join("secret.txt"), "secret").unwrap();
        symlink("real.txt", root.join("in.txt")).unwrap();
        symlink("../real.txt", root.join("d/up.txt")).unwrap();
        symlink("../secret.txt", root.join("out.txt")).unwrap();
        symlink("../../etc/passwd", root.join("d/etc.txt")).unwrap();
        symlink(td.path().join("secret.txt"), root.join("abs.txt")).unwrap();

        let check = |t: &dyn Tree| {
            assert_eq!(kind_of(t, "in.txt"), EntryKind::LinkInside);
            assert_eq!(kind_of(t, "d/up.txt"), EntryKind::LinkInside);
            assert_eq!(kind_of(t, "out.txt"), EntryKind::LinkOutside);
            assert_eq!(kind_of(t, "d/etc.txt"), EntryKind::LinkOutside);
            assert_eq!(kind_of(t, "abs.txt"), EntryKind::LinkOutside);
            assert_eq!(t.read("in.txt").unwrap(), b"real");
            assert_eq!(t.read("d/up.txt").unwrap(), b"real");
            assert!(t.read("out.txt").is_err());
            assert!(t.read("abs.txt").is_err());
        };
        check(open_dir(&root).unwrap().as_ref());
        git_in(&root, &["init"]);
        check(open_dir(&root).unwrap().as_ref());
        commit_all(&root, "links");
        check(open_commit(&root, "HEAD").unwrap().as_ref());
    }

    #[test]
    fn odd_file_names_survive() {
        let td = init();
        let p = td.path();
        // Windows refuses a line break in a file name.
        let all = ["a b.go", "ключ.py", "line\nbreak.txt"];
        let names = &all[..if cfg!(windows) { 2 } else { 3 }];
        for n in names {
            fs::write(p.join(n), n).unwrap();
        }
        for t in [open_dir(p).unwrap(), {
            commit_all(p, "odd");
            open_commit(p, "HEAD").unwrap()
        }] {
            for n in names {
                assert!(paths(t.as_ref()).contains(n), "{n:?} missing");
                assert_eq!(t.read(n).unwrap(), n.as_bytes());
            }
        }
    }

    #[test]
    fn subdirectory_of_a_repository() {
        let td = init();
        let p = td.path();
        fs::create_dir_all(p.join("sub/deep")).unwrap();
        fs::write(p.join("top.txt"), "t").unwrap();
        fs::write(p.join("sub/in.txt"), "i").unwrap();
        fs::write(p.join("sub/deep/d.txt"), "d").unwrap();
        commit_all(p, "x");
        let t = open_dir(&p.join("sub")).unwrap();
        assert!(t.is_git());
        assert_eq!(paths(t.as_ref()), ["deep/d.txt", "in.txt"]);
        assert_eq!(t.read("deep/d.txt").unwrap(), b"d");
    }

    #[test]
    fn repository_with_no_commit() {
        let td = init();
        fs::write(td.path().join("f.txt"), "x").unwrap();
        assert_eq!(open_dir(td.path()).unwrap().entries().len(), 1);
        let err = open_commit(td.path(), "HEAD").err().expect("must fail");
        assert!(err.to_string().contains("no commit"), "{err}");
        // A git failure keeps its cause under the same message, in English on any locale.
        let plain = tempfile::tempdir().unwrap();
        let err = open_commit(plain.path(), "HEAD").err().expect("must fail");
        assert!(err.to_string().contains("no commit"), "{err}");
        assert!(
            format!("{err:#}").contains("not a git repository"),
            "{err:#}"
        );
    }

    #[test]
    fn submodule_pointer_is_an_entry() {
        let td = init();
        let p = td.path();
        git_in(
            p,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                "160000,1111111111111111111111111111111111111111,vendor/lib",
            ],
        );
        fs::write(p.join("f.txt"), "x").unwrap();
        git_in(p, &["add", "f.txt"]);
        git_in(p, &["commit", "-m", "sub"]);
        for t in [open_dir(p).unwrap(), open_commit(p, "HEAD").unwrap()] {
            assert_eq!(kind_of(t.as_ref(), "vendor/lib"), EntryKind::Submodule);
            assert!(t.read("vendor/lib").is_err());
            assert_eq!(kind_of(t.as_ref(), "f.txt"), EntryKind::File);
        }
    }

    #[test]
    fn size_is_reported() {
        let td = init();
        let p = td.path();
        fs::write(p.join("big.bin"), vec![b'a'; SIZE_CAP as usize + 1]).unwrap();
        commit_all(p, "big");
        for t in [open_dir(p).unwrap(), open_commit(p, "HEAD").unwrap()] {
            assert!(t.entries()[0].size > SIZE_CAP);
        }
    }

    #[test]
    fn binary_detection() {
        assert!(is_binary(b"\x00\x01"));
        assert!(!is_binary("héllo".as_bytes()));
        assert!(!is_binary(b""));
        let mut late = vec![b'a'; 8000];
        late.push(0);
        assert!(!is_binary(&late));
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_name_is_unreadable_not_dropped() {
        use std::os::unix::ffi::OsStrExt;
        let td = init();
        let p = td.path();
        let name = std::ffi::OsStr::from_bytes(b"bad\xFFname.txt");
        if let Err(e) = fs::write(p.join(name), "x") {
            eprintln!(
                "non_utf8_name_is_unreadable_not_dropped: skipped, the file system refused the name ({e}); no assertion ran"
            );
            return;
        }
        fs::write(p.join("ok.txt"), "x").unwrap();
        let find = |t: &dyn Tree| {
            let e = t.entries().iter().find(|e| e.kind == EntryKind::Unreadable);
            let e = e.expect("bad name must be listed");
            assert!(e.path.contains('\u{FFFD}'));
            assert!(t.read(&e.path).unwrap_err().to_string().contains("UTF-8"));
        };
        find(open_dir(p).unwrap().as_ref());
        commit_all(p, "bad");
        find(open_dir(p).unwrap().as_ref());
        find(open_commit(p, "HEAD").unwrap().as_ref());
        // A non-git directory goes through the walk.
        let plain = tempfile::tempdir().unwrap();
        fs::write(plain.path().join(name), "x").unwrap();
        find(open_dir(plain.path()).unwrap().as_ref());
    }

    #[test]
    fn untracked_nested_repository_is_an_entry() {
        let td = init();
        let p = td.path();
        fs::create_dir(p.join("inner")).unwrap();
        git_in(&p.join("inner"), &["init"]);
        fs::write(p.join("inner/f.txt"), "x").unwrap();
        fs::write(p.join("top.txt"), "x").unwrap();
        let t = open_dir(p).unwrap();
        assert_eq!(kind_of(t.as_ref(), "inner"), EntryKind::Submodule);
        assert!(t.read("inner").is_err());
        assert_eq!(kind_of(t.as_ref(), "top.txt"), EntryKind::File);
    }

    #[cfg(unix)]
    #[test]
    fn fifo_is_unreadable_and_does_not_block() {
        for git_tree in [false, true] {
            let td = tempfile::tempdir().unwrap();
            let p = td.path();
            if git_tree {
                git_in(p, &["init"]);
            }
            let ok = Command::new("mkfifo").arg(p.join("pipe")).status().unwrap();
            assert!(ok.success());
            std::os::unix::fs::symlink("pipe", p.join("link")).unwrap();
            let t = open_dir(p).unwrap();
            // git itself does not list an untracked FIFO; the plain walk does.
            if !git_tree {
                assert_eq!(kind_of(t.as_ref(), "pipe"), EntryKind::Unreadable);
            }
            assert!(t.read("pipe").is_err());
            // A link to a FIFO is inside the root but must not be read either.
            assert!(t.read("link").is_err());
        }
    }

    #[test]
    fn other_git_failure_is_an_error_not_a_plain_walk() {
        let td = init();
        // A broken config makes rev-parse fail with something other than "not a git repository".
        fs::write(td.path().join(".git/config"), "[core\n").unwrap();
        let err = open_dir(td.path()).err().expect("must fail");
        assert!(err.to_string().contains("config"), "{err}");
        // No repository at all falls back to a walk.
        let plain = tempfile::tempdir().unwrap();
        assert!(!open_dir(plain.path()).unwrap().is_git());
    }

    #[test]
    fn plain_walk_skips_git_directories() {
        let td = tempfile::tempdir().unwrap();
        let p = td.path();
        fs::create_dir_all(p.join("inner/.git/objects")).unwrap();
        fs::write(p.join("inner/.git/config"), "x").unwrap();
        fs::write(p.join("inner/.git/objects/ab"), "x").unwrap();
        fs::write(p.join("inner/a.go"), "a").unwrap();
        let t = open_dir(p).unwrap();
        assert!(!t.is_git());
        assert_eq!(paths(t.as_ref()), ["inner/a.go"]);
    }

    #[test]
    fn git_error_text_wins_over_a_failed_input_write() {
        let plain = tempfile::tempdir().unwrap();
        let input = vec![b'a'; 8 << 20];
        let err = git_run(plain.path(), &["cat-file", "--batch"], &input).unwrap_err();
        assert!(
            format!("{err:#}").contains("not a git repository"),
            "{err:#}"
        );
    }

    #[test]
    fn directory_ignored_by_an_outer_work_tree_is_walked() {
        let td = init();
        let p = td.path();
        fs::write(p.join(".gitignore"), "*\n").unwrap();
        git_in(p, &["add", "-f", ".gitignore"]);
        git_in(p, &["commit", "-m", "dotfiles"]);
        fs::create_dir_all(p.join("src/pkg/inner")).unwrap();
        fs::write(p.join("src/pkg/a.go"), "a").unwrap();
        fs::write(p.join("src/pkg/inner/b.go"), "b").unwrap();
        let t = open_dir(&p.join("src/pkg")).unwrap();
        assert_eq!(paths(t.as_ref()), ["a.go", "inner/b.go"]);
        assert_eq!(t.read("a.go").unwrap(), b"a");
    }

    /// Makes `dir` unreadable; false when the user can read it anyway (root).
    #[cfg(unix)]
    fn lock(dir: &Path) -> bool {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read_dir(dir).is_ok() {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).unwrap();
            eprintln!("skipped: {} stays readable for this user", dir.display());
            return false;
        }
        true
    }

    #[cfg(unix)]
    fn unlock(dir: &Path) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_directory_is_an_entry_and_the_walk_goes_on() {
        for git_tree in [false, true] {
            let td = tempfile::tempdir().unwrap();
            let p = td.path();
            if git_tree {
                git_in(p, &["init"]);
            }
            fs::create_dir_all(p.join("sub/locked")).unwrap();
            fs::write(p.join("sub/locked/f.txt"), "x").unwrap();
            fs::write(p.join("sub/ok.txt"), "x").unwrap();
            fs::write(p.join("z.txt"), "x").unwrap();
            if !lock(&p.join("sub/locked")) {
                return;
            }
            let t = open_dir(p);
            let t2 = open_dir(&p.join("sub"));
            unlock(&p.join("sub/locked"));
            let (t, t2) = (t.unwrap(), t2.unwrap());
            assert_eq!(t.is_git(), git_tree);
            assert_eq!(kind_of(t.as_ref(), "sub/locked"), EntryKind::Unreadable);
            assert_eq!(kind_of(t.as_ref(), "sub/ok.txt"), EntryKind::File);
            assert_eq!(kind_of(t.as_ref(), "z.txt"), EntryKind::File);
            assert_eq!(kind_of(t2.as_ref(), "locked"), EntryKind::Unreadable);
            assert_eq!(kind_of(t2.as_ref(), "ok.txt"), EntryKind::File);
            let why = t.read("sub/locked").unwrap_err().to_string();
            assert!(why.contains("directory"), "{why}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn link_cycle_in_a_commit_stays_inside() {
        use std::os::unix::fs::symlink;
        let td = init();
        let p = td.path();
        symlink("b", p.join("a")).unwrap();
        symlink("a", p.join("b")).unwrap();
        symlink("c", p.join("c")).unwrap();
        commit_all(p, "cycle");
        let t = open_commit(p, "HEAD").unwrap();
        for l in ["a", "b", "c"] {
            assert_eq!(kind_of(t.as_ref(), l), EntryKind::LinkInside);
            assert!(t.read(l).is_err());
        }
    }

    #[test]
    fn oversized_link_blob_in_a_commit_is_unreadable() {
        let td = init();
        let p = td.path();
        fs::write(p.join("target.txt"), "x").unwrap();
        // A real link target is a short path; this blob is far longer than any.
        fs::write(p.join("long"), format!("{}target.txt", "./".repeat(4000))).unwrap();
        let out = Command::new("git")
            .arg("-C")
            .arg(p)
            .args(["hash-object", "-w", "long"])
            .output()
            .unwrap();
        let oid = String::from_utf8(out.stdout).unwrap().trim().to_string();
        fs::remove_file(p.join("long")).unwrap();
        git_in(
            p,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("120000,{oid},big"),
            ],
        );
        git_in(p, &["add", "target.txt"]);
        git_in(p, &["commit", "-m", "big link"]);
        let t = open_commit(p, "HEAD").unwrap();
        assert_eq!(kind_of(t.as_ref(), "big"), EntryKind::Unreadable);
        assert!(t.read("big").is_err());
        assert_eq!(kind_of(t.as_ref(), "target.txt"), EntryKind::File);
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_name_in_a_commit_built_with_plumbing() {
        use std::os::unix::ffi::OsStrExt;
        // Built through the index, so it works where the filesystem refuses the name.
        let td = init();
        let p = td.path();
        let blob = Command::new("git")
            .arg("-C")
            .arg(p)
            .args(["hash-object", "-w", "--stdin"])
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        let oid = String::from_utf8(blob.stdout).unwrap().trim().to_string();
        let mut spec = std::ffi::OsString::from(format!("100644,{oid},"));
        spec.push(std::ffi::OsStr::from_bytes(b"bad\xFFname.txt"));
        let out = Command::new("git")
            .arg("-C")
            .arg(p)
            .args(["update-index", "--add", "--cacheinfo"])
            .arg(spec)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        git_in(p, &["commit", "-m", "bad"]);
        let t = open_commit(p, "HEAD").unwrap();
        assert_eq!(t.entries().len(), 1);
        assert_eq!(t.entries()[0].kind, EntryKind::Unreadable);
        assert!(t.entries()[0].path.contains('\u{FFFD}'));
        assert!(t.read(&t.entries()[0].path).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn on_demand_reads_inside_and_lists_nothing() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let outer = tempfile::tempdir().unwrap();
        fs::write(outer.path().join("secret.pem"), "OUT").unwrap();
        let root = outer.path().join("root");
        fs::create_dir_all(root.join("certs")).unwrap();
        fs::write(root.join("certs/ca.pem"), "CA").unwrap();
        symlink("../secret.pem", root.join("out.pem")).unwrap();
        symlink("certs/ca.pem", root.join("in.pem")).unwrap();
        // A directory that cannot be listed: a walk would meet it, this tree never does.
        let locked = root.join("locked");
        fs::create_dir(&locked).unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        fs::write(root.join("big.pem"), vec![b'a'; SIZE_CAP as usize + 1]).unwrap();

        let t = open_on_demand(&root).unwrap();
        assert!(t.entries().is_empty() && !t.is_git());
        assert_eq!(t.read("certs/ca.pem").unwrap(), b"CA");
        assert_eq!(t.read("in.pem").unwrap(), b"CA");
        for bad in [
            "out.pem",
            "../secret.pem",
            "certs/../../secret.pem",
            "./certs/ca.pem",
            "",
            "big.pem",
            "certs",
            "missing.pem",
        ] {
            assert!(t.read(bad).is_err(), "{bad:?} was read");
        }
        let abs = outer.path().join("secret.pem");
        assert!(t.read(abs.to_str().unwrap()).is_err());
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn on_demand_lists_only_the_control_files() {
        use std::os::unix::fs::symlink;
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        fs::create_dir_all(root.join(".pqc-anything/rules/deeper")).unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join(".pqc-anything/config.yaml"), "policy: nist\n").unwrap();
        fs::write(root.join(".pqc-anything/waivers.yaml"), "").unwrap();
        fs::write(root.join(".pqc-anything/rules/x.yaml"), "rules: []\n").unwrap();
        fs::write(root.join(".pqc-anything/rules/deeper/y.yaml"), "").unwrap();
        fs::write(root.join("src/a.rs"), "").unwrap();
        fs::write(root.join("top.yaml"), "").unwrap();
        // A link is listed, so that reading it is tried and refused, not skipped.
        symlink("../../top.yaml", root.join(".pqc-anything/ontology.yaml")).unwrap();
        let t = open_on_demand(root).unwrap();
        assert_eq!(
            paths(t.as_ref()),
            [
                ".pqc-anything/config.yaml",
                ".pqc-anything/ontology.yaml",
                ".pqc-anything/rules/x.yaml",
                ".pqc-anything/waivers.yaml",
            ]
        );
        assert_eq!(
            t.read(".pqc-anything/rules/x.yaml").unwrap(),
            b"rules: []\n"
        );
        // No control directory: nothing is listed.
        let empty = tempfile::tempdir().unwrap();
        assert!(open_on_demand(empty.path()).unwrap().entries().is_empty());
    }

    #[test]
    fn default_branch_order() {
        let td = tempfile::tempdir().unwrap();
        let d = td.path();
        git_in(d, &["init", "-q", "-b", "trunk"]);
        fs::write(d.join("a"), "a").unwrap();
        commit_all(d, "one");
        assert!(default_branch(d).is_err(), "neither main nor master");
        git_in(d, &["branch", "master"]);
        assert_eq!(default_branch(d).unwrap(), "master");
        git_in(d, &["branch", "main"]);
        assert_eq!(default_branch(d).unwrap(), "main");
        git_in(d, &["update-ref", "refs/remotes/origin/dev", "HEAD"]);
        git_in(
            d,
            &[
                "symbolic-ref",
                "refs/remotes/origin/HEAD",
                "refs/remotes/origin/dev",
            ],
        );
        assert_eq!(default_branch(d).unwrap(), "origin/dev");

        let head = String::from_utf8(git(d, &["rev-parse", "HEAD"]).unwrap());
        fs::write(d.join("b"), "b").unwrap();
        commit_all(d, "two");
        assert_eq!(merge_base(d, "HEAD", "main").unwrap(), head.unwrap().trim());
        assert!(merge_base(d, "-x", "main").is_err());
    }
}
