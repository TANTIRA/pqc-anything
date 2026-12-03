//! One way to read the files of a scanned tree: a plain directory, a git
//! working tree, or a git commit. Every path is resolved inside the root.

use anyhow::{Context, Result, bail};
use std::collections::HashMap;
use std::io::{Error, ErrorKind};
use std::path::{Path, PathBuf};
use std::process::Command;

pub const SIZE_CAP: u64 = 1_048_576;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    LinkInside,
    LinkOutside,
    Submodule,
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

/// Runs git without a shell. Settings inside the scanned repository must not run commands.
fn git(dir: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "core.fsmonitor=false"])
        .args(args)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .output()
        .context("cannot run git")?;
    if !out.status.success() {
        bail!(
            "git {} failed: {}",
            args.first().copied().unwrap_or(""),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(out.stdout)
}

fn nul_fields(bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    bytes.split(|&b| b == 0).filter(|s| !s.is_empty())
}

pub fn open_dir(root: &Path) -> Result<Box<dyn Tree>> {
    let root =
        std::fs::canonicalize(root).with_context(|| format!("cannot open {}", root.display()))?;
    if !root.is_dir() {
        bail!("{} is not a directory", root.display());
    }
    let git_tree =
        git(&root, &["rev-parse", "--is-inside-work-tree"]).is_ok_and(|o| o.starts_with(b"true"));
    // (path, is_submodule)
    let mut paths: Vec<(String, bool)> = Vec::new();
    if git_tree {
        for rec in nul_fields(&git(&root, &["ls-files", "-z", "-s"])?) {
            // "<mode> <oid> <stage>\t<path>"
            let Some(tab) = rec.iter().position(|&b| b == b'\t') else {
                continue;
            };
            let Ok(path) = std::str::from_utf8(&rec[tab + 1..]) else {
                continue;
            };
            paths.push((path.to_string(), rec.starts_with(b"160000")));
        }
        for rec in nul_fields(&git(
            &root,
            &["ls-files", "-z", "--others", "--exclude-standard"],
        )?) {
            if let Ok(path) = std::str::from_utf8(rec) {
                paths.push((path.to_string(), false));
            }
        }
    } else {
        for item in walkdir::WalkDir::new(&root) {
            let item = item?;
            if item.file_type().is_dir() {
                continue;
            }
            if let Some(rel) = item.path().strip_prefix(&root)?.to_str() {
                paths.push((rel.replace(std::path::MAIN_SEPARATOR, "/"), false));
            }
        }
    }
    let mut entries = Vec::new();
    for (path, submodule) in paths {
        if submodule {
            entries.push(Entry {
                path,
                kind: EntryKind::Submodule,
                size: 0,
            });
            continue;
        }
        let full = root.join(&path);
        let Ok(meta) = std::fs::symlink_metadata(&full) else {
            continue;
        }; // tracked but deleted
        if meta.is_dir() {
            continue;
        }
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
                _ => entries.push(Entry {
                    path,
                    kind: EntryKind::LinkOutside,
                    size: 0,
                }),
            }
        } else {
            entries.push(Entry {
                path,
                kind: EntryKind::File,
                size: meta.len(),
            });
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

pub fn open_commit(repo: &Path, rev: &str) -> Result<Box<dyn Tree>> {
    if rev.starts_with('-') {
        bail!("invalid revision {rev}");
    }
    let spec = format!("{rev}^{{commit}}");
    let sha = git(repo, &["rev-parse", "--verify", "--quiet", &spec])
        .ok()
        .and_then(|o| String::from_utf8(o).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .with_context(|| format!("no commit {rev} in {}", repo.display()))?;
    let listing = git(repo, &["ls-tree", "-r", "-z", "-l", &sha])?;

    struct Raw {
        path: String,
        oid: String,
        kind: &'static str,
        size: u64,
    }
    let mut raw: HashMap<String, Raw> = HashMap::new();
    for rec in nul_fields(&listing) {
        // "<mode> <type> <oid> <size>\t<path>", size is "-" for a submodule
        let Some(tab) = rec.iter().position(|&b| b == b'\t') else {
            continue;
        };
        let Ok(path) = std::str::from_utf8(&rec[tab + 1..]) else {
            continue;
        };
        let head = String::from_utf8_lossy(&rec[..tab]).into_owned();
        let f: Vec<&str> = head.split_whitespace().collect();
        if f.len() < 4 {
            continue;
        }
        let kind = match (f[0], f[1]) {
            ("160000", _) => "submodule",
            ("120000", _) => "link",
            (_, "blob") => "file",
            _ => continue,
        };
        raw.insert(
            path.to_string(),
            Raw {
                path: path.to_string(),
                oid: f[2].to_string(),
                kind,
                size: f[3].parse().unwrap_or(0),
            },
        );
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
            "submodule" => {
                entry = Entry {
                    kind: EntryKind::Submodule,
                    size: 0,
                    ..entry
                }
            }
            "file" => {
                blobs.insert(r.path.clone(), r.oid.clone());
            }
            _ => {
                // Follow a chain of links to a file, still lexically and inside the root.
                entry.kind = EntryKind::LinkOutside;
                entry.size = 0;
                let mut cur = r;
                for _ in 0..40 {
                    let text = git(repo, &["cat-file", "blob", &cur.oid])?;
                    let Some(next) = String::from_utf8(text)
                        .ok()
                        .and_then(|t| resolve_lexical(&cur.path, &t))
                    else {
                        break;
                    };
                    match raw.get(&next) {
                        Some(n) if n.kind == "link" => cur = n,
                        Some(n) if n.kind == "file" => {
                            entry.kind = EntryKind::LinkInside;
                            entry.size = n.size;
                            blobs.insert(r.path.clone(), n.oid.clone());
                            break;
                        }
                        _ => {
                            // Inside the root, but not a readable file.
                            entry.kind = EntryKind::LinkInside;
                            break;
                        }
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
        let names = ["a b.go", "ключ.py", "line\nbreak.txt"];
        for n in names {
            fs::write(p.join(n), n).unwrap();
        }
        for t in [open_dir(p).unwrap(), {
            commit_all(p, "odd");
            open_commit(p, "HEAD").unwrap()
        }] {
            for n in names {
                assert!(paths(t.as_ref()).contains(&n), "{n:?} missing");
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
}
