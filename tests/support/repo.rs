//! Fixture git repositories and helpers for the gate tests.
//! Git runs without the user's or the system's configuration.

use pqc_anything::config::{Asset, Control, Witness};
use pqc_anything::model::Posture;
use pqc_anything::witness::WitnessResult;
use pqc_anything::witness::process::Env;
use std::path::PathBuf;
use std::process::{Command, Output};

pub struct Repo {
    pub dir: tempfile::TempDir,
}

impl Repo {
    /// An empty repository on branch `main`.
    pub fn new() -> Repo {
        let repo = Repo {
            dir: tempfile::tempdir().unwrap(),
        };
        repo.git(&["init", "-q", "-b", "main"]);
        repo.no_background_git();
        repo
    }

    /// An empty repository on branch `main` with SHA-256 object ids, or `None` when the
    /// installed git cannot make one.
    #[allow(dead_code)]
    pub fn new_sha256() -> Option<Repo> {
        let dir = tempfile::tempdir().unwrap();
        let ok = Command::new("git")
            .args(["init", "-q", "-b", "main", "--object-format=sha256"])
            .current_dir(dir.path())
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .status()
            .is_ok_and(|s| s.success());
        let repo = ok.then_some(Repo { dir })?;
        repo.no_background_git();
        Some(repo)
    }

    /// No background `git maintenance` or `gc` may change .git while a test snapshots it.
    fn no_background_git(&self) {
        self.git(&["config", "maintenance.auto", "false"]);
        self.git(&["config", "gc.auto", "0"]);
    }

    pub fn git(&self, args: &[&str]) -> String {
        let out = Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
            .args([
                "-c",
                "commit.gpgsign=false",
                "-c",
                "core.hooksPath=/dev/null",
            ])
            .args(args)
            .current_dir(self.dir.path())
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    }

    fn path(&self, path: &str) -> PathBuf {
        let p = self.dir.path().join(path);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        p
    }

    pub fn write(&self, path: &str, text: &str) {
        self.write_bytes(path, text.as_bytes());
    }

    pub fn write_bytes(&self, path: &str, bytes: &[u8]) {
        std::fs::write(self.path(path), bytes).unwrap();
    }

    /// Writes `#!/bin/sh\n<body>` with mode 0755 (a plain file on Windows, which has no modes).
    pub fn script(&self, path: &str, body: &str) {
        let p = self.path(path);
        std::fs::write(&p, format!("#!/bin/sh\n{body}")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    pub fn remove(&self, path: &str) {
        std::fs::remove_file(self.dir.path().join(path)).unwrap();
    }

    /// `git add -A`, then a commit (empty commits allowed). Returns the full sha.
    pub fn commit(&self, msg: &str) -> String {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "--allow-empty", "-m", msg]);
        self.git(&["rev-parse", "HEAD"])
    }

    /// `git apply` of a patch text. The patch file lies outside the repository.
    pub fn apply(&self, patch: &str) {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), patch).unwrap();
        self.git(&["apply", file.path().to_str().unwrap()]);
    }

    /// A branch at `from`, without switching to it.
    pub fn branch(&self, name: &str, from: &str) {
        self.git(&["branch", name, from]);
    }

    pub fn checkout(&self, rev: &str) {
        self.git(&["checkout", "-q", rev]);
    }

    /// Checks out `into`, then merges `branch` with a merge commit. Returns the merge sha.
    pub fn merge_no_ff(&self, into: &str, branch: &str) -> String {
        self.checkout(into);
        self.git(&[
            "merge",
            "-q",
            "--no-ff",
            "-m",
            &format!("merge {branch}"),
            branch,
        ]);
        self.git(&["rev-parse", "HEAD"])
    }

    /// Runs the built binary in the repository.
    pub fn gate(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_pqc-anything"))
            .args(args)
            .current_dir(self.dir.path())
            .output()
            .unwrap()
    }

    /// The exit code and the JSON on stdout.
    pub fn gate_json(&self, args: &[&str]) -> (i32, serde_json::Value) {
        let out = self.gate(args);
        let json = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
            panic!(
                "stdout is not JSON ({e}): {}\nstderr: {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
        });
        (out.status.code().unwrap(), json)
    }
}

/// The TLS peer (`examples/tls_peer.rs`). It is a binary behind the `test-peer` feature, which the
/// self dev-dependency in Cargo.toml turns on for tests. Cargo builds it before any integration
/// test, even with `--test <name>`, and `CARGO_BIN_EXE_` holds its path in every target layout.
pub fn tls_peer() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_tls_peer"))
}

/// A free loopback port: bound to `:0`, read, then released.
pub fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// What a `command` witness whose script exits 0 reads (`pq-preferred` for its dimension), without
/// starting it: tests whose subject is approvals or authority use it, so they run on Windows too.
#[allow(dead_code)]
pub fn exit_0_witness(a: &Asset, w: &Witness, _: &Control, _: &Env) -> WitnessResult {
    WitnessResult::Read {
        asset: a.name.clone(),
        kind: w.kind.clone(),
        readings: (w.dimension.iter())
            .map(|d| (d.clone(), Posture::PqPreferred))
            .collect(),
        notes: vec![],
    }
}
