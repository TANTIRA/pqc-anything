//! The witness runner and the `handshake` witness (decisions 9, 10, 11).
//! Private keys live under a system temp dir, never in the fixture repository.
//! Unix only: witnesses do not run on Windows (decision 3 of Plan 8).
#![cfg(unix)]

mod support;

use pqc_anything::config::{Asset, Control, Witness, WitnessKind};
use pqc_anything::model::{Dimension, Posture};
use pqc_anything::ontology::HybridSetting;
use pqc_anything::witness::process::Env;
use pqc_anything::witness::{WitnessResult, run_witness};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair,
    PKCS_ECDSA_P256_SHA256,
};
use std::time::{Duration, Instant};
use support::repo::{Repo, free_port, tls_peer};

const CA: &str = "testdata/ca.pem";
const SCRIPT: &str = "scripts/pqc/server.sh";

struct Fixture {
    repo: Repo,
    /// Leaf chain and key, outside the repository.
    keys: tempfile::TempDir,
    home: tempfile::TempDir,
    scratch: tempfile::TempDir,
    port: u16,
}

/// A CA with a distinct name and a leaf for 127.0.0.1: (CA PEM, chain PEM, key PEM).
fn pki(name: &str) -> (String, String, String) {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(DnType::CommonName, name);
    let ca = CertifiedIssuer::self_signed(
        params,
        KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap(),
    )
    .unwrap();
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf = CertificateParams::new(vec!["127.0.0.1".to_string()])
        .unwrap()
        .signed_by(&key, &ca)
        .unwrap();
    (ca.pem(), leaf.pem() + &ca.pem(), key.serialize_pem())
}

impl Fixture {
    /// The repository trusts the CA that signed the server's leaf, unless `foreign_ca`.
    fn new(foreign_ca: bool) -> Fixture {
        let f = Fixture {
            repo: Repo::new(),
            keys: tempfile::tempdir().unwrap(),
            home: tempfile::tempdir().unwrap(),
            scratch: tempfile::tempdir().unwrap(),
            port: free_port(),
        };
        let (ca, chain, key) = pki("witness test CA");
        std::fs::write(f.keys.path().join("chain.pem"), chain).unwrap();
        std::fs::write(f.keys.path().join("key.pem"), key).unwrap();
        let trusted = if foreign_ca { pki("other CA").0 } else { ca };
        f.repo.write(CA, &trusted);
        f
    }

    /// A shell line that runs the TLS peer in the foreground with these groups.
    fn serve(&self, groups: &str) -> String {
        format!(
            "exec '{}' serve --listen 127.0.0.1:{} --cert '{}' --key '{}' --groups {groups}\n",
            tls_peer().display(),
            self.port,
            self.keys.path().join("chain.pem").display(),
            self.keys.path().join("key.pem").display(),
        )
    }

    fn env(&self) -> Env {
        Env {
            tree: self.repo.dir.path().to_path_buf(),
            scratch: self.scratch.path().to_path_buf(),
            home: self.home.path().to_path_buf(),
        }
    }

    fn witness(&self, timeout_seconds: u64) -> Witness {
        Witness {
            kind: WitnessKind::Handshake,
            start: SCRIPT.to_string(),
            address: Some(format!("127.0.0.1:{}", self.port)),
            ca: Some(CA.to_string()),
            file: None,
            dimension: None,
            timeout_seconds: Some(timeout_seconds),
        }
    }

    fn run(&self, timeout_seconds: u64) -> WitnessResult {
        run_witness(
            &Asset::new("api"),
            &self.witness(timeout_seconds),
            &Control::defaults(),
            &self.env(),
        )
    }
}

fn reading(r: &WitnessResult, dim: Dimension) -> Posture {
    match r {
        WitnessResult::Read { readings, .. } => readings[&dim].clone(),
        other => panic!("expected a reading, got {other:?}"),
    }
}

fn failed(r: &WitnessResult) -> &str {
    match r {
        WitnessResult::Failed { why, .. } => why,
        other => panic!("expected Failed, got {other:?}"),
    }
}

/// Writes `bytes` with mode 0755, without the `#!/bin/sh\n` that `Repo::script` adds.
fn executable(repo: &Repo, path: &str, bytes: &[u8]) {
    use std::os::unix::fs::PermissionsExt;
    repo.write_bytes(path, bytes);
    let p = repo.dir.path().join(path);
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn hybrid_first_server_reads_pq_preferred() {
    let f = Fixture::new(false);
    f.repo.script(SCRIPT, &f.serve("X25519MLKEM768,X25519"));
    let r = f.run(30);
    assert_eq!(reading(&r, Dimension::KeyExchange), Posture::PqPreferred);
    // A handshake witness covers exactly key exchange and signature (Task 6: readings as given).
    let WitnessResult::Read { readings, .. } = &r else {
        unreachable!()
    };
    assert!(!readings.contains_key(&Dimension::StoredData));
}

#[test]
fn classical_server_reads_classical() {
    let f = Fixture::new(false);
    f.repo.script(SCRIPT, &f.serve("X25519"));
    let r = f.run(30);
    assert_eq!(reading(&r, Dimension::KeyExchange), Posture::Classical);
}

#[test]
fn the_script_sees_only_the_clean_environment() {
    // SAFETY: std's environment lock orders this write with the reads of std in other test
    // threads; nothing in this test binary reads the environment outside std.
    unsafe {
        std::env::set_var("CI", "true");
        std::env::set_var("GITHUB_TOKEN", "not-a-real-token");
    }
    let f = Fixture::new(false);
    f.repo.script(
        SCRIPT,
        &format!("env > \"$TMPDIR/env.txt\"\n{}", f.serve("X25519")),
    );
    let r = f.run(30);
    assert!(matches!(r, WitnessResult::Read { .. }), "{r:?}");
    let text = std::fs::read_to_string(f.scratch.path().join("env.txt")).unwrap();
    let mut seen: Vec<(&str, &str)> = text
        .lines()
        .filter_map(|l| l.split_once('='))
        // The shell itself adds these.
        .filter(|(k, _)| !["PWD", "OLDPWD", "SHLVL", "_"].contains(k))
        .collect();
    seen.sort();
    let (home, scratch) = (
        f.home.path().display().to_string(),
        f.scratch.path().display().to_string(),
    );
    assert_eq!(
        seen,
        vec![
            ("HOME", home.as_str()),
            ("LANG", "C"),
            ("PATH", "/usr/local/bin:/usr/bin:/bin"),
            ("TMPDIR", scratch.as_str()),
        ],
        "{text}"
    );
    assert!(
        !text.contains("GITHUB_TOKEN") && !text.contains("CI="),
        "{text}"
    );
}

#[test]
fn a_script_that_never_listens_fails_after_the_limit_and_one_retry() {
    let f = Fixture::new(false);
    f.repo.script(SCRIPT, "exec sleep 300\n");
    let t = Instant::now();
    let r = f.run(1);
    assert!(t.elapsed() >= Duration::from_secs(2), "{:?}", t.elapsed());
    assert!(
        failed(&r).contains(&format!("127.0.0.1:{}", f.port)),
        "{r:?}"
    );
}

#[test]
fn a_script_without_the_executable_bit_says_how_to_fix_it() {
    let f = Fixture::new(false);
    f.repo
        .write(SCRIPT, &format!("#!/bin/sh\n{}", f.serve("X25519")));
    let r = f.run(1);
    assert_eq!(
        failed(&r),
        format!("{SCRIPT} is not executable: run `git update-index --chmod=+x {SCRIPT}`")
    );
}

#[test]
fn a_script_with_crlf_line_ends_fails() {
    let f = Fixture::new(false);
    let body = format!("#!/bin/sh\r\n{}", f.serve("X25519").replace('\n', "\r\n"));
    executable(&f.repo, SCRIPT, body.as_bytes());
    let r = f.run(1);
    assert!(failed(&r).contains("CRLF line ends"), "{r:?}");
}

#[test]
fn the_whole_process_group_is_killed_when_the_witness_ends() {
    let f = Fixture::new(false);
    f.repo.script(
        SCRIPT,
        &format!(
            "sleep 300 &\necho $! > \"$TMPDIR/sleep.pid\"\n{}",
            f.serve("X25519")
        ),
    );
    let r = f.run(30);
    assert!(matches!(r, WitnessResult::Read { .. }), "{r:?}");
    let pid = std::fs::read_to_string(f.scratch.path().join("sleep.pid")).unwrap();
    let alive = || {
        std::process::Command::new("kill")
            .args(["-0", pid.trim()])
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap()
            .success()
    };
    // A killed child is a zombie until init reaps it; give that a moment.
    let deadline = Instant::now() + Duration::from_secs(5);
    while alive() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(!alive(), "sleep {} outlived the witness", pid.trim());
}

#[test]
fn a_certificate_the_ca_does_not_trust_fails() {
    let f = Fixture::new(true);
    f.repo.script(SCRIPT, &f.serve("X25519"));
    let r = f.run(30);
    assert!(
        failed(&r).starts_with(&format!("certificate not trusted by {CA}")),
        "{r:?}"
    );
}

#[test]
fn a_path_out_of_the_tree_is_refused() {
    let f = Fixture::new(false);
    let mut w = f.witness(1);
    w.start = "../outside.sh".to_string();
    let r = run_witness(&Asset::new("api"), &w, &Control::defaults(), &f.env());
    assert!(
        failed(&r).contains("is not a path inside the repository"),
        "{r:?}"
    );
}

/// A script that would leave a marker in the scratch dir, then serve.
fn marking_script(f: &Fixture) -> String {
    format!("touch \"$TMPDIR/ran\"\n{}", f.serve("X25519"))
}

fn link(repo: &Repo, path: &str, target: &str) {
    let p = repo.dir.path().join(path);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(target, p).unwrap();
}

#[test]
fn a_start_that_is_a_symbolic_link_is_refused_and_never_runs() {
    let f = Fixture::new(false);
    f.repo.script("src/run.sh", &marking_script(&f));
    link(&f.repo, SCRIPT, "../../src/run.sh");
    let r = f.run(1);
    let why = failed(&r);
    assert!(
        why.contains(SCRIPT) && why.contains("symbolic link"),
        "{why}"
    );
    assert!(!f.scratch.path().join("ran").exists());
}

#[test]
fn a_start_under_a_linked_directory_is_refused_and_never_runs() {
    let f = Fixture::new(false);
    f.repo.script("tools/server.sh", &marking_script(&f));
    link(&f.repo, "scripts/pqc", "../tools");
    let r = f.run(1);
    let why = failed(&r);
    assert!(
        why.contains("scripts/pqc") && why.contains("symbolic link"),
        "{why}"
    );
    assert!(!f.scratch.path().join("ran").exists());
}

#[test]
fn a_ca_that_links_out_of_the_tree_is_refused_and_the_script_never_runs() {
    let f = Fixture::new(false);
    let outside = f.keys.path().join("outside-ca.pem");
    std::fs::rename(f.repo.dir.path().join(CA), &outside).unwrap();
    link(&f.repo, CA, outside.to_str().unwrap());
    f.repo.script(SCRIPT, &marking_script(&f));
    let r = f.run(1);
    let why = failed(&r);
    assert!(why.contains(CA) && why.contains("symbolic link"), "{why}");
    assert!(!f.scratch.path().join("ran").exists());
}

#[test]
fn a_start_that_is_a_directory_is_refused() {
    let f = Fixture::new(false);
    std::fs::create_dir_all(f.repo.dir.path().join(SCRIPT)).unwrap();
    let r = f.run(1);
    assert!(failed(&r).contains("not a regular file"), "{r:?}");
}

#[test]
fn a_covered_dimension_the_probe_could_not_read_fails() {
    let f = Fixture::new(false);
    f.repo.script(SCRIPT, &f.serve("X25519"));
    // Only ML-DSA is allowed: signatures are read, but no group counts as PQC, so key exchange is not.
    let mut control = Control::defaults();
    control.policy.allowed = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
        .map(String::from)
        .to_vec();
    control.policy.hybrid = HybridSetting::Deny;
    let r = run_witness(&Asset::new("api"), &f.witness(30), &control, &f.env());
    assert!(failed(&r).contains("key_exchange"), "{r:?}");
}
