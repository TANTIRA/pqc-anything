//! The `file` and `command` witnesses (decisions 11, 13, 16).
//! Certificates are made in memory with rcgen; only certificates are written, and only under the
//! test's scratch directory or temporary repository. No private key is written anywhere.
//! Unix only: witnesses do not run on Windows (decision 3 of Plan 8).
#![cfg(unix)]

mod support;

use pqc_anything::classify::RELEASE_OBSERVERS;
use pqc_anything::config::{Asset, Control, Witness, WitnessKind};
use pqc_anything::model::{Dimension, Observer, Posture};
use pqc_anything::witness::file::read_certificate;
use pqc_anything::witness::process::Env;
use pqc_anything::witness::{WitnessResult, run_witness};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair,
    PKCS_ECDSA_P256_SHA256, PKCS_ML_DSA_44, PKCS_ML_DSA_65, SignatureAlgorithm,
};
use std::time::{Duration, Instant};
use support::repo::Repo;

const SCRIPT: &str = "scripts/pqc/build.sh";

fn control(min_category: u8) -> Control {
    let mut c = Control::defaults();
    c.min_category = min_category;
    c
}

fn self_signed(alg: &'static SignatureAlgorithm) -> Vec<u8> {
    let key = KeyPair::generate_for(alg).unwrap();
    let cert = CertificateParams::new(vec!["localhost".to_string()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    cert.der().to_vec()
}

/// A CA (PEM) and a leaf (PEM) it signed.
fn ca_and_leaf(alg: &'static SignatureAlgorithm, cn: &str) -> (String, String) {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(DnType::CommonName, cn);
    let ca = CertifiedIssuer::self_signed(params, KeyPair::generate_for(alg).unwrap()).unwrap();
    let key = KeyPair::generate_for(alg).unwrap();
    let leaf = CertificateParams::new(vec!["localhost".to_string()])
        .unwrap()
        .signed_by(&key, &ca)
        .unwrap();
    (ca.pem(), leaf.pem())
}

fn read(cert: &[u8], issuer: Option<&[u8]>, min: u8) -> (Posture, Vec<String>) {
    read_certificate(cert, issuer, &control(min), min)
}

fn classical_with(r: (Posture, Vec<String>), note: &str) {
    assert_eq!(r.0, Posture::Classical, "{r:?}");
    assert!(r.1.iter().any(|n| n.contains(note)), "{r:?}");
}

// ---- read_certificate ----

#[test]
fn a_self_signed_ml_dsa_65_certificate_reads_pq_preferred() {
    let der = self_signed(&PKCS_ML_DSA_65);
    assert_eq!(read(&der, None, 3).0, Posture::PqPreferred);
}

#[test]
fn a_flipped_signature_byte_reads_classical() {
    let mut der = self_signed(&PKCS_ML_DSA_65);
    // The signature is the last field of the certificate.
    let last = der.len() - 1;
    der[last] ^= 0x01;
    classical_with(read(&der, None, 3), "signature does not verify");
}

#[test]
fn a_leaf_reads_pq_preferred_with_its_ca_and_classical_with_a_foreign_one() {
    let (ca, leaf) = ca_and_leaf(&PKCS_ML_DSA_65, "test CA");
    let (foreign, _) = ca_and_leaf(&PKCS_ML_DSA_65, "foreign CA");
    assert_eq!(
        read(leaf.as_bytes(), Some(ca.as_bytes()), 3).0,
        Posture::PqPreferred
    );
    classical_with(
        read(leaf.as_bytes(), Some(foreign.as_bytes()), 3),
        "signature does not verify",
    );
    // Without a CA the leaf is read as self-signed, and it is not.
    classical_with(read(leaf.as_bytes(), None, 3), "signature does not verify");
}

#[test]
fn an_ecdsa_certificate_reads_classical() {
    let der = self_signed(&PKCS_ECDSA_P256_SHA256);
    classical_with(read(&der, None, 1), "not a post-quantum signature");
}

#[test]
fn ml_dsa_44_under_category_3_reads_classical() {
    let der = self_signed(&PKCS_ML_DSA_44);
    classical_with(read(&der, None, 3), "below the minimum category");
    assert_eq!(read(&der, None, 2).0, Posture::PqPreferred);
}

#[test]
fn garbage_reads_classical_with_a_reason() {
    classical_with(read(b"", None, 3), "empty");
    classical_with(
        read(
            b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
            None,
            3,
        ),
        "no certificate",
    );
    let der = self_signed(&PKCS_ML_DSA_65);
    classical_with(read(&der[..der.len() / 2], None, 3), "does not parse");
    classical_with(read(b"\x30\x82\xff\xff", None, 3), "does not parse");
    // A valid certificate as the issuer, but garbage as the certificate, and the other way round.
    classical_with(read(&der, Some(b"nonsense"), 3), "issuer");
}

#[test]
fn an_unknown_signature_algorithm_reads_classical() {
    let mut der = self_signed(&PKCS_ECDSA_P256_SHA256);
    // ecdsa-with-SHA256 is 1.2.840.10045.4.3.2; make both copies 1.2.840.10045.4.3.127.
    let oid = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    let mut n = 0;
    for i in 0..der.len() - oid.len() {
        if der[i..i + oid.len()] == oid {
            der[i + oid.len() - 1] = 0x7f;
            n += 1;
        }
    }
    assert_eq!(n, 2);
    classical_with(read(&der, None, 1), "not in the ontology");
}

// ---- the witnesses ----

struct Fixture {
    repo: Repo,
    home: tempfile::TempDir,
    scratch: tempfile::TempDir,
}

impl Fixture {
    fn new(body: &str) -> Fixture {
        let f = Fixture {
            repo: Repo::new(),
            home: tempfile::tempdir().unwrap(),
            scratch: tempfile::tempdir().unwrap(),
        };
        f.repo.script(SCRIPT, body);
        f
    }

    /// Puts a file where the script can copy it from (`$TMPDIR`, the witness's scratch).
    fn stage(&self, name: &str, bytes: &[u8]) {
        std::fs::write(self.scratch.path().join(name), bytes).unwrap();
    }

    fn run(&self, w: Witness) -> WitnessResult {
        let env = Env {
            tree: self.repo.dir.path().to_path_buf(),
            scratch: self.scratch.path().to_path_buf(),
            home: self.home.path().to_path_buf(),
        };
        run_witness(&Asset::new("app"), &w, &control(3), &env)
    }
}

fn file_witness(ca: Option<&str>) -> Witness {
    Witness {
        kind: WitnessKind::File,
        start: SCRIPT.to_string(),
        address: None,
        ca: ca.map(str::to_string),
        file: Some("out/cert.pem".to_string()),
        dimension: None,
        timeout_seconds: Some(30),
    }
}

fn command_witness(dim: Dimension, timeout: u64) -> Witness {
    Witness {
        kind: WitnessKind::Command,
        start: SCRIPT.to_string(),
        address: None,
        ca: None,
        file: None,
        dimension: Some(dim),
        timeout_seconds: Some(timeout),
    }
}

fn readings(r: &WitnessResult) -> (Vec<(Dimension, Posture)>, Vec<String>) {
    match r {
        WitnessResult::Read {
            readings, notes, ..
        } => (
            readings
                .iter()
                .map(|(d, p)| (d.clone(), p.clone()))
                .collect(),
            notes.clone(),
        ),
        other => panic!("expected a reading, got {other:?}"),
    }
}

fn failed(r: &WitnessResult) -> &str {
    match r {
        WitnessResult::Failed { why, .. } => why,
        other => panic!("expected Failed, got {other:?}"),
    }
}

const COPY: &str = "mkdir -p out && cp \"$TMPDIR/cert.pem\" out/cert.pem\n";

#[test]
fn a_file_witness_reads_the_certificate_the_build_made() {
    let f = Fixture::new(COPY);
    f.stage("cert.pem", &self_signed(&PKCS_ML_DSA_65));
    let (r, _) = readings(&f.run(file_witness(None)));
    assert_eq!(r, vec![(Dimension::Signature, Posture::PqPreferred)]);
}

#[test]
fn a_file_witness_checks_the_leaf_with_its_ca() {
    let body = "mkdir -p out && cp \"$TMPDIR/cert.pem\" out/cert.pem && cp \"$TMPDIR/ca.pem\" out/ca.pem\n";
    let (ca, leaf) = ca_and_leaf(&PKCS_ML_DSA_65, "build CA");
    let f = Fixture::new(body);
    f.stage("cert.pem", leaf.as_bytes());
    f.stage("ca.pem", ca.as_bytes());
    let (r, _) = readings(&f.run(file_witness(Some("out/ca.pem"))));
    assert_eq!(r, vec![(Dimension::Signature, Posture::PqPreferred)]);

    let (foreign, _) = ca_and_leaf(&PKCS_ML_DSA_65, "foreign CA");
    let f = Fixture::new(body);
    f.stage("cert.pem", leaf.as_bytes());
    f.stage("ca.pem", foreign.as_bytes());
    let (r, notes) = readings(&f.run(file_witness(Some("out/ca.pem"))));
    assert_eq!(r, vec![(Dimension::Signature, Posture::Classical)]);
    assert!(
        notes
            .iter()
            .any(|n| n.contains("signature does not verify"))
    );
}

#[test]
fn a_missing_file_reads_classical() {
    let f = Fixture::new("exit 0\n");
    let (r, notes) = readings(&f.run(file_witness(None)));
    assert_eq!(r, vec![(Dimension::Signature, Posture::Classical)]);
    assert!(
        notes
            .iter()
            .any(|n| n.contains("the build did not produce out/cert.pem")),
        "{notes:?}"
    );
}

#[test]
fn a_committed_certificate_the_build_did_not_write_reads_classical() {
    let f = Fixture::new("exit 0\n");
    f.repo
        .write_bytes("out/cert.pem", &self_signed(&PKCS_ML_DSA_65));
    let (r, notes) = readings(&f.run(file_witness(None)));
    assert_eq!(r, vec![(Dimension::Signature, Posture::Classical)]);
    assert!(
        notes
            .iter()
            .any(|n| n.contains("the build did not produce out/cert.pem")),
        "{notes:?}"
    );
}

#[test]
fn a_build_that_overwrites_a_committed_certificate_is_read() {
    let f = Fixture::new(COPY);
    f.repo
        .write_bytes("out/cert.pem", &self_signed(&PKCS_ECDSA_P256_SHA256));
    f.stage("cert.pem", &self_signed(&PKCS_ML_DSA_65));
    let (r, _) = readings(&f.run(file_witness(None)));
    assert_eq!(r, vec![(Dimension::Signature, Posture::PqPreferred)]);
}

#[test]
fn the_retry_does_not_read_what_a_failed_first_run_left() {
    // The first run writes the certificate and fails; the retry writes nothing and passes.
    let body = format!(
        "if [ -f \"$TMPDIR/ran\" ]; then exit 0; fi\ntouch \"$TMPDIR/ran\"\n{COPY}exit 1\n"
    );
    let f = Fixture::new(&body);
    f.stage("cert.pem", &self_signed(&PKCS_ML_DSA_65));
    let (r, notes) = readings(&f.run(file_witness(None)));
    assert!(f.scratch.path().join("ran").exists());
    assert_eq!(r, vec![(Dimension::Signature, Posture::Classical)]);
    assert!(
        notes
            .iter()
            .any(|n| n.contains("the build did not produce out/cert.pem")),
        "{notes:?}"
    );
}

#[test]
fn an_issuer_key_of_another_algorithm_reads_classical() {
    let (_, leaf) = ca_and_leaf(&PKCS_ML_DSA_65, "test CA");
    let ecdsa = self_signed(&PKCS_ECDSA_P256_SHA256);
    classical_with(
        read(leaf.as_bytes(), Some(&ecdsa), 3),
        "the issuer key is not ML-DSA-65",
    );
    let (ca87, _) = ca_and_leaf(&rcgen::PKCS_ML_DSA_87, "other CA");
    classical_with(
        read(leaf.as_bytes(), Some(ca87.as_bytes()), 3),
        "the issuer key is not ML-DSA-65",
    );
}

#[test]
fn a_file_through_a_symbolic_link_fails() {
    let f = Fixture::new("mkdir -p out && ln -sf \"$TMPDIR/cert.pem\" out/cert.pem\n");
    f.stage("cert.pem", &self_signed(&PKCS_ML_DSA_65));
    let r = f.run(file_witness(None));
    assert!(
        failed(&r).contains("symbolic link"),
        "a link must never be read: {r:?}"
    );
}

#[test]
fn a_build_that_fails_is_a_failed_witness() {
    let f = Fixture::new(&format!("{COPY}exit 3\n"));
    f.stage("cert.pem", &self_signed(&PKCS_ML_DSA_65));
    assert!(failed(&f.run(file_witness(None))).contains("exited with code 3"));
}

#[test]
fn a_command_witness_reads_its_exit_code_for_its_dimension_only() {
    let f = Fixture::new("exit 0\n");
    let (r, _) = readings(&f.run(command_witness(Dimension::StoredData, 30)));
    assert_eq!(r, vec![(Dimension::StoredData, Posture::PqPreferred)]);

    let f = Fixture::new("exit 7\n");
    let (r, notes) = readings(&f.run(command_witness(Dimension::KeyExchange, 30)));
    assert_eq!(r, vec![(Dimension::KeyExchange, Posture::Classical)]);
    assert!(
        notes.iter().any(|n| n.contains("exited with code 7")),
        "{notes:?}"
    );
}

#[test]
fn a_command_killed_by_a_signal_fails() {
    let f = Fixture::new("kill -9 $$\n");
    assert!(failed(&f.run(command_witness(Dimension::StoredData, 30))).contains("signal"));
}

#[test]
fn a_command_past_its_time_limit_fails_and_is_killed() {
    // The script leaves a child behind that would write a file after the limit.
    let f = Fixture::new("(sleep 4; touch \"$TMPDIR/late\") &\nsleep 30\n");
    let started = Instant::now();
    let r = f.run(command_witness(Dimension::StoredData, 1));
    assert!(failed(&r).contains("timed out"), "{r:?}");
    // One retry: two runs of one second each, far below the script's own 30 s.
    assert!(started.elapsed() < Duration::from_secs(10));
    std::thread::sleep(Duration::from_secs(5));
    assert!(
        !f.scratch.path().join("late").exists(),
        "the child was not killed"
    );
}

#[test]
fn a_command_witness_with_a_linked_script_fails() {
    let f = Fixture::new("exit 0\n");
    std::os::unix::fs::symlink("build.sh", f.repo.dir.path().join("scripts/pqc/link.sh")).unwrap();
    let mut w = command_witness(Dimension::StoredData, 30);
    w.start = "scripts/pqc/link.sh".to_string();
    assert!(failed(&f.run(w)).contains("symbolic link"));
}

#[test]
fn release_observers_hold_all_six() {
    for o in [
        Observer::Handshake,
        Observer::Client,
        Observer::File,
        Observer::Command,
        Observer::TlsProbe,
        Observer::SshProbe,
    ] {
        assert!(RELEASE_OBSERVERS.contains(&o), "{o:?}");
    }
    assert_eq!(RELEASE_OBSERVERS.len(), 6);
}
