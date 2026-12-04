//! The `client` witness and its built-in test server (decisions 11, 12).
//! The owner's script runs `tls_peer connect` against the server; the server's own record of a
//! completed handshake is the observation, never the script's exit code.

mod support;

use pqc_anything::config::{Asset, Control, Witness, WitnessKind};
use pqc_anything::model::{Dimension, Posture};
use pqc_anything::witness::process::Env;
use pqc_anything::witness::{WitnessResult, run_witness};
use support::repo::{Repo, tls_peer};

const SCRIPT: &str = "scripts/pqc/client.sh";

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

    fn run(&self) -> WitnessResult {
        let w = Witness {
            kind: WitnessKind::Client,
            start: SCRIPT.to_string(),
            address: None,
            ca: None,
            file: None,
            dimension: None,
            timeout_seconds: Some(30),
        };
        // Category 3, so the PQC chain is ML-DSA-65.
        let mut control = Control::defaults();
        control.min_category = 3;
        let env = Env {
            tree: self.repo.dir.path().to_path_buf(),
            scratch: self.scratch.path().to_path_buf(),
            home: self.home.path().to_path_buf(),
        };
        run_witness(&Asset::new("app"), &w, &control, &env)
    }
}

/// A script that runs the TLS peer as a client with these flags.
fn connect(flags: &str) -> String {
    format!("exec '{}' connect {flags}\n", tls_peer().display())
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

#[test]
fn hybrid_first_client_reads_pq_preferred() {
    let r = Fixture::new(&connect("--groups X25519MLKEM768,X25519")).run();
    assert_eq!(reading(&r, Dimension::KeyExchange), Posture::PqPreferred);
    let WitnessResult::Read { readings, .. } = &r else {
        unreachable!()
    };
    assert!(!readings.contains_key(&Dimension::StoredData));
}

#[test]
fn classical_first_client_reads_pq_offered() {
    let r = Fixture::new(&connect("--groups X25519,X25519MLKEM768")).run();
    assert_eq!(reading(&r, Dimension::KeyExchange), Posture::PqOffered);
}

#[test]
fn hybrid_only_client_reads_pq_required() {
    let r = Fixture::new(&connect("--groups X25519MLKEM768")).run();
    assert_eq!(reading(&r, Dimension::KeyExchange), Posture::PqRequired);
}

#[test]
fn classical_only_client_reads_classical() {
    let r = Fixture::new(&connect("--groups X25519")).run();
    assert_eq!(reading(&r, Dimension::KeyExchange), Posture::Classical);
}

#[test]
fn ml_dsa_first_client_reads_signature_pq_preferred() {
    let r = Fixture::new(&connect("--schemes mldsa65,ecdsa_secp256r1_sha256")).run();
    assert_eq!(reading(&r, Dimension::Signature), Posture::PqPreferred);
}

#[test]
fn ml_dsa_only_client_reads_signature_pq_required() {
    let r = Fixture::new(&connect("--schemes mldsa65")).run();
    assert_eq!(reading(&r, Dimension::Signature), Posture::PqRequired);
}

#[test]
fn a_client_that_refuses_every_chain_fails() {
    // Offers no scheme the server's keys can make.
    let r = Fixture::new(&connect("--schemes ed25519")).run();
    assert!(failed(&r).contains("completed no handshake"), "{r:?}");

    // Receives each chain and rejects it after the server's flight: the server never saw a
    // Finished, so nothing counts (plan, "Not confirmed" 4).
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let foreign = rcgen::CertifiedIssuer::self_signed(params, key).unwrap();
    let f = Fixture::new(&format!(
        "PQC_ANYTHING_WITNESS_CA=testdata/other.pem {}",
        connect("")
    ));
    f.repo.write("testdata/other.pem", &foreign.pem());
    let r = f.run();
    assert!(failed(&r).contains("completed no handshake"), "{r:?}");
}

#[test]
fn a_client_that_exits_0_without_connecting_fails() {
    let r = Fixture::new("exit 0\n").run();
    assert!(failed(&r).contains("completed no handshake"), "{r:?}");
}

#[test]
fn the_server_writes_no_private_key() {
    let f = Fixture::new(&connect("--groups X25519MLKEM768"));
    f.run();
    let names: Vec<String> = std::fs::read_dir(f.scratch.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["ca.pem".to_string()]);
    let ca = std::fs::read_to_string(f.scratch.path().join("ca.pem")).unwrap();
    assert!(!ca.contains("PRIVATE KEY"));
    assert_eq!(ca.matches("BEGIN CERTIFICATE").count(), 2, "both roots");
}
