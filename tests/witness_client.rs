//! The `client` witness and its built-in test server (decisions 11, 12).
//! The owner's script runs `tls_peer connect` against the server; the server's own record of a
//! completed handshake is the observation, never the script's exit code.
//! Unix only: witnesses do not run on Windows (decision 3 of Plan 8).
#![cfg(unix)]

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
    // One file is left in the scratch area: the CA certificates of the last run.
    let files = walk(f.scratch.path());
    assert_eq!(files.len(), 1, "{files:?}");
    assert!(files[0].ends_with("ca.pem"));
    let ca = std::fs::read_to_string(&files[0]).unwrap();
    assert!(!ca.contains("PRIVATE KEY"));
    assert_eq!(ca.matches("BEGIN CERTIFICATE").count(), 2, "both roots");
}

/// A file outside the repository and the witness's own directories, so a script can count its
/// runs across fresh home directories (gate cannot stop that; the tests use it on purpose).
fn outside() -> tempfile::TempDir {
    tempfile::tempdir().unwrap()
}

#[test]
fn a_client_silent_in_the_classical_run_does_not_read_pq_required() {
    // Runs 1-3 are key exchange (PQC only, classical only, client order). The script offers
    // only PQC, and does not connect at all on run 2. No ClientHello reached the classical-only
    // server, so that run is a failure, not a refusal: the reading is `pq-preferred` (run 3 chose
    // PQC when both were offered) with a note, never `pq-required`.
    let out = outside();
    let count = out.path().join("count");
    let f = Fixture::new(&format!(
        "n=$(cat '{c}' 2>/dev/null || echo 0); n=$((n+1)); echo $n > '{c}'\n\
         [ $n -eq 2 ] && exit 0\n{}",
        connect("--groups X25519MLKEM768"),
        c = count.display(),
    ));
    let r = f.run();
    assert_eq!(reading(&r, Dimension::KeyExchange), Posture::PqPreferred);
    let WitnessResult::Read { notes, .. } = &r else {
        unreachable!()
    };
    assert!(
        notes
            .iter()
            .any(|n| n == "key_exchange: the classical offer failed below TLS"),
        "{notes:?}"
    );
}

#[test]
fn a_client_that_says_hello_and_refuses_classical_still_reads_pq_required() {
    // Every run sends a ClientHello; the classical-only server gets one and the handshake fails.
    let r = Fixture::new(&connect("--groups X25519MLKEM768")).run();
    assert_eq!(reading(&r, Dimension::KeyExchange), Posture::PqRequired);
}

#[test]
fn each_run_gets_a_fresh_home() {
    // The script would skip every run after the first if it saw its own mark in $HOME.
    let out = outside();
    let log = out.path().join("log");
    let f = Fixture::new(&format!(
        "{{ ls -A \"$HOME\"; ls -A \"$TMPDIR\"; }} | grep -c . >> '{log}'\n\
         [ -e \"$HOME/seen\" ] && exit 0\ntouch \"$HOME/seen\" \"$TMPDIR/seen\"\n{}",
        connect("--groups X25519MLKEM768,X25519"),
        log = log.display(),
    ));
    let r = f.run();
    let counts = std::fs::read_to_string(&log).unwrap();
    assert_eq!(counts.lines().collect::<Vec<_>>(), vec!["0"; 6], "{counts}");
    assert_eq!(reading(&r, Dimension::KeyExchange), Posture::PqPreferred);
    // The run directories are gone; only the CA certificates of the last run are kept.
    let left: Vec<_> = walk(f.scratch.path());
    assert!(left.iter().all(|p| p.ends_with("ca.pem")), "{left:?}");
}

fn walk(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut files = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            files.extend(walk(&p));
        } else {
            files.push(p);
        }
    }
    files
}

/// A script that runs the client with `flags`, and adds `--reject-chains` on the classical-only
/// runs (2 for key exchange, 5 for signature). It counts its runs in a file outside the witness.
fn abort_classical(count: &std::path::Path, flags: &str) -> String {
    format!(
        "n=$(cat '{c}' 2>/dev/null || echo 0); n=$((n+1)); echo $n > '{c}'\n\
         x=; [ $n -eq 2 ] || [ $n -eq 5 ] && x=--reject-chains\n{}",
        connect(&format!("{flags} $x")),
        c = count.display(),
    )
}

#[test]
fn a_hello_that_offered_the_classical_kind_and_then_aborted_is_not_a_refusal() {
    // The classical-only server got a hello that offered X25519 (and ECDSA), sent its
    // ServerHello and chain, and the client aborted. Offering the classical kind is accepting it,
    // so the run is a failure, not a refusal: `pq-preferred` with a note, never `pq-required`.
    let out = outside();
    let r = Fixture::new(&abort_classical(
        &out.path().join("count"),
        "--groups X25519MLKEM768,X25519 --schemes mldsa65,ecdsa_secp256r1_sha256",
    ))
    .run();
    assert_eq!(reading(&r, Dimension::KeyExchange), Posture::PqPreferred);
    assert_eq!(reading(&r, Dimension::Signature), Posture::PqPreferred);
    let WitnessResult::Read { notes, .. } = &r else {
        unreachable!()
    };
    for dim in ["key_exchange", "signature"] {
        let note = format!("{dim}: the client offered a classical kind and completed no handshake");
        assert!(notes.contains(&note), "{notes:?}");
    }
}

#[test]
fn a_hello_that_offered_only_pqc_and_then_aborted_is_a_refusal() {
    // The same script, but the hello offers nothing the classical-only server serves.
    let out = outside();
    let r = Fixture::new(&abort_classical(
        &out.path().join("count"),
        "--groups X25519MLKEM768 --schemes mldsa65",
    ))
    .run();
    assert_eq!(reading(&r, Dimension::KeyExchange), Posture::PqRequired);
    assert_eq!(reading(&r, Dimension::Signature), Posture::PqRequired);
}

#[test]
fn cleanup_follows_no_link_at_the_run_directory() {
    // The script swaps `client-run` (the parent of its $TMPDIR) for a link to another directory.
    let out = outside();
    let victim = out.path().join("victim");
    std::fs::create_dir(&victim).unwrap();
    std::fs::write(victim.join("marker"), "keep").unwrap();
    let f = Fixture::new(&format!(
        "cd \"$TMPDIR/..\" && cd .. && mv client-run moved && ln -s '{}' client-run\n{}",
        victim.display(),
        connect("--groups X25519MLKEM768"),
    ));
    let r = f.run();
    assert!(victim.join("marker").exists(), "{r:?}");
    assert!(failed(&r).contains("symbolic link"), "{r:?}");
}

#[test]
fn a_client_offering_pqc_and_a_classical_scheme_the_server_lacks_is_not_pq_required() {
    // The classical-only server has only an ECDSA P-256 chain. A client that offers ML-DSA-65
    // and Ed25519 (or RSA) accepts a classical scheme; the server not serving it is not the
    // client refusing. The run is a failure: `pq-preferred` with a note, never `pq-required`.
    for classical in ["ed25519", "rsa_pss_rsae_sha256"] {
        let r = Fixture::new(&connect(&format!("--schemes mldsa65,{classical}"))).run();
        assert_eq!(
            reading(&r, Dimension::Signature),
            Posture::PqPreferred,
            "{classical}"
        );
        let WitnessResult::Read { notes, .. } = &r else {
            unreachable!()
        };
        let note = "signature: the client offered a classical kind and completed no handshake";
        assert!(notes.iter().any(|n| n == note), "{notes:?}");
    }
}
