mod support;

use pqc_anything::config::Control;
use pqc_anything::probe::tls::probe_tls;
use pqc_anything::probe::{Endpoint, Protocol};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair,
    PKCS_ECDSA_P256_SHA256,
};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use support::repo::{Repo, free_port, tls_peer};

/// Kills the child process when dropped.
struct Peer(Child);
impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Running {
    _child: Peer,
    addr: String,
    port: u16,
}

/// A CA and a leaf for 127.0.0.1 written under a new temp dir (leaf.pem, leaf.key, ca.pem), and a
/// `tls_peer serve` that uses them, once it accepts connections.
fn start_peer(extra: &[&str]) -> (tempfile::TempDir, Running) {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "gate support test CA");
    let ca = CertifiedIssuer::self_signed(
        ca_params,
        KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap(),
    )
    .unwrap();
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf = CertificateParams::new(vec!["127.0.0.1".to_string()])
        .unwrap()
        .signed_by(&key, &ca)
        .unwrap();
    let keys = tempfile::tempdir().unwrap();
    let (cert_path, key_path) = (keys.path().join("leaf.pem"), keys.path().join("leaf.key"));
    std::fs::write(&cert_path, format!("{}{}", leaf.pem(), ca.pem())).unwrap();
    std::fs::write(&key_path, key.serialize_pem()).unwrap();
    std::fs::write(keys.path().join("ca.pem"), ca.pem()).unwrap();

    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let child = Peer(
        Command::new(tls_peer())
            .args(["serve", "--listen", &addr, "--cert"])
            .arg(&cert_path)
            .arg("--key")
            .arg(&key_path)
            .args(extra)
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let start = Instant::now();
    while TcpStream::connect(&addr).is_err() {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "peer never listened"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    (
        keys,
        Running {
            _child: child,
            addr,
            port,
        },
    )
}

fn git_out(repo: &Repo, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(repo.dir.path())
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

#[test]
fn repo_and_peer_work() {
    // Two commits, two different shas.
    let repo = Repo::new();
    repo.write("a.txt", "one");
    let first = repo.commit("first");
    repo.write("a.txt", "two");
    let second = repo.commit("second");
    assert_eq!(first.len(), 40);
    assert_ne!(first, second);

    // A merge commit: first parent is `into`, second parent is the branch tip.
    repo.branch("topic", &second);
    repo.checkout("topic");
    repo.write("b.txt", "topic");
    let tip = repo.commit("topic work");
    repo.checkout("main");
    repo.write("c.txt", "main");
    let main_tip = repo.commit("main work");
    let merge = repo.merge_no_ff("main", "topic");
    assert_eq!(
        git_out(&repo, &["rev-parse", &format!("{merge}^1")]),
        main_tip
    );
    assert_eq!(git_out(&repo, &["rev-parse", &format!("{merge}^2")]), tip);
    assert_eq!(git_out(&repo, &["rev-parse", "HEAD"]), merge);

    // A script is executable once committed (Windows has no file modes).
    repo.script("tools/run.sh", "echo hi\n");
    repo.commit("script");
    let staged = git_out(&repo, &["ls-files", "-s", "tools/run.sh"]);
    assert!(staged.starts_with("100755") || !cfg!(unix), "{staged}");
    repo.remove("tools/run.sh");
    repo.commit("remove script");
    assert!(git_out(&repo, &["ls-files", "tools"]).is_empty());

    // The peer serves; the probe reads a PQ-preferred key exchange.
    let (keys, peer) = start_peer(&["--groups", "X25519MLKEM768,X25519"]);
    assert!(!keys.path().starts_with(repo.dir.path()));
    let ep = Endpoint {
        address: peer.addr.clone(),
        host: "127.0.0.1".into(),
        port: peer.port,
        server_name: "127.0.0.1".into(),
        ca: Some(std::fs::read(keys.path().join("ca.pem")).unwrap()),
        asset: None,
        min_category: 1,
        protocol: Protocol::Tls,
    };
    let reading = probe_tls(&ep, &Control::defaults(), Duration::from_secs(5)).unwrap();
    assert_eq!(
        reading.key_exchange.posture,
        Some(pqc_anything::model::Posture::PqPreferred)
    );
}

#[test]
fn peer_connects_and_refuses_unlisted_schemes() {
    let (keys, peer) = start_peer(&["--groups", "X25519"]);
    let connect = |args: &[&str]| {
        Command::new(tls_peer())
            .arg("connect")
            .args(args)
            .env("PQC_ANYTHING_WITNESS_ADDRESS", &peer.addr)
            .env("PQC_ANYTHING_WITNESS_CA", keys.path().join("ca.pem"))
            .output()
            .unwrap()
            .status
            .code()
    };
    assert_eq!(connect(&[]), Some(0));
    assert_eq!(
        connect(&["--groups", "X25519", "--schemes", "ECDSA"]),
        Some(0)
    );
    // The chain is signed with ECDSA, so an ML-DSA-only client refuses it.
    assert_ne!(connect(&["--schemes", "mldsa65"]), Some(0));
    // The server offers only X25519, so a client without it fails.
    assert_ne!(connect(&["--groups", "secp256r1"]), Some(0));
}
