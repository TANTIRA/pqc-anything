//! End to end (Plan 5, Task 17): find, measure, migrate, verify, on the fixture in
//! `tests/fixtures/e2e`. The test copies the fixture into a throwaway repository and fills in the
//! TLS peer, the ports and the key paths. The server key and certificate are made in memory with
//! rcgen and written under a temp dir outside the repository; only the CA certificate is committed.
//! Unix only: witnesses do not run on Windows (decision 3 of Plan 8).
#![cfg(unix)]

mod support;

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair,
    PKCS_ECDSA_P256_SHA256,
};
use serde_json::Value;
use std::net::TcpStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use support::repo::{Repo, free_port, tls_peer};

const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/e2e");
const AS_OF: &str = "2026-12-04";
const NGINX: &str = "deploy/nginx.conf";

struct Fixture {
    repo: Repo,
    /// The server's chain and key, outside the repository.
    keys: tempfile::TempDir,
    witness_port: u16,
    live_port: u16,
    base: String,
}

impl Fixture {
    /// The fixture's base tree, filled in, the CA certificate added, committed as `base`.
    fn new() -> Fixture {
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "e2e test CA");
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
        std::fs::write(keys.path().join("chain.pem"), leaf.pem() + &ca.pem()).unwrap();
        std::fs::write(keys.path().join("key.pem"), key.serialize_pem()).unwrap();

        let mut f = Fixture {
            repo: Repo::new(),
            keys,
            witness_port: free_port(),
            live_port: free_port(),
            base: String::new(),
        };
        for entry in walkdir::WalkDir::new(FIXTURE).min_depth(1) {
            let entry = entry.unwrap();
            let rel = entry
                .path()
                .strip_prefix(FIXTURE)
                .unwrap()
                .to_str()
                .unwrap();
            if !entry.file_type().is_file() || rel.ends_with(".patch") {
                continue;
            }
            let text = std::fs::read_to_string(entry.path()).unwrap();
            f.repo.write(rel, &f.fill(&text));
            let mode = entry.metadata().unwrap().permissions();
            std::fs::set_permissions(f.repo.dir.path().join(rel), mode).unwrap();
        }
        f.repo.write("testdata/ca.pem", &ca.pem());
        f.base = f.repo.commit("base");
        f
    }

    fn fill(&self, text: &str) -> String {
        text.replace("@TLS_PEER@", tls_peer().to_str().unwrap())
            .replace("@WITNESS_PORT@", &self.witness_port.to_string())
            .replace("@LIVE_PORT@", &self.live_port.to_string())
            .replace(
                "@CHAIN@",
                self.keys.path().join("chain.pem").to_str().unwrap(),
            )
            .replace("@KEY@", self.keys.path().join("key.pem").to_str().unwrap())
    }

    /// Applies `tests/fixtures/e2e/<name>`, filled in, and commits it. Returns the sha.
    fn apply(&self, name: &str) -> String {
        let patch = std::fs::read_to_string(Path::new(FIXTURE).join(name)).unwrap();
        self.repo.apply(&self.fill(&patch));
        self.repo.commit(name)
    }

    /// Runs the binary in the repository: the exit code and the JSON on stdout.
    fn run(&self, args: &[&str]) -> (i32, Value) {
        self.repo.gate_json(args)
    }

    fn gate(&self, base: &str, approvals: &[String]) -> (i32, Value) {
        let mut args = vec!["gate", "--base", base, "--as-of", AS_OF, "--json"];
        for a in approvals {
            args.extend(["--approved-by", a.as_str()]);
        }
        self.run(&args)
    }

    /// The "deployed" service: the TLS peer on the live port, with the group list that the
    /// committed `deploy/nginx.conf` names. It is killed when dropped.
    fn deploy(&self) -> Peer {
        let conf = std::fs::read_to_string(self.repo.dir.path().join(NGINX)).unwrap();
        let groups = conf
            .lines()
            .find_map(|l| l.trim().strip_prefix("ssl_ecdh_curve "))
            .unwrap()
            .trim_end_matches(';')
            .replace(':', ",");
        let listen = format!("127.0.0.1:{}", self.live_port);
        let child = Command::new(tls_peer())
            .args(["serve", "--listen", &listen, "--cert"])
            .arg(self.keys.path().join("chain.pem"))
            .arg("--key")
            .arg(self.keys.path().join("key.pem"))
            .args(["--groups", &groups])
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let peer = Peer(child);
        let start = Instant::now();
        while TcpStream::connect(&listen).is_err() {
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "the deployed peer never listened on {listen}"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        peer
    }
}

struct Peer(Child);

impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn codes(v: &Value) -> Vec<&str> {
    v["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["code"].as_str().unwrap())
        .collect()
}

/// What the witness of `web` read for the key exchange.
fn reading(v: &Value) -> Option<&str> {
    v["witnesses"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["Read"]["asset"] == "web")
        .and_then(|w| w["Read"]["readings"]["key_exchange"].as_str())
}

/// The capability finding of `deploy/nginx.conf`.
fn nginx_finding(v: &Value) -> &Value {
    v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["path"] == NGINX && f["kind"] == "capability")
        .unwrap_or_else(|| panic!("no capability finding in {NGINX}: {v:#}"))
}

/// Base, then the side-by-side change approved by `alice`. Returns the head sha.
fn migrate(f: &Fixture) -> String {
    let head = f.apply("side-by-side.patch");

    // The change edits config.yaml, so nothing better than `ask` without an approval (A12).
    let (code, v) = f.gate(&f.base, &[]);
    assert!(codes(&v).contains(&"A12"), "{v:#}");
    assert_eq!((code, &v["verdict"]), (2, &Value::from("ask")), "{v:#}");

    // Approved: the witness serves the new group list and reads `pq-preferred`.
    let (code, v) = f.gate(&f.base, &[format!("alice@{head}")]);
    assert_eq!(reading(&v), Some("pq-preferred"), "{v:#}");
    assert_eq!((code, &v["verdict"]), (0, &Value::from("allow")), "{v:#}");
    head
}

#[test]
fn find_measure_migrate_verify() {
    let f = Fixture::new();

    // Find: the group list offers only a classical group.
    let (code, v) = f.run(&["scan", "--json", "--as-of", AS_OF]);
    assert_eq!(code, 0, "{v:#}");
    let finding = nginx_finding(&v);
    assert_eq!(finding["rule"], "tls-groups", "{finding:#}");
    assert_eq!(finding["capability"], "classical-only", "{finding:#}");
    assert_eq!(finding["asset"], "web", "{finding:#}");
    let id = finding["id"].as_str().unwrap().to_string();

    // Measure: a group list is row 2, an agent may change it.
    let (code, a) = f.run(&["plan", &id, "--json", "--as-of", AS_OF]);
    assert_eq!(code, 0, "{a:#}");
    assert_eq!(
        (&a["row"], &a["eligibility"]),
        (&2.into(), &"agent".into()),
        "{a:#}"
    );

    // Migrate: side by side, approved.
    let migrated = migrate(&f);

    // Deploy, then list the endpoint and gate that change.
    let _live = f.deploy();
    let head = f.apply("endpoint.patch");
    let (code, v) = f.gate(&migrated, &[format!("alice@{head}")]);
    assert_eq!(reading(&v), Some("pq-preferred"), "{v:#}");
    assert_eq!((code, &v["verdict"]), (0, &Value::from("allow")), "{v:#}");

    // Verify: the probe reads the deployed endpoint and its expectation is met.
    let (code, p) = f.run(&["probe", "--expect", "--json", "--as-of", AS_OF]);
    assert_eq!(code, 0, "{p:#}");
    let endpoint = format!("127.0.0.1:{}", f.live_port);
    let rows = p["endpoints"].as_array().unwrap_or_else(|| panic!("{p:#}"));
    let row = rows
        .iter()
        .find(|r| r["endpoint"] == endpoint.as_str())
        .unwrap_or_else(|| panic!("no row for {endpoint}: {p:#}"));
    assert_eq!(row["asset"], "web", "{row:#}");
    assert_eq!(
        row["tls"]["key_exchange"]["posture"], "pq-preferred",
        "{row:#}"
    );
    let check = row["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["dimension"] == "key_exchange")
        .unwrap_or_else(|| panic!("no key_exchange check: {row:#}"));
    assert_eq!(
        (&check["expected"], &check["read"], &check["met"]),
        (&"pq-preferred".into(), &"pq-preferred".into(), &true.into()),
        "{row:#}"
    );

    // And the scan now records `web` as live in stage 2.
    let (code, v) = f.run(&["scan", "--json", "--as-of", AS_OF]);
    assert_eq!(code, 0, "{v:#}");
    let web = v["stages"]["stage2"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["asset"] == "web")
        .unwrap_or_else(|| panic!("web is not in stage 2: {v:#}"));
    assert_eq!(web["posture"], "pq-preferred", "{web:#}");
    assert_eq!(web["state"], "live", "{web:#}");
}

#[test]
fn side_by_side_then_unrelated_then_removal() {
    let f = Fixture::new();
    let migrated = migrate(&f);

    // An unrelated change needs no approval: the witness still reads `pq-preferred`.
    f.repo.write("README.md", "The web service.\n");
    f.repo.commit("readme");
    let (code, v) = f.gate(&migrated, &[]);
    assert_eq!(reading(&v), Some("pq-preferred"), "{v:#}");
    assert_eq!((code, &v["verdict"]), (0, &Value::from("allow")), "{v:#}");

    // Putting the list back to `X25519` falls below the expectation: deny, approved or not.
    let conf = std::fs::read_to_string(f.repo.dir.path().join(NGINX)).unwrap();
    f.repo
        .write(NGINX, &conf.replace("X25519MLKEM768:X25519", "X25519"));
    let head = f.repo.commit("back to X25519");
    for approvals in [vec![], vec![format!("alice@{head}")]] {
        let (code, v) = f.gate(&migrated, &approvals);
        assert_eq!(reading(&v), Some("classical"), "{v:#}");
        assert!(codes(&v).contains(&"D2"), "{v:#}");
        assert_eq!((code, &v["verdict"]), (1, &Value::from("deny")), "{v:#}");
    }
}
