//! The roadmap exit test: a committed capture with a hybrid TLS session, a classical TLS session
//! and an SSH session gives the right group for each. The capture files hold handshakes only
//! (public keys and certificates). Fresh keys and nonces make their bytes differ on every run,
//! so no test compares bytes with them.
mod support;

use pqc_anything::ontology::Ontology;
use pqc_anything::pcap::{Analysis, analyze};
use rustls::crypto::aws_lc_rs::kx_group;
use serde_json::Value;
use std::net::SocketAddrV4;
use support::pcap::*;

fn addr(s: &str) -> SocketAddrV4 {
    s.parse().unwrap()
}

fn ssh_stream(kex: &[&str]) -> Vec<u8> {
    let mut b = b"SSH-2.0-OpenSSH_9.9\r\n".to_vec();
    b.extend(support::kexinit_packet(kex, &["ssh-ed25519"]));
    b
}

/// A hybrid TLS 1.3 session, a classical TLS 1.2 session and an SSH session, as Ethernet frames.
fn three_sessions() -> Vec<Vec<u8>> {
    let (c, s) = tls13_config(
        &[kx_group::X25519MLKEM768, kx_group::X25519],
        &[kx_group::X25519MLKEM768, kx_group::X25519],
    );
    let (hybrid_c, hybrid_s) = handshake(c, s, "example.test");
    let (c, s) = tls12_ecdhe_p256_config();
    let (classic_c, classic_s) = handshake(c, s, "example.test");
    let ssh_c = ssh_stream(&["mlkem768x25519-sha256", "curve25519-sha256", "ext-info-c"]);
    let ssh_s = ssh_stream(&[
        "mlkem768x25519-sha256",
        "curve25519-sha256",
        "kex-strict-s-v00@openssh.com",
    ]);
    let conn = |client: &str, server: &str, to_server, to_client| Conn {
        client: addr(client),
        server: addr(server),
        to_server,
        to_client,
        mss: 1400,
    };
    packets(&[
        conn("10.0.0.1:40001", "10.0.0.2:443", hybrid_c, hybrid_s),
        conn("10.0.0.3:40002", "10.0.0.4:8443", classic_c, classic_s),
        conn("10.0.0.5:40003", "10.0.0.6:22", ssh_c, ssh_s),
    ])
}

fn fixture_dir() -> String {
    format!("{}/tests/fixtures/pcap", env!("CARGO_MANIFEST_DIR"))
}

/// Overwrites the committed fixtures, so it does nothing unless `PQC_REGENERATE_FIXTURES=1`:
/// `PQC_REGENERATE_FIXTURES=1 cargo test --test pcap_fixtures -- --ignored regenerate_pcap_fixtures`.
#[test]
#[ignore]
fn regenerate_pcap_fixtures() {
    if std::env::var("PQC_REGENERATE_FIXTURES").as_deref() != Ok("1") {
        eprintln!("set PQC_REGENERATE_FIXTURES=1 to overwrite the committed fixtures");
        return;
    }
    let frames = three_sessions();
    let dir = fixture_dir();
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(format!("{dir}/three-sessions.pcap"), write_pcap(&frames, 1)).unwrap();
    std::fs::write(
        format!("{dir}/three-sessions.pcapng"),
        write_pcapng(&frames, 1),
    )
    .unwrap();
}

fn check_three_sessions(a: &Analysis) -> Value {
    assert!(a.error.is_none(), "{a:?}");
    let sessions = serde_json::to_value(&a.sessions).unwrap();
    let list = sessions.as_array().unwrap();
    assert_eq!(list.len(), 3, "{sessions:#}");
    let field = |i: usize, f: &str, g: &str| list[i][f][g].as_str().map(str::to_string);
    let protocol = |i: usize| list[i]["protocol"].as_str().unwrap().to_lowercase();
    assert!(
        protocol(0).contains("tls") && protocol(1).contains("tls"),
        "{sessions:#}"
    );
    assert!(protocol(2).contains("ssh"), "{sessions:#}");
    let want = [
        (0, "X25519MLKEM768", "hybrid"),
        (1, "P-256", "classical"),
        (2, "mlkem768x25519-sha256", "hybrid"),
    ];
    for (i, name, kind) in want {
        assert_eq!(
            field(i, "key_exchange", "name").as_deref(),
            Some(name),
            "{sessions:#}"
        );
        assert_eq!(
            field(i, "key_exchange", "kind").as_deref(),
            Some(kind),
            "{sessions:#}"
        );
    }
    assert_eq!(
        field(1, "signature", "name").as_deref(),
        Some("ECDSA"),
        "{sessions:#}"
    );
    assert_eq!(
        field(1, "signature", "kind").as_deref(),
        Some("classical"),
        "{sessions:#}"
    );
    sessions
}

#[test]
fn a_fresh_capture_gives_three_sessions() {
    let frames = three_sessions();
    let ont = Ontology::embedded();
    let pcap = check_three_sessions(&analyze(&write_pcap(&frames, 1)[..], &ont));
    let pcapng = check_three_sessions(&analyze(&write_pcapng(&frames, 1)[..], &ont));
    assert_eq!(pcap, pcapng);
}

#[test]
fn three_sessions_give_the_right_groups() {
    let ont = Ontology::embedded();
    let read = |name: &str| {
        let f = std::fs::File::open(format!("{}/{name}", fixture_dir())).unwrap();
        check_three_sessions(&analyze(std::io::BufReader::new(f), &ont))
    };
    assert_eq!(read("three-sessions.pcap"), read("three-sessions.pcapng"));
}
