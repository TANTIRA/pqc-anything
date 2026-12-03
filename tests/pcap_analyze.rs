//! Sessions and counts from a whole capture.

mod support;

use pqc_anything::ontology::Ontology;
use pqc_anything::pcap::{Analysis, analyze, kind};
use rustls::crypto::aws_lc_rs::kx_group;
use std::net::SocketAddrV4;
use support::pcap::*;

fn addr(s: &str) -> SocketAddrV4 {
    s.parse().unwrap()
}

fn hybrid_conn(client: &str, server: &str, mss: usize) -> Conn {
    let g = [kx_group::X25519MLKEM768, kx_group::X25519];
    let (c, s) = tls13_config(&g, &g);
    let (to_server, to_client) = handshake(c, s, "example.test");
    Conn {
        client: addr(client),
        server: addr(server),
        to_server,
        to_client,
        mss,
    }
}

fn plain_conn(client: &str, server: &str, to_server: &[u8], to_client: &[u8]) -> Conn {
    Conn {
        client: addr(client),
        server: addr(server),
        to_server: to_server.to_vec(),
        to_client: to_client.to_vec(),
        mss: 1400,
    }
}

fn run(frames: &[Vec<u8>]) -> Analysis {
    analyze(&write_pcap(frames, 1)[..], &Ontology::embedded())
}

/// A hybrid TLS session, an HTTP connection and a connection captured mid-stream.
fn mixed() -> Vec<Vec<u8>> {
    let mut frames = packets(&[hybrid_conn("10.0.0.1:40000", "10.0.0.2:443", 1400)]);
    frames.extend(packets(&[plain_conn(
        "10.0.0.3:40001",
        "10.0.0.4:80",
        b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n",
        b"HTTP/1.1 200 OK\r\n\r\n",
    )]));
    // No SYN: the first bytes are TLS application data.
    let mid = packets(&[plain_conn(
        "10.0.0.5:40002",
        "10.0.0.6:443",
        &[23, 3, 3, 0, 4, 1, 2, 3, 4],
        &[23, 3, 3, 0, 4, 5, 6, 7, 8],
    )]);
    frames.extend(mid.into_iter().skip(3));
    frames
}

#[test]
fn kind_of_each_name() {
    let ont = Ontology::embedded();
    assert_eq!(kind(&ont, "X25519MLKEM768"), "hybrid");
    assert_eq!(kind(&ont, "ML-KEM-768"), "pqc");
    assert_eq!(kind(&ont, "X25519"), "classical");
    assert_eq!(kind(&ont, "sntrup761x25519-sha512"), "pre-standard");
    assert_eq!(kind(&ont, "0x1234"), "unknown");
}

#[test]
fn one_session_and_two_not_handshakes() {
    let a = run(&mixed());
    assert_eq!(a.error, None);
    assert_eq!(a.sessions.len(), 1, "{a:?}");
    let s = &a.sessions[0];
    assert_eq!(s.client, "10.0.0.1:40000");
    assert_eq!(s.server, "10.0.0.2:443");
    assert_eq!(s.server_name.as_deref(), Some("example.test"));
    assert_eq!(s.version.as_deref(), Some("1.3"));
    let kx = s.key_exchange.as_ref().unwrap();
    assert_eq!(
        (kx.name.as_str(), kx.kind.as_str()),
        ("X25519MLKEM768", "hybrid")
    );
    assert_eq!(s.offered, ["X25519MLKEM768", "X25519"]);
    assert_eq!(a.counts.not_a_handshake, 2);
    assert_eq!(a.counts.packets, mixed().len() as u64);
}

#[test]
fn no_syn_and_server_speaks_first() {
    let all = packets(&[hybrid_conn("10.0.0.1:40000", "10.0.0.2:443", 1400)]);
    let data = &all[3..all.len() - 2];
    let n_client = data.len() - data.iter().filter(|f| f[34..36] == [1, 187]).count();
    // Server data first, then client data; no handshake packets.
    let frames: Vec<_> = data[n_client..]
        .iter()
        .chain(&data[..n_client])
        .cloned()
        .collect();
    let a = run(&frames);
    assert_eq!(a.sessions.len(), 1, "{a:?}");
    let s = &a.sessions[0];
    assert_eq!(s.client, "10.0.0.1:40000");
    assert_eq!(s.server, "10.0.0.2:443");
    assert_eq!(s.key_exchange.as_ref().unwrap().name, "X25519MLKEM768");
}

#[test]
fn hole_before_server_hello_is_not_assessed() {
    let mut frames = packets(&[hybrid_conn("10.0.0.1:40000", "10.0.0.2:443", 100)]);
    let second_server_data = frames
        .iter()
        .enumerate()
        .filter(|(_, f)| f[34..36] == [1, 187] && f.len() > 54)
        .nth(1)
        .unwrap()
        .0;
    frames.remove(second_server_data);
    let a = run(&frames);
    assert_eq!(a.sessions.len(), 1, "{a:?}");
    let s = &a.sessions[0];
    assert!(s.key_exchange.is_none());
    assert!(
        s.not_assessed.iter().any(|r| r == "gap in the capture"),
        "{:?}",
        s.not_assessed
    );
}

#[test]
fn cut_off_file_keeps_sessions_read() {
    let mut frames = packets(&[hybrid_conn("10.0.0.1:40000", "10.0.0.2:443", 1400)]);
    frames.extend(packets(&[hybrid_conn(
        "10.0.0.3:40001",
        "10.0.0.4:443",
        1400,
    )]));
    let file = write_pcap(&frames, 1);
    let a = analyze(&file[..file.len() - 10], &Ontology::embedded());
    let e = a.error.as_deref().unwrap();
    assert!(e.starts_with("capture cut off at byte "), "{e}");
    assert!(
        e.ends_with(": the file is incomplete; take the capture again or use the part read"),
        "{e}"
    );
    assert_eq!(a.sessions[0].client, "10.0.0.1:40000");
    assert_eq!(a.sessions[0].key_exchange.as_ref().unwrap().kind, "hybrid");
}

#[test]
fn not_a_capture_says_so() {
    let a = analyze(&b"hello, this is text"[..], &Ontology::embedded());
    assert_eq!(
        a.error.as_deref(),
        Some("not a pcap or pcapng file: save the capture as .pcap or .pcapng")
    );
    assert!(a.sessions.is_empty());
}

#[test]
fn pcap_and_pcapng_agree() {
    let frames = mixed();
    let ont = Ontology::embedded();
    let a = analyze(&write_pcap(&frames, 1)[..], &ont);
    let b = analyze(&write_pcapng(&frames, 1)[..], &ont);
    assert_eq!(a, b);
    assert_eq!(
        serde_json::to_string(&a).unwrap(),
        serde_json::to_string(&b).unwrap()
    );
}

#[test]
fn ssh_session_lists_the_client_offer() {
    let kex = |k: &[&str]| {
        let mut b = b"SSH-2.0-x\r\n".to_vec();
        b.extend(support::kexinit_packet(k, &["ssh-ed25519"]));
        b
    };
    let c = kex(&["mlkem768x25519-sha256", "curve25519-sha256", "ext-info-c"]);
    let s = kex(&["curve25519-sha256", "mlkem768x25519-sha256"]);
    let a = run(&packets(&[plain_conn(
        "10.0.0.1:40000",
        "10.0.0.2:22",
        &c,
        &s,
    )]));
    assert_eq!(a.sessions.len(), 1, "{a:?}");
    let s = &a.sessions[0];
    assert_eq!(s.offered, ["mlkem768x25519-sha256", "curve25519-sha256"]);
    assert_eq!(
        s.key_exchange.as_ref().unwrap().name,
        "mlkem768x25519-sha256"
    );
}
