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

#[test]
fn kind_needs_the_exact_name() {
    let ont = Ontology::embedded();
    assert_eq!(kind(&ont, "mlkem768x25519-sha256"), "hybrid");
    assert_eq!(kind(&ont, "MLKEM768X25519-SHA256"), "unknown");
    assert_eq!(kind(&ont, "x25519mlkem768"), "unknown");
}

/// True for a frame sent from port `port` that carries data.
fn data_from(f: &[u8], port: u16) -> bool {
    f[34..36] == port.to_be_bytes() && f.len() > 54
}

#[test]
fn a_lost_client_hello_is_unreadable_not_a_non_handshake() {
    let mut frames = packets(&[hybrid_conn("10.0.0.1:40000", "10.0.0.2:443", 1400)]);
    let first = frames.iter().position(|f| data_from(f, 40000)).unwrap();
    frames.remove(first);
    let a = run(&frames);
    assert!(a.sessions.is_empty(), "{a:?}");
    assert_eq!(a.counts.not_a_handshake, 0, "{a:?}");
    assert_eq!(a.counts.unreadable, 1, "{a:?}");
    let out = pqc_anything::report::text::render_pcap("x.pcap", &a);
    assert!(
        out.contains(
            "1 connections could not be read: their first bytes are missing from the capture \
             or over the buffer limit\n"
        ),
        "{out}"
    );
    assert!(!out.contains("not TLS or SSH"), "{out}");
}

#[test]
fn a_snapshot_that_removes_every_payload_byte_is_unreadable() {
    let frames = packets(&[hybrid_conn("10.0.0.1:40000", "10.0.0.2:443", 1400)]);
    let cut: Vec<usize> = (0..frames.len()).collect();
    let a = analyze(
        &write_pcap_cut(&frames, &cut, 54)[..],
        &Ontology::embedded(),
    );
    assert!(a.sessions.is_empty(), "{a:?}");
    assert_eq!(
        (a.counts.not_a_handshake, a.counts.unreadable),
        (0, 1),
        "{a:?}"
    );
}

/// Decision: a capture of only one direction holds every half-open connection until the end,
/// so after MAX_BUFFERED / STREAM_CAP of them the rest, a complete session too, keep no bytes.
/// They are counted as unreadable, never as not a handshake.
#[test]
fn one_direction_connections_past_the_buffer_limit_are_unreadable() {
    let g = [kx_group::X25519];
    let (c, s) = tls13_config(&g, &g);
    let (hello, _) = handshake(c, s, "example.test");
    let conns: Vec<Conn> = (0..5000u32)
        .map(|i| Conn {
            client: SocketAddrV4::new([10, 1, (i / 200) as u8, (i % 200) as u8 + 1].into(), 40000),
            server: addr("10.0.0.2:443"),
            to_server: hello.clone(),
            to_client: Vec::new(),
            mss: 1400,
        })
        .collect();
    let mut frames: Vec<_> = packets(&conns)
        .into_iter()
        .filter(|f| f[34..36] == 40000u16.to_be_bytes())
        .collect();
    frames.extend(packets(&[hybrid_conn(
        "10.0.9.1:40001",
        "10.0.9.2:443",
        1400,
    )]));
    let a = run(&frames);
    let held = pqc_anything::pcap::flow::MAX_BUFFERED / pqc_anything::pcap::flow::STREAM_CAP;
    assert_eq!(a.sessions.len(), held);
    assert!(a.sessions.iter().all(|s| s.key_exchange.is_none()));
    assert!(a.sessions.iter().all(|s| s.client != "10.0.9.1:40001"));
    assert_eq!(a.counts.not_a_handshake, 0);
    assert_eq!(a.counts.unreadable, (5000 - held + 1) as u64);
    assert!(a.counts.bytes_dropped > 0);
}

#[test]
fn a_hole_after_a_complete_handshake_adds_nothing() {
    let mut frames = packets(&[hybrid_conn("10.0.0.1:40000", "10.0.0.2:443", 100)]);
    let server: Vec<usize> = (0..frames.len())
        .filter(|&i| data_from(&frames[i], 443))
        .collect();
    let (first, hole, last) = (
        server[0],
        server[server.len() - 2],
        server[server.len() - 1],
    );
    // The last server segment arrives first, and the one before it never arrives.
    let moved = frames[last].clone();
    frames.remove(last);
    frames.remove(hole);
    frames.insert(first, moved);
    let a = run(&frames);
    assert_eq!(a.sessions.len(), 1, "{a:?}");
    let s = &a.sessions[0];
    assert_eq!(s.key_exchange.as_ref().unwrap().kind, "hybrid");
    assert_eq!(s.not_assessed, ["TLS 1.3 encrypts the certificate"]);
}

/// A pcap file whose frames at `cut` keep only their first `keep` bytes.
fn write_pcap_cut(frames: &[Vec<u8>], cut: &[usize], keep: usize) -> Vec<u8> {
    let short: Vec<Vec<u8>> = frames
        .iter()
        .enumerate()
        .map(|(i, f)| {
            if cut.contains(&i) {
                f[..keep].to_vec()
            } else {
                f.clone()
            }
        })
        .collect();
    let mut file = write_pcap(&short, 1);
    let mut at = 24;
    for (i, f) in short.iter().enumerate() {
        file[at + 12..at + 16].copy_from_slice(&(frames[i].len() as u32).to_le_bytes());
        at += 16 + f.len();
    }
    file
}

#[test]
fn a_snapshot_cut_packet_adds_the_cut_reason() {
    let frames = packets(&[hybrid_conn("10.0.0.1:40000", "10.0.0.2:443", 100)]);
    let second = (0..frames.len())
        .filter(|&i| data_from(&frames[i], 443))
        .nth(1)
        .unwrap();
    let a = analyze(
        &write_pcap_cut(&frames, &[second], 54 + 40)[..],
        &Ontology::embedded(),
    );
    assert_eq!(a.sessions.len(), 1, "{a:?}");
    let s = &a.sessions[0];
    assert!(s.key_exchange.is_none());
    assert!(
        s.not_assessed
            .iter()
            .any(|r| r == "packet cut by the capture's snapshot length"),
        "{:?}",
        s.not_assessed
    );
}

#[test]
fn a_capped_stream_adds_the_capped_reason() {
    let mut conn = hybrid_conn("10.0.0.1:40000", "10.0.0.2:443", 1400);
    // Five handshake records of an unknown message type put the ServerHello past the cap.
    let mut filler = Vec::new();
    for _ in 0..5 {
        let n = 16_000usize;
        filler.extend([22, 3, 3]);
        filler.extend(((n + 4) as u16).to_be_bytes());
        filler.extend([99, 0, (n >> 8) as u8, n as u8]);
        filler.extend(vec![0u8; n]);
    }
    filler.extend(conn.to_client);
    conn.to_client = filler;
    let a = run(&packets(&[conn]));
    assert_eq!(a.sessions.len(), 1, "{a:?}");
    let s = &a.sessions[0];
    assert!(s.key_exchange.is_none());
    assert!(
        s.not_assessed
            .iter()
            .any(|r| r == "the handshake is longer than the 64 KiB kept per direction"),
        "{:?}",
        s.not_assessed
    );
    assert_eq!(a.counts.streams_capped, 1);
}

#[test]
fn refused_streams_are_counted_in_text_and_json() {
    let mut a = run(&packets(&[hybrid_conn(
        "10.0.0.1:40000",
        "10.0.0.2:443",
        1400,
    )]));
    let quiet = pqc_anything::report::text::render_pcap("x.pcap", &a);
    assert!(!quiet.contains("buffer limit"), "{quiet}");
    a.counts.streams_refused = 3;
    let text = pqc_anything::report::text::render_pcap("x.pcap", &a);
    assert!(
        text.contains(
            "3 streams were refused: the capture has more open connections than the 256 MiB buffer limit holds"
        ),
        "{text}"
    );
    let json: serde_json::Value =
        serde_json::from_str(&pqc_anything::report::json::render_pcap("x.pcap", &a)).unwrap();
    assert_eq!(json["counts"]["streams_refused"], 3);
}

#[test]
fn one_session_is_singular() {
    let a = run(&packets(&[hybrid_conn(
        "10.0.0.1:40000",
        "10.0.0.2:443",
        1400,
    )]));
    let out = pqc_anything::report::text::render_pcap("x.pcap", &a);
    assert!(out.starts_with("pcap x.pcap: 1 session\n"), "{out}");
}
