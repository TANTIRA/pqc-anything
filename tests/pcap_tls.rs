//! TLS handshake reading from the two byte streams of one connection.

mod support;

use pqc_anything::pcap::tls::{TlsHandshake, group_name, read_tls, scheme_name};
use rustls::crypto::aws_lc_rs::kx_group;
use support::pcap::*;

const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

fn hybrid() -> (Vec<u8>, Vec<u8>) {
    let g = [kx_group::X25519MLKEM768, kx_group::X25519];
    let (c, s) = tls13_config(&g, &g);
    handshake(c, s, "example.test")
}

fn read(c: &[u8], s: &[u8]) -> TlsHandshake {
    read_tls(c, s).expect("a ClientHello")
}

/// The rule every result keeps: a missing answer always says why.
fn check_reasons(h: &TlsHandshake) {
    if h.group.is_none() || h.signature.is_none() {
        assert!(!h.not_assessed.is_empty(), "no reason: {h:?}");
    }
}

// Hand-built messages.
fn v8(b: &[u8]) -> Vec<u8> {
    [&[b.len() as u8][..], b].concat()
}
fn v16(b: &[u8]) -> Vec<u8> {
    [&(b.len() as u16).to_be_bytes()[..], b].concat()
}
fn v24(b: &[u8]) -> Vec<u8> {
    [&(b.len() as u32).to_be_bytes()[1..], b].concat()
}
fn rec(t: u8, body: &[u8]) -> Vec<u8> {
    [&[t, 3, 3][..], &v16(body)].concat()
}
fn hs(t: u8, body: &[u8]) -> Vec<u8> {
    [&[t][..], &v24(body)].concat()
}
fn client_hello(sni: &str, groups: &[u16]) -> Vec<u8> {
    let groups: Vec<u8> = groups.iter().flat_map(|g| g.to_be_bytes()).collect();
    let sni_ext = [
        &[0, 0][..],
        &v16(&v16(&[&[0][..], &v16(sni.as_bytes())].concat())),
    ]
    .concat();
    let groups_ext = [&[0, 0x0a][..], &v16(&v16(&groups))].concat();
    let body = [
        &[3, 3][..],
        &[1; 32],
        &v8(&[]),
        &v16(&[0x00, 0x9e, 0xc0, 0x2b]),
        &[1, 0],
        &v16(&[sni_ext, groups_ext].concat()),
    ]
    .concat();
    hs(1, &body)
}
fn server_hello_12(suite: u16, session_id: &[u8]) -> Vec<u8> {
    let body = [
        &[3, 3][..],
        &[7; 32],
        &v8(session_id),
        &suite.to_be_bytes(),
        &[0],
        &v16(&[]),
    ]
    .concat();
    hs(2, &body)
}
fn dhe_messages() -> Vec<Vec<u8>> {
    let ske = [
        &v16(&[0xff; 256])[..],
        &v16(&[2]),
        &v16(&[0x55; 256]),
        &[0x04, 0x01], // rsa_pkcs1_sha256
        &v16(&[0x99; 256]),
    ]
    .concat();
    vec![
        server_hello_12(0x009e, &[]), // TLS_DHE_RSA_WITH_AES_128_GCM_SHA256
        hs(11, &v24(&v24(&[0x30; 100]))),
        hs(12, &ske),
        hs(14, &[]),
    ]
}

#[test]
fn hybrid_tls13() {
    let (c, s) = hybrid();
    let h = read(&c, &s);
    assert_eq!(h.version.as_deref(), Some("1.3"));
    assert_eq!(h.group.as_deref(), Some("X25519MLKEM768"));
    assert_eq!(h.signature, None);
    assert!(
        h.not_assessed
            .iter()
            .any(|r| r == "TLS 1.3 encrypts the certificate")
    );
    assert!(h.complete);
    assert_eq!(h.server_name.as_deref(), Some("example.test"));
    assert_eq!(h.offered_groups, ["X25519MLKEM768", "X25519"]);
}

#[test]
fn classical_tls13() {
    let (c, s) = tls13_config(&[kx_group::X25519], &[kx_group::X25519]);
    let (c, s) = handshake(c, s, "example.test");
    let h = read(&c, &s);
    assert_eq!(h.group.as_deref(), Some("X25519"));
    assert!(h.complete);
}

#[test]
fn hello_retry_request() {
    // The client's key share is for its first group only: x25519. The server takes only the hybrid.
    let (c, s) = tls13_config(
        &[kx_group::X25519, kx_group::X25519MLKEM768],
        &[kx_group::X25519MLKEM768],
    );
    let (c, s) = handshake(c, s, "example.test");
    assert!(
        s.windows(32).any(|w| w == HRR_RANDOM),
        "no HelloRetryRequest happened"
    );
    let h = read(&c, &s);
    assert_eq!(h.version.as_deref(), Some("1.3"));
    assert_eq!(h.group.as_deref(), Some("X25519MLKEM768"));
    assert!(h.complete);
}

#[test]
fn tls12_ecdhe_p256() {
    let (c, s) = tls12_ecdhe_p256_config();
    let (c, s) = handshake(c, s, "example.test");
    let h = read(&c, &s);
    assert_eq!(h.version.as_deref(), Some("1.2"));
    assert_eq!(h.group.as_deref(), Some("P-256"));
    assert_eq!(h.signature.as_deref(), Some("ECDSA"));
    assert!(h.complete);
    assert_eq!(h.server_name.as_deref(), Some("example.test"));
}

#[test]
fn tls12_dhe_rsa() {
    let c = rec(22, &client_hello("dhe.test", &[0x0100, 0x0a0a, 23]));
    let s = rec(22, &dhe_messages().concat());
    let h = read(&c, &s);
    assert_eq!(h.version.as_deref(), Some("1.2"));
    assert_eq!(h.group.as_deref(), Some("DH"));
    assert_eq!(h.signature.as_deref(), Some("RSA"));
    assert!(h.complete);
    assert_eq!(h.server_name.as_deref(), Some("dhe.test"));
    // GREASE 0x0a0a is left out.
    assert_eq!(h.offered_groups, ["DH", "P-256"]);

    // One record per message reads the same as all messages in one record.
    let split: Vec<u8> = dhe_messages().iter().flat_map(|m| rec(22, m)).collect();
    assert_eq!(read(&c, &split), h);
}

#[test]
fn tls12_resumed() {
    let c = rec(22, &client_hello("r.test", &[29]));
    let s = [
        rec(22, &server_hello_12(0xc02f, &[5; 32])),
        rec(20, &[1]),
        rec(22, &[0xab; 40]), // encrypted Finished
    ]
    .concat();
    let h = read(&c, &s);
    assert_eq!(h.version.as_deref(), Some("1.2"));
    assert_eq!(h.group, None);
    assert_eq!(h.signature, None);
    assert!(h.not_assessed.iter().any(|r| r == "resumed session"));
    assert!(h.complete);

    // An unknown suite does not leave its code as the group of a resumed session.
    let s = [rec(22, &server_hello_12(0x1234, &[5; 32])), rec(20, &[1])].concat();
    let h = read(&c, &s);
    assert_eq!(h.group, None);
    assert!(h.not_assessed.iter().any(|r| r == "resumed session"));
    assert!(h.complete);
}

#[test]
fn client_hello_over_two_records() {
    let (c, s) = hybrid();
    let len = u16::from_be_bytes([c[3], c[4]]) as usize;
    let (body, rest) = (&c[5..5 + len], &c[5 + len..]);
    let half = body.len() / 2;
    let split = [
        rec(22, &body[..half]),
        rec(22, &body[half..]),
        rest.to_vec(),
    ]
    .concat();
    assert_eq!(read(&split, &s), read(&c, &s));
}

#[test]
fn cut_streams_give_a_reason() {
    let (c, s) = hybrid();
    let h = read(&c[..50], &s);
    assert_eq!(h.group, None);
    check_reasons(&h);
    assert!(!h.complete);

    let h = read(&c, &s[..30]);
    assert_eq!(h.group, None);
    check_reasons(&h);
    assert!(!h.complete);
}

#[test]
fn every_prefix_never_panics() {
    let (c, s) = hybrid();
    for i in 0..=c.len() {
        if let Some(h) = read_tls(&c[..i], &s) {
            check_reasons(&h);
        }
    }
    for j in 0..=s.len() {
        check_reasons(&read(&c, &s[..j]));
    }
}

#[test]
fn byte_flips_never_panic() {
    let (c, s) = hybrid();
    let dhe = rec(22, &dhe_messages().concat());
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for n in 0..1000 {
        let (mut c, mut s) = (c.clone(), if n % 2 == 0 { s.clone() } else { dhe.clone() });
        for _ in 0..1 + next() % 4 {
            let r = next();
            let target = if r % 3 == 0 { &mut c } else { &mut s };
            let at = (r >> 8) as usize % target.len();
            target[at] ^= (r >> 40) as u8 | 1;
        }
        if let Some(h) = read_tls(&c, &s) {
            check_reasons(&h);
        }
    }
}

#[test]
fn names() {
    assert_eq!(group_name(0x11ec), "X25519MLKEM768");
    assert_eq!(group_name(0xabcd), "0xabcd");
    assert_eq!(group_name(25497), "X25519Kyber768Draft00");
    assert_eq!(scheme_name(0x0403), "ECDSA");
    assert_eq!(scheme_name(0x0201), "RSA");
    assert_eq!(scheme_name(0x0807), "Ed25519");
    assert_eq!(scheme_name(0xfefe), "0xfefe");
}

#[test]
fn not_tls() {
    assert_eq!(
        read_tls(b"GET / HTTP/1.1\r\n\r\n", b"HTTP/1.1 200 OK\r\n"),
        None
    );
}

#[test]
fn ontology_knows_every_group_name() {
    let o = pqc_anything::ontology::Ontology::embedded();
    for code in [
        23, 24, 25, 29, 30, 256, 512, 513, 514, 4587, 4588, 4589, 25497,
    ] {
        let name = group_name(code);
        assert_eq!(
            o.algorithm(&name).map(|a| a.name.as_str()),
            Some(name.as_str())
        );
    }
}
