mod support;

use rcgen::{PKCS_ECDSA_P256_SHA256, PKCS_ML_DSA_65};
use rustls::crypto::aws_lc_rs::{self, kx_group};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use support::*;

#[test]
fn support_servers_answer() {
    let ec = pki(&PKCS_ECDSA_P256_SHA256, &PKCS_ECDSA_P256_SHA256);
    let addr = tls_server(vec![kx_group::X25519], &ec, ServerOpts::default());

    let mut roots = rustls::RootCertStore::empty();
    roots.add(ec.chain.last().unwrap().clone()).unwrap();
    let config =
        rustls::ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
    let name = "127.0.0.1".try_into().unwrap();
    let mut conn = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
    let mut sock = TcpStream::connect(addr).unwrap();
    conn.complete_io(&mut sock).unwrap();
    assert!(!conn.is_handshaking());
    assert_eq!(
        conn.negotiated_key_exchange_group().unwrap().name(),
        rustls::NamedGroup::X25519
    );
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);
    tls.write_all(b"x").unwrap();
    let mut one = [0u8; 1];
    tls.read_exact(&mut one).unwrap();
    assert_eq!(&one, b"x");

    let pq = pki(&PKCS_ML_DSA_65, &PKCS_ML_DSA_65);
    assert!(pq.ca_pem.starts_with("-----BEGIN CERTIFICATE-----"));

    assert_eq!(mask_time("a 2026-12-04T10:11:12Z b"), "a T b");
}

use pqc_anything::ontology::Ontology;
use pqc_anything::probe::offer::{Offers, offers};
use pqc_anything::probe::tls::{Outcome, handshake, roots};
use pqc_anything::probe::{Endpoint, Protocol};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

fn nist() -> Offers {
    let o = Ontology::embedded();
    offers(&o, o.policy("nist").unwrap(), 1)
}

fn ep(addr: SocketAddr) -> Endpoint {
    Endpoint {
        address: addr.to_string(),
        host: addr.ip().to_string(),
        port: addr.port(),
        server_name: addr.ip().to_string(),
        ca: None,
        asset: None,
        min_category: 1,
        protocol: Protocol::Tls,
    }
}

const T: Duration = Duration::from_secs(5);

fn run(addr: SocketAddr, trust: &Pki, offer: &pqc_anything::probe::offer::Offer) -> Outcome {
    let r = roots(Some(trust.ca_pem.as_bytes())).unwrap();
    handshake(&ep(addr), offer, r, T)
}

fn done(o: Outcome) -> pqc_anything::probe::tls::Done {
    match o {
        Outcome::Done(d) => d,
        other => panic!("expected Done, got {other:?}"),
    }
}

fn ec() -> Pki {
    pki(&PKCS_ECDSA_P256_SHA256, &PKCS_ECDSA_P256_SHA256)
}

#[test]
fn hybrid_server_negotiates_the_hybrid_group() {
    let p = ec();
    let addr = tls_server(
        vec![kx_group::X25519MLKEM768, kx_group::X25519],
        &p,
        ServerOpts::default(),
    );
    let d = done(run(addr, &p, &nist().kx.unwrap()[0]));
    assert_eq!(d.group, "X25519MLKEM768");
    assert_eq!(d.version, "TLSv1.3");
}

#[test]
fn classical_server_refuses_the_pqc_offer() {
    let p = ec();
    let addr = tls_server(
        vec![kx_group::X25519, kx_group::SECP256R1],
        &p,
        ServerOpts::default(),
    );
    let kx = nist().kx.unwrap();
    assert!(matches!(run(addr, &p, &kx[0]), Outcome::Refused(_)));
    assert_eq!(done(run(addr, &p, &kx[1])).group, "x25519");
}

#[test]
fn both_kinds_follow_the_server_preference() {
    let p = ec();
    let kx = nist().kx.unwrap();
    let addr = tls_server(
        vec![kx_group::X25519, kx_group::X25519MLKEM768],
        &p,
        ServerOpts::default(),
    );
    let d = done(run(addr, &p, &kx[2]));
    assert_eq!(d.group, "x25519");
    assert!(!d.hello_retry);
    let addr = tls_server(
        vec![kx_group::X25519MLKEM768, kx_group::X25519],
        &p,
        ServerOpts::default(),
    );
    assert_eq!(done(run(addr, &p, &kx[2])).group, "X25519MLKEM768");
}

#[test]
fn ml_dsa_chain_gives_an_ml_dsa_scheme() {
    let p = pki(&PKCS_ML_DSA_65, &PKCS_ML_DSA_65);
    let addr = tls_server(
        vec![kx_group::X25519MLKEM768, kx_group::X25519],
        &p,
        ServerOpts::default(),
    );
    let sig = nist().sig.unwrap();
    let d = done(run(addr, &p, &sig[0]));
    assert_eq!(d.scheme.as_deref(), Some("mldsa65"));
    // The test server sends leaf and CA; both are signed with ML-DSA-65.
    assert_eq!(
        d.chain,
        ["2.16.840.1.101.3.4.3.18", "2.16.840.1.101.3.4.3.18"]
    );
    assert!(matches!(run(addr, &p, &sig[1]), Outcome::Refused(_)));
}

#[test]
fn ecdsa_chain_refuses_the_pqc_signature_offer() {
    let p = ec();
    let addr = tls_server(vec![kx_group::X25519], &p, ServerOpts::default());
    let sig = nist().sig.unwrap();
    assert!(matches!(run(addr, &p, &sig[0]), Outcome::Refused(_)));
    let d = done(run(addr, &p, &sig[1]));
    assert_eq!(d.scheme.as_deref(), Some("ecdsa_secp256r1_sha256"));
}

#[test]
fn untrusted_chain_is_an_error() {
    let p = ec();
    let other = ec();
    let addr = tls_server(vec![kx_group::X25519], &p, ServerOpts::default());
    let o = run(addr, &other, &nist().kx.unwrap()[1]);
    assert!(matches!(o, Outcome::Untrusted(_)), "{o:?}");
}

#[test]
fn client_certificate_demand_is_reported() {
    let p = ec();
    let opts = ServerOpts {
        client_auth: true,
        ..Default::default()
    };
    let addr = tls_server(vec![kx_group::X25519], &p, opts);
    assert_eq!(
        run(addr, &p, &nist().kx.unwrap()[1]),
        Outcome::ClientCertDemanded
    );
}

#[test]
fn a_silent_server_is_no_reply() {
    let p = ec();
    let start = Instant::now();
    let r = roots(Some(p.ca_pem.as_bytes())).unwrap();
    let o = handshake(
        &ep(silent_server()),
        &nist().kx.unwrap()[1],
        r,
        Duration::from_millis(300),
    );
    assert_eq!(o, Outcome::NoReply);
    assert!(start.elapsed() < Duration::from_secs(2));
}

#[test]
fn a_refused_connection_is_a_failure() {
    let p = ec();
    let o = run(dead_addr(), &p, &nist().kx.unwrap()[1]);
    assert!(matches!(o, Outcome::Failed(_)), "{o:?}");
}

#[test]
fn tls12_only_offer() {
    let p = ec();
    let t = nist().tls12_only;
    let opts = ServerOpts {
        tls12: true,
        ..Default::default()
    };
    let addr = tls_server(vec![kx_group::X25519], &p, opts);
    assert_eq!(done(run(addr, &p, &t)).version, "TLSv1.2");
    let addr = tls_server(vec![kx_group::X25519], &p, ServerOpts::default());
    assert!(matches!(run(addr, &p, &t), Outcome::Refused(_)));
}
