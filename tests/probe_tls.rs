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
