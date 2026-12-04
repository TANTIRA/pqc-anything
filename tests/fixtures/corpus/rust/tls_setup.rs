//! The TLS listener of the ledger service and the keys it signs receipts with.

use std::sync::Arc;

use ring::rand::SystemRandom;
use ring::signature::{self, EcdsaKeyPair, KeyPair};
use rustls::crypto::aws_lc_rs::{self as provider, kx_group};
use rustls::crypto::CryptoProvider;
use rustls::ServerConfig;

pub fn server_config(
    certs: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
) -> Arc<ServerConfig> {
    let provider = CryptoProvider {
        kx_groups: vec![kx_group::X25519MLKEM768, kx_group::X25519],
        ..provider::default_provider()
    };
    let cfg = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("protocol versions")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("certificate");
    Arc::new(cfg)
}

pub fn legacy_partner_config(
    certs: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
) -> Arc<ServerConfig> {
    let provider = CryptoProvider {
        kx_groups: vec![kx_group::SECP256R1],
        ..provider::default_provider()
    };
    let cfg = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("certificate");
    Arc::new(cfg)
}

pub fn receipt_key() -> EcdsaKeyPair { // expect: rust-ring-signature-ecdsa
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8( // expect: rust-ring-signature-ecdsa
        &signature::ECDSA_P256_SHA256_ASN1_SIGNING, // expect: rust-ring-signature-ecdsa
        &rng,
    )
    .expect("key generation");
    EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng) // expect: rust-ring-signature-ecdsa
        .expect("key parse")
}

pub fn receipt_public_key(key: &EcdsaKeyPair) -> Vec<u8> { // expect: rust-ring-signature-ecdsa
    key.public_key().as_ref().to_vec()
}

pub fn verify_partner_receipt(public_key: &[u8], body: &[u8], sig: &[u8]) -> bool {
    signature::UnparsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA256, public_key) // expect: rust-ring-signature-rsa, rust-ring-signature
        .verify(body, sig)
        .is_ok()
}

pub fn agreement_share() -> ring::agreement::EphemeralPrivateKey { // expect: rust-ring-agreement
    let rng = SystemRandom::new();
    ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::X25519, &rng) // expect: rust-ring-agreement-x25519, rust-ring-agreement
        .expect("key generation")
}
