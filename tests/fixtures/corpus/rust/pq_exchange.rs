//! Key exchange and signatures of the settlement link: ML-KEM beside X25519, and ML-DSA
//! beside Ed25519 and ECDSA.

use aws_lc_rs::kem::{DecapsulationKey, ML_KEM_768, ML_KEM_1024};
use ed25519_dalek::{Signer, SigningKey as EdSigningKey};
use libcrux_ml_dsa::ml_dsa_65;
use p256::ecdsa::{signature::Signer as _, Signature, SigningKey};
use rand_core::OsRng;
use x25519_dalek::{EphemeralSecret, PublicKey};

pub struct LinkKeys {
    pub kem: DecapsulationKey,
    pub sign: EdSigningKey, // expect: rust-ed25519-dalek
}

pub fn link_keys() -> LinkKeys {
    LinkKeys {
        kem: DecapsulationKey::generate(&ML_KEM_768).expect("key generation"), // expect: rust-aws-lc-ml-kem-768
        sign: EdSigningKey::generate(&mut OsRng), // expect: rust-ed25519-dalek
    }
}

pub fn high_value_kem() -> DecapsulationKey {
    DecapsulationKey::generate(&ML_KEM_1024).expect("key generation") // expect: rust-aws-lc-ml-kem-1024
}

pub fn classic_share() -> (EphemeralSecret, PublicKey) { // expect: rust-x25519-dalek
    let secret = EphemeralSecret::random_from_rng(OsRng); // expect: rust-x25519-dalek
    let public = PublicKey::from(&secret); // expect: rust-x25519-dalek
    (secret, public)
}

pub fn sign_batch(batch: &[u8], randomness: [u8; 32], signing: [u8; 32]) -> Vec<u8> {
    let keys = ml_dsa_65::generate_key_pair(randomness); // expect: rust-libcrux-ml-dsa-65
    ml_dsa_65::sign(&keys.signing_key, batch, b"", signing) // expect: rust-libcrux-ml-dsa-65
        .expect("signing")
        .as_ref()
        .to_vec()
}

pub fn sign_receipt(key: &EdSigningKey, body: &[u8]) -> Vec<u8> { // expect: rust-ed25519-dalek
    key.sign(body).to_bytes().to_vec()
}

pub fn sign_partner(body: &[u8]) -> Signature { // expect: rust-p256-ecdsa
    let key = SigningKey::random(&mut OsRng); // expect: rust-p256-ecdsa
    key.sign(body)
}
