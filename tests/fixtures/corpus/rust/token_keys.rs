//! Keys of the ledger service's API tokens: an RSA key read from TOKEN_KEY_PATH, or made at
//! start-up in development.

use rsa::pkcs8::DecodePrivateKey;
use rsa::{Pkcs1v15Sign, RsaPrivateKey as TokenKey};
use sha2::{Digest, Sha256};

pub use rsa::RsaPublicKey as PublicTokenKey; // expect: rust-rsa

const DEV_BITS: usize = 2048;

pub fn load() -> Result<TokenKey, Box<dyn std::error::Error>> { // expect: rust-rsa
    let path = std::env::var("TOKEN_KEY_PATH")?;
    Ok(TokenKey::read_pkcs8_pem_file(path)?) // expect: rust-rsa
}

pub fn development_key() -> TokenKey { // expect: rust-rsa
    let mut rng = rand::thread_rng();
    TokenKey::new(&mut rng, DEV_BITS).expect("key generation") // expect: rust-rsa-private-key-new
}

pub fn sign(key: &TokenKey, body: &[u8]) -> Vec<u8> { // expect: rust-rsa
    let digest = Sha256::digest(body);
    key.sign(
        Pkcs1v15Sign::new::<Sha256>(), // expect: rust-rsa
        &digest,
    )
    .expect("signing")
}

pub fn wrap_for_partner(partner: &rsa::RsaPublicKey, secret: &[u8]) -> Vec<u8> { // expect: rust-rsa
    let mut rng = rand::thread_rng();
    partner
        .encrypt(&mut rng, rsa::Oaep::new::<Sha256>(), secret) // expect: rust-rsa
        .expect("encryption")
}
