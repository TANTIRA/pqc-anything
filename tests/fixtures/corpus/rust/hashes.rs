//! Hashes and ciphers kept for the records of the old ledger.

use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes128;
use sha1::{Digest, Sha1};

pub fn legacy_record_id(record: &[u8]) -> String {
    format!("{:x}", md5::compute(record)) // expect: rust-md5
}

pub fn etag(chunks: &[&[u8]]) -> String {
    let mut h = Sha1::new(); // expect: rust-sha1
    for c in chunks {
        h.update(c);
    }
    hex::encode(h.finalize())
}

pub fn git_blob_id(data: &[u8]) -> String {
    let mut h = <sha1::Sha1 as Digest>::new(); // expect: rust-sha1
    h.update(format!("blob {}\0", data.len()));
    h.update(data);
    hex::encode(h.finalize())
}

pub fn seal_block(key: &[u8; 16], block: &mut [u8; 16]) {
    let cipher = Aes128::new( // expect: rust-aes-128
        key.into(),
    );
    cipher.encrypt_block(block.into());
}

pub fn seal_record_block(key: &[u8; 32], block: &mut [u8; 16]) {
    let cipher = aes::Aes256::new(key.into());
    cipher.encrypt_block(block.into());
}
