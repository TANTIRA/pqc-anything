//! Decision 13: the certificate a build produced. Its signature algorithm must be ML-DSA at or
//! above the minimum category, and its signature over the TBS bytes must verify with the
//! issuer's key. The bytes come from the build, so anything odd reads `classical` with a note.

use super::process::Env;
use crate::config::Control;
use crate::model::Posture;
use crate::tree::{SIZE_CAP, first_non_dir};
use rustls::SignatureScheme;
use std::path::{Component, Path};
use x509_parser::pem::Pem;
use x509_parser::prelude::*;

const CHECK_CERT: &str = "check the certificate the witness script writes";

/// `issuer` is the issuer certificate (PEM or DER); `None` reads `cert` as self-signed.
pub fn read_certificate(
    cert: &[u8],
    issuer: Option<&[u8]>,
    control: &Control,
    min_category: u8,
) -> (Posture, Vec<String>) {
    match check(cert, issuer, control, min_category) {
        Ok(()) => (Posture::PqPreferred, Vec::new()),
        Err(note) => (Posture::Classical, vec![note]),
    }
}

fn check(
    cert: &[u8],
    issuer: Option<&[u8]>,
    control: &Control,
    min_category: u8,
) -> Result<(), String> {
    let der = first_der(cert).map_err(|e| format!("the certificate {e}"))?;
    let (_, c) = parse_x509_certificate(&der)
        .map_err(|_| format!("the certificate does not parse as X.509; {CHECK_CERT}"))?;
    if c.signature_algorithm != c.tbs_certificate.signature {
        return Err(format!(
            "the certificate names two different signature algorithms; {CHECK_CERT}"
        ));
    }
    let oid = c.signature_algorithm.algorithm.to_id_string();
    let ont = &control.ontology;
    let alg = ont
        .algorithm_by_oid(&oid)
        .ok_or_else(|| format!("signature algorithm {oid} is not in the ontology"))?;
    let name = alg.name.as_str();
    if !ont.counts_as_pqc(name, &control.policy, min_category) {
        return Err(if ont.counts_as_pqc(name, &control.policy, 0) {
            format!("signature algorithm {name} is below the minimum category {min_category}")
        } else {
            format!("signature algorithm {name} is not a post-quantum signature the policy accepts")
        });
    }
    let scheme = match name {
        "ML-DSA-44" => SignatureScheme::ML_DSA_44,
        "ML-DSA-65" => SignatureScheme::ML_DSA_65,
        "ML-DSA-87" => SignatureScheme::ML_DSA_87,
        _ => {
            return Err(format!(
                "a {name} signature cannot be verified by this tool; {CHECK_CERT}"
            ));
        }
    };
    let issuer_der = match issuer {
        Some(b) => first_der(b).map_err(|e| format!("the issuer certificate {e}"))?,
        None => der.clone(),
    };
    let (_, i) = parse_x509_certificate(&issuer_der)
        .map_err(|_| "the issuer certificate does not parse as X.509".to_string())?;
    // An ML-DSA key carries the OID of its signature algorithm and no parameters.
    let key_alg = &i.public_key().algorithm;
    if key_alg.algorithm != c.signature_algorithm.algorithm || key_alg.parameters.is_some() {
        return Err(format!("the issuer key is not {name}; {CHECK_CERT}"));
    }
    let algs = rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms;
    let verifier = algs
        .mapping
        .iter()
        .find(|(s, _)| *s == scheme)
        .and_then(|(_, v)| v.first())
        .ok_or_else(|| format!("no {name} verifier in the crypto provider"))?;
    verifier
        .verify_signature(
            &i.public_key().subject_public_key.data,
            c.tbs_certificate.as_ref(),
            &c.signature_value.data,
        )
        .map_err(|_| "signature does not verify with the issuer's public key".to_string())
}

/// The first certificate: the first `CERTIFICATE` block of PEM, else the bytes as DER.
fn first_der(bytes: &[u8]) -> Result<Vec<u8>, String> {
    if bytes.is_empty() {
        return Err(format!("file is empty; {CHECK_CERT}"));
    }
    if !bytes.windows(10).any(|w| w == b"-----BEGIN") {
        return Ok(bytes.to_vec());
    }
    Pem::iter_from_buffer(bytes)
        .map_while(Result::ok)
        .find(|p| p.label == "CERTIFICATE")
        .map(|p| p.contents)
        .ok_or_else(|| "file has no certificate in PEM".to_string())
}

/// At most `tree::SIZE_CAP` bytes of a build output; a larger file is an error, not a reading.
pub(crate) fn read_capped(path: &Path, rel: &str) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(SIZE_CAP + 1).read_to_end(&mut bytes))
        .map_err(|e| format!("cannot read {rel}: {e}; check that the witness script writes it"))?;
    if bytes.len() as u64 > SIZE_CAP {
        return Err(format!(
            "{rel} is larger than {SIZE_CAP} bytes; make the witness script write a smaller file"
        ));
    }
    Ok(bytes)
}

/// True when `rel` is a plain relative path and a part of it does not exist, with no symbolic
/// link before that part: the build did not write it. A link or `..` is never "absent".
pub(crate) fn absent(env: &Env, rel: &str) -> bool {
    let p = Path::new(rel);
    if rel.is_empty() || !p.components().all(|c| matches!(c, Component::Normal(_))) {
        return false;
    }
    let mut gone = false;
    let found = first_non_dir(&env.tree, p, p.components().count(), |_| {
        gone = true;
        Err(std::io::ErrorKind::NotFound.into())
    });
    gone && found.is_err()
}

/// Removes `rel` from the exported tree before a build, so a reading is only of what the build
/// writes. The same link check as `process::inside`: a link or a directory is never removed.
pub(crate) fn clear_output(env: &Env, rel: &str) -> Result<(), String> {
    match super::process::inside(env, rel) {
        Ok(path) => std::fs::remove_file(&path).map_err(|e| format!("cannot remove {rel}: {e}")),
        Err(_) if absent(env, rel) => Ok(()),
        Err(e) => Err(e),
    }
}
