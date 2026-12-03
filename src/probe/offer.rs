//! The key-exchange groups and signature schemes that the built-in TLS client can offer,
//! with the ontology name of each. The sets are those of the rustls aws-lc-rs provider:
//! `ALL_KX_GROUPS` and `SUPPORTED_SIG_ALGS` in rustls 0.23 `src/crypto/aws_lc_rs/mod.rs`.

use rustls::SignatureScheme;
use rustls::crypto::SupportedKxGroup;
use rustls::crypto::aws_lc_rs::kx_group;

#[derive(Clone, Copy)]
pub struct Group {
    pub tls_name: &'static str,
    pub ontology_name: &'static str,
    pub kx: &'static dyn SupportedKxGroup,
}

#[derive(Clone, Copy)]
pub struct Scheme {
    pub scheme: SignatureScheme,
    pub tls_name: &'static str,
    pub ontology_name: &'static str,
}

/// The seven groups of the aws-lc-rs provider, PQC first, in the order the client offers them.
pub fn groups() -> Vec<Group> {
    let g = |tls_name, ontology_name, kx| Group {
        tls_name,
        ontology_name,
        kx,
    };
    vec![
        g("X25519MLKEM768", "X25519MLKEM768", kx_group::X25519MLKEM768),
        g(
            "SecP256r1MLKEM768",
            "SecP256r1MLKEM768",
            kx_group::SECP256R1MLKEM768,
        ),
        g("MLKEM768", "ML-KEM-768", kx_group::MLKEM768),
        g("MLKEM1024", "ML-KEM-1024", kx_group::MLKEM1024),
        g("x25519", "X25519", kx_group::X25519),
        g("secp256r1", "P-256", kx_group::SECP256R1),
        g("secp384r1", "P-384", kx_group::SECP384R1),
    ]
}

/// Every signature scheme the aws-lc-rs provider verifies. Names are the IANA spelling.
pub fn schemes() -> Vec<Scheme> {
    use SignatureScheme as S;
    let s = |scheme, tls_name, ontology_name| Scheme {
        scheme,
        tls_name,
        ontology_name,
    };
    vec![
        s(S::ML_DSA_44, "mldsa44", "ML-DSA-44"),
        s(S::ML_DSA_65, "mldsa65", "ML-DSA-65"),
        s(S::ML_DSA_87, "mldsa87", "ML-DSA-87"),
        s(S::ECDSA_NISTP256_SHA256, "ecdsa_secp256r1_sha256", "ECDSA"),
        s(S::ECDSA_NISTP384_SHA384, "ecdsa_secp384r1_sha384", "ECDSA"),
        s(S::ECDSA_NISTP521_SHA512, "ecdsa_secp521r1_sha512", "ECDSA"),
        s(S::ED25519, "ed25519", "Ed25519"),
        s(S::RSA_PSS_SHA256, "rsa_pss_rsae_sha256", "RSA"),
        s(S::RSA_PSS_SHA384, "rsa_pss_rsae_sha384", "RSA"),
        s(S::RSA_PSS_SHA512, "rsa_pss_rsae_sha512", "RSA"),
        s(S::RSA_PKCS1_SHA256, "rsa_pkcs1_sha256", "RSA"),
        s(S::RSA_PKCS1_SHA384, "rsa_pkcs1_sha384", "RSA"),
        s(S::RSA_PKCS1_SHA512, "rsa_pkcs1_sha512", "RSA"),
    ]
}

pub fn scheme_of(s: SignatureScheme) -> Option<Scheme> {
    schemes().into_iter().find(|x| x.scheme == s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ontology::Ontology;
    use rustls::SignatureScheme;

    #[test]
    fn every_group_is_in_the_ontology() {
        let o = Ontology::embedded();
        for g in groups() {
            assert!(o.algorithm(g.ontology_name).is_some(), "{}", g.tls_name);
        }
        for (n, c) in [
            ("X25519MLKEM768", 3),
            ("SecP256r1MLKEM768", 3),
            ("MLKEM768", 3),
            ("MLKEM1024", 5),
        ] {
            let g = groups().into_iter().find(|g| g.tls_name == n).unwrap();
            assert_eq!(
                o.algorithm(g.ontology_name).unwrap().category,
                Some(c),
                "{n}"
            );
        }
        for n in ["x25519", "secp256r1", "secp384r1"] {
            let g = groups().into_iter().find(|g| g.tls_name == n).unwrap();
            assert!(
                o.algorithm(g.ontology_name).unwrap().quantum_vulnerable,
                "{n}"
            );
        }
        let pqc: Vec<_> = groups()[..4].iter().map(|g| g.tls_name).collect();
        assert_eq!(
            pqc,
            [
                "X25519MLKEM768",
                "SecP256r1MLKEM768",
                "MLKEM768",
                "MLKEM1024"
            ]
        );
    }

    #[test]
    fn every_scheme_is_in_the_ontology() {
        let o = Ontology::embedded();
        for s in schemes() {
            assert!(o.algorithm(s.ontology_name).is_some(), "{}", s.tls_name);
        }
    }

    #[test]
    fn scheme_of_maps_ml_dsa() {
        assert_eq!(
            scheme_of(SignatureScheme::ML_DSA_65).unwrap().ontology_name,
            "ML-DSA-65"
        );
    }
}
