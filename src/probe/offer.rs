//! The key-exchange groups and signature schemes that the built-in TLS client can offer,
//! with the ontology name of each. The sets are those of the rustls aws-lc-rs provider:
//! `ALL_KX_GROUPS` and `SUPPORTED_SIG_ALGS` in rustls 0.23 `src/crypto/aws_lc_rs/mod.rs`.

use crate::ontology::{Ontology, Policy};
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

/// What one handshake offers.
#[derive(Clone)]
pub struct Offer {
    pub groups: Vec<Group>,
    pub schemes: Vec<Scheme>,
    pub tls12: bool,
    /// False only for the TLS-1.2-only offer.
    pub tls13: bool,
}

impl Offer {
    pub fn group_names(&self) -> Vec<String> {
        self.groups.iter().map(|g| g.tls_name.to_string()).collect()
    }
    pub fn scheme_names(&self) -> Vec<String> {
        self.schemes
            .iter()
            .map(|s| s.tls_name.to_string())
            .collect()
    }
}

/// The offers of the seven handshakes. `kx` and `sig` hold: PQC only, classical only, both.
/// They are `None` when nothing of that dimension counts as PQC under the policy.
pub struct Offers {
    pub kx: Option<[Offer; 3]>,
    pub sig: Option<[Offer; 3]>,
    pub tls12_only: Offer,
}

pub fn offers(ontology: &Ontology, policy: &Policy, min_category: u8) -> Offers {
    let pqc = |name| ontology.counts_as_pqc(name, policy, min_category);
    let classical = |name| {
        ontology
            .algorithm(name)
            .is_some_and(|a| a.quantum_vulnerable)
    };
    let (g_pqc, g_cls): (Vec<Group>, Vec<Group>) = (
        groups()
            .into_iter()
            .filter(|g| pqc(g.ontology_name))
            .collect(),
        groups()
            .into_iter()
            .filter(|g| classical(g.ontology_name))
            .collect(),
    );
    let (s_pqc, s_cls): (Vec<Scheme>, Vec<Scheme>) = (
        schemes()
            .into_iter()
            .filter(|s| pqc(s.ontology_name))
            .collect(),
        schemes()
            .into_iter()
            .filter(|s| classical(s.ontology_name))
            .collect(),
    );
    // Signature handshakes may name any group the policy accepts, or a classical one.
    let g_sig: Vec<Group> = groups()
        .into_iter()
        .filter(|g| ontology.allows(policy, g.ontology_name) || classical(g.ontology_name))
        .collect();
    let all_schemes = schemes();
    let three = |pg: Vec<Group>, cg: Vec<Group>, ps: Vec<Scheme>, cs: Vec<Scheme>| {
        let cat = |a: &[Group], b: &[Group]| [a, b].concat();
        let cats = |a: &[Scheme], b: &[Scheme]| [a, b].concat();
        [
            Offer {
                groups: pg.clone(),
                schemes: ps.clone(),
                tls12: false,
                tls13: true,
            },
            Offer {
                groups: cg.clone(),
                schemes: cs.clone(),
                tls12: true,
                tls13: true,
            },
            Offer {
                groups: cat(&pg, &cg),
                schemes: cats(&ps, &cs),
                tls12: true,
                tls13: true,
            },
        ]
    };
    Offers {
        kx: (!g_pqc.is_empty()).then(|| {
            three(
                g_pqc.clone(),
                g_cls.clone(),
                all_schemes.clone(),
                all_schemes.clone(),
            )
        }),
        sig: (!s_pqc.is_empty())
            .then(|| three(g_sig.clone(), g_sig.clone(), s_pqc.clone(), s_cls.clone())),
        tls12_only: Offer {
            groups: g_cls,
            schemes: s_cls,
            tls12: true,
            tls13: false,
        },
    }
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

    fn names(o: &Offer) -> Vec<String> {
        o.group_names()
    }
    fn cls() -> Vec<&'static str> {
        vec!["x25519", "secp256r1", "secp384r1"]
    }
    const PQC4: [&str; 4] = [
        "X25519MLKEM768",
        "SecP256r1MLKEM768",
        "MLKEM768",
        "MLKEM1024",
    ];

    #[test]
    fn nist_policy_offers() {
        let o = Ontology::embedded();
        let r = offers(&o, o.policy("nist").unwrap(), 1);
        let kx = r.kx.unwrap();
        assert_eq!(names(&kx[0]), PQC4);
        assert!(!kx[0].tls12);
        assert_eq!(names(&kx[1]), cls());
        assert!(kx[1].tls12);
        let both: Vec<&str> = PQC4.into_iter().chain(cls()).collect();
        assert_eq!(names(&kx[2]), both);
        assert!(kx[2].tls12);
        let sig = r.sig.unwrap();
        assert_eq!(sig[0].scheme_names(), ["mldsa44", "mldsa65", "mldsa87"]);
        assert!(!sig[0].tls12);
        assert!(sig[1].scheme_names().iter().all(|n| !n.contains("mldsa")));
        assert!(sig[1].tls12);
        assert_eq!(
            &sig[2].scheme_names()[..3],
            ["mldsa44", "mldsa65", "mldsa87"]
        );
        assert_eq!(sig[2].scheme_names().len(), 13);
    }

    #[test]
    fn the_minimum_category_filters_the_pqc_offer() {
        let o = Ontology::embedded();
        let r = offers(&o, o.policy("nist").unwrap(), 5);
        assert_eq!(names(&r.kx.unwrap()[0]), ["MLKEM1024"]);
        assert_eq!(r.sig.unwrap()[0].scheme_names(), ["mldsa87"]);
    }

    #[test]
    fn cnsa_counts_no_hybrid() {
        let o = Ontology::embedded();
        let r = offers(&o, o.policy("cnsa-2.0").unwrap(), 5);
        assert_eq!(names(&r.kx.unwrap()[0]), ["MLKEM1024"]);
    }

    #[test]
    fn hybrid_deny_leaves_pure_groups() {
        let o = Ontology::embedded();
        let p = Policy {
            hybrid: crate::ontology::HybridSetting::Deny,
            ..o.policy("nist").unwrap().clone()
        };
        let r = offers(&o, &p, 3);
        assert_eq!(names(&r.kx.unwrap()[0]), ["MLKEM768", "MLKEM1024"]);
    }

    #[test]
    fn no_pqc_group_means_no_offer_set() {
        let o = Ontology::embedded();
        let p = Policy {
            allowed: vec![],
            hybrid: crate::ontology::HybridSetting::Deny,
            ..o.policy("nist").unwrap().clone()
        };
        let r = offers(&o, &p, 1);
        assert!(r.kx.is_none() && r.sig.is_none());
    }

    #[test]
    fn tls12_only_is_classical() {
        let o = Ontology::embedded();
        let t = offers(&o, o.policy("nist").unwrap(), 1).tls12_only;
        assert!(t.tls12 && !t.tls13);
        assert_eq!(names(&t), cls());
        assert!(t.scheme_names().iter().all(|n| !n.contains("mldsa")));
        assert!(!t.schemes.is_empty());
    }
}
