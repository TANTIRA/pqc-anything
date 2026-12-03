//! Certificates, public keys and trust stores.
use super::screen::use_kind;
use crate::model::{Evidence, Finding, KeySize, Kind, PathClass, Primitive};
use crate::ontology::{Algorithm, Ontology};
use x509_parser::oid_registry::OidRegistry;
use x509_parser::pem::Pem;
use x509_parser::prelude::*;
use x509_parser::public_key::PublicKey;

/// A trust store is this many CA certificates or more.
const TRUST_STORE_MIN: usize = 5;
/// shortcut: at most this many certificates are read from one file, so a huge bundle cannot
/// exhaust memory; raise it if a real store is larger.
const MAX_CERTS: usize = 10_000;

const CERT_EXT: &[&str] = &["pem", "crt", "cer", "der", "key", "pub"];
const STORE_EXT: &[&str] = &["p12", "pfx", "jks", "keystore"];

fn ext_in(path: &str, list: &[&str]) -> bool {
    path.rsplit_once('.')
        .is_some_and(|(_, e)| list.iter().any(|x| x.eq_ignore_ascii_case(e)))
}

pub fn is_cert_or_key(path: &str, head: &[u8]) -> bool {
    ext_in(path, CERT_EXT) || head.starts_with(b"-----BEGIN")
}

pub fn is_key_store(path: &str) -> bool {
    ext_in(path, STORE_EXT)
}

pub enum CertOutcome {
    Findings(Vec<Finding>),
    Unreadable(String),
}

fn unreadable(why: &str) -> CertOutcome {
    CertOutcome::Unreadable(why.to_string())
}

/// What one certificate or key says, before it becomes a finding.
struct Facts<'a> {
    key: &'a Algorithm,
    /// The key name that goes into `matched`: the algorithm, or `ECDSA-<curve>`.
    key_name: String,
    key_size: Option<KeySize>,
    /// The signature algorithm and its short name; `None` for a bare public key.
    sig: Option<(&'a Algorithm, String)>,
    ca: bool,
}

pub fn cert_findings(path: &str, bytes: &[u8], ont: &Ontology) -> CertOutcome {
    if bytes.starts_with(b"ssh-") || bytes.starts_with(b"ecdsa-sha2-") {
        return ssh_finding(path, bytes, ont);
    }
    let mut facts = vec![];
    if bytes.windows(10).any(|w| w == b"-----BEGIN") {
        for pem in Pem::iter_from_buffer(bytes).take(MAX_CERTS) {
            let Ok(pem) = pem else {
                return unreadable("PEM block is damaged");
            };
            if pem.label.contains("PRIVATE KEY") {
                return unreadable("private key, not read");
            }
            let f = match pem.label.as_str() {
                "CERTIFICATE" | "TRUSTED CERTIFICATE" => cert_facts(&pem.contents, ont),
                "PUBLIC KEY" => spki_facts(&pem.contents, ont),
                _ => continue,
            };
            match f {
                Ok(f) => facts.extend(f),
                Err(why) => return unreadable(why),
            }
        }
    } else {
        match cert_facts(bytes, ont) {
            Ok(f) => facts.extend(f),
            Err(why) => return unreadable(why),
        }
    }
    CertOutcome::Findings(findings(path, &facts))
}

/// `Ok(None)`: parsed, but an algorithm is not in the ontology, so there is no finding.
fn cert_facts<'a>(der: &[u8], ont: &'a Ontology) -> Result<Option<Facts<'a>>, &'static str> {
    let (_, cert) = parse_x509_certificate(der).map_err(|_| "not a certificate")?;
    let sig_oid = &cert.signature_algorithm.algorithm;
    let Some(sig) = ont.algorithm_by_oid(&sig_oid.to_id_string()) else {
        return Ok(None);
    };
    let sig_name = OidRegistry::default()
        .with_all_crypto()
        .get(sig_oid)
        .map_or_else(|| sig.name.clone(), |e| e.sn().to_string());
    let ca = cert
        .basic_constraints()
        .ok()
        .flatten()
        .is_some_and(|b| b.value.ca);
    Ok(key_facts(cert.public_key(), ont).map(|f| Facts {
        sig: Some((sig, sig_name)),
        ca,
        ..f
    }))
}

fn spki_facts<'a>(der: &[u8], ont: &'a Ontology) -> Result<Option<Facts<'a>>, &'static str> {
    let (_, spki) = SubjectPublicKeyInfo::from_der(der).map_err(|_| "not a public key")?;
    Ok(key_facts(&spki, ont))
}

fn key_facts<'a>(spki: &SubjectPublicKeyInfo, ont: &'a Ontology) -> Option<Facts<'a>> {
    let key = ont.algorithm_by_oid(&spki.algorithm.algorithm.to_id_string())?;
    let mut key_name = key.name.clone();
    let mut bits = match spki.parsed() {
        Ok(PublicKey::RSA(r)) => r.key_size(),
        _ => 0,
    };
    // For an EC key the parameter is the curve, named in the ontology as `P-256` and so on.
    if let Some(curve) = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.as_oid().ok())
        .and_then(|o| ont.algorithm_by_oid(&o.to_id_string()))
    {
        key_name = format!("{}-{}", key.name, curve.name);
        bits = curve
            .name
            .rsplit('-')
            .next()
            .and_then(|n| n.parse().ok())
            .unwrap_or(0);
    }
    Some(Facts {
        key,
        key_name,
        key_size: (bits > 0).then_some(KeySize::Bits(bits as u32)),
        sig: None,
        ca: false,
    })
}

fn ssh_finding(path: &str, bytes: &[u8], ont: &Ontology) -> CertOutcome {
    let word = bytes
        .split(|b| b.is_ascii_whitespace())
        .next()
        .and_then(|w| std::str::from_utf8(w).ok())
        .unwrap_or("");
    let algorithm = ont.algorithm(word).or_else(|| {
        word.starts_with("ecdsa-sha2-")
            .then(|| ont.algorithm("ECDSA"))
            .flatten()
    });
    let Some(a) = algorithm else {
        return unreadable("key type not known");
    };
    let f = Facts {
        key: a,
        key_name: word.to_string(),
        key_size: None,
        sig: None,
        ca: false,
    };
    CertOutcome::Findings(one(path, "ssh-key", &f).into_iter().collect())
}

fn findings(path: &str, facts: &[Facts]) -> Vec<Finding> {
    if facts.iter().filter(|f| f.ca).count() >= TRUST_STORE_MIN {
        let mut names: Vec<String> = facts
            .iter()
            .flat_map(|f| std::iter::once(f.key).chain(f.sig.iter().map(|s| s.0)))
            .map(|a| a.name.clone())
            .collect();
        names.sort();
        names.dedup();
        let mut f = base(path, "trust-store", Primitive::Signature, "trust-store");
        f.kind = Kind::TrustStore;
        f.algorithms = names;
        f.long_lived = true;
        return vec![f];
    }
    facts
        .iter()
        .filter_map(|f| {
            one(
                path,
                if f.sig.is_some() {
                    "cert"
                } else {
                    "public-key"
                },
                f,
            )
        })
        .collect()
}

/// The weaker of the key and the signature algorithm decides the kind and the algorithm.
fn one(path: &str, rule: &str, f: &Facts) -> Option<Finding> {
    let legacy = |a: &&Algorithm| use_kind(a) == Some(Kind::LegacyUse);
    let pick = [Some(f.key), f.sig.as_ref().map(|s| s.0)]
        .into_iter()
        .flatten()
        .find(legacy)
        .unwrap_or(f.key);
    let matched = match &f.sig {
        Some((_, s)) => format!("{}/{s}", f.key_name),
        None => f.key_name.clone(),
    };
    let mut x = base(path, rule, Primitive::Signature, &matched);
    x.kind = use_kind(pick)?;
    x.algorithm = Some(pick.name.clone());
    x.key_size = f.key_size.clone();
    x.category = pick.category;
    x.long_lived = f.ca;
    Some(x)
}

fn base(path: &str, rule: &str, primitive: Primitive, matched: &str) -> Finding {
    Finding {
        id: String::new(),
        kind: Kind::LegacyUse,
        rule: rule.to_string(),
        algorithm: None,
        algorithms: vec![],
        primitive,
        key_size: None,
        category: None,
        capability: None,
        capability_source: None,
        long_lived: false,
        path: path.to_string(),
        line: 1,
        function: None,
        matched: matched.to_string(),
        evidence: Evidence::Certificate,
        path_class: PathClass::Product,
        asset: None,
        dimension: None,
        tier: None,
        stage: None,
        labels: vec![],
        observers: vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Evidence, KeySize, Kind, Primitive};

    fn run(name: &str) -> CertOutcome {
        let p = format!("{}/tests/fixtures/certs/{name}", env!("CARGO_MANIFEST_DIR"));
        cert_findings(name, &std::fs::read(p).unwrap(), &Ontology::embedded())
    }
    fn findings(name: &str) -> Vec<Finding> {
        match run(name) {
            CertOutcome::Findings(f) => f,
            CertOutcome::Unreadable(r) => panic!("{name}: {r}"),
        }
    }
    fn one(name: &str) -> Finding {
        let mut f = findings(name);
        assert_eq!(f.len(), 1, "{name}");
        f.remove(0)
    }

    #[test]
    fn rsa_leaf() {
        let f = one("rsa2048-leaf.crt");
        assert_eq!(f.kind, Kind::LegacyUse);
        assert_eq!(f.algorithm.as_deref(), Some("RSA"));
        assert_eq!(f.key_size, Some(KeySize::Bits(2048)));
        assert_eq!(f.primitive, Primitive::Signature);
        assert!(!f.long_lived);
        assert_eq!(f.matched, "RSA/sha256WithRSAEncryption");
        assert_eq!(f.rule, "cert");
        assert_eq!(f.evidence, Evidence::Certificate);
    }

    #[test]
    fn ca_certificate_is_long_lived() {
        assert!(one("rsa-ca.crt").long_lived);
    }

    #[test]
    fn ec_leaf() {
        let f = one("ec-p256-leaf.crt");
        assert_eq!(f.algorithm.as_deref(), Some("ECDSA"));
        assert!(f.matched.starts_with("ECDSA-P-256/"), "{}", f.matched);
        assert_eq!(f.kind, Kind::LegacyUse);
    }

    #[test]
    fn pqc_chain() {
        let f = one("mldsa65-leaf-by-mldsa-ca.crt");
        assert_eq!(f.kind, Kind::PqcUse);
        assert_eq!(f.algorithm.as_deref(), Some("ML-DSA-65"));
        assert_eq!(f.category, Some(3));
        let f = one("mldsa65-leaf-by-rsa-ca.crt");
        assert_eq!(f.kind, Kind::LegacyUse);
        assert_eq!(f.algorithm.as_deref(), Some("RSA"));
        assert_eq!(f.matched, "ML-DSA-65/sha256WithRSAEncryption");
    }

    #[test]
    fn a_renewed_certificate_is_the_same_finding() {
        let (a, b) = (one("rsa2048-leaf.crt"), one("rsa2048-leaf-renewed.crt"));
        assert_eq!((a.rule, a.matched), (b.rule, b.matched));
    }

    #[test]
    fn trust_store_is_one_finding() {
        let f = one("bundle-6-cas.pem");
        assert_eq!(f.kind, Kind::TrustStore);
        assert_eq!(f.algorithms, ["ECDSA", "RSA"]);
        assert!(f.long_lived);
    }

    #[test]
    fn ssh_public_key() {
        let f = one("id_rsa.pub");
        assert_eq!(f.kind, Kind::LegacyUse);
        assert_eq!(f.algorithm.as_deref(), Some("RSA"));
        assert_eq!(f.rule, "ssh-key");
    }

    #[test]
    fn garbage_is_unreadable_not_a_panic() {
        assert!(matches!(run("garbage.pem"), CertOutcome::Unreadable(_)));
        let ont = Ontology::embedded();
        for b in [
            &b""[..],
            b"-----BEGIN CERTIFICATE-----",
            b"\x30\x82\xff\xff",
            b"ssh-rsa",
        ] {
            let _ = cert_findings("x", b, &ont);
        }
    }

    #[test]
    fn private_keys_are_not_read() {
        let pem = b"-----BEGIN PRIVATE KEY-----\nQUJD\n-----END PRIVATE KEY-----\n";
        match cert_findings("a.key", pem, &Ontology::embedded()) {
            CertOutcome::Unreadable(r) => assert_eq!(r, "private key, not read"),
            _ => panic!(),
        }
    }

    #[test]
    fn no_key_material_in_any_field() {
        for n in [
            "rsa2048-leaf.crt",
            "rsa-ca.crt",
            "ec-p256-leaf.crt",
            "mldsa65-leaf-by-rsa-ca.crt",
            "bundle-6-cas.pem",
            "id_rsa.pub",
        ] {
            for f in findings(n) {
                let s = format!("{f:?}");
                assert!(!s.contains("MII") && !s.contains("AAAA"), "{n}: {s}");
            }
        }
    }

    #[test]
    fn key_stores_are_named() {
        for n in ["a/server.p12", "x.pfx", "k.jks", "a.keystore"] {
            assert!(is_key_store(n), "{n}");
        }
        assert!(!is_key_store("a.pem"));
        assert!(is_cert_or_key("a/b.CRT", b""));
        assert!(is_cert_or_key("noext", b"-----BEGIN X"));
        assert!(!is_cert_or_key("a.rs", b"fn main"));
    }
}
