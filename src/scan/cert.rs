//! Certificates, public keys and trust stores.
use super::Outcome;
use super::screen::use_kind;
use crate::model::{Evidence, Finding, KeySize, Kind, Observer, PathClass, Primitive};
use crate::ontology::{Algorithm, Ontology};
use x509_parser::der_parser::oid::Oid;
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

/// `Err` holds the reason an algorithm was not understood.
type Read<'a> = Result<Facts<'a>, String>;

fn missing(oid: &Oid) -> String {
    format!("algorithm not in the ontology ({})", oid.to_id_string())
}

#[derive(Default)]
struct Acc<'a> {
    facts: Vec<Facts<'a>>,
    /// CA certificates seen, also those whose algorithm is not known: they count for a store.
    cas: usize,
    unreadable: Vec<String>,
}

impl<'a> Acc<'a> {
    fn add(&mut self, n: usize, what: &str, read: Option<(bool, Read<'a>)>) {
        match read {
            None => self.unreadable.push(format!("{what} {n}: not parsed")),
            Some((ca, r)) => {
                self.cas += usize::from(ca);
                match r {
                    Ok(f) => self.facts.push(f),
                    Err(why) => self.unreadable.push(format!("{what} {n}: {why}")),
                }
            }
        }
    }
}

pub fn cert_findings(path: &str, bytes: &[u8], ont: &Ontology) -> Outcome {
    let mut out = if bytes.starts_with(b"ssh-") || bytes.starts_with(b"ecdsa-sha2-") {
        ssh_finding(path, bytes, ont)
    } else {
        let mut acc = Acc::default();
        // A DER certificate can hold the bytes `-----BEGIN` (in a name, or in data after it), so
        // DER that parses is read as DER; a PEM header is looked for only when it does not.
        let der = cert_read(bytes, ont);
        if der.is_none() && bytes.windows(10).any(|w| w == b"-----BEGIN") {
            pem_blocks(bytes, ont, &mut acc);
        } else {
            acc.add(1, "certificate", der);
            // shortcut: DER certificates after the first are noted, not read; loop if bundles appear.
            if parse_x509_certificate(bytes).is_ok_and(|(rest, _)| !rest.is_empty()) {
                acc.unreadable
                    .push("file: data after the first certificate not read".into());
            }
        }
        Outcome {
            findings: findings(path, &acc),
            unreadable: acc.unreadable,
        }
    };
    if out.findings.is_empty() && out.unreadable.is_empty() {
        out.unreadable
            .push("file: no certificate or key found".into());
    }
    out
}

fn pem_blocks<'a>(bytes: &[u8], ont: &'a Ontology, acc: &mut Acc<'a>) {
    let mut blocks = Pem::iter_from_buffer(bytes);
    for n in 1.. {
        let Some(pem) = blocks.next() else { return };
        if n > MAX_CERTS {
            acc.unreadable
                .push("file: too many blocks, the rest not read".into());
            return;
        }
        let Ok(pem) = pem else {
            acc.unreadable.push(format!("block {n}: not parsed"));
            continue;
        };
        match pem.label.as_str() {
            l if l.contains("PRIVATE KEY") => acc
                .unreadable
                .push(format!("block {n}: private key, not read")),
            "CERTIFICATE" | "TRUSTED CERTIFICATE" => {
                acc.add(n, "certificate", cert_read(&pem.contents, ont));
            }
            "PUBLIC KEY" => {
                let r = SubjectPublicKeyInfo::from_der(&pem.contents)
                    .ok()
                    .map(|(_, spki)| (false, key_facts(&spki, ont)));
                acc.add(n, "block", r);
            }
            _ => acc.unreadable.push(format!("block {n}: type not read")),
        }
    }
}

/// `None` when the bytes are not a certificate.
fn cert_read<'a>(der: &[u8], ont: &'a Ontology) -> Option<(bool, Read<'a>)> {
    let (_, cert) = parse_x509_certificate(der).ok()?;
    let ca = cert
        .basic_constraints()
        .ok()
        .flatten()
        .is_some_and(|b| b.value.ca);
    let sig_oid = &cert.signature_algorithm.algorithm;
    let facts = match ont.algorithm_by_oid(&sig_oid.to_id_string()) {
        None => Err(missing(sig_oid)),
        Some(sig) => {
            let name = OidRegistry::default()
                .with_all_crypto()
                .get(sig_oid)
                .map_or_else(|| sig.name.clone(), |e| e.sn().to_string());
            key_facts(cert.public_key(), ont).map(|f| Facts {
                sig: Some((sig, name)),
                ca,
                ..f
            })
        }
    };
    Some((ca, facts))
}

fn key_facts<'a>(spki: &SubjectPublicKeyInfo, ont: &'a Ontology) -> Read<'a> {
    let oid = &spki.algorithm.algorithm;
    let key = ont
        .algorithm_by_oid(&oid.to_id_string())
        .ok_or_else(|| missing(oid))?;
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
    Ok(Facts {
        key,
        key_name,
        key_size: (bits > 0).then_some(KeySize::Bits(bits as u32)),
        sig: None,
        ca: false,
    })
}

fn ssh_finding(path: &str, bytes: &[u8], ont: &Ontology) -> Outcome {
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
        return Outcome {
            findings: vec![],
            unreadable: vec!["key 1: type not known".into()],
        };
    };
    let f = Facts {
        key: a,
        key_name: word.to_string(),
        key_size: None,
        sig: None,
        ca: false,
    };
    Outcome {
        findings: one(path, "ssh-key", &f).into_iter().collect(),
        unreadable: vec![],
    }
}

fn findings(path: &str, acc: &Acc) -> Vec<Finding> {
    let facts = &acc.facts;
    if acc.cas >= TRUST_STORE_MIN {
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
    // The `file` witness verifies a certificate's signature. A key file carries no signature,
    // and a TLS probe sees a served certificate, which the reader cannot tell this one is.
    if rule == "cert" {
        x.observers = vec![Observer::File];
    }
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

    fn run(name: &str) -> Outcome {
        let p = format!("{}/tests/fixtures/certs/{name}", env!("CARGO_MANIFEST_DIR"));
        cert_findings(name, &std::fs::read(p).unwrap(), &Ontology::embedded())
    }
    fn findings(name: &str) -> Vec<Finding> {
        match run(name) {
            o if o.unreadable.is_empty() => o.findings,
            o => panic!("{name}: {:?}", o.unreadable),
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
        assert_eq!(f.observers, [crate::model::Observer::File]);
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
        let o = run("garbage.pem");
        assert!(o.findings.is_empty());
        assert_eq!(o.unreadable, ["certificate 1: not parsed"]);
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

    fn fixture(name: &str) -> Vec<u8> {
        let p = format!("{}/tests/fixtures/certs/{name}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read(p).unwrap()
    }
    fn on(bytes: &[u8]) -> Outcome {
        cert_findings("x.pem", bytes, &Ontology::embedded())
    }

    #[test]
    fn concatenated_der_certificates_leave_a_note_for_the_rest() {
        let der = |name: &str| {
            let bytes = fixture(name);
            Pem::iter_from_buffer(&bytes)
                .next()
                .unwrap()
                .unwrap()
                .contents
        };
        let mut two = der("rsa2048-leaf.crt");
        two.extend(der("rsa-ca.crt"));
        let o = cert_findings("two.der", &two, &Ontology::embedded());
        assert_eq!(o.findings.len(), 1, "{:?}", o.findings);
        assert_eq!(
            o.unreadable,
            ["file: data after the first certificate not read"]
        );
        let one = cert_findings("one.der", &der("rsa-ca.crt"), &Ontology::embedded());
        assert!(one.unreadable.is_empty(), "{:?}", one.unreadable);
    }

    /// An RSA-2048 DER certificate, built in memory; no private key leaves this function.
    fn rsa_der(subject: Option<&str>) -> Vec<u8> {
        let key =
            rcgen::KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, rcgen::RsaKeySize::_2048)
                .unwrap();
        let mut params =
            rcgen::CertificateParams::new(vec!["pem-marker.example".to_string()]).unwrap();
        if let Some(name) = subject {
            let mut dn = rcgen::DistinguishedName::new();
            dn.push(rcgen::DnType::CommonName, name);
            params.distinguished_name = dn;
        }
        params.self_signed(&key).unwrap().der().to_vec()
    }

    #[test]
    fn a_der_certificate_that_holds_a_pem_marker_is_still_read_as_der() {
        // A DER certificate can hold the bytes `-----BEGIN` (in a name, or in data after it).
        // It must be read as DER, not sent down the PEM path, where it yields no finding at all.
        let mut tail = rsa_der(None);
        tail.extend_from_slice(b" -----BEGIN junk\n");
        let o = cert_findings("tail.der", &tail, &Ontology::embedded());
        assert_eq!(o.findings.len(), 1, "{:?}", o.unreadable);
        assert_eq!(o.findings[0].kind, Kind::LegacyUse);
        assert_eq!(o.findings[0].algorithm.as_deref(), Some("RSA"));
        assert_eq!(
            o.unreadable,
            ["file: data after the first certificate not read"]
        );

        // The same marker inside the subject name is enough to trigger it too.
        let named = cert_findings(
            "cn.der",
            &rsa_der(Some("-----BEGIN")),
            &Ontology::embedded(),
        );
        assert!(named.unreadable.is_empty(), "{:?}", named.unreadable);
        assert_eq!(named.findings.len(), 1);
        assert_eq!(named.findings[0].algorithm.as_deref(), Some("RSA"));
    }

    #[test]
    fn private_keys_are_not_read() {
        // Split, so that scripts/check-secrets.sh finds no key block in this file.
        let pem = concat!(
            "-----BEGIN ",
            "PRIVATE KEY-----\nQUJD\n-----END PRIVATE KEY-----\n"
        )
        .as_bytes();
        let o = on(pem);
        assert!(o.findings.is_empty());
        assert_eq!(o.unreadable, ["block 1: private key, not read"]);
    }

    #[test]
    fn a_private_key_beside_a_certificate_leaves_the_certificate_read() {
        let mut b = fixture("rsa2048-leaf.crt");
        b.extend(
            concat!(
                "-----BEGIN ",
                "PRIVATE KEY-----\nbm90IGEga2V5\n-----END PRIVATE KEY-----\n"
            )
            .as_bytes(),
        );
        let o = on(&b);
        assert_eq!(o.findings.len(), 1);
        assert_eq!(o.unreadable, ["block 2: private key, not read"]);
    }

    #[test]
    fn one_broken_block_does_not_hide_the_others() {
        let mut b = fixture("rsa2048-leaf.crt");
        b.extend(fixture("garbage.pem"));
        b.extend(fixture("ec-p256-leaf.crt"));
        let o = on(&b);
        assert_eq!(o.findings.len(), 2);
        assert_eq!(o.unreadable, ["certificate 2: not parsed"]);
    }

    #[test]
    fn an_unknown_algorithm_is_reported_not_dropped() {
        let o = run("ec-sha3-leaf.crt");
        assert!(o.findings.is_empty());
        assert_eq!(
            o.unreadable,
            ["certificate 1: algorithm not in the ontology (2.16.840.1.101.3.4.3.10)"]
        );
    }

    #[test]
    fn other_block_types_and_empty_files_are_reported() {
        let o = on(b"-----BEGIN X509 CRL-----\nQUJD\n-----END X509 CRL-----\n");
        assert!(o.findings.is_empty());
        assert_eq!(o.unreadable, ["block 1: type not read"]);
        assert_eq!(on(b"").unreadable, ["certificate 1: not parsed"]);
        let o = on(b"-----BEGIN nothing here");
        assert_eq!(o.unreadable, ["block 1: not parsed"]);
        assert_eq!(on(b"just text").unreadable, ["certificate 1: not parsed"]);
    }

    #[test]
    fn oids_of_older_quantum_vulnerable_algorithms_resolve() {
        let ont = Ontology::embedded();
        for (oid, name) in [
            ("1.2.840.113549.1.1.10", "RSA"),
            ("1.2.840.113549.1.1.14", "RSA"),
            ("1.2.840.10040.4.1", "DSA"),
            ("1.2.840.10045.4.1", "ECDSA"),
            ("1.2.840.10045.4.3.1", "ECDSA"),
        ] {
            assert_eq!(ont.algorithm_by_oid(oid).unwrap().name, name, "{oid}");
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
