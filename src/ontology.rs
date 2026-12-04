//! The embedded ontology: algorithms, policies and libraries, and the lookups over them.
use crate::model::Primitive;
use crate::report::text::escape;
use anyhow::{Result, bail};
use serde::Deserialize;
use std::collections::HashMap;
use std::ops::RangeInclusive;

/// The NIST security categories a policy or asset may ask for.
pub const CATEGORIES: RangeInclusive<u8> = 1..=5;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HybridSetting {
    Allow,
    Ask,
    Deny,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Algorithm {
    pub name: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    pub primitive: Primitive,
    #[serde(default)]
    pub standard: Option<String>,
    pub quantum_vulnerable: bool,
    #[serde(default)]
    pub category: Option<u8>,
    #[serde(default)]
    pub hybrid: bool,
    #[serde(default)]
    pub pre_standard: bool,
    /// Broken or too small to rely on, although not quantum-vulnerable.
    #[serde(default)]
    pub weak: bool,
    /// Dotted OIDs of the key and of the signature algorithms that use this entry.
    #[serde(default)]
    pub oid: Vec<String>,
    /// The text screen matches the name and aliases only in the case written: the name is also
    /// an ordinary word or abbreviation in lower case ("des" in French and Spanish).
    #[serde(default)]
    pub screen_exact_case: bool,
}

impl Algorithm {
    /// Key establishment, signature or public-key encryption: where a PQC name can exist.
    pub fn is_asymmetric(&self) -> bool {
        matches!(
            self.primitive,
            Primitive::KeyEstablishment | Primitive::Signature | Primitive::PublicKeyEncryption
        )
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Policy {
    pub name: String,
    pub allowed: Vec<String>,
    pub hybrid: HybridSetting,
    pub deadline: String,
    #[serde(default)]
    pub deprecated_after: Option<String>,
    pub min_category: u8,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Library {
    pub ecosystem: String,
    pub package: String,
    #[serde(default)]
    pub provides: Vec<String>,
    pub source: String,
}

#[derive(Debug, Clone, Deserialize)]
struct Data {
    #[serde(default)]
    algorithms: Vec<Algorithm>,
    #[serde(default)]
    policies: Vec<Policy>,
    #[serde(default)]
    libraries: Vec<Library>,
    #[serde(default)]
    legacy_bearing: Vec<Library>,
}

#[derive(Debug, Clone)]
pub struct Ontology {
    data: Data,
    by_name: HashMap<String, usize>,
    by_oid: HashMap<String, usize>,
}

fn key(s: &str) -> String {
    s.to_lowercase()
}

impl Ontology {
    #[expect(
        clippy::expect_used,
        reason = "data/ontology.yaml is compiled in and checked by the ontology tests"
    )]
    pub fn embedded() -> Ontology {
        let data: Data = serde_yaml_ng::from_str(include_str!("../data/ontology.yaml"))
            .expect("embedded ontology parses");
        Self::build(data).expect("embedded ontology is consistent")
    }

    fn build(data: Data) -> Result<Ontology> {
        let (mut by_name, mut by_oid) = (HashMap::new(), HashMap::new());
        for (i, a) in data.algorithms.iter().enumerate() {
            for n in std::iter::once(&a.name).chain(&a.aliases) {
                if by_name.insert(key(n), i).is_some() {
                    bail!(
                        "algorithm name or alias {} is defined twice; remove or rename one of them",
                        escape(n)
                    );
                }
            }
            for o in &a.oid {
                if by_oid.insert(o.clone(), i).is_some() {
                    bail!("OID {} is defined twice; remove one of them", escape(o));
                }
            }
        }
        Ok(Ontology {
            data,
            by_name,
            by_oid,
        })
    }

    /// Adds entries from a YAML file. An addition may not redefine anything already present.
    pub fn with_additions(mut self, yaml: &str) -> Result<Ontology> {
        let add: Data = serde_yaml_ng::from_str(yaml).map_err(|e| {
            anyhow::anyhow!("{}; correct the YAML at that place", escape(&e.to_string()))
        })?;
        for p in &add.policies {
            if self.policy(&p.name).is_some() {
                bail!(
                    "policy {} already exists; give the new policy another name",
                    escape(&p.name)
                );
            }
            if !CATEGORIES.contains(&p.min_category) {
                bail!(
                    "policy {}: min_category is outside {} to {}; set a number in that range",
                    escape(&p.name),
                    CATEGORIES.start(),
                    CATEGORIES.end()
                );
            }
        }
        for l in &add.libraries {
            if self.library(&l.ecosystem, &l.package).is_some() {
                bail!(
                    "library {}:{} already exists; remove it from ontology.yaml",
                    escape(&l.ecosystem),
                    escape(&l.package)
                );
            }
        }
        for l in &add.legacy_bearing {
            if self.legacy_bearing(&l.ecosystem, &l.package) {
                bail!(
                    "legacy-bearing library {}:{} already exists; remove it from ontology.yaml",
                    escape(&l.ecosystem),
                    escape(&l.package)
                );
            }
        }
        self.data.algorithms.extend(add.algorithms);
        self.data.policies.extend(add.policies);
        self.data.libraries.extend(add.libraries);
        self.data.legacy_bearing.extend(add.legacy_bearing);
        Self::build(self.data)
    }

    pub fn algorithm(&self, name_or_alias: &str) -> Option<&Algorithm> {
        self.by_name
            .get(&key(name_or_alias))
            .map(|&i| &self.data.algorithms[i])
    }

    /// The algorithm whose name or an alias is exactly `name`. Protocol names on the wire are
    /// exact; `algorithm` ignores case.
    pub fn algorithm_exact(&self, name: &str) -> Option<&Algorithm> {
        self.algorithm(name)
            .filter(|a| a.name == name || a.aliases.iter().any(|x| x == name))
    }

    pub fn algorithm_by_oid(&self, oid: &str) -> Option<&Algorithm> {
        self.by_oid.get(oid).map(|&i| &self.data.algorithms[i])
    }

    pub fn algorithms(&self) -> &[Algorithm] {
        &self.data.algorithms
    }

    pub fn libraries(&self) -> &[Library] {
        &self.data.libraries
    }

    pub fn policy(&self, name: &str) -> Option<&Policy> {
        self.data.policies.iter().find(|p| p.name == name)
    }

    fn canonical(&self, name: &str) -> String {
        self.algorithm(name)
            .map_or_else(|| key(name), |a| key(&a.name))
    }

    /// A hybrid group is governed by the hybrid setting, not by the allowed list.
    pub fn allows(&self, policy: &Policy, algorithm: &str) -> bool {
        if self.algorithm(algorithm).is_some_and(|a| a.hybrid) {
            return policy.hybrid != HybridSetting::Deny;
        }
        let want = self.canonical(algorithm);
        policy.allowed.iter().any(|a| self.canonical(a) == want)
    }

    pub fn counts_as_pqc(&self, algorithm: &str, policy: &Policy, min_category: u8) -> bool {
        let Some(a) = self.algorithm(algorithm) else {
            return false;
        };
        if !a.is_asymmetric()
            || a.quantum_vulnerable
            || a.pre_standard
            || !self.allows(policy, algorithm)
        {
            return false;
        }
        if a.hybrid && policy.hybrid != HybridSetting::Allow {
            return false; // `ask` leaves the decision to a human
        }
        // LMS and XMSS carry no category; min_category does not apply to them.
        a.category.is_none_or(|c| c >= min_category)
    }

    pub fn library(&self, ecosystem: &str, package: &str) -> Option<&Library> {
        find(&self.data.libraries, ecosystem, package)
    }

    pub fn legacy_bearing(&self, ecosystem: &str, package: &str) -> bool {
        find(&self.data.legacy_bearing, ecosystem, package).is_some()
    }
}

fn find<'a>(list: &'a [Library], ecosystem: &str, package: &str) -> Option<&'a Library> {
    list.iter()
        .find(|l| l.ecosystem == ecosystem && key(&l.package) == key(package))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn o() -> Ontology {
        Ontology::embedded()
    }
    #[test]
    fn categories_follow_the_spec_table() {
        for (n, c) in [
            ("ML-KEM-512", 1),
            ("ML-KEM-768", 3),
            ("ML-KEM-1024", 5),
            ("ML-DSA-44", 2),
            ("ML-DSA-65", 3),
            ("ML-DSA-87", 5),
            ("X25519MLKEM768", 3),
            ("SecP384r1MLKEM1024", 5),
        ] {
            assert_eq!(o().algorithm(n).unwrap().category, Some(c), "{n}");
        }
        assert!(o().algorithm("X25519MLKEM768").unwrap().hybrid);
        assert_eq!(o().algorithm("LMS").unwrap().category, None);
    }
    #[test]
    fn policies_follow_the_spec() {
        let n = o();
        let nist = n.policy("nist").unwrap();
        assert_eq!(
            (nist.min_category, &nist.hybrid),
            (1, &HybridSetting::Allow)
        );
        assert_eq!(nist.deadline, "2035-12-31");
        assert_eq!(nist.deprecated_after.as_deref(), Some("2030-12-31"));
        let c = n.policy("cnsa-2.0").unwrap();
        assert_eq!((c.min_category, &c.hybrid), (5, &HybridSetting::Ask));
        assert_eq!(c.deadline, "2031-12-31");
        for no in [
            "SLH-DSA-SHA2-128s",
            "HSS",
            "XMSS^MT",
            "HashML-DSA-87",
            "ML-KEM-768",
        ] {
            assert!(!n.allows(c, no), "{no}");
        }
        for yes in ["ML-KEM-1024", "ML-DSA-87", "LMS", "XMSS", "AES-256"] {
            assert!(n.allows(c, yes), "{yes}");
        }
    }
    #[test]
    fn what_counts_as_the_pqc_kind() {
        let n = o();
        let nist = n.policy("nist").unwrap();
        let cnsa = n.policy("cnsa-2.0").unwrap();
        assert!(n.counts_as_pqc("X25519MLKEM768", nist, 1));
        assert!(!n.counts_as_pqc("X25519MLKEM768", nist, 5)); // below the minimum category
        assert!(!n.counts_as_pqc("X25519MLKEM768", cnsa, 5));
        assert!(n.counts_as_pqc("ML-KEM-1024", cnsa, 5));
        assert!(!n.counts_as_pqc("X25519", nist, 1));
        assert!(!n.counts_as_pqc("AES-256", cnsa, 5)); // not a key-establishment or signature
        assert!(!n.counts_as_pqc("SHA-384", nist, 1));
        assert!(!n.counts_as_pqc("Kyber768", nist, 1)); // pre-standard: no policy allows it
        let deny = Policy {
            hybrid: HybridSetting::Deny,
            ..nist.clone()
        };
        assert!(!n.counts_as_pqc("X25519MLKEM768", &deny, 1));
    }
    #[test]
    fn aliases_resolve() {
        assert_eq!(
            o().algorithm("mlkem768x25519-sha256").unwrap().name,
            "mlkem768x25519-sha256"
        );
        assert_eq!(
            o().algorithm("mlkem768x25519-sha256").unwrap().category,
            Some(3)
        );
        assert_eq!(o().algorithm("prime256v1").unwrap().name, "P-256");
        assert_eq!(o().algorithm("secp256r1").unwrap().name, "P-256");
        assert!(o().algorithm("Dilithium3").unwrap().pre_standard);
        assert!(o().algorithm("rsa").unwrap().quantum_vulnerable);
    }
    #[test]
    fn legacy_bearing_libraries() {
        for (e, p) in [
            ("npm", "jsonwebtoken"),
            ("npm", "ssh2"),
            ("pypi", "paramiko"),
            ("pypi", "PyJWT"),
            ("go", "golang.org/x/crypto/ssh"),
            ("crates", "ssh2"),
            ("crates", "jsonwebtoken"),
        ] {
            assert!(o().legacy_bearing(e, p), "{e}:{p}");
        }
        assert!(!o().legacy_bearing("npm", "left-pad"));
    }
    #[test]
    fn additions_cannot_weaken_embedded_data() {
        let algo = "algorithms: [{name: RSA, primitive: signature, quantum_vulnerable: false}]";
        assert!(o().with_additions(algo).is_err());
        assert!(
            o().with_additions("policies: [{name: nist, min_category: 1, allowed: [RSA]}]")
                .is_err()
        );
        let dup = "policies: [{name: nist, min_category: 1, hybrid: allow, deadline: '2035-12-31', allowed: [RSA]}]";
        let e = o().with_additions(dup).unwrap_err().to_string();
        assert!(e.contains("policy nist already exists"), "{e}");
        let lib = "libraries: [{ecosystem: pypi, package: cryptography, source: 'x'}]";
        assert!(
            o().with_additions(lib)
                .unwrap_err()
                .to_string()
                .contains("already exists")
        );
        let legacy = "legacy_bearing: [{ecosystem: npm, package: jsonwebtoken, source: 'x'}]";
        assert!(o().with_additions(legacy).is_err());
        assert!(o()
            .with_additions("algorithms: [{name: FrodoKEM-976, primitive: key-establishment, quantum_vulnerable: false}]")
            .is_ok());
    }
    #[test]
    fn ssh_key_exchange_names() {
        let n = o();
        for name in ["mlkem768x25519-sha256", "mlkem768nistp256-sha256"] {
            let a = n.algorithm(name).unwrap();
            assert!(a.hybrid, "{name}");
            assert_eq!(a.category, Some(3), "{name}");
        }
        let short = n.algorithm("sntrup761x25519-sha512").unwrap();
        let long = n.algorithm("sntrup761x25519-sha512@openssh.com").unwrap();
        assert!(std::ptr::eq(short, long));
        let nist = n.policy("nist").unwrap();
        assert!(n.counts_as_pqc("mlkem768x25519-sha256", nist, 1));
        assert!(!n.counts_as_pqc("sntrup761x25519-sha512", nist, 1));
        let cnsa = n.policy("cnsa-2.0").unwrap();
        assert!(!n.counts_as_pqc("mlkem768x25519-sha256", cnsa, 5));
    }
}
