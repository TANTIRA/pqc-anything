use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    LegacyUse,
    PqcUse,
    Capability,
    Selection,
    Dependency,
    TrustStore,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Evidence {
    Source,
    Config,
    Certificate,
    Screened,
    Manifest,
    Imported,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PathClass {
    Product,
    Test,
    Vendor,
    Doc,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Dimension {
    KeyExchange,
    Signature,
    StoredData,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Posture {
    Classical,
    PqOffered,
    PqPreferred,
    PqRequired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Primitive {
    KeyEstablishment,
    PublicKeyEncryption,
    Signature,
    SymmetricCipher,
    Hash,
    Protocol,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CapabilityValue {
    ClassicalOnly,
    PqAvailable,
    PqOn,
    Unknown,
}

impl CapabilityValue {
    /// Order of readiness; `Unknown` has no rank.
    pub fn rank(&self) -> Option<u8> {
        match self {
            Self::ClassicalOnly => Some(0),
            Self::PqAvailable => Some(1),
            Self::PqOn => Some(2),
            Self::Unknown => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeySize {
    Bits(u32),
    Unknown,
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum KeySizeRepr {
    Bits(u32),
    Word(String),
}

impl Serialize for KeySize {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Bits(n) => s.serialize_u32(*n),
            Self::Unknown => s.serialize_str("unknown"),
        }
    }
}

impl<'de> Deserialize<'de> for KeySize {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match KeySizeRepr::deserialize(d)? {
            KeySizeRepr::Bits(n) => Ok(Self::Bits(n)),
            KeySizeRepr::Word(w) if w == "unknown" => Ok(Self::Unknown),
            KeySizeRepr::Word(w) => Err(serde::de::Error::custom(format!(
                "invalid key size {w:?}, expected a number or \"unknown\""
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Observer {
    Handshake,
    Client,
    File,
    Command,
    TlsProbe,
    SshProbe,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Label {
    Overdue,
    Deprecated,
    Transitional,
    Waived,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub kind: Kind,
    pub rule: String,
    /// `None` means the algorithm is unknown.
    pub algorithm: Option<String>,
    /// Trust store only.
    pub algorithms: Vec<String>,
    pub primitive: Primitive,
    pub key_size: Option<KeySize>,
    pub category: Option<u8>,
    pub capability: Option<CapabilityValue>,
    /// The list, or the version text, the capability was read from.
    pub capability_source: Option<String>,
    pub long_lived: bool,
    pub path: String,
    pub line: u32,
    pub function: Option<String>,
    pub matched: String,
    pub evidence: Evidence,
    pub path_class: PathClass,
    pub asset: Option<String>,
    pub dimension: Option<Dimension>,
    pub tier: Option<u8>,
    pub stage: Option<u8>,
    pub labels: Vec<Label>,
    pub observers: Vec<Observer>,
}

/// First 12 hex digits of SHA-256 over the fields joined by NUL.
/// The function field is tagged so that `None` and `Some("")` differ.
pub fn finding_id(
    rule: &str,
    path: &str,
    function: Option<&str>,
    matched: &str,
    ordinal: u32,
) -> String {
    let mut h = Sha256::new();
    for part in [rule, path] {
        h.update(part.as_bytes());
        h.update([0]);
    }
    match function {
        Some(f) => {
            h.update([1]);
            h.update(f.as_bytes());
        }
        None => h.update([0]),
    }
    h.update([0]);
    h.update(matched.as_bytes());
    h.update([0]);
    h.update(ordinal.to_string().as_bytes());
    h.finalize()
        .iter()
        .take(6)
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_is_stable_and_twelve_hex() {
        let a = finding_id(
            "go-rsa-keygen",
            "src/a.go",
            Some("NewKey"),
            "rsa.GenerateKey",
            0,
        );
        assert_eq!(a.len(), 12);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(
            a,
            finding_id(
                "go-rsa-keygen",
                "src/a.go",
                Some("NewKey"),
                "rsa.GenerateKey",
                0
            )
        );
    }

    #[test]
    fn id_changes_with_each_part() {
        let base = finding_id("r", "p", Some("f"), "m", 0);
        for other in [
            finding_id("r2", "p", Some("f"), "m", 0),
            finding_id("r", "p2", Some("f"), "m", 0),
            finding_id("r", "p", Some("f2"), "m", 0),
            finding_id("r", "p", None, "m", 0),
            finding_id("r", "p", Some("f"), "m2", 0),
            finding_id("r", "p", Some("f"), "m", 1),
        ] {
            assert_ne!(base, other);
        }
        assert_ne!(
            finding_id("ab", "c", None, "m", 0),
            finding_id("a", "bc", None, "m", 0)
        );
        assert_ne!(
            finding_id("r", "p", None, "m", 0),
            finding_id("r", "p", Some(""), "m", 0)
        );
    }

    #[test]
    fn orders() {
        use Posture::*;
        assert!(Classical < PqOffered && PqOffered < PqPreferred && PqPreferred < PqRequired);
        use CapabilityValue::*;
        assert!(ClassicalOnly.rank() < PqAvailable.rank() && PqAvailable.rank() < PqOn.rank());
        assert_eq!(Unknown.rank(), None);
    }

    #[test]
    fn spelling_follows_the_spec() {
        assert_eq!(
            serde_json::to_string(&Posture::PqPreferred).unwrap(),
            "\"pq-preferred\""
        );
        assert_eq!(
            serde_json::to_string(&Dimension::KeyExchange).unwrap(),
            "\"key_exchange\""
        );
        assert_eq!(
            serde_json::to_string(&Kind::LegacyUse).unwrap(),
            "\"legacy-use\""
        );
        assert_eq!(
            serde_json::to_string(&Kind::TrustStore).unwrap(),
            "\"trust-store\""
        );
        assert_eq!(
            serde_json::to_string(&CapabilityValue::ClassicalOnly).unwrap(),
            "\"classical-only\""
        );
        assert_eq!(
            serde_json::to_string(&PathClass::Product).unwrap(),
            "\"product\""
        );
        assert_eq!(
            serde_json::to_string(&KeySize::Unknown).unwrap(),
            "\"unknown\""
        );
        assert_eq!(serde_json::to_string(&KeySize::Bits(2048)).unwrap(), "2048");
        assert_eq!(
            serde_json::from_str::<KeySize>("\"unknown\"").unwrap(),
            KeySize::Unknown
        );
        assert_eq!(
            serde_json::from_str::<KeySize>("2048").unwrap(),
            KeySize::Bits(2048)
        );
    }
}
