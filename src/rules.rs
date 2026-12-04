//! Syntax rules: which library symbols mean which cryptographic algorithm.
//! This module defines the data format and the loader; matching happens elsewhere.
use crate::model::{Kind, Observer, Primitive};
use crate::ontology::Ontology;
use crate::report::text::escape;
use anyhow::{Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Lang {
    Go,
    Python,
    JavaScript,
    TypeScript,
    Rust,
    Java,
    C,
    Cpp,
    CSharp,
}

/// The call counts only when the argument at `index` (or keyword argument `key`) equals one of the
/// values, ignoring case. A value ending in `*` matches every argument that starts with the rest;
/// one starting with `*` matches whatever comes before the rest (`*withRSA*`).
/// The argument is a string literal or a resolved name.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArgMatch {
    #[serde(default)]
    pub index: Option<usize>,
    #[serde(default)]
    pub key: Option<String>,
    #[serde(default)]
    pub equals_any: Vec<String>,
}

/// Where the key size of a finding comes from. YAML: `{arg: 1}`, `{kwarg: key_size}`,
/// `{object_key: {arg: 1, key: modulusLength}}`, `{fixed: 2048}` or `unknown`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "KeySizeYaml")]
pub enum KeySizeFrom {
    Arg(usize),
    Kwarg(String),
    ObjectKey { arg: usize, key: String },
    Fixed(u32),
    Unknown,
}

// serde_yaml_ng reads enums as YAML tags, so the map spelling goes through this type.
#[derive(Deserialize)]
#[serde(untagged)]
enum KeySizeYaml {
    Word(String),
    Map(KeySizeMap),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeySizeMap {
    arg: Option<usize>,
    kwarg: Option<String>,
    object_key: Option<ObjectKey>,
    fixed: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ObjectKey {
    arg: usize,
    key: String,
}

impl TryFrom<KeySizeYaml> for KeySizeFrom {
    type Error = String;
    fn try_from(y: KeySizeYaml) -> Result<Self, String> {
        match y {
            KeySizeYaml::Word(w) if w == "unknown" => Ok(Self::Unknown),
            KeySizeYaml::Word(w) => Err(format!(
                "key_size {w:?}: not `unknown` and not a map; write `unknown` or a map such as {{arg: 1}}"
            )),
            KeySizeYaml::Map(m) => match (m.arg, m.kwarg, m.object_key, m.fixed) {
                (Some(a), None, None, None) => Ok(Self::Arg(a)),
                (None, Some(k), None, None) => Ok(Self::Kwarg(k)),
                (None, None, Some(o), None) => Ok(Self::ObjectKey {
                    arg: o.arg,
                    key: o.key,
                }),
                (None, None, None, Some(n)) => Ok(Self::Fixed(n)),
                _ => Err(
                    "key_size names none or several of arg, kwarg, object_key, fixed; keep exactly one"
                        .into(),
                ),
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub kind: Kind,
    #[serde(default)]
    pub algorithm: Option<String>,
    pub primitive: Primitive,
    pub lang: Lang,
    /// Qualified names; a trailing `*` matches any rest.
    #[serde(default)]
    pub symbols: Vec<String>,
    #[serde(default)]
    pub imports: Vec<String>,
    #[serde(default)]
    pub arg: Option<ArgMatch>,
    /// Selection: fires when this argument is not a string literal.
    #[serde(default)]
    pub selector_arg: Option<usize>,
    /// Selection: argument 0 must resolve to this module (glob).
    #[serde(default)]
    pub selector_module: Option<String>,
    #[serde(default)]
    pub key_size: Option<KeySizeFrom>,
    #[serde(default)]
    pub long_lived: bool,
    #[serde(default)]
    pub counterparty_hint: Option<String>,
    #[serde(default)]
    pub observers: Vec<Observer>,
    /// Set by the loader, never read from YAML.
    #[serde(skip)]
    pub embedded: bool,
    /// The file the rule came from (`data/rules/go.yaml`, a user rule file). Set by the loader.
    #[serde(skip)]
    pub source: String,
}

#[derive(Debug, Clone, Default)]
pub struct RuleSet {
    pub rules: Vec<Rule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleFile {
    rules: Vec<Rule>,
}

const EMBEDDED: [(&str, &str); 7] = [
    ("data/rules/go.yaml", include_str!("../data/rules/go.yaml")),
    (
        "data/rules/python.yaml",
        include_str!("../data/rules/python.yaml"),
    ),
    (
        "data/rules/javascript.yaml",
        include_str!("../data/rules/javascript.yaml"),
    ),
    (
        "data/rules/rust.yaml",
        include_str!("../data/rules/rust.yaml"),
    ),
    (
        "data/rules/java.yaml",
        include_str!("../data/rules/java.yaml"),
    ),
    ("data/rules/c.yaml", include_str!("../data/rules/c.yaml")),
    (
        "data/rules/csharp.yaml",
        include_str!("../data/rules/csharp.yaml"),
    ),
];

/// Loads the embedded rules, then the user's `(path, text)` rule files.
pub fn load_rules(user_rules_yaml: &[(String, String)], ontology: &Ontology) -> Result<RuleSet> {
    let mut rules = Vec::new();
    let mut ids = HashSet::new();
    let files = EMBEDDED.iter().map(|(p, t)| (*p, *t, true)).chain(
        user_rules_yaml
            .iter()
            .map(|(p, t)| (p.as_str(), t.as_str(), false)),
    );
    for (path, text, embedded) in files {
        let shown = escape(path);
        let file: RuleFile = serde_yaml_ng::from_str(text).map_err(|e| {
            anyhow!(
                "{shown}: {}; correct the rule file at that place",
                escape(&e.to_string())
            )
        })?;
        for mut rule in file.rules {
            let id = escape(&rule.id);
            if !matches!(rule.kind, Kind::LegacyUse | Kind::PqcUse | Kind::Selection) {
                bail!(
                    "{shown}: rule {id}: kind is not legacy-use, pqc-use or selection; set it to one of them"
                );
            }
            if let Some(a) = &rule.algorithm
                && ontology.algorithm(a).is_none()
            {
                bail!(
                    "{shown}: rule {id}: unknown algorithm {}; use a name the ontology lists, or add it in .pqc-anything/ontology.yaml",
                    escape(a)
                );
            }
            if !ids.insert(rule.id.clone()) {
                bail!(
                    "{shown}: rule {id}: duplicate rule id; give the rule an id that no other rule uses (`scan --list-rules` lists them)"
                );
            }
            if rule.symbols.is_empty() && rule.imports.is_empty() {
                bail!("{shown}: rule {id}: no symbols and no imports; list at least one of them");
            }
            // A selection fires on an unreadable argument, or it is a use whose key size is unknown.
            if rule.kind == Kind::Selection
                && rule.selector_arg.is_none()
                && rule.key_size != Some(KeySizeFrom::Unknown)
            {
                bail!(
                    "{shown}: rule {id}: a selection needs selector_arg or key_size: unknown; add one of them"
                );
            }
            rule.embedded = embedded;
            rule.source = path.to_string();
            rules.push(rule);
        }
    }
    Ok(RuleSet { rules })
}

/// Rules set in code, not in a rule file: `(id, kind, what it reads)`. An id with `<...>` is a
/// family (`screen-<algorithm>` is `screen-RSA`, `screen-AES-128`, ...). The kind is that of the
/// findings the rule gives; `/` separates kinds a rule chooses between.
pub const BUILT_IN: &[(&str, &str, &str)] = &[
    (
        "tls-groups",
        "capability",
        "TLS group lists: Go, JavaScript and C source, nginx ssl_ecdh_curve, ingress-nginx ssl-ecdh-curve",
    ),
    (
        "tls-protocols",
        "capability",
        "TLS version caps: Go and JavaScript source, nginx ssl_protocols, ingress-nginx ssl-protocols",
    ),
    (
        "nginx-config",
        "legacy-use/pqc-use",
        "algorithm names in nginx configuration",
    ),
    ("ssh-kex", "capability", "sshd_config KexAlgorithms"),
    (
        "ssh-signature",
        "legacy-use/pqc-use",
        "sshd_config keywords ending in Algorithms, other than KexAlgorithms",
    ),
    (
        "ssh-config",
        "legacy-use/pqc-use",
        "algorithm names in other sshd_config keywords",
    ),
    ("cert", "legacy-use/pqc-use", "X.509 certificates"),
    ("public-key", "legacy-use/pqc-use", "public key files"),
    ("ssh-key", "legacy-use/pqc-use", "OpenSSH public keys"),
    (
        "trust-store",
        "trust-store",
        "certificate bundles of many CAs",
    ),
    (
        "chooses-in",
        "legacy-use/pqc-use",
        "algorithm names in YAML, JSON, TOML and .env values",
    ),
    (
        "stack-go",
        "capability",
        "the Go version in go.mod or go.work, and GODEBUG settings",
    ),
    (
        "stack-rustls",
        "capability",
        "the rustls version in Cargo.toml",
    ),
    (
        "stack-node",
        "capability",
        "the Node.js version in .nvmrc, package.json engines or a Dockerfile image",
    ),
    (
        "stack-openssl",
        "capability",
        "the OpenSSL of a Dockerfile's runtime image",
    ),
    (
        "stack-openssh",
        "capability",
        "the openssh package a Dockerfile RUN line pins",
    ),
    (
        "dep-pqc-library",
        "dependency",
        "manifests: a dependency that provides PQC",
    ),
    (
        "dep-legacy-bearing",
        "dependency",
        "manifests: a dependency that carries legacy algorithms",
    ),
    (
        "screen-<algorithm>",
        "legacy-use/pqc-use",
        "algorithm names in any other text file",
    ),
    (
        "cert-manager-key",
        "legacy-use",
        "cert-manager Certificate private key algorithm and size",
    ),
    (
        "ingress-config",
        "legacy-use/pqc-use",
        "algorithm names in Kubernetes Ingress annotations",
    ),
    (
        "terraform-tls-policy",
        "capability",
        "Terraform load-balancer ssl_policy",
    ),
    (
        "terraform-kms-key-spec",
        "legacy-use/pqc-use",
        "Terraform aws_kms_key customer_master_key_spec",
    ),
    (
        "terraform-config",
        "legacy-use/pqc-use",
        "algorithm names in other Terraform string values",
    ),
];

/// One line of `scan --list-rules`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleRow {
    pub id: String,
    /// The rule file, or `built-in`.
    pub source: String,
    pub kind: String,
    pub algorithm: Option<String>,
}

/// Every rule of the set and every built-in rule, sorted by source then id.
pub fn list(set: &RuleSet) -> Vec<RuleRow> {
    let yaml = set.rules.iter().map(|r| RuleRow {
        id: r.id.clone(),
        source: r.source.clone(),
        kind: serde_json::to_value(&r.kind)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_default(),
        algorithm: r.algorithm.clone(),
    });
    let built_in = BUILT_IN.iter().map(|(id, kind, _)| RuleRow {
        id: id.to_string(),
        source: "built-in".to_string(),
        kind: kind.to_string(),
        algorithm: None,
    });
    let mut rows: Vec<RuleRow> = yaml.chain(built_in).collect();
    rows.sort_by(|a, b| (&a.source, &a.id).cmp(&(&b.source, &b.id)));
    rows
}

/// The rows as text, one line each with the fields separated by two spaces, or as JSON.
pub fn render_list(rows: &[RuleRow], json: bool) -> String {
    if json {
        return crate::report::json::render_rules(rows);
    }
    rows.iter()
        .map(|r| {
            let alg = r.algorithm.as_deref().unwrap_or("-");
            format!("{}  {}  {}  {alg}\n", r.id, r.source, r.kind)
        })
        .collect()
}

/// A pattern equals the symbol, or ends in `*` and matches every symbol that starts with the rest.
pub fn symbol_matches(pattern: &str, symbol: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => symbol.starts_with(prefix),
        None => pattern == symbol,
    }
}

impl RuleSet {
    /// Rules for a language. JavaScript rules also apply to TypeScript, C rules to C++.
    pub fn for_lang(&self, lang: Lang) -> impl Iterator<Item = &Rule> {
        self.rules.iter().filter(move |r| {
            r.lang == lang
                || (lang == Lang::TypeScript && r.lang == Lang::JavaScript)
                || (lang == Lang::Cpp && r.lang == Lang::C)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(yaml: &str) -> Vec<(String, String)> {
        vec![(".pqc-anything/rules/mine.yaml".into(), yaml.into())]
    }

    #[test]
    fn built_in_ids_are_unique_and_not_yaml_ids() {
        let set = load_rules(&[], &Ontology::embedded()).unwrap();
        let mut seen = HashSet::new();
        for (id, kind, reads) in BUILT_IN {
            assert!(seen.insert(*id), "{id} twice");
            assert!(!kind.is_empty() && !reads.is_empty(), "{id}");
            assert!(
                set.rules.iter().all(|r| r.id != *id),
                "{id} is also a YAML rule"
            );
        }
        for r in &set.rules {
            assert!(EMBEDDED.iter().any(|(p, _)| *p == r.source), "{}", r.id);
        }
    }

    #[test]
    fn symbol_patterns() {
        assert!(symbol_matches(
            "crypto/rsa.GenerateKey",
            "crypto/rsa.GenerateKey"
        ));
        assert!(symbol_matches("crypto/rsa.*", "crypto/rsa.SignPKCS1v15"));
        assert!(!symbol_matches("crypto/rsa.*", "crypto/rsaX.Sign"));
        assert!(!symbol_matches(
            "crypto/rsa.GenerateKey",
            "crypto/rsa.GenerateKeyPair"
        ));
    }

    /// Embedded rules no witness or probe can observe: a hash has no dimension, so no witness
    /// reads a posture for it (design, "Witnesses" and the dimensions under "Posture").
    const UNOBSERVABLE: &[&str] = &[
        "go-md5",
        "go-sha1",
        "python-hashlib-md5",
        "python-hashlib-sha1",
        "python-hashlib-new",
        "python-getattr-hashes",
        "python-getattr-hashlib",
        "rust-md5",
        "rust-sha1",
        "js-node-create-hash-md5",
        "js-node-create-hash-sha1",
        "js-node-create-hash-selection",
        "java-md5",
        "java-sha1",
        "java-message-digest-selection",
        "c-md5",
        "c-sha1",
        "csharp-md5",
        "csharp-sha1",
    ];

    #[test]
    fn every_embedded_rule_names_its_observers_or_is_listed() {
        let set = load_rules(&[], &Ontology::embedded()).unwrap();
        for r in &set.rules {
            let listed = UNOBSERVABLE.contains(&r.id.as_str());
            assert_ne!(r.observers.is_empty(), !listed, "{}", r.id);
        }
        for id in UNOBSERVABLE {
            assert!(set.rules.iter().any(|r| r.id == *id), "{id} is not a rule");
        }
    }

    #[test]
    fn embedded_rules_are_sound() {
        let o = Ontology::embedded();
        let set = load_rules(&[], &o).unwrap();
        assert!(!set.rules.is_empty());
        let ids: HashSet<_> = set.rules.iter().map(|r| &r.id).collect();
        assert_eq!(ids.len(), set.rules.len());
        for r in &set.rules {
            assert!(r.embedded, "{}", r.id);
            if let Some(a) = &r.algorithm {
                assert!(o.algorithm(a).is_some(), "{}", r.id);
            }
            assert!(matches!(
                r.kind,
                Kind::LegacyUse | Kind::PqcUse | Kind::Selection
            ));
        }
        let go = set
            .rules
            .iter()
            .find(|r| r.id == "go-rsa-generate-key")
            .unwrap();
        assert_eq!(go.key_size, Some(KeySizeFrom::Arg(1)));
        let js = set
            .rules
            .iter()
            .find(|r| r.id == "js-node-rsa-generate-key-pair")
            .unwrap();
        assert_eq!(
            js.key_size,
            Some(KeySizeFrom::ObjectKey {
                arg: 1,
                key: "modulusLength".into()
            })
        );
        assert_eq!(js.arg.as_ref().unwrap().equals_any, ["rsa", "rsa-pss"]);
    }

    #[test]
    fn key_size_spellings() {
        let y = "rules:\n  - {id: a, kind: legacy-use, primitive: hash, lang: go, symbols: [x.A], key_size: unknown}\n  - {id: b, kind: legacy-use, primitive: hash, lang: go, symbols: [x.B], key_size: {fixed: 2048}}\n  - {id: c, kind: legacy-use, primitive: hash, lang: go, symbols: [x.C], key_size: {kwarg: bits}}\n";
        let o = Ontology::embedded();
        let embedded = load_rules(&[], &o).unwrap().rules.len();
        let set = load_rules(&user(y), &o).unwrap();
        let k: Vec<_> = set.rules[embedded..]
            .iter()
            .map(|r| r.key_size.clone().unwrap())
            .collect();
        assert_eq!(
            k,
            [
                KeySizeFrom::Unknown,
                KeySizeFrom::Fixed(2048),
                KeySizeFrom::Kwarg("bits".into())
            ]
        );
    }

    #[test]
    fn for_lang_includes_javascript_rules_for_typescript() {
        let set = load_rules(&[], &Ontology::embedded()).unwrap();
        let js = set
            .rules
            .iter()
            .filter(|r| r.lang == Lang::JavaScript)
            .count();
        assert!(js > 0);
        assert_eq!(set.for_lang(Lang::TypeScript).count(), js);
        assert!(
            set.for_lang(Lang::TypeScript)
                .all(|r| r.lang == Lang::JavaScript)
        );
        assert!(set.for_lang(Lang::Go).all(|r| r.lang == Lang::Go));
    }

    #[test]
    fn a_user_rule_cannot_reuse_an_embedded_id() {
        let y = "rules:\n  - {id: go-md5, kind: legacy-use, primitive: hash, lang: go, symbols: [x.Y]}\n";
        let e = load_rules(&user(y), &Ontology::embedded())
            .unwrap_err()
            .to_string();
        assert!(e.contains("go-md5") && e.contains("mine.yaml"), "{e}");
    }

    #[test]
    fn a_user_rule_is_marked() {
        let y = "rules:\n  - {id: mine, kind: legacy-use, algorithm: SHA-1, primitive: hash, lang: go, symbols: [x.Y]}\n";
        let set = load_rules(&user(y), &Ontology::embedded()).unwrap();
        let r = set.rules.iter().find(|r| r.id == "mine").unwrap();
        assert!(!r.embedded);
        assert!(
            set.rules
                .iter()
                .filter(|r| r.id != "mine")
                .all(|r| r.embedded)
        );
    }

    #[test]
    fn a_user_rule_with_an_unknown_algorithm_is_an_error() {
        let y = "rules:\n  - {id: mine, kind: legacy-use, algorithm: NoSuchAlg, primitive: hash, lang: go}\n";
        let e = load_rules(&user(y), &Ontology::embedded())
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("mine") && e.contains("NoSuchAlg") && e.contains("mine.yaml"),
            "{e}"
        );
    }

    #[test]
    fn bad_yaml_and_bad_kind_are_errors() {
        let o = Ontology::embedded();
        let e = load_rules(&user("rules: [oops"), &o)
            .unwrap_err()
            .to_string();
        assert!(e.contains("mine.yaml"), "{e}");
        let y = "rules:\n  - {id: k, kind: capability, primitive: hash, lang: go}\n";
        let e = load_rules(&user(y), &o).unwrap_err().to_string();
        assert!(e.contains("rule k") && e.contains("mine.yaml"), "{e}");
    }

    #[test]
    fn a_rule_must_name_symbols_or_imports() {
        let y = "rules:\n  - {id: empty, kind: legacy-use, algorithm: MD5, primitive: hash, lang: go}\n";
        let e = load_rules(&user(y), &Ontology::embedded())
            .unwrap_err()
            .to_string();
        assert!(e.contains("rule empty") && e.contains("symbols"), "{e}");
        let y = "rules:\n  - {id: imp, kind: legacy-use, algorithm: MD5, primitive: hash, lang: go, imports: [x]}\n";
        assert!(load_rules(&user(y), &Ontology::embedded()).is_ok());
    }

    #[test]
    fn a_selection_must_say_what_is_unreadable() {
        let o = Ontology::embedded();
        let y =
            "rules:\n  - {id: sel, kind: selection, primitive: hash, lang: go, symbols: [x.Y]}\n";
        let e = load_rules(&user(y), &o).unwrap_err().to_string();
        assert!(e.contains("rule sel") && e.contains("selector_arg"), "{e}");
        for ok in ["selector_arg: 0", "key_size: unknown"] {
            let y = format!(
                "rules:\n  - {{id: sel, kind: selection, primitive: hash, lang: go, symbols: [x.Y], {ok}}}\n"
            );
            assert!(load_rules(&user(&y), &o).is_ok(), "{ok}");
        }
    }
}
