//! Source rules to findings: one pass over the facts of one parsed file.
use crate::lang::{Arg, SourceFacts, Use, UseKind};
use crate::model::{Evidence, Finding, KeySize, Kind, PathClass};
use crate::ontology::Ontology;
use crate::rules::{KeySizeFrom, Lang, Rule, RuleSet, symbol_matches};
use std::collections::{HashMap, HashSet};

/// Findings with path, line, function, matched, kind, algorithm, primitive, key_size, category,
/// evidence = Source, observers and long_lived set. id, path_class, asset, dimension, tier, stage
/// and labels are left for later passes. `claimed_strings` holds the indexes of `facts.strings`
/// that belong to a matched call, so the screen skips them.
pub struct SourceResult {
    pub findings: Vec<Finding>,
    pub claimed_strings: Vec<usize>,
}

/// Each use takes the embedded rule with the longest matching pattern, plus every matching user
/// rule. An import is a finding only when no other finding in the file came from it: from a use
/// under the imported path, or from a use the import's rule also matches.
pub fn source_findings<'a>(
    path: &str,
    lang: Lang,
    facts: &'a SourceFacts,
    rules: &'a RuleSet,
    ont: &Ontology,
    group_fields: &[&str],
) -> SourceResult {
    let mut findings = vec![];
    let mut imports = vec![];
    let mut matched = vec![false; facts.uses.len()];
    let mut names: Vec<&str> = vec![];
    let groups = GroupNames::new(facts, group_fields);
    let c_like = matches!(lang, Lang::C | Lang::Cpp);
    for (i, u) in facts.uses.iter().enumerate() {
        let import = u.kind == UseKind::Import;
        // An imported name (`from hashlib import md5`) is also held to the symbols of a rule that
        // needs no argument to name its algorithm.
        let patterns = |r: &'a Rule| {
            let by_name = !import || (r.arg.is_none() && r.selector_arg.is_none());
            let imports = if import { &r.imports[..] } else { &[] };
            imports
                .iter()
                .chain(if by_name { &r.symbols[..] } else { &[] })
        };
        // The use's name: the first of symbol and `also` that some rule pattern matches.
        let name = std::iter::once(&u.symbol)
            .chain(&u.also)
            .find(|s| {
                rules
                    .for_lang(lang)
                    .any(|r| patterns(r).any(|p| symbol_matches(p, s)))
            })
            .unwrap_or(&u.symbol)
            .as_str();
        names.push(name);
        if u.kind == UseKind::Ref && groups.holds(u) {
            continue; // A name in a group-list field is not a finding on its own.
        }
        let hits: Vec<(&Rule, usize)> = rules
            .for_lang(lang)
            .filter_map(|r| {
                let len = patterns(r)
                    .filter(|p| symbol_matches(p, name))
                    .map(|p| p.len())
                    .max()?;
                (import || fires(r, u)).then_some((r, len))
            })
            .collect();
        let best = hits
            .iter()
            .filter(|(r, _)| r.embedded)
            // In C and C++ an identifier argument is a macro constant, so a rule that recognized it
            // beats a selection of the same pattern length. Elsewhere the last rule of that length
            // wins, as before: a variable named like an algorithm is a choice made elsewhere.
            .max_by_key(|(r, len)| (*len, c_like && r.kind != Kind::Selection))
            .map(|(r, _)| r.id.as_str());
        for (r, _) in hits {
            if r.embedded && Some(r.id.as_str()) != best {
                continue;
            }
            let f = finding(path, r, u, ont);
            if import {
                imports.push((f, r, name));
            } else {
                matched[i] = true;
                findings.push(f);
            }
        }
    }
    let used = MatchedSymbols::new(&names, &matched);
    for (f, r, imported) in imports {
        if !(used.any_matches(&r.symbols) || used.under(imported)) {
            findings.push(f);
        }
    }
    let claimed_strings = facts
        .strings
        .iter()
        .enumerate()
        .filter(|(_, s)| s.in_use.is_some_and(|i| matched[i]))
        .map(|(n, _)| n)
        .collect();
    SourceResult {
        findings,
        claimed_strings,
    }
}

/// For each name in a group-list field: the line ranges of those fields, sorted by start, each
/// with the furthest end so far, so a reference is looked up in log time.
struct GroupNames<'a>(HashMap<&'a str, Vec<(u32, u32)>>);

impl<'a> GroupNames<'a> {
    fn new(facts: &'a SourceFacts, group_fields: &[&str]) -> Self {
        let mut by_name: HashMap<&str, Vec<(u32, u32)>> = HashMap::new();
        let fields = facts.fields.iter();
        for f in fields.filter(|f| group_fields.contains(&f.name.as_str())) {
            if let Arg::List(l) = &f.value {
                for a in l {
                    if let Arg::Name(n) = a {
                        by_name.entry(n).or_default().push((f.line, f.end_line));
                    }
                }
            }
        }
        for ranges in by_name.values_mut() {
            ranges.sort_unstable();
            let mut furthest = 0;
            for r in ranges.iter_mut() {
                furthest = furthest.max(r.1);
                r.1 = furthest;
            }
        }
        GroupNames(by_name)
    }

    /// A reference that is one of the names in a group-list field, within the lines of that field.
    fn holds(&self, u: &Use) -> bool {
        self.0.get(u.symbol.as_str()).is_some_and(|ranges| {
            let k = ranges.partition_point(|&(start, _)| start <= u.line);
            k > 0 && ranges[k - 1].1 >= u.line
        })
    }
}

/// The names of the matched uses, sorted, and every prefix of one that ends at a word edge.
struct MatchedSymbols<'a> {
    sorted: Vec<&'a str>,
    edges: HashSet<&'a str>,
}

impl<'a> MatchedSymbols<'a> {
    fn new(names: &[&'a str], matched: &[bool]) -> Self {
        let mut sorted: Vec<&str> = names
            .iter()
            .zip(matched)
            .filter(|(_, m)| **m)
            .map(|(n, _)| *n)
            .collect();
        sorted.sort_unstable();
        sorted.dedup();
        let word = |c: char| c.is_alphanumeric() || c == '_';
        let mut edges = HashSet::new();
        for s in &sorted {
            edges.insert(*s);
            for (k, _) in s.char_indices().filter(|&(_, c)| !word(c)) {
                edges.insert(&s[..k]);
            }
        }
        MatchedSymbols { sorted, edges }
    }

    /// A matched use whose symbol one of the patterns matches (see `symbol_matches`).
    fn any_matches(&self, patterns: &[String]) -> bool {
        patterns.iter().any(|p| match p.strip_suffix('*') {
            Some(prefix) => {
                let k = self.sorted.partition_point(|s| *s < prefix);
                self.sorted.get(k).is_some_and(|s| s.starts_with(prefix))
            }
            None => self.sorted.binary_search(&p.as_str()).is_ok(),
        })
    }

    /// A matched use under the imported path: the path, then nothing or a character that ends
    /// a word.
    fn under(&self, imported: &str) -> bool {
        self.edges.contains(imported)
    }
}

fn kwarg<'a>(u: &'a Use, key: &str) -> Option<&'a Arg> {
    u.kwargs.iter().find(|(k, _)| k == key).map(|(_, a)| a)
}

/// The rule's argument filter, selector module and selector argument all hold for this call.
fn fires(r: &Rule, u: &Use) -> bool {
    if let Some(m) = &r.arg {
        let a = match (m.index, &m.key) {
            (Some(i), _) => u.args.get(i),
            (None, Some(k)) => kwarg(u, k),
            (None, None) => None,
        };
        let Some(Arg::Str(s) | Arg::Name(s)) = a else {
            return false;
        };
        let s = s.to_lowercase();
        if !m
            .equals_any
            .iter()
            .any(|v| value_matches(&v.to_lowercase(), &s))
        {
            return false;
        }
    }
    if let Some(module) = &r.selector_module
        && !matches!(u.args.first(), Some(Arg::Name(n)) if symbol_matches(module, n))
    {
        return false;
    }
    // A missing argument is not a literal either: the choice is made elsewhere.
    r.selector_arg
        .is_none_or(|i| !matches!(u.args.get(i), Some(Arg::Str(_))))
}

/// As `symbol_matches`; a leading `*` also matches any start, so `*withrsa*` holds `sha256withrsa`.
fn value_matches(pattern: &str, value: &str) -> bool {
    match pattern.strip_prefix('*') {
        Some(rest) => value
            .char_indices()
            .map(|(k, _)| k)
            .chain([value.len()])
            .any(|k| symbol_matches(rest, &value[k..])),
        None => symbol_matches(pattern, value),
    }
}

fn key_size(from: &KeySizeFrom, u: &Use) -> KeySize {
    let a = match from {
        KeySizeFrom::Fixed(n) => return KeySize::Bits(*n),
        KeySizeFrom::Unknown => return KeySize::Unknown,
        KeySizeFrom::Arg(i) => u.args.get(*i),
        KeySizeFrom::Kwarg(k) => kwarg(u, k),
        KeySizeFrom::ObjectKey { arg, key } => match u.args.get(*arg) {
            Some(Arg::Obj(kv)) => kv.iter().find(|(k, _)| k == key).map(|(_, a)| a),
            _ => None,
        },
    };
    match a {
        Some(Arg::Int(n)) => u32::try_from(*n).map_or(KeySize::Unknown, KeySize::Bits),
        _ => KeySize::Unknown,
    }
}

fn finding(path: &str, r: &Rule, u: &Use, ont: &Ontology) -> Finding {
    Finding {
        id: String::new(),
        kind: r.kind.clone(),
        rule: r.id.clone(),
        algorithm: r.algorithm.clone(),
        algorithms: vec![],
        primitive: r.primitive.clone(),
        key_size: r.key_size.as_ref().map(|k| key_size(k, u)),
        category: r
            .algorithm
            .as_deref()
            .and_then(|a| ont.algorithm(a))
            .and_then(|a| a.category),
        capability: None,
        capability_source: None,
        long_lived: r.long_lived,
        path: path.to_string(),
        line: u.line,
        function: u.function.clone(),
        matched: u.canonical.clone(),
        evidence: Evidence::Source,
        path_class: PathClass::Product,
        asset: None,
        dimension: None,
        tier: None,
        stage: None,
        labels: vec![],
        observers: r.observers.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lang::extract;
    use crate::model::{Kind, Primitive};
    use crate::rules::load_rules;

    fn run(lang: Lang, src: &str, user: &str, groups: &[&str]) -> (SourceFacts, SourceResult) {
        let ont = Ontology::embedded();
        let user: Vec<(String, String)> = if user.is_empty() {
            vec![]
        } else {
            vec![(".pqc-anything/rules/mine.yaml".into(), user.into())]
        };
        let rules = load_rules(&user, &ont).unwrap();
        let facts = extract(lang, src.as_bytes());
        let r = source_findings("a", lang, &facts, &rules, &ont, groups);
        (facts, r)
    }
    fn go(src: &str) -> Vec<Finding> {
        run(Lang::Go, src, "", &[]).1.findings
    }
    fn py(src: &str) -> Vec<Finding> {
        run(Lang::Python, src, "", &[]).1.findings
    }
    fn js(src: &str) -> Vec<Finding> {
        run(Lang::JavaScript, src, "", &[]).1.findings
    }
    fn rs(src: &str) -> Vec<Finding> {
        run(Lang::Rust, src, "", &[]).1.findings
    }

    const GO_RSA: &str = "package k\nimport (\"crypto/rand\"; \"crypto/rsa\")\nfunc f() { rsa.GenerateKey(rand.Reader, BITS) }";

    #[test]
    fn go_rsa_key_generation() {
        let f = go(&GO_RSA.replace("BITS", "2048"));
        assert_eq!(f.len(), 1, "{f:?}");
        let f = &f[0];
        assert_eq!(f.kind, Kind::LegacyUse);
        assert_eq!(f.algorithm.as_deref(), Some("RSA"));
        assert_eq!(f.primitive, Primitive::PublicKeyEncryption);
        assert_eq!(f.key_size, Some(KeySize::Bits(2048)));
        assert_eq!(f.matched, "rsa.GenerateKey");
        assert_eq!(f.evidence, Evidence::Source);
        assert_eq!((f.line, f.function.as_deref()), (3, Some("f")));
        assert!(f.long_lived);
        assert_eq!(f.observers, [crate::model::Observer::Command]);
    }

    #[test]
    fn an_import_alias_does_not_change_the_matched_text() {
        let a = go("package k\nimport r \"crypto/rsa\"\nfunc f() { r.GenerateKey(nil, 2048) }");
        let b = go("package k\nimport \"crypto/rsa\"\nfunc f() { rsa.GenerateKey(nil, 2048) }");
        assert_eq!(a.len(), 1);
        assert_eq!((&a[0].rule, &a[0].matched), (&b[0].rule, &b[0].matched));
    }

    /// A re-exported name is a finding where it is imported; a used one is found at the call.
    #[test]
    fn an_imported_name_that_names_the_algorithm() {
        let f = py("from hashlib import md5 as legacy_digest\n__all__ = ['legacy_digest']\n");
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!((f[0].rule.as_str(), f[0].line), ("python-hashlib-md5", 1));
        let f = py("from hashlib import md5 as h\nh(b'x')\n");
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].line, 2);
        // A name whose rule needs an argument says nothing on its own.
        assert!(js("import { createHash } from 'crypto';\nexport { createHash };\n").is_empty());
    }

    #[test]
    fn key_size_is_not_in_the_matched_text() {
        let a = &go(&GO_RSA.replace("BITS", "2048"))[0];
        let b = &go(&GO_RSA.replace("BITS", "3072"))[0];
        assert_eq!(a.matched, b.matched);
        assert_eq!(b.key_size, Some(KeySize::Bits(3072)));
        assert_ne!(a.key_size, b.key_size);
    }

    #[test]
    fn a_key_size_that_is_not_a_literal_is_unknown() {
        let f = &go(&GO_RSA.replace("BITS", "bits"))[0];
        assert_eq!(f.key_size, Some(KeySize::Unknown));
        assert_eq!(f.kind, Kind::LegacyUse);
    }

    #[test]
    fn aes_with_an_unreadable_key_is_a_selection() {
        let f = go("package k\nimport \"crypto/aes\"\nfunc f(key []byte) { aes.NewCipher(key) }");
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].kind, Kind::Selection);
        assert_eq!(f[0].algorithm.as_deref(), Some("AES"));
        assert_eq!(f[0].key_size, Some(KeySize::Unknown));
        assert_eq!(f[0].primitive, Primitive::SymmetricCipher);
    }

    #[test]
    fn node_sign_with_the_openssl_name() {
        let f =
            js("const { createSign } = require('crypto');\ncreateSign('sha256WithRSAEncryption');");
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(
            (f[0].rule.as_str(), f[0].algorithm.as_deref()),
            ("js-node-sign-rsa", Some("RSA"))
        );
    }

    #[test]
    fn node_cipher_names() {
        let f =
            js("const crypto = require('crypto');\ncrypto.createCipheriv('aes-128-gcm', k, iv);");
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].kind, Kind::LegacyUse);
        assert_eq!(f[0].algorithm.as_deref(), Some("AES-128"));
        assert_eq!(f[0].key_size, Some(KeySize::Bits(128)));
        let f =
            js("const crypto = require('crypto');\ncrypto.createCipheriv('aes-256-gcm', k, iv);");
        assert!(f.is_empty(), "{f:?}");
    }

    #[test]
    fn an_algorithm_that_is_not_a_literal_is_a_selection() {
        let f = js(
            "const crypto = require('crypto');\ncrypto.createSign(alg);\ncrypto.createSign(process.env.ALG);",
        );
        assert_eq!(f.len(), 2, "{f:?}");
        for x in &f {
            assert_eq!(x.kind, Kind::Selection);
            assert_eq!(x.algorithm, None);
        }
        let (facts, r) = run(
            Lang::JavaScript,
            "const crypto = require('crypto');\nconst other = 'RSA-SHA256';\ncrypto.createSign('RSA-SHA256');",
            "",
            &[],
        );
        assert_eq!(r.findings.len(), 1);
        assert_eq!(r.findings[0].kind, Kind::LegacyUse);
        assert_eq!(r.findings[0].algorithm.as_deref(), Some("RSA"));
        let i = facts
            .strings
            .iter()
            .position(|s| s.in_use.is_some())
            .unwrap();
        assert_eq!(r.claimed_strings, vec![i]);
    }

    #[test]
    fn python_getattr_on_a_crypto_module() {
        let f = py(
            "from cryptography.hazmat.primitives import hashes\ndef f(name):\n    return getattr(hashes, name)()\n",
        );
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].kind, Kind::Selection);
        assert_eq!(f[0].algorithm, None);
        assert!(py("def g(obj, name):\n    return getattr(obj, name)\n").is_empty());
        assert!(
            py("from cryptography.hazmat.primitives import hashes\ngetattr(hashes, 'SHA256')\n")
                .is_empty()
        );
    }

    #[test]
    fn an_import_alone_is_a_finding_and_an_import_with_a_call_is_not_two() {
        let imp = "from cryptography.hazmat.primitives.asymmetric import rsa\n";
        let f = py(imp);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].matched, "asymmetric.rsa");
        assert_eq!(f[0].algorithm.as_deref(), Some("RSA"));
        let f = py(&format!(
            "{imp}k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
        ));
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].matched, "rsa.generate_private_key");
        assert_eq!(f[0].key_size, Some(KeySize::Bits(2048)));
    }

    #[test]
    fn pqc_use_carries_its_category() {
        let f = go("package k\nimport \"crypto/mlkem\"\nfunc f() { mlkem.GenerateKey768() }");
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].kind, Kind::PqcUse);
        assert_eq!(f[0].algorithm.as_deref(), Some("ML-KEM-768"));
        assert_eq!(f[0].category, Some(3));
        let f = rs("fn f() { pqcrypto_kyber::kyber768::keypair(); }");
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].kind, Kind::PqcUse);
        assert_eq!(f[0].algorithm.as_deref(), Some("Kyber768"));
        assert_eq!(f[0].category, None);
    }

    #[test]
    fn names_inside_a_group_list_are_left_alone() {
        let src = "package k\nimport \"crypto/tls\"\nvar c = tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.X25519MLKEM768}}";
        // A user rule on the group name shows that the skip, not a missing rule, gives zero.
        let user = "rules:\n  - {id: mine-x25519, kind: legacy-use, algorithm: X25519, primitive: key-establishment, lang: go, symbols: [crypto/tls.X25519]}\n";
        let field = ["crypto/tls.Config.CurvePreferences"];
        assert!(run(Lang::Go, src, user, &field).1.findings.is_empty());
        assert_eq!(run(Lang::Go, src, user, &[]).1.findings.len(), 1);
    }

    #[test]
    fn a_user_rule_never_hides_an_embedded_match() {
        let user = "rules:\n  - {id: mine, kind: legacy-use, algorithm: SHA-256, primitive: hash, lang: go, symbols: [crypto/rsa.GenerateKey]}\n";
        let f = run(Lang::Go, &GO_RSA.replace("BITS", "2048"), user, &[])
            .1
            .findings;
        let ids: Vec<_> = f.iter().map(|f| f.rule.as_str()).collect();
        assert!(ids.contains(&"go-rsa-generate-key"), "{ids:?}");
        assert!(ids.contains(&"mine"), "{ids:?}");
        let rsa = f.iter().find(|f| f.rule == "go-rsa-generate-key").unwrap();
        assert_eq!(rsa.algorithm.as_deref(), Some("RSA"));
    }

    #[test]
    fn matched_text_holds_no_literal() {
        // Split, so that scripts/check-secrets.sh finds no key block in this file.
        let f = js(concat!(
            "const crypto = require('crypto');\nconst s = crypto.createSign('RSA-SHA256').update(d).sign('-----BEGIN ",
            "PRIVATE KEY-----abc');",
        ));
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].matched, "crypto.createSign");
        let all = serde_json::to_string(&f).unwrap();
        for lit in ["RSA-SHA256", "BEGIN PRIVATE", "abc"] {
            assert!(!all.contains(lit), "{lit} in {all}");
        }
    }

    fn algorithms(f: &[Finding]) -> Vec<Option<&str>> {
        f.iter().map(|f| f.algorithm.as_deref()).collect()
    }

    #[test]
    fn single_des_is_des() {
        let f = go("package k\nimport \"crypto/des\"\nfunc f(k []byte) { des.NewCipher(k) }");
        assert_eq!(algorithms(&f), [Some("DES")]);
        for name in ["des-cbc", "des-ecb", "des"] {
            let f = js(&format!(
                "const crypto = require('crypto');\ncrypto.createCipheriv('{name}', k, iv);"
            ));
            assert_eq!(algorithms(&f), [Some("DES")], "{name}");
        }
    }

    #[test]
    fn triple_des_is_3des() {
        let f =
            go("package k\nimport \"crypto/des\"\nfunc f(k []byte) { des.NewTripleDESCipher(k) }");
        assert_eq!(algorithms(&f), [Some("3DES")]);
        for name in ["des-ede3-cbc", "des-ede", "des3"] {
            let f = js(&format!(
                "const crypto = require('crypto');\ncrypto.createCipheriv('{name}', k, iv);"
            ));
            assert_eq!(algorithms(&f), [Some("3DES")], "{name}");
        }
    }

    #[test]
    fn rust_aes_type_names_the_size() {
        let f = rs("use aes::{Aes128, Aes256};\nfn f() { Aes128::new(&k); Aes256::new(&k); }");
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].algorithm.as_deref(), Some("AES-128"));
        assert_eq!(f[0].key_size, Some(KeySize::Bits(128)));
    }

    #[test]
    fn java_provider_aliases() {
        for (call, alg) in [
            ("MessageDigest.getInstance(\"SHA1\")", "SHA-1"),
            ("MessageDigest.getInstance(\"SHA\")", "SHA-1"),
            ("KeyAgreement.getInstance(\"DH\")", "DH"),
            ("KeyPairGenerator.getInstance(\"dh\")", "DH"),
            ("Cipher.getInstance(\"TripleDES/CBC/PKCS5Padding\")", "3DES"),
        ] {
            let src = format!(
                "import java.security.*;\nimport javax.crypto.*;\nclass A {{ void f() {{ {call}; }} }}\n"
            );
            let f = run(Lang::Java, &src, "", &[]).1.findings;
            assert_eq!(algorithms(&f), [Some(alg)], "{call}");
        }
    }

    #[test]
    fn csharp_triple_des_provider() {
        let src = "using System.Security.Cryptography;\nclass A { void f() { using var t = new TripleDESCryptoServiceProvider(); } }\n";
        let f = run(Lang::CSharp, src, "", &[]).1.findings;
        let rules: Vec<&str> = f.iter().map(|f| f.rule.as_str()).collect();
        assert_eq!(rules, ["csharp-3des"]);
    }

    #[test]
    fn a_use_matches_through_also() {
        let src = "import javax.crypto.*;\nclass A { void f() { Cipher.getInstance(\"DES\"); } }\n";
        // A user rule on the import shows that the call, matched through `also`, is under it.
        let user = "rules:\n  - {id: mine-jce, kind: legacy-use, primitive: symmetric-cipher, lang: java, imports: [javax.crypto]}\n";
        let (facts, r) = run(Lang::Java, src, user, &[]);
        let u = facts.uses.iter().find(|u| u.kind == UseKind::Call).unwrap();
        assert_eq!(u.symbol, "Cipher.getInstance");
        assert_eq!(u.also, ["javax.crypto.Cipher.getInstance"]);
        // The wildcard import javax.crypto is not a second finding.
        assert_eq!(r.findings.len(), 1, "{:?}", r.findings);
        let alone = run(Lang::Java, "import javax.crypto.*;\n", user, &[]).1;
        assert_eq!(alone.findings.len(), 1, "{:?}", alone.findings);
        assert_eq!(r.findings[0].algorithm.as_deref(), Some("DES"));
        assert_eq!(r.findings[0].matched, "Cipher.getInstance");
        assert_eq!(r.claimed_strings, [0]);
        // With no wildcard import the written name alone matches nothing.
        let f = run(
            Lang::Java,
            &src.replace("import javax.crypto.*;", ""),
            "",
            &[],
        )
        .1;
        assert!(f.findings.is_empty(), "{:?}", f.findings);
    }

    #[test]
    fn the_longer_embedded_pattern_wins() {
        // ec.ECDH matches both the ec package rule and the ECDH rule.
        let f = py("from cryptography.hazmat.primitives.asymmetric import ec\nx = ec.ECDH()\n");
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].algorithm.as_deref(), Some("ECDH"));
    }

    #[test]
    fn a_named_argument_beats_a_selection_only_in_c() {
        let rules_of = |lang, src: &str| -> Vec<String> {
            let (_, r) = run(lang, src, "", &[]);
            r.findings.into_iter().map(|f| f.rule).collect()
        };
        // JavaScript and Java: a variable that happens to be named like an algorithm is a choice
        // made elsewhere, so the selection stands.
        for (name, src) in [
            (
                "md5",
                "import md5 from 'md5';\nimport crypto from 'crypto';\ncrypto.createHash(md5);\n",
            ),
            (
                "sha1",
                "import sha1 from 'sha1';\nimport crypto from 'crypto';\ncrypto.createHash(sha1);\n",
            ),
        ] {
            let r = rules_of(Lang::JavaScript, src);
            assert!(
                r.contains(&"js-node-create-hash-selection".to_string()),
                "{name}: {r:?}"
            );
            assert!(
                !r.iter().any(|x| x.starts_with("js-node-create-hash-")
                    && x != "js-node-create-hash-selection"),
                "{name}: {r:?}"
            );
        }
        let java = "import java.security.Signature;\nimport static com.acme.Algs.SHA256withRSA;\nclass A { void f() throws Exception { Signature.getInstance(SHA256withRSA); } }\n";
        assert_eq!(rules_of(Lang::Java, java), ["java-signature-selection"]);
        // C: an identifier argument is a macro constant, so naming it is reading the choice.
        for lang in [Lang::C, Lang::Cpp] {
            let c = "void f() { OQS_KEM_new(OQS_KEM_alg_ml_kem_768); OQS_KEM_new(alg); }\n";
            assert_eq!(
                rules_of(lang, c),
                ["c-oqs-ml-kem-768", "c-oqs-kem-selection"]
            );
        }
        // C#: a parameter-set constant written at the call (as written, in full or through an
        // alias) beats the selection by file order; a variable is a selection.
        let cs = "using System.Security.Cryptography;\nusing A = System.Security.Cryptography.MLDsaAlgorithm;\nclass K { void f(MLKemAlgorithm v) { MLKem.GenerateKey(MLKemAlgorithm.MLKem768); System.Security.Cryptography.MLKem.GenerateKey(System.Security.Cryptography.MLKemAlgorithm.MLKem1024); MLDsa.GenerateKey(A.MLDsa65); MLKem.GenerateKey(v); } }\n";
        assert_eq!(
            rules_of(Lang::CSharp, cs),
            [
                "csharp-ml-kem-768",
                "csharp-ml-kem-1024",
                "csharp-ml-dsa-65",
                "csharp-ml-kem-selection"
            ]
        );
    }
}

#[cfg(test)]
mod scale {
    use super::*;
    use crate::lang::extract;
    use crate::rules::load_rules;

    /// Time spent in `source_findings` alone, for the facts of `src`.
    fn timed(lang: Lang, src: &str, groups: &[&str]) -> (std::time::Duration, SourceResult) {
        let ont = Ontology::embedded();
        let rules = load_rules(&[], &ont).unwrap();
        let facts = extract(lang, src.as_bytes());
        let t = std::time::Instant::now();
        let r = source_findings("a", lang, &facts, &rules, &ont, groups);
        (t.elapsed(), r)
    }

    /// Four times the input may take about four times as long, on any machine. The code this
    /// guards against took sixteen times as long (about 3 s for the full size in a debug build).
    fn assert_linear(what: &str, quarter: std::time::Duration, full: std::time::Duration) {
        let limit = quarter * 8 + std::time::Duration::from_millis(100);
        assert!(
            full < limit,
            "{what}: {quarter:?} for a quarter, {full:?} for all"
        );
    }

    #[test]
    fn many_uses_strings_imports_and_fields_stay_linear() {
        const N: usize = 10_000;
        // Every call is matched and holds a literal; every import matches a rule and no use.
        let py = |n: usize| {
            "import hashlib as h\n".to_string()
                + &"import cryptography.hazmat.primitives.asymmetric.rsa\n".repeat(n)
                + &"h.md5(\"\")\n".repeat(n)
        };
        let (quarter, _) = timed(Lang::Python, &py(N / 4), &[]);
        let (full, r) = timed(Lang::Python, &py(N), &[]);
        assert_eq!(r.claimed_strings.len(), N);
        assert_linear("python", quarter, full);
        // Each line gives one field and two references; none is a group-list field.
        let go = |n: usize| {
            "package a\nimport \"crypto/tls\"\nfunc f() {\n".to_string()
                + &"_ = tls.Config{A: tls.B}\n".repeat(n)
                + "}\n"
        };
        let fields = crate::scan::groups::GO_GROUP_FIELDS;
        let (quarter, _) = timed(Lang::Go, &go((N + N / 2) / 4), fields);
        let (full, _) = timed(Lang::Go, &go(N + N / 2), fields);
        assert_linear("go", quarter, full);
    }
}
