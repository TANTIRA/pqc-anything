//! Source rules to findings: one pass over the facts of one parsed file.
use crate::lang::{Arg, SourceFacts, Use, UseKind};
use crate::model::{Evidence, Finding, KeySize, PathClass};
use crate::ontology::Ontology;
use crate::rules::{KeySizeFrom, Lang, Rule, RuleSet, symbol_matches};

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
pub fn source_findings(
    path: &str,
    lang: Lang,
    facts: &SourceFacts,
    rules: &RuleSet,
    ont: &Ontology,
    group_fields: &[&str],
) -> SourceResult {
    let mut findings = vec![];
    let mut imports = vec![];
    let mut matched_uses = vec![];
    for (i, u) in facts.uses.iter().enumerate() {
        if in_group_list(u, facts, group_fields) {
            continue; // A name in a group-list field is not a finding on its own.
        }
        let import = u.kind == UseKind::Import;
        let hits: Vec<(&Rule, usize)> = rules
            .for_lang(lang)
            .filter_map(|r| {
                let patterns = if import { &r.imports } else { &r.symbols };
                let len = patterns
                    .iter()
                    .filter(|p| symbol_matches(p, &u.symbol))
                    .map(|p| p.len())
                    .max()?;
                (import || fires(r, u)).then_some((r, len))
            })
            .collect();
        let best = hits
            .iter()
            .filter(|(r, _)| r.embedded)
            .max_by_key(|(_, len)| *len)
            .map(|(r, _)| r.id.as_str());
        for (r, _) in hits {
            if r.embedded && Some(r.id.as_str()) != best {
                continue;
            }
            let f = finding(path, r, u, ont);
            if import {
                imports.push((f, r, &u.symbol));
            } else {
                matched_uses.push(i);
                findings.push(f);
            }
        }
    }
    for (f, r, imported) in imports {
        let covered = matched_uses.iter().any(|&i| {
            let s = &facts.uses[i].symbol;
            r.symbols.iter().any(|p| symbol_matches(p, s))
                || s.strip_prefix(imported.as_str()).is_some_and(|rest| {
                    !rest.starts_with(|c: char| c.is_alphanumeric() || c == '_')
                })
        });
        if !covered {
            findings.push(f);
        }
    }
    let claimed_strings = facts
        .strings
        .iter()
        .enumerate()
        .filter(|(_, s)| s.in_use.is_some_and(|i| matched_uses.contains(&i)))
        .map(|(n, _)| n)
        .collect();
    SourceResult {
        findings,
        claimed_strings,
    }
}

/// A reference that is one of the names in a group-list field, within the lines of that field.
fn in_group_list(u: &Use, facts: &SourceFacts, group_fields: &[&str]) -> bool {
    u.kind == UseKind::Ref
        && facts.fields.iter().any(|f| {
            (f.line..=f.end_line).contains(&u.line)
                && group_fields.contains(&f.name.as_str())
                && matches!(&f.value, Arg::List(l) if l.iter().any(|a| matches!(a, Arg::Name(n) if *n == u.symbol)))
        })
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
            .any(|v| symbol_matches(&v.to_lowercase(), &s))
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
        let f = js(
            "const crypto = require('crypto');\nconst s = crypto.createSign('RSA-SHA256').update(d).sign('-----BEGIN PRIVATE KEY-----abc');",
        );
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
    fn the_longer_embedded_pattern_wins() {
        // ec.ECDH matches both the ec package rule and the ECDH rule.
        let f = py("from cryptography.hazmat.primitives.asymmetric import ec\nx = ec.ECDH()\n");
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].algorithm.as_deref(), Some("ECDH"));
    }
}
